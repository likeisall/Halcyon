use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::config::Config;
use crate::engine::EngineStatus;
use crate::traffic::TrafficSnapshot;
use crate::util::{build_http_agent, normalize_mac, now_unix_secs};
use crate::webauth::{parse_cookie_value, sha256, SESSION_COOKIE_NAME};

const MAX_HISTORY_POINTS: usize = 24;
const MAX_SCAN_HOSTS: usize = 254;
const MAX_TRACKED_DEVICES: usize = 512;
const MAX_CACHED_HOSTNAMES: usize = 512;
const SCAN_COOLDOWN: Duration = Duration::from_secs(3);
const PING_TIMEOUT: Duration = Duration::from_millis(450);
const SCAN_PING_TIMEOUT: Duration = Duration::from_millis(320);
const MAX_PING_WORKERS: usize = 16;
const MAX_SCAN_WORKERS: usize = 24;
const MAX_NODE_WORKERS: usize = 8;
const MAX_HOSTNAME_WORKERS: usize = 4;

/// Interface types excluded from LAN device monitoring (VPNs, tunnels, containers, Bluetooth).
/// Note: intentionally does NOT exclude `vethernet` / `hyper-v` / `wi-fi direct` so both
/// Windows ICS/Hotspot and Windows NAT virtual switches (`New-NetNat`) are monitored seamlessly.
const LAN_EXCLUDED_KEYWORDS: &[&str] = &[
    "loopback",
    "teredo",
    "isatap",
    "bluetooth",
    "wintun",
    "utun",
    "tun-",
    "tap-",
    "clash",
    "flclash",
    "mihomo",
    "sing-box",
    "tailscale",
    "zerotier",
    "wireguard",
    "docker",
    "wsl",
    "vmware",
    "virtualbox",
    "openvpn",
    "sangfor",
    "easyconnect",
    "npcap",
    "radmin",
    "hamachi",
    "meta tunnel",
    "nordlynx",
    "mullvad",
    "veth",
    "cni",
    "flannel",
    "podman",
    "kube-",
    "lo",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LanIfaceRole {
    Ics,
    Nat,
    Lan,
    Uplink,
    Large,
}

impl LanIfaceRole {
    pub fn key(self) -> &'static str {
        match self {
            Self::Ics => "ics",
            Self::Nat => "nat",
            Self::Lan => "lan",
            Self::Uplink => "uplink",
            Self::Large => "large",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Ics => "ICS / 移动热点",
            Self::Nat => "NAT / 虚拟交换机",
            Self::Lan => "局域网",
            Self::Uplink => "校园网出口",
            Self::Large => "大网段（仅 ARP）",
        }
    }

    pub fn is_downstream_shared(self) -> bool {
        matches!(self, Self::Ics | Self::Nat)
    }
}

#[derive(Debug, Clone)]
pub struct RawLanIface {
    pub if_index: u32,
    pub name: String,
    pub description: String,
    pub ipv4: Ipv4Addr,
    pub prefix_len: u8,
    pub mac: String,
    pub gateway: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanIfaceView {
    pub if_index: u32,
    pub name: String,
    pub description: String,
    pub ipv4: String,
    pub prefix_len: u8,
    pub cidr: String,
    pub mac: String,
    pub gateway: String,
    pub role: String,
    pub role_label: String,
    pub scannable: bool,
    pub device_count: usize,
}

#[derive(Debug, Clone)]
pub struct ArpNeighbor {
    pub ip: Ipv4Addr,
    pub mac: String,
    pub if_index: u32,
    pub state: String, // "reachable" | "stale" | "permanent"
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LanNodeConfig {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

impl LanNodeConfig {
    pub fn sanitized_for_api(&self) -> Self {
        let mut c = self.clone();
        c.password.clear();
        c
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanNodeConfigView {
    pub id: String,
    pub name: String,
    pub url: String,
    pub has_password: bool,
    pub enabled: bool,
}

impl From<&LanNodeConfig> for LanNodeConfigView {
    fn from(n: &LanNodeConfig) -> Self {
        Self {
            id: n.id.clone(),
            name: n.name.clone(),
            url: n.url.clone(),
            has_password: !n.password.is_empty(),
            enabled: n.enabled,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MasterStatusPayload {
    pub ok: bool,
    pub version: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub state: String,
    pub state_text: String,
    pub online: bool,
    pub portal: String,
    pub protocol: String,
    pub last_check_unix: Option<i64>,
    #[serde(default)]
    pub follow_master: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeTelemetryPayload {
    pub ok: bool,
    pub version: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub role: String, // "master" | "subordinate" | "standalone"
    pub state: String,
    pub state_text: String,
    pub online: bool,
    pub ip: String,
    pub mac: String,
    pub portal: String,
    #[serde(default)]
    pub follow_master: bool,
    #[serde(default)]
    pub follow_master_state: String,
    #[serde(default)]
    pub follow_local_online: Option<bool>,
    pub traffic: TrafficSnapshot,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HalcyonNodeStatus {
    pub id: String,
    pub name: String,
    pub url: String,
    pub host_ip: String,
    pub enabled: bool,
    pub has_password: bool,
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    pub last_sync_unix: Option<i64>,
    pub telemetry: Option<NodeTelemetryPayload>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanDeviceView {
    pub ip: String,
    pub mac: String,
    pub vendor: String,
    pub hostname: String,
    pub alias: String,
    pub iface_index: u32,
    pub iface_name: String,
    pub iface_role: String,
    pub iface_role_label: String,
    pub online: bool,
    pub rtt_ms: Option<f64>,
    pub avg_rtt_ms: Option<f64>,
    pub loss_pct: f64,
    pub probes_sent: u32,
    pub probes_ok: u32,
    pub rtt_history: Vec<Option<f64>>,
    pub first_seen_unix: i64,
    pub last_seen_unix: i64,
    pub arp_state: String,
    pub is_gateway: bool,
    pub halcyon_node: Option<HalcyonNodeStatus>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LanSummary {
    pub total_devices: usize,
    pub online_devices: usize,
    pub shared_devices: usize,
    pub halcyon_nodes_online: usize,
    pub halcyon_nodes_total: usize,
    pub avg_rtt_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanSnapshot {
    pub generated_unix: i64,
    pub scanning: bool,
    pub last_scan_unix: Option<i64>,
    pub host_name: String,
    pub campus_online: bool,
    pub campus_state: String,
    pub campus_state_text: String,
    pub campus_ip: String,
    pub web_listen_active: String,
    pub web_password_set: bool,
    pub follow_master: bool,
    pub follow_master_url: String,
    pub ifaces: Vec<LanIfaceView>,
    pub selected_iface: Option<u32>,
    pub devices: Vec<LanDeviceView>,
    pub nodes: Vec<HalcyonNodeStatus>,
    pub summary: LanSummary,
}

pub trait LanPlatform: Send + Sync {
    fn list_lan_ifaces(&self) -> Vec<RawLanIface> {
        Vec::new()
    }
    fn read_arp_table(&self) -> Vec<ArpNeighbor> {
        Vec::new()
    }
    fn arp_probe(&self, _ip: Ipv4Addr, _src_ip: Option<Ipv4Addr>) -> Option<String> {
        None
    }
    fn ping_rtt_ms(&self, _ip: Ipv4Addr, _timeout: Duration) -> Option<f64> {
        None
    }
    fn resolve_hostname(&self, _ip: Ipv4Addr) -> Option<String> {
        None
    }
    fn local_hostname(&self) -> String {
        std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "Halcyon".to_string())
    }
}

pub struct NoopLanPlatform;
impl LanPlatform for NoopLanPlatform {}

pub fn is_excluded_lan_adapter(name: &str, description: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    let d = description.trim().to_ascii_lowercase();
    if n == "lo" || (n.starts_with("veth") && !n.starts_with("vethernet")) {
        return true;
    }
    // Keep Windows ICS / Wi-Fi Direct explicitly allowed.
    if is_ics_adapter_hint(&n, &d) {
        return false;
    }
    // Check excluded keywords (VMware, VirtualBox, Docker, WSL, VPNs, etc.)
    // BEFORE allowing vEthernet / NAT virtual switches.
    let combined = format!("{n} {d}");
    for kw in LAN_EXCLUDED_KEYWORDS {
        if *kw == "lo" || *kw == "veth" {
            continue;
        }
        if combined.contains(kw) {
            return true;
        }
    }
    false
}

fn is_ics_adapter_hint(name_lc: &str, desc_lc: &str) -> bool {
    let c = format!("{name_lc} {desc_lc}");
    c.contains("wi-fi direct")
        || c.contains("hosted network")
        || c.contains("mobile hotspot")
        || (name_lc.contains("本地连接*") && desc_lc.contains("wi-fi"))
        || (name_lc.contains("local area connection*") && desc_lc.contains("wi-fi"))
}

fn is_nat_adapter_hint(name_lc: &str, desc_lc: &str) -> bool {
    let c = format!("{name_lc} {desc_lc}");
    // Exclude WSL vEthernet while keeping Hyper-V / NAT virtual switches.
    if c.contains("wsl") {
        return false;
    }
    c.contains("vethernet")
        || c.contains("hyper-v virtual ethernet")
        || c.contains("netnat")
        || c.split(|ch: char| !ch.is_ascii_alphanumeric())
            .any(|t| t == "nat" || t == "netnat")
        || name_lc.starts_with("br-")
        || name_lc.starts_with("virbr")
        || name_lc == "br0"
}

pub fn is_private_lan_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 (CGNAT)
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
}

pub fn is_allowed_peer_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && (v4.is_loopback() || is_private_lan_ipv4(v4))
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            if v6.is_loopback() {
                return true;
            }
            let seg0 = v6.segments()[0];
            // ULA fc00::/7 only (exclude link-local fe80::/10)
            (seg0 & 0xfe00) == 0xfc00
        }
    }
}

/// Validates and normalizes a Halcyon peer/master URL.
/// Enforces SSRF protection: only `http`/`https` to private/LAN/loopback IP literals are allowed.
pub fn validate_lan_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("节点地址不能为空".to_string());
    }
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    let parsed = Url::parse(&with_scheme).map_err(|_| "节点地址格式无效，例如 http://192.168.137.1:17921".to_string())?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err("仅支持 http:// 或 https:// 局域网地址".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("节点地址不允许内嵌账号或密码".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("节点地址不需要附带查询参数或锚点".to_string());
    }
    let host_str = parsed
        .host_str()
        .ok_or_else(|| "缺少有效的局域网 IP 地址".to_string())?;
    let bare_host = host_str.trim_matches(['[', ']']);
    let ip: IpAddr = bare_host.parse().map_err(|_| {
        "为防止 SSRF，仅允许填写局域网 IP 地址（如 192.168.x.x / 10.x.x.x / 172.16-31.x.x），不支持外网域名".to_string()
    })?;
    if !is_allowed_peer_ip(ip) {
        return Err("仅允许连接私有局域网或本机回环 IP 地址".to_string());
    }
    let has_explicit_port = with_scheme
        .split_once("://")
        .map(|(_, rest)| {
            let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
            let port_part = if let Some((_, after_bracket)) = auth.rsplit_once(']') {
                after_bracket.strip_prefix(':')
            } else {
                auth.rsplit_once(':').map(|(_, p)| p)
            };
            port_part.is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        })
        .unwrap_or(false);
    let port = match parsed.port() {
        Some(0) => return Err("节点端口不能为 0".to_string()),
        Some(p) => p,
        None if has_explicit_port => parsed.port_or_known_default().unwrap_or(17921),
        None => 17921,
    };
    let authority = match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    };
    Ok(format!("{}://{authority}", parsed.scheme()))
}

pub fn extract_url_host_ip(url: &str) -> String {
    Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.trim_matches(['[', ']']).to_string()))
        .unwrap_or_default()
}

pub fn format_mac_colon(raw: &str) -> String {
    let hex = normalize_mac(raw);
    if hex.len() != 12 {
        return String::new();
    }
    format!(
        "{}:{}:{}:{}:{}:{}",
        &hex[0..2],
        &hex[2..4],
        &hex[4..6],
        &hex[6..8],
        &hex[8..10],
        &hex[10..12]
    )
}

pub fn normalize_lan_aliases(aliases: &mut BTreeMap<String, String>) {
    let mut clean = BTreeMap::new();
    for (k, v) in aliases.iter() {
        if clean.len() >= 256 {
            break;
        }
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        let trimmed_key = k.trim();
        let norm_key = if trimmed_key.parse::<Ipv4Addr>().is_ok() {
            trimmed_key.to_string()
        } else {
            let mac = format_mac_colon(trimmed_key);
            if mac.is_empty() {
                continue;
            }
            mac
        };
        let clipped: String = val.chars().take(48).collect();
        clean.insert(norm_key, clipped);
    }
    *aliases = clean;
}

pub fn normalize_lan_nodes(nodes: &mut Vec<LanNodeConfig>) {
    let mut seen_ids = HashSet::new();
    let mut out = Vec::new();
    for (idx, mut n) in std::mem::take(nodes).into_iter().enumerate() {
        if out.len() >= 32 {
            break;
        }
        let Ok(url) = validate_lan_url(&n.url) else {
            continue;
        };
        n.url = url;
        n.name = n.name.trim().chars().take(48).collect();
        if n.name.is_empty() {
            n.name = extract_url_host_ip(&n.url);
        }
        n.id = n.id.trim().to_string();
        if n.id.is_empty() || !seen_ids.insert(n.id.clone()) {
            let base = format!("node-{}", idx + 1);
            let mut candidate = base.clone();
            let mut salt = 1usize;
            while !seen_ids.insert(candidate.clone()) {
                salt += 1;
                candidate = format!("{base}-{salt}");
            }
            n.id = candidate;
        }
        n.password = n.password.trim().to_string();
        out.push(n);
    }
    *nodes = out;
}

pub fn classify_iface_role(
    raw: &RawLanIface,
    campus_local_ip: Option<&str>,
) -> (LanIfaceRole, bool) {
    let name_lc = raw.name.trim().to_ascii_lowercase();
    let desc_lc = raw.description.trim().to_ascii_lowercase();
    let ip_str = raw.ipv4.to_string();
    let is_priv = is_private_lan_ipv4(raw.ipv4);
    let prefix_ok = (24..=30).contains(&raw.prefix_len);

    // 1. Windows ICS default gateway 192.168.137.1 or Wi-Fi Direct / Hosted Network hotspot.
    if ip_str == "192.168.137.1" || is_ics_adapter_hint(&name_lc, &desc_lc) {
        return (LanIfaceRole::Ics, is_priv && prefix_ok);
    }

    // 2. Hyper-V / Windows New-NetNat vEthernet or Linux NAT bridge (br-*, virbr*).
    if is_nat_adapter_hint(&name_lc, &desc_lc) {
        return (LanIfaceRole::Nat, is_priv && prefix_ok);
    }

    // 3. Campus uplink adapter (matches Halcyon's active campus local_ip).
    if campus_local_ip.is_some_and(|cip| !cip.is_empty() && cip == ip_str) {
        // Safe to scan only if it's a small private /24-/30 subnet (e.g. dorm router NAT).
        // Campus /16 or /20 subnets are strictly ARP-only (never flood).
        return (LanIfaceRole::Uplink, is_priv && prefix_ok);
    }

    // 4. Large subnet (< /24): ARP-only.
    if raw.prefix_len < 24 || !is_priv {
        return (LanIfaceRole::Large, false);
    }

    // 5. Standard physical/routed /24-/30 private LAN.
    (LanIfaceRole::Lan, prefix_ok)
}

pub fn subnet_network_and_broadcast(ip: Ipv4Addr, prefix_len: u8) -> (Ipv4Addr, Ipv4Addr) {
    let shift = 32u32.saturating_sub(prefix_len as u32);
    let mask = if prefix_len == 0 || shift >= 32 {
        0u32
    } else {
        !0u32 << shift
    };
    let ip_u32 = u32::from(ip);
    let net = ip_u32 & mask;
    let bcast = net | !mask;
    (Ipv4Addr::from(net), Ipv4Addr::from(bcast))
}

pub fn ip_in_subnet(ip: Ipv4Addr, iface_ip: Ipv4Addr, prefix_len: u8) -> bool {
    if prefix_len == 0 || prefix_len > 32 {
        return false;
    }
    let (net, bcast) = subnet_network_and_broadcast(iface_ip, prefix_len);
    let v = u32::from(ip);
    v > u32::from(net) && v < u32::from(bcast)
}

pub fn enumerate_subnet_hosts(ip: Ipv4Addr, prefix_len: u8) -> Vec<Ipv4Addr> {
    if !(24..=30).contains(&prefix_len) || !is_private_lan_ipv4(ip) {
        return Vec::new();
    }
    let (net, bcast) = subnet_network_and_broadcast(ip, prefix_len);
    let start = u32::from(net).saturating_add(1);
    let end = u32::from(bcast);
    let mut out = Vec::new();
    for addr in start..end {
        let candidate = Ipv4Addr::from(addr);
        if candidate != ip {
            out.push(candidate);
            if out.len() >= MAX_SCAN_HOSTS {
                break;
            }
        }
    }
    out
}

/// Compact built-in OUI vendor lookup + randomized MAC detection (zero external DB).
pub fn oui_vendor(mac: &str) -> &'static str {
    let hex = normalize_mac(mac);
    if hex.len() != 12 {
        return "";
    }
    let prefix = &hex[0..6];
    let vendor = match prefix {
        // Apple
        "000393" | "0016cb" | "001b63" | "002500" | "040cce" | "14109f" | "28cfda"
        | "3c0754" | "40b395" | "542696" | "600308" | "705681" | "8c8590" | "a483e7"
        | "acbc32" | "b8e856" | "c82a14" | "d0e140" | "dc2b2a" | "f01898" | "f45c89" => "Apple",
        // Xiaomi
        "04cf8c" | "14f65a" | "286c07" | "34ce00" | "50642b" | "584498" | "640980"
        | "7811dc" | "7c1dd9" | "8cbece" | "98fae3" | "b0e235" | "c40bcb" | "d4970b"
        | "f0b429" | "f8a45f" => "小米",
        // Huawei / Honor
        "001882" | "00259e" | "04f938" | "104780" | "2008ed" | "283152" | "346bd3"
        | "4846fb" | "548998" | "68a0f6" | "707be8" | "80b686" | "88cefa" | "a49947"
        | "bc7670" | "c8d15e" | "d46aa8" | "e0247f" | "f4631f" => "华为",
        // OPPO / OnePlus / realme
        "1c77f6" | "2c5bb8" | "48a98a" | "4c92d2" | "683e34" | "88c397" | "a43b86" | "bc3aea"
        | "c09f05" | "e8bba8" => "OPPO / 一加",
        // vivo / iQOO
        "0c191f" | "28fa7a" | "4c16f1" | "64b853" | "8c0ee3" | "a87d12" | "cc3a61"
        | "dc3714" => "vivo",
        // Samsung
        "001632" | "002454" | "183a2d" | "244b81" | "3423ba" | "5001bb" | "606bbd"
        | "78471d" | "8425db" | "a0821f" | "b43a28" | "c44202" | "d022be" | "f025b7" => "Samsung",
        // Intel
        "001b21" | "001e64" | "00216a" | "185e0f" | "340286" | "4851b7"
        | "5c514f" | "6805ca" | "7c7a91" | "8c8d28" | "a4c494" | "b4b676" | "c8f750"
        | "d8fc93" | "e4a471" | "f48c50" => "Intel",
        // Realtek
        "00e04c" | "107b44" | "2c4d54" | "4cedfb" | "525400" | "7085c2" | "80fa5b"
        | "9c5c8e" | "d8cb8a" => "Realtek",
        // MediaTek / Qualcomm
        "000ce7" | "3c9157" | "74da38" => "MediaTek",
        "00037f" | "00a0c6" | "2c26c5" | "8cfdf0" => "Qualcomm",
        // Routers: TP-Link / Asus / Tenda / MikroTik / Ubiquiti
        "002719" | "14cc20" | "1c3bf3" | "30b5c2" | "50c7bf" | "60e327" | "74da88"
        | "98ded0" | "b04e26" | "c025e9" | "d80d17" | "ec086b" | "f4f26d" => "TP-Link",
        "049226" | "08606e" | "1c872c" | "2cfda1" | "38d547" | "50465d" | "704d7b"
        | "ac220b" | "b06ebf" | "d45d64" => "ASUS",
        "c83a35" | "cc2d21" | "d83214" => "Tenda",
        "4c5e0c" | "64d154" | "b869f4" | "cc2de0" | "d4ca6d" | "e48d8c" => "MikroTik",
        "0418d6" | "18e829" | "24a43c" | "44d9e7" | "687251" | "788a20" | "b4fbe4"
        | "dc9fdb" | "f09fc2" => "Ubiquiti",
        // PC / Embedded / IoT
        "00155d" => "Microsoft Hyper-V",
        "000d3a" | "0050f2" | "281878" | "7c1e52" | "c83f26" => "Microsoft",
        "005056" | "000c29" | "000569" => "VMware",
        "080027" => "VirtualBox",
        "b827eb" | "dca632" | "e45f01" | "28cdc1" | "2ccf67" | "d83add" => "Raspberry Pi",
        "240ac4" | "30aea4" | "3c71bf" | "483fda" | "5ccf7f" | "7c9ebd" | "84cca8"
        | "a4cf12" | "b4e62d" | "c82b96" | "dc4f22" | "ecfabc" => "Espressif (ESP)",
        "001a11" | "3c5ab4" | "546009" | "94eb2c" | "f4f5d8" => "Google",
        "001d09" | "14feb5" | "180373" | "24b6fd" | "549f35" | "b8ac6f" | "d4bed9" => "Dell",
        "001f29" | "101f74" | "3c5282" | "6c3be5" | "9457a5" | "b4b52f" => "HP",
        "0021cc" | "28d244" | "54ee75" | "68f728" | "8c1645" | "c85b76" => "Lenovo",
        "001132" => "Synology",
        "00089b" | "245ebe" => "QNAP",
        "0019c5" | "709e29" | "a8e3ee" | "f8d0ac" => "Sony",
        "0017ab" | "001ea9" | "34af2c" | "7cbbc8" | "98b6e9" | "b8ae6e" => "Nintendo",
        _ => "",
    };
    if !vendor.is_empty() {
        return vendor;
    }
    // Check IEEE 802 locally-administered bit (bit 1 of first octet): iOS/Android/Windows random MAC.
    if let Ok(first_byte) = u8::from_str_radix(&hex[0..2], 16) {
        if (first_byte & 0x02) != 0 && (first_byte & 0x01) == 0 {
            return "随机 MAC（移动设备）";
        }
    }
    ""
}

/// Authenticated LAN HTTP client for Halcyon Master <-> Subordinate communication.
/// Always bypasses system proxy and enforces strict private-LAN SSRF checks.
pub struct PeerHttpClient {
    agent: ureq::Agent,
    sessions: Mutex<HashMap<String, String>>,
}

impl Default for PeerHttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerHttpClient {
    pub fn new() -> Self {
        Self {
            agent: build_http_agent(
                Duration::from_millis(2200),
                Duration::from_millis(1200),
                true,
                None,
                false,
            ),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    fn cache_key(url: &str, password: &str) -> String {
        let pw_digest = sha256(password.as_bytes());
        format!("{url}|{:02x}{:02x}{:02x}{:02x}", pw_digest[0], pw_digest[1], pw_digest[2], pw_digest[3])
    }

    fn get_cached_sid(&self, key: &str) -> Option<String> {
        self.sessions.lock().unwrap().get(key).cloned()
    }

    fn set_cached_sid(&self, key: String, sid: String) {
        let mut g = self.sessions.lock().unwrap();
        if g.len() >= 64 {
            g.clear();
        }
        g.insert(key, sid);
    }

    fn clear_cached_sid(&self, key: &str) {
        self.sessions.lock().unwrap().remove(key);
    }

    fn login(&self, base_url: &str, password: &str) -> Result<String, String> {
        if password.trim().is_empty() {
            return Err("未填写节点管理口令".to_string());
        }
        let login_url = format!("{base_url}/api/auth/login");
        let resp = self
            .agent
            .post(&login_url)
            .set("X-Requested-With", "halcyon-web")
            .set("Content-Type", "application/json")
            .send_json(serde_json::json!({ "password": password }));
        match resp {
            Ok(r) => {
                for hdr in r.all("set-cookie") {
                    if let Some(sid) = parse_cookie_value(hdr, SESSION_COOKIE_NAME) {
                        if !sid.is_empty() {
                            return Ok(sid.to_string());
                        }
                    }
                }
                Err("登录响应未返回会话 Cookie".to_string())
            }
            Err(ureq::Error::Status(401, _)) => Err("节点管理口令不正确".to_string()),
            Err(ureq::Error::Status(429, _)) => Err("登录尝试过于频繁，请稍后重试".to_string()),
            Err(ureq::Error::Status(503, _)) => Err("对端尚未设置局域网管理口令".to_string()),
            Err(ureq::Error::Status(code, _)) => Err(format!("节点鉴权失败（HTTP {code}）")),
            Err(ureq::Error::Transport(e)) => Err(format!("无法连接节点：{}", short_transport_err(&e))),
        }
    }

    fn get_authed_json<T: for<'de> Deserialize<'de>>(
        &self,
        raw_url: &str,
        password: &str,
        path: &str,
    ) -> Result<T, String> {
        let base_url = validate_lan_url(raw_url)?;
        let cache_key = Self::cache_key(&base_url, password);
        let full_url = format!("{base_url}{path}");

        // First attempt with cached session cookie (or without if none yet).
        let mut sid = self.get_cached_sid(&cache_key);
        if sid.is_none() && !password.trim().is_empty() {
            let new_sid = self.login(&base_url, password)?;
            self.set_cached_sid(cache_key.clone(), new_sid.clone());
            sid = Some(new_sid);
        }

        for attempt in 0..2 {
            let mut req = self
                .agent
                .get(&full_url)
                .set("X-Requested-With", "halcyon-web");
            if let Some(ref s) = sid {
                req = req.set("Cookie", &format!("{SESSION_COOKIE_NAME}={s}"));
            }
            match req.call() {
                Ok(resp) => {
                    let text = resp
                        .into_string()
                        .map_err(|e| format!("读取节点响应失败：{e}"))?;
                    return serde_json::from_str::<T>(&text)
                        .map_err(|e| format!("解析节点数据失败（请确认对端已升级至支持局域网协作的版本）：{e}"));
                }
                Err(ureq::Error::Status(401, _)) if attempt == 0 => {
                    self.clear_cached_sid(&cache_key);
                    let new_sid = self.login(&base_url, password)?;
                    self.set_cached_sid(cache_key.clone(), new_sid.clone());
                    sid = Some(new_sid);
                    continue;
                }
                Err(ureq::Error::Status(401, _)) => {
                    return Err("节点未授权，请检查管理口令".to_string());
                }
                Err(ureq::Error::Status(404, _)) => {
                    return Err("对端 Halcyon 版本过旧，不支持节点遥测接口".to_string());
                }
                Err(ureq::Error::Status(code, _)) => {
                    return Err(format!("节点返回异常状态（HTTP {code}）"));
                }
                Err(ureq::Error::Transport(e)) => {
                    return Err(format!("节点不可达：{}", short_transport_err(&e)));
                }
            }
        }
        Err("节点请求失败".to_string())
    }

    pub fn fetch_master_status(
        &self,
        url: &str,
        password: &str,
    ) -> Result<MasterStatusPayload, String> {
        self.get_authed_json(url, password, "/api/node/master-status")
    }

    pub fn fetch_node_telemetry(
        &self,
        url: &str,
        password: &str,
    ) -> Result<NodeTelemetryPayload, String> {
        self.get_authed_json(url, password, "/api/node/telemetry")
    }
}

fn short_transport_err(e: &ureq::Transport) -> String {
    let msg = e.to_string();
    if msg.to_ascii_lowercase().contains("timed out") {
        "连接超时".to_string()
    } else if msg.to_ascii_lowercase().contains("refused") {
        "连接被拒绝（请确认对端已开启局域网协作服务）".to_string()
    } else {
        msg.chars().take(80).collect()
    }
}

#[derive(Debug, Clone)]
struct TrackedDevice {
    ip: Ipv4Addr,
    mac: String,
    iface_index: u32,
    arp_state: String,
    online: bool,
    last_rtt_ms: Option<f64>,
    rtt_history: VecDeque<Option<f64>>,
    probes_sent: u32,
    probes_ok: u32,
    first_seen_unix: i64,
    last_seen_unix: i64,
}

struct LanState {
    devices: HashMap<Ipv4Addr, TrackedDevice>,
    hostnames: HashMap<Ipv4Addr, String>,
    resolving: HashSet<Ipv4Addr>,
    last_scan_at: Option<Instant>,
    last_scan_unix: Option<i64>,
}

pub struct LanMonitor {
    platform: Arc<dyn LanPlatform>,
    peer_client: Arc<PeerHttpClient>,
    state: Arc<Mutex<LanState>>,
    scanning: AtomicBool,
}

impl LanMonitor {
    pub fn new(platform: Arc<dyn LanPlatform>, peer_client: Arc<PeerHttpClient>) -> Self {
        Self {
            platform,
            peer_client,
            state: Arc::new(Mutex::new(LanState {
                devices: HashMap::new(),
                hostnames: HashMap::new(),
                resolving: HashSet::new(),
                last_scan_at: None,
                last_scan_unix: None,
            })),
            scanning: AtomicBool::new(false),
        }
    }

    pub fn peer_client(&self) -> &Arc<PeerHttpClient> {
        &self.peer_client
    }

    pub fn local_hostname(&self) -> String {
        self.platform.local_hostname()
    }

    pub fn clear_offline(&self) -> usize {
        let mut g = self.state.lock().unwrap();
        let before = g.devices.len();
        g.devices.retain(|_, d| d.online);
        before.saturating_sub(g.devices.len())
    }

    /// On-demand refresh: reads interfaces & ARP table, probes known devices concurrently,
    /// polls configured Halcyon nodes, and returns a unified `LanSnapshot`.
    pub fn refresh(
        &self,
        campus_status: &EngineStatus,
        cfg: &Config,
        iface_filter: Option<u32>,
        web_listen_active: Option<&str>,
        web_password_set: bool,
    ) -> LanSnapshot {
        let now = now_unix_secs();
        let raw_ifaces = self.collect_filtered_ifaces();
        let campus_ip_opt = if campus_status.ip.is_empty() {
            None
        } else {
            Some(campus_status.ip.as_str())
        };
        let classified = classify_all_ifaces(&raw_ifaces, campus_ip_opt);
        let self_ips: HashSet<Ipv4Addr> = raw_ifaces.iter().map(|i| i.ipv4).collect();

        let iface_info: HashMap<u32, (&RawLanIface, LanIfaceRole, bool)> = classified
            .iter()
            .map(|(r, role, scannable)| (r.if_index, (r, *role, *scannable)))
            .collect();

        // 1. Read OS ARP neighbor table and merge into tracked devices.
        let arp_rows = self.platform.read_arp_table();
        // Identify each interface's gateway MAC so campus-switch Proxy-ARP ghosts on large/uplink subnets are filtered out.
        let mut gw_mac_by_iface: HashMap<u32, String> = HashMap::new();
        for row in &arp_rows {
            if let Some(ifc) = match_iface_for_neighbor(&raw_ifaces, row) {
                if !ifc.gateway.is_empty() && ifc.gateway == row.ip.to_string() {
                    let m = format_mac_colon(&row.mac);
                    if !m.is_empty() {
                        gw_mac_by_iface.insert(ifc.if_index, m);
                    }
                }
            }
        }
        let mut arp_ips: HashSet<Ipv4Addr> = HashSet::new();
        {
            let mut g = self.state.lock().unwrap();
            for row in arp_rows {
                if self_ips.contains(&row.ip) || !is_usable_neighbor_ip(row.ip) {
                    continue;
                }
                let matched_iface = match_iface_for_neighbor(&raw_ifaces, &row);
                let Some(ifc) = matched_iface else {
                    continue;
                };
                if !ip_in_subnet(row.ip, ifc.ipv4, ifc.prefix_len) {
                    continue;
                }
                let mac = format_mac_colon(&row.mac);
                let is_scannable = iface_info
                    .get(&ifc.if_index)
                    .is_some_and(|(_, _, s)| *s);
                let ip_str = row.ip.to_string();
                let is_proxy_arp_ghost = !is_scannable
                    && !mac.is_empty()
                    && ip_str != ifc.gateway
                    && gw_mac_by_iface.get(&ifc.if_index) == Some(&mac);
                if is_proxy_arp_ghost {
                    g.devices.remove(&row.ip);
                    continue;
                }
                arp_ips.insert(row.ip);
                let entry = g.devices.entry(row.ip).or_insert_with(|| TrackedDevice {
                    ip: row.ip,
                    mac: mac.clone(),
                    iface_index: ifc.if_index,
                    arp_state: row.state.clone(),
                    online: true,
                    last_rtt_ms: None,
                    rtt_history: VecDeque::with_capacity(MAX_HISTORY_POINTS),
                    probes_sent: 0,
                    probes_ok: 0,
                    first_seen_unix: now,
                    last_seen_unix: now,
                });
                if !mac.is_empty() {
                    entry.mac = mac;
                }
                entry.iface_index = ifc.if_index;
                entry.arp_state = row.state;
            }
            // Drop devices whose interface disappeared, and passively refresh non-scannable (large) subnets.
            let valid_ifaces: HashSet<u32> = raw_ifaces.iter().map(|i| i.if_index).collect();
            g.devices.retain(|_, d| valid_ifaces.contains(&d.iface_index));
            for d in g.devices.values_mut() {
                let is_scannable = iface_info
                    .get(&d.iface_index)
                    .is_some_and(|(_, _, s)| *s);
                if !is_scannable {
                    if arp_ips.contains(&d.ip) {
                        d.online = true;
                        d.last_seen_unix = now;
                    } else {
                        d.online = false;
                        d.last_rtt_ms = None;
                    }
                }
            }
            cap_lan_state(&mut g);
        }

        // Determine effective interface filter (None => auto: prefer ICS/NAT if present, else all).
        let effective_filter = iface_filter.filter(|idx| raw_ifaces.iter().any(|i| i.if_index == *idx));

        // 2. Collect devices to probe on this refresh: ONLY scannable (/24-/30) interfaces.
        // Large /16 campus subnets remain strictly passive ARP-only (zero active packets).
        // Prioritize ICS/NAT downstream targets before capping at 128 probes per refresh.
        let targets: Vec<(Ipv4Addr, Option<Ipv4Addr>)> = {
            let g = self.state.lock().unwrap();
            let mut candidates: Vec<(u8, bool, Ipv4Addr, Option<Ipv4Addr>)> = g
                .devices
                .values()
                .filter_map(|d| {
                    if let Some(f) = effective_filter {
                        if d.iface_index != f {
                            return None;
                        }
                    }
                    let (ifc, role, scannable) = iface_info.get(&d.iface_index)?;
                    if !*scannable {
                        return None;
                    }
                    let role_pri = match role {
                        LanIfaceRole::Ics => 0u8,
                        LanIfaceRole::Nat => 1u8,
                        LanIfaceRole::Lan => 2u8,
                        LanIfaceRole::Uplink => 3u8,
                        LanIfaceRole::Large => 4u8,
                    };
                    Some((role_pri, !d.online, d.ip, Some(ifc.ipv4)))
                })
                .collect();
            candidates.sort_by_key(|&(role_pri, offline, ip, _)| (role_pri, offline, u32::from(ip)));
            candidates.truncate(128);
            candidates
                .into_iter()
                .map(|(_, _, ip, src)| (ip, src))
                .collect()
        };

        // 3. Concurrently probe RTT (and fallback ARP liveness for devices that block ICMP).
        let probe_results = self.probe_targets_parallel(&targets, PING_TIMEOUT, MAX_PING_WORKERS);

        // 4. Update device stats & trigger lazy hostname resolution.
        let mut to_resolve: Vec<Ipv4Addr> = Vec::new();
        {
            let mut g = self.state.lock().unwrap();
            for (ip, rtt, arp_mac) in probe_results {
                if let Some(d) = g.devices.get_mut(&ip) {
                    let arp_ok = arp_mac.is_some();
                    if let Some(m) = arp_mac {
                        if !m.is_empty() {
                            d.mac = m;
                        }
                        d.arp_state = "reachable".to_string();
                    }
                    d.probes_sent = d.probes_sent.saturating_add(1);
                    // On scannable interfaces, when ping fails we already ran an active ARP probe;
                    // trust the live ARP probe result rather than stale OS ARP cache entries.
                    let alive = rtt.is_some() || arp_ok;
                    if alive {
                        d.online = true;
                        d.probes_ok = d.probes_ok.saturating_add(1);
                        d.last_seen_unix = now;
                        d.last_rtt_ms = rtt;
                    } else {
                        d.online = false;
                        d.last_rtt_ms = None;
                    }
                    if d.rtt_history.len() >= MAX_HISTORY_POINTS {
                        d.rtt_history.pop_front();
                    }
                    d.rtt_history.push_back(rtt);
                    if d.online && !g.hostnames.contains_key(&ip) && !g.resolving.contains(&ip) && to_resolve.len() < 8 {
                        g.resolving.insert(ip);
                        to_resolve.push(ip);
                    }
                }
            }
        }
        self.spawn_hostname_resolution(to_resolve);

        // 5. Poll configured Halcyon subordinate nodes in parallel.
        let nodes = self.poll_halcyon_nodes(&cfg.lan_nodes, now);

        // 6. Build snapshot.
        self.build_snapshot(
            campus_status,
            cfg,
            &classified,
            effective_filter,
            nodes,
            web_listen_active,
            web_password_set,
            now,
        )
    }

    /// Active subnet sweep on scannable `/24`–`/30` private LAN/ICS/NAT interfaces.
    pub fn scan_subnet(
        &self,
        campus_status: &EngineStatus,
        cfg: &Config,
        iface_index: Option<u32>,
        web_listen_active: Option<&str>,
        web_password_set: bool,
    ) -> Result<LanSnapshot, String> {
        {
            let g = self.state.lock().unwrap();
            if let Some(last) = g.last_scan_at {
                if last.elapsed() < SCAN_COOLDOWN {
                    return Err("扫描过于频繁，请 3 秒后再试".to_string());
                }
            }
        }
        if self
            .scanning
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err("正在扫描局域网，请稍候…".to_string());
        }
        struct ScanGuard<'a>(&'a AtomicBool);
        impl Drop for ScanGuard<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let _guard = ScanGuard(&self.scanning);

        let raw_ifaces = self.collect_filtered_ifaces();
        let campus_ip_opt = if campus_status.ip.is_empty() {
            None
        } else {
            Some(campus_status.ip.as_str())
        };
        let classified = classify_all_ifaces(&raw_ifaces, campus_ip_opt);

        let scan_ifaces: Vec<&RawLanIface> = if let Some(idx) = iface_index {
            match classified.iter().find(|(r, _, _)| r.if_index == idx) {
                Some((r, _, true)) => vec![r],
                Some((r, _, false)) => {
                    return Err(format!(
                        "网卡「{}」（{}/{}）属于大网段或非私有网段，为避免扫爆校园网已禁止全段扫描，仅支持 ARP 邻居观测",
                        r.name, r.ipv4, r.prefix_len
                    ));
                }
                None => return Err("未找到指定的局域网网卡".to_string()),
            }
        } else {
            // Auto-select: prefer scannable ICS/NAT interfaces first; fallback to scannable LAN/Uplink /24.
            let shared: Vec<&RawLanIface> = classified
                .iter()
                .filter(|(_, role, scannable)| *scannable && role.is_downstream_shared())
                .map(|(r, _, _)| r)
                .take(2)
                .collect();
            if !shared.is_empty() {
                shared
            } else {
                classified
                    .iter()
                    .filter(|(_, _, scannable)| *scannable)
                    .map(|(r, _, _)| r)
                    .take(2)
                    .collect()
            }
        };

        if scan_ifaces.is_empty() {
            return Err("当前没有可安全扫描的 /24 私有局域网或 ICS/NAT 共享网段（大网段默认仅读取本机 ARP 表）".to_string());
        }

        let mut sweep_jobs: Vec<(Ipv4Addr, u32, Ipv4Addr)> = Vec::new();
        for ifc in &scan_ifaces {
            for host in enumerate_subnet_hosts(ifc.ipv4, ifc.prefix_len) {
                sweep_jobs.push((host, ifc.if_index, ifc.ipv4));
            }
        }

        let now = now_unix_secs();
        let found = self.sweep_hosts_parallel(&sweep_jobs);
        {
            let mut g = self.state.lock().unwrap();
            g.last_scan_at = Some(Instant::now());
            g.last_scan_unix = Some(now);
            for (ip, if_idx, mac, rtt) in found {
                let norm_mac = format_mac_colon(&mac);
                let entry = g.devices.entry(ip).or_insert_with(|| TrackedDevice {
                    ip,
                    mac: norm_mac.clone(),
                    iface_index: if_idx,
                    arp_state: "reachable".to_string(),
                    online: true,
                    last_rtt_ms: rtt,
                    rtt_history: VecDeque::with_capacity(MAX_HISTORY_POINTS),
                    probes_sent: 0,
                    probes_ok: 0,
                    first_seen_unix: now,
                    last_seen_unix: now,
                });
                if !norm_mac.is_empty() {
                    entry.mac = norm_mac;
                }
                entry.iface_index = if_idx;
                entry.arp_state = "reachable".to_string();
                entry.online = true;
                entry.last_seen_unix = now;
                if let Some(ms) = rtt {
                    entry.last_rtt_ms = Some(ms);
                }
            }
            cap_lan_state(&mut g);
        }

        Ok(self.refresh(
            campus_status,
            cfg,
            iface_index,
            web_listen_active,
            web_password_set,
        ))
    }

    fn collect_filtered_ifaces(&self) -> Vec<RawLanIface> {
        self.platform
            .list_lan_ifaces()
            .into_iter()
            .filter(|i| {
                !i.ipv4.is_loopback()
                    && !i.ipv4.is_unspecified()
                    && !i.ipv4.is_link_local()
                    && !is_excluded_lan_adapter(&i.name, &i.description)
            })
            .collect()
    }

    fn probe_targets_parallel(
        &self,
        targets: &[(Ipv4Addr, Option<Ipv4Addr>)],
        timeout: Duration,
        max_workers: usize,
    ) -> Vec<(Ipv4Addr, Option<f64>, Option<String>)> {
        if targets.is_empty() {
            return Vec::new();
        }
        let workers = targets.len().clamp(1, max_workers);
        let queue = Arc::new(Mutex::new(targets.to_vec()));
        let results = Arc::new(Mutex::new(Vec::with_capacity(targets.len())));
        let mut handles = Vec::with_capacity(workers);

        for _ in 0..workers {
            let q = queue.clone();
            let res = results.clone();
            let plat = self.platform.clone();
            handles.push(thread::spawn(move || {
                loop {
                    let next = q.lock().unwrap().pop();
                    let Some((ip, src_ip)) = next else {
                        break;
                    };
                    let rtt = plat.ping_rtt_ms(ip, timeout);
                    let arp_mac = if rtt.is_none() {
                        plat.arp_probe(ip, src_ip)
                            .map(|m| format_mac_colon(&m))
                            .filter(|m| !m.is_empty())
                    } else {
                        None
                    };
                    res.lock().unwrap().push((ip, rtt, arp_mac));
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
        Arc::try_unwrap(results).unwrap().into_inner().unwrap()
    }

    fn sweep_hosts_parallel(
        &self,
        jobs: &[(Ipv4Addr, u32, Ipv4Addr)],
    ) -> Vec<(Ipv4Addr, u32, String, Option<f64>)> {
        if jobs.is_empty() {
            return Vec::new();
        }
        let workers = jobs.len().clamp(1, MAX_SCAN_WORKERS);
        let queue = Arc::new(Mutex::new(jobs.to_vec()));
        let found = Arc::new(Mutex::new(Vec::new()));
        let mut handles = Vec::with_capacity(workers);

        for _ in 0..workers {
            let q = queue.clone();
            let out = found.clone();
            let plat = self.platform.clone();
            handles.push(thread::spawn(move || {
                loop {
                    let next = q.lock().unwrap().pop();
                    let Some((ip, if_idx, src_ip)) = next else {
                        break;
                    };
                    let arp_mac = plat.arp_probe(ip, Some(src_ip));
                    if let Some(mac) = arp_mac {
                        let rtt = plat.ping_rtt_ms(ip, SCAN_PING_TIMEOUT);
                        out.lock().unwrap().push((ip, if_idx, mac, rtt));
                    } else if let Some(rtt) = plat.ping_rtt_ms(ip, SCAN_PING_TIMEOUT) {
                        out.lock()
                            .unwrap()
                            .push((ip, if_idx, String::new(), Some(rtt)));
                    }
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
        Arc::try_unwrap(found).unwrap().into_inner().unwrap()
    }

    fn spawn_hostname_resolution(&self, ips: Vec<Ipv4Addr>) {
        if ips.is_empty() {
            return;
        }
        let workers = ips.len().min(MAX_HOSTNAME_WORKERS);
        let queue = Arc::new(Mutex::new(ips));
        for _ in 0..workers {
            let q = queue.clone();
            let plat = self.platform.clone();
            let state = self.state.clone();
            let _ = thread::Builder::new()
                .name("lan-rdns".into())
                .spawn(move || loop {
                    let next = q.lock().unwrap().pop();
                    let Some(ip) = next else {
                        break;
                    };
                    let resolved = plat.resolve_hostname(ip).unwrap_or_default();
                    let mut g = state.lock().unwrap();
                    g.resolving.remove(&ip);
                    g.hostnames.insert(ip, resolved);
                    cap_hostnames(&mut g);
                });
        }
    }

    fn poll_halcyon_nodes(&self, nodes: &[LanNodeConfig], now: i64) -> Vec<HalcyonNodeStatus> {
        if nodes.is_empty() {
            return Vec::new();
        }
        let workers = nodes.len().clamp(1, MAX_NODE_WORKERS);
        let indexed: Vec<(usize, LanNodeConfig)> = nodes.iter().cloned().enumerate().collect();
        let queue = Arc::new(Mutex::new(indexed));
        let results = Arc::new(Mutex::new(Vec::with_capacity(nodes.len())));
        let mut handles = Vec::with_capacity(workers);

        for _ in 0..workers {
            let q = queue.clone();
            let out = results.clone();
            let client = self.peer_client.clone();
            handles.push(thread::spawn(move || loop {
                let next = q.lock().unwrap().pop();
                let Some((idx, node)) = next else {
                    break;
                };
                let host_ip = extract_url_host_ip(&node.url);
                let status = if !node.enabled {
                    HalcyonNodeStatus {
                        id: node.id,
                        name: node.name,
                        url: node.url,
                        host_ip,
                        enabled: false,
                        has_password: !node.password.is_empty(),
                        reachable: false,
                        error: "已停用".to_string(),
                        last_sync_unix: None,
                        telemetry: None,
                    }
                } else {
                    match client.fetch_node_telemetry(&node.url, &node.password) {
                        Ok(t) => HalcyonNodeStatus {
                            id: node.id,
                            name: node.name,
                            url: node.url,
                            host_ip,
                            enabled: true,
                            has_password: !node.password.is_empty(),
                            reachable: true,
                            error: String::new(),
                            last_sync_unix: Some(now),
                            telemetry: Some(t),
                        },
                        Err(e) => HalcyonNodeStatus {
                            id: node.id,
                            name: node.name,
                            url: node.url,
                            host_ip,
                            enabled: true,
                            has_password: !node.password.is_empty(),
                            reachable: false,
                            error: e,
                            last_sync_unix: Some(now),
                            telemetry: None,
                        },
                    }
                };
                out.lock().unwrap().push((idx, status));
            }));
        }
        for h in handles {
            let _ = h.join();
        }
        let mut items = Arc::try_unwrap(results).unwrap().into_inner().unwrap();
        items.sort_by_key(|(idx, _)| *idx);
        items.into_iter().map(|(_, s)| s).collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn build_snapshot(
        &self,
        campus_status: &EngineStatus,
        cfg: &Config,
        classified: &[(RawLanIface, LanIfaceRole, bool)],
        selected_iface: Option<u32>,
        nodes: Vec<HalcyonNodeStatus>,
        web_listen_active: Option<&str>,
        web_password_set: bool,
        now: i64,
    ) -> LanSnapshot {
        let g = self.state.lock().unwrap();
        let mut count_by_iface: HashMap<u32, usize> = HashMap::new();
        for d in g.devices.values() {
            *count_by_iface.entry(d.iface_index).or_insert(0) += 1;
        }

        let mut iface_views: Vec<LanIfaceView> = classified
            .iter()
            .map(|(raw, role, scannable)| {
                let (net, _) = subnet_network_and_broadcast(raw.ipv4, raw.prefix_len);
                LanIfaceView {
                    if_index: raw.if_index,
                    name: raw.name.clone(),
                    description: raw.description.clone(),
                    ipv4: raw.ipv4.to_string(),
                    prefix_len: raw.prefix_len,
                    cidr: format!("{net}/{}", raw.prefix_len),
                    mac: format_mac_colon(&raw.mac),
                    gateway: raw.gateway.clone(),
                    role: role.key().to_string(),
                    role_label: role.label().to_string(),
                    scannable: *scannable,
                    device_count: count_by_iface.get(&raw.if_index).copied().unwrap_or(0),
                }
            })
            .collect();
        // Sort interfaces: ICS -> NAT -> LAN -> Uplink -> Large
        iface_views.sort_by_key(|i| match i.role.as_str() {
            "ics" => 0,
            "nat" => 1,
            "lan" => 2,
            "uplink" => 3,
            _ => 4,
        });

        let iface_meta: HashMap<u32, (&RawLanIface, LanIfaceRole)> = classified
            .iter()
            .map(|(r, role, _)| (r.if_index, (r, *role)))
            .collect();

        let mut devices: Vec<LanDeviceView> = g
            .devices
            .values()
            .filter(|d| selected_iface.is_none_or(|f| d.iface_index == f))
            .map(|d| {
                let (ifc_name, ifc_role, ifc_role_label, is_gw) = iface_meta
                    .get(&d.iface_index)
                    .map(|(r, role)| {
                        (
                            r.name.clone(),
                            role.key().to_string(),
                            role.label().to_string(),
                            !r.gateway.is_empty() && r.gateway == d.ip.to_string(),
                        )
                    })
                    .unwrap_or_else(|| (String::new(), "lan".into(), "局域网".into(), false));

                let ip_str = d.ip.to_string();
                let alias = cfg
                    .lan_aliases
                    .get(&d.mac)
                    .or_else(|| cfg.lan_aliases.get(&ip_str))
                    .cloned()
                    .unwrap_or_default();
                let hostname = g
                    .hostnames
                    .get(&d.ip)
                    .map(|h| clean_lan_hostname(h))
                    .unwrap_or_default();
                let vendor = oui_vendor(&d.mac).to_string();

                let rtt_samples: Vec<f64> = d.rtt_history.iter().copied().flatten().collect();
                let avg_rtt_ms = if rtt_samples.is_empty() {
                    None
                } else {
                    Some(round1(
                        rtt_samples.iter().sum::<f64>() / rtt_samples.len() as f64,
                    ))
                };
                let loss_pct = if d.probes_sent == 0 {
                    0.0
                } else {
                    let lost = d.probes_sent.saturating_sub(d.probes_ok);
                    round1((lost as f64) * 100.0 / (d.probes_sent as f64))
                };

                // Match configured Halcyon node by host_ip OR telemetry IP/MAC.
                let matched_node = nodes.iter().find(|n| {
                    n.host_ip == ip_str
                        || n.telemetry.as_ref().is_some_and(|t| {
                            t.ip == ip_str
                                || (!d.mac.is_empty()
                                    && !t.mac.is_empty()
                                    && format_mac_colon(&t.mac) == d.mac)
                        })
                });

                LanDeviceView {
                    ip: ip_str,
                    mac: d.mac.clone(),
                    vendor,
                    hostname,
                    alias,
                    iface_index: d.iface_index,
                    iface_name: ifc_name,
                    iface_role: ifc_role,
                    iface_role_label: ifc_role_label,
                    online: d.online || matched_node.is_some_and(|n| n.reachable),
                    rtt_ms: d.last_rtt_ms.map(round1),
                    avg_rtt_ms,
                    loss_pct,
                    probes_sent: d.probes_sent,
                    probes_ok: d.probes_ok,
                    rtt_history: d.rtt_history.iter().map(|v| v.map(round1)).collect(),
                    first_seen_unix: d.first_seen_unix,
                    last_seen_unix: d.last_seen_unix,
                    arp_state: d.arp_state.clone(),
                    is_gateway: is_gw,
                    halcyon_node: matched_node.cloned(),
                }
            })
            .collect();

        // Sort devices: Halcyon nodes first, then online, then ICS/NAT shared, then IP order.
        devices.sort_by(|a, b| {
            let rank = |d: &LanDeviceView| -> (u8, u8, u8, u32) {
                let node_pri = if d.halcyon_node.is_some() { 0 } else { 1 };
                let online_pri = if d.online { 0 } else { 1 };
                let role_pri = match d.iface_role.as_str() {
                    "ics" => 0,
                    "nat" => 1,
                    "lan" => 2,
                    _ => 3,
                };
                let ip_u32 = d.ip.parse::<Ipv4Addr>().map(u32::from).unwrap_or(u32::MAX);
                (online_pri, node_pri, role_pri, ip_u32)
            };
            rank(a).cmp(&rank(b))
        });

        let online_devices = devices.iter().filter(|d| d.online).count();
        let shared_devices = devices
            .iter()
            .filter(|d| d.online && (d.iface_role == "ics" || d.iface_role == "nat"))
            .count();
        let rtts: Vec<f64> = devices
            .iter()
            .filter(|d| d.online)
            .filter_map(|d| d.rtt_ms)
            .collect();
        let avg_rtt_ms = if rtts.is_empty() {
            None
        } else {
            Some(round1(rtts.iter().sum::<f64>() / rtts.len() as f64))
        };
        let halcyon_nodes_online = nodes.iter().filter(|n| n.reachable).count();

        LanSnapshot {
            generated_unix: now,
            scanning: self.scanning.load(Ordering::SeqCst),
            last_scan_unix: g.last_scan_unix,
            host_name: self.platform.local_hostname(),
            campus_online: campus_status.state == "online",
            campus_state: campus_status.state.clone(),
            campus_state_text: campus_status.state_text.clone(),
            campus_ip: campus_status.ip.clone(),
            web_listen_active: web_listen_active.unwrap_or("").to_string(),
            web_password_set,
            follow_master: cfg.lan_follow_master,
            follow_master_url: cfg.lan_master_url.clone(),
            ifaces: iface_views,
            selected_iface,
            summary: LanSummary {
                total_devices: devices.len(),
                online_devices,
                shared_devices,
                halcyon_nodes_online,
                halcyon_nodes_total: nodes.len(),
                avg_rtt_ms,
            },
            devices,
            nodes,
        }
    }
}

fn cap_lan_state(g: &mut LanState) {
    if g.devices.len() > MAX_TRACKED_DEVICES {
        let excess = g.devices.len() - MAX_TRACKED_DEVICES;
        let mut candidates: Vec<(bool, i64, Ipv4Addr)> = g
            .devices
            .values()
            .map(|d| (d.online, d.last_seen_unix, d.ip))
            .collect();
        // Evict offline entries first (false < true), then oldest last_seen_unix.
        candidates.sort_by_key(|&(online, last_seen, ip)| (online, last_seen, u32::from(ip)));
        for (_, _, ip) in candidates.into_iter().take(excess) {
            g.devices.remove(&ip);
        }
    }
    cap_hostnames(g);
}

fn cap_hostnames(g: &mut LanState) {
    if g.hostnames.len() > MAX_CACHED_HOSTNAMES {
        let active: HashSet<Ipv4Addr> = g.devices.keys().copied().collect();
        g.hostnames.retain(|ip, _| active.contains(ip));
        if g.hostnames.len() > MAX_CACHED_HOSTNAMES {
            let excess = g.hostnames.len() - MAX_CACHED_HOSTNAMES;
            let mut extras: Vec<(bool, i64, Ipv4Addr)> = g
                .hostnames
                .keys()
                .map(|&ip| {
                    let (online, last_seen) = g
                        .devices
                        .get(&ip)
                        .map(|d| (d.online, d.last_seen_unix))
                        .unwrap_or((false, 0));
                    (online, last_seen, ip)
                })
                .collect();
            extras.sort_by_key(|&(online, last_seen, ip)| (online, last_seen, u32::from(ip)));
            for (_, _, ip) in extras.into_iter().take(excess) {
                g.hostnames.remove(&ip);
            }
        }
    }
}

fn classify_all_ifaces(
    raw_ifaces: &[RawLanIface],
    campus_ip: Option<&str>,
) -> Vec<(RawLanIface, LanIfaceRole, bool)> {
    raw_ifaces
        .iter()
        .map(|r| {
            let (role, scannable) = classify_iface_role(r, campus_ip);
            (r.clone(), role, scannable)
        })
        .collect()
}

fn match_iface_for_neighbor<'a>(
    ifaces: &'a [RawLanIface],
    row: &ArpNeighbor,
) -> Option<&'a RawLanIface> {
    if row.if_index != 0 {
        if let Some(ifc) = ifaces.iter().find(|i| i.if_index == row.if_index) {
            return Some(ifc);
        }
    }
    ifaces
        .iter()
        .find(|i| ip_in_subnet(row.ip, i.ipv4, i.prefix_len))
}

fn is_usable_neighbor_ip(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !ip.is_link_local()
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn clean_lan_hostname(raw: &str) -> String {
    let s = raw.trim().trim_end_matches('.');
    let lower = s.to_ascii_lowercase();
    for suffix in [".mshome.net", ".local", ".lan"] {
        if lower.ends_with(suffix) && s.len() > suffix.len() {
            return s[..s.len() - suffix.len()].to_string();
        }
    }
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    struct MockLanPlatform {
        ifaces: Vec<RawLanIface>,
        arp: Vec<ArpNeighbor>,
        pings: HashMap<Ipv4Addr, f64>,
        arp_probes: HashMap<Ipv4Addr, String>,
        hosts: HashMap<Ipv4Addr, String>,
    }

    impl LanPlatform for MockLanPlatform {
        fn list_lan_ifaces(&self) -> Vec<RawLanIface> {
            self.ifaces.clone()
        }
        fn read_arp_table(&self) -> Vec<ArpNeighbor> {
            self.arp.clone()
        }
        fn arp_probe(&self, ip: Ipv4Addr, _src_ip: Option<Ipv4Addr>) -> Option<String> {
            self.arp_probes.get(&ip).cloned()
        }
        fn ping_rtt_ms(&self, ip: Ipv4Addr, _timeout: Duration) -> Option<f64> {
            self.pings.get(&ip).copied()
        }
        fn resolve_hostname(&self, ip: Ipv4Addr) -> Option<String> {
            self.hosts.get(&ip).cloned()
        }
        fn local_hostname(&self) -> String {
            "MASTER-PC".to_string()
        }
    }

    fn dummy_status() -> EngineStatus {
        EngineStatus {
            state: "online".into(),
            state_text: "在线".into(),
            account: "main".into(),
            account_full: "main".into(),
            account_text: "main".into(),
            ip: "10.20.30.40".into(),
            portal: "10.0.0.1".into(),
            protocol: "eportal".into(),
            interval: 60,
            cooldown_sec: 0,
            last_check_unix: Some(1_700_000_000),
            last_attempts: Vec::new(),
            accounts: 1,
            paused: false,
            active_profile_id: String::new(),
            active_profile_name: String::new(),
            profile_silent: false,
            profile_reason: String::new(),
            quiet_active: false,
            quiet_resume_unix: None,
            quiet_reason: String::new(),
            follow_master: false,
            follow_master_url: String::new(),
            follow_master_state: String::new(),
            follow_master_text: String::new(),
            follow_master_host: String::new(),
            follow_local_online: None,
        }
    }

    #[test]
    fn classify_ics_nat_and_campus_large_subnets() {
        let ics = RawLanIface {
            if_index: 10,
            name: "本地连接* 11".into(),
            description: "Microsoft Wi-Fi Direct Virtual Adapter".into(),
            ipv4: Ipv4Addr::new(192, 168, 137, 1),
            prefix_len: 24,
            mac: "001122334455".into(),
            gateway: String::new(),
        };
        assert_eq!(classify_iface_role(&ics, Some("10.20.30.40")), (LanIfaceRole::Ics, true));

        let nat = RawLanIface {
            if_index: 12,
            name: "vEthernet (HalcyonNAT)".into(),
            description: "Hyper-V Virtual Ethernet Adapter".into(),
            ipv4: Ipv4Addr::new(172, 20, 10, 1),
            prefix_len: 24,
            mac: "00155d010203".into(),
            gateway: String::new(),
        };
        assert!(!is_excluded_lan_adapter(&nat.name, &nat.description));
        assert_eq!(classify_iface_role(&nat, Some("10.20.30.40")), (LanIfaceRole::Nat, true));

        // Large /16 campus subnet must NOT be scannable.
        let campus_big = RawLanIface {
            if_index: 3,
            name: "WLAN".into(),
            description: "Intel Wi-Fi 6E".into(),
            ipv4: Ipv4Addr::new(10, 20, 30, 40),
            prefix_len: 16,
            mac: "a4c494010203".into(),
            gateway: "10.20.0.1".into(),
        };
        assert_eq!(
            classify_iface_role(&campus_big, Some("10.20.30.40")),
            (LanIfaceRole::Uplink, false)
        );

        // VPN and VM/container NAT adapters must be excluded even when carrying "NAT" / "vEthernet".
        assert!(is_excluded_lan_adapter("Meta", "Clash Meta Tunnel"));
        assert!(is_excluded_lan_adapter("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter"));
        assert!(is_excluded_lan_adapter("VMware Network Adapter VMnet8", "VMware Virtual Ethernet Adapter (NAT)"));
        assert!(is_excluded_lan_adapter("VirtualBox Host-Only Network", "VirtualBox NAT Adapter"));
        assert!(is_excluded_lan_adapter("vEthernet (DockerNAT)", "Hyper-V Virtual Ethernet Adapter"));
        assert!(is_excluded_lan_adapter("veth9a3f12b", "Linux container veth"));

        // Adapters containing "native" / "alternate" must NOT be misclassified as NAT.
        let native_nic = RawLanIface {
            if_index: 20,
            name: "Ethernet".into(),
            description: "Intel Native Gigabit Network Connection".into(),
            ipv4: Ipv4Addr::new(192, 168, 50, 10),
            prefix_len: 24,
            mac: "a4c494112233".into(),
            gateway: "192.168.50.1".into(),
        };
        assert!(!is_excluded_lan_adapter(&native_nic.name, &native_nic.description));
        assert_eq!(
            classify_iface_role(&native_nic, Some("10.20.30.40")),
            (LanIfaceRole::Lan, true)
        );
    }

    #[test]
    fn ssrf_guard_allows_private_lan_and_rejects_public_or_domains() {
        assert_eq!(
            validate_lan_url("192.168.137.1:17921").unwrap(),
            "http://192.168.137.1:17921"
        );
        assert_eq!(
            validate_lan_url("192.168.137.1").unwrap(),
            "http://192.168.137.1:17921"
        );
        assert_eq!(
            validate_lan_url("HTTP://192.168.137.1").unwrap(),
            "http://192.168.137.1:17921"
        );
        assert_eq!(
            validate_lan_url("HTTPS://10.0.0.5:8443/").unwrap(),
            "https://10.0.0.5:8443"
        );
        assert_eq!(
            validate_lan_url("http://10.0.0.5:8080/").unwrap(),
            "http://10.0.0.5:8080"
        );
        assert_eq!(
            validate_lan_url("http://127.0.0.1:17921").unwrap(),
            "http://127.0.0.1:17921"
        );
        assert_eq!(
            validate_lan_url("http://[fd00::1]").unwrap(),
            "http://[fd00::1]:17921"
        );
        assert!(validate_lan_url("http://169.254.169.254:80").is_err());
        assert!(validate_lan_url("http://169.254.169.254").is_err());
        assert!(validate_lan_url("http://[fe80::1]:17921").is_err());
        assert!(validate_lan_url("http://192.168.137.1:0").is_err());
        assert!(validate_lan_url("http://8.8.8.8:17921").is_err());
        assert!(validate_lan_url("http://example.com:17921").is_err());
        assert!(validate_lan_url("http://user:pass@192.168.1.2:17921").is_err());
        assert!(validate_lan_url("ftp://192.168.1.2:21").is_err());
    }

    #[test]
    fn oui_vendor_recognizes_known_and_random_macs() {
        assert_eq!(oui_vendor("b8:27:eb:11:22:33"), "Raspberry Pi");
        assert_eq!(oui_vendor("00-15-5d-aa-bb-cc"), "Microsoft Hyper-V");
        // Locally administered bit set (0x02): random mobile MAC.
        assert_eq!(oui_vendor("da:a1:19:22:33:44"), "随机 MAC（移动设备）");
    }

    #[test]
    fn lan_monitor_refresh_and_scan_tracks_devices_aliases_and_rtt() {
        let plat = Arc::new(MockLanPlatform {
            ifaces: vec![RawLanIface {
                if_index: 10,
                name: "ICS 共享".into(),
                description: "Microsoft Wi-Fi Direct Virtual Adapter".into(),
                ipv4: Ipv4Addr::new(192, 168, 137, 1),
                prefix_len: 29, // tiny subnet for fast unit test
                mac: "001122334455".into(),
                gateway: String::new(),
            }],
            arp: vec![ArpNeighbor {
                ip: Ipv4Addr::new(192, 168, 137, 2),
                mac: "28:6c:07:11:22:33".into(),
                if_index: 10,
                state: "reachable".into(),
            }],
            pings: {
                let mut m = HashMap::new();
                m.insert(Ipv4Addr::new(192, 168, 137, 2), 1.8);
                m
            },
            arp_probes: {
                let mut m = HashMap::new();
                m.insert(Ipv4Addr::new(192, 168, 137, 3), "b8:27:eb:aa:bb:cc".into());
                m
            },
            hosts: HashMap::new(),
        });

        let mon = LanMonitor::new(plat, Arc::new(PeerHttpClient::new()));
        let mut cfg = Config::default();
        cfg.lan_aliases
            .insert("28:6c:07:11:22:33".into(), "室友手机".into());

        let snap = mon.refresh(&dummy_status(), &cfg, None, Some("0.0.0.0:17921"), true);
        assert_eq!(snap.ifaces.len(), 1);
        assert_eq!(snap.ifaces[0].role, "ics");
        assert_eq!(snap.devices.len(), 1);
        assert_eq!(snap.devices[0].alias, "室友手机");
        assert_eq!(snap.devices[0].vendor, "小米");
        assert_eq!(snap.devices[0].rtt_ms, Some(1.8));
        assert!(snap.devices[0].online);

        let scan_snap = mon
            .scan_subnet(&dummy_status(), &cfg, Some(10), Some("0.0.0.0:17921"), true)
            .unwrap();
        assert_eq!(scan_snap.devices.len(), 2);
        let pi = scan_snap
            .devices
            .iter()
            .find(|d| d.ip == "192.168.137.3")
            .unwrap();
        assert_eq!(pi.vendor, "Raspberry Pi");
        assert!(pi.online);
    }

    #[test]
    fn lan_monitor_skips_active_probes_on_large_subnet_and_detects_offline() {
        struct CountingPlatform {
            ifaces: Vec<RawLanIface>,
            arp: Vec<ArpNeighbor>,
            probed: Mutex<Vec<Ipv4Addr>>,
        }
        impl LanPlatform for CountingPlatform {
            fn list_lan_ifaces(&self) -> Vec<RawLanIface> {
                self.ifaces.clone()
            }
            fn read_arp_table(&self) -> Vec<ArpNeighbor> {
                self.arp.clone()
            }
            fn ping_rtt_ms(&self, ip: Ipv4Addr, _timeout: Duration) -> Option<f64> {
                self.probed.lock().unwrap().push(ip);
                None
            }
            fn arp_probe(&self, ip: Ipv4Addr, _src_ip: Option<Ipv4Addr>) -> Option<String> {
                self.probed.lock().unwrap().push(ip);
                None
            }
        }

        let plat = Arc::new(CountingPlatform {
            ifaces: vec![
                RawLanIface {
                    if_index: 3,
                    name: "WLAN".into(),
                    description: "Intel Wi-Fi".into(),
                    ipv4: Ipv4Addr::new(10, 20, 30, 40),
                    prefix_len: 16,
                    mac: "a4c494010203".into(),
                    gateway: "10.20.0.1".into(),
                },
                RawLanIface {
                    if_index: 10,
                    name: "ICS".into(),
                    description: "Microsoft Wi-Fi Direct Virtual Adapter".into(),
                    ipv4: Ipv4Addr::new(192, 168, 137, 1),
                    prefix_len: 24,
                    mac: "001122334455".into(),
                    gateway: String::new(),
                },
            ],
            arp: vec![
                ArpNeighbor {
                    ip: Ipv4Addr::new(10, 20, 0, 1),
                    mac: "aa:bb:cc:dd:ee:01".into(),
                    if_index: 3,
                    state: "reachable".into(),
                },
                ArpNeighbor {
                    ip: Ipv4Addr::new(192, 168, 137, 50),
                    mac: "28:6c:07:11:22:33".into(),
                    if_index: 10,
                    state: "reachable".into(),
                },
            ],
            probed: Mutex::new(Vec::new()),
        });

        let mon = LanMonitor::new(plat.clone(), Arc::new(PeerHttpClient::new()));
        let snap = mon.refresh(&dummy_status(), &Config::default(), None, None, false);

        let probed = plat.probed.lock().unwrap();
        // Large /16 campus neighbor MUST NOT receive any active probe.
        assert!(!probed.contains(&Ipv4Addr::new(10, 20, 0, 1)));
        // Scannable ICS device WAS actively probed and marked offline when ping + arp_probe failed.
        assert!(probed.contains(&Ipv4Addr::new(192, 168, 137, 50)));

        let ics_dev = snap
            .devices
            .iter()
            .find(|d| d.ip == "192.168.137.50")
            .unwrap();
        assert!(!ics_dev.online, "stale OS ARP cache must not keep dead ICS device online");

        let campus_gw = snap
            .devices
            .iter()
            .find(|d| d.ip == "10.20.0.1")
            .unwrap();
        assert_eq!(campus_gw.probes_sent, 0);
        assert!(campus_gw.online);
    }

    #[test]
    fn peer_client_authenticates_and_caches_session_cookie() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut raw = Vec::new();
                let mut tmp = [0u8; 1024];
                let header_end = loop {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let n = stream.read(&mut tmp).unwrap();
                    assert!(n > 0, "unexpected EOF before end of HTTP headers");
                    raw.extend_from_slice(&tmp[..n]);
                };
                let header_text = String::from_utf8_lossy(&raw[..header_end]);
                let content_len: usize = header_text
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            v.trim().parse::<usize>().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                let total_expected = header_end + content_len;
                while raw.len() < total_expected {
                    let n = stream.read(&mut tmp).unwrap();
                    assert!(n > 0, "unexpected EOF before full HTTP body");
                    raw.extend_from_slice(&tmp[..n]);
                }
                let req = String::from_utf8_lossy(&raw);
                let req_lc = req.to_ascii_lowercase();
                assert!(req_lc.contains("x-requested-with: halcyon-web"));
                if req.starts_with("POST /api/auth/login") {
                    let body = r#"{"ok":true,"ttl_secs":3600}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nSet-Cookie: {SESSION_COOKIE_NAME}=test-sid-123; HttpOnly; Path=/\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                } else if req.starts_with("GET /api/node/master-status")
                    && req.contains(&format!("{SESSION_COOKIE_NAME}=test-sid-123"))
                {
                    let body = r#"{"ok":true,"version":"3.3.1","hostname":"HOST-A","os":"windows","arch":"x86_64","state":"online","state_text":"在线","online":true,"portal":"10.0.0.1","protocol":"eportal","last_check_unix":1700000000,"follow_master":false}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
            }
        });

        let client = PeerHttpClient::new();
        let url = format!("http://127.0.0.1:{}", addr.port());
        let st = client.fetch_master_status(&url, "secret123").unwrap();
        assert!(st.online);
        assert_eq!(st.hostname, "HOST-A");
        assert_eq!(st.state, "online");
        let _ = handle.join();
    }

    #[test]
    fn peer_client_authenticates_end_to_end_via_real_web_server() {
        use crate::ipc::{EventBus, HttpRequest, HttpResponse, RequestHandler, WebServer};
        use crate::webauth::{hash_password_with_iterations, WebAuthManager, PBKDF2_MIN_ITERATIONS};

        struct MasterMockHandler;
        impl RequestHandler for MasterMockHandler {
            fn handle(&self, req: &HttpRequest) -> HttpResponse {
                if req.method == "GET" && req.path == "/api/node/master-status" {
                    return HttpResponse::ok_json(&MasterStatusPayload {
                        ok: true,
                        version: "3.3.1".into(),
                        hostname: "MASTER-REAL".into(),
                        os: "linux".into(),
                        arch: "x86_64".into(),
                        state: "online".into(),
                        state_text: "在线".into(),
                        online: true,
                        portal: "10.0.0.1".into(),
                        protocol: "eportal".into(),
                        last_check_unix: Some(1_700_000_000),
                        follow_master: false,
                    });
                }
                HttpResponse::err_json(404, "not found")
            }
        }

        let pw = "secret1234";
        let hash = hash_password_with_iterations(pw, PBKDF2_MIN_ITERATIONS).unwrap();
        let auth = Arc::new(WebAuthManager::new(hash, 24));
        let bus = Arc::new(EventBus::new());
        let ws = WebServer::start(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(MasterMockHandler),
            bus,
            auth,
            "3.3.1".into(),
        )
        .unwrap();

        let client = PeerHttpClient::new();
        let url = format!("http://127.0.0.1:{}", ws.addr().port());

        // First call: logs in via POST /api/auth/login (passing check_web_csrf) and fetches status.
        let st1 = client.fetch_master_status(&url, pw).unwrap();
        assert!(st1.online);
        assert_eq!(st1.hostname, "MASTER-REAL");
        assert_eq!(st1.state, "online");

        // Second call: reuses cached session cookie without re-logging in.
        let st2 = client.fetch_master_status(&url, pw).unwrap();
        assert_eq!(st2.hostname, "MASTER-REAL");

        // Wrong password must fail with 401 error message.
        assert!(client.fetch_master_status(&url, "wrong-password").is_err());

        ws.stop();
    }
}
