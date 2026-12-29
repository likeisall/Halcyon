use std::collections::HashSet;
use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use halcyon_core::netaddr::NetInfoProvider;
use halcyon_core::traffic::{is_virtual_adapter, CounterReader, CounterSample};

pub fn chmod_600(path: &Path) {
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

pub fn open_url(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if !(halcyon_core::util::starts_with_ascii_ci(trimmed, "http://")
        || halcyon_core::util::starts_with_ascii_ci(trimmed, "https://"))
    {
        return Err("仅允许打开 http:// 或 https:// 链接".to_string());
    }
    let cmd = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
    let mut c = Command::new(cmd);
    if !cfg!(target_os = "macos") {
        c.arg("--");
    }
    c.arg(trimmed).spawn().map_err(|e| e.to_string())?;
    Ok(())
}

pub struct LinuxCounterReader;

impl CounterReader for LinuxCounterReader {
    fn read(&self, _preferred_ip: Option<&str>) -> Option<CounterSample> {
        let txt = fs::read_to_string("/proc/net/dev").ok()?;
        let mut best: Option<CounterSample> = None;
        let mut best_total = 0u64;
        for line in txt.lines().skip(2) {
            let Some((iface, rest)) = line.split_once(':') else { continue };
            let name = iface.trim();
            if name == "lo" || is_virtual_adapter(name, "") {
                continue;
            }
            let nums: Vec<&str> = rest.split_whitespace().collect();
            if nums.len() < 9 {
                continue;
            }
            let rx = nums[0].parse::<u64>().unwrap_or(0);
            let tx = nums[8].parse::<u64>().unwrap_or(0);
            let tot = rx.saturating_add(tx);
            if best.is_none() || tot > best_total {
                best_total = tot;
                best = Some(CounterSample {
                    id: name.to_string(),
                    name: name.to_string(),
                    rx_bytes: rx,
                    tx_bytes: tx,
                });
            }
        }
        best
    }
}

pub struct UnixNetInfo;

impl NetInfoProvider for UnixNetInfo {
    fn default_gateways(&self) -> Vec<String> {
        let Ok(txt) = fs::read_to_string("/proc/net/route") else {
            return Vec::new();
        };
        parse_proc_net_route_gateways(&txt)
    }

    fn dns_suffixes(&self) -> Vec<String> {
        let Ok(txt) = fs::read_to_string("/etc/resolv.conf") else {
            return Vec::new();
        };
        parse_resolv_conf_suffixes(&txt)
    }
}

fn parse_proc_net_route_gateways(content: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let iface = cols[0];
        if iface == "lo" || is_virtual_adapter(iface, "") {
            continue;
        }
        if cols[1] != "00000000" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(cols[3], 16) else {
            continue;
        };
        // RTF_UP (0x1) | RTF_GATEWAY (0x2)
        if (flags & 0x3) != 0x3 {
            continue;
        }
        let Ok(raw_gw) = u32::from_str_radix(cols[2], 16) else {
            continue;
        };
        if raw_gw == 0 {
            continue;
        }
        let b = raw_gw.to_ne_bytes();
        let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string();
        if seen.insert(ip.clone()) {
            out.push(ip);
        }
    }
    out
}

fn parse_resolv_conf_suffixes(content: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in content.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        let mut parts = clean.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        if key != "search" && key != "domain" {
            continue;
        }
        for tok in parts {
            let t = tok.trim().trim_matches('.');
            if t.contains('.') && seen.insert(t.to_ascii_lowercase()) {
                out.push(t.to_string());
            }
        }
    }
    out
}
