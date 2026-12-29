use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;

use regex_lite::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::config::{
    sanitize_host, Config, PROTO_ACSETTING, PROTO_CUSTOM, PROTO_DRCOM, PROTO_EPORTAL,
    PROTO_EPORTAL_LEGACY, PROTO_RUIJIE, PROTO_SRUN,
};
use crate::netaddr::NetInfoProvider;
use crate::portal::PortalConfigInfo;
use crate::presets;
use crate::probe::Prober;
use crate::util::{
    build_http_agent, decode_with_charset, extract_charset, loose_i32, loose_string, normalize_mac,
    read_limited_bytes, unwrap_jsonp,
};

const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_SCRAPED_SELF_SERVICE: usize = 15;
const DEFAULT_CAPTIVE_PROBES: &[&str] = &[
    "http://connect.rom.miui.com/generate_204",
    "http://www.msftconnecttest.com/connecttest.txt",
    "http://1.1.1.1/",
    "http://www.baidu.com",
];
const EXTERN_JS_FILES: &[&str] = &["pc.js", "pc_1.js", "pc_3.js"];

#[derive(Debug, Clone, Default)]
pub struct DiscoveryOptions {
    pub portal_hint: String,
    pub existing_portal_host: String,
    pub existing_portal_port: u16,
    pub existing_portal_scheme: String,
    pub self_service_hint: String,
    pub existing_self_service_url: String,
    pub captive_probe_urls: Vec<String>,
    /// Allows loopback hosts (127.0.0.1 / localhost) for local mock-portal unit tests.
    pub allow_loopback: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiscoveryResult {
    pub portal_found: bool,
    pub portal_scheme: String,
    pub portal_host: String,
    pub portal_port: u16,
    pub insecure_tls: bool,
    pub protocol: String,
    pub http_method: String,
    pub account_prefix: String,
    pub js_version: String,
    pub wlan_user_ip: String,
    pub wlan_user_mac: String,
    pub wlan_ac_ip: String,
    pub wlan_ac_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ac_id: String,
    pub portal_config: Option<PortalConfigInfo>,
    pub matched_preset_id: String,
    pub matched_preset_name: String,
    /// Non-empty when an unsupported third-party vendor is detected.
    pub unsupported_vendor: String,
    pub protocol_warnings: Vec<String>,
    pub self_service_found: bool,
    pub self_service_url: String,
    pub self_service_source: String,
    pub already_online: bool,
    pub notes: Vec<String>,
}

impl DiscoveryResult {
    pub fn apply_to_config(&self, cfg: &mut Config) {
        if self.portal_found {
            if !self.matched_preset_id.is_empty() {
                if let Some(p) = presets::find(&self.matched_preset_id) {
                    cfg.apply_preset(&p);
                }
            } else {
                cfg.preset_id.clear();
                if self.protocol != PROTO_CUSTOM {
                    cfg.custom_rule = None;
                }
                if self.protocol != PROTO_SRUN {
                    cfg.ac_id.clear();
                }
                if self.protocol != PROTO_RUIJIE {
                    cfg.ruijie_service.clear();
                }
            }
            if !self.portal_scheme.is_empty() {
                cfg.portal_scheme = self.portal_scheme.clone();
            }
            cfg.portal_host = self.portal_host.clone();
            if self.portal_port > 0 {
                cfg.portal_port = self.portal_port;
            }
            cfg.insecure_tls = self.insecure_tls;
            if !self.protocol.is_empty() {
                cfg.protocol = self.protocol.clone();
            }
            if !self.http_method.is_empty() {
                cfg.http_method = self.http_method.clone();
            }
            if !self.account_prefix.is_empty()
                || cfg.account_prefix == "auto"
                || (self.matched_preset_id.is_empty()
                    && (self.protocol == PROTO_SRUN || self.protocol == PROTO_RUIJIE))
            {
                cfg.account_prefix = self.account_prefix.clone();
            }
            if !self.js_version.is_empty() {
                cfg.js_version = self.js_version.clone();
            }
            if !self.wlan_ac_ip.is_empty() {
                cfg.wlan_ac_ip = self.wlan_ac_ip.clone();
            }
            if !self.wlan_ac_name.is_empty() {
                cfg.wlan_ac_name = self.wlan_ac_name.clone();
            }
            if !self.ac_id.is_empty() {
                cfg.ac_id = self.ac_id.clone();
            }
            if let Some(ref pc) = self.portal_config {
                cfg.login_method = pc.login_method;
            }
        }
        if self.self_service_found && !self.self_service_url.is_empty() {
            cfg.self_service_url = self.self_service_url.clone();
        }
        cfg.normalize();
    }
}

pub fn discover(opts: &DiscoveryOptions, net: &dyn NetInfoProvider) -> DiscoveryResult {
    let agent = build_http_agent(Duration::from_secs(4), Duration::from_millis(2500), false, None, false);
    let agent_insecure = build_http_agent(Duration::from_secs(4), Duration::from_millis(2500), true, None, false);
    discover_with_agents(opts, net, &agent, &agent_insecure)
}

pub fn discover_with_agents(
    opts: &DiscoveryOptions,
    net: &dyn NetInfoProvider,
    agent: &ureq::Agent,
    agent_insecure: &ureq::Agent,
) -> DiscoveryResult {
    let mut res = DiscoveryResult {
        portal_scheme: "http".to_string(),
        portal_port: if opts.existing_portal_port > 0 {
            opts.existing_portal_port
        } else {
            801
        },
        protocol: PROTO_EPORTAL.to_string(),
        http_method: "get".to_string(),
        account_prefix: "auto".to_string(),
        js_version: "4.1.3".to_string(),
        ..Default::default()
    };

    struct HostCandidate {
        host: String,
        scheme: Option<String>,
        port: Option<u16>,
        source: String,
        hint_srun: bool,
        hint_ruijie: bool,
        hint_redirect_url: Option<String>,
    }
    let mut candidates: Vec<HostCandidate> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut add_host = |raw: &str, src: &str, hint_srun: bool, hint_ruijie: bool| {
        let (scheme, host, port) = parse_scheme_host_port(raw);
        if host.is_empty() || is_ignored_host(&host, opts.allow_loopback) {
            return;
        }
        let redirect_hint = if raw.contains("://") && raw.contains('/') {
            Some(raw.to_string())
        } else {
            None
        };
        let key = host.to_ascii_lowercase();
        if seen.insert(key) {
            candidates.push(HostCandidate {
                host,
                scheme,
                port,
                source: src.to_string(),
                hint_srun,
                hint_ruijie,
                hint_redirect_url: redirect_hint,
            });
        } else if hint_srun || hint_ruijie || redirect_hint.is_some() {
            if let Some(item) = candidates
                .iter_mut()
                .find(|c| c.host.eq_ignore_ascii_case(&host))
            {
                if hint_srun {
                    item.hint_srun = true;
                }
                if hint_ruijie {
                    item.hint_ruijie = true;
                }
                if item.scheme.is_none() {
                    item.scheme = scheme;
                }
                if item.port.is_none() {
                    item.port = port;
                }
                if item.hint_redirect_url.is_none() {
                    item.hint_redirect_url = redirect_hint;
                }
            }
        }
    };

    // 1. User hint first.
    if !opts.portal_hint.trim().is_empty() {
        let hint_is_srun = is_srun_marker(&opts.portal_hint, "");
        let hint_is_ruijie = is_ruijie_marker(&opts.portal_hint, "");
        add_host(&opts.portal_hint, "手动输入", hint_is_srun, hint_is_ruijie);
    }

    // 2. Captive portal probe (captures redirect URL + query params like wlanacip/wlanuserip/ac_id).
    let probe_urls: Vec<String> = if opts.captive_probe_urls.is_empty() {
        DEFAULT_CAPTIVE_PROBES.iter().map(|s| s.to_string()).collect()
    } else {
        opts.captive_probe_urls.clone()
    };
    let prober = Prober::new(probe_urls.clone(), opts.existing_portal_host.clone(), Some(agent.clone()));
    let mut any_online = false;
    let mut captive_hit = false;
    for u in &probe_urls {
        let r = prober.check_one(u);
        if r.online {
            any_online = true;
        }
        if !r.redirect_url.is_empty() {
            captive_hit = true;
            if let Some(vendor) = detect_unsupported_vendor(&r.redirect_url, "") {
                res.unsupported_vendor = vendor.to_string();
                res.notes.push(vendor_message(vendor));
            }
            let srun_redirect = is_srun_marker(&r.redirect_url, "");
            let ruijie_redirect = is_ruijie_marker(&r.redirect_url, "");
            capture_redirect_params(&r.redirect_url, &mut res);
            let (_, rh, _) = parse_scheme_host_port(&r.redirect_url);
            if !rh.is_empty() && !is_ignored_host(&rh, opts.allow_loopback) {
                let safe = strip_query(&r.redirect_url);
                res.notes.push(format!("强制门户探测命中：{safe}"));
                if res.unsupported_vendor.is_empty() {
                    add_host(&r.redirect_url, "强制门户跳转", srun_redirect, ruijie_redirect);
                } else {
                    res.portal_host = rh;
                }
                break;
            }
            if !res.unsupported_vendor.is_empty() {
                break;
            }
        }
        let low = u.to_ascii_lowercase();
        if r.online && (low.contains("generate_204") || low.contains("connecttest")) {
            break;
        }
    }
    res.already_online = !captive_hit && any_online;
    if res.already_online {
        res.notes.push(
            "当前网络已可直接访问外网，无法通过强制门户跳转抓取登录页（将改用已有配置或网关探测）。"
                .to_string(),
        );
    }

    if !res.unsupported_vendor.is_empty() {
        return res;
    }

    // 3. Existing config and default gateways.
    if !opts.existing_portal_host.trim().is_empty() {
        let existing_raw = if !opts.existing_portal_scheme.is_empty() {
            format!(
                "{}://{}:{}",
                opts.existing_portal_scheme,
                fmt_url_host(opts.existing_portal_host.trim()),
                if opts.existing_portal_port > 0 { opts.existing_portal_port } else { 801 }
            )
        } else {
            opts.existing_portal_host.clone()
        };
        add_host(&existing_raw, "当前配置", false, false);
    }
    for gw in net.default_gateways() {
        add_host(&gw, "本机默认网关", false, false);
    }

    // 4. Probe candidate hosts for Dr.COM (ePortal / c=Portal / ACSetting / drcom), Srun, Ruijie, or unsupported vendors.
    let mut scraped_urls: Vec<(String, String)> = Vec::new();
    for cand in &candidates {
        let host = &cand.host;
        let source = &cand.source;
        if let Some(hit) = probe_host(
            host,
            cand.scheme.as_deref(),
            cand.port,
            cand.hint_srun,
            cand.hint_ruijie,
            cand.hint_redirect_url.as_deref(),
            opts.existing_portal_port,
            opts.allow_loopback,
            agent,
            agent_insecure,
        ) {
            if !hit.unsupported_vendor.is_empty() {
                res.unsupported_vendor = hit.unsupported_vendor.clone();
                res.portal_host = host.clone();
                res.notes.push(vendor_message(&hit.unsupported_vendor));
                break;
            }
            res.portal_found = true;
            res.portal_scheme = hit.scheme;
            res.portal_host = host.clone();
            res.portal_port = hit.port;
            res.insecure_tls = hit.insecure_tls;
            res.protocol = hit.protocol;
            res.http_method = hit.http_method;
            res.account_prefix = hit.account_prefix;
            res.js_version = hit.js_version;
            res.portal_config = hit.config;
            res.protocol_warnings = hit.warnings;
            if res.ac_id.is_empty() && !hit.ac_id.is_empty() {
                res.ac_id = hit.ac_id;
            }
            if res.wlan_user_ip.is_empty() && !hit.client_ip.is_empty() {
                res.wlan_user_ip = hit.client_ip;
            }
            if res.protocol == PROTO_SRUN && res.ac_id.is_empty() {
                res.ac_id = "1".to_string();
            }
            for u in hit.extracted_urls {
                scraped_urls.push((u, format!("登录页脚本提取（{source}）")));
            }
            if !hit.matched_preset_id.is_empty() {
                if let Some(p) = presets::find(&hit.matched_preset_id) {
                    res.matched_preset_id = p.id.clone();
                    res.matched_preset_name = p.display_name();
                } else {
                    res.matched_preset_id = hit.matched_preset_id.clone();
                }
            } else if let Some(p) = presets::match_host(&res.portal_host) {
                res.matched_preset_id = p.id.clone();
                res.matched_preset_name = p.display_name();
            }
            if res.protocol == PROTO_CUSTOM {
                let label = if res.matched_preset_name.is_empty() {
                    res.matched_preset_id.clone()
                } else {
                    res.matched_preset_name.clone()
                };
                res.notes.push(format!(
                    "已匹配外部自定义规则预设「{}」：{}://{}:{}（协议=custom，来源={}）",
                    label, res.portal_scheme, res.portal_host, res.portal_port, source
                ));
            } else if res.protocol == PROTO_SRUN {
                let ver_part = if hit.srun_ver.is_empty() {
                    String::new()
                } else {
                    format!("，版本={}", hit.srun_ver)
                };
                res.notes.push(format!(
                    "已确认深澜（Srun）门户：{}://{}:{}（协议=srun，ac_id={}，来源={}{}）",
                    res.portal_scheme,
                    res.portal_host,
                    res.portal_port,
                    res.ac_id,
                    source,
                    ver_part
                ));
            } else if res.protocol == PROTO_RUIJIE {
                let enc_part = match hit.ruijie_password_encrypt {
                    Some(true) => "，密码加密=RSA",
                    Some(false) => "，密码加密=明文",
                    None => "",
                };
                res.notes.push(format!(
                    "已确认锐捷（Ruijie ePortal）门户：{}://{}:{}（协议=ruijie，来源={}{}）",
                    res.portal_scheme,
                    res.portal_host,
                    res.portal_port,
                    source,
                    enc_part
                ));
            } else {
                res.notes.push(format!(
                    "已确认门户：{}://{}:{}（协议={}，来源={}，jsVersion={}）",
                    res.portal_scheme,
                    res.portal_host,
                    res.portal_port,
                    res.protocol,
                    source,
                    res.js_version
                ));
            }
            break;
        }
    }

    if !res.portal_found && res.unsupported_vendor.is_empty() {
        res.notes.push(
            "未探测到 Dr.COM / ePortal / 深澜 / 锐捷门户；若当前已在线，请先在网页注销后重试，或手动填写已知门户 IP。"
                .to_string(),
        );
    }

    // 5. Probe self-service portal.
    let mut self_cands: Vec<(String, String)> = Vec::new();
    let mut seen_urls: HashSet<String> = HashSet::new();
    let mut add_self = |raw: &str, src: &str| -> bool {
        let norm = normalize_candidate_self_url(raw);
        if norm.is_empty() {
            return false;
        }
        if let Ok(u) = Url::parse(&norm) {
            if let Some(h) = u.host_str() {
                if is_ignored_host(h, opts.allow_loopback) {
                    return false;
                }
            }
        }
        if seen_urls.insert(norm.to_ascii_lowercase()) {
            self_cands.push((norm, src.to_string()));
            true
        } else {
            false
        }
    };

    if !opts.self_service_hint.trim().is_empty() {
        add_self(&opts.self_service_hint, "手动输入");
    }
    if !opts.existing_self_service_url.trim().is_empty() {
        add_self(&opts.existing_self_service_url, "当前配置");
    }
    if res.portal_found && res.protocol != PROTO_SRUN && res.protocol != PROTO_RUIJIE {
        let h = if res.portal_host.contains(':') && !res.portal_host.starts_with('[') {
            format!("[{}]", res.portal_host)
        } else {
            res.portal_host.clone()
        };
        add_self(&format!("http://{h}:8080"), "门户同主机 :8080");
        add_self(&format!("http://{h}:8080/Self"), "门户同主机 :8080/Self");
        add_self(&format!("http://{h}:8800"), "门户同主机 :8800");
        add_self(&format!("http://{h}:8081"), "门户同主机 :8081");
    }
    let mut added_scraped = 0;
    for (u, src) in scraped_urls {
        if added_scraped >= MAX_SCRAPED_SELF_SERVICE {
            break;
        }
        if add_self(&u, &src) {
            added_scraped += 1;
        }
    }
    for suffix in net.dns_suffixes() {
        add_self(&format!("http://self.{suffix}"), &format!("DNS 后缀 ({suffix})"));
        add_self(&format!("http://zizhu.{suffix}"), &format!("DNS 后缀 ({suffix})"));
        add_self(&format!("http://service.{suffix}"), &format!("DNS 后缀 ({suffix})"));
    }

    for (cand, src) in self_cands {
        if let Some(verified) = verify_self_service(agent, &cand) {
            res.self_service_found = true;
            res.self_service_url = verified.clone();
            res.self_service_source = src.clone();
            res.notes.push(format!("已确认自助服务：{verified}（来源：{src}）"));
            break;
        }
    }
    if !res.self_service_found && res.portal_found {
        res.notes.push(
            "未探测到自助服务后台（部分学校未公开该入口，可手动粘贴学校自助服务网址）。".to_string(),
        );
    }

    res
}

#[derive(Default)]
struct HostHit {
    scheme: String,
    port: u16,
    insecure_tls: bool,
    protocol: String,
    http_method: String,
    account_prefix: String,
    js_version: String,
    ac_id: String,
    srun_ver: String,
    ruijie_password_encrypt: Option<bool>,
    client_ip: String,
    config: Option<PortalConfigInfo>,
    warnings: Vec<String>,
    extracted_urls: Vec<String>,
    unsupported_vendor: String,
    matched_preset_id: String,
}

struct SrunProbeHit {
    scheme: String,
    port: u16,
    insecure_tls: bool,
    srun_ver: String,
    client_ip: String,
}

struct RuijieProbeHit {
    scheme: String,
    port: u16,
    insecure_tls: bool,
    password_encrypt: Option<bool>,
    client_ip: String,
    valid_code_url: String,
}

impl HostHit {
    fn from_srun(
        probe: SrunProbeHit,
        ac_id: String,
        warnings: Vec<String>,
        extracted_urls: Vec<String>,
    ) -> Self {
        Self {
            scheme: probe.scheme,
            port: probe.port,
            insecure_tls: probe.insecure_tls,
            protocol: PROTO_SRUN.into(),
            http_method: "get".into(),
            account_prefix: String::new(),
            js_version: String::new(),
            ac_id,
            srun_ver: probe.srun_ver,
            ruijie_password_encrypt: None,
            client_ip: probe.client_ip,
            config: None,
            warnings,
            extracted_urls,
            unsupported_vendor: String::new(),
            matched_preset_id: String::new(),
        }
    }

    fn from_ruijie(
        probe: RuijieProbeHit,
        mut warnings: Vec<String>,
        extracted_urls: Vec<String>,
    ) -> Self {
        if !probe.valid_code_url.is_empty() {
            warnings.push(
                "门户 pageInfo 返回了图形验证码地址（validCodeUrl），该高校可能启用了登录验证码"
                    .to_string(),
            );
        }
        Self {
            scheme: probe.scheme,
            port: probe.port,
            insecure_tls: probe.insecure_tls,
            protocol: PROTO_RUIJIE.into(),
            http_method: "post".into(),
            account_prefix: String::new(),
            js_version: String::new(),
            ac_id: String::new(),
            srun_ver: String::new(),
            ruijie_password_encrypt: probe.password_encrypt,
            client_ip: probe.client_ip,
            config: None,
            warnings,
            extracted_urls,
            unsupported_vendor: String::new(),
            matched_preset_id: String::new(),
        }
    }

    fn from_custom(
        preset: &presets::Preset,
        scheme: String,
        port: u16,
        insecure_tls: bool,
        warnings: Vec<String>,
        extracted_urls: Vec<String>,
    ) -> Self {
        Self {
            scheme,
            port,
            insecure_tls,
            protocol: PROTO_CUSTOM.to_string(),
            http_method: if preset.http_method.is_empty() {
                "post".to_string()
            } else {
                preset.http_method.clone()
            },
            account_prefix: preset.account_prefix.clone(),
            warnings,
            extracted_urls,
            matched_preset_id: preset.id.clone(),
            ..Default::default()
        }
    }
}

fn probe_srun_challenge(
    host: &str,
    hint_scheme: Option<&str>,
    hint_port: Option<u16>,
    agent: &ureq::Agent,
    agent_insecure: &ureq::Agent,
) -> Option<SrunProbeHit> {
    let mut eps: Vec<(&str, u16)> = Vec::new();
    let mut add_ep = |sc: &'static str, p: u16| {
        if p > 0 && !eps.contains(&(sc, p)) {
            eps.push((sc, p));
        }
    };
    if let Some(p) = hint_port {
        if hint_scheme == Some("https") || p == 443 {
            add_ep("https", p);
            add_ep("http", p);
        } else {
            add_ep("http", p);
            add_ep("https", p);
        }
    } else if hint_scheme == Some("https") {
        add_ep("https", 443);
        add_ep("http", 80);
    } else {
        add_ep("http", 80);
        add_ep("https", 443);
    }

    let fh = fmt_url_host(host);
    for (sc, port) in eps {
        let authority = if (sc == "http" && port == 80) || (sc == "https" && port == 443) {
            fh.clone()
        } else {
            format!("{fh}:{port}")
        };
        let url = format!(
            "{sc}://{authority}/cgi-bin/get_challenge?callback=j&username=test&ip=0.0.0.0"
        );
        let Some((body, used_insecure)) = try_get_text(agent, agent_insecure, &url) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Value>(unwrap_jsonp(&body)) else {
            continue;
        };
        if v.is_object() && (v.get("challenge").is_some() || v.get("srun_ver").is_some()) {
            let srun_ver = loose_string(&v, "srun_ver").trim().to_string();
            let client_ip = loose_string(&v, "client_ip").trim().to_string();
            return Some(SrunProbeHit {
                scheme: sc.to_string(),
                port,
                insecure_tls: used_insecure,
                srun_ver,
                client_ip,
            });
        }
    }
    None
}

fn probe_ruijie_endpoint(
    host: &str,
    hint_scheme: Option<&str>,
    hint_port: Option<u16>,
    agent: &ureq::Agent,
    agent_insecure: &ureq::Agent,
) -> Option<RuijieProbeHit> {
    let mut eps: Vec<(&str, u16)> = Vec::new();
    let mut add_ep = |sc: &'static str, p: u16| {
        if p > 0 && !eps.contains(&(sc, p)) {
            eps.push((sc, p));
        }
    };
    if let Some(p) = hint_port {
        if hint_scheme == Some("https") || p == 443 {
            add_ep("https", p);
            add_ep("http", p);
        } else {
            add_ep("http", p);
            add_ep("https", p);
        }
    } else if hint_scheme == Some("https") {
        add_ep("https", 443);
        add_ep("http", 80);
        add_ep("http", 8080);
    } else {
        add_ep("http", 80);
        add_ep("http", 8080);
        add_ep("https", 443);
    }

    let fh = fmt_url_host(host);
    for (sc, port) in eps {
        let authority = if (sc == "http" && port == 80) || (sc == "https" && port == 443) {
            fh.clone()
        } else {
            format!("{fh}:{port}")
        };
        let page_url = format!("{sc}://{authority}/eportal/InterFace.do?method=pageInfo");
        if let Some((body, used_insecure)) =
            try_post_form_text(agent, agent_insecure, &page_url, "queryString=")
        {
            if let Ok(v) = serde_json::from_str::<Value>(body.trim()) {
                if v.is_object()
                    && (v.get("passwordEncrypt").is_some()
                        || v.get("publicKeyExponent").is_some()
                        || v.get("publicKeyModulus").is_some()
                        || v.get("validCodeUrl").is_some()
                        || v.get("service").is_some()
                        || v.get("userIp").is_some())
                {
                    let password_encrypt = v.get("passwordEncrypt").map(|pv| match pv {
                        Value::Bool(b) => *b,
                        Value::String(s) => {
                            let l = s.trim().to_ascii_lowercase();
                            l == "true" || l == "1"
                        }
                        Value::Number(n) => n.as_i64() == Some(1),
                        _ => false,
                    });
                    let client_ip = loose_string(&v, "userIp").trim().to_string();
                    let valid_code_url = loose_string(&v, "validCodeUrl").trim().to_string();
                    return Some(RuijieProbeHit {
                        scheme: sc.to_string(),
                        port,
                        insecure_tls: used_insecure,
                        password_encrypt,
                        client_ip,
                        valid_code_url,
                    });
                }
            }
        }

        let online_url = format!("{sc}://{authority}/eportal/InterFace.do?method=getOnlineUserInfo");
        if let Some((body, used_insecure)) =
            try_post_form_text(agent, agent_insecure, &online_url, "userIndex=")
        {
            if let Ok(v) = serde_json::from_str::<Value>(body.trim()) {
                if v.is_object()
                    && (v.get("userIndex").is_some()
                        || v.get("userIp").is_some()
                        || v.get("useFlow").is_some()
                        || v.get("onlineState").is_some())
                {
                    let client_ip = loose_string(&v, "userIp").trim().to_string();
                    return Some(RuijieProbeHit {
                        scheme: sc.to_string(),
                        port,
                        insecure_tls: used_insecure,
                        password_encrypt: None,
                        client_ip,
                        valid_code_url: String::new(),
                    });
                }
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn probe_host(
    host: &str,
    hint_scheme: Option<&str>,
    hint_port: Option<u16>,
    hint_srun: bool,
    hint_ruijie: bool,
    hint_redirect_url: Option<&str>,
    existing_port: u16,
    allow_loopback: bool,
    agent: &ureq::Agent,
    agent_insecure: &ureq::Agent,
) -> Option<HostHit> {
    let mut a41_port: Option<u16> = None;
    let mut js_version = "4.1.3".to_string();
    let mut extracted_urls = Vec::new();
    let mut hint_cportal = false;
    let mut hint_acsetting = false;
    let mut hint_drcom = false;
    let mut hint_post = false;

    if hint_ruijie {
        if let Some(probe) =
            probe_ruijie_endpoint(host, hint_scheme, hint_port, agent, agent_insecure)
        {
            let mut warnings = Vec::new();
            if probe.insecure_tls {
                warnings.push("门户 HTTPS 使用自签名证书，已自动标记跳过证书校验（insecure_tls）".to_string());
            }
            return Some(HostHit::from_ruijie(probe, warnings, extracted_urls));
        }
        let sc = hint_scheme.unwrap_or("http").to_string();
        let port = hint_port.unwrap_or(if sc == "https" { 443 } else { 80 });
        return Some(HostHit::from_ruijie(
            RuijieProbeHit {
                scheme: sc,
                port,
                insecure_tls: false,
                password_encrypt: None,
                client_ip: String::new(),
                valid_code_url: String::new(),
            },
            Vec::new(),
            extracted_urls,
        ));
    }

    if hint_srun {
        if let Some(probe) =
            probe_srun_challenge(host, hint_scheme, hint_port, agent, agent_insecure)
        {
            let mut warnings = Vec::new();
            if probe.insecure_tls {
                warnings.push("门户 HTTPS 使用自签名证书，已自动标记跳过证书校验（insecure_tls）".to_string());
            }
            return Some(HostHit::from_srun(
                probe,
                String::new(),
                warnings,
                extracted_urls,
            ));
        }
        let sc = hint_scheme.unwrap_or("http").to_string();
        let port = hint_port.unwrap_or(if sc == "https" { 443 } else { 80 });
        return Some(HostHit::from_srun(
            SrunProbeHit {
                scheme: sc,
                port,
                insecure_tls: false,
                srun_ver: String::new(),
                client_ip: String::new(),
            },
            String::new(),
            Vec::new(),
            extracted_urls,
        ));
    }

    let root_url = match hint_port {
        Some(p) if allow_loopback && p != 80 && p != 443 => {
            format!("{}://{}:{p}/", hint_scheme.unwrap_or("http"), fmt_url_host(host))
        }
        Some(p) if p != 80 && p != 443 => {
            format!("{}://{}:{p}/", hint_scheme.unwrap_or("http"), fmt_url_host(host))
        }
        _ => format!("{}://{}/", hint_scheme.unwrap_or("http"), fmt_url_host(host)),
    };
    let mut root_html_saved: Option<(String, bool)> = None;
    if let Some((root_html, root_insecure)) = try_get_text(agent, agent_insecure, &root_url) {
        if let Some(v) = detect_unsupported_vendor("", &root_html) {
            return Some(HostHit {
                scheme: "http".into(),
                port: hint_port.unwrap_or(80),
                js_version,
                extracted_urls,
                unsupported_vendor: v.to_string(),
                ..Default::default()
            });
        }
        if is_ruijie_marker("", &root_html) {
            if let Some(probe) =
                probe_ruijie_endpoint(host, hint_scheme, hint_port, agent, agent_insecure)
            {
                let mut warnings = Vec::new();
                if probe.insecure_tls {
                    warnings.push("门户 HTTPS 使用自签名证书，已自动标记跳过证书校验（insecure_tls）".to_string());
                }
                return Some(HostHit::from_ruijie(probe, warnings, extracted_urls));
            }
            let sc = hint_scheme.unwrap_or("http").to_string();
            let port = hint_port.unwrap_or(if sc == "https" { 443 } else { 80 });
            let mut warnings = Vec::new();
            if root_insecure {
                warnings.push("门户 HTTPS 使用自签名证书，已自动标记跳过证书校验（insecure_tls）".to_string());
            }
            return Some(HostHit::from_ruijie(
                RuijieProbeHit {
                    scheme: sc,
                    port,
                    insecure_tls: root_insecure,
                    password_encrypt: None,
                    client_ip: String::new(),
                    valid_code_url: String::new(),
                },
                warnings,
                extracted_urls,
            ));
        }
        if is_srun_marker("", &root_html) {
            let page_ac_id = extract_srun_ac_id(&root_html).unwrap_or_default();
            if let Some(probe) =
                probe_srun_challenge(host, hint_scheme, hint_port, agent, agent_insecure)
            {
                let mut warnings = Vec::new();
                if probe.insecure_tls {
                    warnings.push("门户 HTTPS 使用自签名证书，已自动标记跳过证书校验（insecure_tls）".to_string());
                }
                return Some(HostHit::from_srun(
                    probe,
                    page_ac_id,
                    warnings,
                    extracted_urls,
                ));
            }
            let sc = hint_scheme.unwrap_or("http").to_string();
            let port = hint_port.unwrap_or(if sc == "https" { 443 } else { 80 });
            let mut warnings = Vec::new();
            if root_insecure {
                warnings.push("门户 HTTPS 使用自签名证书，已自动标记跳过证书校验（insecure_tls）".to_string());
            }
            return Some(HostHit::from_srun(
                SrunProbeHit {
                    scheme: sc,
                    port,
                    insecure_tls: root_insecure,
                    srun_ver: String::new(),
                    client_ip: String::new(),
                },
                page_ac_id,
                warnings,
                extracted_urls,
            ));
        }
        collect_urls(&root_html, &mut extracted_urls);
        inspect_html_hints(&root_html, &mut hint_cportal, &mut hint_acsetting, &mut hint_drcom, &mut hint_post);

        let a41_path = extract_a41_path(&root_html).unwrap_or_else(|| "/a41.js".to_string());
        if let Some(a41_url) = resolve_same_host(&root_url, host, &a41_path, allow_loopback) {
            if let Some((a41, _)) = try_get_text(agent, agent_insecure, &a41_url) {
                if let Some(p) = extract_ep_http_port(&a41) {
                    a41_port = Some(p);
                }
                if let Some(jv) = extract_js_version(&a41) {
                    js_version = jv;
                }
                collect_urls(&a41, &mut extracted_urls);
                inspect_html_hints(&a41, &mut hint_cportal, &mut hint_acsetting, &mut hint_drcom, &mut hint_post);
            }
        }
        root_html_saved = Some((root_html, root_insecure));
    }

    // Build (scheme, port) candidate list in priority order.
    let mut endpoints: Vec<(&str, u16)> = Vec::new();
    let mut add_ep = |sc: &'static str, p: u16| {
        if p > 0 && !endpoints.contains(&(sc, p)) {
            endpoints.push((sc, p));
        }
    };
    if let Some(p) = hint_port {
        if hint_scheme == Some("https") {
            add_ep("https", p);
            add_ep("http", p);
        } else {
            add_ep("http", p);
            if p == 802 || p == 443 {
                add_ep("https", p);
            }
        }
    }
    if let Some(p) = a41_port {
        add_ep("http", p);
    }
    if existing_port > 0 {
        if hint_scheme == Some("https") {
            add_ep("https", existing_port);
        }
        add_ep("http", existing_port);
    }
    for p in [801, 80, 8080, 804] {
        add_ep("http", p);
    }
    for p in [802, 443] {
        add_ep("https", p);
        if p == 802 {
            add_ep("http", 802);
        }
    }

    // 1. Try ePortal `loadConfig`.
    let url_host = fmt_url_host(host);
    for (sc, port) in &endpoints {
        let url = format!("{sc}://{url_host}:{port}/eportal/portal/page/loadConfig?program_index=&wlan_vlan_id=0");
        let Some((body, used_insecure)) = try_get_text(agent, agent_insecure, &url) else {
            continue;
        };
        let Ok(root) = serde_json::from_str::<Value>(unwrap_jsonp(&body)) else {
            continue;
        };
        let obj = root.get("data").filter(|v| v.is_object()).unwrap_or(&root);
        if !obj.is_object() {
            continue;
        }
        let has_fields = obj.get("login_method").is_some()
            || obj.get("program_index").is_some()
            || obj.get("page_index").is_some();
        if !has_fields {
            continue;
        }
        let info = PortalConfigInfo {
            login_method: loose_i32(obj, "login_method"),
            en_md5: loose_i32(obj, "en_md5"),
            account_prefix: loose_i32(obj, "account_prefix"),
        };
        let mut warnings = Vec::new();
        if info.login_method != 1 {
            warnings.push(format!("login_method={}（已按门户返回值记录）", info.login_method));
        }
        if info.en_md5 != 0 {
            warnings.push(format!("en_md5={}（门户要求 MD5 加密，当前版本未启用）", info.en_md5));
        }
        let account_prefix = if info.account_prefix == 1 {
            "auto".to_string()
        } else {
            String::new()
        };
        if used_insecure {
            warnings.push("门户 HTTPS 使用自签名证书，已自动标记跳过证书校验（insecure_tls）".to_string());
        }
        for prop in ["redirect_url", "redirect_link", "reback_link"] {
            let u = loose_string(obj, prop).trim().replace("\\/", "/");
            if !u.is_empty() {
                extracted_urls.push(u);
            }
        }
        let prog = loose_string(obj, "program_index");
        let page = loose_string(obj, "page_index");
        if !prog.trim().is_empty() && !page.trim().is_empty() {
            for js in EXTERN_JS_FILES {
                let ext = format!(
                    "{sc}://{url_host}:{port}/eportal/extern/{}/{}/{js}",
                    url::form_urlencoded::byte_serialize(prog.trim().as_bytes()).collect::<String>(),
                    url::form_urlencoded::byte_serialize(page.trim().as_bytes()).collect::<String>(),
                );
                if let Some((txt, _)) = try_get_text(agent, agent_insecure, &ext) {
                    collect_urls(&txt, &mut extracted_urls);
                }
            }
        }
        let protocol = if hint_cportal {
            PROTO_EPORTAL_LEGACY
        } else {
            PROTO_EPORTAL
        };
        return Some(HostHit {
            scheme: (*sc).to_string(),
            port: *port,
            insecure_tls: used_insecure,
            protocol: protocol.to_string(),
            http_method: "get".to_string(),
            account_prefix,
            js_version,
            ac_id: String::new(),
            srun_ver: String::new(),
            ruijie_password_encrypt: None,
            client_ip: String::new(),
            config: Some(info),
            warnings,
            extracted_urls,
            ..Default::default()
        });
    }

    // 2. Fallback: probe legacy ACSetting / classic /drcom/chkstatus or root HTML hints.
    if hint_cportal {
        return Some(HostHit {
            scheme: "http".into(),
            port: hint_port.or(a41_port).unwrap_or(801),
            protocol: PROTO_EPORTAL_LEGACY.into(),
            http_method: "get".into(),
            account_prefix: "auto".into(),
            js_version,
            extracted_urls,
            ..Default::default()
        });
    }
    if hint_acsetting {
        return Some(HostHit {
            scheme: "http".into(),
            port: hint_port.or(a41_port).unwrap_or(801),
            protocol: PROTO_ACSETTING.into(),
            http_method: "post".into(),
            js_version,
            extracted_urls,
            ..Default::default()
        });
    }
    let chk_port = hint_port.unwrap_or(80);
    if hint_drcom {
        return Some(HostHit {
            scheme: "http".into(),
            port: chk_port,
            protocol: PROTO_DRCOM.into(),
            http_method: if hint_post { "post" } else { "get" }.into(),
            js_version,
            extracted_urls,
            ..Default::default()
        });
    }
    let chk_url = format!("http://{url_host}:{chk_port}/drcom/chkstatus?callback=dr1002");
    if let Some((body, _)) = try_get_text(agent, agent_insecure, &chk_url) {
        if let Ok(v) = serde_json::from_str::<Value>(unwrap_jsonp(&body)) {
            if v.get("result").is_some() {
                return Some(HostHit {
                    scheme: "http".into(),
                    port: chk_port,
                    protocol: PROTO_DRCOM.into(),
                    http_method: "get".into(),
                    js_version,
                    warnings: vec!["通过 /drcom/chkstatus 识别为经典 Dr.COM，若登录失败可切换 GET/POST 或 ACSetting".into()],
                    extracted_urls,
                    ..Default::default()
                });
            }
        }
    }

    // 3. Check Srun challenge endpoint directly when host was manually provided or no HTML markers existed.
    if let Some(probe) = probe_srun_challenge(host, hint_scheme, hint_port, agent, agent_insecure) {
        let mut warnings = Vec::new();
        if probe.insecure_tls {
            warnings.push("门户 HTTPS 使用自签名证书，已自动标记跳过证书校验（insecure_tls）".to_string());
        }
        return Some(HostHit::from_srun(
            probe,
            String::new(),
            warnings,
            extracted_urls,
        ));
    }

    // 4. Check Ruijie ePortal InterFace.do directly when host was manually provided without HTML hints.
    if let Some(probe) = probe_ruijie_endpoint(host, hint_scheme, hint_port, agent, agent_insecure)
    {
        let mut warnings = Vec::new();
        if probe.insecure_tls {
            warnings.push("门户 HTTPS 使用自签名证书，已自动标记跳过证书校验（insecure_tls）".to_string());
        }
        return Some(HostHit::from_ruijie(probe, warnings, extracted_urls));
    }

    // 5. Check community external presets that declare custom `detect` fingerprints
    // (evaluated after verified native protocols so broad custom patterns never hijack built-in detection).
    if let Some((ref html, root_insecure)) = root_html_saved {
        if let Some(preset) = match_custom_preset_by_html(html, hint_redirect_url) {
            let sc = hint_scheme
                .map(str::to_string)
                .filter(|s| !s.is_empty())
                .or_else(|| (!preset.portal_scheme.is_empty()).then(|| preset.portal_scheme.clone()))
                .unwrap_or_else(|| "http".to_string());
            let port = hint_port
                .or_else(|| (preset.portal_port > 0).then_some(preset.portal_port))
                .unwrap_or(if sc == "https" { 443 } else { 80 });
            let mut warnings = Vec::new();
            if root_insecure {
                warnings.push("门户 HTTPS 使用自签名证书，已自动标记跳过证书校验（insecure_tls）".to_string());
            }
            return Some(HostHit::from_custom(
                &preset,
                sc,
                port,
                root_insecure || preset.insecure_tls,
                warnings,
                extracted_urls,
            ));
        }
    }
    if let Some(hit) = probe_custom_presets(
        host,
        hint_scheme,
        hint_port,
        hint_redirect_url,
        agent,
        agent_insecure,
        extracted_urls,
    ) {
        return Some(hit);
    }

    None
}

fn match_custom_preset_by_html(html: &str, redirect_url: Option<&str>) -> Option<presets::Preset> {
    let custom_list = presets::custom_detect_presets();
    if custom_list.is_empty() {
        return None;
    }
    let html_low = html.to_lowercase();
    let redir_low = redirect_url.unwrap_or("").to_lowercase();
    for p in custom_list {
        let Some(det) = p.custom_rule.as_ref().and_then(|r| r.detect.as_ref()) else {
            continue;
        };
        let redir_hit = !redir_low.is_empty()
            && det
                .redirect_contains
                .iter()
                .any(|pat| !pat.trim().is_empty() && redir_low.contains(&pat.trim().to_lowercase()));
        let body_hit = !html_low.is_empty()
            && det
                .body_contains
                .iter()
                .any(|pat| !pat.trim().is_empty() && html_low.contains(&pat.trim().to_lowercase()));
        if redir_hit || body_hit {
            return Some(p);
        }
    }
    None
}

fn probe_custom_presets(
    host: &str,
    hint_scheme: Option<&str>,
    hint_port: Option<u16>,
    hint_redirect_url: Option<&str>,
    agent: &ureq::Agent,
    agent_insecure: &ureq::Agent,
    extracted_urls: Vec<String>,
) -> Option<HostHit> {
    let custom_list = presets::custom_detect_presets();
    if custom_list.is_empty() {
        return None;
    }
    if let Some(redir) = hint_redirect_url {
        if let Some(p) = match_custom_preset_by_html("", Some(redir)) {
            let sc = hint_scheme
                .map(str::to_string)
                .filter(|s| !s.is_empty())
                .or_else(|| (!p.portal_scheme.is_empty()).then(|| p.portal_scheme.clone()))
                .unwrap_or_else(|| "http".to_string());
            let port = hint_port
                .or_else(|| (p.portal_port > 0).then_some(p.portal_port))
                .unwrap_or(if sc == "https" { 443 } else { 80 });
            return Some(HostHit::from_custom(
                &p,
                sc,
                port,
                p.insecure_tls,
                Vec::new(),
                extracted_urls,
            ));
        }
    }
    for p in custom_list {
        let Some(det) = p.custom_rule.as_ref().and_then(|r| r.detect.as_ref()) else {
            continue;
        };
        if det.paths.is_empty() || det.body_contains.is_empty() {
            continue;
        }
        let sc = hint_scheme
            .map(str::to_string)
            .filter(|s| !s.is_empty())
            .or_else(|| (!p.portal_scheme.is_empty()).then(|| p.portal_scheme.clone()))
            .unwrap_or_else(|| "http".to_string());
        let port = hint_port
            .or_else(|| (p.portal_port > 0).then_some(p.portal_port))
            .unwrap_or(if sc == "https" { 443 } else { 80 });
        let auth = if (sc == "http" && port == 80) || (sc == "https" && port == 443) {
            fmt_url_host(host)
        } else {
            format!("{}:{port}", fmt_url_host(host))
        };
        for path in &det.paths {
            let url = format!("{sc}://{auth}{}", path.trim());
            if let Some((body, insecure)) = try_get_text(agent, agent_insecure, &url) {
                let low = body.to_lowercase();
                if det
                    .body_contains
                    .iter()
                    .any(|pat| !pat.trim().is_empty() && low.contains(&pat.trim().to_lowercase()))
                {
                    let mut warnings = Vec::new();
                    if insecure {
                        warnings.push("门户 HTTPS 使用自签名证书，已自动标记跳过证书校验（insecure_tls）".to_string());
                    }
                    return Some(HostHit::from_custom(
                        &p,
                        sc,
                        port,
                        insecure || p.insecure_tls,
                        warnings,
                        extracted_urls,
                    ));
                }
            }
        }
    }
    None
}

fn inspect_html_hints(
    text: &str,
    cportal: &mut bool,
    acsetting: &mut bool,
    drcom: &mut bool,
    post: &mut bool,
) {
    let low = text.to_lowercase();
    if low.contains("c=portal") && low.contains("a=login") {
        *cportal = true;
    }
    if low.contains("c=acsetting") {
        *acsetting = true;
    }
    if low.contains("/drcom/login") || (low.contains("ddddd") && low.contains("0mkkey")) {
        *drcom = true;
    }
    if low.contains("method=\"post\"") || low.contains("method='post'") || low.contains("method=post") {
        *post = true;
    }
}

pub fn is_srun_marker(url_str: &str, html: &str) -> bool {
    let low_u = url_str.to_lowercase();
    let low_h = html.to_lowercase();
    low_u.contains("srun_portal")
        || low_u.contains("/cgi-bin/get_challenge")
        || low_h.contains("srun_portal")
        || low_h.contains("srun_bx1")
        || low_h.contains("srun3000")
        || low_h.contains("srun4000")
        || low_h.contains("深澜软件")
}

fn extract_srun_ac_id(html: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:[?&]ac_id=|name\s*=\s*["']ac_id["'][^>]{0,80}?value\s*=\s*["']|\bac_id["']?\s*[:=]\s*["']?)(\d+)"#)
            .unwrap()
    })
    .captures(html)
    .and_then(|c| c.get(1))
    .map(|m| m.as_str().to_string())
}

pub fn is_ruijie_marker(url_str: &str, html: &str) -> bool {
    let low_u = url_str.to_lowercase();
    let low_h = html.to_lowercase();
    low_u.contains("interface.do")
        || (low_u.contains("eportal/index.jsp") && low_u.contains("wlanuserip="))
        || low_h.contains("interface.do?method=login")
        || low_h.contains("eportal/interface.do")
        || ((low_h.contains("ruijie") || low_h.contains("锐捷"))
            && (low_h.contains("eportal") || low_h.contains("interface.do") || low_h.contains("wlanuserip")))
}

pub fn detect_unsupported_vendor(_url_str: &str, _html: &str) -> Option<&'static str> {
    None
}

fn vendor_message(_vendor: &str) -> String {
    "检测到暂不支持的认证系统，请导出脱敏诊断信息以便定位。".to_string()
}

fn capture_redirect_params(redir: &str, res: &mut DiscoveryResult) {
    let Ok(u) = Url::parse(redir) else { return };
    for (k, v) in u.query_pairs() {
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        if (k.eq_ignore_ascii_case("wlanuserip") || k.eq_ignore_ascii_case("ip")) && res.wlan_user_ip.is_empty() {
            res.wlan_user_ip = val.to_string();
        } else if (k.eq_ignore_ascii_case("wlanacip")
            || k.eq_ignore_ascii_case("acip")
            || k.eq_ignore_ascii_case("nasip"))
            && res.wlan_ac_ip.is_empty()
        {
            res.wlan_ac_ip = val.to_string();
        } else if (k.eq_ignore_ascii_case("wlanacname") || k.eq_ignore_ascii_case("nasid")) && res.wlan_ac_name.is_empty() {
            res.wlan_ac_name = val.to_string();
        } else if (k.eq_ignore_ascii_case("ac_id") || k.eq_ignore_ascii_case("acid")) && res.ac_id.is_empty() {
            res.ac_id = val.to_string();
        } else if (k.eq_ignore_ascii_case("wlanusermac") || k.eq_ignore_ascii_case("mac")) && res.wlan_user_mac.is_empty() {
            let m = normalize_mac(val);
            if m.len() == 12 {
                res.wlan_user_mac = m;
            }
        }
    }
}

fn try_post_form_text(
    agent: &ureq::Agent,
    agent_insecure: &ureq::Agent,
    url: &str,
    form_body: &str,
) -> Option<(String, bool)> {
    match agent
        .post(url)
        .set(
            "Content-Type",
            "application/x-www-form-urlencoded; charset=UTF-8",
        )
        .send_string(form_body)
    {
        Ok(resp) if resp.status() == 200 => {
            let cs = extract_charset(resp.header("Content-Type"));
            let bytes = read_limited_bytes(resp.into_reader(), MAX_RESPONSE_BYTES).ok()?;
            Some((decode_with_charset(&bytes, cs.as_deref()), false))
        }
        Err(ureq::Error::Transport(_)) if url.starts_with("https://") => {
            let resp = agent_insecure
                .post(url)
                .set(
                    "Content-Type",
                    "application/x-www-form-urlencoded; charset=UTF-8",
                )
                .send_string(form_body)
                .ok()?;
            if resp.status() != 200 {
                return None;
            }
            let cs = extract_charset(resp.header("Content-Type"));
            let bytes = read_limited_bytes(resp.into_reader(), MAX_RESPONSE_BYTES).ok()?;
            Some((decode_with_charset(&bytes, cs.as_deref()), true))
        }
        _ => None,
    }
}

fn try_get_text(
    agent: &ureq::Agent,
    agent_insecure: &ureq::Agent,
    url: &str,
) -> Option<(String, bool)> {
    match agent.get(url).call() {
        Ok(resp) if resp.status() == 200 => {
            let cs = extract_charset(resp.header("Content-Type"));
            let bytes = read_limited_bytes(resp.into_reader(), MAX_RESPONSE_BYTES).ok()?;
            Some((decode_with_charset(&bytes, cs.as_deref()), false))
        }
        Err(ureq::Error::Transport(_)) if url.starts_with("https://") => {
            // Retry HTTPS once with insecure TLS (campus self-signed certs on :802).
            let resp = agent_insecure.get(url).call().ok()?;
            if resp.status() != 200 {
                return None;
            }
            let cs = extract_charset(resp.header("Content-Type"));
            let bytes = read_limited_bytes(resp.into_reader(), MAX_RESPONSE_BYTES).ok()?;
            Some((decode_with_charset(&bytes, cs.as_deref()), true))
        }
        _ => None,
    }
}

fn verify_self_service(agent: &ureq::Agent, candidate: &str) -> Option<String> {
    let trimmed = candidate.trim_end_matches('/');
    let mut bases = vec![trimmed.to_string()];
    if !trimmed.to_ascii_lowercase().ends_with("/self") {
        bases.push(format!("{trimmed}/Self"));
    }
    for b in bases {
        let url = format!("{b}/login/");
        let Ok(mut resp) = agent.get(&url).call() else { continue };
        if matches!(resp.status(), 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = resp.header("Location") {
                if let Ok(next_url) = Url::parse(&url).and_then(|u| u.join(loc)) {
                    if let Ok(r2) = agent.get(next_url.as_str()).call() {
                        resp = r2;
                    } else {
                        continue;
                    }
                }
            }
        }
        if resp.status() != 200 {
            continue;
        }
        let cs = extract_charset(resp.header("Content-Type"));
        let Ok(bytes) = read_limited_bytes(resp.into_reader(), MAX_RESPONSE_BYTES) else { continue };
        let html = decode_with_charset(&bytes, cs.as_deref());
        let low = html.to_lowercase();
        if low.contains("checkcode")
            && (low.contains("/login/verify") || low.contains("randomcode") || low.contains("randomdiv"))
        {
            return Some(b);
        }
    }
    None
}

fn extract_a41_path(html: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)src\s*=\s*["']([^"']*a4[01]\.js[^"']*)["']"#).unwrap())
        .captures(html)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}

fn extract_ep_http_port(js: &str) -> Option<u16> {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)epHTTPPort\s*=\s*(\d+)").unwrap())
        .captures(js)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<u16>().ok())
        .filter(|&p| p > 0)
}

fn extract_js_version(js: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)jsVersion\s*[:=][^;\r\n]{0,80}?['"](\d+\.\d+(?:\.\d+)*)['"]"#).unwrap()
    })
    .captures(js)
    .and_then(|c| c.get(1))
    .map(|m| m.as_str().to_string())
}

fn collect_urls(text: &str, out: &mut Vec<String>) {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#"(?i)https?://[A-Za-z0-9.\-:]+(?:/[^\s"'<>\\)]*)?"#).unwrap());
    let norm = text.replace("\\/", "/");
    for m in re.find_iter(&norm) {
        out.push(m.as_str().to_string());
    }
}

fn resolve_same_host(base_url: &str, expected_host: &str, path: &str, allow_loopback: bool) -> Option<String> {
    let base = Url::parse(base_url).ok()?;
    let resolved = base.join(path.trim()).ok()?;
    if resolved.scheme() != "http" && resolved.scheme() != "https" {
        return None;
    }
    if base.scheme() == "https" && resolved.scheme() == "http" {
        return None;
    }
    let rh = resolved.host_str()?.trim_matches(['[', ']']);
    if !rh.eq_ignore_ascii_case(expected_host.trim_matches(['[', ']'])) {
        return None;
    }
    if is_ignored_host(rh, allow_loopback) {
        return None;
    }
    Some(resolved.to_string())
}

pub fn parse_scheme_host_port(raw: &str) -> (Option<String>, String, Option<u16>) {
    let s = raw.trim();
    if s.is_empty() {
        return (None, String::new(), None);
    }
    let has_scheme = crate::util::starts_with_ascii_ci(s, "http://")
        || crate::util::starts_with_ascii_ci(s, "https://");
    let owned = if has_scheme {
        s.to_string()
    } else {
        format!("http://{s}")
    };
    if let Ok(u) = Url::parse(&owned) {
        if let Some(h) = u.host_str() {
            let sc = if has_scheme { Some(u.scheme().to_ascii_lowercase()) } else { None };
            return (sc, h.trim_matches(['[', ']']).to_string(), u.port());
        }
    }
    (None, sanitize_host(s), None)
}

fn normalize_candidate_self_url(raw: &str) -> String {
    let s = raw.trim().replace("\\/", "/");
    let norm = crate::config::normalize_self_service_url(&s);
    if norm.is_empty() {
        return String::new();
    }
    let Ok(u) = Url::parse(&norm) else { return String::new() };
    let mut path = u.path().trim_end_matches('/').to_string();
    for suffix in ["/login/verify", "/login", "/dashboard"] {
        if path.len() >= suffix.len() && path[path.len() - suffix.len()..].eq_ignore_ascii_case(suffix) {
            path.truncate(path.len() - suffix.len());
            break;
        }
    }
    let host = u.host_str().unwrap_or("");
    let port_part = match u.port() {
        Some(p) => format!(":{p}"),
        None => String::new(),
    };
    format!("{}://{host}{port_part}{path}", u.scheme())
}

fn strip_query(s: &str) -> String {
    s.split(['?', '#']).next().unwrap_or(s).to_string()
}

fn fmt_url_host(host: &str) -> String {
    let h = host.trim().trim_matches(['[', ']']);
    if h.contains(':') {
        format!("[{h}]")
    } else {
        h.to_string()
    }
}

pub fn is_ignored_host(host: &str, allow_loopback: bool) -> bool {
    let h = host.trim().trim_matches(['[', ']']).trim_end_matches('.');
    if h.is_empty() {
        return true;
    }
    if h.eq_ignore_ascii_case("www.w3.org") || h.eq_ignore_ascii_case("w3.org") {
        return true;
    }
    if !allow_loopback && (h.eq_ignore_ascii_case("localhost") || h.to_ascii_lowercase().ends_with(".localhost")) {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                if allow_loopback && v4.is_loopback() {
                    false
                } else {
                    v4.is_loopback() || v4.is_unspecified() || v4.is_link_local()
                }
            }
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    return if allow_loopback && v4.is_loopback() {
                        false
                    } else {
                        v4.is_loopback() || v4.is_unspecified() || v4.is_link_local()
                    };
                }
                if allow_loopback && v6.is_loopback() {
                    false
                } else {
                    v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80
                }
            }
        };
    }
    false
}
