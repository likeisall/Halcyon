use std::collections::HashSet;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::netaddr::NetworkSnapshot;

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileMatch {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateways: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subnets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub adapters: Vec<String>,
}

impl ProfileMatch {
    pub fn normalize(&mut self) {
        normalize_string_list(&mut self.ssids);
        normalize_string_list(&mut self.gateways);
        normalize_string_list(&mut self.subnets);
        normalize_string_list(&mut self.adapters);
    }

    pub fn is_empty(&self) -> bool {
        !has_non_blank(&self.ssids)
            && !has_non_blank(&self.gateways)
            && !has_non_blank(&self.subnets)
            && !has_non_blank(&self.adapters)
    }

    /// Evaluates match rules against a network snapshot.
    ///
    /// - Empty rules never match (prevents accidental match-all).
    /// - Every non-empty condition group must match (AND across groups).
    /// - Within a group, any matching item satisfies that group (OR within group).
    pub fn matches(&self, snap: &NetworkSnapshot) -> bool {
        if self.is_empty() {
            return false;
        }

        if has_non_blank(&self.ssids) {
            let ok = self.ssids.iter().filter_map(|s| non_blank(s)).any(|pat| {
                let pat_low = pat.to_lowercase();
                snap.ssids
                    .iter()
                    .filter_map(|s| non_blank(s))
                    .any(|s| s.to_lowercase() == pat_low)
            });
            if !ok {
                return false;
            }
        }

        if has_non_blank(&self.gateways) {
            let ok = self.gateways.iter().filter_map(|s| non_blank(s)).any(|pat| {
                snap.gateways
                    .iter()
                    .filter_map(|s| non_blank(s))
                    .any(|gw| match_ip_pattern(gw, pat))
            });
            if !ok {
                return false;
            }
        }

        if has_non_blank(&self.subnets) {
            let ok = self.subnets.iter().filter_map(|s| non_blank(s)).any(|pat| {
                snap.ipv4s
                    .iter()
                    .filter_map(|s| non_blank(s))
                    .any(|ip| match_ip_pattern(ip, pat))
            });
            if !ok {
                return false;
            }
        }

        if has_non_blank(&self.adapters) {
            let ok = self.adapters.iter().filter_map(|s| non_blank(s)).any(|pat| {
                let pat_low = pat.to_lowercase();
                snap.adapters
                    .iter()
                    .filter_map(|s| non_blank(s))
                    .any(|ad| ad.to_lowercase().contains(&pat_low))
            });
            if !ok {
                return false;
            }
        }

        true
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PortalOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portal_scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portal_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portal_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insecure_tls: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_ipm: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_method: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_type: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wlan_ac_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wlan_ac_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ac_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruijie_service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_service_url: Option<String>,
}

impl PortalOverrides {
    pub fn normalize(&mut self) {
        trim_opt_non_empty(&mut self.preset_id);
        trim_opt_non_empty(&mut self.protocol);
        trim_opt_non_empty(&mut self.portal_scheme);
        trim_opt_non_empty(&mut self.portal_host);
        if self.portal_port == Some(0) {
            self.portal_port = None;
        }
        if let Some(ref mut pref) = self.account_prefix {
            *pref = pref.trim().to_string();
        }
        trim_opt_non_empty(&mut self.http_method);
        trim_opt_non_empty(&mut self.wlan_ac_ip);
        trim_opt_non_empty(&mut self.wlan_ac_name);
        trim_opt_non_empty(&mut self.ac_id);
        trim_opt_non_empty(&mut self.ruijie_service);
        trim_opt_non_empty(&mut self.self_service_url);
    }

    pub fn is_empty(&self) -> bool {
        self.preset_id.is_none()
            && self.protocol.is_none()
            && self.portal_scheme.is_none()
            && self.portal_host.is_none()
            && self.portal_port.is_none()
            && self.insecure_tls.is_none()
            && self.account_prefix.is_none()
            && self.http_method.is_none()
            && self.send_ipm.is_none()
            && self.login_method.is_none()
            && self.terminal_type.is_none()
            && self.wlan_ac_ip.is_none()
            && self.wlan_ac_name.is_none()
            && self.ac_id.is_none()
            && self.ruijie_service.is_none()
            && self.self_service_url.is_none()
    }

    pub fn apply_to(&self, base: &Config) -> Config {
        let mut cfg = base.clone();
        if let Some(ref pid) = self.preset_id {
            let trimmed = pid.trim();
            if !trimmed.is_empty() {
                if let Some(preset) = crate::presets::find(trimmed) {
                    cfg.apply_preset(&preset);
                } else {
                    cfg.preset_id = trimmed.to_string();
                }
            }
        }
        if let Some(ref v) = self.protocol {
            if !v.trim().is_empty() {
                cfg.protocol = v.trim().to_string();
            }
        }
        if let Some(ref v) = self.portal_scheme {
            if !v.trim().is_empty() {
                cfg.portal_scheme = v.trim().to_string();
            }
        }
        if let Some(ref v) = self.portal_host {
            if !v.trim().is_empty() {
                cfg.portal_host = v.trim().to_string();
            }
        }
        if let Some(port) = self.portal_port {
            if port > 0 {
                cfg.portal_port = port;
            }
        }
        if let Some(v) = self.insecure_tls {
            cfg.insecure_tls = v;
        }
        if let Some(ref v) = self.account_prefix {
            cfg.account_prefix = v.clone();
        }
        if let Some(ref v) = self.http_method {
            if !v.trim().is_empty() {
                cfg.http_method = v.trim().to_string();
            }
        }
        if let Some(v) = self.send_ipm {
            cfg.send_ipm = v;
        }
        if let Some(v) = self.login_method {
            cfg.login_method = v;
        }
        if let Some(v) = self.terminal_type {
            cfg.terminal_type = v;
        }
        if let Some(ref v) = self.wlan_ac_ip {
            if !v.trim().is_empty() {
                cfg.wlan_ac_ip = v.trim().to_string();
            }
        }
        if let Some(ref v) = self.wlan_ac_name {
            if !v.trim().is_empty() {
                cfg.wlan_ac_name = v.trim().to_string();
            }
        }
        if let Some(ref v) = self.ac_id {
            if !v.trim().is_empty() {
                cfg.ac_id = v.trim().to_string();
            }
        }
        if let Some(ref v) = self.ruijie_service {
            if !v.trim().is_empty() {
                cfg.ruijie_service = v.trim().to_string();
            }
        }
        if let Some(ref v) = self.self_service_url {
            if !v.trim().is_empty() {
                cfg.self_service_url = v.trim().to_string();
            }
        }
        cfg.normalize();
        cfg
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkProfile {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub silent: bool,
    #[serde(default)]
    pub matcher: ProfileMatch,
    #[serde(default)]
    pub preferred_account: String,
    #[serde(default)]
    pub overrides: PortalOverrides,
}

impl Default for NetworkProfile {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            silent: false,
            matcher: ProfileMatch::default(),
            preferred_account: String::new(),
            overrides: PortalOverrides::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum ProfileDecision {
    Active {
        profile_id: String,
        profile_name: String,
        effective_cfg: Config,
        preferred_account: String,
    },
    Silent {
        profile_id: String,
        profile_name: String,
        reason: String,
    },
    Default {
        effective_cfg: Config,
    },
}

pub fn normalize_profiles(profiles: &mut Vec<NetworkProfile>) {
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut out: Vec<NetworkProfile> = Vec::with_capacity(profiles.len());

    for (idx, mut p) in profiles.drain(..).enumerate() {
        p.id = p.id.trim().to_string();
        p.name = p.name.trim().to_string();
        p.preferred_account = p.preferred_account.trim().to_string();
        p.matcher.normalize();
        p.overrides.normalize();

        if p.name.is_empty() {
            p.name = p
                .matcher
                .ssids
                .first()
                .or_else(|| p.matcher.gateways.first())
                .or_else(|| p.matcher.subnets.first())
                .or_else(|| p.matcher.adapters.first())
                .cloned()
                .unwrap_or_else(|| {
                    if p.silent {
                        format!("静默情境 {}", idx + 1)
                    } else {
                        format!("情境 {}", idx + 1)
                    }
                });
        }

        // Skip exact duplicates (same id when explicit, or identical content).
        if out.iter().any(|existing| {
            existing.name == p.name
                && existing.enabled == p.enabled
                && existing.silent == p.silent
                && existing.matcher == p.matcher
                && existing.preferred_account == p.preferred_account
                && existing.overrides == p.overrides
                && (p.id.is_empty() || existing.id.eq_ignore_ascii_case(&p.id))
        }) {
            continue;
        }

        let base_id = if p.id.is_empty() {
            slugify_id(&p.name)
        } else {
            p.id.clone()
        };
        let unique_id = allocate_unique_id(&base_id, &mut seen_ids);
        p.id = unique_id;
        out.push(p);
    }

    *profiles = out;
}

pub fn evaluate_profiles(cfg: &Config, snap: &NetworkSnapshot) -> ProfileDecision {
    for p in &cfg.profiles {
        if !p.enabled || p.matcher.is_empty() {
            continue;
        }
        if !p.matcher.matches(snap) {
            continue;
        }
        let display_name = if p.name.trim().is_empty() {
            p.id.clone()
        } else {
            p.name.trim().to_string()
        };
        if p.silent {
            return ProfileDecision::Silent {
                profile_id: p.id.clone(),
                profile_name: display_name.clone(),
                reason: format!("已匹配静默情境「{display_name}」"),
            };
        }
        let effective_cfg = p.overrides.apply_to(cfg);
        return ProfileDecision::Active {
            profile_id: p.id.clone(),
            profile_name: display_name,
            effective_cfg,
            preferred_account: p.preferred_account.trim().to_string(),
        };
    }

    if cfg.profiles_only_matched {
        ProfileDecision::Silent {
            profile_id: String::new(),
            profile_name: String::new(),
            reason: "未命中已配置的校园网情境（仅匹配模式）".to_string(),
        }
    } else {
        ProfileDecision::Default {
            effective_cfg: cfg.clone(),
        }
    }
}

/// Suggests a `/24` subnet CIDR for a usable IPv4 address (e.g. `"10.10.12.34"` -> `"10.10.12.0/24"`).
pub fn suggest_subnet_cidr(ip: &str) -> Option<String> {
    let addr: Ipv4Addr = ip.trim().parse().ok()?;
    if addr.is_unspecified() || addr.is_loopback() || addr.is_link_local() {
        return None;
    }
    let [a, b, c, _] = addr.octets();
    Some(format!("{a}.{b}.{c}.0/24"))
}

fn match_ip_pattern(candidate: &str, pattern: &str) -> bool {
    let cand = candidate.trim();
    let pat = pattern.trim();
    if cand.is_empty() || pat.is_empty() {
        return false;
    }
    if let Some((net_str, prefix_str)) = pat.split_once('/') {
        let Ok(net_ip) = net_str.trim().parse::<Ipv4Addr>() else {
            return false;
        };
        let Ok(prefix_len) = prefix_str.trim().parse::<u32>() else {
            return false;
        };
        if prefix_len > 32 {
            return false;
        }
        let Ok(cand_ip) = cand.parse::<Ipv4Addr>() else {
            return false;
        };
        let mask: u32 = if prefix_len == 0 {
            0
        } else {
            !0u32 << (32 - prefix_len)
        };
        return (u32::from(cand_ip) & mask) == (u32::from(net_ip) & mask);
    }
    if let Ok(pat_ip) = pat.parse::<Ipv4Addr>() {
        return cand.parse::<Ipv4Addr>().is_ok_and(|c| c == pat_ip);
    }
    if pat.ends_with('.') {
        return cand.starts_with(pat);
    }
    cand == pat || cand.starts_with(&format!("{pat}."))
}

fn non_blank(s: &str) -> Option<&str> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

fn has_non_blank(list: &[String]) -> bool {
    list.iter().any(|s| !s.trim().is_empty())
}

fn normalize_string_list(list: &mut Vec<String>) {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::with_capacity(list.len());
    for item in list.drain(..) {
        let t = item.trim();
        if t.is_empty() {
            continue;
        }
        let key = t.to_lowercase();
        if seen.insert(key) {
            out.push(t.to_string());
        }
    }
    *list = out;
}

fn trim_opt_non_empty(opt: &mut Option<String>) {
    if let Some(ref mut s) = opt {
        let t = s.trim().to_string();
        if t.is_empty() {
            *opt = None;
        } else {
            *s = t;
        }
    }
}

fn slugify_id(name: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "profile".to_string()
    } else {
        out
    }
}

fn allocate_unique_id(base: &str, seen: &mut HashSet<String>) -> String {
    let base_clean = if base.trim().is_empty() {
        "profile"
    } else {
        base.trim()
    };
    if base_clean != "profile" && seen.insert(base_clean.to_ascii_lowercase()) {
        return base_clean.to_string();
    }
    let mut n = 1usize;
    loop {
        let cand = if base_clean == "profile" {
            format!("profile-{n}")
        } else {
            format!("{base_clean}-{}", n + 1)
        };
        if seen.insert(cand.to_ascii_lowercase()) {
            return cand;
        }
        n += 1;
    }
}
