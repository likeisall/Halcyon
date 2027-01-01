use serde::{Deserialize, Serialize};

use crate::accounts::Account;
use crate::config::Config;
use crate::engine::{DiagResult, EngineStatus};
use crate::portal::discovery::DiscoveryResult;
use crate::presets;
use crate::util::{format_local_datetime, now_unix_secs, sanitize_secrets};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PresetDiagSummary {
    pub builtin_count: usize,
    pub external_count: usize,
    pub override_count: usize,
    pub warnings_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactedConfig {
    pub preset_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub preset_origin: String,
    pub protocol: String,
    #[serde(default)]
    pub has_custom_rule: bool,
    pub portal_scheme: String,
    pub portal_host_masked: String,
    pub portal_port: u16,
    pub insecure_tls: bool,
    pub login_method: i32,
    pub account_prefix: String,
    pub terminal_type: i32,
    pub http_method: String,
    pub send_ipm: bool,
    pub has_wlan_user_ip: bool,
    pub has_wlan_user_mac: bool,
    pub has_wlan_ac_ip: bool,
    pub has_wlan_ac_name: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ac_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ruijie_service: String,
    pub js_version: String,
    pub interval_seconds: i32,
    pub login_retry_count: i32,
    pub post_login_wait_sec: i32,
    pub has_self_service_url: bool,
    pub profiles_count: usize,
    pub profiles_only_matched: bool,
    pub quiet_hours_enabled: bool,
    pub quiet_windows_count: usize,
    pub low_balance_enabled: bool,
    pub device_limit_policy: String,
    pub has_hook_on_login: bool,
    pub has_hook_on_offline: bool,
    #[serde(default)]
    pub web_panel_enabled: bool,
    #[serde(default)]
    pub web_password_set: bool,
    #[serde(default)]
    pub lan_follow_master: bool,
    #[serde(default)]
    pub lan_nodes_count: usize,
    pub ui_theme: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactedAccountSummary {
    pub index: usize,
    pub carrier: String,
    pub has_at_suffix: bool,
    pub has_password: bool,
    pub undecryptable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagBundle {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub daemon_mode: String,
    pub generated_at: String,
    pub config: RedactedConfig,
    #[serde(default)]
    pub presets: PresetDiagSummary,
    pub accounts: Vec<RedactedAccountSummary>,
    pub status: EngineStatus,
    pub diag: DiagResult,
    pub discovery: Option<DiscoveryResult>,
    pub logs: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
pub fn build_bundle(
    version: &str,
    daemon_mode: &str,
    cfg: &Config,
    accounts: &[Account],
    mut status: EngineStatus,
    mut diag: DiagResult,
    mut discovery: Option<DiscoveryResult>,
    raw_logs: &[String],
) -> DiagBundle {
    let mut secrets: Vec<String> = Vec::new();
    for a in accounts {
        if !a.password.is_empty() {
            secrets.push(a.password.clone());
            let enc: String = url::form_urlencoded::byte_serialize(a.password.as_bytes()).collect();
            if enc != a.password {
                secrets.push(enc);
            }
        }
        if let Some(ref ct) = a.preserved_ciphertext {
            if !ct.is_empty() {
                secrets.push(ct.clone());
            }
        }
        if a.id.len() >= 4 {
            secrets.push(a.id.clone());
            let enc: String = url::form_urlencoded::byte_serialize(a.id.as_bytes()).collect();
            if enc != a.id {
                secrets.push(enc);
            }
        }
        if a.full.len() >= 4 {
            secrets.push(a.full.clone());
            let enc: String = url::form_urlencoded::byte_serialize(a.full.as_bytes()).collect();
            if enc != a.full {
                secrets.push(enc);
            }
        }
        if a.name.chars().count() >= 2 && a.name != "主账号" && !a.name.starts_with("账号") {
            secrets.push(a.name.clone());
        }
    }
    if !cfg.portal_host.is_empty() {
        secrets.push(cfg.portal_host.clone());
    }
    if !cfg.wlan_user_ip.is_empty() {
        secrets.push(cfg.wlan_user_ip.clone());
    }
    if !cfg.wlan_user_mac.is_empty() {
        secrets.push(cfg.wlan_user_mac.clone());
    }
    if !cfg.wlan_ac_ip.is_empty() {
        secrets.push(cfg.wlan_ac_ip.clone());
    }
    if !cfg.wlan_ac_name.is_empty() {
        secrets.push(cfg.wlan_ac_name.clone());
    }
    if !cfg.hook_on_login.trim().is_empty() {
        secrets.push(cfg.hook_on_login.trim().to_string());
    }
    if !cfg.hook_on_offline.trim().is_empty() {
        secrets.push(cfg.hook_on_offline.trim().to_string());
    }
    if !cfg.web_password_hash.trim().is_empty() {
        secrets.push(cfg.web_password_hash.trim().to_string());
    }
    if !cfg.web_listen.trim().is_empty() {
        secrets.push(cfg.web_listen.trim().to_string());
    }
    if !cfg.lan_master_password.trim().is_empty() {
        secrets.push(cfg.lan_master_password.trim().to_string());
    }
    push_url_and_host(&mut secrets, &cfg.lan_master_url);
    for node in &cfg.lan_nodes {
        if !node.password.trim().is_empty() {
            secrets.push(node.password.trim().to_string());
        }
        push_url_and_host(&mut secrets, &node.url);
    }
    for w in &cfg.quiet_windows {
        let wn = w.name.trim();
        if wn.chars().count() >= 2 {
            secrets.push(wn.to_string());
        }
    }
    push_url_and_host(&mut secrets, &cfg.self_service_url);
    for p in &cfg.profiles {
        // Profile ids are slugs of the SSID/name (e.g. `silent-tust-wifi`), names and adapter
        // names are user-chosen: all of them can leak the network identity.
        for s in [p.id.trim(), p.name.trim()] {
            if s.chars().count() >= 2 {
                secrets.push(s.to_string());
            }
        }
        for s in &p.matcher.adapters {
            if s.trim().chars().count() >= 2 {
                secrets.push(s.trim().to_string());
            }
        }
        if let Some(ref u) = p.overrides.self_service_url {
            push_url_and_host(&mut secrets, u);
        }
        // Hosts/AC values that arrive via `preset_id` (not spelled out in the overrides).
        let merged = p.overrides.apply_to(cfg);
        for s in [&merged.portal_host, &merged.wlan_ac_ip, &merged.wlan_ac_name] {
            if !s.trim().is_empty() {
                secrets.push(s.trim().to_string());
            }
        }
        push_url_and_host(&mut secrets, &merged.self_service_url);
        for s in &p.matcher.ssids {
            if !s.trim().is_empty() {
                secrets.push(s.trim().to_string());
            }
        }
        for s in &p.matcher.gateways {
            if !s.trim().is_empty() {
                secrets.push(s.trim().to_string());
            }
        }
        for s in &p.matcher.subnets {
            if !s.trim().is_empty() {
                secrets.push(s.trim().to_string());
            }
        }
        if let Some(ref h) = p.overrides.portal_host {
            if !h.trim().is_empty() {
                secrets.push(h.trim().to_string());
            }
        }
        if let Some(ref ip) = p.overrides.wlan_ac_ip {
            if !ip.trim().is_empty() {
                secrets.push(ip.trim().to_string());
            }
        }
        if let Some(ref name) = p.overrides.wlan_ac_name {
            if !name.trim().is_empty() {
                secrets.push(name.trim().to_string());
            }
        }
        if !p.preferred_account.trim().is_empty() {
            let pref = p.preferred_account.trim();
            secrets.push(pref.to_string());
            let enc: String = url::form_urlencoded::byte_serialize(pref.as_bytes()).collect();
            if enc != pref {
                secrets.push(enc);
            }
        }
    }
    if !status.ip.is_empty() {
        secrets.push(status.ip.clone());
    }
    push_url_and_host(&mut secrets, &status.follow_master_url);
    if !status.follow_master_host.trim().is_empty() {
        secrets.push(status.follow_master_host.trim().to_string());
    }
    if let Some(portal_host) = extract_authority_host(&status.portal) {
        if !portal_host.is_empty() {
            secrets.push(portal_host);
        }
    }
    if let Some(ref d) = discovery {
        if !d.portal_host.is_empty() {
            secrets.push(d.portal_host.clone());
        }
        push_url_and_host(&mut secrets, &d.self_service_url);
        if !d.wlan_ac_ip.is_empty() {
            secrets.push(d.wlan_ac_ip.clone());
        }
        if !d.wlan_ac_name.is_empty() {
            secrets.push(d.wlan_ac_name.clone());
        }
        if !d.wlan_user_ip.is_empty() {
            secrets.push(d.wlan_user_ip.clone());
        }
        if !d.wlan_user_mac.is_empty() {
            secrets.push(d.wlan_user_mac.clone());
        }
    }
    // Redact identifiers, filenames, and hosts of external/override presets so private campus info never leaks.
    for ep in presets::all().into_iter().filter(|p| p.is_external()) {
        for s in [
            ep.id.trim(),
            ep.name.trim(),
            ep.display_name().trim(),
            ep.source_file.trim(),
            ep.portal_host.trim(),
        ] {
            if s.chars().count() >= 2 {
                secrets.push(s.to_string());
            }
        }
    }
    // Longest first so shorter substrings don't break replacement of longer IDs/passwords.
    secrets.sort_by_key(|a| std::cmp::Reverse(a.len()));
    secrets.dedup();

    let redact_query_params = |s: &str| -> String {
        static PARAM_RE: std::sync::OnceLock<regex_lite::Regex> = std::sync::OnceLock::new();
        let re = PARAM_RE.get_or_init(|| {
            regex_lite::Regex::new(
                r#"(?i)([?&](?:wlan_?user_?ip|wlan_?user_?mac|wlan_?ac_?ip|wlan_?ac_?name|nasip|user_?ip|usermac|mac|ip|user_?account|account|username|userId|userIndex|uid|chksum|info)=)[^&\s"'<>]*"#,
            )
            .unwrap()
        });
        re.replace_all(s, "${1}***").into_owned()
    };
    let redact_hook_lines = |s: &str| -> String {
        static HOOK_LOG_RE: std::sync::OnceLock<regex_lite::Regex> = std::sync::OnceLock::new();
        let re = HOOK_LOG_RE.get_or_init(|| {
            regex_lite::Regex::new(r"(触发事件脚本（event=(?:login|offline)）：).*").unwrap()
        });
        re.replace_all(s, "${1}***").into_owned()
    };
    let redact_user_paths = |s: &str| -> String {
        static USER_PATH_RE: std::sync::OnceLock<regex_lite::Regex> = std::sync::OnceLock::new();
        let re = USER_PATH_RE.get_or_init(|| {
            regex_lite::Regex::new(r#"(?i)((?:[A-Za-z]:\\Users\\|/Users/|/home/))[^\\/\s"'<>）)]+"#)
                .unwrap()
        });
        re.replace_all(s, "${1}***").into_owned()
    };
    let redact_dns_suffix = |s: &str| -> String {
        static DNS_RE: std::sync::OnceLock<regex_lite::Regex> = std::sync::OnceLock::new();
        let re = DNS_RE.get_or_init(|| {
            regex_lite::Regex::new(r"(DNS 后缀\s*[（(])[^）)\s]+([）)])").unwrap()
        });
        re.replace_all(s, "${1}***${2}").into_owned()
    };
    let redact = |s: &str| -> String {
        let mut out = redact_dns_suffix(&redact_user_paths(&redact_hook_lines(
            &redact_query_params(&sanitize_secrets(s)),
        )));
        for sec in &secrets {
            if !sec.is_empty() {
                out = replace_ci(&out, sec.as_str(), "***");
            }
        }
        out
    };

    status.account = redact(&status.account);
    status.account_full = redact(&status.account_full);
    status.account_text = redact(&status.account_text);
    status.ip = mask_ip(&status.ip);
    status.portal = mask_authority(&status.portal);
    if !status.active_profile_id.is_empty() {
        status.active_profile_id = "***".to_string();
    }
    if !status.active_profile_name.is_empty() {
        status.active_profile_name = "***".to_string();
    }
    status.profile_reason = redact(&status.profile_reason);
    status.quiet_reason = redact(&status.quiet_reason);
    status.follow_master_url = redact(&status.follow_master_url);
    if !status.follow_master_host.is_empty() {
        status.follow_master_host = "***".to_string();
    }
    status.follow_master_text = redact(&status.follow_master_text);
    for att in &mut status.last_attempts {
        att.name = redact(&att.name);
        att.full = "***".to_string();
        att.reason = redact(&att.reason);
    }

    for pr in &mut diag.probe_results {
        pr.url = redact(&pr.url);
        pr.reason = redact(&pr.reason);
        pr.redirect_url = redact(&pr.redirect_url);
    }
    for sc in &mut diag.self_check {
        *sc = redact(sc);
    }

    if let Some(ref mut d) = discovery {
        d.portal_host = mask_host(&d.portal_host);
        d.wlan_user_ip = mask_ip(&d.wlan_user_ip);
        d.wlan_ac_ip = mask_ip(&d.wlan_ac_ip);
        d.wlan_ac_name = if d.wlan_ac_name.is_empty() {
            String::new()
        } else {
            "***".to_string()
        };
        d.wlan_user_mac = if d.wlan_user_mac.is_empty() {
            String::new()
        } else {
            "***".to_string()
        };
        d.self_service_url = if d.self_service_url.is_empty() {
            String::new()
        } else {
            "(configured)".to_string()
        };
        if !d.self_service_source.is_empty() {
            d.self_service_source = redact(&d.self_service_source);
        }
        if !d.matched_preset_id.is_empty()
            && presets::find(&d.matched_preset_id).is_none_or(|p| p.is_external())
        {
            d.matched_preset_id = "(external)".to_string();
            if !d.matched_preset_name.is_empty() {
                d.matched_preset_name = "***".to_string();
            }
        }
        for n in &mut d.notes {
            *n = redact(n);
        }
        for w in &mut d.protocol_warnings {
            *w = redact(w);
        }
    }

    let logs = raw_logs.iter().map(|l| redact(l)).collect();
    let acct_summary = accounts
        .iter()
        .enumerate()
        .map(|(i, a)| RedactedAccountSummary {
            index: i,
            carrier: a.carrier.clone(),
            has_at_suffix: a.full.contains('@'),
            has_password: !a.password.is_empty(),
            undecryptable: a.has_undecryptable_password(),
        })
        .collect();

    let preset_report = presets::load_report();
    let preset_origin = if cfg.preset_id.trim().is_empty() {
        String::new()
    } else {
        presets::find(&cfg.preset_id)
            .map(|p| p.origin)
            .unwrap_or_default()
    };
    let redacted_preset_id = if cfg.preset_id.trim().is_empty() {
        String::new()
    } else if preset_origin == presets::ORIGIN_BUILTIN {
        cfg.preset_id.clone()
    } else {
        "(external)".to_string()
    };

    DiagBundle {
        version: version.to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        daemon_mode: daemon_mode.to_string(),
        generated_at: format_local_datetime(now_unix_secs()),
        config: RedactedConfig {
            preset_id: redacted_preset_id,
            preset_origin,
            protocol: cfg.protocol.clone(),
            has_custom_rule: cfg.custom_rule.is_some(),
            portal_scheme: cfg.portal_scheme.clone(),
            portal_host_masked: mask_host(&cfg.portal_host),
            portal_port: cfg.portal_port,
            insecure_tls: cfg.insecure_tls,
            login_method: cfg.login_method,
            account_prefix: cfg.account_prefix.clone(),
            terminal_type: cfg.terminal_type,
            http_method: cfg.http_method.clone(),
            send_ipm: cfg.send_ipm,
            has_wlan_user_ip: !cfg.wlan_user_ip.is_empty(),
            has_wlan_user_mac: !cfg.wlan_user_mac.is_empty(),
            has_wlan_ac_ip: !cfg.wlan_ac_ip.is_empty(),
            has_wlan_ac_name: !cfg.wlan_ac_name.is_empty(),
            ac_id: cfg.ac_id.clone(),
            ruijie_service: cfg.ruijie_service.clone(),
            js_version: cfg.js_version.clone(),
            interval_seconds: cfg.interval_seconds,
            login_retry_count: cfg.login_retry_count,
            post_login_wait_sec: cfg.post_login_wait_sec,
            has_self_service_url: !cfg.self_service_url.is_empty(),
            profiles_count: cfg.profiles.len(),
            profiles_only_matched: cfg.profiles_only_matched,
            quiet_hours_enabled: cfg.quiet_hours_enabled,
            quiet_windows_count: cfg.quiet_windows.len(),
            low_balance_enabled: cfg.low_balance_enabled,
            device_limit_policy: cfg.device_limit_policy.clone(),
            has_hook_on_login: !cfg.hook_on_login.trim().is_empty(),
            has_hook_on_offline: !cfg.hook_on_offline.trim().is_empty(),
            web_panel_enabled: !cfg.web_listen.trim().is_empty(),
            web_password_set: crate::webauth::is_valid_password_hash(&cfg.web_password_hash),
            lan_follow_master: cfg.lan_follow_master,
            lan_nodes_count: cfg.lan_nodes.len(),
            ui_theme: cfg.ui_theme.clone(),
        },
        presets: PresetDiagSummary {
            builtin_count: preset_report.builtin_count,
            external_count: preset_report.external_count,
            override_count: preset_report.override_count,
            warnings_count: preset_report.warnings.len(),
        },
        accounts: acct_summary,
        status,
        diag,
        discovery,
        logs,
    }
}

fn push_url_and_host(secrets: &mut Vec<String>, raw: &str) {
    let t = raw.trim();
    if t.is_empty() {
        return;
    }
    secrets.push(t.to_string());
    let parsed = url::Url::parse(t)
        .ok()
        .filter(|u| u.host_str().is_some())
        .or_else(|| {
            if t.contains("://") {
                None
            } else {
                url::Url::parse(&format!("http://{t}")).ok()
            }
        });
    if let Some(u) = parsed {
        if let Some(h) = u.host_str() {
            if !h.is_empty() {
                secrets.push(h.to_string());
                let bare = h.trim_matches(['[', ']']);
                if !bare.is_empty() && bare != h {
                    secrets.push(bare.to_string());
                }
                if let Some(port) = u.port() {
                    secrets.push(format!("{h}:{port}"));
                }
            }
        }
    }
}

/// Case-insensitive (ASCII folding) substring replacement that never panics on UTF-8 boundaries.
fn replace_ci(hay: &str, needle: &str, rep: &str) -> String {
    let nb = needle.as_bytes();
    let hb = hay.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return hay.to_string();
    }
    let mut out = String::with_capacity(hay.len());
    let mut last = 0usize;
    let mut i = 0usize;
    while i + nb.len() <= hb.len() {
        if hay.is_char_boundary(i)
            && hay.is_char_boundary(i + nb.len())
            && hb[i..i + nb.len()].eq_ignore_ascii_case(nb)
        {
            out.push_str(&hay[last..i]);
            out.push_str(rep);
            i += nb.len();
            last = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&hay[last..]);
    out
}

fn mask_ip(ip: &str) -> String {
    let t = ip.trim();
    if t.is_empty() {
        return String::new();
    }
    let parts: Vec<&str> = t.split('.').collect();
    if parts.len() == 4 {
        return format!("{}.{}.*.*", parts[0], parts[1]);
    }
    "***".to_string()
}

fn mask_host(host: &str) -> String {
    let t = host.trim();
    if t.is_empty() {
        return String::new();
    }
    if t.parse::<std::net::Ipv4Addr>().is_ok() {
        return mask_ip(t);
    }
    let parts: Vec<&str> = t.split('.').collect();
    if parts.len() >= 2 {
        return format!("***.{}", parts[parts.len() - 1]);
    }
    "***".to_string()
}

fn extract_authority_host(auth: &str) -> Option<String> {
    let t = auth.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(rest) = t.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return Some(host.to_string());
        }
    }
    if let Some((host, port)) = t.rsplit_once(':') {
        if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            return Some(host.to_string());
        }
    }
    Some(t.to_string())
}

fn mask_authority(auth: &str) -> String {
    let t = auth.trim();
    if t.is_empty() {
        return String::new();
    }
    if let Some(rest) = t.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            return format!("{}{}", mask_host(host), tail);
        }
    }
    if let Some((host, port)) = t.rsplit_once(':') {
        if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            return format!("{}:{}", mask_host(host), port);
        }
    }
    mask_host(t)
}
