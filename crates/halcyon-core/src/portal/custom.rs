use std::collections::BTreeMap;

use base64::Engine as _;
use regex_lite::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::Config;
use crate::portal::srun::{md5, sha1_hex};
use crate::portal::{
    default_portal_agent, read_response, Adapter, LoginRequest, PortalConfigInfo, PortalResult,
    PortalSessionInfo,
};
use crate::util::{
    build_query, format_mac_dash, ipv4_to_hex, normalize_mac, now_unix_secs, percent_encode,
    random_u32, sanitize_secrets, unwrap_jsonp,
};

const MAX_PATH_LEN: usize = 512;
const MAX_REGEX_LEN: usize = 256;
const MAX_HEADERS: usize = 16;
const MAX_EXTRACTS: usize = 16;
const MAX_TEMPLATE_LEN: usize = 8192;
const MAX_EXTRACT_VALUE_BYTES: usize = 4096;
const MAX_RENDERED_BYTES: usize = 65_536;
const MAX_MSG_CHARS: usize = 240;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomPreLoginStep {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub query: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extract: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomRequestRule {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub query: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub body_template: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub success_status: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub success_contains: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub success_regex: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub success_json: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub already_online_contains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hard_fail_contains: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub msg_json_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub msg_regex: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomStatusRule {
    pub path: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub query: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub online_contains: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub online_regex: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub online_json: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uid_json_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub uid_regex: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomDetectRule {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body_contains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_contains: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomPortalRule {
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_login: Option<CustomPreLoginStep>,
    pub login: CustomRequestRule,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logout: Option<CustomRequestRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<CustomStatusRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detect: Option<CustomDetectRule>,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

impl CustomPortalRule {
    pub fn validate(&self) -> Result<(), String> {
        if self.version != 0 && self.version != 1 {
            return Err(format!("custom_rule.version 不支持：{}（当前仅支持 1）", self.version));
        }
        if let Some(ref pre) = self.pre_login {
            validate_rel_path(&pre.path, "custom_rule.pre_login.path")?;
            validate_method(&pre.method, &["", "get", "post"], "custom_rule.pre_login.method")?;
            validate_headers(&pre.headers, "custom_rule.pre_login.headers")?;
            if pre.extract.len() > MAX_EXTRACTS {
                return Err(format!("custom_rule.pre_login.extract 条目超过上限（{MAX_EXTRACTS}）"));
            }
            for (var, pat) in &pre.extract {
                let vn = var.trim();
                if vn.is_empty()
                    || vn.len() > 48
                    || !vn.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return Err(format!("custom_rule.pre_login.extract 变量名无效：{var}"));
                }
                validate_regex(pat, &format!("custom_rule.pre_login.extract.{vn}"))?;
            }
        }
        validate_request_rule(&self.login, "custom_rule.login", true)?;
        if let Some(ref lo) = self.logout {
            validate_request_rule(lo, "custom_rule.logout", false)?;
        }
        if let Some(ref st) = self.status {
            validate_rel_path(&st.path, "custom_rule.status.path")?;
            validate_headers(&st.headers, "custom_rule.status.headers")?;
            if !st.online_regex.trim().is_empty() {
                validate_regex(&st.online_regex, "custom_rule.status.online_regex")?;
            }
            if !st.uid_regex.trim().is_empty() {
                validate_regex(&st.uid_regex, "custom_rule.status.uid_regex")?;
            }
            if st.online_contains.is_empty()
                && st.online_regex.trim().is_empty()
                && st.online_json.is_empty()
            {
                return Err("custom_rule.status 至少需要配置 online_contains / online_regex / online_json 之一".to_string());
            }
        }
        if let Some(ref det) = self.detect {
            if det.paths.len() > 8 {
                return Err("custom_rule.detect.paths 最多允许 8 条路径".to_string());
            }
            for p in &det.paths {
                validate_rel_path(p, "custom_rule.detect.paths")?;
            }
            if det.body_contains.is_empty() && det.redirect_contains.is_empty() {
                return Err("custom_rule.detect 至少需要配置 body_contains 或 redirect_contains".to_string());
            }
        }
        Ok(())
    }
}

fn validate_rel_path(path: &str, field: &str) -> Result<(), String> {
    let p = path.trim();
    if p.is_empty() {
        return Err(format!("{field} 不能为空"));
    }
    if p.len() > MAX_PATH_LEN {
        return Err(format!("{field} 长度超过上限（{MAX_PATH_LEN}）"));
    }
    if !p.starts_with('/') || p.starts_with("//") {
        return Err(format!("{field} 必须是以单个 '/' 开头的站内相对路径"));
    }
    if p.contains("://") || p.contains("..") || p.contains('#') {
        return Err(format!("{field} 不能包含协议头、锚点（#）或路径穿越（..）"));
    }
    if p.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(format!("{field} 不能包含空白、控制或非 ASCII 字符"));
    }
    Ok(())
}

fn validate_method(method: &str, allowed: &[&str], field: &str) -> Result<(), String> {
    let m = method.trim().to_ascii_lowercase();
    if !allowed.iter().any(|&a| a == m) {
        return Err(format!("{field} 不支持的方法：{method}"));
    }
    Ok(())
}

fn validate_headers(headers: &BTreeMap<String, String>, field: &str) -> Result<(), String> {
    if headers.len() > MAX_HEADERS {
        return Err(format!("{field} 数量超过上限（{MAX_HEADERS}）"));
    }
    for (k, v) in headers {
        let kn = k.trim();
        if kn.is_empty()
            || !kn
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("{field} 包含非法请求头名称：{k}"));
        }
        if matches!(
            kn.to_ascii_lowercase().as_str(),
            "host" | "content-length" | "transfer-encoding" | "connection" | "te" | "upgrade"
        ) {
            return Err(format!("{field} 禁止覆写 {kn} 请求头"));
        }
        if v.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
            return Err(format!("{field}.{kn} 包含非法控制或非 ASCII 字符"));
        }
    }
    Ok(())
}

fn validate_regex(pat: &str, field: &str) -> Result<(), String> {
    let p = pat.trim();
    if p.is_empty() {
        return Err(format!("{field} 正则表达式不能为空"));
    }
    if p.len() > MAX_REGEX_LEN {
        return Err(format!("{field} 正则长度超过上限（{MAX_REGEX_LEN}）"));
    }
    Regex::new(p).map_err(|e| format!("{field} 正则语法无效：{e}"))?;
    Ok(())
}

fn validate_request_rule(
    rule: &CustomRequestRule,
    prefix: &str,
    require_matcher: bool,
) -> Result<(), String> {
    validate_rel_path(&rule.path, &format!("{prefix}.path"))?;
    validate_method(
        &rule.method,
        &["", "get", "post", "post_json"],
        &format!("{prefix}.method"),
    )?;
    validate_headers(&rule.headers, &format!("{prefix}.headers"))?;
    if rule.body_template.len() > MAX_TEMPLATE_LEN {
        return Err(format!("{prefix}.body_template 长度超过上限（{MAX_TEMPLATE_LEN}）"));
    }
    if !rule.success_regex.trim().is_empty() {
        validate_regex(&rule.success_regex, &format!("{prefix}.success_regex"))?;
    }
    if !rule.msg_regex.trim().is_empty() {
        validate_regex(&rule.msg_regex, &format!("{prefix}.msg_regex"))?;
    }
    if require_matcher
        && rule.success_status.is_empty()
        && rule.success_contains.is_empty()
        && rule.success_regex.trim().is_empty()
        && rule.success_json.is_empty()
    {
        return Err(format!(
            "{prefix} 至少需要配置一种成功判定条件（success_contains / success_regex / success_json / success_status）"
        ));
    }
    Ok(())
}

pub struct CustomRuleAdapter {
    cfg: Config,
    rule: Option<CustomPortalRule>,
    agent: ureq::Agent,
}

impl CustomRuleAdapter {
    pub fn new(cfg: Config, agent: Option<ureq::Agent>) -> Self {
        let a = agent.unwrap_or_else(|| default_portal_agent(cfg.insecure_tls));
        let rule = cfg.custom_rule.clone().or_else(|| {
            if !cfg.preset_id.is_empty() {
                crate::presets::find(&cfg.preset_id).and_then(|p| p.custom_rule)
            } else {
                None
            }
        });
        Self {
            cfg,
            rule,
            agent: a,
        }
    }

    fn require_rule(&self) -> Result<&CustomPortalRule, String> {
        let r = self
            .rule
            .as_ref()
            .ok_or_else(|| "未配置自定义协议规则（custom_rule），请先导入或选择包含规则的外部预设".to_string())?;
        r.validate()?;
        Ok(r)
    }

    fn prefixed_account(&self, raw: &str) -> String {
        let p = self.cfg.account_prefix.trim();
        if p.is_empty() || p.eq_ignore_ascii_case("auto") || p.eq_ignore_ascii_case("none") || p == "0" {
            raw.to_string()
        } else {
            format!("{p}{raw}")
        }
    }

    fn build_vars(
        &self,
        account_raw: &str,
        password: &str,
        ip: &str,
        mac: &str,
    ) -> (BTreeMap<String, String>, Vec<String>) {
        let account = self.prefixed_account(account_raw);
        let password_b64 = base64::engine::general_purpose::STANDARD.encode(password.as_bytes());
        let password_md5 = hex_lower(&md5(password.as_bytes()));
        let password_sha1 = sha1_hex(password.as_bytes());
        let mac_clean = normalize_mac(mac);
        let mac_dash = format_mac_dash(&mac_clean, false);
        let mac_colon = format_mac_colon(&mac_clean);
        let ip_hex = ipv4_to_hex(ip);

        let mut vars = BTreeMap::new();
        vars.insert("account".into(), account);
        vars.insert("account_raw".into(), account_raw.to_string());
        vars.insert("password".into(), password.to_string());
        vars.insert("password_b64".into(), password_b64.clone());
        vars.insert("password_md5".into(), password_md5.clone());
        vars.insert("password_sha1".into(), password_sha1.clone());
        vars.insert("ip".into(), ip.to_string());
        vars.insert("ip_hex".into(), ip_hex);
        vars.insert("mac".into(), mac_clean);
        vars.insert("mac_dash".into(), mac_dash);
        vars.insert("mac_colon".into(), mac_colon);
        vars.insert("ac_ip".into(), self.cfg.wlan_ac_ip.clone());
        vars.insert("ac_name".into(), self.cfg.wlan_ac_name.clone());
        vars.insert("ac_id".into(), self.cfg.ac_id.clone());
        vars.insert("service".into(), self.cfg.ruijie_service.clone());
        vars.insert("portal_host".into(), self.cfg.portal_host.clone());
        vars.insert("portal_port".into(), self.cfg.portal_port.to_string());
        vars.insert("portal_scheme".into(), self.cfg.portal_scheme.clone());
        vars.insert("portal_base".into(), self.cfg.portal_base_url());
        vars.insert("timestamp".into(), now_unix_secs().to_string());
        vars.insert("random".into(), random_u32().to_string());

        let mut secrets = Vec::new();
        if !password.is_empty() {
            secrets.push(password.to_string());
            let enc = percent_encode(password);
            if enc != password {
                secrets.push(enc);
            }
            secrets.push(password_b64);
            secrets.push(password_md5);
            secrets.push(password_sha1);
        }
        (vars, secrets)
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_http(
        &self,
        method: &str,
        path: &str,
        headers: &BTreeMap<String, String>,
        query: &BTreeMap<String, String>,
        params: &BTreeMap<String, String>,
        body_template: &str,
        cookie_header: Option<&str>,
        vars: &BTreeMap<String, String>,
        secrets: &[String],
    ) -> Result<(u16, Option<String>, Vec<String>, String), String> {
        let base = self.cfg.portal_base_url();
        if base.is_empty() {
            return Err("门户地址未配置".to_string());
        }
        let m = if method.trim().is_empty() {
            "post"
        } else {
            method.trim()
        }
        .to_ascii_lowercase();

        let rendered_path = render_template(path.trim(), vars, false)?;
        validate_rel_path(&rendered_path, "custom_rule rendered path")?;

        let mut rendered_headers: Vec<(String, String)> = Vec::with_capacity(headers.len() + 1);
        let mut has_cookie = false;
        let mut has_ct = false;
        for (k, v) in headers {
            let kn = k.trim();
            if kn.eq_ignore_ascii_case("cookie") {
                has_cookie = true;
            }
            if kn.eq_ignore_ascii_case("content-type") {
                has_ct = true;
            }
            let rv = render_template(v, vars, false)?;
            if rv.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
                return Err(format!("自定义规则请求头 {kn} 渲染结果包含非法字符"));
            }
            rendered_headers.push((kn.to_string(), rv));
        }
        if !has_cookie {
            if let Some(ck) = cookie_header {
                if !ck.is_empty() && !ck.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
                    rendered_headers.push(("Cookie".to_string(), ck.to_string()));
                }
            }
        }

        let mut q_pairs: Vec<(String, String)> = Vec::with_capacity(query.len() + params.len());
        for (k, v) in query {
            q_pairs.push((k.clone(), render_template(v, vars, false)?));
        }
        if m == "get" {
            for (k, v) in params {
                q_pairs.push((k.clone(), render_template(v, vars, false)?));
            }
        }
        let mut url = format!("{base}{rendered_path}");
        if !q_pairs.is_empty() {
            let ref_pairs: Vec<(&str, &str)> = q_pairs
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let sep = if url.contains('?') { '&' } else { '?' };
            url.push(sep);
            url.push_str(&build_query(&ref_pairs));
        }

        let resp_res = if m == "get" {
            let mut req = self.agent.get(&url);
            for (k, v) in &rendered_headers {
                req = req.set(k, v);
            }
            req.call()
        } else if m == "post_json" {
            let body = if !body_template.trim().is_empty() {
                render_template(body_template, vars, true)?
            } else {
                let mut map = serde_json::Map::new();
                for (k, v) in params {
                    map.insert(k.clone(), Value::String(render_template(v, vars, false)?));
                }
                serde_json::to_string(&Value::Object(map)).unwrap_or_else(|_| "{}".to_string())
            };
            let mut req = self.agent.post(&url);
            for (k, v) in &rendered_headers {
                req = req.set(k, v);
            }
            if !has_ct {
                req = req.set("Content-Type", "application/json; charset=utf-8");
            }
            req.send_string(&body)
        } else {
            let body = if !body_template.trim().is_empty() {
                render_template(body_template, vars, false)?
            } else {
                let mut rendered: Vec<(String, String)> = Vec::with_capacity(params.len());
                for (k, v) in params {
                    rendered.push((k.clone(), render_template(v, vars, false)?));
                }
                let refs: Vec<(&str, &str)> = rendered
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                build_query(&refs)
            };
            let mut req = self.agent.post(&url);
            for (k, v) in &rendered_headers {
                req = req.set(k, v);
            }
            if !has_ct {
                req = req.set("Content-Type", "application/x-www-form-urlencoded");
            }
            req.send_string(&body)
        };

        let resp = match resp_res {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => return Err(scrub_secrets(&sanitize_secrets(&e.to_string()), secrets)),
        };
        let set_cookies: Vec<String> = resp
            .all("Set-Cookie")
            .into_iter()
            .filter_map(|raw| raw.split(';').next().map(|pair| pair.trim().to_string()))
            .filter(|pair| pair.contains('=') && !pair.bytes().any(|b| !(0x20..0x7f).contains(&b)))
            .collect();
        let (status, loc, text) =
            read_response(resp).map_err(|e| scrub_secrets(&sanitize_secrets(&e), secrets))?;
        Ok((status, loc, set_cookies, text))
    }

    fn run_pre_login(
        &self,
        step: &CustomPreLoginStep,
        vars: &mut BTreeMap<String, String>,
        secrets: &[String],
    ) -> Result<Option<String>, String> {
        let method = if step.method.trim().is_empty() {
            "get"
        } else {
            step.method.trim()
        };
        let empty = BTreeMap::new();
        let (status, loc, set_cookies, body) = self.execute_http(
            method,
            &step.path,
            &step.headers,
            &step.query,
            &empty,
            "",
            None,
            vars,
            secrets,
        )?;
        if status >= 400 {
            return Err(format!("自定义规则前置请求（pre_login）返回 HTTP {status}"));
        }
        let combined = match loc {
            Some(ref l) if !l.is_empty() => format!("{l}\n{body}"),
            _ => body,
        };
        for (var_name, pat) in &step.extract {
            if let Ok(re) = Regex::new(pat.trim()) {
                if let Some(caps) = re.captures(&combined) {
                    let raw_val = caps
                        .get(1)
                        .or_else(|| caps.get(0))
                        .map(|m| m.as_str())
                        .unwrap_or("");
                    let capped = truncate_utf8_bytes(raw_val, MAX_EXTRACT_VALUE_BYTES);
                    vars.insert(var_name.trim().to_string(), capped);
                }
            }
        }
        if set_cookies.is_empty() {
            Ok(None)
        } else {
            Ok(Some(set_cookies.join("; ")))
        }
    }
}

impl Adapter for CustomRuleAdapter {
    fn name(&self) -> &'static str {
        "自定义规则 (custom)"
    }

    fn login(&self, req: &LoginRequest<'_>) -> Result<PortalResult, String> {
        let rule = self.require_rule()?;
        let (mut vars, secrets) = self.build_vars(req.account_full, req.password, req.ip, req.mac);
        let pre_cookie = if let Some(ref pre) = rule.pre_login {
            self.run_pre_login(pre, &mut vars, &secrets)?
        } else {
            None
        };
        let (status, loc, _, body) = self.execute_http(
            &rule.login.method,
            &rule.login.path,
            &rule.login.headers,
            &rule.login.query,
            &rule.login.params,
            &rule.login.body_template,
            pre_cookie.as_deref(),
            &vars,
            &secrets,
        )?;
        Ok(evaluate_request_response(
            &rule.login,
            status,
            loc.as_deref(),
            &body,
            &secrets,
            "认证成功",
            "认证未通过",
        ))
    }

    fn logout(&self, ip: &str, mac: &str) -> Result<PortalResult, String> {
        let rule = self.require_rule()?;
        let Some(ref lo) = rule.logout else {
            return Err("当前自定义规则未配置注销接口（custom_rule.logout）".to_string());
        };
        let (vars, secrets) = self.build_vars("", "", ip, mac);
        let method = if lo.method.trim().is_empty() {
            "get"
        } else {
            lo.method.trim()
        };
        let (status, loc, _, body) = self.execute_http(
            method,
            &lo.path,
            &lo.headers,
            &lo.query,
            &lo.params,
            &lo.body_template,
            None,
            &vars,
            &secrets,
        )?;
        let mut effective = lo.clone();
        if effective.success_status.is_empty()
            && effective.success_contains.is_empty()
            && effective.success_regex.trim().is_empty()
            && effective.success_json.is_empty()
        {
            effective.success_status = vec![200, 302];
        }
        Ok(evaluate_request_response(
            &effective,
            status,
            loc.as_deref(),
            &body,
            &secrets,
            "已注销",
            "注销失败",
        ))
    }

    fn load_config(&self) -> Result<PortalConfigInfo, String> {
        Ok(PortalConfigInfo {
            login_method: self.cfg.login_method,
            en_md5: 0,
            account_prefix: 0,
        })
    }

    fn session_status(&self) -> Option<PortalSessionInfo> {
        let rule = self.require_rule().ok()?;
        let st_rule = rule.status.as_ref()?;
        let (vars, secrets) = self.build_vars("", "", &self.cfg.wlan_user_ip, &self.cfg.wlan_user_mac);
        let empty = BTreeMap::new();
        let (status, loc, _, body) = self
            .execute_http(
                "get",
                &st_rule.path,
                &st_rule.headers,
                &st_rule.query,
                &empty,
                "",
                None,
                &vars,
                &secrets,
            )
            .ok()?;
        if status >= 400 {
            return None;
        }
        let haystack = combine_body_and_loc(&body, loc.as_deref());
        let json_val = parse_json_or_jsonp(&body);

        let mut online = true;
        if !st_rule.online_json.is_empty() {
            online &= json_matches(json_val.as_ref(), &st_rule.online_json);
        }
        if !st_rule.online_contains.is_empty() {
            online &= contains_any_ci(&haystack, &st_rule.online_contains);
        }
        if !st_rule.online_regex.trim().is_empty() {
            online &= Regex::new(st_rule.online_regex.trim())
                .map(|re| re.is_match(&haystack))
                .unwrap_or(false);
        }

        let uid = extract_field(
            json_val.as_ref(),
            &haystack,
            &st_rule.uid_json_path,
            &st_rule.uid_regex,
        )
        .unwrap_or_default();

        Some(PortalSessionInfo {
            online,
            uid,
            used_flow_kb: 0,
            used_time_minutes: 0,
            session_duration_sec: 0,
            ipv4: self.cfg.wlan_user_ip.clone(),
            ipv6: String::new(),
            fetched_at_unix: now_unix_secs(),
        })
    }

    fn self_check(&self) -> Vec<String> {
        let mut issues = Vec::new();
        let base = self.cfg.portal_base_url();
        if base.is_empty() {
            issues.push("门户地址未配置".to_string());
            return issues;
        }
        let rule = match self.require_rule() {
            Ok(r) => r,
            Err(e) => {
                issues.push(format!("自定义规则校验失败：{e}"));
                return issues;
            }
        };
        let raw_probe = rule
            .status
            .as_ref()
            .map(|s| s.path.as_str())
            .or_else(|| rule.pre_login.as_ref().map(|p| p.path.as_str()))
            .unwrap_or("/");
        let probe_path = if raw_probe.contains("{{") { "/" } else { raw_probe };
        let probe_url = format!("{base}{probe_path}");
        match self.agent.get(&probe_url).call() {
            Ok(_) | Err(ureq::Error::Status(_, _)) => {}
            Err(e) => issues.push(format!("门户访问失败：{}", sanitize_secrets(&e.to_string()))),
        }
        issues
    }
}

fn evaluate_request_response(
    rule: &CustomRequestRule,
    status: u16,
    location: Option<&str>,
    body: &str,
    secrets: &[String],
    default_ok_msg: &str,
    default_fail_msg: &str,
) -> PortalResult {
    let haystack = combine_body_and_loc(body, location);
    let json_val = parse_json_or_jsonp(body);
    let extracted_msg = extract_field(
        json_val.as_ref(),
        &haystack,
        &rule.msg_json_path,
        &rule.msg_regex,
    )
    .map(|m| {
        let clipped: String = m.chars().take(MAX_MSG_CHARS).collect();
        scrub_secrets(&sanitize_secrets(&clipped), secrets)
    });

    if !rule.already_online_contains.is_empty()
        && contains_any_ci(&haystack, &rule.already_online_contains)
    {
        return PortalResult {
            ok: false,
            msg: extracted_msg.unwrap_or_else(|| "账号已在线".to_string()),
            ret_code: "2".to_string(),
        };
    }

    if !rule.hard_fail_contains.is_empty()
        && contains_any_ci(&haystack, &rule.hard_fail_contains)
    {
        return PortalResult {
            ok: false,
            msg: extracted_msg.unwrap_or_else(|| format!("{default_fail_msg}（HTTP {status}）")),
            ret_code: "1".to_string(),
        };
    }

    let status_ok = rule.success_status.is_empty() || rule.success_status.contains(&status);
    let has_content_matcher = !rule.success_json.is_empty()
        || !rule.success_contains.is_empty()
        || !rule.success_regex.trim().is_empty();

    let mut content_ok = true;
    if has_content_matcher {
        if !rule.success_json.is_empty() {
            content_ok &= json_matches(json_val.as_ref(), &rule.success_json);
        }
        if !rule.success_contains.is_empty() {
            content_ok &= contains_any_ci(&haystack, &rule.success_contains);
        }
        if !rule.success_regex.trim().is_empty() {
            content_ok &= Regex::new(rule.success_regex.trim())
                .map(|re| re.is_match(&haystack))
                .unwrap_or(false);
        }
    }

    if status_ok && content_ok {
        return PortalResult {
            ok: true,
            msg: extracted_msg.unwrap_or_else(|| default_ok_msg.to_string()),
            ret_code: "0".to_string(),
        };
    }

    let fallback = extracted_msg.unwrap_or_else(|| {
        let snippet: String = body.trim().chars().take(120).collect();
        if snippet.is_empty() {
            format!("{default_fail_msg}（HTTP {status}）")
        } else {
            format!(
                "{default_fail_msg}（HTTP {status}）：{}",
                scrub_secrets(&sanitize_secrets(&snippet), secrets)
            )
        }
    });
    PortalResult {
        ok: false,
        msg: fallback,
        ret_code: String::new(),
    }
}

pub fn render_template(
    template: &str,
    vars: &BTreeMap<String, String>,
    json_escape: bool,
) -> Result<String, String> {
    let mut out = String::with_capacity(template.len().min(MAX_RENDERED_BYTES));
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let prefix = &rest[..start];
        if out.len() + prefix.len() > MAX_RENDERED_BYTES {
            return Err(format!("自定义规则模板展开后超过上限（{} KB）", MAX_RENDERED_BYTES / 1024));
        }
        out.push_str(prefix);
        let after = &rest[start + 2..];
        if let Some(end) = after.find("}}") {
            let key = after[..end].trim();
            if let Some(val) = vars.get(key) {
                let piece = if json_escape {
                    escape_json_inner(val)
                } else {
                    val.clone()
                };
                if out.len() + piece.len() > MAX_RENDERED_BYTES {
                    return Err(format!(
                        "自定义规则模板展开后超过上限（{} KB）",
                        MAX_RENDERED_BYTES / 1024
                    ));
                }
                out.push_str(&piece);
            }
            rest = &after[end + 2..];
        } else {
            if out.len() + 2 > MAX_RENDERED_BYTES {
                return Err(format!("自定义规则模板展开后超过上限（{} KB）", MAX_RENDERED_BYTES / 1024));
            }
            out.push_str("{{");
            rest = after;
        }
    }
    if out.len() + rest.len() > MAX_RENDERED_BYTES {
        return Err(format!("自定义规则模板展开后超过上限（{} KB）", MAX_RENDERED_BYTES / 1024));
    }
    out.push_str(rest);
    Ok(out)
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn escape_json_inner(s: &str) -> String {
    match serde_json::to_string(s) {
        Ok(quoted) if quoted.len() >= 2 => quoted[1..quoted.len() - 1].to_string(),
        _ => String::new(),
    }
}

fn parse_json_or_jsonp(body: &str) -> Option<Value> {
    let unwrapped = unwrap_jsonp(body);
    serde_json::from_str::<Value>(unwrapped).ok()
}

fn json_path_lookup(val: &Value, path: &str) -> Option<String> {
    let p = path.trim();
    if p.is_empty() {
        return None;
    }
    let mut cur = val;
    for seg in p.split('.') {
        cur = cur.get(seg)?;
    }
    match cur {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

fn json_matches(val: Option<&Value>, expected: &BTreeMap<String, String>) -> bool {
    let Some(v) = val else {
        return false;
    };
    expected.iter().all(|(path, want)| {
        json_path_lookup(v, path).is_some_and(|got| got.trim().eq_ignore_ascii_case(want.trim()))
    })
}

fn extract_field(
    json_val: Option<&Value>,
    haystack: &str,
    json_path: &str,
    regex_pat: &str,
) -> Option<String> {
    if !json_path.trim().is_empty() {
        if let Some(v) = json_val {
            if let Some(s) = json_path_lookup(v, json_path) {
                let t = s.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    if !regex_pat.trim().is_empty() {
        if let Ok(re) = Regex::new(regex_pat.trim()) {
            if let Some(caps) = re.captures(haystack) {
                let s = caps
                    .get(1)
                    .or_else(|| caps.get(0))
                    .map(|m| m.as_str().trim().to_string())
                    .unwrap_or_default();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
    }
    None
}

fn combine_body_and_loc(body: &str, location: Option<&str>) -> String {
    match location {
        Some(l) if !l.is_empty() => format!("{l}\n{body}"),
        _ => body.to_string(),
    }
}

fn contains_any_ci(haystack: &str, patterns: &[String]) -> bool {
    let low = haystack.to_lowercase();
    patterns.iter().any(|p| {
        let t = p.trim();
        !t.is_empty() && low.contains(&t.to_lowercase())
    })
}

fn format_mac_colon(hex: &str) -> String {
    if hex.len() != 12 {
        return hex.to_string();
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

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn scrub_secrets(msg: &str, secrets: &[String]) -> String {
    let mut out = msg.to_string();
    for s in secrets {
        if !s.is_empty() {
            out = out.replace(s.as_str(), "***");
        }
    }
    out
}
