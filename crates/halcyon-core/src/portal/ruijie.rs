use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use regex_lite::Regex;
use serde_json::Value;

const MAX_RSA_HEX_LEN: usize = 1024;
const MAX_RSA_BITS: usize = 4096;

fn user_index_cache() -> &'static Mutex<HashMap<String, String>> {
    static CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

enum PageInfoFetch {
    Found(PageInfo),
    Unsupported,
    Failed(String),
}

use crate::config::Config;
use crate::portal::{
    default_portal_agent, read_response, Adapter, LoginRequest, PortalConfigInfo, PortalResult,
    PortalSessionInfo,
};
use crate::util::{
    build_query, loose_i64, loose_string, now_unix_secs, sanitize_secrets, starts_with_ascii_ci,
};

pub struct RuijieAdapter {
    cfg: Config,
    agent: ureq::Agent,
    last_user_index: Mutex<Option<String>>,
}

#[derive(Debug, Clone, Default)]
pub struct PageInfo {
    pub password_encrypt: bool,
    pub public_key_exponent: String,
    pub public_key_modulus: String,
    pub mac: String,
    pub user_ip: String,
    pub valid_code_url: String,
    pub services: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RuijieOnlineInfo {
    pub online: bool,
    pub user_index: String,
    pub user_id: String,
    pub user_ip: String,
    pub used_flow_kb: i64,
    pub used_time_minutes: i64,
    pub session_duration_sec: i64,
    pub result_raw: String,
}

impl RuijieAdapter {
    pub fn new(cfg: Config, agent: Option<ureq::Agent>) -> Self {
        let a = agent.unwrap_or_else(|| default_portal_agent(cfg.insecure_tls));
        Self {
            cfg,
            agent: a,
            last_user_index: Mutex::new(None),
        }
    }

    fn base_url(&self) -> String {
        self.cfg.portal_base_url()
    }

    fn http_get(&self, url: &str) -> Result<(u16, Option<String>, String), String> {
        let resp = match self.agent.get(url).call() {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => return Err(sanitize_secrets(&e.to_string())),
        };
        read_response(resp)
    }

    fn http_post_form(
        &self,
        url: &str,
        body: &str,
    ) -> Result<(u16, Option<String>, String), String> {
        let resp = match self
            .agent
            .post(url)
            .set(
                "Content-Type",
                "application/x-www-form-urlencoded; charset=UTF-8",
            )
            .send_string(body)
        {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => return Err(sanitize_secrets(&e.to_string())),
        };
        read_response(resp)
    }

    /// Captures the dynamic `queryString` from captive-portal redirection (HTTP 302 or 200 JS redirect),
    /// falling back to the portal root page and finally synthesizing from known IP/AC/MAC parameters.
    fn resolve_query_string(&self, req: &LoginRequest<'_>) -> String {
        // 1. Probe configured HTTP URLs for captive-portal hijack (302 Location or 200 JS redirect).
        for u in &self.cfg.probe_urls {
            let trimmed = u.trim();
            if !starts_with_ascii_ci(trimmed, "http://") {
                continue;
            }
            if let Ok((status, location, body)) = self.http_get(trimmed) {
                if let Some((target_url, qs)) =
                    extract_redirect_url_and_query(status, location.as_deref(), &body)
                {
                    if is_portal_redirect_url(&target_url, &self.cfg.portal_host) {
                        return qs;
                    }
                }
            }
        }

        // 2. Fallback: ask the portal root page (some deployments redirect `/` to `/eportal/index.jsp?...`).
        let base = self.base_url();
        if !base.is_empty() {
            for path in ["/", "/eportal/index.jsp"] {
                let url = format!("{base}{path}");
                if let Ok((status, location, body)) = self.http_get(&url) {
                    if let Some(qs) = extract_redirect_query(status, location.as_deref(), &body) {
                        return qs;
                    }
                }
            }
        }

        // 3. Final fallback: synthesize a minimal queryString from available client/AC parameters.
        let mut pairs: Vec<(&str, &str)> = Vec::new();
        let ip = req.ip.trim();
        if !ip.is_empty() {
            pairs.push(("wlanuserip", ip));
        }
        let ac_name = self.cfg.wlan_ac_name.trim();
        if !ac_name.is_empty() {
            pairs.push(("wlanacname", ac_name));
        }
        let ac_ip = self.cfg.wlan_ac_ip.trim();
        if !ac_ip.is_empty() {
            pairs.push(("nasip", ac_ip));
        }
        let mac = req.mac.trim();
        if !mac.is_empty() {
            pairs.push(("mac", mac));
        }
        build_query(&pairs)
    }

    fn fetch_page_info_classified(&self, query_string: &str) -> PageInfoFetch {
        let base = self.base_url();
        if base.is_empty() {
            return PageInfoFetch::Failed("门户地址未配置".to_string());
        }
        let url = format!("{base}/eportal/InterFace.do?method=pageInfo");
        let form = build_query(&[("queryString", query_string)]);
        let (status, _, body) = match self.http_post_form(&url, &form) {
            Ok(v) => v,
            Err(e) => return PageInfoFetch::Failed(format!("请求 pageInfo 失败：{e}")),
        };
        if matches!(status, 404 | 405 | 501) {
            return PageInfoFetch::Unsupported;
        }
        if status != 200 {
            return PageInfoFetch::Failed(format!("pageInfo 返回 HTTP {status}"));
        }
        match parse_page_info(&body) {
            Ok(pi) => PageInfoFetch::Found(pi),
            Err(e) => PageInfoFetch::Failed(e),
        }
    }

    pub fn fetch_page_info(&self, query_string: &str) -> Result<PageInfo, String> {
        match self.fetch_page_info_classified(query_string) {
            PageInfoFetch::Found(pi) => Ok(pi),
            PageInfoFetch::Unsupported => Err("pageInfo 接口不存在（HTTP 404/405/501）".to_string()),
            PageInfoFetch::Failed(e) => Err(e),
        }
    }

    fn get_cached_user_index(&self, base: &str) -> String {
        if let Ok(g) = self.last_user_index.lock() {
            if let Some(ref v) = *g {
                if !v.is_empty() {
                    return v.clone();
                }
            }
        }
        user_index_cache()
            .lock()
            .ok()
            .and_then(|m| m.get(base).cloned())
            .unwrap_or_default()
    }

    fn set_cached_user_index(&self, base: &str, idx: Option<String>) {
        if let Ok(mut g) = self.last_user_index.lock() {
            *g = idx.clone();
        }
        if let Ok(mut m) = user_index_cache().lock() {
            match idx {
                Some(v) if !v.is_empty() => {
                    if m.len() >= 64 && !m.contains_key(base) {
                        m.clear();
                    }
                    m.insert(base.to_string(), v);
                }
                _ => {
                    m.remove(base);
                }
            }
        }
    }

    pub fn fetch_online_user_info(&self) -> Option<RuijieOnlineInfo> {
        let base = self.base_url();
        if base.is_empty() {
            return None;
        }
        let url = format!("{base}/eportal/InterFace.do?method=getOnlineUserInfo");
        let cached_idx = self.get_cached_user_index(&base);
        let form = build_query(&[("userIndex", cached_idx.as_str())]);
        let (200, _, body) = self.http_post_form(&url, &form).ok()? else {
            return None;
        };
        let info = parse_online_user_info(&body)?;
        if info.online && !info.user_index.is_empty() {
            self.set_cached_user_index(&base, Some(info.user_index.clone()));
        }
        Some(info)
    }
}

impl Adapter for RuijieAdapter {
    fn name(&self) -> &'static str {
        "Ruijie (锐捷 ePortal)"
    }

    fn login(&self, req: &LoginRequest<'_>) -> Result<PortalResult, String> {
        let base = self.base_url();
        if base.is_empty() {
            return Err("门户地址未配置".to_string());
        }

        let query_string = self.resolve_query_string(req);
        let qs_mac = extract_query_param(&query_string, "mac")
            .or_else(|| extract_query_param(&query_string, "wlanusermac"))
            .or_else(|| extract_query_param(&query_string, "usermac"));

        // Probe `pageInfo` for RSA encryption settings. Only legacy portals lacking `pageInfo`
        // (HTTP 404/405/501) or explicitly declaring `passwordEncrypt=false` fall back to plaintext.
        let (password_field, password_encrypt_flag) =
            match self.fetch_page_info_classified(&query_string) {
                PageInfoFetch::Found(pi) if pi.password_encrypt => {
                    if pi.public_key_exponent.is_empty() || pi.public_key_modulus.is_empty() {
                        return Err("锐捷门户要求 RSA 加密但未返回完整公钥参数，已中止明文降级".to_string());
                    }
                    let portal_mac = if !pi.mac.is_empty() {
                        Some(pi.mac.as_str())
                    } else {
                        qs_mac.as_deref()
                    };
                    let encrypted = encrypt_ruijie_password(
                        req.password,
                        portal_mac,
                        &pi.public_key_exponent,
                        &pi.public_key_modulus,
                    )?;
                    (encrypted, "true")
                }
                PageInfoFetch::Found(_) | PageInfoFetch::Unsupported => {
                    (req.password.to_string(), "false")
                }
                PageInfoFetch::Failed(e) => {
                    return Err(format!("锐捷 pageInfo 协商失败（拒绝降级明文）：{e}"));
                }
            };

        let service = self.cfg.ruijie_service.trim();
        let form = build_query(&[
            ("userId", req.account_full),
            ("password", &password_field),
            ("service", service),
            ("queryString", &query_string),
            ("operatorPwd", ""),
            ("operatorUserId", ""),
            ("validcode", ""),
            ("passwordEncrypt", password_encrypt_flag),
        ]);
        let url = format!("{base}/eportal/InterFace.do?method=login");
        let (status, _, body) = self.http_post_form(&url, &form)?;
        if status != 200 {
            return Err(format!("锐捷门户返回 HTTP {status}"));
        }

        let (res, user_index) = parse_ruijie_login_result(&body)?;
        if res.ok && !user_index.is_empty() {
            self.set_cached_user_index(&base, Some(user_index));
        }
        Ok(res)
    }

    fn logout(&self, _ip: &str, _mac: &str) -> Result<PortalResult, String> {
        let base = self.base_url();
        if base.is_empty() {
            return Ok(PortalResult {
                ok: false,
                msg: "门户地址未配置".to_string(),
                ret_code: String::new(),
            });
        }

        let mut user_index = String::new();
        if let Some(info) = self.fetch_online_user_info() {
            if !info.user_index.is_empty() {
                user_index = info.user_index;
            } else if !info.online && info.result_raw.eq_ignore_ascii_case("fail") {
                self.set_cached_user_index(&base, None);
                return Ok(PortalResult {
                    ok: true,
                    msg: "当前未在线（无需注销）".to_string(),
                    ret_code: "0".to_string(),
                });
            }
        }
        if user_index.is_empty() {
            user_index = self.get_cached_user_index(&base);
        }

        let form = build_query(&[("userIndex", user_index.as_str())]);
        let url = format!("{base}/eportal/InterFace.do?method=logout");
        let (status, _, body) = self.http_post_form(&url, &form)?;
        if status != 200 {
            return Err(format!("锐捷注销接口返回 HTTP {status}"));
        }
        let res = parse_ruijie_logout_result(&body)?;
        if res.ok {
            self.set_cached_user_index(&base, None);
        }
        Ok(res)
    }

    fn load_config(&self) -> Result<PortalConfigInfo, String> {
        Err("锐捷 ePortal 协议无需 Dr.COM loadConfig".to_string())
    }

    fn session_status(&self) -> Option<PortalSessionInfo> {
        let info = self.fetch_online_user_info()?;
        Some(PortalSessionInfo {
            online: info.online,
            uid: info.user_id,
            used_flow_kb: info.used_flow_kb,
            used_time_minutes: info.used_time_minutes,
            session_duration_sec: info.session_duration_sec,
            ipv4: info.user_ip,
            ipv6: String::new(),
            fetched_at_unix: now_unix_secs(),
        })
    }

    fn self_check(&self) -> Vec<String> {
        let mut issues = Vec::new();
        let pref = self.cfg.account_prefix.trim();
        if !pref.is_empty() && !pref.eq_ignore_ascii_case("auto") {
            issues.push(format!(
                "锐捷 ePortal 不使用 Dr.COM 账号前缀（当前 account_prefix=\"{pref}\" 将被忽略）"
            ));
        }
        let ac = self.cfg.ac_id.trim();
        if !ac.is_empty() {
            issues.push(format!(
                "锐捷 ePortal 不使用深澜 ac_id（当前 ac_id=\"{ac}\" 将被忽略）"
            ));
        }
        match self.fetch_page_info("") {
            Ok(pi) => {
                if !pi.valid_code_url.is_empty() {
                    issues.push(
                        "门户 pageInfo 返回了图形验证码地址（validCodeUrl），该高校可能启用了登录验证码"
                            .to_string(),
                    );
                }
                if pi.password_encrypt
                    && (pi.public_key_exponent.is_empty() || pi.public_key_modulus.is_empty())
                {
                    issues.push(
                        "门户要求密码加密（passwordEncrypt=true），但 pageInfo 未返回 RSA 公钥参数"
                            .to_string(),
                    );
                }
            }
            Err(e) => {
                if self.fetch_online_user_info().is_none() {
                    issues.push(format!("锐捷 InterFace.do 不可达：{e}"));
                }
            }
        }
        issues
    }
}

// ---------------------------------------------------------------------------------------------
// Redirection queryString & response parsers
// ---------------------------------------------------------------------------------------------

pub fn extract_redirect_query(status: u16, location: Option<&str>, body: &str) -> Option<String> {
    extract_redirect_url_and_query(status, location, body).map(|(_, qs)| qs)
}

fn extract_redirect_url_and_query(
    status: u16,
    location: Option<&str>,
    body: &str,
) -> Option<(String, String)> {
    if (300..400).contains(&status) {
        if let Some(loc) = location {
            if let Some(qs) = extract_query_from_url_str(loc) {
                return Some((loc.trim().to_string(), qs));
            }
        }
    }
    if status == 200 && !body.is_empty() {
        if let Some(url) = extract_js_or_meta_redirect_url(body) {
            if let Some(qs) = extract_query_from_url_str(&url) {
                return Some((url, qs));
            }
        }
    }
    None
}

fn is_portal_redirect_url(raw_url: &str, portal_host: &str) -> bool {
    let low = raw_url.to_ascii_lowercase();
    if low.contains("eportal")
        || low.contains("wlanuserip=")
        || low.contains("nasip=")
        || low.contains("wlanacname=")
    {
        return true;
    }
    let host_want = portal_host.trim();
    if !host_want.is_empty() {
        if let Ok(u) = url::Url::parse(raw_url) {
            if let Some(h) = u.host_str() {
                return h.eq_ignore_ascii_case(host_want);
            }
        }
    }
    false
}

fn extract_query_from_url_str(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (_, after_q) = trimmed.split_once('?')?;
    let qs = after_q.split('#').next().unwrap_or(after_q).trim();
    if qs.is_empty() {
        None
    } else {
        Some(qs.to_string())
    }
}

fn extract_js_or_meta_redirect_url(html: &str) -> Option<String> {
    static JS_RE: OnceLock<Regex> = OnceLock::new();
    static META_RE: OnceLock<Regex> = OnceLock::new();

    if let Some(cap) = JS_RE
        .get_or_init(|| {
            Regex::new(
                r#"(?i)(?:top\.self\.location|top\.location|self\.location|window\.location|location)(?:\.href)?\s*(?:=|\.(?:replace|assign)\s*\()\s*["']([^"']+)["']"#,
            )
            .unwrap()
        })
        .captures(html)
    {
        if let Some(m) = cap.get(1) {
            let u = m.as_str().trim();
            if u.contains('?') {
                return Some(u.to_string());
            }
        }
    }

    if let Some(cap) = META_RE
        .get_or_init(|| {
            Regex::new(r#"(?i)<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]+url\s*=\s*([^"'\s>]+)"#)
                .unwrap()
        })
        .captures(html)
    {
        if let Some(m) = cap.get(1) {
            let u = m.as_str().trim().trim_matches(['"', '\'']);
            if u.contains('?') {
                return Some(u.to_string());
            }
        }
    }
    None
}

fn extract_query_param(query_string: &str, name: &str) -> Option<String> {
    for (k, v) in url::form_urlencoded::parse(query_string.as_bytes()) {
        if k.eq_ignore_ascii_case(name) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

pub fn parse_page_info(body: &str) -> Result<PageInfo, String> {
    let trimmed = body.trim();
    let root: Value = serde_json::from_str(trimmed).map_err(|_| {
        let snippet: String = sanitize_secrets(trimmed).chars().take(240).collect();
        format!("pageInfo 响应不是有效 JSON（前 240 字符: {snippet}）")
    })?;
    if !root.is_object() {
        return Err("pageInfo 响应根节点不是 JSON 对象".to_string());
    }

    let password_encrypt = match root.get("passwordEncrypt") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => {
            let low = s.trim().to_ascii_lowercase();
            low == "true" || low == "1"
        }
        Some(Value::Number(n)) => n.as_i64() == Some(1),
        _ => false,
    };

    let public_key_exponent = loose_string(&root, "publicKeyExponent").trim().to_string();
    let public_key_modulus = loose_string(&root, "publicKeyModulus").trim().to_string();
    let mac = first_non_empty(&[
        loose_string(&root, "mac"),
        loose_string(&root, "userMac"),
        loose_string(&root, "wlanusermac"),
    ]);
    let user_ip = first_non_empty(&[
        loose_string(&root, "userIp"),
        loose_string(&root, "wlanuserip"),
        loose_string(&root, "ip"),
    ]);
    let valid_code_url = loose_string(&root, "validCodeUrl").trim().to_string();

    let mut services = Vec::new();
    if let Some(Value::Object(map)) = root.get("service") {
        for k in map.keys() {
            let t = k.trim();
            if !t.is_empty() {
                services.push(t.to_string());
            }
        }
    }

    Ok(PageInfo {
        password_encrypt,
        public_key_exponent,
        public_key_modulus,
        mac,
        user_ip,
        valid_code_url,
        services,
    })
}

pub fn parse_online_user_info(body: &str) -> Option<RuijieOnlineInfo> {
    let root: Value = serde_json::from_str(body.trim()).ok()?;
    if !root.is_object() {
        return None;
    }
    let result_raw = loose_string(&root, "result").trim().to_string();
    let user_index = loose_string(&root, "userIndex").trim().to_string();
    let user_id = first_non_empty(&[
        loose_string(&root, "userId"),
        loose_string(&root, "userName"),
        loose_string(&root, "account"),
    ]);
    let user_ip = first_non_empty(&[
        loose_string(&root, "userIp"),
        loose_string(&root, "wlanuserip"),
        loose_string(&root, "ip"),
    ]);

    let online = result_raw.eq_ignore_ascii_case("success")
        && (!user_id.is_empty() || !user_ip.is_empty() || !user_index.is_empty());

    if !online && result_raw.is_empty() && user_index.is_empty() {
        return None;
    }

    let used_flow_kb = loose_i64(&root, "useFlow")
        .max(loose_i64(&root, "flow"))
        .max(0);
    let session_duration_sec = loose_i64(&root, "onlineTime")
        .max(loose_i64(&root, "sessionTime"))
        .max(0);
    let used_time_minutes = session_duration_sec / 60;

    Some(RuijieOnlineInfo {
        online,
        user_index,
        user_id,
        user_ip,
        used_flow_kb,
        used_time_minutes,
        session_duration_sec,
        result_raw,
    })
}

pub fn parse_ruijie_login_result(body: &str) -> Result<(PortalResult, String), String> {
    let trimmed = body.trim();
    let root: Value = serde_json::from_str(trimmed).map_err(|_| {
        let snippet: String = sanitize_secrets(trimmed).chars().take(240).collect();
        format!("锐捷登录响应不是有效 JSON（前 240 字符: {snippet}）")
    })?;
    if !root.is_object() {
        return Err("锐捷登录响应根节点不是 JSON 对象".to_string());
    }

    let result_str = loose_string(&root, "result").trim().to_string();
    let message = loose_string(&root, "message").trim().to_string();
    let user_index = loose_string(&root, "userIndex").trim().to_string();
    let valid_code_url = loose_string(&root, "validCodeUrl").trim().to_string();

    if result_str.eq_ignore_ascii_case("success")
        || result_str.eq_ignore_ascii_case("ok")
        || result_str == "1"
    {
        let msg = if message.is_empty() {
            "登录成功".to_string()
        } else {
            message
        };
        return Ok((
            PortalResult {
                ok: true,
                msg,
                ret_code: "0".to_string(),
            },
            user_index,
        ));
    }

    let low_msg = message.to_lowercase();
    let is_device_limit = low_msg.contains("在线数")
        || low_msg.contains("在线数量")
        || low_msg.contains("终端数")
        || low_msg.contains("设备数")
        || low_msg.contains("设备上限")
        || low_msg.contains("终端上限")
        || low_msg.contains("在线上限")
        || low_msg.contains("同时在线")
        || low_msg.contains("超过最大")
        || low_msg.contains("已达最大")
        || low_msg.contains("达最大")
        || low_msg.contains("多终端")
        || low_msg.contains("ip数超限")
        || low_msg.contains("max online")
        || low_msg.contains("max user")
        || low_msg.contains("limit exceeded");

    let is_already_online = !is_device_limit
        && (low_msg.contains("已经在线")
            || low_msg.contains("已在线")
            || low_msg.contains("用户已登录")
            || low_msg.contains("重复登录")
            || low_msg.contains("请勿重复")
            || low_msg.contains("already online"));

    if is_already_online {
        return Ok((
            PortalResult {
                ok: false,
                msg: message,
                ret_code: "2".to_string(),
            },
            user_index,
        ));
    }

    if is_device_limit {
        return Ok((
            PortalResult {
                ok: false,
                msg: message,
                ret_code: "3".to_string(),
            },
            user_index,
        ));
    }

    if !valid_code_url.is_empty() || low_msg.contains("验证码") || low_msg.contains("validcode") {
        let msg = if message.is_empty() {
            "门户要求输入图形验证码（当前无头模式暂不支持自动识别）".to_string()
        } else {
            message
        };
        return Ok((
            PortalResult {
                ok: false,
                msg,
                ret_code: "1".to_string(),
            },
            user_index,
        ));
    }

    let is_balance_hard = low_msg.contains("欠费")
        || low_msg.contains("余额不足")
        || low_msg.contains("停机")
        || low_msg.contains("已过期")
        || low_msg.contains("套餐")
        || low_msg.contains("流量耗尽")
        || low_msg.contains("时长耗尽");

    if is_balance_hard {
        return Ok((
            PortalResult {
                ok: false,
                msg: message,
                ret_code: "4".to_string(),
            },
            user_index,
        ));
    }

    let is_auth_hard = low_msg.contains("密码错误")
        || low_msg.contains("密码不正确")
        || low_msg.contains("密码有误")
        || low_msg.contains("用户不存在")
        || low_msg.contains("账号不存在")
        || low_msg.contains("认证失败")
        || low_msg.contains("账号已锁定")
        || low_msg.contains("用户被锁定")
        || low_msg.contains("已销户")
        || low_msg.contains("已停用")
        || low_msg.contains("服务不存在")
        || low_msg.contains("没有权限")
        || low_msg.contains("无效的用户");

    let ret_code = if is_auth_hard {
        "1".to_string()
    } else {
        String::new()
    };

    let msg = if !message.is_empty() {
        message
    } else if !result_str.is_empty() {
        format!("锐捷认证失败（result={result_str}）")
    } else {
        "锐捷认证失败".to_string()
    };

    Ok((
        PortalResult {
            ok: false,
            msg,
            ret_code,
        },
        user_index,
    ))
}

pub fn parse_ruijie_logout_result(body: &str) -> Result<PortalResult, String> {
    let trimmed = body.trim();
    let root: Value = serde_json::from_str(trimmed).map_err(|_| {
        let snippet: String = sanitize_secrets(trimmed).chars().take(240).collect();
        format!("锐捷注销响应不是有效 JSON（前 240 字符: {snippet}）")
    })?;
    if !root.is_object() {
        return Err("锐捷注销响应根节点不是 JSON 对象".to_string());
    }

    let result_str = loose_string(&root, "result").trim().to_string();
    let message = loose_string(&root, "message").trim().to_string();

    if result_str.eq_ignore_ascii_case("success")
        || result_str.eq_ignore_ascii_case("ok")
        || result_str == "1"
        || message.contains("下线成功")
        || message.contains("注销成功")
    {
        return Ok(PortalResult {
            ok: true,
            msg: if message.is_empty() {
                "注销成功".to_string()
            } else {
                message
            },
            ret_code: "0".to_string(),
        });
    }

    let msg = if !message.is_empty() {
        message
    } else if !result_str.is_empty() {
        format!("锐捷注销失败（result={result_str}）")
    } else {
        "锐捷注销失败".to_string()
    };
    Ok(PortalResult {
        ok: false,
        msg,
        ret_code: String::new(),
    })
}

fn first_non_empty(items: &[String]) -> String {
    for s in items {
        let t = s.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    String::new()
}

// ---------------------------------------------------------------------------------------------
// Pure-Rust Ruijie RSA (`security.js` / Dave Shapiro `RSAUtils.encryptedString`)
// ---------------------------------------------------------------------------------------------

/// Encrypts a Ruijie portal password following `AuthInterFace.js` + `security.js`:
/// when `mac_suffix` is provided, forms `"{password}>{mac}"`, reverses the string, and encrypts
/// with `RSAUtils.encryptedString(key, reversed)`.
pub fn encrypt_ruijie_password(
    password: &str,
    mac_suffix: Option<&str>,
    exp_hex: &str,
    mod_hex: &str,
) -> Result<String, String> {
    let combined = match mac_suffix.map(str::trim).filter(|m| !m.is_empty()) {
        Some(mac) => format!("{password}>{mac}"),
        None => password.to_string(),
    };
    let reversed: String = combined.chars().rev().collect();
    rsa_encrypted_string_raw(&reversed, exp_hex, mod_hex)
}

/// Exact pure-Rust equivalent of Dave Shapiro's `RSAUtils.encryptedString(key, s)` bundled in
/// Ruijie ePortal's `security.js` (zero-padded little-endian blocks of `2 * biHighIndex(m)` bytes,
/// modular exponentiation `block^e mod m`, formatted via `biToHex` as space-joined 4-hex-char
/// 16-bit limbs).
pub fn rsa_encrypted_string_raw(s: &str, exp_hex: &str, mod_hex: &str) -> Result<String, String> {
    let exp_clean = exp_hex.trim().trim_start_matches("0x").trim_start_matches("0X");
    let mod_clean = mod_hex.trim().trim_start_matches("0x").trim_start_matches("0X");
    if exp_clean.len() > MAX_RSA_HEX_LEN || mod_clean.len() > MAX_RSA_HEX_LEN {
        return Err(format!("RSA 公钥参数超过安全长度上限（最大 {MAX_RSA_BITS} bit）"));
    }
    let e = BigUint::from_hex(exp_clean)?;
    let m = BigUint::from_hex(mod_clean)?;
    if e.is_zero() {
        return Err("RSA 公钥指数不能为 0".to_string());
    }
    if m.bit_len() > MAX_RSA_BITS || e.bit_len() > MAX_RSA_BITS {
        return Err(format!("RSA 公钥位长超过上限（{MAX_RSA_BITS} bit）"));
    }
    let m_u16_len = m.u16_limb_len();
    if m_u16_len < 2 {
        return Err("RSA 公钥模数过短".to_string());
    }
    // `key.chunkSize = 2 * biHighIndex(key.m)` in `security.js`.
    let chunk_size = 2 * (m_u16_len - 1);

    let mut bytes: Vec<u8> = s.as_bytes().to_vec();
    if bytes.is_empty() || !bytes.len().is_multiple_of(chunk_size) {
        let pad = chunk_size - (bytes.len() % chunk_size);
        bytes.resize(bytes.len() + pad, 0);
    }

    let mut parts = Vec::with_capacity(bytes.len() / chunk_size);
    for chunk in bytes.chunks_exact(chunk_size) {
        let block = BigUint::from_le_bytes(chunk);
        let crypt = BigUint::pow_mod(&block, &e, &m);
        parts.push(crypt.to_ruijie_hex());
    }
    Ok(parts.join(" "))
}

/// Minimal dependency-free unsigned big integer (base 2^32, little-endian limbs) for Ruijie RSA.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BigUint {
    digits: Vec<u32>,
}

impl BigUint {
    fn zero() -> Self {
        Self { digits: Vec::new() }
    }

    fn one() -> Self {
        Self { digits: vec![1] }
    }

    fn is_zero(&self) -> bool {
        self.digits.is_empty()
    }

    fn trim(&mut self) {
        while self.digits.last() == Some(&0) {
            self.digits.pop();
        }
    }

    fn from_hex(raw: &str) -> Result<Self, String> {
        let cleaned: String = raw
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X")
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if cleaned.is_empty() {
            return Err("RSA 十六进制参数为空".to_string());
        }
        if !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("RSA 十六进制参数包含非法字符".to_string());
        }
        let padded = if cleaned.len() % 2 == 1 {
            format!("0{cleaned}")
        } else {
            cleaned
        };
        let mut be_bytes = Vec::with_capacity(padded.len() / 2);
        for pair in padded.as_bytes().as_chunks::<2>().0 {
            let hi = hex_nibble(pair[0])?;
            let lo = hex_nibble(pair[1])?;
            be_bytes.push((hi << 4) | lo);
        }
        be_bytes.reverse();
        Ok(Self::from_le_bytes(&be_bytes))
    }

    fn from_le_bytes(bytes: &[u8]) -> Self {
        let mut digits = Vec::with_capacity(bytes.len().div_ceil(4));
        for chunk in bytes.chunks(4) {
            let mut b = [0u8; 4];
            b[..chunk.len()].copy_from_slice(chunk);
            digits.push(u32::from_le_bytes(b));
        }
        let mut n = Self { digits };
        n.trim();
        n
    }

    fn bit_len(&self) -> usize {
        match self.digits.last() {
            None => 0,
            Some(&top) => (self.digits.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
        }
    }

    fn get_bit(&self, idx: usize) -> bool {
        let limb = idx / 32;
        if limb >= self.digits.len() {
            return false;
        }
        ((self.digits[limb] >> (idx % 32)) & 1) != 0
    }

    /// Number of significant 16-bit limbs (equals `biHighIndex(x) + 1` in `BigInt.js`).
    fn u16_limb_len(&self) -> usize {
        let bits = self.bit_len();
        if bits == 0 {
            1
        } else {
            bits.div_ceil(16)
        }
    }

    /// Formats as lowercase hex using 4 chars per 16-bit limb from `biHighIndex` down to 0,
    /// matching Dave Shapiro's `biToHex`.
    fn to_ruijie_hex(&self) -> String {
        if self.is_zero() {
            return "0000".to_string();
        }
        let mut limbs: Vec<u16> = Vec::with_capacity(self.digits.len() * 2);
        for &d in &self.digits {
            limbs.push((d & 0xffff) as u16);
            limbs.push((d >> 16) as u16);
        }
        while limbs.len() > 1 && limbs.last() == Some(&0) {
            limbs.pop();
        }
        let mut out = String::with_capacity(limbs.len() * 4);
        for &limb in limbs.iter().rev() {
            use std::fmt::Write as _;
            let _ = write!(out, "{limb:04x}");
        }
        out
    }

    fn shl1_add_bit(&mut self, bit: bool) {
        let mut carry = u32::from(bit);
        for d in &mut self.digits {
            let next = *d >> 31;
            *d = (*d << 1) | carry;
            carry = next;
        }
        if carry != 0 {
            self.digits.push(carry);
        }
    }

    fn sub_assign(&mut self, rhs: &Self) {
        debug_assert!(*self >= *rhs);
        let mut borrow: u64 = 0;
        for i in 0..self.digits.len() {
            let a = self.digits[i] as u64;
            let b = rhs.digits.get(i).copied().unwrap_or(0) as u64;
            let sub = b + borrow;
            if a >= sub {
                self.digits[i] = (a - sub) as u32;
                borrow = 0;
            } else {
                self.digits[i] = ((1u64 << 32) + a - sub) as u32;
                borrow = 1;
            }
        }
        self.trim();
    }

    fn mul(&self, rhs: &Self) -> Self {
        if self.is_zero() || rhs.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u32; self.digits.len() + rhs.digits.len()];
        for (i, &a) in self.digits.iter().enumerate() {
            let mut carry: u64 = 0;
            let a64 = a as u64;
            for (j, &b) in rhs.digits.iter().enumerate() {
                let prod = a64 * (b as u64) + (out[i + j] as u64) + carry;
                out[i + j] = prod as u32;
                carry = prod >> 32;
            }
            if carry != 0 {
                out[i + rhs.digits.len()] = carry as u32;
            }
        }
        let mut res = Self { digits: out };
        res.trim();
        res
    }

    fn rem(&self, modulus: &Self) -> Self {
        debug_assert!(!modulus.is_zero());
        if self.cmp(modulus) == Ordering::Less {
            return self.clone();
        }
        let mut r = Self::zero();
        for bit_idx in (0..self.bit_len()).rev() {
            r.shl1_add_bit(self.get_bit(bit_idx));
            if r.cmp(modulus) != Ordering::Less {
                r.sub_assign(modulus);
            }
        }
        r
    }

    fn pow_mod(base: &Self, exp: &Self, modulus: &Self) -> Self {
        if modulus == &Self::one() {
            return Self::zero();
        }
        let mut result = Self::one();
        let mut cur = base.rem(modulus);
        for bit_idx in 0..exp.bit_len() {
            if exp.get_bit(bit_idx) {
                result = result.mul(&cur).rem(modulus);
            }
            if bit_idx + 1 < exp.bit_len() {
                cur = cur.mul(&cur).rem(modulus);
            }
        }
        result
    }
}

impl Ord for BigUint {
    fn cmp(&self, other: &Self) -> Ordering {
        match self.digits.len().cmp(&other.digits.len()) {
            Ordering::Equal => {
                for (a, b) in self.digits.iter().rev().zip(other.digits.iter().rev()) {
                    match a.cmp(b) {
                        Ordering::Equal => continue,
                        ord => return ord,
                    }
                }
                Ordering::Equal
            }
            ord => ord,
        }
    }
}

impl PartialOrd for BigUint {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("RSA 十六进制参数包含非法字符".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn biguint_arithmetic_and_small_rsa() {
        // p = 61 (0x3d), q = 53 (0x35), n = 3233 (0x0ca1) -> 1 u16 limb (too small for chunkSize),
        // so test pow_mod directly: 65^17 mod 3233 = 2790 (0x0ae6).
        let base = BigUint::from_hex("41").unwrap();
        let exp = BigUint::from_hex("11").unwrap();
        let modulus = BigUint::from_hex("0ca1").unwrap();
        let res = BigUint::pow_mod(&base, &exp, &modulus);
        assert_eq!(res.to_ruijie_hex(), "0ae6");
    }

    #[test]
    fn rsa_encrypted_string_matches_security_js_multi_chunk_and_single_chunk() {
        // Verified against independent Python reference of Dave Shapiro's security.js:
        // n = 0x100040003 (3 u16 limbs -> high_idx = 2 -> chunkSize = 4), e = 0x10001.
        let mod_hex = "100040003";
        let exp_hex = "10001";
        assert_eq!(
            rsa_encrypted_string_raw("ABCD", exp_hex, mod_hex).unwrap(),
            "31422f40"
        );
        assert_eq!(
            rsa_encrypted_string_raw("ABCDE", exp_hex, mod_hex).unwrap(),
            "31422f40 ae85aeca"
        );

        // 512-bit synthetic RSA modulus (chunkSize = 62 bytes), cross-checked with Python.
        let m512 = "a3f1c2d4e5b6a7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e5";
        assert_eq!(
            encrypt_ruijie_password("demo-pass-ruijie", Some("00005e005301"), exp_hex, m512)
                .unwrap(),
            "13560f49485993746cb3ce545fc6c520ff296ef3ec6f3d5017b7360f1e1d03f9252dfa2bef175ceae38368821d61cde221a061ec87823694e8dfd1686e31ff52"
        );
        assert_eq!(
            encrypt_ruijie_password("demo-pass-ruijie", None, exp_hex, m512).unwrap(),
            "a11fff980039a710b323836053aa566d3ac9c57557de27a4634ed64e2eb3fa9f1040c45d8177914532318b4ef3a452a574c03253257d246cb49bc59bc643a18d"
        );
    }

    #[test]
    fn extract_redirect_query_handles_302_js_and_meta() {
        let qs_302 = extract_redirect_query(
            302,
            Some("http://198.51.100.10/eportal/index.jsp?wlanuserip=192.0.2.45&nasip=198.51.100.1#top"),
            "",
        );
        assert_eq!(
            qs_302.as_deref(),
            Some("wlanuserip=192.0.2.45&nasip=198.51.100.1")
        );

        let qs_js = extract_redirect_query(
            200,
            None,
            "<html><script>top.self.location.href='http://198.51.100.10/eportal/index.jsp?wlanuserip=192.0.2.45&mac=00005e005301'</script></html>",
        );
        assert_eq!(
            qs_js.as_deref(),
            Some("wlanuserip=192.0.2.45&mac=00005e005301")
        );

        let qs_meta = extract_redirect_query(
            200,
            None,
            r#"<html><meta http-equiv="refresh" content="0;url=http://198.51.100.10/eportal/index.jsp?wlanuserip=192.0.2.45"></html>"#,
        );
        assert_eq!(qs_meta.as_deref(), Some("wlanuserip=192.0.2.45"));
    }

    #[test]
    fn parse_ruijie_login_and_page_info_matrix() {
        let pi = parse_page_info(
            r#"{"passwordEncrypt":"true","publicKeyExponent":"10001","publicKeyModulus":"abcd1234","mac":"00005e005301","service":{"internet":"校园网"}}"#,
        )
        .unwrap();
        assert!(pi.password_encrypt);
        assert_eq!(pi.public_key_exponent, "10001");
        assert_eq!(pi.public_key_modulus, "abcd1234");
        assert_eq!(pi.mac, "00005e005301");
        assert_eq!(pi.services, vec!["internet"]);

        let (ok_res, idx) = parse_ruijie_login_result(
            r#"{"result":"success","message":"","userIndex":"u_idx_01","validCodeUrl":""}"#,
        )
        .unwrap();
        assert!(ok_res.ok);
        assert_eq!(idx, "u_idx_01");

        let (already, _) = parse_ruijie_login_result(
            r#"{"result":"fail","message":"您已经在线，请勿重复登录"}"#,
        )
        .unwrap();
        assert!(!already.ok);
        assert_eq!(already.ret_code, "2");

        let (limit, _) = parse_ruijie_login_result(
            r#"{"result":"fail","message":"用户同时在线数量已达上限"}"#,
        )
        .unwrap();
        assert!(!limit.ok);
        assert_eq!(limit.ret_code, "3");

        let (hard, _) = parse_ruijie_login_result(
            r#"{"result":"fail","message":"用户不存在或密码错误"}"#,
        )
        .unwrap();
        assert!(!hard.ok);
        assert_eq!(hard.ret_code, "1");

        let (captcha, _) = parse_ruijie_login_result(
            r#"{"result":"fail","message":"请输入验证码","validCodeUrl":"/eportal/validcode?rnd=1"}"#,
        )
        .unwrap();
        assert!(!captcha.ok);
        assert_eq!(captcha.ret_code, "1");
    }
}
