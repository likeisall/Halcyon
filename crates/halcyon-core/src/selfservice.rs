use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use base64::Engine;
use regex_lite::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::config::normalize_self_service_url;
use crate::util::{
    build_http_agent, build_query, decode_with_charset, extract_charset, format_local_datetime,
    format_mac_dash, local_date_time, loose_bool, loose_f64, loose_i32, loose_i64, loose_string,
    now_unix_secs, random_u32, read_limited_bytes,
};

const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_HISTORY_RECORDS: usize = 100;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfServiceDevice {
    pub session_id: String,
    pub login_time: String,
    pub ip: String,
    pub mac: String,
    pub use_time_seconds: i64,
    pub down_flow_kb: i64,
    pub up_flow_kb: i64,
    pub host_name: String,
    pub terminal_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SelfServiceLoginRecord {
    pub login_time: String,
    pub logout_time: String,
    pub ip: String,
    pub mac: String,
    pub duration_seconds: i64,
    pub flow_kb: i64,
    pub host_name: String,
    pub terminal_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SelfServiceHistoryDevice {
    pub device_key: String,
    pub mac: String,
    pub last_ip: String,
    pub ips: Vec<String>,
    pub host_name: String,
    pub terminal_type: String,
    pub first_seen: String,
    pub last_seen: String,
    pub login_count: usize,
    pub online_now: bool,
    pub total_duration_seconds: i64,
    pub total_flow_kb: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfServiceHistoryResult {
    pub ok: bool,
    pub source: String,
    pub records: Vec<SelfServiceLoginRecord>,
    pub error_message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfServiceAccountInfo {
    pub user_name: String,
    pub real_name: String,
    pub left_money: f64,
    pub status_text: String,
    pub is_stopped: bool,
    pub stop_reason: String,
    pub package_name: String,
    pub max_devices: i32,
    pub left_flow_kb: i64,
    pub use_flow_kb: i64,
    pub online_devices: Vec<SelfServiceDevice>,
    #[serde(default)]
    pub login_history: Vec<SelfServiceLoginRecord>,
    #[serde(default)]
    pub history_devices: Vec<SelfServiceHistoryDevice>,
    #[serde(default)]
    pub history_source: String,
    pub fetched_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfServiceFetchResult {
    pub ok: bool,
    pub needs_captcha: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub captcha_data_url: String,
    pub error_message: String,
    pub info: Option<SelfServiceAccountInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfServiceKickResult {
    pub ok: bool,
    pub message: String,
}

struct Session {
    base_url: String,
    agent: ureq::Agent,
    logged_in_uid: Option<String>,
    pending_uid: Option<String>,
    pending_checkcode: Option<String>,
    pending_action: Option<String>,
}

impl Session {
    fn new(base_url: String) -> Self {
        Self {
            base_url,
            agent: build_http_agent(Duration::from_secs(15), Duration::from_secs(5), false, None, true),
            logged_in_uid: None,
            pending_uid: None,
            pending_checkcode: None,
            pending_action: None,
        }
    }

    fn reset(&mut self) {
        self.logged_in_uid = None;
        self.reset_pending();
        self.agent = build_http_agent(Duration::from_secs(15), Duration::from_secs(5), false, None, true);
    }

    fn reset_pending(&mut self) {
        self.pending_uid = None;
        self.pending_checkcode = None;
        self.pending_action = None;
    }
}

pub struct SelfServiceClient {
    inner: Mutex<Session>,
}

impl SelfServiceClient {
    pub fn new(base_url: &str) -> Self {
        Self {
            inner: Mutex::new(Session::new(normalize_self_service_url(base_url))),
        }
    }

    pub fn update_base_url(&self, base_url: &str) {
        let norm = normalize_self_service_url(base_url);
        let mut s = self.inner.lock().unwrap();
        if !s.base_url.eq_ignore_ascii_case(&norm) {
            s.base_url = norm;
            s.reset();
        }
    }

    pub fn fetch_account_info(
        &self,
        uid: &str,
        password: &str,
        captcha_code: Option<&str>,
    ) -> SelfServiceFetchResult {
        let clean_uid = clean_uid(uid);
        if clean_uid.is_empty() {
            return err_res("账号不能为空");
        }
        let mut s = self.inner.lock().unwrap();
        let base_url = s.base_url.clone();
        if base_url.is_empty() {
            return err_res("尚未配置自助服务地址，请先在设置中填写或点击「自动探测门户」");
        }
        let cap = captcha_code.unwrap_or("").trim();
        for attempt in 0..2 {
            match fetch_core(&mut s, &base_url, &clean_uid, password, cap) {
                Ok(r) => return r,
                Err(CoreErr::Mismatch(actual)) if attempt == 0 && cap.is_empty() => {
                    let _ = actual;
                    s.reset();
                }
                Err(CoreErr::Mismatch(actual)) => {
                    s.reset();
                    return err_res(&format!(
                        "自助服务返回账号（{actual}）与目标账号（{clean_uid}）不一致，请稍后重试"
                    ));
                }
                Err(CoreErr::SessionExpired) if attempt == 0 && cap.is_empty() => {
                    s.reset();
                }
                Err(CoreErr::SessionExpired) => {
                    s.reset();
                    return err_res("自助服务会话已过期，请刷新重试");
                }
                Err(CoreErr::Msg(m)) => return err_res(&m),
            }
        }
        err_res("获取账户信息失败，请重试")
    }

    pub fn refresh_captcha(&self, uid: &str) -> SelfServiceFetchResult {
        let clean_uid = clean_uid(uid);
        if clean_uid.is_empty() {
            return err_res("账号不能为空");
        }
        let mut s = self.inner.lock().unwrap();
        let base_url = s.base_url.clone();
        if base_url.is_empty() {
            return err_res("尚未配置自助服务地址，请先在设置中填写或点击「自动探测门户」");
        }
        s.reset();
        let (status, html) = match fetch_login_page(&mut s, &base_url) {
            Ok(v) => v,
            Err(e) => return err_res(&format!("刷新验证码失败：{e}")),
        };
        if !(200..300).contains(&status) {
            return err_res(&format!("刷新验证码失败（HTTP {status}）"));
        }
        let checkcode = extract_checkcode(&html);
        let action = extract_form_action(&html);
        let cap_url = fetch_random_code(&s.agent, &base_url);
        s.pending_uid = Some(clean_uid);
        s.pending_checkcode = Some(checkcode);
        s.pending_action = Some(action);
        SelfServiceFetchResult {
            ok: false,
            needs_captcha: true,
            captcha_data_url: cap_url,
            error_message: "请输入新验证码".to_string(),
            info: None,
        }
    }

    pub fn kick_device(&self, session_id: &str, expected_uid: Option<&str>) -> SelfServiceKickResult {
        let sid = session_id.trim();
        if sid.is_empty() {
            return SelfServiceKickResult {
                ok: false,
                message: "会话 ID 不能为空".to_string(),
            };
        }
        let mut s = self.inner.lock().unwrap();
        let base_url = s.base_url.clone();
        if base_url.is_empty() {
            return SelfServiceKickResult {
                ok: false,
                message: "尚未配置自助服务地址".to_string(),
            };
        }
        let Some(ref logged) = s.logged_in_uid else {
            return SelfServiceKickResult {
                ok: false,
                message: "自助服务尚未登录，请先刷新账户信息".to_string(),
            };
        };
        if let Some(exp) = expected_uid.map(clean_uid).filter(|v| !v.is_empty()) {
            if !logged.eq_ignore_ascii_case(&exp) {
                return SelfServiceKickResult {
                    ok: false,
                    message: "自助服务会话已切换至其他账号，请先刷新后再执行下线".to_string(),
                };
            }
        }

        let url = format!(
            "{base_url}/dashboard/tooffline?sessionid={}",
            url::form_urlencoded::byte_serialize(sid.as_bytes()).collect::<String>()
        );
        let (status, _, body) = match http_get(&s.agent, &url) {
            Ok(v) => v,
            Err(e) => {
                return SelfServiceKickResult {
                    ok: false,
                    message: format!("强制下线请求失败：{e}"),
                }
            }
        };
        if is_redirect(status) || contains_login_verify_form(&body) {
            s.logged_in_uid = None;
            return SelfServiceKickResult {
                ok: false,
                message: "自助服务会话已过期，请先刷新账户信息".to_string(),
            };
        }
        if status != 200 {
            return SelfServiceKickResult {
                ok: false,
                message: format!("强制下线请求失败（HTTP {status}）"),
            };
        }
        let Ok(root) = serde_json::from_str::<Value>(&body) else {
            return SelfServiceKickResult {
                ok: false,
                message: "强制下线响应格式异常".to_string(),
            };
        };
        let ok = loose_bool(&root, "success");
        let mut msg = loose_string(&root, "msg");
        if msg.is_empty() {
            msg = loose_string(&root, "message");
        }
        SelfServiceKickResult {
            ok,
            message: if msg.is_empty() {
                if ok { "已强制下线该设备" } else { "强制下线失败" }.to_string()
            } else {
                msg
            },
        }
    }

    /// Fetches recent login history records using the active authenticated self-service session.
    /// Tries `/dashboard/getLoginHistory` first, then falls back to `/bill/getUserOnlineLog` (last 30 days).
    pub fn fetch_login_history(&self, expected_uid: Option<&str>) -> SelfServiceHistoryResult {
        let mut s = self.inner.lock().unwrap();
        let base_url = s.base_url.clone();
        if base_url.is_empty() {
            return SelfServiceHistoryResult {
                ok: false,
                source: String::new(),
                records: Vec::new(),
                error_message: "尚未配置自助服务地址".to_string(),
            };
        }
        let Some(ref logged) = s.logged_in_uid else {
            return SelfServiceHistoryResult {
                ok: false,
                source: String::new(),
                records: Vec::new(),
                error_message: "自助服务尚未登录，请先刷新账户信息".to_string(),
            };
        };
        if let Some(exp) = expected_uid.map(clean_uid).filter(|v| !v.is_empty()) {
            if !logged.eq_ignore_ascii_case(&exp) {
                return SelfServiceHistoryResult {
                    ok: false,
                    source: String::new(),
                    records: Vec::new(),
                    error_message: "自助服务会话已切换至其他账号，请先刷新后再试".to_string(),
                };
            }
        }

        // 1. Primary: /dashboard/getLoginHistory
        let dash_url = format!("{base_url}/dashboard/getLoginHistory");
        if let Ok((st, _, body)) = http_get(&s.agent, &dash_url) {
            if is_redirect(st) || contains_login_verify_form(&body) {
                s.logged_in_uid = None;
                return SelfServiceHistoryResult {
                    ok: false,
                    source: String::new(),
                    records: Vec::new(),
                    error_message: "自助服务会话已过期，请先刷新账户信息".to_string(),
                };
            }
            if st == 200 && !body.trim().is_empty() {
                let parsed = parse_login_history_payload(&body);
                if !parsed.is_empty() {
                    return SelfServiceHistoryResult {
                        ok: true,
                        source: "dashboard".to_string(),
                        records: parsed,
                        error_message: String::new(),
                    };
                }
            }
        }

        // 2. Fallback: /bill/getUserOnlineLog (last 30 days, first page up to 50 rows)
        let now = now_unix_secs();
        let (ey, em, ed, _, _, _, _) = local_date_time(now);
        let (sy, sm, sd, _, _, _, _) = local_date_time(now.saturating_sub(30 * 86_400));
        let start_date = format!("{sy:04}-{sm:02}-{sd:02}");
        let end_date = format!("{ey:04}-{em:02}-{ed:02}");
        let bill_url = format!(
            "{base_url}/bill/getUserOnlineLog?pageSize=50&pageNumber=1&offset=0&limit=50&sortName=loginTime&sortOrder=desc&startTime={start_date}&endTime={end_date}"
        );
        if let Ok((st, _, body)) = http_get(&s.agent, &bill_url) {
            if is_redirect(st) || contains_login_verify_form(&body) {
                s.logged_in_uid = None;
                return SelfServiceHistoryResult {
                    ok: false,
                    source: String::new(),
                    records: Vec::new(),
                    error_message: "自助服务会话已过期，请先刷新账户信息".to_string(),
                };
            }
            if st == 200 && !body.trim().is_empty() {
                let parsed = parse_login_history_payload(&body);
                if !parsed.is_empty() {
                    return SelfServiceHistoryResult {
                        ok: true,
                        source: "bill".to_string(),
                        records: parsed,
                        error_message: String::new(),
                    };
                }
            }
        }

        SelfServiceHistoryResult {
            ok: true,
            source: "online_only".to_string(),
            records: Vec::new(),
            error_message: String::new(),
        }
    }

    /// Populates `login_history`, `history_devices`, and `history_source` on an already-fetched
    /// `SelfServiceAccountInfo`, never failing the overall fetch if history endpoints are absent.
    pub fn populate_history(&self, info: &mut SelfServiceAccountInfo) {
        let hist = self.fetch_login_history(Some(&info.user_name));
        if hist.ok && !hist.records.is_empty() {
            info.login_history = hist.records;
            info.history_source = hist.source;
        } else {
            info.login_history.clear();
            info.history_source = "online_only".to_string();
        }
        info.history_devices =
            aggregate_history_devices(&info.online_devices, &info.login_history);
    }
}

enum CoreErr {
    Mismatch(String),
    SessionExpired,
    Msg(String),
}

fn fetch_core(
    s: &mut Session,
    base_url: &str,
    clean_uid: &str,
    password: &str,
    captcha_code: &str,
) -> Result<SelfServiceFetchResult, CoreErr> {
    if s.logged_in_uid
        .as_deref()
        .is_some_and(|u| !u.eq_ignore_ascii_case(clean_uid))
    {
        s.reset();
    }

    if s.logged_in_uid
        .as_deref()
        .is_some_and(|u| u.eq_ignore_ascii_case(clean_uid))
        && captcha_code.is_empty()
    {
        if let Some(html) = try_fetch_dashboard(&s.agent, base_url)? {
            let info = parse_dashboard_and_devices(s, base_url, clean_uid, &html)?;
            return Ok(ok_res(info));
        }
        s.reset();
    }

    if password.is_empty() {
        return Err(CoreErr::Msg("密码不能为空".to_string()));
    }

    let reuse_pending = s
        .pending_uid
        .as_deref()
        .is_some_and(|u| u.eq_ignore_ascii_case(clean_uid))
        && !captcha_code.is_empty()
        && s.pending_checkcode.is_some();

    let (checkcode, verify_action, submit_code) = if reuse_pending {
        (
            s.pending_checkcode.clone().unwrap_or_default(),
            s.pending_action
                .clone()
                .filter(|a| !a.trim().is_empty())
                .unwrap_or_else(|| "/login/verify".to_string()),
            captcha_code.to_string(),
        )
    } else {
        s.reset();
        let (status, html) = fetch_login_page(s, base_url).map_err(CoreErr::Msg)?;
        if !(200..300).contains(&status) {
            return Err(CoreErr::Msg(format!("无法访问自助服务登录页（HTTP {status}）")));
        }
        let cc = extract_checkcode(&html);
        let act = extract_form_action(&html);
        let needs_cap = is_captcha_visible(&html);
        let cap_url = fetch_random_code(&s.agent, base_url);
        if needs_cap {
            s.pending_uid = Some(clean_uid.to_string());
            s.pending_checkcode = Some(cc);
            s.pending_action = Some(act);
            return Ok(SelfServiceFetchResult {
                ok: false,
                needs_captcha: true,
                captcha_data_url: cap_url,
                error_message: if captcha_code.is_empty() {
                    "需要输入验证码".to_string()
                } else {
                    "验证码已更新，请重新输入".to_string()
                },
                info: None,
            });
        }
        (cc, act, String::new())
    };

    let verify_url = resolve_url(base_url, &verify_action).map_err(CoreErr::Msg)?;
    let form = build_query(&[
        ("foo", ""),
        ("bar", ""),
        ("checkcode", &checkcode),
        ("account", clean_uid),
        ("password", password),
        ("code", &submit_code),
    ]);
    s.reset_pending();

    let referer = format!("{base_url}/login/");
    let (status, loc, body) = http_post_form(&s.agent, &verify_url, &form, &referer).map_err(CoreErr::Msg)?;

    let (mut dashboard_html, mut fail_html) = (None, None);
    if is_redirect(status) {
        let l = loc.as_deref().unwrap_or("");
        let target = if l.trim().is_empty() {
            format!("{base_url}/login/")
        } else {
            resolve_url(base_url, l).map_err(CoreErr::Msg)?
        };
        let page = get_with_single_redirect(&s.agent, base_url, &target).map_err(CoreErr::Msg)?;
        if looks_like_dashboard(&page) {
            dashboard_html = Some(page);
        } else {
            fail_html = Some(page);
        }
    } else if status == 200 {
        if looks_like_dashboard(&body) {
            dashboard_html = Some(body);
        } else {
            fail_html = Some(body);
        }
    } else {
        return Err(CoreErr::Msg(format!("自助服务登录请求失败（HTTP {status}）")));
    }

    if let Some(html) = dashboard_html.filter(|h| looks_like_dashboard(h)) {
        let info = parse_dashboard_and_devices(s, base_url, clean_uid, &html)?;
        s.logged_in_uid = Some(clean_uid.to_string());
        return Ok(ok_res(info));
    }

    let fh = fail_html.unwrap_or_default();
    let err_msg = extract_login_error(&fh);
    if is_captcha_visible(&fh) {
        let fresh_cc = extract_checkcode(&fh);
        let fresh_act = extract_form_action(&fh);
        let cap_url = fetch_random_code(&s.agent, base_url);
        s.pending_uid = Some(clean_uid.to_string());
        s.pending_checkcode = Some(if fresh_cc.is_empty() { checkcode } else { fresh_cc });
        s.pending_action = Some(fresh_act);
        return Ok(SelfServiceFetchResult {
            ok: false,
            needs_captcha: true,
            captcha_data_url: cap_url,
            error_message: if err_msg.is_empty() {
                "需要输入验证码".to_string()
            } else {
                err_msg
            },
            info: None,
        });
    }

    Err(CoreErr::Msg(if err_msg.is_empty() {
        "自助服务登录失败，请检查账号或密码".to_string()
    } else {
        err_msg
    }))
}

fn fetch_login_page(s: &mut Session, base_url: &str) -> Result<(u16, String), String> {
    let url = format!("{base_url}/login/");
    let (st, _, html) = http_get(&s.agent, &url)?;
    if is_redirect(st) {
        s.reset();
        let (st2, _, html2) = http_get(&s.agent, &url)?;
        return Ok((st2, html2));
    }
    Ok((st, html))
}

fn try_fetch_dashboard(agent: &ureq::Agent, base_url: &str) -> Result<Option<String>, CoreErr> {
    let url = format!("{base_url}/dashboard");
    let (st, loc, body) = http_get(agent, &url).map_err(CoreErr::Msg)?;
    if is_redirect(st) {
        let l = loc.as_deref().unwrap_or("");
        if l.to_ascii_lowercase().contains("/login") || l.trim().is_empty() {
            return Ok(None);
        }
        let target = resolve_url(base_url, l).map_err(CoreErr::Msg)?;
        let html = get_with_single_redirect(agent, base_url, &target).map_err(CoreErr::Msg)?;
        return Ok(if looks_like_dashboard(&html) { Some(html) } else { None });
    }
    if st != 200 || contains_login_verify_form(&body) {
        return Ok(None);
    }
    Ok(if looks_like_dashboard(&body) { Some(body) } else { None })
}

fn get_with_single_redirect(agent: &ureq::Agent, base_url: &str, url: &str) -> Result<String, String> {
    let (st, loc, body) = http_get(agent, url)?;
    if is_redirect(st) {
        if let Some(l) = loc.as_deref().filter(|v| !v.trim().is_empty()) {
            let next = resolve_url(base_url, l)?;
            let (_, _, body2) = http_get(agent, &next)?;
            return Ok(body2);
        }
    }
    Ok(body)
}

fn fetch_random_code(agent: &ureq::Agent, base_url: &str) -> String {
    let t = format!("0.{:010}", random_u32());
    let url = format!("{base_url}/login/randomCode?t={t}");
    let Ok(resp) = agent.get(&url).call() else {
        return String::new();
    };
    if resp.status() < 200 || resp.status() >= 300 {
        return String::new();
    }
    let mime = resp
        .header("Content-Type")
        .unwrap_or("image/png")
        .split(';')
        .next()
        .unwrap_or("image/png")
        .trim()
        .to_string();
    let Ok(bytes) = read_limited_bytes(resp.into_reader(), 512 * 1024) else {
        return String::new();
    };
    if bytes.is_empty() {
        return String::new();
    }
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    format!("data:{mime};base64,{b64}")
}

fn parse_dashboard_and_devices(
    s: &mut Session,
    base_url: &str,
    clean_uid_val: &str,
    html: &str,
) -> Result<SelfServiceAccountInfo, CoreErr> {
    let user_json = extract_window_user_json(html)
        .ok_or_else(|| CoreErr::Msg("未能从自助服务页面解析到用户信息（window.user）".into()))?;
    let root: Value = serde_json::from_str(&user_json)
        .map_err(|_| CoreErr::Msg("自助服务用户信息 JSON 格式异常".into()))?;
    if !root.is_object() {
        return Err(CoreErr::Msg("自助服务用户信息格式异常".into()));
    }
    let raw_user = loose_string(&root, "userName").trim().to_string();
    if !raw_user.is_empty() && !clean_uid(&raw_user).eq_ignore_ascii_case(clean_uid_val) {
        return Err(CoreErr::Mismatch(raw_user));
    }
    let user_name = if raw_user.is_empty() {
        clean_uid_val.to_string()
    } else {
        raw_user
    };
    let real_name = loose_string(&root, "userRealName").trim().to_string();
    let left_money = loose_f64(&root, "leftMoney");
    let use_flag = if root.get("useFlag").is_some() {
        loose_i32(&root, "useFlag")
    } else {
        1
    };
    let stop_reason = loose_string(&root, "stopReason").trim().to_string();
    let left_flow_kb = (loose_f64(&root, "leftFlow") * 1024.0).round() as i64;
    let use_flow_kb = (loose_f64(&root, "useFlow") * 1024.0).round() as i64;
    let package_name = extract_package_name(&root);
    let max_devices = root
        .get("userGroup")
        .filter(|v| v.is_object())
        .map(|ug| loose_i32(ug, "ipMaxCount"))
        .unwrap_or(0);

    static STATUS_RE: OnceLock<Regex> = OnceLock::new();
    let mut status_text = STATUS_RE
        .get_or_init(|| {
            Regex::new(r#"(?i)<span\s+class\s*=\s*["'][^"']*\blabel\s+label-[^"']+["'][^>]*>([^<]+)</span>"#).unwrap()
        })
        .captures(html)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().to_string())
        .unwrap_or_default();
    if status_text.is_empty() {
        status_text = if use_flag == 0 && !stop_reason.is_empty() {
            "停机".to_string()
        } else {
            "正常".to_string()
        };
    }
    let is_stopped = status_text.contains('停') || (!stop_reason.is_empty() && use_flag == 0);
    let devices = fetch_online_devices(s, base_url)?;

    Ok(SelfServiceAccountInfo {
        user_name,
        real_name,
        left_money,
        status_text,
        is_stopped,
        stop_reason,
        package_name,
        max_devices,
        left_flow_kb,
        use_flow_kb,
        online_devices: devices,
        login_history: Vec::new(),
        history_devices: Vec::new(),
        history_source: String::new(),
        fetched_at_unix: now_unix_secs(),
    })
}

fn fetch_online_devices(s: &mut Session, base_url: &str) -> Result<Vec<SelfServiceDevice>, CoreErr> {
    let url = format!("{base_url}/dashboard/getOnlineList");
    let (st, _, body) = http_get(&s.agent, &url).map_err(CoreErr::Msg)?;
    if is_redirect(st) || contains_login_verify_form(&body) {
        s.logged_in_uid = None;
        return Err(CoreErr::SessionExpired);
    }
    if st != 200 || body.trim().is_empty() {
        return Ok(Vec::new());
    }
    let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(&body) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if !item.is_object() {
            continue;
        }
        let mac_raw = loose_string(&item, "mac");
        let mac = if mac_raw.trim().is_empty() {
            String::new()
        } else {
            format_mac_dash(&mac_raw, true)
        };
        out.push(SelfServiceDevice {
            session_id: loose_string(&item, "sessionId").trim().to_string(),
            login_time: loose_string(&item, "loginTime").trim().to_string(),
            ip: loose_string(&item, "ip").trim().to_string(),
            mac,
            use_time_seconds: loose_i64(&item, "useTime"),
            down_flow_kb: loose_i64(&item, "downFlow"),
            up_flow_kb: loose_i64(&item, "upFlow"),
            host_name: loose_string(&item, "hostName").trim().to_string(),
            terminal_type: loose_string(&item, "terminalType")
                .trim()
                .trim_start_matches('#')
                .trim()
                .to_string(),
        });
    }
    Ok(out)
}

fn http_get(agent: &ureq::Agent, url: &str) -> Result<(u16, Option<String>, String), String> {
    let resp = match agent.get(url).call() {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => return Err(e.to_string()),
    };
    let st = resp.status();
    let loc = resp.header("Location").map(String::from);
    let cs = extract_charset(resp.header("Content-Type"));
    let bytes = read_limited_bytes(resp.into_reader(), MAX_BYTES).map_err(|e| e.to_string())?;
    Ok((st, loc, decode_with_charset(&bytes, cs.as_deref())))
}

fn http_post_form(
    agent: &ureq::Agent,
    url: &str,
    form: &str,
    referer: &str,
) -> Result<(u16, Option<String>, String), String> {
    let resp = match agent
        .post(url)
        .set("Content-Type", "application/x-www-form-urlencoded")
        .set("Referer", referer)
        .send_string(form)
    {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => return Err(e.to_string()),
    };
    let st = resp.status();
    let loc = resp.header("Location").map(String::from);
    let cs = extract_charset(resp.header("Content-Type"));
    let bytes = read_limited_bytes(resp.into_reader(), MAX_BYTES).map_err(|e| e.to_string())?;
    Ok((st, loc, decode_with_charset(&bytes, cs.as_deref())))
}

pub fn clean_uid(uid: &str) -> String {
    let s = uid.trim();
    match s.find('@') {
        Some(i) if i > 0 => s[..i].trim().to_string(),
        _ => s.to_string(),
    }
}

pub fn is_captcha_visible(html: &str) -> bool {
    static TAG_RE: OnceLock<Regex> = OnceLock::new();
    static CLASS_RE: OnceLock<Regex> = OnceLock::new();
    static STYLE_RE: OnceLock<Regex> = OnceLock::new();
    static NONE_RE: OnceLock<Regex> = OnceLock::new();
    let Some(m) = TAG_RE
        .get_or_init(|| Regex::new(r#"(?i)<[^>]*\bid\s*=\s*["']randomDiv["'][^>]*>"#).unwrap())
        .find(html)
    else {
        return false;
    };
    let tag = m.as_str();
    if let Some(c) = CLASS_RE
        .get_or_init(|| Regex::new(r#"(?i)\bclass\s*=\s*["']([^"']*)["']"#).unwrap())
        .captures(tag)
    {
        for cls in c[1].split_whitespace() {
            if cls.eq_ignore_ascii_case("hide")
                || cls.eq_ignore_ascii_case("hidden")
                || cls.eq_ignore_ascii_case("d-none")
            {
                return false;
            }
        }
    }
    if let Some(c) = STYLE_RE
        .get_or_init(|| Regex::new(r#"(?i)\bstyle\s*=\s*["']([^"']*)["']"#).unwrap())
        .captures(tag)
    {
        if NONE_RE
            .get_or_init(|| Regex::new(r"(?i)display\s*:\s*none").unwrap())
            .is_match(&c[1])
        {
            return false;
        }
    }
    true
}

pub fn extract_checkcode(html: &str) -> String {
    static R1: OnceLock<Regex> = OnceLock::new();
    static R2: OnceLock<Regex> = OnceLock::new();
    if let Some(c) = R1
        .get_or_init(|| Regex::new(r#"(?i)name\s*=\s*["']checkcode["'][^>]*value\s*=\s*["']([^"']+)["']"#).unwrap())
        .captures(html)
    {
        return c[1].trim().to_string();
    }
    if let Some(c) = R2
        .get_or_init(|| Regex::new(r#"(?i)value\s*=\s*["']([^"']+)["'][^>]*name\s*=\s*["']checkcode["']"#).unwrap())
        .captures(html)
    {
        return c[1].trim().to_string();
    }
    String::new()
}

pub fn extract_form_action(html: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)<form[^>]*action\s*=\s*["']([^"']+)["']"#).unwrap())
        .captures(html)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/login/verify".to_string())
}

pub fn extract_login_error(html: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r#"\}\)\s*\(\s*(?:"([^"{}]{1,200})"|'([^'{}]{1,200})')\s*\)\s*;"#).unwrap()
    });
    let matches: Vec<_> = re.captures_iter(html).collect();
    for cap in matches.into_iter().rev() {
        let cand = cap
            .get(1)
            .or_else(|| cap.get(2))
            .map(|m| m.as_str().trim())
            .unwrap_or("");
        if cand.is_empty()
            || cand.eq_ignore_ascii_case("window")
            || cand.eq_ignore_ascii_case("document")
            || cand.eq_ignore_ascii_case("jQuery")
            || cand.eq_ignore_ascii_case("undefined")
        {
            continue;
        }
        return cand.to_string();
    }
    String::new()
}

pub fn extract_window_user_json(html: &str) -> Option<String> {
    static R1: OnceLock<Regex> = OnceLock::new();
    if let Some(m) = R1
        .get_or_init(|| {
            Regex::new(r"(?s)window\.user\s*=\s*user\s*\|\|\s*\{\}\s*;\s*\}\)\s*\(\s*").unwrap()
        })
        .find(html)
    {
        if let Some(obj) = extract_balanced_json(html, m.end()) {
            return Some(obj);
        }
    }
    if let Some(idx) = html.find("\"accessGrant\"") {
        // Walk backwards tracking brace depth to locate the enclosing top-level object start.
        let bytes = html.as_bytes();
        let mut depth = 0i32;
        let mut i = idx;
        while i > 0 {
            i -= 1;
            match bytes[i] {
                b'}' => depth += 1,
                b'{' => {
                    if depth == 0 {
                        if let Some(obj) = extract_balanced_json(html, i) {
                            if obj.contains("\"accessGrant\"") {
                                return Some(obj);
                            }
                        }
                    } else {
                        depth -= 1;
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn extract_balanced_json(text: &str, mut start: usize) -> Option<String> {
    let bytes = text.as_bytes();
    while start < bytes.len() && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    if start >= bytes.len() || bytes[start] != b'{' {
        return None;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for (off, ch) in text[start..].char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(text[start..start + off + 1].to_string());
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_package_name(root: &Value) -> String {
    if let Some(sd) = root.get("serviceDefault").filter(|v| v.is_object()) {
        let name = loose_string(sd, "defaultName").trim().to_string();
        if !name.is_empty() {
            return name;
        }
    }
    if let Some(ug) = root.get("userGroup").filter(|v| v.is_object()) {
        let name = loose_string(ug, "userGroupName");
        let cleaned = match name.to_ascii_lowercase().find("|dn=") {
            Some(i) => &name[..i],
            None => name.as_str(),
        }
        .trim()
        .trim_end_matches('|')
        .trim();
        if !cleaned.is_empty() {
            return cleaned.to_string();
        }
    }
    String::new()
}

fn looks_like_dashboard(html: &str) -> bool {
    html.contains("window.user") || html.contains("\"accessGrant\"")
}

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn contains_login_verify_form(body: &str) -> bool {
    let low = body.to_ascii_lowercase();
    low.contains("/login/verify\"") || low.contains("/login/verify'")
}

pub fn resolve_url(base_url: &str, target: &str) -> Result<String, String> {
    let base_slash = format!("{}/", base_url.trim_end_matches('/'));
    let base = Url::parse(&base_slash).map_err(|_| "自助服务基础地址无效".to_string())?;
    let t = target.trim();
    if t.is_empty() {
        return Ok(format!(
            "{}://{}{}",
            base.scheme(),
            base.host_str().unwrap_or(""),
            base.path()
        ));
    }
    let resolved = if t.starts_with('/') && !t.starts_with("//") {
        let base_path = base.path().trim_end_matches('/');
        if !base_path.is_empty()
            && (t.eq_ignore_ascii_case(base_path)
                || t.to_ascii_lowercase().starts_with(&format!("{}/", base_path.to_ascii_lowercase()))
                || t.to_ascii_lowercase().starts_with(&format!("{}?", base_path.to_ascii_lowercase())))
        {
            base.join(t)
        } else {
            Url::parse(&format!("{}{}", base_url.trim_end_matches('/'), t))
        }
    } else {
        base.join(t)
    }
    .map_err(|_| "自助服务跳转目标跨源或协议降级，已拒绝".to_string())?;

    let valid_scheme = resolved.scheme() == "http" || resolved.scheme() == "https";
    let same_host = base
        .host_str()
        .zip(resolved.host_str())
        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
    let same_port = base.port_or_known_default() == resolved.port_or_known_default();
    let downgraded = base.scheme() == "https" && resolved.scheme() == "http";
    if !valid_scheme || !same_host || !same_port || downgraded {
        return Err("自助服务跳转目标跨源或协议降级，已拒绝".to_string());
    }
    Ok(resolved.to_string())
}

fn ok_res(info: SelfServiceAccountInfo) -> SelfServiceFetchResult {
    SelfServiceFetchResult {
        ok: true,
        needs_captcha: false,
        captcha_data_url: String::new(),
        error_message: String::new(),
        info: Some(info),
    }
}

fn err_res(msg: &str) -> SelfServiceFetchResult {
    SelfServiceFetchResult {
        ok: false,
        needs_captcha: false,
        captcha_data_url: String::new(),
        error_message: msg.to_string(),
        info: None,
    }
}

fn normalize_mac_optional(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "-" || trimmed.eq_ignore_ascii_case("null") {
        return String::new();
    }
    let formatted = format_mac_dash(trimmed, true);
    if formatted.is_empty() || formatted == "00-00-00-00-00-00" {
        return String::new();
    }
    formatted
}

fn clean_terminal_type(raw: &str) -> String {
    let s = raw.trim().trim_start_matches('#').trim();
    if s.is_empty() || s == "-" || s.eq_ignore_ascii_case("null") {
        String::new()
    } else {
        s.to_string()
    }
}

fn clean_host_name(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() || s == "-" || s.eq_ignore_ascii_case("null") {
        String::new()
    } else {
        s.to_string()
    }
}

fn value_as_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

fn value_as_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f.round() as i64)),
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                t.parse::<i64>()
                    .ok()
                    .or_else(|| t.parse::<f64>().ok().map(|f| f.round() as i64))
            }
        }
        _ => None,
    }
}

fn value_as_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

/// Normalizes a timestamp value (epoch ms, epoch secs, or formatted string) into `(display_str, Option<unix_secs>)`.
fn normalize_history_time(v: &Value) -> (String, Option<i64>) {
    match v {
        Value::Number(_) => {
            let Some(n) = value_as_i64(v) else {
                return (String::new(), None);
            };
            epoch_to_display(n)
        }
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() || t == "-" || t.eq_ignore_ascii_case("null") {
                return (String::new(), None);
            }
            if t.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(n) = t.parse::<i64>() {
                    return epoch_to_display(n);
                }
            }
            // Normalize `/` to `-` and trim trailing `.0` fractional seconds if present.
            let norm = t.replace('/', "-");
            let norm = norm.split('.').next().unwrap_or(&norm).trim().to_string();
            (norm, None)
        }
        _ => (String::new(), None),
    }
}

fn epoch_to_display(n: i64) -> (String, Option<i64>) {
    if n <= 0 {
        return (String::new(), None);
    }
    // 13-digit milliseconds (e.g. >= 1_000_000_000_000) vs 10-digit seconds (>= 100_000_000).
    let secs = if n >= 100_000_000_000 {
        n / 1000
    } else if n >= 100_000_000 {
        n
    } else {
        return (String::new(), None);
    };
    (format_local_datetime(secs), Some(secs))
}

fn first_field<'a>(obj: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a Value> {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            if !v.is_null() {
                return Some(v);
            }
        }
    }
    None
}

/// Parses Dr.COM `/dashboard/getLoginHistory` or `/bill/getUserOnlineLog` JSON into normalized records.
/// Supports positional 2D arrays, object arrays, and `{ rows / data / list: [...] }` envelopes.
pub fn parse_login_history_payload(body: &str) -> Vec<SelfServiceLoginRecord> {
    let Ok(root) = serde_json::from_str::<Value>(body.trim()) else {
        return Vec::new();
    };
    let items: Option<&Vec<Value>> = match &root {
        Value::Array(arr) => Some(arr),
        Value::Object(map) => ["rows", "data", "list", "records"]
            .iter()
            .find_map(|k| map.get(*k).and_then(Value::as_array)),
        _ => None,
    };
    let Some(items) = items else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len().min(MAX_HISTORY_RECORDS));
    for item in items {
        if out.len() >= MAX_HISTORY_RECORDS {
            break;
        }
        let rec = match item {
            Value::Array(cols) => parse_history_row_array(cols),
            Value::Object(map) => parse_history_row_object(map),
            _ => None,
        };
        if let Some(r) = rec {
            out.push(r);
        }
    }
    out.sort_by(|a, b| b.login_time.cmp(&a.login_time));
    out
}

fn parse_history_row_array(cols: &[Value]) -> Option<SelfServiceLoginRecord> {
    if cols.len() < 4 {
        return None;
    }
    let (login_time, login_secs) = normalize_history_time(&cols[0]);
    let (logout_time, logout_secs) = normalize_history_time(&cols[1]);
    let ip = value_as_string(&cols[2]);
    let mac = normalize_mac_optional(&value_as_string(&cols[3]));
    if login_time.is_empty() && ip.is_empty() && mac.is_empty() {
        return None;
    }
    let duration_seconds = match (login_secs, logout_secs) {
        (Some(a), Some(b)) if b >= a => b - a,
        _ => cols
            .get(4)
            .and_then(value_as_i64)
            .filter(|&v| v > 0)
            .unwrap_or(0),
    };
    let flow_kb = cols
        .get(5)
        .and_then(value_as_f64)
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|v| {
            // Dr.COM getLoginHistory flow is commonly in MB when fractional or small; store KB when large.
            // Use raw KB if >= 1024 and integral, otherwise treat fractional MB as MB * 1024.
            if v.fract() != 0.0 {
                (v * 1024.0).round() as i64
            } else {
                v.round() as i64
            }
        })
        .unwrap_or(0);
    let host_name = cols
        .get(8)
        .map(|v| clean_host_name(&value_as_string(v)))
        .unwrap_or_default();
    let terminal_type = cols
        .get(9)
        .map(|v| clean_terminal_type(&value_as_string(v)))
        .unwrap_or_default();

    Some(SelfServiceLoginRecord {
        login_time,
        logout_time,
        ip,
        mac,
        duration_seconds,
        flow_kb,
        host_name,
        terminal_type,
    })
}

fn parse_history_row_object(map: &serde_json::Map<String, Value>) -> Option<SelfServiceLoginRecord> {
    let (login_time, login_secs) = first_field(map, &["loginTime", "login_time", "startTime"])
        .map(normalize_history_time)
        .unwrap_or_default();
    let (logout_time, logout_secs) = first_field(map, &["logoutTime", "logout_time", "endTime"])
        .map(normalize_history_time)
        .unwrap_or_default();
    let ip = first_field(map, &["ip", "userIp", "userIpv4", "loginIp", "ipv4"])
        .map(value_as_string)
        .unwrap_or_default();
    let mac = first_field(
        map,
        &["mac", "userMac", "userMacAddress", "macAddress", "terminalMac"],
    )
    .map(|v| normalize_mac_optional(&value_as_string(v)))
    .unwrap_or_default();
    if login_time.is_empty() && ip.is_empty() && mac.is_empty() {
        return None;
    }
    let duration_seconds = match (login_secs, logout_secs) {
        (Some(a), Some(b)) if b >= a => b - a,
        _ => first_field(map, &["useTime", "use_time", "duration"])
            .and_then(value_as_i64)
            .filter(|&v| v > 0)
            .or_else(|| {
                // `bill/getUserOnlineLog` often reports `time` in minutes.
                first_field(map, &["time"])
                    .and_then(value_as_i64)
                    .filter(|&v| v > 0)
                    .map(|m| m.saturating_mul(60))
            })
            .unwrap_or(0),
    };
    let flow_kb = {
        let down = first_field(map, &["downFlow", "down_flow"])
            .and_then(value_as_i64)
            .unwrap_or(0)
            .max(0);
        let up = first_field(map, &["upFlow", "up_flow"])
            .and_then(value_as_i64)
            .unwrap_or(0)
            .max(0);
        if down + up > 0 {
            down.saturating_add(up)
        } else {
            let inet_down = first_field(map, &["internetDownFlow"])
                .and_then(value_as_f64)
                .unwrap_or(0.0);
            let inet_up = first_field(map, &["internetUpFlow"])
                .and_then(value_as_f64)
                .unwrap_or(0.0);
            if inet_down + inet_up > 0.0 {
                ((inet_down + inet_up) * 1024.0).round() as i64
            } else {
                first_field(map, &["useFlow", "flow"])
                    .and_then(value_as_f64)
                    .filter(|v| v.is_finite() && *v > 0.0)
                    .map(|v| {
                        if v.fract() != 0.0 {
                            (v * 1024.0).round() as i64
                        } else {
                            v.round() as i64
                        }
                    })
                    .unwrap_or(0)
            }
        }
    };
    let host_name = first_field(map, &["hostName", "host_name", "terminalName"])
        .map(|v| clean_host_name(&value_as_string(v)))
        .unwrap_or_default();
    let terminal_type = first_field(map, &["terminalType", "terminal_type", "osName"])
        .map(|v| clean_terminal_type(&value_as_string(v)))
        .unwrap_or_default();

    Some(SelfServiceLoginRecord {
        login_time,
        logout_time,
        ip,
        mac,
        duration_seconds,
        flow_kb,
        host_name,
        terminal_type,
    })
}

/// Deduplicates and aggregates all devices that have logged into the account from both
/// current `online` sessions and historical `history` login records.
/// Groups primarily by normalized MAC (falling back to IP when MAC is unavailable).
pub fn aggregate_history_devices(
    online: &[SelfServiceDevice],
    history: &[SelfServiceLoginRecord],
) -> Vec<SelfServiceHistoryDevice> {
    use std::collections::HashMap;

    // Build an unambiguous IP -> MAC hint table so MAC-less records can merge into known devices.
    let mut ip_mac_candidates: HashMap<String, Vec<String>> = HashMap::new();
    let mut register_ip_mac = |ip: &str, mac: &str| {
        let ip_t = ip.trim();
        let mac_n = normalize_mac_optional(mac);
        if !ip_t.is_empty() && !mac_n.is_empty() {
            let entry = ip_mac_candidates.entry(ip_t.to_string()).or_default();
            if !entry.iter().any(|m| m == &mac_n) {
                entry.push(mac_n);
            }
        }
    };
    for d in online {
        register_ip_mac(&d.ip, &d.mac);
    }
    for r in history {
        register_ip_mac(&r.ip, &r.mac);
    }
    let unique_mac_for_ip = |ip: &str| -> Option<String> {
        ip_mac_candidates
            .get(ip.trim())
            .filter(|v| v.len() == 1)
            .map(|v| v[0].clone())
    };

    struct Acc {
        dev: SelfServiceHistoryDevice,
        seen_login_times: Vec<String>,
    }

    let mut by_key: HashMap<String, Acc> = HashMap::new();

    let mut ingest = |mac_raw: &str,
                      ip_raw: &str,
                      host_raw: &str,
                      term_raw: &str,
                      login_time: &str,
                      dur: i64,
                      flow: i64,
                      is_online: bool| {
        let ip = ip_raw.trim().to_string();
        let mut mac = normalize_mac_optional(mac_raw);
        if mac.is_empty() && !ip.is_empty() {
            if let Some(m) = unique_mac_for_ip(&ip) {
                mac = m;
            }
        }
        let key = if !mac.is_empty() {
            mac.clone()
        } else if !ip.is_empty() {
            format!("ip:{ip}")
        } else {
            return;
        };

        let host = clean_host_name(host_raw);
        let term = clean_terminal_type(term_raw);
        let lt = login_time.trim().to_string();

        let acc = by_key.entry(key.clone()).or_insert_with(|| Acc {
            dev: SelfServiceHistoryDevice {
                device_key: key,
                mac: mac.clone(),
                last_ip: String::new(),
                ips: Vec::new(),
                host_name: String::new(),
                terminal_type: String::new(),
                first_seen: String::new(),
                last_seen: String::new(),
                login_count: 0,
                online_now: false,
                total_duration_seconds: 0,
                total_flow_kb: 0,
            },
            seen_login_times: Vec::new(),
        });

        if is_online {
            acc.dev.online_now = true;
        }
        if acc.dev.mac.is_empty() && !mac.is_empty() {
            acc.dev.mac = mac;
        }

        // Avoid double-counting an active online session that already appears in history.
        let already_counted = is_online && !lt.is_empty() && acc.seen_login_times.iter().any(|t| t == &lt);
        if !already_counted {
            acc.dev.login_count += 1;
            if !lt.is_empty() {
                acc.seen_login_times.push(lt.clone());
            }
            if dur > 0 {
                acc.dev.total_duration_seconds = acc.dev.total_duration_seconds.saturating_add(dur);
            }
            if flow > 0 {
                acc.dev.total_flow_kb = acc.dev.total_flow_kb.saturating_add(flow);
            }
        }

        let is_newer_time = !lt.is_empty()
            && (acc.dev.last_seen.is_empty() || lt.as_str() >= acc.dev.last_seen.as_str());
        if !lt.is_empty() {
            if acc.dev.first_seen.is_empty() || lt < acc.dev.first_seen {
                acc.dev.first_seen = lt.clone();
            }
            if acc.dev.last_seen.is_empty() || lt > acc.dev.last_seen {
                acc.dev.last_seen = lt;
            }
        }

        if !ip.is_empty() {
            if is_newer_time || acc.dev.last_ip.is_empty() {
                acc.dev.last_ip = ip.clone();
            }
            if !acc.dev.ips.iter().any(|x| x == &ip) {
                acc.dev.ips.push(ip);
            }
        }
        if !host.is_empty() && (acc.dev.host_name.is_empty() || is_newer_time) {
            acc.dev.host_name = host;
        }
        if !term.is_empty() && (acc.dev.terminal_type.is_empty() || is_newer_time) {
            acc.dev.terminal_type = term;
        }
    };

    // Ingest historical records first, then overlay current online sessions.
    for r in history {
        ingest(
            &r.mac,
            &r.ip,
            &r.host_name,
            &r.terminal_type,
            &r.login_time,
            r.duration_seconds,
            r.flow_kb,
            false,
        );
    }
    for d in online {
        let flow = d.down_flow_kb.max(0).saturating_add(d.up_flow_kb.max(0));
        ingest(
            &d.mac,
            &d.ip,
            &d.host_name,
            &d.terminal_type,
            &d.login_time,
            d.use_time_seconds,
            flow,
            true,
        );
    }

    let mut list: Vec<SelfServiceHistoryDevice> = by_key.into_values().map(|a| a.dev).collect();
    // Move `last_ip` to the front of `ips` for consistent display.
    for dev in &mut list {
        if !dev.last_ip.is_empty() {
            if let Some(pos) = dev.ips.iter().position(|x| x == &dev.last_ip) {
                if pos > 0 {
                    let ip = dev.ips.remove(pos);
                    dev.ips.insert(0, ip);
                }
            }
        }
    }
    list.sort_by(|a, b| {
        b.online_now
            .cmp(&a.online_now)
            .then_with(|| b.last_seen.cmp(&a.last_seen))
            .then_with(|| b.login_count.cmp(&a.login_count))
            .then_with(|| a.device_key.cmp(&b.device_key))
    });
    list
}
