use std::sync::OnceLock;

use base64::alphabet::Alphabet;
use base64::engine::{GeneralPurpose, GeneralPurposeConfig};
use base64::Engine as _;
use serde::Serialize;
use serde_json::Value;

use crate::config::Config;
use crate::portal::{
    default_portal_agent, read_response, Adapter, LoginRequest, PortalConfigInfo, PortalResult,
    PortalSessionInfo,
};
use crate::util::{
    build_query, loose_i64, loose_string, now_unix_ms, now_unix_secs, random_u32,
    sanitize_secrets, unwrap_jsonp,
};

const SRUN_B64_ALPHABET: &str = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA";
const SRUN_N: &str = "200";
const SRUN_TYPE: &str = "1";
const SRUN_ENC_VER: &str = "srun_bx1";
const SRUN_DEFAULT_AC_ID: &str = "1";

pub struct SrunAdapter {
    cfg: Config,
    agent: ureq::Agent,
}

impl SrunAdapter {
    pub fn new(cfg: Config, agent: Option<ureq::Agent>) -> Self {
        let a = agent.unwrap_or_else(|| default_portal_agent(cfg.insecure_tls));
        Self { cfg, agent: a }
    }

    fn base_url(&self) -> String {
        self.cfg.portal_base_url()
    }

    fn ac_id(&self) -> &str {
        let t = self.cfg.ac_id.trim();
        if t.is_empty() {
            SRUN_DEFAULT_AC_ID
        } else {
            t
        }
    }

    fn callback_and_ts() -> (String, String) {
        let ts = now_unix_ms().max(0);
        let r1 = random_u32();
        let r2 = random_u32() % 1_000_000;
        let cb = format!("jQuery11240{r1:010}{r2:06}_{ts}");
        (cb, ts.to_string())
    }

    fn http_get(&self, url: &str) -> Result<(u16, Option<String>, String), String> {
        let resp = match self.agent.get(url).call() {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => {
                let mut msg = e.to_string();
                if let Some(q_idx) = url.find('?') {
                    let query_part = &url[q_idx..];
                    if !query_part.is_empty() {
                        msg = msg.replace(query_part, "?***");
                    }
                }
                return Err(sanitize_secrets(&msg));
            }
        };
        read_response(resp)
    }

    fn fetch_challenge(&self, username: &str, ip: &str) -> Result<ChallengeInfo, String> {
        let base = self.base_url();
        if base.is_empty() {
            return Err("门户地址未配置".to_string());
        }
        let (cb, ts) = Self::callback_and_ts();
        let query = build_query(&[
            ("callback", &cb),
            ("username", username),
            ("ip", ip),
            ("_", &ts),
        ]);
        let url = format!("{base}/cgi-bin/get_challenge?{query}");
        let (status, _, body) = self.http_get(&url)?;
        if status != 200 {
            return Err(format!("get_challenge 返回 HTTP {status}"));
        }
        parse_challenge_response(&body)
    }
}

#[derive(Debug, Clone)]
pub struct ChallengeInfo {
    pub challenge: String,
    pub client_ip: String,
    pub srun_ver: String,
}

impl Adapter for SrunAdapter {
    fn name(&self) -> &'static str {
        "Srun (深澜)"
    }

    fn login(&self, req: &LoginRequest<'_>) -> Result<PortalResult, String> {
        let base = self.base_url();
        if base.is_empty() {
            return Err("门户地址未配置".to_string());
        }

        let ch = self.fetch_challenge(req.account_full, req.ip)?;
        let effective_ip = if !ch.client_ip.is_empty() {
            ch.client_ip.as_str()
        } else {
            req.ip
        };
        let ac_id = self.ac_id();
        let auth = build_srun_auth(
            req.account_full,
            req.password,
            effective_ip,
            ac_id,
            &ch.challenge,
        )?;

        let (os_name, device_name) = if self.cfg.terminal_type == 2 {
            ("Android", "Android")
        } else {
            ("Windows 10", "Windows")
        };
        let (cb, ts) = Self::callback_and_ts();
        let pwd_param = format!("{{MD5}}{}", auth.hmd5);
        let query = build_query(&[
            ("callback", &cb),
            ("action", "login"),
            ("username", req.account_full),
            ("password", &pwd_param),
            ("os", os_name),
            ("name", device_name),
            ("double_stack", "0"),
            ("chksum", &auth.chksum),
            ("info", &auth.info),
            ("ac_id", ac_id),
            ("ip", effective_ip),
            ("n", SRUN_N),
            ("type", SRUN_TYPE),
            ("_", &ts),
        ]);
        let url = format!("{base}/cgi-bin/srun_portal?{query}");
        let (status, _, body) = self.http_get(&url)?;
        if status != 200 {
            return Err(format!("深澜门户返回 HTTP {status}"));
        }
        parse_srun_portal_result(&body, false)
    }

    fn logout(&self, ip: &str, _mac: &str) -> Result<PortalResult, String> {
        let base = self.base_url();
        if base.is_empty() {
            return Ok(PortalResult {
                ok: false,
                msg: "门户地址未配置".to_string(),
                ret_code: String::new(),
            });
        }

        let mut username = String::new();
        let mut effective_ip = ip.trim().to_string();
        if let Some(sess) = self.session_status() {
            if !sess.online && sess.uid.is_empty() {
                return Ok(PortalResult {
                    ok: true,
                    msg: "当前未在线（无需注销）".to_string(),
                    ret_code: "0".to_string(),
                });
            }
            if !sess.uid.is_empty() {
                username = sess.uid;
            }
            if !sess.ipv4.is_empty() {
                effective_ip = sess.ipv4;
            }
        }

        let (cb, ts) = Self::callback_and_ts();
        let ac_id = self.ac_id();
        let mut pairs: Vec<(&str, &str)> = vec![
            ("callback", &cb),
            ("action", "logout"),
            ("ac_id", ac_id),
            ("ip", &effective_ip),
        ];
        if !username.is_empty() {
            pairs.push(("username", &username));
        }
        pairs.push(("_", &ts));
        let url = format!("{base}/cgi-bin/srun_portal?{}", build_query(&pairs));
        let (status, _, body) = self.http_get(&url)?;
        if status != 200 {
            return Err(format!("深澜注销接口返回 HTTP {status}"));
        }
        parse_srun_portal_result(&body, true)
    }

    fn load_config(&self) -> Result<PortalConfigInfo, String> {
        Err("深澜 Srun 协议无需 Dr.COM loadConfig".to_string())
    }

    fn session_status(&self) -> Option<PortalSessionInfo> {
        let base = self.base_url();
        if base.is_empty() {
            return None;
        }
        let (cb, ts) = Self::callback_and_ts();
        let url = format!(
            "{base}/cgi-bin/rad_user_info?{}",
            build_query(&[("callback", &cb), ("_", &ts)])
        );
        let (200, _, body) = self.http_get(&url).ok()? else {
            return None;
        };
        parse_rad_user_info(&body)
    }

    fn self_check(&self) -> Vec<String> {
        let mut issues = Vec::new();
        let ac = self.cfg.ac_id.trim();
        if !ac.is_empty() && !ac.bytes().all(|b| b.is_ascii_digit()) {
            issues.push(format!(
                "深澜 ac_id=\"{ac}\" 包含非数字字符，通常应为纯数字（如 1）"
            ));
        }
        let pref = self.cfg.account_prefix.trim();
        if !pref.is_empty() && !pref.eq_ignore_ascii_case("auto") {
            issues.push(format!(
                "深澜协议不使用 Dr.COM 账号前缀（当前 account_prefix=\"{pref}\" 将被忽略）"
            ));
        }
        match self.fetch_challenge("halcyon_check", "0.0.0.0") {
            Ok(ch) => {
                if ch.challenge.is_empty() {
                    issues.push("深澜 get_challenge 未返回 challenge 令牌".to_string());
                }
            }
            Err(e) => issues.push(format!("深澜 get_challenge 不可达：{e}")),
        }
        issues
    }
}

// ---------------------------------------------------------------------------------------------
// Response parsers
// ---------------------------------------------------------------------------------------------

pub fn parse_challenge_response(body: &str) -> Result<ChallengeInfo, String> {
    let json_text = unwrap_jsonp(body);
    let root: Value = serde_json::from_str(json_text).map_err(|_| {
        let snippet: String = sanitize_secrets(body).chars().take(240).collect();
        format!("get_challenge 响应不是 JSONP/JSON（前 240 字符: {snippet}）")
    })?;
    if !root.is_object() {
        return Err("get_challenge 响应根节点不是 JSON 对象".to_string());
    }
    let challenge = loose_string(&root, "challenge").trim().to_string();
    let client_ip = loose_string(&root, "client_ip").trim().to_string();
    let srun_ver = loose_string(&root, "srun_ver").trim().to_string();
    if challenge.is_empty() {
        let err_msg = first_non_empty(&[
            loose_string(&root, "error_msg"),
            loose_string(&root, "error"),
            loose_string(&root, "res"),
            loose_string(&root, "ecode"),
        ]);
        let detail = if err_msg.is_empty() {
            "未知错误".to_string()
        } else {
            err_msg
        };
        return Err(format!("获取深澜 challenge 失败：{detail}"));
    }
    Ok(ChallengeInfo {
        challenge,
        client_ip,
        srun_ver,
    })
}

pub fn parse_rad_user_info(body: &str) -> Option<PortalSessionInfo> {
    let json_text = unwrap_jsonp(body);
    let root: Value = serde_json::from_str(json_text).ok()?;
    if !root.is_object() {
        return None;
    }
    let err = loose_string(&root, "error").trim().to_string();
    let user_name = loose_string(&root, "user_name").trim().to_string();
    let online_ip = first_non_empty(&[
        loose_string(&root, "online_ip"),
        loose_string(&root, "client_ip"),
    ]);
    let ipv6 = first_non_empty(&[
        loose_string(&root, "online_ipv6"),
        loose_string(&root, "ipv6"),
    ]);
    let now = now_unix_secs();

    if err.eq_ignore_ascii_case("not_online_error") {
        return Some(PortalSessionInfo {
            online: false,
            uid: String::new(),
            used_flow_kb: 0,
            used_time_minutes: 0,
            session_duration_sec: 0,
            ipv4: online_ip,
            ipv6,
            fetched_at_unix: now,
        });
    }

    let online = err.eq_ignore_ascii_case("ok") && (!user_name.is_empty() || !online_ip.is_empty());
    if !online && err.is_empty() && user_name.is_empty() {
        return None;
    }

    let sum_bytes = loose_i64(&root, "sum_bytes").max(0);
    let sum_seconds = loose_i64(&root, "sum_seconds").max(0);
    let add_time = loose_i64(&root, "add_time").max(0);
    let keepalive_time = loose_i64(&root, "keepalive_time").max(0);
    let session_duration_sec = if keepalive_time >= add_time && add_time > 0 {
        keepalive_time - add_time
    } else if add_time > 0 && now >= add_time {
        now - add_time
    } else {
        sum_seconds
    };

    Some(PortalSessionInfo {
        online,
        uid: user_name,
        used_flow_kb: sum_bytes / 1024,
        used_time_minutes: sum_seconds / 60,
        session_duration_sec,
        ipv4: online_ip,
        ipv6,
        fetched_at_unix: now,
    })
}

pub fn parse_srun_portal_result(body: &str, is_logout: bool) -> Result<PortalResult, String> {
    let json_text = unwrap_jsonp(body);
    let root: Value = serde_json::from_str(json_text).map_err(|_| {
        let snippet: String = sanitize_secrets(body).chars().take(240).collect();
        format!("深澜响应不是 JSONP/JSON（原文前 240 字符: {snippet}）")
    })?;
    if !root.is_object() {
        return Err("深澜门户响应根节点不是 JSON 对象".to_string());
    }

    let res = loose_string(&root, "res").trim().to_string();
    let error = loose_string(&root, "error").trim().to_string();
    let ecode = loose_string(&root, "ecode").trim().to_string();
    let error_msg = loose_string(&root, "error_msg").trim().to_string();
    let suc_msg = loose_string(&root, "suc_msg").trim().to_string();
    let ploy_msg = loose_string(&root, "ploy_msg").trim().to_string();

    let has_explicit_error = (!error.is_empty() && !error.eq_ignore_ascii_case("ok"))
        || (!ecode.is_empty() && ecode != "0")
        || !error_msg.is_empty();

    if is_logout {
        let not_online = error.eq_ignore_ascii_case("not_online_error")
            || res.eq_ignore_ascii_case("not_online_error");
        let logout_ok = !has_explicit_error
            && (res.eq_ignore_ascii_case("ok")
                || error.eq_ignore_ascii_case("ok")
                || suc_msg.eq_ignore_ascii_case("logout_ok"));
        if not_online || logout_ok {
            let msg = if not_online {
                "当前未在线（无需注销）".to_string()
            } else if !suc_msg.is_empty() && !suc_msg.eq_ignore_ascii_case("logout_ok") {
                suc_msg
            } else {
                "注销成功".to_string()
            };
            return Ok(PortalResult {
                ok: true,
                msg,
                ret_code: "0".to_string(),
            });
        }
    }

    let already_online_marker = error.eq_ignore_ascii_case("ip_already_online_error")
        || suc_msg.eq_ignore_ascii_case("ip_already_online_error")
        || res.eq_ignore_ascii_case("ip_already_online_error");
    if already_online_marker {
        return Ok(PortalResult {
            ok: false,
            msg: "当前 IP 已在线（ip_already_online_error）".to_string(),
            ret_code: "2".to_string(),
        });
    }

    let ok_flag = res.eq_ignore_ascii_case("ok")
        || error.eq_ignore_ascii_case("ok")
        || suc_msg.eq_ignore_ascii_case("login_ok");
    if ok_flag && !has_explicit_error {
        let msg = if suc_msg.eq_ignore_ascii_case("login_ok") || suc_msg.is_empty() {
            "登录成功".to_string()
        } else {
            suc_msg
        };
        return Ok(PortalResult {
            ok: true,
            msg,
            ret_code: "0".to_string(),
        });
    }

    let raw_detail = first_non_empty(&[
        error_msg.clone(),
        ploy_msg.clone(),
        non_ok(&error),
        non_ok(&res),
        non_zero(&ecode),
    ]);
    let combined = format!("{ecode} {error} {res} {error_msg} {ploy_msg}");
    let low = combined.to_ascii_lowercase();

    // Device / concurrent session limit check first so `is_device_limit_error` triggers cleanly.
    let is_device_limit = low.contains("online_num_error")
        || low.contains("max online")
        || low.contains("max device")
        || low.contains("在线数")
        || low.contains("终端数")
        || low.contains("设备数")
        || low.contains("同时在线")
        || (low.contains("e2620") && (low.contains("limit") || low.contains("超限") || low.contains("上限")));
    if is_device_limit {
        let msg = if raw_detail.is_empty() {
            "在线设备数已达上限（online_num_error）".to_string()
        } else {
            format!("在线设备数已达上限：{raw_detail}")
        };
        return Ok(PortalResult {
            ok: false,
            msg,
            ret_code: "3".to_string(),
        });
    }

    // Already-online codes (E2620 without explicit limit wording, or already_online).
    if low.contains("e2620") || low.contains("already_online") || low.contains("already online") {
        let msg = if raw_detail.is_empty() {
            "账号已在线（E2620）".to_string()
        } else {
            raw_detail
        };
        return Ok(PortalResult {
            ok: false,
            msg,
            ret_code: "2".to_string(),
        });
    }

    // Map well-known Srun error codes to Halcyon's unified ret_code classification:
    // "1" = Hard (credentials/account), "4" = Hard (balance/quota), "3" = Soft (transient).
    let (ret_code, hint) = classify_srun_code(&low);
    let msg = match (hint, raw_detail.is_empty()) {
        (Some(h), true) => h.to_string(),
        (Some(h), false) if !raw_detail.contains(h) => format!("{h}（{raw_detail}）"),
        (_, false) => raw_detail,
        (None, true) => "深澜门户拒绝登录".to_string(),
    };

    Ok(PortalResult {
        ok: false,
        msg,
        ret_code: ret_code.to_string(),
    })
}

fn classify_srun_code(low: &str) -> (&'static str, Option<&'static str>) {
    if low.contains("e2616") || low.contains("balance_error") || low.contains("arrearage") {
        return ("4", Some("账号余额不足或已欠费"));
    }
    if low.contains("e2531") || low.contains("userid_error") || low.contains("user not found") {
        return ("1", Some("账号不存在"));
    }
    if low.contains("e2553") || low.contains("password_error") || low.contains("password is error") {
        return ("1", Some("账号或密码错误"));
    }
    if low.contains("e2606") || low.contains("status_error") || low.contains("available_error") || low.contains("delete_error") {
        return ("1", Some("账号已停用或被禁用"));
    }
    if low.contains("e2601") {
        return ("1", Some("账号不允许通过当前方式登录"));
    }
    if low.contains("e2611") {
        return ("1", Some("MAC 地址绑定校验失败"));
    }
    if low.contains("e2806") || low.contains("e2807") || low.contains("e2808") {
        return ("1", Some("找不到匹配的计费或控制策略"));
    }
    if low.contains("e2532") {
        return ("3", Some("两次认证间隔过短，请稍后重试"));
    }
    if low.contains("e2533") {
        return ("3", Some("认证请求过于频繁，请稍后重试"));
    }
    if low.contains("e2613") {
        return ("3", Some("NAS 端口绑定校验失败"));
    }
    if low.contains("e2833") || low.contains("ip_error") {
        return ("3", Some("IP 地址异常，请重新获取地址后重试"));
    }
    if low.contains("e2901") {
        return ("3", Some("校园网认证后端暂时异常"));
    }
    ("", None)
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

fn non_ok(s: &str) -> String {
    let t = s.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("ok") {
        String::new()
    } else {
        t.to_string()
    }
}

fn non_zero(s: &str) -> String {
    let t = s.trim();
    if t.is_empty() || t == "0" {
        String::new()
    } else {
        t.to_string()
    }
}

// ---------------------------------------------------------------------------------------------
// Pure-Rust Srun `srun_bx1` crypto: HMAC-MD5, SHA-1, Modified XXTEA (`xencode`), Custom Base64
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrunAuthParams {
    pub hmd5: String,
    pub info: String,
    pub chksum: String,
}

#[derive(Serialize)]
struct SrunInfoPayload<'a> {
    username: &'a str,
    password: &'a str,
    ip: &'a str,
    acid: &'a str,
    enc_ver: &'a str,
}

pub fn build_srun_auth(
    username: &str,
    password: &str,
    ip: &str,
    ac_id: &str,
    token: &str,
) -> Result<SrunAuthParams, String> {
    let hmd5 = hmac_md5_hex(token.as_bytes(), password.as_bytes());
    let payload = SrunInfoPayload {
        username,
        password,
        ip,
        acid: ac_id,
        enc_ver: SRUN_ENC_VER,
    };
    let info_json = serde_json::to_string(&payload).map_err(|e| format!("构造深澜载荷失败: {e}"))?;
    let xencoded = xencode(info_json.as_bytes(), token.as_bytes());
    let info = format!("{{SRBX1}}{}", srun_base64(&xencoded));

    let chkstr = format!(
        "{token}{username}{token}{hmd5}{token}{ac_id}{token}{ip}{token}{SRUN_N}{token}{SRUN_TYPE}{token}{info}"
    );
    let chksum = sha1_hex(chkstr.as_bytes());
    Ok(SrunAuthParams { hmd5, info, chksum })
}

fn srun_base64_engine() -> &'static GeneralPurpose {
    static ENGINE: OnceLock<GeneralPurpose> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let alphabet = Alphabet::new(SRUN_B64_ALPHABET).expect("valid Srun Base64 alphabet");
        GeneralPurpose::new(&alphabet, GeneralPurposeConfig::new().with_encode_padding(true))
    })
}

pub fn srun_base64(data: &[u8]) -> String {
    srun_base64_engine().encode(data)
}

/// Srun modified XXTEA (`xencode`).
pub fn xencode(msg: &[u8], key: &[u8]) -> Vec<u8> {
    if msg.is_empty() {
        return Vec::new();
    }
    let mut v = pack_u32_le(msg, true);
    let mut k = pack_u32_le(key, false);
    if k.len() < 4 {
        k.resize(4, 0);
    }

    let n = v.len() - 1;
    let mut z = v[n];
    let mut y: u32;
    let mut d = 0u32;
    const DELTA: u32 = 0x9E37_79B9;
    let mut q = 6 + 52 / (n + 1);

    while q > 0 {
        d = d.wrapping_add(DELTA);
        let e = ((d >> 2) & 3) as usize;
        for p in 0..n {
            y = v[p + 1];
            let mut m = (z >> 5) ^ (y << 2);
            m = m.wrapping_add(((y >> 3) ^ (z << 4)) ^ (d ^ y));
            m = m.wrapping_add(k[(p & 3) ^ e] ^ z);
            v[p] = v[p].wrapping_add(m);
            z = v[p];
        }
        y = v[0];
        let mut m = (z >> 5) ^ (y << 2);
        m = m.wrapping_add(((y >> 3) ^ (z << 4)) ^ (d ^ y));
        m = m.wrapping_add(k[(n & 3) ^ e] ^ z);
        v[n] = v[n].wrapping_add(m);
        z = v[n];
        q -= 1;
    }

    unpack_u32_le(&v)
}

fn pack_u32_le(data: &[u8], include_len: bool) -> Vec<u32> {
    let count = data.len().div_ceil(4);
    let mut out = Vec::with_capacity(count + usize::from(include_len));
    for chunk in data.chunks(4) {
        let mut buf = [0u8; 4];
        buf[..chunk.len()].copy_from_slice(chunk);
        out.push(u32::from_le_bytes(buf));
    }
    if include_len {
        out.push(data.len() as u32);
    }
    out
}

fn unpack_u32_le(words: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(words.len() * 4);
    for &w in words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out
}

fn to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Pure-Rust RFC 1321 MD5.
pub fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee,
        0xf57c_0faf, 0x4787_c62a, 0xa830_4613, 0xfd46_9501,
        0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be,
        0x6b90_1122, 0xfd98_7193, 0xa679_438e, 0x49b4_0821,
        0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa,
        0xd62f_105d, 0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8,
        0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed,
        0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a,
        0xfffa_3942, 0x8771_f681, 0x6d9d_6122, 0xfde5_380c,
        0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70,
        0x289b_7ec6, 0xeaa1_27fa, 0xd4ef_3085, 0x0488_1d05,
        0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665,
        0xf429_2244, 0x432a_ff97, 0xab94_23a7, 0xfc93_a039,
        0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1,
        0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1,
        0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb, 0xeb86_d391,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in padded.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }

        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }

        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// Pure-Rust RFC 2104 HMAC-MD5 returning lowercase hex.
pub fn hmac_md5_hex(key: &[u8], msg: &[u8]) -> String {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = md5(key);
        k_block[..16].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + msg.len());
    for &b in &k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let inner_hash = md5(&inner);

    let mut outer = [0u8; 64 + 16];
    for (i, &b) in k_block.iter().enumerate() {
        outer[i] = b ^ 0x5c;
    }
    outer[64..].copy_from_slice(&inner_hash);
    to_hex_lower(&md5(&outer))
}

/// Pure-Rust RFC 3174 / FIPS 180-4 SHA-1 returning lowercase hex.
pub fn sha1_hex(data: &[u8]) -> String {
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xefcd_ab89;
    let mut h2: u32 = 0x98ba_dcfe;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xc3d2_e1f0;

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc_u32),
                _ => (b ^ c ^ d, 0xca62_c1d6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    to_hex_lower(&out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_md5_hmac_md5_and_sha1_vectors() {
        // RFC 1321 MD5
        assert_eq!(to_hex_lower(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(to_hex_lower(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            to_hex_lower(&md5(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );

        // RFC 2202 HMAC-MD5
        assert_eq!(
            hmac_md5_hex(b"Jefe", b"what do ya want for nothing?"),
            "750c783e6ab0b503eaa86e310a5db738"
        );
        assert_eq!(
            hmac_md5_hex(&[0x0bu8; 16], b"Hi There"),
            "9294727a3638bb1c13f48ef8158bfc9d"
        );
        // Key > 64 bytes
        assert_eq!(
            hmac_md5_hex(
                &[0xaau8; 80],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd"
        );

        // FIPS 180-4 SHA-1
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            sha1_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn srun_bx1_matches_reference_vectors() {
        let a1 = build_srun_auth(
            "20260001",
            "demo-pass-123",
            "192.0.2.45",
            "1",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        assert_eq!(a1.hmd5, "8810b3ed21bae41266e3e5a9af9b789a");
        assert_eq!(
            a1.info,
            "{SRBX1}JCCs7YSI4yUk106/B1lMY73vjSSTPTmEHAyKux/EOqB733G9PFPHq4tiJGT6/7Z5yqBsMyV/FDs9jKL3TvwiLQYIuklMYCAJpavxrvhAhyRpKjb1J65cRXtpmSrAkq8UFEf6VtatwgD="
        );
        assert_eq!(a1.chksum, "38f6f38f288b43be77120cb68eae8176d88e1590");

        let a2 = build_srun_auth(
            "20260002@cmcc",
            "demo-pass-!@#",
            "198.51.100.7",
            "8",
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        )
        .unwrap();
        assert_eq!(a2.hmd5, "10c07b34b9ffa6babd162927ab2f69aa");
        assert_eq!(
            a2.info,
            "{SRBX1}oi7QTCS6XHG8LWzntH8/mqs7PPe/4bcRHfTg7RyosfVCQ8RDvb3VxOpViMj29wpmSfRcCrU7pZD/LYZh0/4PIwnYUsatPPzZCnauk/bhFdgu9+d55umwdTWDsS6SS7Y2gTr1gZYGXGyXcCEkrE1S8L=="
        );
        assert_eq!(a2.chksum, "9f40721106ab2f679210814f919130b1afaca33c");
    }
}
