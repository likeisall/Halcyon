use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

use crate::update::Sha256;
use crate::util::{constant_time_eq, now_unix_secs, random_bytes, random_hex};

pub const SESSION_COOKIE_NAME: &str = "halcyon_session";
pub const PBKDF2_SCHEME: &str = "pbkdf2-sha256";
pub const PBKDF2_DEFAULT_ITERATIONS: u32 = 100_000;
pub const PBKDF2_MIN_ITERATIONS: u32 = 10_000;
pub const PBKDF2_MAX_ITERATIONS: u32 = 1_000_000;
pub const DEFAULT_WEB_SESSION_TTL_HOURS: u32 = 24;

const MAX_SESSIONS: usize = 64;
const MAX_TRACKED_IPS: usize = 256;
const RATE_LIMIT_RESET_SECS: i64 = 600;

/// Pure-Rust FIPS 180-4 SHA-256 (delegating to `crate::update::Sha256`, zero heap allocations).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

fn hmac_sha256_states(key: &[u8]) -> (Sha256, Sha256) {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    let mut outer = Sha256::new();
    outer.update(&opad);
    (inner, outer)
}

/// Pure-Rust RFC 2104 HMAC-SHA256 (zero heap allocations).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let (mut inner, mut outer) = hmac_sha256_states(key);
    inner.update(msg);
    let inner_hash = inner.finalize();
    outer.update(&inner_hash);
    outer.finalize()
}

/// Pure-Rust RFC 2898 PBKDF2-HMAC-SHA256 (32-byte derived key, zero heap allocations).
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let (inner_base, outer_base) = hmac_sha256_states(password);

    let mut inner = inner_base.clone();
    inner.update(salt);
    inner.update(&1u32.to_be_bytes());
    let inner_hash = inner.finalize();

    let mut outer = outer_base.clone();
    outer.update(&inner_hash);
    let mut u = outer.finalize();
    let mut acc = u;

    for _ in 1..iterations {
        let mut inner_it = inner_base.clone();
        inner_it.update(&u);
        let inner_it_hash = inner_it.finalize();

        let mut outer_it = outer_base.clone();
        outer_it.update(&inner_it_hash);
        u = outer_it.finalize();

        for (a, b) in acc.iter_mut().zip(u.iter()) {
            *a ^= *b;
        }
    }
    acc
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let (pairs, rem) = bytes.as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi_b, lo_b] in pairs {
        let hi = hex_val(hi_b)?;
        let lo = hex_val(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn validate_password_policy(password: &str) -> Result<(), String> {
    let len = password.chars().count();
    if len < 8 {
        return Err("管理口令长度不能少于 8 位".to_string());
    }
    if len > 128 {
        return Err("管理口令长度不能超过 128 位".to_string());
    }
    if password.chars().any(|c| c.is_control()) {
        return Err("管理口令不能包含控制字符或换行符".to_string());
    }
    Ok(())
}

pub fn hash_password(password: &str) -> Result<String, String> {
    hash_password_with_iterations(password, PBKDF2_DEFAULT_ITERATIONS)
}

pub fn hash_password_with_iterations(password: &str, iterations: u32) -> Result<String, String> {
    validate_password_policy(password)?;
    let iter = iterations.clamp(PBKDF2_MIN_ITERATIONS, PBKDF2_MAX_ITERATIONS);
    let salt = random_bytes(16);
    let dk = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iter);
    Ok(format!(
        "{PBKDF2_SCHEME}${iter}${}${}",
        hex_encode(&salt),
        hex_encode(&dk)
    ))
}

fn parse_hash_parts(encoded: &str) -> Option<(u32, Vec<u8>, [u8; 32])> {
    let mut parts = encoded.trim().split('$');
    let scheme = parts.next()?;
    let iter_str = parts.next()?;
    let salt_hex = parts.next()?;
    let dk_hex = parts.next()?;
    if parts.next().is_some() || scheme != PBKDF2_SCHEME {
        return None;
    }
    let iter: u32 = iter_str.parse().ok()?;
    if !(PBKDF2_MIN_ITERATIONS..=PBKDF2_MAX_ITERATIONS).contains(&iter) {
        return None;
    }
    let salt = hex_decode(salt_hex)?;
    if !(8..=64).contains(&salt.len()) {
        return None;
    }
    let dk_vec = hex_decode(dk_hex)?;
    if dk_vec.len() != 32 {
        return None;
    }
    let mut dk = [0u8; 32];
    dk.copy_from_slice(&dk_vec);
    Some((iter, salt, dk))
}

pub fn is_valid_password_hash(encoded: &str) -> bool {
    parse_hash_parts(encoded).is_some()
}

pub fn verify_password(password: &str, encoded: &str) -> bool {
    let Some((iter, salt, expected)) = parse_hash_parts(encoded) else {
        return false;
    };
    if password.is_empty() || password.len() > 512 {
        return false;
    }
    let actual = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iter);
    constant_time_eq(&actual, &expected)
}

pub fn validate_web_listen_addr(raw: &str) -> Result<Option<SocketAddr>, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok(None);
    }
    let addr: SocketAddr = t.parse().map_err(|_| {
        format!(
            "web_listen 地址格式无效（{t}），请使用 IP:端口，例如 0.0.0.0:17890 或 192.168.1.1:17890"
        )
    })?;
    if addr.port() == 0 {
        return Err("web_listen 端口不能为 0，请指定固定端口（例如 17890）".to_string());
    }
    Ok(Some(addr))
}

pub fn parse_cookie_value<'a>(cookie_header: &'a str, name: &str) -> Option<&'a str> {
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if k.trim() == name {
            let val = v.trim();
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

pub fn build_session_cookie(sid: &str, ttl_secs: u64) -> String {
    format!(
        "{SESSION_COOKIE_NAME}={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={ttl_secs}"
    )
}

pub fn build_clear_session_cookie() -> String {
    format!("{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
}

#[derive(Debug, Clone)]
struct SessionRecord {
    id: String,
    created_at: i64,
    last_seen: i64,
    expires_at: i64,
    peer_ip: Option<IpAddr>,
}

#[derive(Debug, Clone)]
struct RateLimitRecord {
    failures: u32,
    last_fail_at: i64,
    locked_until: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginError {
    NotConfigured,
    InvalidPassword,
    RateLimited { retry_after_secs: u64 },
}

pub struct WebAuthManager {
    password_hash: RwLock<String>,
    session_ttl_secs: AtomicU64,
    sessions: Mutex<Vec<SessionRecord>>,
    rate_limits: Mutex<HashMap<IpAddr, RateLimitRecord>>,
    verify_gate: Mutex<()>,
}

impl WebAuthManager {
    pub fn new(password_hash: String, session_ttl_hours: u32) -> Self {
        let ttl_secs = u64::from(session_ttl_hours.clamp(1, 168)) * 3600;
        Self {
            password_hash: RwLock::new(password_hash.trim().to_string()),
            session_ttl_secs: AtomicU64::new(ttl_secs),
            sessions: Mutex::new(Vec::new()),
            rate_limits: Mutex::new(HashMap::new()),
            verify_gate: Mutex::new(()),
        }
    }

    pub fn has_password(&self) -> bool {
        let g = self.password_hash.read().unwrap();
        is_valid_password_hash(&g)
    }

    pub fn session_ttl_secs(&self) -> u64 {
        self.session_ttl_secs.load(Ordering::Relaxed)
    }

    pub fn set_session_ttl_hours(&self, hours: u32) {
        let ttl_secs = u64::from(hours.clamp(1, 168)) * 3600;
        self.session_ttl_secs.store(ttl_secs, Ordering::Relaxed);
    }

    pub fn update_password_hash(&self, new_hash: String, revoke_sessions: bool) {
        {
            let mut g = self.password_hash.write().unwrap();
            *g = new_hash.trim().to_string();
        }
        if revoke_sessions {
            self.revoke_all_sessions();
        }
    }

    pub fn verify_current_password(&self, password: &str) -> bool {
        let hash = self.password_hash.read().unwrap().clone();
        verify_password(password, &hash)
    }

    pub fn attempt_login(
        &self,
        password: &str,
        peer_ip: Option<IpAddr>,
    ) -> Result<(String, u64), LoginError> {
        let key_ip = peer_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

        // Fast-path rate-limit check so locked IPs fail immediately without waiting behind PBKDF2.
        {
            let now = now_unix_secs();
            let rl = self.rate_limits.lock().unwrap();
            if let Some(entry) = rl.get(&key_ip) {
                if entry.locked_until > now {
                    return Err(LoginError::RateLimited {
                        retry_after_secs: (entry.locked_until - now) as u64,
                    });
                }
            }
        }

        // Serialize password verification to eliminate concurrent brute-force bursts and PBKDF2 CPU spikes.
        let _gate = self.verify_gate.lock().unwrap();

        // Re-check rate limit after acquiring `verify_gate`.
        {
            let now = now_unix_secs();
            let rl = self.rate_limits.lock().unwrap();
            if let Some(entry) = rl.get(&key_ip) {
                if entry.locked_until > now {
                    return Err(LoginError::RateLimited {
                        retry_after_secs: (entry.locked_until - now) as u64,
                    });
                }
            }
        }

        let hash = self.password_hash.read().unwrap().clone();
        if !is_valid_password_hash(&hash) {
            return Err(LoginError::NotConfigured);
        }

        if !verify_password(password, &hash) {
            let now = now_unix_secs();
            let mut rl = self.rate_limits.lock().unwrap();
            if rl.len() >= MAX_TRACKED_IPS && !rl.contains_key(&key_ip) {
                // Prune stale entries first.
                rl.retain(|_, v| {
                    v.locked_until > now || now.saturating_sub(v.last_fail_at) < RATE_LIMIT_RESET_SECS
                });
            }
            if rl.len() >= MAX_TRACKED_IPS && !rl.contains_key(&key_ip) {
                // Prefer evicting the oldest *unlocked* IP so rotating IPs cannot evict an actively locked IP.
                let evict_key = rl
                    .iter()
                    .filter(|(_, v)| v.locked_until <= now)
                    .min_by_key(|(_, v)| v.last_fail_at)
                    .map(|(k, _)| *k)
                    .or_else(|| {
                        rl.iter()
                            .min_by_key(|(_, v)| (v.locked_until, v.last_fail_at))
                            .map(|(k, _)| *k)
                    });
                if let Some(k) = evict_key {
                    rl.remove(&k);
                }
            }
            let entry = rl.entry(key_ip).or_insert(RateLimitRecord {
                failures: 0,
                last_fail_at: now,
                locked_until: 0,
            });
            if now.saturating_sub(entry.last_fail_at) > RATE_LIMIT_RESET_SECS {
                entry.failures = 0;
                entry.locked_until = 0;
            }
            entry.failures = entry.failures.saturating_add(1);
            entry.last_fail_at = now;
            let lock_secs = if entry.failures >= 12 {
                900
            } else if entry.failures >= 8 {
                300
            } else if entry.failures >= 5 {
                60
            } else {
                0
            };
            if lock_secs > 0 {
                entry.locked_until = now + lock_secs;
                return Err(LoginError::RateLimited {
                    retry_after_secs: lock_secs as u64,
                });
            }
            return Err(LoginError::InvalidPassword);
        }

        self.rate_limits.lock().unwrap().remove(&key_ip);

        let ttl = self.session_ttl_secs();
        let sid = self.create_session(peer_ip, now_unix_secs(), ttl);
        Ok((sid, ttl))
    }

    pub fn create_session_now(&self, peer_ip: Option<IpAddr>) -> (String, u64) {
        let ttl = self.session_ttl_secs();
        let sid = self.create_session(peer_ip, now_unix_secs(), ttl);
        (sid, ttl)
    }

    fn create_session(&self, peer_ip: Option<IpAddr>, now: i64, ttl_secs: u64) -> String {
        let sid = random_hex(32);
        let rec = SessionRecord {
            id: sid.clone(),
            created_at: now,
            last_seen: now,
            expires_at: now.saturating_add(ttl_secs as i64),
            peer_ip,
        };
        let mut list = self.sessions.lock().unwrap();
        list.retain(|s| s.expires_at > now);
        while list.len() >= MAX_SESSIONS {
            if let Some((idx, _)) = list.iter().enumerate().min_by_key(|(_, s)| s.last_seen) {
                list.remove(idx);
            } else {
                break;
            }
        }
        list.push(rec);
        sid
    }

    pub fn verify_session(&self, sid: &str) -> bool {
        if sid.len() != 64 || !sid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let now = now_unix_secs();
        let mut list = self.sessions.lock().unwrap();
        list.retain(|s| s.expires_at > now);
        let mut matched_idx = None;
        for (i, rec) in list.iter().enumerate() {
            if constant_time_eq(rec.id.as_bytes(), sid.as_bytes()) {
                matched_idx = Some(i);
            }
        }
        if let Some(idx) = matched_idx {
            list[idx].last_seen = now;
            let _ = (list[idx].created_at, list[idx].peer_ip);
            true
        } else {
            false
        }
    }

    pub fn revoke_session(&self, sid: &str) {
        if sid.is_empty() {
            return;
        }
        let mut list = self.sessions.lock().unwrap();
        list.retain(|s| !constant_time_eq(s.id.as_bytes(), sid.as_bytes()));
    }

    pub fn revoke_all_sessions(&self) {
        self.sessions.lock().unwrap().clear();
    }

    pub fn active_session_count(&self) -> usize {
        let now = now_unix_secs();
        let mut list = self.sessions.lock().unwrap();
        list.retain(|s| s.expires_at > now);
        list.len()
    }
}

/// Self-contained minimal login page served on the optional LAN Web panel before authentication.
/// Zero external CDN requests; respects light/dark system preference.
pub fn render_login_html(version: &str) -> String {
    let ver = version
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Halcyon · 局域网管理登录</title>
<link rel="icon" href="/favicon.ico">
<style>
:root{{--bg:#f5f6f8;--card:#ffffff;--ink:#14161a;--muted:#667085;--line:#e5e7eb;--accent:#111827;--accent-ink:#ffffff;--err:#dc2626;--err-bg:#fef2f2;--warn:#92400e;--warn-bg:#fffbeb;}}
@media(prefers-color-scheme:dark){{:root{{--bg:#0f1115;--card:#171a21;--ink:#f3f4f6;--muted:#9ca3af;--line:#262b36;--accent:#f3f4f6;--accent-ink:#111827;--err:#f87171;--err-bg:#2a1417;--warn:#fbbf24;--warn-bg:#261e0e;}}}}
*{{box-sizing:border-box}}
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:var(--bg);color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}}
.card{{width:100%;max-width:360px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:26px 24px 22px;box-shadow:0 8px 30px rgba(0,0,0,.06)}}
.head{{display:flex;align-items:center;justify-content:space-between;margin-bottom:6px}}
.brand{{font-size:19px;font-weight:700;letter-spacing:-.01em}}
.ver{{font-size:12px;color:var(--muted);padding:2px 8px;border:1px solid var(--line);border-radius:999px}}
.sub{{margin:0 0 18px;font-size:13px;color:var(--muted)}}
.field{{margin-bottom:14px}}
label{{display:block;font-size:12.5px;font-weight:600;margin-bottom:6px}}
input{{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:9px;background:transparent;color:var(--ink);font-size:14px;outline:none}}
input:focus{{border-color:var(--ink)}}
button{{width:100%;padding:10px 14px;border:0;border-radius:9px;background:var(--accent);color:var(--accent-ink);font-size:14px;font-weight:600;cursor:pointer}}
button:disabled{{opacity:.55;cursor:not-allowed}}
.msg{{margin-top:12px;padding:9px 11px;border-radius:8px;font-size:12.5px;background:var(--err-bg);color:var(--err);display:none}}
.note{{margin-top:16px;padding:9px 11px;border-radius:8px;font-size:12px;color:var(--warn);background:var(--warn-bg);line-height:1.45}}
</style>
</head>
<body>
<main class="card">
  <div class="head"><span class="brand">Halcyon</span><span class="ver">v{ver}</span></div>
  <p class="sub">输入局域网管理面板口令以继续</p>
  <form id="loginForm" autocomplete="off">
    <div class="field">
      <label for="pw">管理口令</label>
      <input id="pw" type="password" placeholder="请输入 8 位以上管理口令" autofocus required>
    </div>
    <button id="btn" type="submit">登录</button>
    <div id="msg" class="msg" role="alert"></div>
  </form>
  <div class="note">当前为局域网 HTTP 面板，请仅在可信内网使用；远程会话已自动禁止修改本机脚本 Hook。</div>
</main>
<script>
(() => {{
  const form = document.getElementById('loginForm');
  const pw = document.getElementById('pw');
  const btn = document.getElementById('btn');
  const msg = document.getElementById('msg');
  function showErr(t) {{ msg.textContent = t; msg.style.display = 'block'; }}
  form.addEventListener('submit', async (e) => {{
    e.preventDefault();
    msg.style.display = 'none';
    const val = pw.value;
    if (!val) return;
    btn.disabled = true;
    btn.textContent = '验证中…';
    try {{
      const r = await fetch('/api/auth/login', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json', 'X-Requested-With': 'halcyon-web' }},
        body: JSON.stringify({{ password: val }})
      }});
      const d = await r.json().catch(() => ({{}}));
      if (!r.ok) {{
        showErr(d.error || ('登录失败（HTTP ' + r.status + '）'));
        pw.select();
        return;
      }}
      location.replace('/');
    }} catch (err) {{
      showErr('网络请求失败：' + (err && err.message ? err.message : String(err)));
    }} finally {{
      btn.disabled = false;
      btn.textContent = '登录';
    }}
  }});
}})();
</script>
</body>
</html>"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn pbkdf2_hmac_sha256_matches_rfc6070_vector() {
        // RFC 6070 / RFC 7914 test vectors (SHA-256, dkLen=32)
        assert_eq!(
            hex_encode(&pbkdf2_hmac_sha256(b"password", b"salt", 1)),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        let dk = pbkdf2_hmac_sha256(b"password", b"salt", 2);
        assert_eq!(
            hex_encode(&dk),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
        assert_eq!(
            hex_encode(&pbkdf2_hmac_sha256(b"password", b"salt", 4096)),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
        // Long password (> 64 bytes) exercises key hashing path in HMAC-SHA256.
        let long_pw = [b'k'; 80];
        let mut salt_blk = b"salt".to_vec();
        salt_blk.extend_from_slice(&1u32.to_be_bytes());
        assert_eq!(
            pbkdf2_hmac_sha256(&long_pw, b"salt", 1),
            hmac_sha256(&long_pw, &salt_blk)
        );
    }

    #[test]
    fn password_hash_and_verify_roundtrip() {
        let encoded = hash_password_with_iterations("MyRouter#2026", 10_000).unwrap();
        assert!(is_valid_password_hash(&encoded));
        assert!(verify_password("MyRouter#2026", &encoded));
        assert!(!verify_password("WrongPass#2026", &encoded));
        assert!(validate_password_policy("short").is_err());
        assert!(validate_password_policy("has\nnewline").is_err());
    }

    #[test]
    fn web_auth_manager_rate_limits_and_revokes() {
        let encoded = hash_password_with_iterations("StrongPass123", 10_000).unwrap();
        let mgr = WebAuthManager::new(encoded, 24);
        let ip = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)));

        for _ in 0..4 {
            assert_eq!(
                mgr.attempt_login("wrong-pass", ip),
                Err(LoginError::InvalidPassword)
            );
        }
        assert!(matches!(
            mgr.attempt_login("wrong-pass", ip),
            Err(LoginError::RateLimited { retry_after_secs }) if retry_after_secs >= 50
        ));

        let other_ip = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 51)));
        let (sid, ttl) = mgr.attempt_login("StrongPass123", other_ip).unwrap();
        assert_eq!(ttl, 24 * 3600);
        assert!(mgr.verify_session(&sid));
        assert_eq!(mgr.active_session_count(), 1);

        mgr.revoke_all_sessions();
        assert!(!mgr.verify_session(&sid));
        assert_eq!(mgr.active_session_count(), 0);
    }

    #[test]
    fn web_auth_manager_rate_limits_none_ip_concurrent_burst_and_eviction() {
        use std::sync::{Arc, Barrier};

        let encoded = hash_password_with_iterations("StrongPass123", 10_000).unwrap();
        let mgr = Arc::new(WebAuthManager::new(encoded, 24));

        // 1. `peer_ip: None` falls back to 0.0.0.0 and is still rate-limited.
        for _ in 0..4 {
            assert_eq!(
                mgr.attempt_login("wrong-none", None),
                Err(LoginError::InvalidPassword)
            );
        }
        assert!(matches!(
            mgr.attempt_login("wrong-none", None),
            Err(LoginError::RateLimited { .. })
        ));

        // 2. Concurrent burst from one IP is serialized by `verify_gate`:
        // at most 4 InvalidPassword before lockout kicks in.
        let burst_addr = IpAddr::V4(Ipv4Addr::new(192, 168, 2, 10));
        let burst_ip = Some(burst_addr);
        let threads = 10;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let m = mgr.clone();
            let b = barrier.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                m.attempt_login("wrong-burst", burst_ip)
            }));
        }
        let mut invalid_cnt = 0usize;
        let mut limited_cnt = 0usize;
        for h in handles {
            match h.join().unwrap() {
                Err(LoginError::InvalidPassword) => invalid_cnt += 1,
                Err(LoginError::RateLimited { .. }) => limited_cnt += 1,
                other => panic!("unexpected burst result: {other:?}"),
            }
        }
        assert_eq!(invalid_cnt, 4, "concurrent burst must not bypass 4-attempt threshold");
        assert_eq!(limited_cnt, threads - 4);

        // 3. Stale pruning & unlocked-first eviction must preserve locked IPs even when older.
        let stale_ip = IpAddr::V4(Ipv4Addr::new(10, 19, 0, 1));
        let oldest_unlocked_ip = IpAddr::V4(Ipv4Addr::new(10, 20, 0, 0));
        {
            let now = now_unix_secs();
            let mut rl = mgr.rate_limits.lock().unwrap();
            // Make locked `burst_ip` strictly older than all active unlocked entries.
            if let Some(e) = rl.get_mut(&burst_addr) {
                e.last_fail_at = now - 50;
            }
            rl.insert(
                stale_ip,
                RateLimitRecord {
                    failures: 1,
                    last_fail_at: now - RATE_LIMIT_RESET_SECS - 30,
                    locked_until: 0,
                },
            );
            let mut idx = 0usize;
            while rl.len() < MAX_TRACKED_IPS {
                let ip = IpAddr::V4(Ipv4Addr::new(
                    10,
                    20,
                    ((idx >> 8) & 0xff) as u8,
                    (idx & 0xff) as u8,
                ));
                rl.entry(ip).or_insert(RateLimitRecord {
                    failures: 1,
                    last_fail_at: now - 30 + (idx as i64).min(29),
                    locked_until: 0,
                });
                idx += 1;
            }
        }
        // Trigger stale pruning + unlocked eviction via real `attempt_login` calls.
        for i in 0..5u8 {
            let rot_ip = Some(IpAddr::V4(Ipv4Addr::new(10, 21, 0, i)));
            assert_eq!(
                mgr.attempt_login("wrong-rot", rot_ip),
                Err(LoginError::InvalidPassword)
            );
        }
        {
            let rl = mgr.rate_limits.lock().unwrap();
            assert!(rl.len() <= MAX_TRACKED_IPS);
            assert!(!rl.contains_key(&stale_ip), "stale entry should be pruned first");
            assert!(
                !rl.contains_key(&oldest_unlocked_ip),
                "oldest unlocked IP should be evicted before locked IPs"
            );
        }
        assert!(
            matches!(
                mgr.attempt_login("StrongPass123", burst_ip),
                Err(LoginError::RateLimited { .. })
            ),
            "locked IP must survive rotating-IP eviction even when older"
        );
    }

    #[test]
    fn cookie_and_listen_addr_parsing() {
        assert_eq!(
            parse_cookie_value("foo=bar; halcyon_session=abc123; path=/", SESSION_COOKIE_NAME),
            Some("abc123")
        );
        assert!(validate_web_listen_addr("").unwrap().is_none());
        assert!(validate_web_listen_addr("0.0.0.0:0").is_err());
        assert_eq!(
            validate_web_listen_addr("0.0.0.0:17890")
                .unwrap()
                .unwrap()
                .port(),
            17890
        );
    }
}
