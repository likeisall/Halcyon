use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::util::{build_http_agent, constant_time_eq, random_hex};

pub const RELEASES_API: &str = "https://api.github.com/repos/likeisall/Halcyon/releases/latest";
pub const RELEASES_PAGE: &str = "https://github.com/likeisall/Halcyon/releases";
pub const MAX_CHECKSUMS_BYTES: u64 = 256 * 1024;
pub const MAX_INSTALLER_BYTES: u64 = 64 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateAsset {
    pub name: String,
    pub url: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub ok: bool,
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    pub release_url: String,
    pub published_at: String,
    pub notes: String,
    pub error: String,
    #[serde(default)]
    pub setup_asset: Option<UpdateAsset>,
    #[serde(default)]
    pub portable_asset: Option<UpdateAsset>,
    #[serde(default)]
    pub linux_asset: Option<UpdateAsset>,
    #[serde(default)]
    pub checksums_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedDownload {
    pub path: PathBuf,
    pub file_name: String,
    pub sha256: String,
    pub size: u64,
}

/// Pure-Rust FIPS 180-4 SHA-256 implementation (zero external dependencies).
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    const H0: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    pub fn new() -> Self {
        Self {
            state: Self::H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf.fill(0);
        } else {
            self.buf[self.buf_len..56].fill(0);
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, &w) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    pub fn finalize_hex(self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let digest = self.finalize();
        let mut s = String::with_capacity(64);
        for b in digest {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0f) as usize] as char);
        }
        s
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, dst) in w.iter_mut().take(16).enumerate() {
            *dst = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (&k, &wi) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        let delta = [a, b, c, d, e, f, g, h];
        for (dst, add) in self.state.iter_mut().zip(delta) {
            *dst = dst.wrapping_add(add);
        }
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize_hex()
}

pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize_hex())
}

/// Validates that an initial release asset or release page URL belongs to this official GitHub repo.
pub fn is_trusted_release_url(raw: &str) -> bool {
    let Ok(u) = Url::parse(raw.trim()) else {
        return false;
    };
    if u.scheme() != "https"
        || u.port().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return false;
    }
    let Some(host) = u.host_str() else {
        return false;
    };
    let host_low = host.to_ascii_lowercase();
    let path = u.path();
    if host_low == "github.com" {
        return path.starts_with("/likeisall/Halcyon/releases/");
    }
    if host_low == "api.github.com" {
        return path.starts_with("/repos/likeisall/Halcyon/releases/");
    }
    false
}

/// Validates a redirect target URL during official GitHub Release asset download.
pub fn is_trusted_download_url(raw: &str) -> bool {
    if is_trusted_release_url(raw) {
        return true;
    }
    let Ok(u) = Url::parse(raw.trim()) else {
        return false;
    };
    if u.scheme() != "https"
        || u.port().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return false;
    }
    let Some(host) = u.host_str() else {
        return false;
    };
    matches!(
        host.to_ascii_lowercase().as_str(),
        "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
            | "github-releases.githubusercontent.com"
    )
}

fn is_loopback_http_url(raw: &str) -> bool {
    let Ok(u) = Url::parse(raw.trim()) else {
        return false;
    };
    if u.scheme() != "http" || !u.username().is_empty() || u.password().is_some() {
        return false;
    }
    matches!(u.host_str(), Some("127.0.0.1") | Some("localhost"))
}

fn is_safe_asset_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 160 {
        return false;
    }
    if name == "." || name == ".." || name.contains("..") {
        return false;
    }
    !name
        .chars()
        .any(|c| matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || c.is_control())
}

/// Parses a `SHA256SUMS.txt` payload and extracts the lowercase 64-hex SHA-256 for `target_name`.
pub fn parse_sha256sums(text: &str, target_name: &str) -> Option<String> {
    let target = target_name.trim();
    if target.is_empty() {
        return None;
    }
    for raw_line in text.lines() {
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, |c: char| c.is_ascii_whitespace());
        let hash = parts.next()?.trim();
        let rest = match parts.next() {
            Some(r) => r.trim(),
            None => continue,
        };
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let label = rest.trim_start_matches('*').trim();
        let normalized = label.strip_prefix("./").unwrap_or(label);
        if normalized == target {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn resolve_proxy(proxy_url: Option<&str>) -> Option<String> {
    proxy_url
        .filter(|s| !s.trim().is_empty())
        .map(String::from)
        .or_else(|| std::env::var("HTTPS_PROXY").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| std::env::var("https_proxy").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| std::env::var("HTTP_PROXY").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| std::env::var("http_proxy").ok().filter(|s| !s.trim().is_empty()))
}

enum HttpFetchError {
    Policy(String),
    Status(String),
    Transport(String),
}

impl HttpFetchError {
    fn into_message(self) -> String {
        match self {
            Self::Policy(s) | Self::Status(s) | Self::Transport(s) => s,
        }
    }
}

fn http_get_follow(
    agent: &ureq::Agent,
    initial_url: &str,
    accept: Option<&str>,
    allow_local_http: bool,
) -> Result<ureq::Response, HttpFetchError> {
    let mut current = initial_url.trim().to_string();
    for hop in 0..=MAX_REDIRECTS {
        let allowed = if hop == 0 {
            is_trusted_release_url(&current) || (allow_local_http && is_loopback_http_url(&current))
        } else {
            is_trusted_download_url(&current)
                || (allow_local_http && is_loopback_http_url(&current))
        };
        if !allowed {
            return Err(HttpFetchError::Policy(format!(
                "拒绝访问不受信任的下载地址：{current}"
            )));
        }

        let mut req = agent.get(&current);
        if let Some(a) = accept {
            req = req.set("Accept", a);
        }
        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(code, _)) => {
                return Err(HttpFetchError::Status(format!("服务器返回 HTTP {code}")));
            }
            Err(e) => return Err(HttpFetchError::Transport(format!("网络请求失败：{e}"))),
        };
        let status = resp.status();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop == MAX_REDIRECTS {
                return Err(HttpFetchError::Policy("重定向次数过多".to_string()));
            }
            let Some(loc) = resp.header("Location") else {
                return Err(HttpFetchError::Status(format!(
                    "HTTP {status} 响应缺少 Location 头"
                )));
            };
            let base = Url::parse(&current)
                .map_err(|e| HttpFetchError::Policy(format!("解析当前地址失败：{e}")))?;
            let next = base
                .join(loc.trim())
                .map_err(|e| HttpFetchError::Policy(format!("解析跳转地址失败：{e}")))?;
            current = next.to_string();
            continue;
        }
        if !(200..300).contains(&status) {
            return Err(HttpFetchError::Status(format!(
                "服务器返回异常状态码 HTTP {status}"
            )));
        }
        return Ok(resp);
    }
    Err(HttpFetchError::Policy("重定向次数过多".to_string()))
}

fn http_get_with_proxy_fallback(
    timeout: Duration,
    connect_timeout: Duration,
    initial_url: &str,
    accept: Option<&str>,
    proxy: Option<&str>,
    allow_local_http: bool,
) -> Result<ureq::Response, String> {
    if let Some(p) = proxy.map(str::trim).filter(|s| !s.is_empty()) {
        let proxy_agent = build_http_agent(timeout, connect_timeout, false, Some(p), false);
        match http_get_follow(&proxy_agent, initial_url, accept, allow_local_http) {
            Ok(resp) => return Ok(resp),
            Err(HttpFetchError::Policy(msg) | HttpFetchError::Status(msg)) => return Err(msg),
            Err(HttpFetchError::Transport(_)) => {
                // Proxy may be stale or closed; retry direct once without leaking proxy credentials.
                let direct_agent = build_http_agent(timeout, connect_timeout, false, None, false);
                return http_get_follow(&direct_agent, initial_url, accept, allow_local_http)
                    .map_err(|e| format!("经代理连接失败，直连亦失败（{}）", e.into_message()));
            }
        }
    }
    let direct_agent = build_http_agent(timeout, connect_timeout, false, None, false);
    http_get_follow(&direct_agent, initial_url, accept, allow_local_http)
        .map_err(HttpFetchError::into_message)
}

/// Manually checks GitHub Releases for a newer version. Never downloads or overwrites binaries.
pub fn check_latest(current_version: &str, proxy_url: Option<&str>) -> UpdateCheckResult {
    check_url_inner(RELEASES_API, current_version, proxy_url, false)
}

pub fn check_url(api_url: &str, current_version: &str, proxy_url: Option<&str>) -> UpdateCheckResult {
    check_url_inner(api_url, current_version, proxy_url, false)
}

#[doc(hidden)]
pub fn check_url_for_test(
    api_url: &str,
    current_version: &str,
    proxy_url: Option<&str>,
) -> UpdateCheckResult {
    check_url_inner(api_url, current_version, proxy_url, true)
}

fn check_url_inner(
    api_url: &str,
    current_version: &str,
    proxy_url: Option<&str>,
    allow_local_http: bool,
) -> UpdateCheckResult {
    let mut out = UpdateCheckResult {
        ok: false,
        current_version: current_version.trim_start_matches('v').to_string(),
        latest_version: String::new(),
        has_update: false,
        release_url: RELEASES_PAGE.to_string(),
        published_at: String::new(),
        notes: String::new(),
        error: String::new(),
        setup_asset: None,
        portable_asset: None,
        linux_asset: None,
        checksums_url: String::new(),
    };
    let env_proxy = resolve_proxy(proxy_url);
    let allow_local_http = allow_local_http && is_loopback_http_url(api_url);
    let resp = match http_get_with_proxy_fallback(
        Duration::from_secs(12),
        Duration::from_secs(6),
        api_url,
        Some("application/vnd.github+json"),
        env_proxy.as_deref(),
        allow_local_http,
    ) {
        Ok(r) => r,
        Err(e) => {
            out.error = format!("检查更新失败：{e}");
            return out;
        }
    };
    let Ok(val) = resp.into_json::<Value>() else {
        out.error = "解析 GitHub Release 响应失败".to_string();
        return out;
    };
    let tag = val
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if tag.is_empty() {
        out.error = "未找到有效版本标签".to_string();
        return out;
    }
    let latest = tag.trim_start_matches('v').to_string();
    out.has_update = is_newer(&out.current_version, &latest);
    out.latest_version = latest.clone();
    if let Some(u) = val.get("html_url").and_then(|v| v.as_str()) {
        if is_trusted_release_url(u) {
            out.release_url = u.to_string();
        }
    }
    out.published_at = val
        .get("published_at")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    out.notes = val
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .chars()
        .take(600)
        .collect();

    let expected_setup = format!("Halcyon-{latest}-win-x64-setup.exe");
    let expected_portable = format!("Halcyon-{latest}-win-x64-portable.zip");
    let expected_linux = linux_asset_name_for_arch(&latest, std::env::consts::ARCH);

    if let Some(assets) = val.get("assets").and_then(|v| v.as_array()) {
        for item in assets {
            let name = item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let dl_url = item
                .get("browser_download_url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let size = item.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
            if !is_safe_asset_name(name) {
                continue;
            }
            let url_ok = is_trusted_release_url(dl_url)
                || (allow_local_http && is_loopback_http_url(dl_url));
            if !url_ok {
                continue;
            }
            if name == "SHA256SUMS.txt" {
                out.checksums_url = dl_url.to_string();
            } else if name == expected_setup {
                out.setup_asset = Some(UpdateAsset {
                    name: name.to_string(),
                    url: dl_url.to_string(),
                    size,
                });
            } else if name == expected_portable {
                out.portable_asset = Some(UpdateAsset {
                    name: name.to_string(),
                    url: dl_url.to_string(),
                    size,
                });
            } else if expected_linux.as_deref() == Some(name) {
                out.linux_asset = Some(UpdateAsset {
                    name: name.to_string(),
                    url: dl_url.to_string(),
                    size,
                });
            }
        }
    }

    out.ok = true;
    out
}

/// Removes stale temporary `.part` and previously staged update installers from `dir`.
pub fn clean_staging_dir(dir: &Path) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_file() {
            let _ = fs::remove_file(&p);
        }
    }
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }
    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

/// Downloads `SHA256SUMS.txt` and `asset`, verifies SHA-256 in streaming mode, and writes the
/// verified artifact to `dest_dir/<asset.name>`. Only trusted GitHub Release URLs are allowed.
pub fn download_and_verify_asset(
    asset: &UpdateAsset,
    checksums_url: &str,
    dest_dir: &Path,
    proxy_url: Option<&str>,
    restrict_file: Option<&dyn Fn(&Path)>,
) -> Result<VerifiedDownload, String> {
    download_and_verify_asset_inner(
        asset,
        checksums_url,
        dest_dir,
        proxy_url,
        restrict_file,
        MAX_INSTALLER_BYTES,
        false,
    )
}

#[doc(hidden)]
pub fn download_and_verify_asset_for_test(
    asset: &UpdateAsset,
    checksums_url: &str,
    dest_dir: &Path,
    max_bytes: u64,
) -> Result<VerifiedDownload, String> {
    download_and_verify_asset_inner(
        asset,
        checksums_url,
        dest_dir,
        None,
        None,
        max_bytes,
        true,
    )
}

fn download_and_verify_asset_inner(
    asset: &UpdateAsset,
    checksums_url: &str,
    dest_dir: &Path,
    proxy_url: Option<&str>,
    restrict_file: Option<&dyn Fn(&Path)>,
    max_bytes: u64,
    allow_local_http: bool,
) -> Result<VerifiedDownload, String> {
    if !is_safe_asset_name(&asset.name) {
        return Err("更新包文件名不合法，已中止".to_string());
    }
    if checksums_url.trim().is_empty() {
        return Err("该版本未提供 SHA256SUMS.txt 校验清单，已中止自动下载".to_string());
    }
    if asset.size > max_bytes {
        return Err(format!(
            "更新包声明大小（{} 字节）超出安全上限（{} 字节），已中止",
            asset.size, max_bytes
        ));
    }

    let env_proxy = resolve_proxy(proxy_url);
    let sums_resp = http_get_with_proxy_fallback(
        Duration::from_secs(20),
        Duration::from_secs(8),
        checksums_url,
        None,
        env_proxy.as_deref(),
        allow_local_http,
    )
    .map_err(|e| format!("下载 SHA256SUMS.txt 失败：{e}"))?;
    let mut sums_buf = Vec::new();
    let mut sums_reader = sums_resp.into_reader().take(MAX_CHECKSUMS_BYTES + 1);
    sums_reader
        .read_to_end(&mut sums_buf)
        .map_err(|e| format!("读取 SHA256SUMS.txt 失败：{e}"))?;
    if sums_buf.len() as u64 > MAX_CHECKSUMS_BYTES {
        return Err("SHA256SUMS.txt 体积异常过大，已中止".to_string());
    }
    let sums_text = String::from_utf8(sums_buf)
        .map_err(|_| "SHA256SUMS.txt 编码无效，已中止".to_string())?;
    let expected_sha = parse_sha256sums(&sums_text, &asset.name).ok_or_else(|| {
        format!(
            "SHA256SUMS.txt 中未找到 {} 的校验记录，已中止",
            asset.name
        )
    })?;

    fs::create_dir_all(dest_dir).map_err(|e| format!("创建下载目录失败：{e}"))?;
    if let Some(rf) = restrict_file {
        rf(dest_dir);
    }

    let part_path = dest_dir.join(format!(".halcyon-dl-{}.part", random_hex(8)));
    let mut guard = TempFileGuard::new(part_path.clone());

    let resp = http_get_with_proxy_fallback(
        Duration::from_secs(180),
        Duration::from_secs(15),
        &asset.url,
        Some("application/octet-stream"),
        env_proxy.as_deref(),
        allow_local_http,
    )
    .map_err(|e| format!("下载更新包失败：{e}"))?;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part_path)
        .map_err(|e| format!("创建临时下载文件失败：{e}"))?;
    if let Some(rf) = restrict_file {
        rf(&part_path);
    }

    let mut reader = resp.into_reader();
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("读取更新包数据流失败：{e}"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            drop(file);
            return Err(format!(
                "更新包实际体积超出安全上限（{} 字节），已删除临时文件并中止",
                max_bytes
            ));
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n])
            .map_err(|e| format!("写入临时更新包失败：{e}"))?;
    }
    file.flush()
        .map_err(|e| format!("刷新临时更新包缓冲失败：{e}"))?;
    drop(file);

    if total == 0 {
        return Err("下载到的更新包为空文件，已中止".to_string());
    }

    let actual_sha = hasher.finalize_hex();
    if !constant_time_eq(actual_sha.as_bytes(), expected_sha.as_bytes()) {
        return Err(format!(
            "SHA256 校验不匹配（期望 {}…，实际 {}…），已删除下载文件并中止",
            &expected_sha[..12],
            &actual_sha[..12]
        ));
    }

    let final_path = dest_dir.join(&asset.name);
    if final_path.exists() {
        let _ = fs::remove_file(&final_path);
    }
    fs::rename(&part_path, &final_path).map_err(|e| format!("保存已校验更新包失败：{e}"))?;
    guard.disarm();
    if let Some(rf) = restrict_file {
        rf(&final_path);
    }

    Ok(VerifiedDownload {
        path: final_path,
        file_name: asset.name.clone(),
        sha256: actual_sha,
        size: total,
    })
}

pub fn is_newer(current: &str, candidate: &str) -> bool {
    let (cc, cp) = parse_semver_full(current);
    let (nc, np) = parse_semver_full(candidate);
    if nc != cc {
        return nc > cc;
    }
    match (cp, np) {
        // Stable release is newer than a prerelease of the same core version.
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (Some(a), Some(b)) => compare_prerelease(&b, &a).is_gt(),
        (None, None) => false,
    }
}

fn compare_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let mut ia = a.split('.');
    let mut ib = b.split('.');
    loop {
        match (ia.next(), ib.next()) {
            (Some(pa), Some(pb)) => {
                let ord = match (pa.parse::<u64>(), pb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => pa.cmp(pb),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            (Some(_), None) => return Ordering::Greater,
            (None, Some(_)) => return Ordering::Less,
            (None, None) => return Ordering::Equal,
        }
    }
}

fn linux_asset_name_for_arch(latest: &str, arch: &str) -> Option<String> {
    let arch_tag = match arch {
        "x86_64" => "linux-x64",
        "aarch64" => "linux-arm64",
        "arm" => "linux-armv7",
        _ => return None,
    };
    Some(format!("halcyon-{latest}-{arch_tag}.tar.gz"))
}

fn parse_semver_full(s: &str) -> ((u32, u32, u32), Option<String>) {
    let trimmed = s.trim().trim_start_matches('v').split('+').next().unwrap_or("");
    let (core, pre) = match trimmed.split_once('-') {
        Some((c, p)) if !p.is_empty() => (c, Some(p.to_string())),
        Some((c, _)) => (c, None),
        None => (trimmed, None),
    };
    let mut it = core.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    let tup = (
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
    );
    (tup, pre)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_arch_asset_returns_none_for_unknown_arches() {
        assert_eq!(
            linux_asset_name_for_arch("3.2.0", "x86_64").as_deref(),
            Some("halcyon-3.2.0-linux-x64.tar.gz")
        );
        assert_eq!(
            linux_asset_name_for_arch("3.2.0", "aarch64").as_deref(),
            Some("halcyon-3.2.0-linux-arm64.tar.gz")
        );
        assert_eq!(
            linux_asset_name_for_arch("3.2.0", "arm").as_deref(),
            Some("halcyon-3.2.0-linux-armv7.tar.gz")
        );
        assert_eq!(linux_asset_name_for_arch("3.2.0", "riscv64"), None);
        assert_eq!(linux_asset_name_for_arch("3.2.0", "mips"), None);
        assert_eq!(linux_asset_name_for_arch("3.2.0", "x86"), None);
    }

    #[test]
    fn check_url_falls_back_to_direct_when_proxy_is_unreachable() {
        use std::net::TcpListener;
        use std::thread;

        let dead_port = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 1024];
                let _ = stream.read(&mut req_buf);
                let body = r#"{"tag_name":"v3.3.1","html_url":"https://github.com/likeisall/Halcyon/releases/tag/v3.3.1","published_at":"2026-12-30T08:00:00Z","body":"ok","assets":[]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let api_url = format!("http://{addr}/releases/latest");
        let dead_proxy = format!("http://127.0.0.1:{dead_port}");
        let res = check_url_for_test(&api_url, "3.3.0", Some(&dead_proxy));
        let _ = srv.join();
        assert!(res.ok, "expected direct fallback to succeed: {}", res.error);
        assert!(res.has_update);
        assert_eq!(res.latest_version, "3.3.1");
    }

    #[test]
    fn check_url_does_not_bypass_policy_when_proxy_is_set() {
        let res = check_url(
            "https://evil.example.com/releases/latest",
            "3.3.0",
            Some("http://127.0.0.1:1"),
        );
        assert!(!res.ok);
        assert!(
            res.error.contains("不受信任"),
            "unexpected error message: {}",
            res.error
        );
    }
}
