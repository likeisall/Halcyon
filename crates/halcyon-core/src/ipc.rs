use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::util::{atomic_write, build_http_agent, constant_time_eq, random_hex};
use crate::webauth::{
    build_clear_session_cookie, build_session_cookie, parse_cookie_value, render_login_html,
    LoginError, WebAuthManager, SESSION_COOKIE_NAME,
};

pub const IPC_FILE_NAME: &str = ".ipc.json";
const MAX_REQ_BODY: usize = 2 * 1024 * 1024;
const MAX_HEADER_LINE: usize = 16 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const REQ_READ_TIMEOUT: Duration = Duration::from_secs(10);
const OVERLOAD_WRITE_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_WEB_CONNS: usize = 32;
const MAX_WEB_SSE_CONNS: usize = 8;
const SSE_HEARTBEAT_SECS: u64 = 25;
const WEB_SSE_POLL_MS: u64 = 250;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcInfo {
    pub port: u16,
    pub token: String,
    pub mode: String, // "user" | "service"
    pub pid: u32,
    pub version: String,
    pub started_at_unix: i64,
}

impl IpcInfo {
    pub fn write(&self, dir: &Path, restrict: Option<&dyn Fn(&Path)>) -> io::Result<()> {
        let path = dir.join(IPC_FILE_NAME);
        let bytes = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        atomic_write(&path, &bytes, restrict)
    }

    pub fn read(dir: &Path) -> Option<Self> {
        let raw = fs::read(dir.join(IPC_FILE_NAME)).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    pub fn remove_if_owned(dir: &Path, token: &str) {
        if let Some(cur) = Self::read(dir) {
            if cur.token == token {
                let _ = fs::remove_file(dir.join(IPC_FILE_NAME));
            }
        }
    }

    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub is_remote_web: bool,
    pub peer_ip: Option<IpAddr>,
}

impl HttpRequest {
    pub fn body_json<T: for<'de> Deserialize<'de>>(&self) -> Result<T, String> {
        if self.body.is_empty() {
            return serde_json::from_str("{}").map_err(|e| format!("JSON 参数无效: {e}"));
        }
        serde_json::from_slice(&self.body).map_err(|e| format!("JSON 参数无效: {e}"))
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub extra_headers: Vec<(&'static str, String)>,
}

impl HttpResponse {
    pub fn json(status: u16, value: &impl Serialize) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            body,
            extra_headers: Vec::new(),
        }
    }

    pub fn ok_json(value: &impl Serialize) -> Self {
        Self::json(200, value)
    }

    pub fn err_json(status: u16, msg: &str) -> Self {
        Self::json(status, &serde_json::json!({ "ok": false, "error": msg }))
    }

    pub fn bytes(status: u16, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type,
            body,
            extra_headers: Vec::new(),
        }
    }

    pub fn text(status: u16, msg: &str) -> Self {
        Self::bytes(status, "text/plain; charset=utf-8", msg.as_bytes().to_vec())
    }

    pub fn redirect(location: &str) -> Self {
        let mut r = Self::bytes(302, "text/plain; charset=utf-8", Vec::new());
        r.extra_headers.push(("Location", location.to_string()));
        r
    }
}

#[derive(Debug, Clone)]
pub struct SseMessage {
    pub event: String,
    pub data: String,
}

type SseSubscribers = (u64, Vec<(u64, SyncSender<SseMessage>)>);

pub struct EventBus {
    inner: Mutex<SseSubscribers>,
}

impl EventBus {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new((1, Vec::new())),
        }
    }

    pub fn publish_json(&self, event: &str, payload: &impl Serialize) {
        if let Ok(data) = serde_json::to_string(payload) {
            self.publish(event, data);
        }
    }

    pub fn publish(&self, event: &str, data: String) {
        let msg = SseMessage {
            event: event.to_string(),
            data,
        };
        if let Ok(mut g) = self.inner.lock() {
            g.1.retain(|(_, tx)| {
                !matches!(tx.try_send(msg.clone()), Err(mpsc::TrySendError::Disconnected(_)))
            });
        }
    }

    pub fn subscribe(&self) -> (u64, Receiver<SseMessage>) {
        let (tx, rx) = mpsc::sync_channel(64);
        let mut g = self.inner.lock().unwrap();
        let id = g.0;
        g.0 += 1;
        g.1.push((id, tx));
        (id, rx)
    }

    pub fn unsubscribe(&self, id: u64) {
        if let Ok(mut g) = self.inner.lock() {
            g.1.retain(|(sid, _)| *sid != id);
        }
    }

    pub fn subscriber_count(&self) -> usize {
        self.inner.lock().map(|g| g.1.len()).unwrap_or(0)
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

pub trait RequestHandler: Send + Sync + 'static {
    fn handle(&self, req: &HttpRequest) -> HttpResponse;
}

pub struct IpcServer {
    addr: SocketAddr,
    token: String,
    stopped: Arc<AtomicBool>,
    bus: Arc<EventBus>,
}

impl IpcServer {
    pub fn start(
        handler: Arc<dyn RequestHandler>,
        bus: Arc<EventBus>,
        token_override: Option<String>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let token = token_override.unwrap_or_else(|| random_hex(32));
        let stopped = Arc::new(AtomicBool::new(false));

        let srv_token = token.clone();
        let srv_stopped = stopped.clone();
        let srv_bus = bus.clone();

        thread::Builder::new()
            .name("ipc-accept".into())
            .spawn(move || {
                for incoming in listener.incoming() {
                    if srv_stopped.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(stream) = incoming else { continue };
                    let h = handler.clone();
                    let t = srv_token.clone();
                    let s = srv_stopped.clone();
                    let b = srv_bus.clone();
                    let _ = thread::Builder::new().name("ipc-conn".into()).spawn(move || {
                        handle_conn(stream, &h, &t, &s, &b);
                    });
                }
            })?;

        Ok(Self {
            addr,
            token,
            stopped,
            bus,
        })
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn bus(&self) -> &Arc<EventBus> {
        &self.bus
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.bus.publish("shutdown", "{}".to_string());
        // Wake blocking `accept()`.
        let _ = TcpStream::connect_timeout(&wake_addr_for(self.addr), Duration::from_millis(100));
    }
}

/// Optional LAN-accessible Web management panel server isolated from the loopback `IpcServer`.
/// Enforces password-based HttpOnly/SameSite=Strict session cookies, rate limiting, CSRF checks,
/// and bounded concurrency suitable for low-memory routers.
pub struct WebServer {
    addr: SocketAddr,
    stopped: Arc<AtomicBool>,
    auth: Arc<WebAuthManager>,
    accept_thread: Mutex<Option<thread::JoinHandle<()>>>,
}

struct ConnSlotGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ConnSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

impl WebServer {
    pub fn start(
        bind_addr: SocketAddr,
        handler: Arc<dyn RequestHandler>,
        bus: Arc<EventBus>,
        auth: Arc<WebAuthManager>,
        version: String,
    ) -> io::Result<Self> {
        if !auth.has_password() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "未设置 Web 管理口令，拒绝启动局域网 Web 管理面板（请先执行 halcyon web passwd）",
            ));
        }
        let listener = TcpListener::bind(bind_addr)?;
        let addr = listener.local_addr()?;
        let stopped = Arc::new(AtomicBool::new(false));
        let active_conns = Arc::new(AtomicUsize::new(0));
        let active_sse = Arc::new(AtomicUsize::new(0));

        let srv_stopped = stopped.clone();
        let srv_bus = bus.clone();
        let srv_auth = auth.clone();
        let srv_conns = active_conns.clone();
        let srv_sse = active_sse.clone();

        let accept_handle = thread::Builder::new()
            .name("web-accept".into())
            .spawn(move || {
                for incoming in listener.incoming() {
                    if srv_stopped.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(mut stream) = incoming else { continue };
                    let prev = srv_conns.fetch_add(1, Ordering::AcqRel);
                    if prev >= MAX_WEB_CONNS {
                        srv_conns.fetch_sub(1, Ordering::AcqRel);
                        let _ = stream.set_nodelay(true);
                        let _ = stream.set_write_timeout(Some(OVERLOAD_WRITE_TIMEOUT));
                        let resp = HttpResponse::err_json(503, "服务器繁忙，请稍后重试");
                        let _ = write_http_response(&mut stream, &resp);
                        continue;
                    }
                    let guard = ConnSlotGuard {
                        counter: srv_conns.clone(),
                    };
                    let h = handler.clone();
                    let s = srv_stopped.clone();
                    let b = srv_bus.clone();
                    let a = srv_auth.clone();
                    let sse = srv_sse.clone();
                    let v = version.clone();
                    let spawn_res = thread::Builder::new().name("web-conn".into()).spawn(move || {
                        let _guard = guard;
                        handle_web_conn(stream, &h, &s, &b, &a, &sse, &v);
                    });
                    if spawn_res.is_err() {
                        // Guard drops with closure if thread spawn fails.
                    }
                }
            })?;

        Ok(Self {
            addr,
            stopped,
            auth,
            accept_thread: Mutex::new(Some(accept_handle)),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn auth(&self) -> &Arc<WebAuthManager> {
        &self.auth
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        let handle = self
            .accept_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(h) = handle {
            let _ =
                TcpStream::connect_timeout(&wake_addr_for(self.addr), Duration::from_millis(100));
            if h.thread().id() != thread::current().id() {
                let _ = h.join();
            }
        }
    }
}

impl Drop for WebServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn wake_addr_for(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port())
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port())
        }
        other => other,
    }
}

fn handle_web_conn(
    mut stream: TcpStream,
    handler: &Arc<dyn RequestHandler>,
    stopped: &Arc<AtomicBool>,
    bus: &Arc<EventBus>,
    auth: &Arc<WebAuthManager>,
    active_sse: &Arc<AtomicUsize>,
    version: &str,
) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(REQ_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let peer_ip = stream.peer_addr().ok().map(|a| a.ip());
    let Some(req) = read_http_request(&mut stream, true, peer_ip) else {
        return;
    };

    if req.method == "GET" && req.path == "/favicon.ico" {
        let resp = handler.handle(&req);
        let _ = write_http_response(&mut stream, &resp);
        return;
    }

    let cookie_sid = req
        .headers
        .get("cookie")
        .and_then(|c| parse_cookie_value(c, SESSION_COOKIE_NAME))
        .map(str::to_string);
    let authenticated = cookie_sid
        .as_deref()
        .is_some_and(|sid| auth.verify_session(sid));

    if req.method == "GET" && req.path == "/login" {
        let resp = if authenticated {
            HttpResponse::redirect("/")
        } else {
            HttpResponse::bytes(
                200,
                "text/html; charset=utf-8",
                render_login_html(version).into_bytes(),
            )
        };
        let _ = write_http_response(&mut stream, &resp);
        return;
    }

    if req.method == "GET" && req.path == "/api/auth/status" {
        let resp = HttpResponse::ok_json(&serde_json::json!({
            "ok": true,
            "authenticated": authenticated,
            "web_panel": true,
            "version": version,
        }));
        let _ = write_http_response(&mut stream, &resp);
        return;
    }

    if req.method == "POST" && req.path == "/api/auth/login" {
        if !check_web_csrf(&req) {
            let _ = write_http_response(&mut stream, &HttpResponse::err_json(403, "请求来源校验失败"));
            return;
        }
        #[derive(Deserialize)]
        struct LoginBody {
            #[serde(default)]
            password: String,
        }
        let body: LoginBody = match req.body_json() {
            Ok(v) => v,
            Err(e) => {
                let _ = write_http_response(&mut stream, &HttpResponse::err_json(400, &e));
                return;
            }
        };
        let resp = match auth.attempt_login(&body.password, req.peer_ip) {
            Ok((sid, ttl)) => {
                if let Some(ref old_sid) = cookie_sid {
                    auth.revoke_session(old_sid);
                }
                let mut r = HttpResponse::ok_json(&serde_json::json!({
                    "ok": true,
                    "ttl_secs": ttl,
                }));
                r.extra_headers
                    .push(("Set-Cookie", build_session_cookie(&sid, ttl)));
                r
            }
            Err(LoginError::NotConfigured) => {
                HttpResponse::err_json(503, "未配置管理口令，请在本机运行 halcyon web passwd")
            }
            Err(LoginError::InvalidPassword) => HttpResponse::err_json(401, "管理口令错误"),
            Err(LoginError::RateLimited { retry_after_secs }) => {
                let mut r = HttpResponse::err_json(
                    429,
                    &format!("尝试过于频繁，请 {retry_after_secs} 秒后再试"),
                );
                r.extra_headers
                    .push(("Retry-After", retry_after_secs.to_string()));
                r
            }
        };
        let _ = write_http_response(&mut stream, &resp);
        return;
    }

    if req.method == "POST" && req.path == "/api/auth/logout" {
        if !check_web_csrf(&req) {
            let _ = write_http_response(&mut stream, &HttpResponse::err_json(403, "请求来源校验失败"));
            return;
        }
        if let Some(ref sid) = cookie_sid {
            auth.revoke_session(sid);
        }
        let mut r = HttpResponse::ok_json(&serde_json::json!({ "ok": true }));
        r.extra_headers
            .push(("Set-Cookie", build_clear_session_cookie()));
        let _ = write_http_response(&mut stream, &r);
        return;
    }

    if !authenticated {
        let resp = if req.method == "GET" && (req.path == "/" || req.path == "/index.html") {
            HttpResponse::redirect("/login")
        } else {
            HttpResponse::err_json(401, "unauthorized")
        };
        let _ = write_http_response(&mut stream, &resp);
        return;
    }

    if !matches!(req.method.as_str(), "GET" | "HEAD") && !check_web_csrf(&req) {
        let _ = write_http_response(
            &mut stream,
            &HttpResponse::err_json(403, "CSRF 校验失败（缺少 X-Requested-With 或 Origin 不匹配）"),
        );
        return;
    }

    if req.method == "GET" && req.path == "/api/events" {
        let prev_sse = active_sse.fetch_add(1, Ordering::AcqRel);
        if prev_sse >= MAX_WEB_SSE_CONNS {
            active_sse.fetch_sub(1, Ordering::AcqRel);
            let _ = write_http_response(
                &mut stream,
                &HttpResponse::err_json(503, "实时事件连接数已达上限，请关闭多余标签页后重试"),
            );
            return;
        }
        let _sse_guard = ConnSlotGuard {
            counter: active_sse.clone(),
        };
        let sid = cookie_sid.as_deref().unwrap_or("");
        serve_sse(stream, stopped, bus, Some((auth, sid)));
        return;
    }

    let resp = handler.handle(&req);
    let _ = write_http_response(&mut stream, &resp);
}

fn check_web_csrf(req: &HttpRequest) -> bool {
    let has_xhr = req
        .headers
        .get("x-requested-with")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("halcyon-web"));
    if !has_xhr {
        return false;
    }
    if let Some(origin) = req.headers.get("origin") {
        let o = origin.trim();
        if o.is_empty() || o.eq_ignore_ascii_case("null") {
            return false;
        }
        let Ok(origin_url) = Url::parse(o) else {
            return false;
        };
        if !matches!(origin_url.scheme(), "http" | "https")
            || !origin_url.username().is_empty()
            || origin_url.password().is_some()
            || origin_url.path() != "/"
            || origin_url.query().is_some()
            || origin_url.fragment().is_some()
        {
            return false;
        }
        let Some(host_hdr) = req.headers.get("host").map(|s| s.trim()).filter(|s| !s.is_empty())
        else {
            return false;
        };
        let Ok(host_url) = Url::parse(&format!("{}://{host_hdr}", origin_url.scheme())) else {
            return false;
        };
        if !host_url.username().is_empty()
            || host_url.password().is_some()
            || host_url.path() != "/"
            || host_url.query().is_some()
            || host_url.fragment().is_some()
        {
            return false;
        }
        let origin_host = origin_url.host_str().unwrap_or("").to_ascii_lowercase();
        let req_host = host_url.host_str().unwrap_or("").to_ascii_lowercase();
        if origin_host.is_empty()
            || origin_host != req_host
            || origin_url.port_or_known_default() != host_url.port_or_known_default()
        {
            return false;
        }
    }
    true
}

fn handle_conn(
    mut stream: TcpStream,
    handler: &Arc<dyn RequestHandler>,
    token: &str,
    stopped: &Arc<AtomicBool>,
    bus: &Arc<EventBus>,
) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let peer_ip = stream.peer_addr().ok().map(|a| a.ip());
    let Some(req) = read_http_request(&mut stream, false, peer_ip) else {
        return;
    };

    // Static assets (CSS/JS/favicon) are public within loopback after HTML loads;
    // `/` and all `/api/*` require valid bearer/header/query token.
    let is_public_asset = matches!(req.path.as_str(), "/app.css" | "/app.js" | "/favicon.ico")
        && req.method == "GET";
    if !is_public_asset && !is_authorized(&req, token) {
        let resp = HttpResponse::err_json(401, "unauthorized");
        let _ = write_http_response(&mut stream, &resp);
        return;
    }

    if req.method == "GET" && req.path == "/api/events" {
        serve_sse(stream, stopped, bus, None);
        return;
    }

    let resp = handler.handle(&req);
    let _ = write_http_response(&mut stream, &resp);
}

fn is_authorized(req: &HttpRequest, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    if let Some(auth) = req.headers.get("authorization") {
        if let Some(token) = crate::util::strip_prefix_ascii_ci(auth.trim(), "bearer ") {
            if !token.is_empty() && constant_time_eq(token.trim().as_bytes(), expected.as_bytes()) {
                return true;
            }
        }
    }
    if let Some(hdr) = req
        .headers
        .get("x-halcyon-token")
        .or_else(|| req.headers.get("x-campusnet-token"))
    {
        if constant_time_eq(hdr.trim().as_bytes(), expected.as_bytes()) {
            return true;
        }
    }
    // Allow `?token=` only on initial document/static asset load and EventSource SSE
    // (never on JSON API endpoints such as /api/accounts, /api/config, or /api/diag/export).
    let query_token_allowed = req.method == "GET"
        && (req.path == "/"
            || req.path == "/index.html"
            || req.path == "/api/events"
            || !req.path.starts_with("/api/"));
    if query_token_allowed {
        if let Some(q) = req.query.get("token") {
            if constant_time_eq(q.trim().as_bytes(), expected.as_bytes()) {
                return true;
            }
        }
    }
    false
}

struct BusSubGuard<'a> {
    bus: &'a EventBus,
    id: u64,
}

impl Drop for BusSubGuard<'_> {
    fn drop(&mut self) {
        self.bus.unsubscribe(self.id);
    }
}

fn serve_sse(
    mut stream: TcpStream,
    stopped: &Arc<AtomicBool>,
    bus: &Arc<EventBus>,
    web_session: Option<(&Arc<WebAuthManager>, &str)>,
) {
    if let Some((auth, sid)) = web_session {
        if !auth.verify_session(sid) {
            return;
        }
    }
    // Subscribe before writing `: connected` so clients never miss events published right after handshake.
    let (id, rx) = bus.subscribe();
    let _sub_guard = BusSubGuard { bus, id };
    let hdr = "HTTP/1.1 200 OK\r\n\
Content-Type: text/event-stream; charset=utf-8\r\n\
Cache-Control: no-cache, no-store\r\n\
Connection: keep-alive\r\n\
X-Content-Type-Options: nosniff\r\n\
\r\n\
: connected\n\n";
    if stream.write_all(hdr.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut last_ping = Instant::now();
    let poll_timeout = if web_session.is_some() {
        Duration::from_millis(WEB_SSE_POLL_MS)
    } else {
        Duration::from_secs(5)
    };
    loop {
        if stopped.load(Ordering::SeqCst) {
            break;
        }
        if let Some((auth, sid)) = web_session {
            if !auth.verify_session(sid) {
                break;
            }
        }
        match rx.recv_timeout(poll_timeout) {
            Ok(msg) => {
                if stopped.load(Ordering::SeqCst) {
                    break;
                }
                if let Some((auth, sid)) = web_session {
                    if !auth.verify_session(sid) {
                        break;
                    }
                }
                if msg.event == "shutdown" {
                    let _ = stream.write_all(b"event: shutdown\ndata: {}\n\n");
                    let _ = stream.flush();
                    break;
                }
                let safe_ev: String = msg
                    .event
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .collect();
                let safe_data = msg.data.replace('\r', "").replace('\n', "\\n");
                let frame = format!("event: {safe_ev}\ndata: {safe_data}\n\n");
                if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                    break;
                }
                last_ping = Instant::now();
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Some((auth, sid)) = web_session {
                    if !auth.verify_session(sid) {
                        break;
                    }
                }
                if last_ping.elapsed() >= Duration::from_secs(SSE_HEARTBEAT_SECS) {
                    if stream.write_all(b": ping\n\n").is_err() || stream.flush().is_err() {
                        break;
                    }
                    last_ping = Instant::now();
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

struct DeadlineStream<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
}

impl Read for DeadlineStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "request read deadline exceeded",
                ));
            }
            let _ = self.stream.set_read_timeout(Some(remaining));
            match self.stream.read(buf) {
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                res => return res,
            }
        }
    }
}

fn read_line_bounded<R: BufRead>(reader: &mut R, max: usize, deadline: Instant) -> Option<String> {
    let mut buf = Vec::with_capacity(256);
    let mut total = 0usize;
    loop {
        if Instant::now() >= deadline {
            return None;
        }
        let avail = reader.fill_buf().ok()?;
        if avail.is_empty() {
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > max {
                return None;
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            break;
        } else {
            let n = avail.len();
            if total + n > max {
                return None;
            }
            buf.extend_from_slice(avail);
            reader.consume(n);
            total += n;
        }
    }
    String::from_utf8(buf).ok()
}

fn read_http_request(
    stream: &mut TcpStream,
    is_remote_web: bool,
    peer_ip: Option<IpAddr>,
) -> Option<HttpRequest> {
    read_http_request_with_timeout(stream, is_remote_web, peer_ip, REQ_READ_TIMEOUT)
}

fn read_http_request_with_timeout(
    stream: &mut TcpStream,
    is_remote_web: bool,
    peer_ip: Option<IpAddr>,
    timeout: Duration,
) -> Option<HttpRequest> {
    let deadline = Instant::now() + timeout;
    let mut reader = BufReader::new(DeadlineStream { stream, deadline });
    let first = read_line_bounded(&mut reader, MAX_HEADER_LINE, deadline)?;
    if first.is_empty() || !first.ends_with('\n') {
        return None;
    }
    let mut header_bytes = first.len();
    let mut parts = first.trim_end_matches(['\r', '\n']).split_whitespace();
    let method = parts.next()?.to_ascii_uppercase();
    let target = parts.next()?;

    let mut headers = HashMap::new();
    let mut header_count = 0usize;
    loop {
        let line = read_line_bounded(&mut reader, MAX_HEADER_LINE, deadline)?;
        if line.is_empty() || !line.ends_with('\n') {
            return None;
        }
        header_bytes += line.len();
        if header_bytes > MAX_HEADER_BYTES {
            return None;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > 64 {
            return None;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = match headers.get("content-length") {
        Some(v) => v.trim().parse::<usize>().ok()?,
        None => 0,
    };
    if content_len > MAX_REQ_BODY {
        return None;
    }
    let mut body = Vec::with_capacity(content_len.min(8192));
    if content_len > 0 {
        (&mut reader)
            .take(content_len as u64)
            .read_to_end(&mut body)
            .ok()?;
        if body.len() != content_len {
            return None;
        }
    }

    let (path, query) = match Url::parse(&format!("http://127.0.0.1{target}")) {
        Ok(u) => {
            let mut q = HashMap::new();
            for (k, v) in u.query_pairs() {
                q.insert(k.into_owned(), v.into_owned());
            }
            (u.path().to_string(), q)
        }
        Err(_) => (target.split('?').next().unwrap_or("/").to_string(), HashMap::new()),
    };

    Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
        is_remote_web,
        peer_ip,
    })
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        204 => "No Content",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "OK",
    }
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n\
Content-Type: {}\r\n\
Content-Length: {}\r\n\
Cache-Control: no-store\r\n\
X-Content-Type-Options: nosniff\r\n\
X-Frame-Options: DENY\r\n\
Referrer-Policy: no-referrer\r\n\
Connection: close\r\n",
        resp.status,
        status_reason(resp.status),
        resp.content_type,
        resp.body.len()
    );
    for (k, v) in &resp.extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(&resp.body)?;
    stream.flush()
}

/// Lightweight IPC client used by CLI commands and service-mode tray frontends.
pub struct IpcClient {
    info: IpcInfo,
    agent: ureq::Agent,
}

impl IpcClient {
    pub fn new(info: IpcInfo) -> Self {
        Self {
            info,
            agent: build_http_agent(Duration::from_secs(30), Duration::from_secs(2), false, None, false),
        }
    }

    pub fn from_dir(dir: &Path) -> Option<Self> {
        let info = IpcInfo::read(dir)?;
        let c = Self::new(info);
        if c.is_alive() {
            Some(c)
        } else {
            None
        }
    }

    pub fn info(&self) -> &IpcInfo {
        &self.info
    }

    pub fn is_alive(&self) -> bool {
        let url = format!("{}/api/status", self.info.base_url());
        let fast = build_http_agent(Duration::from_millis(800), Duration::from_millis(500), false, None, false);
        fast.get(&url)
            .set("Authorization", &format!("Bearer {}", self.info.token))
            .call()
            .is_ok_and(|r| r.status() == 200)
    }

    pub fn get_json(&self, path: &str) -> Result<Value, String> {
        let url = format!("{}{}", self.info.base_url(), path);
        let resp = match self
            .agent
            .get(&url)
            .set("Authorization", &format!("Bearer {}", self.info.token))
            .call()
        {
            Ok(r) => r,
            Err(ureq::Error::Status(code, r)) => {
                let txt = r.into_string().unwrap_or_default();
                return Err(format!("HTTP {code}: {txt}"));
            }
            Err(e) => return Err(e.to_string()),
        };
        resp.into_json::<Value>().map_err(|e| e.to_string())
    }

    pub fn post_json(&self, path: &str, body: &impl Serialize) -> Result<Value, String> {
        let url = format!("{}{}", self.info.base_url(), path);
        let resp = match self
            .agent
            .post(&url)
            .set("Authorization", &format!("Bearer {}", self.info.token))
            .send_json(serde_json::to_value(body).map_err(|e| e.to_string())?)
        {
            Ok(r) => r,
            Err(ureq::Error::Status(code, r)) => {
                let txt = r.into_string().unwrap_or_default();
                return Err(format!("HTTP {code}: {txt}"));
            }
            Err(e) => return Err(e.to_string()),
        };
        resp.into_json::<Value>().map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_http_request_enforces_overall_slowloris_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let client = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            let _ = s.set_nodelay(true);
            let _ = s.write_all(b"GET /api/status HTTP/1.1\r\n");
            let _ = s.flush();
            for i in 0..30 {
                thread::sleep(Duration::from_millis(40));
                if s.write_all(format!("X-Slow-{i}: a\r\n").as_bytes()).is_err() {
                    break;
                }
                let _ = s.flush();
            }
        });

        let (mut srv_stream, _) = listener.accept().unwrap();
        let start = Instant::now();
        let req = read_http_request_with_timeout(
            &mut srv_stream,
            true,
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            Duration::from_millis(180),
        );
        let elapsed = start.elapsed();
        drop(srv_stream);
        let _ = client.join();

        assert!(req.is_none(), "slowloris trickle must be rejected at overall deadline");
        assert!(
            elapsed < Duration::from_secs(1),
            "overall deadline took too long: {elapsed:?}"
        );
    }

    #[test]
    fn read_http_request_rejects_truncated_large_content_length() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let client = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            let _ = s.write_all(
                b"POST /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2000000\r\n\r\nabcd",
            );
            let _ = s.flush();
        });

        let (mut srv_stream, _) = listener.accept().unwrap();
        let req = read_http_request_with_timeout(
            &mut srv_stream,
            true,
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            Duration::from_secs(2),
        );
        let _ = client.join();
        assert!(req.is_none(), "truncated body must be rejected");
    }

    #[test]
    fn web_server_stop_joins_accept_thread_for_immediate_rebind() {
        use crate::webauth::{hash_password_with_iterations, PBKDF2_MIN_ITERATIONS};

        struct DummyHandler;
        impl RequestHandler for DummyHandler {
            fn handle(&self, _req: &HttpRequest) -> HttpResponse {
                HttpResponse::ok_json(&serde_json::json!({ "ok": true }))
            }
        }

        let hash = hash_password_with_iterations("password123", PBKDF2_MIN_ITERATIONS).unwrap();
        let auth = Arc::new(WebAuthManager::new(hash, 24));
        let bus = Arc::new(EventBus::new());
        let handler: Arc<dyn RequestHandler> = Arc::new(DummyHandler);

        let ws1 = WebServer::start(
            "127.0.0.1:0".parse().unwrap(),
            handler.clone(),
            bus.clone(),
            auth.clone(),
            "3.3.1".into(),
        )
        .unwrap();
        let same_addr = ws1.addr();
        ws1.stop();

        // Immediately rebinding the same port must succeed without AddrInUse race.
        for _ in 0..4 {
            let ws = WebServer::start(
                same_addr,
                handler.clone(),
                bus.clone(),
                auth.clone(),
                "3.3.1".into(),
            )
            .expect("rebind right after stop() must not race with AddrInUse");
            ws.stop();
        }
    }
}
