//! Offline protocol replay regression suite (Halcyon v3.1 P1.2).
//!
//! Declarative, data-driven and dependency-free: every `tests/fixtures/protocol_replay/*.json`
//! file is auto-discovered, replayed against a tiny `std::net::TcpListener` server bound to
//! `127.0.0.1:0`, and asserted both on the *parsed result* and on the *requests Halcyon emits*.
//! Adding a new fixture file needs no Rust change. See `fixtures/protocol_replay/README.md`.
//!
//! Entry points (run one with `cargo test -p halcyon-core --test protocol_replay_tests <name>`):
//! `replay_portal_fixtures`, `replay_probe_fixtures`, `replay_discovery_fixtures`,
//! `replay_selfservice_fixtures`, `replay_fixture_hygiene_and_privacy`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use base64::Engine as _;
use halcyon_core::config::Config;
use halcyon_core::netaddr::NetInfoProvider;
use halcyon_core::portal::discovery::{discover_with_agents, DiscoveryOptions};
use halcyon_core::portal::{
    classify, create_adapter, parse_legacy_response, LoginRequest, PortalResult,
};
use halcyon_core::probe::Prober;
use halcyon_core::selfservice::{resolve_url, SelfServiceClient};
use halcyon_core::util::build_http_agent;
use regex_lite::Regex;
use serde::Deserialize;
use serde_json::{json, Map, Value};

// ---------------------------------------------------------------------------------------------
// Fixture schema (deny_unknown_fields: a typo in a fixture fails loudly instead of silently
// weakening an assertion).
// ---------------------------------------------------------------------------------------------

const KINDS: &[&str] = &["portal", "probe", "discovery", "selfservice"];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    schema: u32,
    id: String,
    kind: String,
    description: String,
    cases: Vec<Case>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    id: String,
    description: String,
    /// Fail the case when the client sends a request no route matched.
    #[serde(default)]
    strict: bool,
    #[serde(default)]
    routes: Vec<Route>,
    /// Portal kind: `Config` field overrides (see `CONFIG_KEYS`).
    #[serde(default)]
    config: Map<String, Value>,
    /// Kind specific: `status_port` (portal), `portal_host` (probe), `base_url` (selfservice).
    #[serde(default)]
    options: Map<String, Value>,
    steps: Vec<Step>,
    /// Assertions evaluated over *all* requests of the case.
    #[serde(default)]
    expect_requests: Vec<ReqAssert>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    #[allow(dead_code)]
    #[serde(default)]
    note: String,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    path_prefix: Option<String>,
    #[serde(default)]
    query_contains: Vec<String>,
    #[serde(default)]
    body_contains: Vec<String>,
    /// Lower-case header name -> required substring (e.g. `cookie`).
    #[serde(default)]
    headers_contain: BTreeMap<String, String>,
    /// Maximum number of times this route answers; later requests fall through to the next route.
    #[serde(default)]
    times: Option<usize>,
    response: Response,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    #[serde(default = "default_status")]
    status: u16,
    #[serde(default)]
    headers: BTreeMap<String, Value>,
    /// Human readable description of `body_base64` (e.g. the original GBK text).
    #[allow(dead_code)]
    #[serde(default)]
    body_note: String,
    #[serde(default)]
    body_text: Option<String>,
    #[serde(default)]
    body_base64: Option<String>,
}

fn default_status() -> u16 {
    200
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    op: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    args: Map<String, Value>,
    /// Portal kind: per-step `Config` overrides layered over the case config.
    #[serde(default)]
    config: Map<String, Value>,
    /// Subset-matched against the JSON of the actual result (see `match_value`).
    #[serde(default)]
    expect: Value,
    /// Assertions over the requests emitted *during this step only*.
    #[serde(default)]
    expect_requests: Vec<ReqAssert>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReqAssert {
    #[serde(default)]
    note: String,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    path_prefix: Option<String>,
    /// Exact number of requests selected by method/path.
    #[serde(default)]
    count: Option<usize>,
    /// No request selected by method/path (and satisfying every constraint) may exist.
    #[serde(default)]
    none: bool,
    #[serde(default)]
    query_contains: Vec<String>,
    #[serde(default)]
    query_absent: Vec<String>,
    /// Decoded query pairs that must match exactly.
    #[serde(default)]
    query: BTreeMap<String, String>,
    #[serde(default)]
    query_keys: Vec<String>,
    #[serde(default)]
    query_keys_absent: Vec<String>,
    /// Decoded `application/x-www-form-urlencoded` body pairs that must match exactly.
    #[serde(default)]
    form: BTreeMap<String, String>,
    #[serde(default)]
    form_keys: Vec<String>,
    #[serde(default)]
    form_keys_absent: Vec<String>,
    #[serde(default)]
    body_contains: Vec<String>,
    #[serde(default)]
    body_absent: Vec<String>,
    /// Lower-case header name -> required value prefix.
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    headers_absent: Vec<String>,
}

struct Loaded {
    file: String,
    raw: String,
    fixture: Fixture,
}

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("protocol_replay")
}

fn load_all() -> Vec<Loaded> {
    let dir = fixture_dir();
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot read fixture dir {}: {e}", dir.display()))
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|p| {
            let file = p.file_name().unwrap().to_string_lossy().into_owned();
            let bytes = fs::read(&p).unwrap_or_else(|e| panic!("{file}: cannot read: {e}"));
            let raw = String::from_utf8(bytes)
                .unwrap_or_else(|e| panic!("{file}: fixture must be UTF-8: {e}"));
            let raw = raw.strip_prefix('\u{feff}').unwrap_or(&raw).to_string();
            let fixture: Fixture = serde_json::from_str(&raw)
                .unwrap_or_else(|e| panic!("{file}: invalid fixture JSON/schema: {e}"));
            Loaded { file, raw, fixture }
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Templates
// ---------------------------------------------------------------------------------------------

fn tpl(s: &str, port: u16) -> String {
    s.replace("{{BASE_URL}}", &format!("http://127.0.0.1:{port}"))
        .replace("{{HOST}}", "127.0.0.1")
        .replace("{{PORT}}", &port.to_string())
}

fn tpl_value(v: &Value, port: u16) -> Value {
    match v {
        Value::String(s) => Value::String(tpl(s, port)),
        Value::Array(a) => Value::Array(a.iter().map(|x| tpl_value(x, port)).collect()),
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, x)| (k.clone(), tpl_value(x, port)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Like `tpl_value`, but a string that is exactly `{{PORT}}` becomes the numeric port so that
/// numeric result fields (e.g. `portal_port`) can be asserted.
fn tpl_expect(v: &Value, port: u16) -> Value {
    match v {
        Value::String(s) if s == "{{PORT}}" => json!(port),
        Value::Array(a) => Value::Array(a.iter().map(|x| tpl_expect(x, port)).collect()),
        Value::Object(m) => Value::Object(m.iter().map(|(k, x)| (k.clone(), tpl_expect(x, port))).collect()),
        other => tpl_value(other, port),
    }
}

// ---------------------------------------------------------------------------------------------
// Replay server
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Recorded {
    method: String,
    path: String,
    query: String,
    /// Lower-cased header names.
    headers: Vec<(String, String)>,
    body: String,
}

impl Recorded {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn summary(&self) -> String {
        if self.query.is_empty() {
            format!("{} {}", self.method, self.path)
        } else {
            format!("{} {}?{}", self.method, self.path, self.query)
        }
    }
}

struct Shared {
    routes: Vec<Route>,
    used: Mutex<Vec<usize>>,
    log: Mutex<Vec<Recorded>>,
    unmatched: Mutex<Vec<String>>,
    port: u16,
}

impl Route {
    fn matches(&self, req: &Recorded, port: u16) -> bool {
        if let Some(m) = &self.method {
            if !m.eq_ignore_ascii_case(&req.method) {
                return false;
            }
        }
        if let Some(p) = &self.path {
            if tpl(p, port) != req.path {
                return false;
            }
        }
        if let Some(p) = &self.path_prefix {
            if !req.path.starts_with(&tpl(p, port)) {
                return false;
            }
        }
        self.query_contains
            .iter()
            .all(|q| req.query.contains(&tpl(q, port)))
            && self
                .body_contains
                .iter()
                .all(|b| req.body.contains(&tpl(b, port)))
            && self.headers_contain.iter().all(|(k, v)| {
                req.header(&k.to_ascii_lowercase())
                    .is_some_and(|h| h.contains(&tpl(v, port)))
            })
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

fn render_response(resp: &Response, port: u16) -> Vec<u8> {
    let body: Vec<u8> = match (&resp.body_base64, &resp.body_text) {
        (Some(b), _) => base64::engine::general_purpose::STANDARD
            .decode(b.trim())
            .expect("invalid body_base64 in replay fixture"),
        (None, Some(t)) => tpl(t, port).into_bytes(),
        (None, None) => Vec::new(),
    };
    let mut head = format!("HTTP/1.1 {} {}\r\n", resp.status, reason_phrase(resp.status));
    let mut has_len = false;
    for (k, v) in &resp.headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_len = true;
        }
        let vals: Vec<String> = match v {
            Value::String(s) => vec![tpl(s, port)],
            Value::Array(a) => a
                .iter()
                .filter_map(Value::as_str)
                .map(|s| tpl(s, port))
                .collect(),
            _ => Vec::new(),
        };
        for val in vals {
            let _ = write!(head, "{k}: {val}\r\n");
        }
    }
    if !has_len && !matches!(resp.status, 100..=199 | 204 | 304) {
        let _ = write!(head, "Content-Length: {}\r\n", body.len());
    }
    head.push_str("Connection: close\r\n\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(&body);
    out
}

impl Shared {
    fn respond(&self, req: &Recorded) -> Vec<u8> {
        let mut used = self.used.lock().unwrap();
        for (i, r) in self.routes.iter().enumerate() {
            if r.times.is_some_and(|t| used[i] >= t) || !r.matches(req, self.port) {
                continue;
            }
            used[i] += 1;
            return render_response(&r.response, self.port);
        }
        drop(used);
        self.unmatched.lock().unwrap().push(req.summary());
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
    }
}

fn read_request(stream: &TcpStream) -> Option<Recorded> {
    let mut reader = BufReader::new(stream);
    let mut first = String::new();
    if reader.read_line(&mut first).ok()? == 0 {
        return None;
    }
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    let mut headers = Vec::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            break;
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim().to_string();
            if k == "content-length" {
                content_length = v.parse().unwrap_or(0);
            }
            headers.push((k, v));
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).ok()?;
    }
    Some(Recorded {
        method,
        path,
        query,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

fn serve_conn(stream: TcpStream, shared: &Shared) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let Some(req) = read_request(&stream) else {
        return;
    };
    shared.log.lock().unwrap().push(req.clone());
    let bytes = shared.respond(&req);
    let mut s = &stream;
    let _ = s.write_all(&bytes);
    let _ = s.flush();
    let _ = stream.shutdown(Shutdown::Write);
}

/// Replay server bound to `127.0.0.1:0`; dropping it stops the accept loop and releases the port.
struct ReplayServer {
    port: u16,
    stop: Arc<AtomicBool>,
    shared: Arc<Shared>,
    accept: Option<JoinHandle<()>>,
}

impl ReplayServer {
    fn start(routes: Vec<Route>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        let port = listener.local_addr().unwrap().port();
        let shared = Arc::new(Shared {
            used: Mutex::new(vec![0; routes.len()]),
            routes,
            log: Mutex::new(Vec::new()),
            unmatched: Mutex::new(Vec::new()),
            port,
        });
        let stop = Arc::new(AtomicBool::new(false));
        let (stop_bg, shared_bg) = (stop.clone(), shared.clone());
        let accept = thread::spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            for conn in listener.incoming() {
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = conn else { continue };
                let sh = shared_bg.clone();
                workers.push(thread::spawn(move || serve_conn(stream, &sh)));
            }
            for w in workers {
                let _ = w.join();
            }
        });
        Self {
            port,
            stop,
            shared,
            accept: Some(accept),
        }
    }

    fn log_len(&self) -> usize {
        self.shared.log.lock().unwrap().len()
    }

    fn log_slice(&self, from: usize, to: usize) -> Vec<Recorded> {
        self.shared.log.lock().unwrap()[from..to].to_vec()
    }

    fn unmatched(&self) -> Vec<String> {
        self.shared.unmatched.lock().unwrap().clone()
    }
}

impl Drop for ReplayServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(
            &format!("127.0.0.1:{}", self.port).parse().unwrap(),
            Duration::from_millis(500),
        );
        if let Some(h) = self.accept.take() {
            let _ = h.join();
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Request assertions
// ---------------------------------------------------------------------------------------------

fn decoded_pairs(s: &str) -> Vec<(String, String)> {
    url::form_urlencoded::parse(s.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

impl ReqAssert {
    fn describe(&self) -> String {
        let mut s = self.method.clone().unwrap_or_else(|| "*".into());
        s.push(' ');
        s.push_str(
            self.path
                .as_deref()
                .or(self.path_prefix.as_deref())
                .unwrap_or("*"),
        );
        if !self.note.is_empty() {
            let _ = write!(s, " ({})", self.note);
        }
        s
    }

    fn selects(&self, r: &Recorded, port: u16) -> bool {
        self.method
            .as_ref()
            .is_none_or(|m| m.eq_ignore_ascii_case(&r.method))
            && self.path.as_ref().is_none_or(|p| tpl(p, port) == r.path)
            && self
                .path_prefix
                .as_ref()
                .is_none_or(|p| r.path.starts_with(&tpl(p, port)))
    }

    fn violations(&self, r: &Recorded, port: u16) -> Vec<String> {
        let mut v = Vec::new();
        for q in &self.query_contains {
            if !r.query.contains(&tpl(q, port)) {
                v.push(format!("query lacks `{}`", tpl(q, port)));
            }
        }
        for q in &self.query_absent {
            if r.query.contains(&tpl(q, port)) {
                v.push(format!("query must not contain `{}`", tpl(q, port)));
            }
        }
        let qp = decoded_pairs(&r.query);
        check_pairs("query", &qp, &self.query, &self.query_keys, &self.query_keys_absent, port, &mut v);
        let fp = decoded_pairs(&r.body);
        check_pairs("form", &fp, &self.form, &self.form_keys, &self.form_keys_absent, port, &mut v);
        for b in &self.body_contains {
            if !r.body.contains(&tpl(b, port)) {
                v.push(format!("body lacks `{}`", tpl(b, port)));
            }
        }
        for b in &self.body_absent {
            if r.body.contains(&tpl(b, port)) {
                v.push(format!("body must not contain `{}`", tpl(b, port)));
            }
        }
        for (k, prefix) in &self.headers {
            let want = tpl(prefix, port);
            match r.header(&k.to_ascii_lowercase()) {
                Some(h) if h.starts_with(&want) => {}
                Some(h) => v.push(format!("header {k}: expected prefix `{want}`, got `{h}`")),
                None => v.push(format!("header {k} missing (expected prefix `{want}`)")),
            }
        }
        for k in &self.headers_absent {
            if r.header(&k.to_ascii_lowercase()).is_some() {
                v.push(format!("header {k} must be absent"));
            }
        }
        v
    }
}

fn check_pairs(
    what: &str,
    pairs: &[(String, String)],
    exact: &BTreeMap<String, String>,
    keys: &[String],
    absent: &[String],
    port: u16,
    out: &mut Vec<String>,
) {
    for (k, want) in exact {
        let want = tpl(want, port);
        match pairs.iter().find(|(pk, _)| pk == k) {
            Some((_, got)) if *got == want => {}
            Some((_, got)) => out.push(format!("{what} `{k}`: expected `{want}`, got `{got}`")),
            None => out.push(format!("{what} `{k}` missing (expected `{want}`)")),
        }
    }
    for k in keys {
        if !pairs.iter().any(|(pk, _)| pk == k) {
            out.push(format!("{what} key `{k}` missing"));
        }
    }
    for k in absent {
        if pairs.iter().any(|(pk, _)| pk == k) {
            out.push(format!("{what} key `{k}` must be absent"));
        }
    }
}

fn check_requests(asserts: &[ReqAssert], window: &[Recorded], port: u16, out: &mut Vec<String>) {
    for a in asserts {
        let label = a.describe();
        let cands: Vec<&Recorded> = window.iter().filter(|r| a.selects(r, port)).collect();
        if a.none {
            let hits: Vec<String> = cands
                .iter()
                .filter(|r| a.violations(r, port).is_empty())
                .map(|r| r.summary())
                .collect();
            if !hits.is_empty() {
                out.push(format!("request {label}: expected NONE but saw {hits:?}"));
            }
            continue;
        }
        if cands.is_empty() {
            let seen: Vec<String> = window.iter().map(Recorded::summary).collect();
            out.push(format!("request {label}: not sent; requests in window: {seen:?}"));
            continue;
        }
        if let Some(c) = a.count {
            if cands.len() != c {
                out.push(format!(
                    "request {label}: expected count {c}, saw {} ({:?})",
                    cands.len(),
                    cands.iter().map(|r| r.summary()).collect::<Vec<_>>()
                ));
            }
        }
        let all: Vec<Vec<String>> = cands.iter().map(|r| a.violations(r, port)).collect();
        if all.iter().all(|v| !v.is_empty()) {
            for (r, v) in cands.iter().zip(&all) {
                out.push(format!("request {label}: `{}` violates {v:?}", r.summary()));
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Result matcher: `expect` is a JSON *subset* of the actual result.
//   "key": value     exact (objects recurse as subsets; arrays: same length, element-wise subset)
//   "key~": text     string contains / array has an element containing (list => all must hold)
//   "key!~": text    negation of `~`
//   "key^": text     string starts with
//   "key#": n        array length / string char count
// A missing key behaves like `null`; `""` also matches a missing (skipped-when-empty) field.
// ---------------------------------------------------------------------------------------------

fn short(v: &Value) -> String {
    let s = v.to_string();
    if s.chars().count() > 240 {
        let head: String = s.chars().take(240).collect();
        format!("{head}…")
    } else {
        s
    }
}

fn contains(act: &Value, needle: &Value) -> bool {
    match (act, needle) {
        (_, Value::Array(ns)) => ns.iter().all(|n| contains(act, n)),
        (Value::String(s), Value::String(n)) => s.contains(n.as_str()),
        (Value::Array(items), n) => items.iter().any(|i| match (i, n) {
            (Value::String(s), Value::String(n)) => s.contains(n.as_str()),
            _ => i == n,
        }),
        _ => false,
    }
}

fn match_value(path: &str, exp: &Value, act: &Value, diffs: &mut Vec<String>) {
    match exp {
        Value::Object(em) => {
            let Some(am) = act.as_object() else {
                diffs.push(format!("{path}: expected object, got {}", short(act)));
                return;
            };
            for (key, ev) in em {
                let (name, op) = if let Some(n) = key.strip_suffix("!~") {
                    (n, "!~")
                } else if let Some(n) = key.strip_suffix('~') {
                    (n, "~")
                } else if let Some(n) = key.strip_suffix('^') {
                    (n, "^")
                } else if let Some(n) = key.strip_suffix('#') {
                    (n, "#")
                } else {
                    (key.as_str(), "")
                };
                let child = format!("{path}.{name}");
                let av = am.get(name).unwrap_or(&Value::Null);
                match op {
                    "~" if !contains(av, ev) => {
                        diffs.push(format!("{child}: expected to contain {}, got {}", short(ev), short(av)));
                    }
                    "!~" if contains(av, ev) => {
                        diffs.push(format!("{child}: expected NOT to contain {}, got {}", short(ev), short(av)));
                    }
                    "^" => {
                        let ok = matches!((av, ev), (Value::String(a), Value::String(p)) if a.starts_with(p.as_str()));
                        if !ok {
                            diffs.push(format!("{child}: expected prefix {}, got {}", short(ev), short(av)));
                        }
                    }
                    "#" => {
                        let actual_len = match av {
                            Value::Array(a) => Some(a.len() as u64),
                            Value::String(s) => Some(s.chars().count() as u64),
                            _ => None,
                        };
                        let ok = match (actual_len, ev.as_u64()) {
                            (Some(a), Some(e)) => a == e,
                            _ => false,
                        };
                        if !ok {
                            diffs.push(format!("{child}: expected length {}, got {}", short(ev), short(av)));
                        }
                    }
                    "" => match_value(&child, ev, av, diffs),
                    _ => {}
                }
            }
        }
        Value::Array(ea) => match act.as_array() {
            Some(aa) if aa.len() == ea.len() => {
                for (i, (e, a)) in ea.iter().zip(aa).enumerate() {
                    match_value(&format!("{path}[{i}]"), e, a, diffs);
                }
            }
            Some(aa) => diffs.push(format!(
                "{path}: expected array of {} item(s), got {} item(s): {}",
                ea.len(),
                aa.len(),
                short(act)
            )),
            None => diffs.push(format!("{path}: expected array, got {}", short(act))),
        },
        Value::Number(en) => {
            let same = act.as_f64().zip(en.as_f64()).is_some_and(|(a, e)| (a - e).abs() < 1e-9);
            if !same {
                diffs.push(format!("{path}: expected {exp}, got {}", short(act)));
            }
        }
        Value::String(s) if s.is_empty() && act.is_null() => {}
        _ => {
            if exp != act {
                diffs.push(format!("{path}: expected {}, got {}", short(exp), short(act)));
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Step executors
// ---------------------------------------------------------------------------------------------

/// Offline `NetInfoProvider`: no gateways / DNS suffixes so discovery never touches the real LAN.
struct NoNet;
impl NetInfoProvider for NoNet {}

const CONFIG_KEYS: &[&str] = &[
    "protocol",
    "portal_scheme",
    "portal_host",
    "portal_port",
    "insecure_tls",
    "login_method",
    "account_prefix",
    "terminal_type",
    "http_method",
    "send_ipm",
    "wlan_user_ip",
    "wlan_user_mac",
    "wlan_ac_ip",
    "wlan_ac_name",
    "ac_id",
    "ruijie_service",
    "js_version",
    "probe_urls",
    "hard_fail_patterns",
    "self_service_url",
    "custom_rule",
];

fn build_config(port: u16, layers: &[&Map<String, Value>]) -> Result<Config, String> {
    let Value::Object(mut base) = serde_json::to_value(Config::default()).map_err(|e| e.to_string())? else {
        return Err("Config did not serialize to an object".into());
    };
    base.insert("portal_host".into(), json!("127.0.0.1"));
    base.insert("portal_port".into(), json!(port));
    for layer in layers {
        for (k, v) in *layer {
            if !CONFIG_KEYS.contains(&k.as_str()) {
                return Err(format!("unsupported config key `{k}` (allowed: {CONFIG_KEYS:?})"));
            }
            let mut v = tpl_value(v, port);
            if k == "portal_port" {
                if let Value::String(s) = &v {
                    v = json!(s.parse::<u16>().map_err(|e| format!("portal_port: {e}"))?);
                }
            }
            base.insert(k.clone(), v);
        }
    }
    serde_json::from_value(Value::Object(base)).map_err(|e| format!("config: {e}"))
}

struct CaseCtx<'a> {
    case: &'a Case,
    port: u16,
    client: Option<SelfServiceClient>,
}

fn check_args(step: &Step, allowed: &[&str]) -> Result<(), String> {
    for k in step.args.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(format!("op `{}` does not take arg `{k}` (allowed: {allowed:?})", step.op));
        }
    }
    Ok(())
}

fn arg_s(step: &Step, key: &str, port: u16) -> String {
    step.args
        .get(key)
        .and_then(Value::as_str)
        .map(|s| tpl(s, port))
        .unwrap_or_default()
}

fn arg_opt(step: &Step, key: &str, port: u16) -> Option<String> {
    step.args
        .get(key)
        .and_then(Value::as_str)
        .map(|s| tpl(s, port))
}

fn portal_result_json(cfg: &Config, r: Result<PortalResult, String>) -> Value {
    match r {
        Ok(res) => {
            let kind = classify(cfg, &res);
            let mut v = serde_json::to_value(&res).unwrap();
            v["failure_kind"] = json!(format!("{kind:?}"));
            v
        }
        Err(e) => json!({ "error": e }),
    }
}

fn fast_loopback_agent(insecure_tls: bool) -> ureq::Agent {
    build_http_agent(
        Duration::from_secs(2),
        Duration::from_millis(80),
        insecure_tls,
        None,
        false,
    )
}

fn exec_portal(ctx: &CaseCtx<'_>, step: &Step) -> Result<Value, String> {
    let port = ctx.port;
    let cfg = build_config(port, &[&ctx.case.config, &step.config])?;
    let status_port = ctx
        .case
        .options
        .get("status_port")
        .and_then(Value::as_u64)
        .map_or(port, |p| p as u16);
    let adapter = || create_adapter(&cfg, Some(fast_loopback_agent(cfg.insecure_tls)), status_port);
    match step.op.as_str() {
        "login" => {
            check_args(step, &["account", "password", "ip", "mac"])?;
            let (account, password) = (arg_s(step, "account", port), arg_s(step, "password", port));
            let (ip, mac) = (arg_s(step, "ip", port), arg_s(step, "mac", port));
            let r = adapter().login(&LoginRequest {
                account_full: &account,
                password: &password,
                ip: &ip,
                mac: &mac,
            });
            Ok(portal_result_json(&cfg, r))
        }
        "logout" => {
            check_args(step, &["ip", "mac"])?;
            let r = adapter().logout(&arg_s(step, "ip", port), &arg_s(step, "mac", port));
            Ok(portal_result_json(&cfg, r))
        }
        "load_config" => {
            check_args(step, &[])?;
            Ok(match adapter().load_config() {
                Ok(i) => serde_json::to_value(i).unwrap(),
                Err(e) => json!({ "error": e }),
            })
        }
        "session_status" => {
            check_args(step, &[])?;
            Ok(json!({ "session": adapter().session_status().map(|s| serde_json::to_value(s).unwrap()) }))
        }
        "self_check" => {
            check_args(step, &[])?;
            Ok(json!({ "issues": adapter().self_check() }))
        }
        "base_url" => {
            check_args(step, &[])?;
            Ok(json!({ "base_url": cfg.portal_base_url(), "authority": cfg.portal_authority() }))
        }
        "parse_legacy" => {
            check_args(step, &["status", "location", "body_text"])?;
            let status = step.args.get("status").and_then(Value::as_u64).unwrap_or(200) as u16;
            let loc = arg_opt(step, "location", port);
            let body = arg_s(step, "body_text", port);
            Ok(portal_result_json(&cfg, parse_legacy_response(status, loc.as_deref(), &body)))
        }
        other => Err(format!("unknown portal op `{other}`")),
    }
}

fn exec_probe(ctx: &CaseCtx<'_>, step: &Step) -> Result<Value, String> {
    let port = ctx.port;
    let portal_host = ctx
        .case
        .options
        .get("portal_host")
        .and_then(Value::as_str)
        .map(|s| tpl(s, port))
        .unwrap_or_default();
    match step.op.as_str() {
        "check" => {
            check_args(step, &["url"])?;
            let p = Prober::new(Vec::new(), portal_host, Some(fast_loopback_agent(false)));
            Ok(serde_json::to_value(p.check_one(&arg_s(step, "url", port))).unwrap())
        }
        "check_all" => {
            check_args(step, &["urls"])?;
            let urls: Vec<String> = step
                .args
                .get("urls")
                .and_then(Value::as_array)
                .ok_or("check_all needs `urls`")?
                .iter()
                .filter_map(Value::as_str)
                .map(|s| tpl(s, port))
                .collect();
            let (online, reason) = Prober::new(urls, portal_host, Some(fast_loopback_agent(false))).check();
            Ok(json!({ "online": online, "reason": reason }))
        }
        other => Err(format!("unknown probe op `{other}`")),
    }
}

fn exec_discovery(ctx: &CaseCtx<'_>, step: &Step) -> Result<Value, String> {
    let port = ctx.port;
    if step.op != "discover" {
        return Err(format!("unknown discovery op `{}`", step.op));
    }
    check_args(
        step,
        &[
            "portal_hint",
            "existing_portal_host",
            "existing_portal_port",
            "existing_portal_scheme",
            "self_service_hint",
            "existing_self_service_url",
            "captive_probe_urls",
        ],
    )?;
    let probes: Vec<String> = match step.args.get("captive_probe_urls").and_then(Value::as_array) {
        Some(a) => a.iter().filter_map(Value::as_str).map(|s| tpl(s, port)).collect(),
        None => vec![format!("http://127.0.0.1:{port}/generate_204")],
    };
    let opts = DiscoveryOptions {
        portal_hint: arg_s(step, "portal_hint", port),
        existing_portal_host: arg_s(step, "existing_portal_host", port),
        existing_portal_port: step
            .args
            .get("existing_portal_port")
            .and_then(Value::as_u64)
            .map_or(0, |p| p as u16),
        existing_portal_scheme: arg_s(step, "existing_portal_scheme", port),
        self_service_hint: arg_s(step, "self_service_hint", port),
        existing_self_service_url: arg_s(step, "existing_self_service_url", port),
        captive_probe_urls: probes,
        allow_loopback: true,
    };
    let agent = fast_loopback_agent(false);
    let agent_insecure = fast_loopback_agent(true);
    Ok(serde_json::to_value(discover_with_agents(&opts, &NoNet, &agent, &agent_insecure)).unwrap())
}

fn exec_selfservice(ctx: &CaseCtx<'_>, step: &Step) -> Result<Value, String> {
    let port = ctx.port;
    let client = ctx.client.as_ref().ok_or("selfservice client missing")?;
    match step.op.as_str() {
        "fetch" => {
            check_args(step, &["account", "password", "captcha"])?;
            let captcha = arg_opt(step, "captcha", port);
            let r = client.fetch_account_info(
                &arg_s(step, "account", port),
                &arg_s(step, "password", port),
                captcha.as_deref(),
            );
            Ok(serde_json::to_value(r).unwrap())
        }
        "refresh_captcha" => {
            check_args(step, &["account"])?;
            Ok(serde_json::to_value(client.refresh_captcha(&arg_s(step, "account", port))).unwrap())
        }
        "kick" => {
            check_args(step, &["session_id", "expected_uid"])?;
            let exp = arg_opt(step, "expected_uid", port);
            let r = client.kick_device(&arg_s(step, "session_id", port), exp.as_deref());
            Ok(serde_json::to_value(r).unwrap())
        }
        "resolve_url" => {
            check_args(step, &["base", "target"])?;
            Ok(match resolve_url(&arg_s(step, "base", port), &arg_s(step, "target", port)) {
                Ok(u) => json!({ "url": u }),
                Err(e) => json!({ "error": e }),
            })
        }
        other => Err(format!("unknown selfservice op `{other}`")),
    }
}

// ---------------------------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Stats {
    fixtures: usize,
    cases: usize,
    steps: usize,
}

fn run_case(file: &str, kind: &str, case: &Case, stats: &mut Stats) -> Vec<String> {
    let mut failures = Vec::new();
    let routes = case.routes.clone();
    let srv = ReplayServer::start(routes);
    let port = srv.port;
    let client = (kind == "selfservice").then(|| {
        let base = case
            .options
            .get("base_url")
            .and_then(Value::as_str)
            .unwrap_or("{{BASE_URL}}");
        SelfServiceClient::new(&tpl(base, port))
    });
    let ctx = CaseCtx { case, port, client };
    stats.cases += 1;

    for (i, step) in case.steps.iter().enumerate() {
        stats.steps += 1;
        let loc = format!("[{file} :: {} :: step {} `{}`]", case.id, i + 1, step.op);
        let note = if step.note.is_empty() {
            String::new()
        } else {
            format!(" ({})", step.note)
        };
        let from = srv.log_len();
        let started = Instant::now();
        let outcome = match kind {
            "portal" => exec_portal(&ctx, step),
            "probe" => exec_probe(&ctx, step),
            "discovery" => exec_discovery(&ctx, step),
            "selfservice" => exec_selfservice(&ctx, step),
            other => Err(format!("unknown kind `{other}`")),
        };
        let to = srv.log_len();
        match outcome {
            Err(e) => failures.push(format!("{loc}{note}: {e}")),
            Ok(actual) => {
                if !step.expect.is_null() {
                    let mut diffs = Vec::new();
                    match_value("$", &tpl_expect(&step.expect, port), &actual, &mut diffs);
                    if !diffs.is_empty() {
                        failures.push(format!(
                            "{loc}{note}: result mismatch\n      {}\n      actual = {}",
                            diffs.join("\n      "),
                            short(&actual)
                        ));
                    }
                }
            }
        }
        let mut req_failures = Vec::new();
        check_requests(&step.expect_requests, &srv.log_slice(from, to), port, &mut req_failures);
        failures.extend(req_failures.into_iter().map(|m| format!("{loc}{note}: {m}")));
        if started.elapsed() > Duration::from_secs(15) {
            failures.push(format!("{loc}: step took {:?} (>15s, something blocked)", started.elapsed()));
        }
    }

    let mut case_failures = Vec::new();
    check_requests(&case.expect_requests, &srv.log_slice(0, srv.log_len()), port, &mut case_failures);
    failures.extend(case_failures.into_iter().map(|m| format!("[{file} :: {}]: {m}", case.id)));
    if case.strict && !srv.unmatched().is_empty() {
        failures.push(format!(
            "[{file} :: {}]: strict case received unrouted requests: {:?}",
            case.id,
            srv.unmatched()
        ));
    }
    failures
}

fn replay_kind(kind: &str) {
    let all = load_all();
    let matched: Vec<&Loaded> = all.iter().filter(|l| l.fixture.kind == kind).collect();
    let started = Instant::now();
    let results: Vec<(Stats, Vec<String>)> = thread::scope(|scope| {
        let handles: Vec<_> = matched
            .iter()
            .map(|l| {
                scope.spawn(move || {
                    let mut st = Stats {
                        fixtures: 1,
                        cases: 0,
                        steps: 0,
                    };
                    let mut fails = Vec::new();
                    for case in &l.fixture.cases {
                        fails.extend(run_case(&l.file, kind, case, &mut st));
                    }
                    (st, fails)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let mut stats = Stats::default();
    let mut failures = Vec::new();
    for (st, fails) in results {
        stats.fixtures += st.fixtures;
        stats.cases += st.cases;
        stats.steps += st.steps;
        failures.extend(fails);
    }
    println!(
        "replay[{kind}]: {} fixture file(s), {} case(s), {} step(s) in {:.2?}",
        stats.fixtures,
        stats.cases,
        stats.steps,
        started.elapsed()
    );
    assert!(stats.fixtures > 0, "no `{kind}_*.json` fixtures found in {}", fixture_dir().display());
    assert!(
        failures.is_empty(),
        "\n{} replay failure(s) in kind `{kind}`:\n  - {}\n",
        failures.len(),
        failures.join("\n  - ")
    );
}

#[test]
fn replay_portal_fixtures() {
    replay_kind("portal");
}

#[test]
fn replay_probe_fixtures() {
    replay_kind("probe");
}

#[test]
fn replay_discovery_fixtures() {
    replay_kind("discovery");
}

#[test]
fn replay_selfservice_fixtures() {
    replay_kind("selfservice");
}

// ---------------------------------------------------------------------------------------------
// Hygiene & privacy
// ---------------------------------------------------------------------------------------------

fn ipv4_allowed(a: u32, b: u32, c: u32, d: u32) -> bool {
    (a, b, c, d) == (127, 0, 0, 1)
        || (a, b, c, d) == (0, 0, 0, 0)
        || (a, b, c) == (192, 0, 2)
        || (a, b, c) == (198, 51, 100)
        || (a, b, c) == (203, 0, 113)
}

fn host_allowed(host: &str) -> bool {
    let h = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if h.starts_with("{{") || h == "localhost" || h.starts_with("2001:db8") {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::Ipv4Addr>() {
        let o = ip.octets();
        return ipv4_allowed(o[0].into(), o[1].into(), o[2].into(), o[3].into());
    }
    ["example", "example.com", "example.net", "example.org", "test", "invalid"]
        .iter()
        .any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

/// Returns every privacy violation found in `text` (empty = clean).
fn privacy_violations(text: &str) -> Vec<String> {
    let mut v = Vec::new();
    let ip_re = Regex::new(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b").unwrap();
    for c in ip_re.captures_iter(text) {
        let n: Vec<u32> = (1..=4).map(|i| c[i].parse().unwrap_or(999)).collect();
        if !ipv4_allowed(n[0], n[1], n[2], n[3]) {
            v.push(format!("non-RFC5737 IPv4 `{}`", &c[0]));
        }
    }
    let host_re = Regex::new(r#"(?i)\bhttps?://(\[[^\]\s"']+\]|[^/\s"'?#:\\]+)"#).unwrap();
    for c in host_re.captures_iter(text) {
        if !host_allowed(&c[1]) {
            v.push(format!("URL host `{}` is not a placeholder/RFC 2606/RFC 5737 host", &c[1]));
        }
    }
    let tld_re = Regex::new(r"(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:edu\.cn|edu|com\.cn|cn)\b").unwrap();
    for m in tld_re.find_iter(text) {
        v.push(format!("real-looking domain `{}`", m.as_str()));
    }
    let path_re = Regex::new(r"(?i)\b[a-z]:\\{1,2}(?:users|documents and settings|all_project|windows)|/home/[a-z0-9_.-]+|/Users/[A-Za-z0-9_.-]+").unwrap();
    for m in path_re.find_iter(text) {
        v.push(format!("local path `{}`", m.as_str()));
    }
    if Regex::new(r"(?i)dpapi(?:-lm)?:").unwrap().is_match(text) {
        v.push("DPAPI ciphertext marker".into());
    }
    let id_re = Regex::new(r"\b\d{8,12}\b").unwrap();
    for m in id_re.find_iter(text) {
        let s = m.as_str();
        let fictional = (s.len() == 8 && s.starts_with("2026")) || s.bytes().all(|b| b == b'0');
        if !fictional {
            v.push(format!("number `{s}` looks like a real student id (only 2026xxxx / zeros allowed)"));
        }
    }
    let pwd_re = Regex::new(r#"(?i)(?:password|upass|user_password)(?:"\s*:\s*"|=)([^&\s"\\]*)"#).unwrap();
    for c in pwd_re.captures_iter(text) {
        let p = &c[1];
        // Allow demo-pass-*, masked ***, Srun {MD5}<32hex> digest, Ruijie RSA hex ciphertext, and Dr.COM's neutral hardcoded logout constant `123`.
        let is_srun_md5 = p
            .strip_prefix("{MD5}")
            .is_some_and(|h| h.len() == 32 && h.bytes().all(|b| b.is_ascii_hexdigit()));
        let is_ruijie_rsa_hex = p.len() >= 32
            && p.len().is_multiple_of(4)
            && p.bytes().all(|b| b.is_ascii_hexdigit());
        let is_template_placeholder = matches!(
            p,
            "{{password}}" | "{{password_b64}}" | "{{password_md5}}" | "{{password_sha1}}"
        );
        if !(p.is_empty()
            || p.starts_with("demo-pass-")
            || p == "***"
            || p == "123"
            || is_srun_md5
            || is_ruijie_rsa_hex
            || is_template_placeholder)
        {
            v.push(format!("password-like value `{p}` (only `demo-pass-*` allowed)"));
        }
    }
    let mac_re = Regex::new(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b").unwrap();
    for m in mac_re.find_iter(text) {
        let n = m.as_str().replace(':', "-").to_ascii_lowercase();
        if !(n.starts_with("00-00-5e-00-53-") || n == "00-00-00-00-00-00") {
            v.push(format!("MAC `{}` is outside the RFC 7042 documentation range 00-00-5E-00-53-xx", m.as_str()));
        }
    }
    v
}

fn decode_body_for_scan(b64: &str) -> String {
    let bytes = base64::engine::general_purpose::STANDARD.decode(b64.trim()).unwrap_or_default();
    match String::from_utf8(bytes.clone()) {
        Ok(s) => s,
        Err(_) => encoding_rs::GB18030.decode(&bytes).0.into_owned(),
    }
}

#[test]
fn replay_fixture_hygiene_and_privacy() {
    let all = load_all();
    let mut problems: Vec<String> = Vec::new();
    let mut fixture_ids = BTreeSet::new();
    let mut case_ids = BTreeSet::new();
    let mut per_kind: BTreeMap<String, usize> = BTreeMap::new();

    for l in &all {
        let f = &l.fixture;
        let stem = l.file.trim_end_matches(".json");
        if f.schema != 1 {
            problems.push(format!("{}: unsupported schema {} (expected 1)", l.file, f.schema));
        }
        if !KINDS.contains(&f.kind.as_str()) {
            problems.push(format!("{}: unknown kind `{}`", l.file, f.kind));
        }
        if !l.file.starts_with(&format!("{}_", f.kind)) {
            problems.push(format!("{}: file name must start with `{}_`", l.file, f.kind));
        }
        if f.id != stem {
            problems.push(format!("{}: fixture id `{}` must equal the file stem `{stem}`", l.file, f.id));
        }
        if !fixture_ids.insert(f.id.clone()) {
            problems.push(format!("{}: duplicate fixture id `{}`", l.file, f.id));
        }
        if f.description.trim().is_empty() || f.cases.is_empty() {
            problems.push(format!("{}: needs a description and at least one case", l.file));
        }
        *per_kind.entry(f.kind.clone()).or_default() += 1;

        for c in &f.cases {
            if !case_ids.insert(c.id.clone()) {
                problems.push(format!("{} :: {}: duplicate case id", l.file, c.id));
            }
            if c.description.trim().is_empty() {
                problems.push(format!("{} :: {}: missing description", l.file, c.id));
            }
            let asserts = c.steps.iter().any(|s| !s.expect.is_null() || !s.expect_requests.is_empty())
                || !c.expect_requests.is_empty();
            if !asserts {
                problems.push(format!("{} :: {}: case has no assertions", l.file, c.id));
            }
            for (i, r) in c.routes.iter().enumerate() {
                let rp = &r.response;
                if rp.body_text.is_some() && rp.body_base64.is_some() {
                    problems.push(format!("{} :: {} route {i}: body_text and body_base64 are exclusive", l.file, c.id));
                }
                if let Some(b) = &rp.body_base64 {
                    if base64::engine::general_purpose::STANDARD.decode(b.trim()).is_err() {
                        problems.push(format!("{} :: {} route {i}: invalid body_base64", l.file, c.id));
                    }
                }
                if !(100..=599).contains(&rp.status) {
                    problems.push(format!("{} :: {} route {i}: bad status {}", l.file, c.id, rp.status));
                }
            }
        }

        let mut text = l.raw.clone();
        for c in &f.cases {
            for r in &c.routes {
                if let Some(b) = &r.response.body_base64 {
                    text.push('\n');
                    text.push_str(&decode_body_for_scan(b));
                }
            }
        }
        for viol in privacy_violations(&text) {
            problems.push(format!("{}: PRIVACY: {viol}", l.file));
        }
    }

    for (kind, min) in [("portal", 8usize), ("probe", 4), ("discovery", 5), ("selfservice", 3)] {
        let n = per_kind.get(kind).copied().unwrap_or(0);
        if n < min {
            problems.push(format!("kind `{kind}`: only {n} fixture file(s), at least {min} required"));
        }
    }
    println!(
        "replay hygiene: {} fixture file(s), {} case id(s): {:?}",
        all.len(),
        case_ids.len(),
        per_kind
    );
    assert!(problems.is_empty(), "\n{} fixture hygiene problem(s):\n  - {}\n", problems.len(), problems.join("\n  - "));
}

// ---------------------------------------------------------------------------------------------
// Engine self-tests (guard against a vacuously-passing matcher / server)
// ---------------------------------------------------------------------------------------------

#[test]
fn replay_engine_selftest_matcher_and_privacy_scanner() {
    let actual = json!({
        "ok": false, "msg": "余额不足，请缴费", "ret_code": "1",
        "notes": ["alpha beta", "gamma"], "n": 2048,
        "devices": [{"mac": "00-00-5E-00-53-01", "ip": "192.0.2.45"}]
    });
    let run = |e: Value| {
        let mut d = Vec::new();
        match_value("$", &e, &actual, &mut d);
        d
    };
    assert!(run(json!({"ok": false, "msg~": "余额", "msg^": "余额不足", "msg!~": "密码", "n": 2048.0, "notes#": 2,
        "notes~": ["beta", "gamma"], "devices": [{"mac": "00-00-5E-00-53-01"}], "missing": null, "missing2": ""})).is_empty());
    assert!(!run(json!({"ok": true})).is_empty());
    assert!(!run(json!({"msg~": "密码"})).is_empty());
    assert!(!run(json!({"msg!~": "余额"})).is_empty());
    assert!(!run(json!({"notes#": 3})).is_empty());
    assert!(!run(json!({"notes~": "delta"})).is_empty());
    assert!(!run(json!({"devices": []})).is_empty());
    assert!(!run(json!({"n": 2049})).is_empty());
    assert!(!run(json!({"ret_code": "2"})).is_empty());

    assert!(privacy_violations("http://192.0.2.1/a?wlanuserip=198.51.100.7 http://{{HOST}}:{{PORT}} 20260001 password=demo-pass-123").is_empty());
    for bad in [
        "10.10.102.50",
        "59.67.5.95",
        "http://portal.some-school.edu.cn/",
        "C:\\\\Users\\\\someone\\\\x",
        "/home/someone/x",
        "account 20231234567",
        "user_password=hunter2",
        "mac AA-BB-CC-DD-EE-FF",
        "dpapi:QUJDREVGR0hJSktMTU5PUA==",
    ] {
        assert!(!privacy_violations(bad).is_empty(), "scanner missed: {bad}");
    }
}

fn raw_http_bytes(port: u16, req: &str) -> Vec<u8> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    out
}

fn raw_http(port: u16, req: &str) -> String {
    String::from_utf8_lossy(&raw_http_bytes(port, req)).into_owned()
}

#[test]
fn replay_engine_selftest_server_assertions_and_shutdown() {
    let routes: Vec<Route> = serde_json::from_value(json!([
        {"method": "GET", "path": "/seq", "times": 1, "response": {"status": 302, "headers": {"Location": "{{BASE_URL}}/next", "Set-Cookie": ["a=1", "b=2"]}}},
        {"method": "GET", "path": "/seq", "response": {"body_text": "second {{HOST}}:{{PORT}}"}},
        {"method": "POST", "path": "/form", "body_contains": ["k=v"], "response": {"body_base64": "uvo="}},
    ]))
    .unwrap();
    let srv = ReplayServer::start(routes);
    let port = srv.port;
    let first = raw_http(port, "GET /seq?x=1 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    assert!(first.starts_with("HTTP/1.1 302 Found"), "{first}");
    assert!(first.contains(&format!("Location: http://127.0.0.1:{port}/next")), "{first}");
    assert_eq!(first.matches("Set-Cookie:").count(), 2, "{first}");
    let second = raw_http(port, "GET /seq HTTP/1.1\r\nConnection: close\r\n\r\n");
    assert!(second.ends_with(&format!("second 127.0.0.1:{port}")), "{second}");
    let post_bytes = raw_http_bytes(port, "POST /form HTTP/1.1\r\nContent-Length: 3\r\nReferer: http://127.0.0.1/\r\nConnection: close\r\n\r\nk=v");
    assert!(post_bytes.starts_with(b"HTTP/1.1 200 OK"), "{}", String::from_utf8_lossy(&post_bytes));
    assert!(post_bytes.ends_with(&[0xba, 0xfa]), "raw GBK bytes must survive untouched");
    let nf = raw_http(port, "GET /nope HTTP/1.1\r\nConnection: close\r\n\r\n");
    assert!(nf.starts_with("HTTP/1.1 404"), "{nf}");
    assert_eq!(srv.unmatched(), vec!["GET /nope".to_string()]);

    let log = srv.log_slice(0, srv.log_len());
    let ok: Vec<ReqAssert> = serde_json::from_value(json!([
        {"method": "GET", "path": "/seq", "count": 2, "query": {"x": "1"}},
        {"method": "POST", "path": "/form", "form": {"k": "v"}, "form_keys_absent": ["z"], "headers": {"referer": "http://127.0.0.1/"}},
        {"method": "GET", "path": "/nope", "none": false},
        {"path": "/missing", "none": true}
    ]))
    .unwrap();
    let mut out = Vec::new();
    check_requests(&ok, &log, port, &mut out);
    assert!(out.is_empty(), "{out:?}");

    let bad: Vec<ReqAssert> = serde_json::from_value(json!([
        {"method": "GET", "path": "/seq", "count": 5},
        {"method": "POST", "path": "/form", "form": {"k": "other"}},
        {"method": "POST", "path": "/form", "form_keys": ["k"], "headers_absent": ["referer"]},
        {"path": "/seq", "none": true},
        {"path": "/never-sent"}
    ]))
    .unwrap();
    let mut out = Vec::new();
    check_requests(&bad, &log, port, &mut out);
    assert_eq!(out.len(), 5, "every bad assertion must be reported: {out:?}");

    drop(srv);
    assert!(
        TcpStream::connect_timeout(&format!("127.0.0.1:{port}").parse().unwrap(), Duration::from_millis(500)).is_err(),
        "port must be released after the replay server is dropped"
    );
}
