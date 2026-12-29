use std::collections::VecDeque;
use std::io::Read;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::logging::Logger;
use crate::util::{decode_utf8_or_gbk, sanitize_secrets};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const MAX_CAPTURE_BYTES: usize = 16 * 1024;
const MAX_OUTPUT_CHARS: usize = 512;
const MAX_QUEUED_HOOKS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HookEvent {
    Login,
    Offline,
}

impl HookEvent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Offline => "offline",
        }
    }
}

/// Safe metadata passed to external hook scripts via `HALCYON_*` environment variables.
/// Never contains passwords or raw credentials.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookContext {
    pub event: HookEvent,
    pub state: String,
    pub account_name: String,
    pub ip: String,
    pub portal: String,
    pub profile_name: String,
    pub reason: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookRunResult {
    pub ok: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub output: String,
    pub error: String,
}

/// Runs an external script synchronously with strict path validation, safe argument passing
/// (no shell string concatenation), bounded output draining, and a hard timeout.
pub fn run_hook_sync(script_path: &str, ctx: &HookContext, timeout_sec: i32) -> HookRunResult {
    let started = Instant::now();
    let trimmed = script_path.trim();
    if trimmed.is_empty() {
        return HookRunResult {
            ok: false,
            exit_code: None,
            timed_out: false,
            duration_ms: 0,
            output: String::new(),
            error: "脚本路径不能为空".to_string(),
        };
    }
    if trimmed.contains(['\0', '"', '\r', '\n']) {
        return HookRunResult {
            ok: false,
            exit_code: None,
            timed_out: false,
            duration_ms: 0,
            output: String::new(),
            error: "脚本路径包含非法字符".to_string(),
        };
    }
    let path = Path::new(trimmed);
    #[cfg(windows)]
    {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(ext.as_str(), "bat" | "cmd") && trimmed.contains('%') {
            return HookRunResult {
                ok: false,
                exit_code: None,
                timed_out: false,
                duration_ms: 0,
                output: String::new(),
                error: "批处理脚本路径不能包含 % 字符".to_string(),
            };
        }
    }
    if !path.is_file() {
        return HookRunResult {
            ok: false,
            exit_code: None,
            timed_out: false,
            duration_ms: 0,
            output: String::new(),
            error: "脚本文件不存在或不是普通文件".to_string(),
        };
    }

    let mut cmd = build_command(path);
    cmd.env("HALCYON_EVENT", ctx.event.as_str())
        .env("HALCYON_STATE", &ctx.state)
        .env("HALCYON_IP", &ctx.ip)
        .env("HALCYON_PORTAL", &ctx.portal)
        .env("HALCYON_PROFILE", &ctx.profile_name)
        .env("HALCYON_ACCOUNT_NAME", &ctx.account_name)
        .env("HALCYON_REASON", &ctx.reason)
        .env("HALCYON_TIMESTAMP", &ctx.timestamp)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return HookRunResult {
                ok: false,
                exit_code: None,
                timed_out: false,
                duration_ms: started.elapsed().as_millis() as u64,
                output: String::new(),
                error: sanitize_secrets(&format!("启动脚本失败：{e}")),
            };
        }
    };

    let stdout_rx = child.stdout.take().map(spawn_pipe_drainer);
    let stderr_rx = child.stderr.take().map(spawn_pipe_drainer);

    let timeout_secs = timeout_sec.clamp(1, 120);
    let deadline = started + Duration::from_secs(timeout_secs as u64);

    let mut exit_code: Option<i32> = None;
    let mut timed_out = false;
    let mut wait_err: Option<String> = None;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code();
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                thread::sleep(rem.min(Duration::from_millis(25)));
            }
            Err(e) => {
                wait_err = Some(e.to_string());
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
        }
    }

    let drain_wait = if timed_out {
        Duration::from_millis(250)
    } else {
        Duration::from_secs(2)
    };
    let stdout_bytes = stdout_rx
        .and_then(|rx| rx.recv_timeout(drain_wait).ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_rx
        .and_then(|rx| rx.recv_timeout(drain_wait).ok())
        .unwrap_or_default();

    let out_str = decode_utf8_or_gbk(&stdout_bytes);
    let err_str = decode_utf8_or_gbk(&stderr_bytes);
    let combined = match (out_str.trim(), err_str.trim()) {
        ("", "") => String::new(),
        (a, "") => a.to_string(),
        ("", b) => b.to_string(),
        (a, b) => format!("{a}\n{b}"),
    };
    let sanitized_output = truncate_chars(&sanitize_secrets(&combined), MAX_OUTPUT_CHARS);

    let ok = !timed_out && wait_err.is_none() && exit_code == Some(0);
    let error = if timed_out {
        format!("脚本执行超时（>{timeout_secs} 秒）")
    } else if let Some(e) = wait_err {
        sanitize_secrets(&format!("等待脚本退出失败：{e}"))
    } else if !ok {
        match exit_code {
            Some(c) => format!("脚本退出码非零（{c}）"),
            None => "脚本异常终止".to_string(),
        }
    } else {
        String::new()
    };

    HookRunResult {
        ok,
        exit_code,
        timed_out,
        duration_ms: started.elapsed().as_millis() as u64,
        output: sanitized_output,
        error,
    }
}

#[cfg(windows)]
fn build_command(path: &Path) -> Command {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let sys_root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));

    let mut cmd = match ext.as_str() {
        "ps1" => {
            let ps = sys_root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
            let mut c = Command::new(ps);
            c.args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(path);
            c
        }
        "bat" | "cmd" => {
            let cmd_exe = sys_root.join(r"System32\cmd.exe");
            let mut c = Command::new(cmd_exe);
            c.args(["/d", "/s", "/c"])
                .raw_arg(format!("\"\"{}\"\"", path.to_string_lossy()));
            c
        }
        _ => Command::new(path),
    };
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

#[cfg(not(windows))]
fn build_command(path: &Path) -> Command {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if ext == "sh" {
        let mut c = Command::new("/bin/sh");
        c.arg(path);
        c
    } else {
        Command::new(path)
    }
}

fn spawn_pipe_drainer<R: Read + Send + 'static>(mut reader: R) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::sync_channel(1);
    let _ = thread::Builder::new()
        .name("hook-pipe".to_string())
        .spawn(move || {
            let mut kept = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if kept.len() < MAX_CAPTURE_BYTES {
                            let take = n.min(MAX_CAPTURE_BYTES - kept.len());
                            kept.extend_from_slice(&buf[..take]);
                        }
                    }
                }
            }
            let _ = tx.send(kept);
        });
    rx
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let mut out = String::new();
    for _ in 0..max_chars {
        match chars.next() {
            Some(c) => out.push(c),
            None => return out,
        }
    }
    if chars.next().is_some() {
        let keep = max_chars.saturating_sub(3);
        let mut cut: String = out.chars().take(keep).collect();
        cut.push_str("...");
        return cut;
    }
    out
}

struct HookJob {
    script_path: String,
    ctx: HookContext,
    timeout_sec: i32,
    log: Arc<Logger>,
}

struct QueueState {
    running: bool,
    queue: VecDeque<HookJob>,
}

/// Thread-safe, bounded fire-and-forget dispatcher for login/offline hooks.
pub struct HookDispatcher {
    allowed: AtomicBool,
    service_warned: AtomicBool,
    gate: Arc<Mutex<()>>,
    state: Arc<Mutex<QueueState>>,
}

impl HookDispatcher {
    pub fn new(allowed: bool) -> Self {
        Self {
            allowed: AtomicBool::new(allowed),
            service_warned: AtomicBool::new(false),
            gate: Arc::new(Mutex::new(())),
            state: Arc::new(Mutex::new(QueueState {
                running: false,
                queue: VecDeque::with_capacity(MAX_QUEUED_HOOKS),
            })),
        }
    }

    pub fn set_allowed(&self, allowed: bool) {
        self.allowed.store(allowed, Ordering::SeqCst);
        if allowed {
            self.service_warned.store(false, Ordering::SeqCst);
        }
    }

    pub fn is_allowed(&self) -> bool {
        self.allowed.load(Ordering::SeqCst)
    }

    pub fn dispatch(
        &self,
        script_path: &str,
        ctx: HookContext,
        timeout_sec: i32,
        log: Arc<Logger>,
    ) {
        let trimmed = script_path.trim();
        if trimmed.is_empty() {
            return;
        }
        if !self.is_allowed() {
            if !self.service_warned.swap(true, Ordering::SeqCst) {
                log.warn(
                    "当前运行在系统服务模式，为安全起见已禁用外部事件脚本（Hook）。",
                );
            }
            return;
        }

        let job = HookJob {
            script_path: trimmed.to_string(),
            ctx,
            timeout_sec,
            log,
        };

        let should_spawn = {
            let mut st = self.state.lock().unwrap();
            if st.queue.len() >= MAX_QUEUED_HOOKS {
                if let Some(dropped) = st.queue.pop_front() {
                    dropped.log.warn(format!(
                        "事件脚本队列已满，已丢弃旧事件（event={}）并保留最新事件。",
                        dropped.ctx.event.as_str()
                    ));
                }
            }
            st.queue.push_back(job);
            if st.running {
                false
            } else {
                st.running = true;
                true
            }
        };

        if should_spawn {
            let state = self.state.clone();
            let gate = self.gate.clone();
            let spawn_res = thread::Builder::new()
                .name("halcyon-hook".to_string())
                .spawn(move || loop {
                    let next = {
                        let mut st = state.lock().unwrap();
                        match st.queue.pop_front() {
                            Some(j) => Some(j),
                            None => {
                                st.running = false;
                                None
                            }
                        }
                    };
                    let Some(job) = next else {
                        break;
                    };
                    let _serial = gate.lock().unwrap();
                    let ev = job.ctx.event.as_str();
                    let safe_path = sanitize_secrets(&job.script_path);
                    job.log.info(format!("触发事件脚本（event={ev}）：{safe_path}"));
                    let res = run_hook_sync(&job.script_path, &job.ctx, job.timeout_sec);
                    if res.ok {
                        if res.output.is_empty() {
                            job.log.ok(format!(
                                "事件脚本执行成功（event={ev}，耗时 {}ms）。",
                                res.duration_ms
                            ));
                        } else {
                            job.log.ok(format!(
                                "事件脚本执行成功（event={ev}，耗时 {}ms）：{}",
                                res.duration_ms,
                                sanitize_secrets(&res.output)
                            ));
                        }
                    } else if res.output.is_empty() {
                        job.log.warn(format!(
                            "事件脚本执行失败（event={ev}，耗时 {}ms）：{}",
                            res.duration_ms,
                            sanitize_secrets(&res.error)
                        ));
                    } else {
                        job.log.warn(format!(
                            "事件脚本执行失败（event={ev}，耗时 {}ms）：{} | 输出：{}",
                            res.duration_ms,
                            sanitize_secrets(&res.error),
                            sanitize_secrets(&res.output)
                        ));
                    }
                });
            if spawn_res.is_err() {
                let mut st = self.state.lock().unwrap();
                st.running = false;
                st.queue.clear();
            }
        }
    }
}
