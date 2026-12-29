use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::accounts::{Account, AccountStore};
use crate::config::Config;
use crate::logging::Logger;
use crate::netaddr::{tcp_reachable, NetAddrResolver, NetworkSnapshot};
use crate::portal::{classify, create_adapter, default_portal_agent, Adapter, FailureKind, LoginRequest};
use crate::probe::{ProbeResult, Prober};
use crate::profiles::{evaluate_profiles, ProfileDecision};
use crate::util::{format_local_datetime, now_unix_secs};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EngineState {
    Starting,
    Online,
    Reconnecting,
    #[serde(rename = "nocampus")]
    NotOnCampus,
    Silent,
    Failed,
    Paused,
}

impl EngineState {
    pub fn key(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Online => "online",
            Self::Reconnecting => "reconnecting",
            Self::NotOnCampus => "nocampus",
            Self::Silent => "silent",
            Self::Failed => "failed",
            Self::Paused => "paused",
        }
    }

    pub fn display_text(self) -> &'static str {
        match self {
            Self::Starting => "启动中",
            Self::Online => "在线",
            Self::Reconnecting => "正在重连",
            Self::NotOnCampus => "不在校园网",
            Self::Silent => "静默（非校园网）",
            Self::Failed => "全部账号失败（冷却中）",
            Self::Paused => "已手动下线",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttemptRecord {
    pub name: String,
    pub full: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineStatus {
    pub state: String,
    pub state_text: String,
    pub account: String,
    pub account_full: String,
    pub account_text: String,
    pub ip: String,
    pub portal: String,
    pub protocol: String,
    pub interval: i32,
    pub cooldown_sec: i32,
    pub last_check_unix: Option<i64>,
    pub last_attempts: Vec<AttemptRecord>,
    pub accounts: usize,
    pub paused: bool,
    #[serde(default)]
    pub active_profile_id: String,
    #[serde(default)]
    pub active_profile_name: String,
    #[serde(default)]
    pub profile_silent: bool,
    #[serde(default)]
    pub profile_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagResult {
    pub probe_results: Vec<ProbeResult>,
    pub portal_ok: bool,
    pub self_check: Vec<String>,
    pub accounts: usize,
    pub online: bool,
}

pub trait Notifier: Send + Sync {
    fn notify(&self, accent: &str, title: &str, lines: &[String]);
}

pub struct NoopNotifier;
impl Notifier for NoopNotifier {
    fn notify(&self, _: &str, _: &str, _: &[String]) {}
}

#[derive(Debug)]
enum Command {
    Check { force: bool },
    LogoutAndPause,
    SwitchAccount { index: usize, expected_full: Option<String> },
    NetworkEvent { reason: String },
}

struct Shared {
    cfg: Config,
    cfg_gen: u64,
    effective_cfg: Config,
    active_profile_id: String,
    active_profile_name: String,
    profile_silent: bool,
    profile_reason: String,
    preferred_account: String,
    last_profile_key: Option<String>,
    manual_account_override: bool,
    pending_preferred: bool,
    resolver_target: (String, u16, String, String),
    state: EngineState,
    pause_requested: bool,
    active_idx: usize,
    current_name: String,
    current_full: String,
    cooldown_until: Option<Instant>,
    fail_count: u32,
    last_check_unix: Option<i64>,
    current_ip: String,
    last_attempts: Vec<AttemptRecord>,
    failure_notified: bool,
    primary_notified: bool,
    loaded_accounts: usize,
    pending_logout: usize,

    user_cmds: VecDeque<Command>,
    bg_cmds: VecDeque<Command>,
    cycle_cancel: Arc<AtomicBool>,
    stopped: bool,

    subs: Vec<(u64, SyncSender<EngineStatus>)>,
    next_sub_id: u64,

    retry_delay: Duration,
    switch_logout_delay: Duration,
    status_port: u16,
}

pub struct LoginEngine {
    log: Arc<Logger>,
    notifier: Arc<dyn Notifier>,
    store: Arc<AccountStore>,
    resolver: Arc<NetAddrResolver>,
    shared: Mutex<Shared>,
    wake: Condvar,
    probe_agent: ureq::Agent,
}

impl LoginEngine {
    pub fn new(
        mut cfg: Config,
        store: Arc<AccountStore>,
        resolver: Arc<NetAddrResolver>,
        log: Arc<Logger>,
        notifier: Arc<dyn Notifier>,
    ) -> Self {
        cfg.normalize();
        store.set_carriers(cfg.carriers.clone());
        let resolver_target = (
            cfg.portal_host.clone(),
            cfg.portal_port,
            cfg.wlan_user_ip.clone(),
            cfg.wlan_user_mac.clone(),
        );
        let effective_cfg = cfg.clone();
        let eng = Self {
            log,
            notifier,
            store,
            resolver,
            shared: Mutex::new(Shared {
                cfg,
                cfg_gen: 0,
                effective_cfg,
                active_profile_id: String::new(),
                active_profile_name: String::new(),
                profile_silent: false,
                profile_reason: String::new(),
                preferred_account: String::new(),
                last_profile_key: None,
                manual_account_override: false,
                pending_preferred: false,
                resolver_target,
                state: EngineState::Starting,
                pause_requested: false,
                active_idx: 0,
                current_name: String::new(),
                current_full: String::new(),
                cooldown_until: None,
                fail_count: 0,
                last_check_unix: None,
                current_ip: String::new(),
                last_attempts: Vec::new(),
                failure_notified: false,
                primary_notified: false,
                loaded_accounts: 0,
                pending_logout: 0,
                user_cmds: VecDeque::new(),
                bg_cmds: VecDeque::with_capacity(8),
                cycle_cancel: Arc::new(AtomicBool::new(false)),
                stopped: false,
                subs: Vec::new(),
                next_sub_id: 1,
                retry_delay: Duration::from_secs(3),
                switch_logout_delay: Duration::from_millis(500),
                status_port: 80,
            }),
            wake: Condvar::new(),
            probe_agent: Prober::default_agent(),
        };
        eng.refresh_accounts();
        eng
    }

    /// Configures shorter delays & status port (primarily for fast mock-portal tests).
    pub fn set_tuning(&self, retry_delay: Duration, switch_logout_delay: Duration, status_port: u16) {
        let mut g = self.shared.lock().unwrap();
        g.retry_delay = retry_delay;
        g.switch_logout_delay = switch_logout_delay;
        if status_port > 0 {
            g.status_port = status_port;
        }
    }

    pub fn config(&self) -> Config {
        self.shared.lock().unwrap().cfg.clone()
    }

    pub fn effective_config(&self) -> Config {
        self.shared.lock().unwrap().effective_cfg.clone()
    }

    pub fn network_snapshot(&self) -> NetworkSnapshot {
        self.resolver.snapshot()
    }

    pub fn trigger_profile_reeval(&self) {
        if self.is_paused() {
            self.log.info("网络情境配置已更新，当前处于手动下线暂停状态，暂不自动触发检测。");
            return;
        }
        self.log.info("网络情境配置已更新，立即重新评估当前网络...");
        {
            let mut g = self.shared.lock().unwrap();
            g.cooldown_until = None;
            while g.bg_cmds.len() >= 4 {
                g.bg_cmds.pop_front();
            }
            g.bg_cmds.push_back(Command::NetworkEvent {
                reason: "情境配置变更".to_string(),
            });
        }
        self.wake.notify_all();
    }

    pub fn reload(&self, mut cfg: Config) {
        cfg.normalize();
        let snap = self.resolver.snapshot();
        // (profile id, name, silent, reason) mirrored into the shared status immediately so that
        // API guards never observe a stale non-silent flag between reload and the next cycle.
        let (eff, prof_id, prof_name, silent, reason) = match evaluate_profiles(&cfg, &snap) {
            ProfileDecision::Active { effective_cfg, profile_id, profile_name, .. } => {
                let r = format!("已匹配情境「{profile_name}」");
                (effective_cfg, profile_id, profile_name, false, r)
            }
            ProfileDecision::Default { effective_cfg } => {
                (effective_cfg, String::new(), String::new(), false, String::new())
            }
            ProfileDecision::Silent { profile_id, profile_name, reason } => {
                (silent_effective_cfg(&cfg), profile_id, profile_name, true, reason)
            }
        };
        self.store.set_carriers(eff.carriers.clone());
        let next_target = (
            eff.portal_host.clone(),
            eff.portal_port,
            eff.wlan_user_ip.clone(),
            eff.wlan_user_mac.clone(),
        );
        {
            let mut g = self.shared.lock().unwrap();
            let same_profile = !silent && !g.profile_silent && g.active_profile_id == prof_id;
            g.cfg = cfg;
            g.cfg_gen = g.cfg_gen.wrapping_add(1);
            g.effective_cfg = eff;
            g.active_profile_id = prof_id;
            g.active_profile_name = prof_name;
            g.profile_silent = silent;
            g.profile_reason = reason;
            if !same_profile {
                // Identity changed: force the next cycle to treat it as a fresh profile switch.
                g.preferred_account.clear();
                g.last_profile_key = None;
            }
            if silent && g.state != EngineState::Paused && g.state != EngineState::Silent {
                g.state = EngineState::Silent;
                g.current_name.clear();
                g.current_full.clear();
                g.current_ip.clear();
                g.last_attempts.clear();
            }
            g.resolver_target = next_target.clone();
            // `update` only touches an in-memory cache (no IO, never takes the engine lock), so
            // it is safe — and race-free — to call inside the same critical section.
            self.resolver
                .update(next_target.0, next_target.1, next_target.2, next_target.3);
            g.cooldown_until = None;
        }
        self.emit_status();
    }

    pub fn refresh_accounts(&self) {
        let (list, _) = self.store.load();
        {
            let mut g = self.shared.lock().unwrap();
            g.loaded_accounts = list.len();
            if list.is_empty() {
                g.active_idx = 0;
            } else if !g.current_full.is_empty() {
                let target = g.current_full.clone();
                if let Some((i, a)) = list
                    .iter()
                    .enumerate()
                    .find(|(_, a)| a.full.eq_ignore_ascii_case(&target))
                {
                    g.active_idx = i;
                    g.current_name = a.name.clone();
                } else {
                    g.active_idx = 0;
                    g.current_name.clear();
                    g.current_full.clear();
                }
            } else if g.active_idx >= list.len() {
                g.active_idx = 0;
            }
        }
        self.emit_status();
    }

    pub fn is_paused(&self) -> bool {
        let g = self.shared.lock().unwrap();
        g.state == EngineState::Paused || g.pause_requested
    }

    pub fn is_stopped(&self) -> bool {
        self.shared.lock().unwrap().stopped
    }

    pub fn stop(&self) {
        let mut g = self.shared.lock().unwrap();
        g.stopped = true;
        g.cycle_cancel.store(true, Ordering::SeqCst);
        self.wake.notify_all();
    }

    pub fn kick(&self, force: bool) {
        {
            let mut g = self.shared.lock().unwrap();
            g.pause_requested = false;
            if g.state == EngineState::Paused {
                g.state = EngineState::Starting;
            }
            g.cooldown_until = None;
            g.user_cmds.push_back(Command::Check { force });
        }
        self.emit_status();
        self.wake.notify_all();
    }

    pub fn request_logout_and_pause(&self) {
        {
            let mut g = self.shared.lock().unwrap();
            g.pause_requested = true;
            g.pending_logout += 1;
            g.cycle_cancel.store(true, Ordering::SeqCst);
            g.user_cmds.push_back(Command::LogoutAndPause);
        }
        self.wake.notify_all();
    }

    pub fn request_switch_account(&self, index: usize, expected_full: Option<String>) {
        {
            let mut g = self.shared.lock().unwrap();
            g.cycle_cancel.store(true, Ordering::SeqCst);
            g.user_cmds.push_back(Command::SwitchAccount { index, expected_full });
        }
        self.wake.notify_all();
    }

    pub fn trigger_network_event(&self, reason: &str) {
        let tag = if reason.trim().is_empty() {
            "网络变化".to_string()
        } else {
            reason.trim().to_string()
        };
        if self.is_paused() {
            self.log.info(format!("收到网络事件（{tag}），当前处于手动下线暂停状态，已忽略。"));
            return;
        }
        self.log.info(format!("检测到网络事件（{tag}），立即触发检测..."));
        self.resolver.reset();
        let base_cfg = self.config();
        let snap = self.resolver.snapshot();
        let decision = evaluate_profiles(&base_cfg, &snap);
        {
            let mut g = self.shared.lock().unwrap();
            // Cancel an in-flight login loop only when the network switched to silent or another
            // profile, so jittery OS events do not abort an active manual account switch on the
            // same campus network.
            let should_cancel = match &decision {
                ProfileDecision::Silent { .. } => true,
                ProfileDecision::Active { profile_id, .. } => {
                    g.last_profile_key.as_deref() != Some(profile_id.as_str())
                }
                ProfileDecision::Default { .. } => g.last_profile_key.is_some(),
            };
            if should_cancel {
                g.cycle_cancel.store(true, Ordering::SeqCst);
            }
            while g.bg_cmds.len() >= 4 {
                g.bg_cmds.pop_front();
            }
            g.bg_cmds.push_back(Command::NetworkEvent { reason: tag });
        }
        self.emit_status();
        self.wake.notify_all();
    }

    pub fn subscribe(&self) -> (u64, Receiver<EngineStatus>) {
        let (tx, rx) = mpsc::sync_channel(16);
        let mut g = self.shared.lock().unwrap();
        let id = g.next_sub_id;
        g.next_sub_id += 1;
        g.subs.push((id, tx));
        (id, rx)
    }

    pub fn unsubscribe(&self, id: u64) {
        let mut g = self.shared.lock().unwrap();
        g.subs.retain(|(sid, _)| *sid != id);
    }

    pub fn status(&self) -> EngineStatus {
        let g = self.shared.lock().unwrap();
        build_status(&g)
    }

    /// Applies an external `/drcom/chkstatus` snapshot to populate the currently active
    /// account/IP when the machine was already online prior to daemon startup.
    pub fn apply_session_hint(&self, uid: &str, ip: &str) {
        let clean_uid = uid.trim();
        let clean_ip = ip.trim();
        if clean_uid.is_empty() && clean_ip.is_empty() {
            return;
        }
        let (accts, _) = self.store.load();
        let changed = {
            let mut g = self.shared.lock().unwrap();
            if g.state != EngineState::Online {
                return;
            }
            let mut c = false;
            if !clean_ip.is_empty() && g.current_ip != clean_ip {
                g.current_ip = clean_ip.to_string();
                c = true;
            }
            if !clean_uid.is_empty() {
                if let Some((i, a)) = accts.iter().enumerate().find(|(_, a)| a.matches_uid(clean_uid)) {
                    if g.current_full != a.full || g.current_name != a.name || g.active_idx != i {
                        g.active_idx = i;
                        g.current_name = a.name.clone();
                        g.current_full = a.full.clone();
                        c = true;
                    }
                } else if g.current_full.is_empty() {
                    g.current_full = clean_uid.to_string();
                    c = true;
                }
            }
            c
        };
        if changed {
            self.emit_status();
        }
    }

    /// Blocking event-driven watchdog loop. Sleeps on `Condvar` with zero polling wakeups
    /// until either `interval_seconds` elapses, a user command arrives, or an OS event fires.
    pub fn run(&self) {
        if self.is_stopped() {
            return;
        }
        let cancel = self.new_cycle_token();
        self.cycle_once_with_token(false, &cancel);

        loop {
            while let Some(cmd) = self.pop_next_command() {
                if self.is_stopped() {
                    return;
                }
                let cancel = self.new_cycle_token();
                match cmd {
                    Command::Check { force } => {
                        if self.shared.lock().unwrap().pending_logout > 0 {
                            continue;
                        }
                        {
                            let mut g = self.shared.lock().unwrap();
                            g.pause_requested = false;
                            if g.state == EngineState::Paused {
                                g.state = EngineState::Starting;
                            }
                        }
                        if force {
                            self.resolver.reset();
                        }
                        self.cycle_once_with_token(force, &cancel);
                    }
                    Command::LogoutAndPause => {
                        self.logout_and_pause_sync();
                        let mut g = self.shared.lock().unwrap();
                        g.pending_logout = g.pending_logout.saturating_sub(1);
                    }
                    Command::SwitchAccount { index, expected_full } => {
                        self.switch_account_with_token(index, expected_full.as_deref(), &cancel);
                    }
                    Command::NetworkEvent { reason } => {
                        if self.is_paused() {
                            self.log.info(format!("忽略网络事件（{reason}）：当前已暂停守护。"));
                        } else {
                            self.cycle_once_with_token(false, &cancel);
                        }
                    }
                }
            }

            let wait_dur = {
                let g = self.shared.lock().unwrap();
                if g.stopped {
                    return;
                }
                let base = Duration::from_secs(g.effective_cfg.interval_seconds.clamp(10, 86_400) as u64);
                if let Some(cd) = g.cooldown_until {
                    let now = Instant::now();
                    if cd > now {
                        base.min(cd - now)
                    } else {
                        base
                    }
                } else {
                    base
                }
            };

            let timed_out = {
                let mut g = self.shared.lock().unwrap();
                if g.stopped {
                    return;
                }
                if !g.user_cmds.is_empty() || !g.bg_cmds.is_empty() {
                    false
                } else {
                    let (guard, res) = self.wake.wait_timeout(g, wait_dur).unwrap();
                    g = guard;
                    if g.stopped {
                        return;
                    }
                    res.timed_out() && g.user_cmds.is_empty() && g.bg_cmds.is_empty()
                }
            };

            if timed_out {
                let cancel = self.new_cycle_token();
                self.cycle_once_with_token(false, &cancel);
            }
        }
    }

    pub fn cycle_once(&self, force: bool) {
        let cancel = self.new_cycle_token();
        self.cycle_once_with_token(force, &cancel);
    }

    pub fn logout_and_pause_sync(&self) {
        let silent = self.silent_now();
        let cfg = self.effective_config();
        let status_port = self.shared.lock().unwrap().status_port;
        {
            let mut g = self.shared.lock().unwrap();
            g.pause_requested = true;
        }
        if silent.is_some() {
            self.log.info("当前网络已设为非校园网静默，未向门户发送注销请求，仅暂停自动守护。");
        } else {
            let mut ip = self.shared.lock().unwrap().current_ip.clone();
            let mut mac = String::new();
            if let Ok((rip, rmac)) = self.resolver.resolve() {
                ip = rip;
                mac = rmac;
            }
            if !cfg.portal_host.is_empty() {
                let adapter = create_adapter(&cfg, Some(default_portal_agent(cfg.insecure_tls)), status_port);
                match adapter.logout(&ip, &mac) {
                    Ok(r) if r.ok => self.log.ok(format!("已手动下线（ip={ip}），暂停自动守护。")),
                    Ok(r) => self.log.warn(format!("注销返回非成功（msg={}），已暂停自动守护。", r.msg)),
                    Err(e) => self.log.warn(format!("注销请求异常（仍将暂停自动守护）：{e}")),
                }
            } else {
                self.log.info("门户地址未配置，已直接进入手动下线暂停状态。");
            }
        }
        {
            let mut g = self.shared.lock().unwrap();
            g.pause_requested = true;
            g.state = EngineState::Paused;
            g.current_name.clear();
            g.current_full.clear();
            g.last_attempts.clear();
            g.cooldown_until = None;
            g.last_check_unix = Some(now_unix_secs());
        }
        self.emit_status();
    }

    pub fn switch_account_sync(&self, index: usize, expected_full: Option<&str>) {
        let cancel = self.new_cycle_token();
        self.switch_account_with_token(index, expected_full, &cancel);
    }

    pub fn run_diag(&self) -> DiagResult {
        if self.silent_now().is_some() {
            let (accts, _) = self.store.load();
            {
                self.shared.lock().unwrap().loaded_accounts = accts.len();
            }
            self.log.info("当前网络已设为非校园网静默，诊断已跳过外网探测与门户连接。");
            self.emit_status();
            return DiagResult {
                probe_results: Vec::new(),
                portal_ok: false,
                self_check: vec!["当前处于非校园网静默状态，已跳过外网探测与门户连接检查。".to_string()],
                accounts: accts.len(),
                online: false,
            };
        }
        let cfg = self.effective_config();
        let status_port = self.shared.lock().unwrap().status_port;
        let prober = Prober::new(cfg.probe_urls.clone(), cfg.portal_host.clone(), Some(self.probe_agent.clone()));
        let probe_results = prober.detail();
        let online = probe_results.iter().any(|r| r.online);
        let portal_ok = tcp_reachable(&cfg.portal_host, cfg.portal_port, Duration::from_secs(3));
        let self_check = if cfg.portal_host.is_empty() {
            vec!["尚未配置门户地址".to_string()]
        } else {
            create_adapter(&cfg, Some(default_portal_agent(cfg.insecure_tls)), status_port).self_check()
        };
        let (accts, _) = self.store.load();
        {
            self.shared.lock().unwrap().loaded_accounts = accts.len();
        }
        self.emit_status();
        DiagResult {
            probe_results,
            portal_ok,
            self_check,
            accounts: accts.len(),
            online,
        }
    }

    fn new_cycle_token(&self) -> Arc<AtomicBool> {
        let mut g = self.shared.lock().unwrap();
        let tok = Arc::new(AtomicBool::new(false));
        g.cycle_cancel = tok.clone();
        tok
    }

    fn cancelled(&self, tok: &AtomicBool) -> bool {
        tok.load(Ordering::SeqCst) || self.is_stopped()
    }

    fn pop_next_command(&self) -> Option<Command> {
        let mut g = self.shared.lock().unwrap();
        g.user_cmds.pop_front().or_else(|| g.bg_cmds.pop_front())
    }

    fn sleep_interruptible(&self, dur: Duration, tok: &AtomicBool) -> bool {
        if dur.is_zero() {
            return !self.cancelled(tok);
        }
        let deadline = Instant::now() + dur;
        let mut g = self.shared.lock().unwrap();
        loop {
            if g.stopped || tok.load(Ordering::SeqCst) {
                return false;
            }
            let now = Instant::now();
            if now >= deadline {
                return true;
            }
            let (guard, _) = self.wake.wait_timeout(g, deadline - now).unwrap();
            g = guard;
        }
    }

    /// Keeps `resolver_target` and the resolver itself in lock-step. Must be called with the
    /// `shared` lock held (`NetAddrResolver::update` is a pure in-memory update).
    fn sync_resolver_locked(&self, g: &mut Shared, eff: &Config) {
        let next = (
            eff.portal_host.clone(),
            eff.portal_port,
            eff.wlan_user_ip.clone(),
            eff.wlan_user_mac.clone(),
        );
        if g.resolver_target != next {
            g.resolver_target = next.clone();
            self.resolver.update(next.0, next.1, next.2, next.3);
        }
    }

    /// Re-evaluates the profiles against the *current* network. Returns the silent reason when
    /// the machine is on a network configured as silent (no credentials/requests may be sent).
    pub fn silent_now(&self) -> Option<String> {
        let base = self.config();
        let snap = self.resolver.snapshot();
        match evaluate_profiles(&base, &snap) {
            ProfileDecision::Silent { reason, .. } => Some(reason),
            _ => None,
        }
    }

    fn cycle_once_with_token(&self, force: bool, tok: &AtomicBool) {
        if !force && self.is_paused() {
            return;
        }
        if force {
            let mut g = self.shared.lock().unwrap();
            g.pause_requested = false;
            if g.state == EngineState::Paused {
                g.state = EngineState::Starting;
            }
        }

        let cfg = 'eval: {
            for attempt in 0..3 {
                let (base_cfg, cycle_gen) = {
                    let g = self.shared.lock().unwrap();
                    (g.cfg.clone(), g.cfg_gen)
                };
                let snap = self.resolver.snapshot();
                let decision = evaluate_profiles(&base_cfg, &snap);

                match decision {
                    ProfileDecision::Silent {
                        profile_id,
                        profile_name,
                        reason,
                    } => {
                        let changed = {
                            let mut g = self.shared.lock().unwrap();
                            if g.cfg_gen != cycle_gen {
                                if attempt < 2 {
                                    continue;
                                }
                                return;
                            }
                            let c = g.state != EngineState::Silent
                                || g.active_profile_id != profile_id
                                || g.active_profile_name != profile_name
                                || !g.profile_silent
                                || g.profile_reason != reason;
                            g.active_profile_id = profile_id;
                            g.active_profile_name = profile_name;
                            g.profile_silent = true;
                            g.profile_reason = reason.clone();
                            g.preferred_account.clear();
                            // Never keep the base portal / self-service address while silent.
                            g.effective_cfg = silent_effective_cfg(&base_cfg);
                            g.last_profile_key = None;
                            g.manual_account_override = false;
                            g.pending_preferred = false;
                            g.state = EngineState::Silent;
                            g.last_check_unix = Some(now_unix_secs());
                            if c {
                                g.current_name.clear();
                                g.current_full.clear();
                                g.current_ip.clear();
                                g.last_attempts.clear();
                                g.cooldown_until = None;
                            }
                            c
                        };
                        if force {
                            self.log.warn(format!(
                                "当前处于静默情境（{reason}），已跳过强制登录以避免向非校园网发送凭据。"
                            ));
                        } else if changed {
                            self.log.info(format!("进入静默模式：{reason}"));
                        }
                        self.emit_status();
                        return;
                    }
                    ProfileDecision::Active {
                        profile_id,
                        profile_name,
                        effective_cfg,
                        preferred_account,
                    } => {
                        let (profile_changed, carriers_changed) = {
                            let mut g = self.shared.lock().unwrap();
                            if g.cfg_gen != cycle_gen {
                                if attempt < 2 {
                                    continue;
                                }
                                return;
                            }
                            let new_key = Some(profile_id.clone());
                            let p_changed = g.last_profile_key != new_key || g.profile_silent;
                            let pref_changed = g.preferred_account != preferred_account;
                            let c_changed = g.effective_cfg.carriers != effective_cfg.carriers;
                            g.active_profile_id = profile_id;
                            g.active_profile_name = profile_name.clone();
                            g.profile_silent = false;
                            g.profile_reason = format!("已匹配情境「{profile_name}」");
                            g.preferred_account = preferred_account.clone();
                            g.effective_cfg = effective_cfg.clone();
                            g.last_profile_key = new_key;
                            if p_changed || pref_changed {
                                g.manual_account_override = false;
                                g.pending_preferred = !preferred_account.is_empty();
                            }
                            if p_changed {
                                g.cooldown_until = None;
                            }
                            g.last_check_unix = Some(now_unix_secs());
                            self.sync_resolver_locked(&mut g, &effective_cfg);
                            (p_changed, c_changed)
                        };
                        if carriers_changed {
                            self.store.set_carriers(effective_cfg.carriers.clone());
                        }
                        if profile_changed {
                            self.log.info(format!(
                                "已匹配网络情境「{profile_name}」（门户={}）。",
                                effective_cfg.portal_authority()
                            ));
                        }
                        break 'eval effective_cfg;
                    }
                    ProfileDecision::Default { effective_cfg } => {
                        let (profile_changed, carriers_changed) = {
                            let mut g = self.shared.lock().unwrap();
                            if g.cfg_gen != cycle_gen {
                                if attempt < 2 {
                                    continue;
                                }
                                return;
                            }
                            let p_changed = g.last_profile_key.is_some() || g.profile_silent;
                            let c_changed = g.effective_cfg.carriers != effective_cfg.carriers;
                            g.active_profile_id.clear();
                            g.active_profile_name.clear();
                            g.profile_silent = false;
                            g.profile_reason.clear();
                            g.preferred_account.clear();
                            g.effective_cfg = effective_cfg.clone();
                            g.last_profile_key = None;
                            if p_changed {
                                g.manual_account_override = false;
                                g.pending_preferred = false;
                                g.cooldown_until = None;
                            }
                            g.last_check_unix = Some(now_unix_secs());
                            self.sync_resolver_locked(&mut g, &effective_cfg);
                            (p_changed, c_changed)
                        };
                        if carriers_changed {
                            self.store.set_carriers(effective_cfg.carriers.clone());
                        }
                        if profile_changed {
                            self.log.info("未命中自定义情境，已恢复使用默认配置。");
                        }
                        break 'eval effective_cfg;
                    }
                }
            }
            return;
        };
        self.emit_status();

        if !force {
            let prober = Prober::new(cfg.probe_urls.clone(), cfg.portal_host.clone(), Some(self.probe_agent.clone()));
            let (mut online, mut reason) = prober.check();
            if self.cancelled(tok) {
                return;
            }
            // Retry once after a short settle delay when all probes failed due to a transient DNS blip.
            if !online && is_transient_dns_reason(&reason) {
                if !self.sleep_interruptible(Duration::from_millis(1500), tok) {
                    return;
                }
                let (retry_online, retry_reason) = prober.check();
                if self.cancelled(tok) {
                    return;
                }
                online = retry_online;
                reason = retry_reason;
            }
            if online {
                self.set_online();
                return;
            }
            self.log.info(format!("探测离线：{reason}"));

            if !tcp_reachable(&cfg.portal_host, cfg.portal_port, Duration::from_secs(3)) {
                self.set_not_on_campus(cfg.portal_host.is_empty());
                return;
            }
            let in_cooldown = self
                .shared
                .lock()
                .unwrap()
                .cooldown_until
                .is_some_and(|u| Instant::now() < u);
            if in_cooldown {
                self.log.info("全账号失败冷却期内，本轮跳过登录尝试");
                self.set_state(EngineState::Failed);
                return;
            }
        }

        self.login_cycle(&cfg, tok);
    }

    fn login_cycle(&self, cfg: &Config, tok: &AtomicBool) {
        if cfg.portal_host.is_empty() {
            self.set_not_on_campus(true);
            return;
        }
        self.set_state(EngineState::Reconnecting);

        let (accts, load_err) = self.store.load();
        {
            self.shared.lock().unwrap().loaded_accounts = accts.len();
        }
        if let Some(err) = load_err {
            self.log.warn(format!("读取账号表：{err}"));
        }
        if accts.is_empty() {
            self.log.error("没有任何可用账号，无法登录。");
            self.set_state(EngineState::Failed);
            return;
        }

        let (start_idx, status_port) = {
            let mut g = self.shared.lock().unwrap();
            if g.active_idx >= accts.len() {
                g.active_idx = 0;
            }
            if !g.manual_account_override
                && !g.preferred_account.is_empty()
                && (g.pending_preferred || g.current_full.is_empty())
            {
                if let Some(pref_idx) = find_preferred_account_idx(&accts, &g.preferred_account) {
                    g.active_idx = pref_idx;
                }
                g.pending_preferred = false;
            }
            (g.active_idx, g.status_port)
        };

        let prober = Prober::new(cfg.probe_urls.clone(), cfg.portal_host.clone(), Some(self.probe_agent.clone()));
        let adapter = create_adapter(cfg, Some(default_portal_agent(cfg.insecure_tls)), status_port);
        let mut attempted: Vec<AttemptRecord> = Vec::new();

        let total = accts.len();
        for off in 0..total {
            let i = (start_idx + off) % total;
            let a = &accts[i];
            if self.cancelled(tok) || self.is_paused() {
                return;
            }
            if !attempted.is_empty() {
                if let Some(prev) = attempted.last() {
                    self.log.warn(format!(
                        "→ 换用账号『{}』：上一个账号 {} 不可用（{}）",
                        a.name, prev.full, prev.reason
                    ));
                }
            }
            if a.password.is_empty() {
                let msg = if a.has_undecryptable_password() {
                    "密码无法在本机解密，请重新输入"
                } else {
                    "密码未填写"
                };
                self.log.error(format!("[{}] {}（accounts.txt 第 {} 行），跳过。", a.name, msg, a.line_no));
                attempted.push(AttemptRecord {
                    name: a.name.clone(),
                    full: a.full.clone(),
                    reason: msg.to_string(),
                });
                continue;
            }

            let (ok, reason, portal_lost, already_online) =
                self.try_account(cfg, &prober, adapter.as_ref(), a, true, tok);
            if self.cancelled(tok) || self.is_paused() {
                return;
            }
            if ok {
                self.on_login_success(i, start_idx, a, &attempted, already_online);
                return;
            }
            attempted.push(AttemptRecord {
                name: a.name.clone(),
                full: a.full.clone(),
                reason: reason.clone(),
            });

            let should_yellow = if i == 0 && total > 1 {
                let mut g = self.shared.lock().unwrap();
                if !g.primary_notified {
                    g.primary_notified = true;
                    true
                } else {
                    false
                }
            } else {
                false
            };
            if should_yellow {
                let next = &accts[(i + 1) % total];
                self.safe_notify(
                    "yellow",
                    "校园网 · 主账号登录失败",
                    &[
                        format!("账号：{}", a.label()),
                        format!("失败原因：{reason}"),
                        format!("后续动作：改用下一个账号「{}」", next.name),
                        format!("时间：{}", format_local_datetime(now_unix_secs())),
                    ],
                );
                self.log.warn(format!("主账号『{}』登录失败已提醒（原因：{reason}）", a.name));
            }
            if portal_lost {
                self.log.warn("门户在重试期间失联，本轮止损（剩余账号不再尝试）。");
                self.set_not_on_campus(false);
                return;
            }
        }
        self.on_all_failed(attempted);
    }

    fn switch_account_with_token(&self, index: usize, expected_full: Option<&str>, tok: &AtomicBool) {
        let base = self.config();
        let snap = self.resolver.snapshot();
        let cfg = match evaluate_profiles(&base, &snap) {
            ProfileDecision::Silent { .. } => {
                let msg = "当前网络已设为非校园网静默，未发送认证请求".to_string();
                self.log.warn(format!("切换账号已拒绝：{msg}。"));
                let need_reeval = {
                    let mut g = self.shared.lock().unwrap();
                    g.last_attempts = vec![AttemptRecord { name: String::new(), full: String::new(), reason: msg }];
                    g.last_check_unix = Some(now_unix_secs());
                    !g.profile_silent || g.state != EngineState::Silent
                };
                self.emit_status();
                if need_reeval {
                    self.trigger_profile_reeval();
                }
                return;
            }
            ProfileDecision::Active {
                profile_id,
                profile_name,
                effective_cfg,
                preferred_account,
            } => {
                let mut g = self.shared.lock().unwrap();
                g.active_profile_id = profile_id.clone();
                g.active_profile_name = profile_name.clone();
                g.profile_silent = false;
                g.profile_reason = format!("已匹配情境「{profile_name}」");
                g.preferred_account = preferred_account;
                g.effective_cfg = effective_cfg.clone();
                g.last_profile_key = Some(profile_id);
                self.sync_resolver_locked(&mut g, &effective_cfg);
                effective_cfg
            }
            ProfileDecision::Default { effective_cfg } => {
                let mut g = self.shared.lock().unwrap();
                if g.profile_silent || g.last_profile_key.is_some() {
                    g.active_profile_id.clear();
                    g.active_profile_name.clear();
                    g.profile_silent = false;
                    g.profile_reason.clear();
                    g.preferred_account.clear();
                    g.last_profile_key = None;
                }
                g.effective_cfg = effective_cfg.clone();
                self.sync_resolver_locked(&mut g, &effective_cfg);
                effective_cfg
            }
        };
        if cfg.portal_host.is_empty() {
            self.set_not_on_campus(true);
            return;
        }
        let (accts, load_err) = self.store.load();
        {
            self.shared.lock().unwrap().loaded_accounts = accts.len();
        }
        if let Some(err) = load_err {
            self.log.warn(format!("读取账号表：{err}"));
        }

        let resolved_idx = if let Some(exp) = expected_full.filter(|s| !s.is_empty()) {
            if accts.get(index).is_some_and(|a| a.full.eq_ignore_ascii_case(exp)) {
                Some(index)
            } else {
                accts.iter().position(|a| a.full.eq_ignore_ascii_case(exp))
            }
        } else if index < accts.len() {
            Some(index)
        } else {
            None
        };

        let Some(ridx) = resolved_idx else {
            let msg = format!("未找到目标账号（index={index}，共 {} 个账号）", accts.len());
            self.log.warn(format!("切换账号已取消：{msg}"));
            {
                let mut g = self.shared.lock().unwrap();
                g.last_attempts = vec![AttemptRecord { name: String::new(), full: String::new(), reason: msg }];
                g.last_check_unix = Some(now_unix_secs());
            }
            self.emit_status();
            return;
        };

        let target = &accts[ridx];
        if target.password.is_empty() {
            let msg = if target.has_undecryptable_password() {
                "密码无法在本机解密，请先重新输入"
            } else {
                "密码未填写"
            };
            self.log.error(format!("[{}] {msg}，无法切换。", target.name));
            {
                let mut g = self.shared.lock().unwrap();
                g.last_attempts = vec![AttemptRecord {
                    name: target.name.clone(),
                    full: target.full.clone(),
                    reason: msg.to_string(),
                }];
                g.last_check_unix = Some(now_unix_secs());
            }
            self.emit_status();
            return;
        }

        let (switch_delay, status_port, prev_ip) = {
            let mut g = self.shared.lock().unwrap();
            g.pause_requested = false;
            g.cooldown_until = None;
            g.last_check_unix = Some(now_unix_secs());
            g.state = EngineState::Reconnecting;
            (g.switch_logout_delay, g.status_port, g.current_ip.clone())
        };
        self.emit_status();

        let adapter = create_adapter(&cfg, Some(default_portal_agent(cfg.insecure_tls)), status_port);
        let prober = Prober::new(cfg.probe_urls.clone(), cfg.portal_host.clone(), Some(self.probe_agent.clone()));

        let mut logged_out_old = false;
        if tcp_reachable(&cfg.portal_host, cfg.portal_port, Duration::from_secs(3)) {
            let (ip, mac) = self.resolver.resolve().unwrap_or((prev_ip, String::new()));
            match adapter.logout(&ip, &mac) {
                Ok(r) => {
                    logged_out_old = r.ok;
                    self.log.info(format!("切号前注销旧会话：ok={} msg={}", r.ok, r.msg));
                }
                Err(e) => self.log.warn(format!("切号前注销旧会话异常（继续切换）：{e}")),
            }
        }
        if !self.sleep_interruptible(switch_delay, tok) {
            if logged_out_old {
                let mut g = self.shared.lock().unwrap();
                g.current_name.clear();
                g.current_full.clear();
            }
            return;
        }
        self.resolver.reset();

        let (ok, reason, portal_lost, _) =
            self.try_account(&cfg, &prober, adapter.as_ref(), target, false, tok);
        if self.cancelled(tok) {
            if logged_out_old {
                let mut g = self.shared.lock().unwrap();
                g.current_name.clear();
                g.current_full.clear();
            }
            return;
        }
        if ok {
            {
                let mut g = self.shared.lock().unwrap();
                g.active_idx = ridx;
                g.current_name = target.name.clone();
                g.current_full = target.full.clone();
                g.manual_account_override = true;
                g.pending_preferred = false;
                g.last_check_unix = Some(now_unix_secs());
            }
            self.safe_notify(
                "blue",
                "校园网 · 已手动切换账号",
                &[
                    format!("当前账号：{}", target.label()),
                    "生效范围：后续自动守护将优先使用该账号".to_string(),
                    format!("时间：{}", format_local_datetime(now_unix_secs())),
                ],
            );
            self.log.ok(format!("已手动切换账号并登录成功：『{}』{}", target.name, target.full));
            self.set_online();
            return;
        }
        if portal_lost {
            self.log.warn(format!("手动切换账号『{}』期间门户失联。", target.name));
            self.set_not_on_campus(false);
            return;
        }
        self.log.error(format!("手动切换账号『{}』失败：{reason}", target.name));
        {
            let mut g = self.shared.lock().unwrap();
            if logged_out_old {
                g.current_name.clear();
                g.current_full.clear();
            }
            g.last_attempts = vec![AttemptRecord {
                name: target.name.clone(),
                full: target.full.clone(),
                reason: reason.clone(),
            }];
            g.state = EngineState::Failed;
            g.cooldown_until = None;
            g.last_check_unix = Some(now_unix_secs());
        }
        self.safe_notify(
            "red",
            "校园网 · 切换账号失败",
            &[
                format!("目标账号：{}", target.label()),
                format!("失败原因：{reason}"),
                format!("时间：{}", format_local_datetime(now_unix_secs())),
            ],
        );
        self.emit_status();
    }

    fn try_account(
        &self,
        cfg: &Config,
        prober: &Prober,
        adapter: &dyn Adapter,
        a: &Account,
        allow_already_online: bool,
        tok: &AtomicBool,
    ) -> (bool, String, bool, bool) {
        let (retry_delay, switch_delay) = {
            let g = self.shared.lock().unwrap();
            (g.retry_delay, g.switch_logout_delay)
        };
        let mut reason = String::new();

        for attempt in 1..=cfg.login_retry_count {
            if self.cancelled(tok) || self.is_paused() {
                return (false, "已手动下线".to_string(), false, false);
            }
            if attempt > 1 {
                self.log.info(format!("[{}] —— 第 {attempt} 轮尝试 ——", a.name));
            }
            let (ip, mac) = match self.resolver.resolve() {
                Ok(v) => v,
                Err(e) => {
                    reason = e;
                    self.log.warn(format!("[{}] {reason}", a.name));
                    if !tcp_reachable(&cfg.portal_host, cfg.portal_port, Duration::from_secs(3)) {
                        return (false, reason, true, false);
                    }
                    if attempt < cfg.login_retry_count && !self.sleep_interruptible(retry_delay, tok) {
                        return (false, "已取消".to_string(), false, false);
                    }
                    continue;
                }
            };
            {
                self.shared.lock().unwrap().current_ip = ip.clone();
            }
            self.log.info(format!(
                "提交登录({})：[{}] 账号={} 运营商={} 密码=(已填写) ip={ip}",
                adapter.name(),
                a.name,
                a.full,
                a.carrier
            ));

            let req = LoginRequest {
                account_full: &a.full,
                password: &a.password,
                ip: &ip,
                mac: &mac,
            };
            let res = match adapter.login(&req) {
                Ok(r) => r,
                Err(e) => {
                    reason = e;
                    self.log.warn(format!("[{}] 登录请求异常：{reason}", a.name));
                    if !tcp_reachable(&cfg.portal_host, cfg.portal_port, Duration::from_secs(3)) {
                        return (false, reason, true, false);
                    }
                    if attempt < cfg.login_retry_count && !self.sleep_interruptible(retry_delay, tok) {
                        return (false, "已取消".to_string(), false, false);
                    }
                    continue;
                }
            };

            if res.ok {
                if res.ret_code.is_empty() {
                    self.log.info("登录接口报成功，等待 AC 放行...");
                } else {
                    self.log.info(format!("登录接口报成功（ret_code={}），等待 AC 放行...", res.ret_code));
                }
                if self.wait_online(cfg, prober, tok) {
                    return (true, String::new(), false, false);
                }
                if self.cancelled(tok) || self.is_paused() {
                    return (false, "已手动下线".to_string(), false, false);
                }
                reason = format!("接口报成功，但 {} 秒内 AC 未放行", cfg.post_login_wait_sec);
                self.log.warn(format!("[{}] {reason}", a.name));
                if attempt < cfg.login_retry_count && !self.sleep_interruptible(retry_delay, tok) {
                    return (false, "已取消".to_string(), false, false);
                }
                continue;
            }

            self.log.warn(format!(
                "[{}] 登录失败：msg={} ret_code={}",
                a.name, res.msg, res.ret_code
            ));
            match classify(cfg, &res) {
                FailureKind::AlreadyOnline => {
                    if !allow_already_online {
                        self.log.warn("旧会话尚未完全退出（ret_code=2），重试注销并等待后重登...");
                        reason = "旧账号会话尚未完全下线，请稍后重试".to_string();
                        let _ = adapter.logout(&ip, &mac);
                        if attempt < cfg.login_retry_count
                            && !self.sleep_interruptible(retry_delay.max(switch_delay), tok)
                        {
                            return (false, "已取消".to_string(), false, false);
                        }
                        continue;
                    }
                    let (online, _) = prober.check();
                    if online {
                        self.log.ok("服务端报本机地址已在线，且外网实测已通 —— 视为已登录。");
                        return (true, String::new(), false, true);
                    }
                    self.log.warn("服务端报本机地址已在线，但外网实测仍不通。");
                    reason = "本机地址已在线但外网不通".to_string();
                    if attempt < cfg.login_retry_count && !self.sleep_interruptible(retry_delay, tok) {
                        return (false, "已取消".to_string(), false, false);
                    }
                }
                FailureKind::Hard => {
                    self.log.warn(format!("  ↑ 命中硬拒绝（ret_code={}），不再重试该账号。", res.ret_code));
                    return (false, res.msg, false, false);
                }
                FailureKind::Soft => {
                    reason = res.msg;
                    if !tcp_reachable(&cfg.portal_host, cfg.portal_port, Duration::from_secs(3)) {
                        return (false, reason, true, false);
                    }
                    if attempt < cfg.login_retry_count && !self.sleep_interruptible(retry_delay, tok) {
                        return (false, "已取消".to_string(), false, false);
                    }
                }
            }
        }
        (
            false,
            if reason.is_empty() { "未知原因".to_string() } else { reason },
            false,
            false,
        )
    }

    fn wait_online(&self, cfg: &Config, prober: &Prober, tok: &AtomicBool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(cfg.post_login_wait_sec.max(1) as u64);
        let poll = Duration::from_secs(cfg.post_login_poll_sec.max(1) as u64);
        loop {
            if !self.sleep_interruptible(poll, tok) || self.is_paused() {
                return false;
            }
            let (online, _) = prober.check();
            if online {
                self.log.ok("AC 已放行，复验通过。");
                return true;
            }
            if Instant::now() > deadline {
                return false;
            }
        }
    }

    fn on_login_success(
        &self,
        index: usize,
        start_idx: usize,
        a: &Account,
        attempted: &[AttemptRecord],
        already_online: bool,
    ) {
        let switched = {
            let mut g = self.shared.lock().unwrap();
            g.active_idx = index;
            g.current_name = a.name.clone();
            g.current_full = a.full.clone();
            index != start_idx
        };
        let now_str = format_local_datetime(now_unix_secs());
        if switched {
            let first = attempted
                .first()
                .map(|r| r.reason.as_str())
                .unwrap_or("未知原因");
            self.safe_notify(
                "blue",
                "校园网 · 已切换账号上网",
                &[
                    format!("失败原因：{first}"),
                    format!("改用账号：{}", a.label()),
                    "生效范围：本次运行期间优先使用该账号".to_string(),
                    format!("时间：{now_str}"),
                ],
            );
            self.log.ok(format!("已换号并登录成功：现在使用『{}』{}", a.name, a.full));
        } else if already_online {
            self.log.ok(format!("本机地址已在线且外网已通，维持当前账号『{}』{}", a.name, a.full));
        } else {
            self.safe_notify(
                "green",
                "校园网 · 已自动登录",
                &[
                    format!("账号：{}", a.label()),
                    "状态：网络已恢复，掉线后会自动重登".to_string(),
                    format!("时间：{now_str}"),
                ],
            );
            self.log.ok(format!("登录成功并已放行，当前使用『{}』{}", a.name, a.full));
        }
        self.set_online();
    }

    fn on_all_failed(&self, attempted: Vec<AttemptRecord>) {
        let (fail_count, mins, should_notify) = {
            let mut g = self.shared.lock().unwrap();
            g.fail_count = g.fail_count.saturating_add(1);
            let mins = (1u64 << (g.fail_count - 1).min(4)).min(10);
            g.cooldown_until = Some(Instant::now() + Duration::from_secs(mins * 60));
            g.last_attempts = attempted.clone();
            let sn = !g.failure_notified;
            g.failure_notified = true;
            g.state = EngineState::Failed;
            (g.fail_count, mins, sn)
        };
        self.log.error(format!(
            "所有可用账号均未登录成功（第 {fail_count} 次全败，{mins} 分钟后重试）。"
        ));
        if should_notify {
            let mut lines = vec![format!("已尝试 {} 个账号：", attempted.len())];
            for t in &attempted {
                lines.push(format!("· {}（{}）—— {}", t.name, t.full, t.reason));
            }
            lines.push(format!("时间：{}", format_local_datetime(now_unix_secs())));
            self.safe_notify("red", "校园网 · 所有账号都登不上", &lines);
        }
        self.emit_status();
    }

    fn set_online(&self) {
        let was_online = {
            let mut g = self.shared.lock().unwrap();
            let w = g.state == EngineState::Online;
            if g.pending_logout == 0 {
                g.pause_requested = false;
            }
            g.state = EngineState::Online;
            g.fail_count = 0;
            g.cooldown_until = None;
            g.failure_notified = false;
            g.primary_notified = false;
            g.last_attempts.clear();
            w
        };
        if !was_online {
            self.log.ok("网络已恢复。");
        }
        self.emit_status();
    }

    fn set_not_on_campus(&self, host_empty: bool) {
        let changed = {
            let mut g = self.shared.lock().unwrap();
            let c = g.state != EngineState::NotOnCampus;
            g.state = EngineState::NotOnCampus;
            if c {
                g.current_name.clear();
                g.current_full.clear();
            }
            c
        };
        if changed {
            if host_empty {
                self.log.warn("尚未配置门户地址，暂不尝试登录。");
            } else {
                self.log.info("校园网门户不可达（Wi-Fi 未连接或不在校园网），暂不尝试登录。");
            }
        }
        self.emit_status();
    }

    fn set_state(&self, st: EngineState) {
        self.shared.lock().unwrap().state = st;
        self.emit_status();
    }

    fn safe_notify(&self, accent: &str, title: &str, lines: &[String]) {
        if !self.is_stopped() {
            self.notifier.notify(accent, title, lines);
        }
    }

    fn emit_status(&self) {
        let mut g = self.shared.lock().unwrap();
        let st = build_status(&g);
        g.subs.retain(|(_, tx)| {
            !matches!(tx.try_send(st.clone()), Err(mpsc::TrySendError::Disconnected(_)))
        });
    }
}

fn build_status(g: &Shared) -> EngineStatus {
    let cooldown_sec = if g.state == EngineState::Failed {
        g.cooldown_until
            .and_then(|u| u.checked_duration_since(Instant::now()))
            .map(|d| d.as_secs_f64().ceil() as i32)
            .unwrap_or(0)
    } else {
        0
    };
    let state_text = if g.state == EngineState::Failed && cooldown_sec <= 0 {
        "登录失败".to_string()
    } else {
        g.state.display_text().to_string()
    };
    let full = if g.current_full.is_empty() && g.active_idx > 0 && g.state == EngineState::Online {
        format!("（已切换，账号序号 {}）", g.active_idx + 1)
    } else {
        g.current_full.clone()
    };
    let account_text = if g.current_name.is_empty() {
        if full.is_empty() {
            "未登录".to_string()
        } else {
            full.clone()
        }
    } else if full.is_empty() {
        g.current_name.clone()
    } else {
        format!("{}（{full}）", g.current_name)
    };
    EngineStatus {
        state: g.state.key().to_string(),
        state_text,
        account: g.current_name.clone(),
        account_full: full,
        account_text,
        ip: g.current_ip.clone(),
        portal: g.effective_cfg.portal_authority(),
        protocol: g.effective_cfg.protocol.clone(),
        interval: g.effective_cfg.interval_seconds,
        cooldown_sec,
        last_check_unix: g.last_check_unix,
        last_attempts: g.last_attempts.clone(),
        accounts: g.loaded_accounts,
        paused: g.state == EngineState::Paused || g.pause_requested,
        active_profile_id: g.active_profile_id.clone(),
        active_profile_name: g.active_profile_name.clone(),
        profile_silent: g.profile_silent,
        profile_reason: g.profile_reason.clone(),
    }
}

fn silent_effective_cfg(base: &Config) -> Config {
    let mut c = base.clone();
    c.portal_host.clear();
    c.self_service_url.clear();
    c
}

fn find_preferred_account_idx(accts: &[Account], pref: &str) -> Option<usize> {
    let target = pref.trim();
    if target.is_empty() {
        return None;
    }
    let target_low = target.to_lowercase();
    accts.iter().position(|a| {
        a.full.to_lowercase() == target_low
            || a.id.to_lowercase() == target_low
            || a.name.to_lowercase() == target_low
    })
}

fn is_transient_dns_reason(reason: &str) -> bool {
    let low = reason.to_ascii_lowercase();
    low.contains("dns failed")
        || low.contains("os error 11001")
        || low.contains("temporary failure in name resolution")
        || low.contains("failed to lookup address")
        || low.contains("no such host")
        || reason.contains("不知道这样的主机")
}
