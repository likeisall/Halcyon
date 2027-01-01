use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::accounts::{Account, AccountStore};
use crate::config::Config;
use crate::hooks::{HookContext, HookDispatcher, HookEvent};
use crate::lan::PeerHttpClient;
use crate::logging::Logger;
use crate::netaddr::{tcp_reachable, NetAddrResolver, NetworkSnapshot};
use crate::portal::{
    classify, create_adapter, default_portal_agent, is_device_limit_error, Adapter, FailureKind,
    LoginRequest,
};
use crate::probe::{ProbeResult, Prober};
use crate::profiles::{evaluate_profiles, ProfileDecision};
use crate::schedule::{
    evaluate_quiet_windows, LowBalanceAlert, POLICY_DEVICE_KICK_OLDEST, POLICY_DEVICE_NOTIFY,
    POLICY_DEVICE_SWITCH_ACCOUNT,
};
use crate::selfservice::{SelfServiceAccountInfo, SelfServiceClient, SelfServiceDevice};
use crate::util::{format_local_datetime, format_local_hm, normalize_mac, now_unix_secs};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EngineState {
    Starting,
    Online,
    Reconnecting,
    #[serde(rename = "nocampus")]
    NotOnCampus,
    Silent,
    Quiet,
    Following,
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
            Self::Quiet => "quiet",
            Self::Following => "following",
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
            Self::Quiet => "免打扰（定时断网）",
            Self::Following => "跟随上位机",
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
    #[serde(default)]
    pub quiet_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet_resume_unix: Option<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub quiet_reason: String,
    #[serde(default)]
    pub follow_master: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub follow_master_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub follow_master_state: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub follow_master_text: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub follow_master_host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub follow_local_online: Option<bool>,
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

type LowBalanceCallback = Arc<dyn Fn(Option<LowBalanceAlert>) + Send + Sync>;
type NowProvider = Arc<dyn Fn() -> i64 + Send + Sync>;

struct TryAccountOutcome {
    ok: bool,
    reason: String,
    portal_lost: bool,
    already_online: bool,
    already_notified: bool,
}

impl TryAccountOutcome {
    fn fail(reason: String, portal_lost: bool) -> Self {
        Self {
            ok: false,
            reason,
            portal_lost,
            already_online: false,
            already_notified: false,
        }
    }
}

struct LowBalanceTracker {
    alert: Mutex<Option<LowBalanceAlert>>,
    cb: Mutex<Option<LowBalanceCallback>>,
    live_cfg: Mutex<(bool, f64, i32)>,
    base_cfg: Mutex<Config>,
    profile_silent: Arc<AtomicBool>,
    resolver: Arc<NetAddrResolver>,
    last_check_by_uid: Mutex<HashMap<String, i64>>,
    last_toast_by_acct: Mutex<HashMap<String, i64>>,
    log: Arc<Logger>,
    notifier: Arc<dyn Notifier>,
    stopped: Arc<AtomicBool>,
    now_fn: Arc<Mutex<NowProvider>>,
}

impl LowBalanceTracker {
    fn new(
        cfg: &Config,
        resolver: Arc<NetAddrResolver>,
        profile_silent: Arc<AtomicBool>,
        log: Arc<Logger>,
        notifier: Arc<dyn Notifier>,
        stopped: Arc<AtomicBool>,
        now_fn: Arc<Mutex<NowProvider>>,
    ) -> Self {
        Self {
            alert: Mutex::new(None),
            cb: Mutex::new(None),
            live_cfg: Mutex::new((
                cfg.low_balance_enabled,
                cfg.low_balance_threshold,
                cfg.low_balance_cooldown_hours,
            )),
            base_cfg: Mutex::new(cfg.clone()),
            profile_silent,
            resolver,
            last_check_by_uid: Mutex::new(HashMap::new()),
            last_toast_by_acct: Mutex::new(HashMap::new()),
            log,
            notifier,
            stopped,
            now_fn,
        }
    }

    fn live_config(&self) -> (bool, f64, i32) {
        *self.live_cfg.lock().unwrap()
    }

    fn is_stopped_or_silent(&self) -> bool {
        if self.stopped.load(Ordering::SeqCst) || self.profile_silent.load(Ordering::SeqCst) {
            return true;
        }
        let base = self.base_cfg.lock().unwrap().clone();
        let snap = self.resolver.snapshot();
        matches!(evaluate_profiles(&base, &snap), ProfileDecision::Silent { .. })
    }

    fn update_config(&self, cfg: &Config) {
        let enabled = cfg.low_balance_enabled;
        let threshold = cfg.low_balance_threshold;
        let cooldown_hours = cfg.low_balance_cooldown_hours;
        *self.live_cfg.lock().unwrap() = (enabled, threshold, cooldown_hours);
        *self.base_cfg.lock().unwrap() = cfg.clone();

        let callback_payload: Option<Option<LowBalanceAlert>> = {
            let mut g = self.alert.lock().unwrap();
            match g.as_mut() {
                None => None,
                Some(alert) => {
                    if !enabled || !alert.left_money.is_finite() || alert.left_money > threshold {
                        *g = None;
                        Some(None)
                    } else if (alert.threshold - threshold).abs() > f64::EPSILON {
                        alert.threshold = threshold;
                        Some(Some(alert.clone()))
                    } else {
                        None
                    }
                }
            }
        };
        if let Some(payload) = callback_payload {
            if let Some(cb) = self.cb.lock().unwrap().clone() {
                cb(payload);
            }
        }
    }

    fn now_unix(&self) -> i64 {
        let f = self.now_fn.lock().unwrap().clone();
        f()
    }

    fn set_callback(&self, cb: LowBalanceCallback) {
        *self.cb.lock().unwrap() = Some(cb);
    }

    fn current_alert(&self) -> Option<LowBalanceAlert> {
        self.alert.lock().unwrap().clone()
    }

    fn clear_if_active(&self) {
        let had = {
            let mut g = self.alert.lock().unwrap();
            g.take().is_some()
        };
        if had {
            if let Some(cb) = self.cb.lock().unwrap().clone() {
                cb(None);
            }
        }
    }

    fn claim_background_check(&self, bare_uid: &str, cooldown_hours: i32) -> bool {
        let key = bare_uid.trim().to_ascii_lowercase();
        if key.is_empty() {
            return false;
        }
        let now = self.now_unix();
        let cooldown_secs = (cooldown_hours.clamp(1, 720) as i64) * 3600;
        let mut g = self.last_check_by_uid.lock().unwrap();
        if let Some(&prev) = g.get(&key) {
            if now.saturating_sub(prev) < cooldown_secs {
                return false;
            }
        }
        g.insert(key, now);
        true
    }

    fn evaluate(
        &self,
        account_name: &str,
        info: &SelfServiceAccountInfo,
        enabled: bool,
        threshold: f64,
        cooldown_hours: i32,
    ) {
        if !enabled || !info.left_money.is_finite() || info.left_money > threshold {
            self.clear_if_active();
            return;
        }
        let now = self.now_unix();
        let display_name = if account_name.trim().is_empty() {
            info.user_name.trim().to_string()
        } else {
            account_name.trim().to_string()
        };
        let alert = LowBalanceAlert {
            active: true,
            account_name: display_name.clone(),
            left_money: info.left_money,
            threshold,
            checked_at_unix: now,
        };
        *self.alert.lock().unwrap() = Some(alert.clone());
        if let Some(cb) = self.cb.lock().unwrap().clone() {
            cb(Some(alert));
        }

        let cooldown_secs = (cooldown_hours.clamp(1, 720) as i64) * 3600;
        let toast_key = display_name.to_ascii_lowercase();
        let should_toast = {
            let mut g = self.last_toast_by_acct.lock().unwrap();
            match g.get(&toast_key) {
                Some(&prev) if now.saturating_sub(prev) < cooldown_secs => false,
                _ => {
                    g.insert(toast_key, now);
                    true
                }
            }
        };
        if should_toast {
            if !self.stopped.load(Ordering::SeqCst) {
                self.notifier.notify(
                    "yellow",
                    "校园网 · 余额偏低提醒",
                    &[
                        format!("账号：{display_name}"),
                        format!(
                            "当前余额：{:.2} 元（预警阈值 {:.2} 元）",
                            info.left_money, threshold
                        ),
                        format!("时间：{}", format_local_datetime(now)),
                    ],
                );
            }
            self.log.warn(format!(
                "账号『{display_name}』余额偏低：{:.2} 元（预警阈值 {:.2} 元）",
                info.left_money, threshold
            ));
        }
    }
}

struct Shared {
    cfg: Config,
    cfg_gen: u64,
    effective_cfg: Config,
    active_profile_id: String,
    active_profile_name: String,
    profile_silent: bool,
    profile_reason: String,
    quiet_resume_unix: Option<i64>,
    quiet_reason: String,
    follow_master_state: String,
    follow_master_text: String,
    follow_master_host: String,
    follow_local_online: Option<bool>,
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
    device_limit_notified: HashSet<String>,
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
    peer_client: Arc<PeerHttpClient>,
    self_service: Mutex<Option<Arc<SelfServiceClient>>>,
    hooks: Arc<HookDispatcher>,
    low_balance: Arc<LowBalanceTracker>,
    profile_silent_flag: Arc<AtomicBool>,
    stopped_flag: Arc<AtomicBool>,
    now_fn: Arc<Mutex<NowProvider>>,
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
        let stopped_flag = Arc::new(AtomicBool::new(false));
        let profile_silent_flag = Arc::new(AtomicBool::new(false));
        let now_fn: Arc<Mutex<NowProvider>> = Arc::new(Mutex::new(Arc::new(now_unix_secs)));
        let low_balance = Arc::new(LowBalanceTracker::new(
            &cfg,
            resolver.clone(),
            profile_silent_flag.clone(),
            log.clone(),
            notifier.clone(),
            stopped_flag.clone(),
            now_fn.clone(),
        ));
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
                quiet_resume_unix: None,
                quiet_reason: String::new(),
                follow_master_state: String::new(),
                follow_master_text: String::new(),
                follow_master_host: String::new(),
                follow_local_online: None,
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
                device_limit_notified: HashSet::new(),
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
            peer_client: Arc::new(PeerHttpClient::new()),
            self_service: Mutex::new(None),
            hooks: Arc::new(HookDispatcher::new(true)),
            low_balance,
            profile_silent_flag,
            stopped_flag,
            now_fn,
        };
        eng.refresh_accounts();
        eng
    }

    pub fn set_self_service(&self, client: Arc<SelfServiceClient>) {
        *self.self_service.lock().unwrap() = Some(client);
    }

    pub fn set_hooks_allowed(&self, allowed: bool) {
        self.hooks.set_allowed(allowed);
    }

    pub fn set_low_balance_callback(
        &self,
        cb: Arc<dyn Fn(Option<LowBalanceAlert>) + Send + Sync>,
    ) {
        self.low_balance.set_callback(cb);
    }

    pub fn low_balance_alert(&self) -> Option<LowBalanceAlert> {
        self.low_balance.current_alert()
    }

    pub fn evaluate_self_service_balance(
        &self,
        account_name: &str,
        info: &SelfServiceAccountInfo,
    ) {
        let (enabled, threshold, cooldown_hours) = self.low_balance.live_config();
        self.low_balance
            .evaluate(account_name, info, enabled, threshold, cooldown_hours);
    }

    pub fn set_now_provider(&self, provider: Arc<dyn Fn() -> i64 + Send + Sync>) {
        *self.now_fn.lock().unwrap() = provider;
    }

    fn now_unix(&self) -> i64 {
        let f = self.now_fn.lock().unwrap().clone();
        f()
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
        let now = self.now_unix();
        let cfg_for_tracker = cfg.clone();
        self.profile_silent_flag.store(silent, Ordering::SeqCst);
        let offline_hook = {
            let mut g = self.shared.lock().unwrap();
            let same_profile = !silent && !g.profile_silent && g.active_profile_id == prof_id;
            let quiet_changed = g.cfg.quiet_hours_enabled != cfg.quiet_hours_enabled
                || g.cfg.quiet_windows != cfg.quiet_windows
                || g.cfg.quiet_reconnect_delay_sec != cfg.quiet_reconnect_delay_sec;
            let follow_changed = g.cfg.lan_follow_master != cfg.lan_follow_master
                || g.cfg.lan_master_url != cfg.lan_master_url
                || g.cfg.lan_master_password != cfg.lan_master_password;
            let mut hook = None;
            g.cfg = cfg;
            g.cfg_gen = g.cfg_gen.wrapping_add(1);
            g.effective_cfg = eff;
            g.active_profile_id = prof_id;
            g.active_profile_name = prof_name;
            g.profile_silent = silent;
            g.profile_reason = reason.clone();
            if !g.cfg.lan_follow_master {
                g.follow_master_state.clear();
                g.follow_master_text.clear();
                g.follow_master_host.clear();
                g.follow_local_online = None;
                if g.state == EngineState::Following {
                    g.state = EngineState::Starting;
                }
            }
            if !same_profile {
                // Identity changed: force the next cycle to treat it as a fresh profile switch.
                g.preferred_account.clear();
                g.last_profile_key = None;
            }
            if silent && !g.cfg.lan_follow_master && g.state != EngineState::Paused && g.state != EngineState::Silent {
                if g.state == EngineState::Online {
                    hook = Some(build_hook_ctx_locked(
                        &g,
                        HookEvent::Offline,
                        EngineState::Silent.key(),
                        &reason,
                        now,
                    ));
                }
                g.state = EngineState::Silent;
                g.quiet_resume_unix = None;
                g.quiet_reason.clear();
                g.current_name.clear();
                g.current_full.clear();
                g.current_ip.clear();
                g.last_attempts.clear();
            } else if !g.cfg.quiet_hours_enabled && g.state == EngineState::Quiet {
                g.quiet_resume_unix = None;
                g.quiet_reason.clear();
                g.state = EngineState::Starting;
            }
            if (quiet_changed || follow_changed) && g.state != EngineState::Paused && !g.pause_requested {
                while g.bg_cmds.len() >= 4 {
                    g.bg_cmds.pop_front();
                }
                g.bg_cmds.push_back(Command::NetworkEvent {
                    reason: if follow_changed {
                        "上位机跟随配置变更".to_string()
                    } else {
                        "免打扰配置变更".to_string()
                    },
                });
            }
            g.resolver_target = next_target.clone();
            // `update` only touches an in-memory cache (no IO, never takes the engine lock), so
            // it is safe — and race-free — to call inside the same critical section.
            self.resolver
                .update(next_target.0, next_target.1, next_target.2, next_target.3);
            g.cooldown_until = None;
            hook
        };
        self.low_balance.update_config(&cfg_for_tracker);
        self.emit_status();
        self.wake.notify_all();
        self.dispatch_hook(offline_hook);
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
        self.stopped_flag.store(true, Ordering::SeqCst);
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

            let (stopped, quiet_resume, base_secs, cooldown_until) = {
                let g = self.shared.lock().unwrap();
                (
                    g.stopped,
                    if g.state == EngineState::Quiet {
                        g.quiet_resume_unix
                    } else {
                        None
                    },
                    g.effective_cfg.interval_seconds.clamp(10, 86_400) as u64,
                    g.cooldown_until,
                )
            };
            if stopped {
                return;
            }
            let wait_dur = if let Some(resume) = quiet_resume {
                let now = self.now_unix();
                Duration::from_secs(resume.saturating_sub(now).max(1) as u64)
            } else {
                let base = Duration::from_secs(base_secs);
                if let Some(cd) = cooldown_until {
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
        let (status_port, follow_master) = {
            let mut g = self.shared.lock().unwrap();
            g.pause_requested = true;
            (g.status_port, g.cfg.lan_follow_master)
        };
        if follow_master {
            self.log.info("当前处于跟随上位机模式，未向门户发送注销请求，仅暂停自动守护。");
        } else if silent.is_some() {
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
        let now = self.now_unix();
        let offline_hook = {
            let mut g = self.shared.lock().unwrap();
            let hook = if g.state == EngineState::Online {
                Some(build_hook_ctx_locked(
                    &g,
                    HookEvent::Offline,
                    EngineState::Paused.key(),
                    "已手动下线",
                    now,
                ))
            } else {
                None
            };
            g.pause_requested = true;
            g.state = EngineState::Paused;
            g.quiet_resume_unix = None;
            g.quiet_reason.clear();
            g.current_name.clear();
            g.current_full.clear();
            g.last_attempts.clear();
            g.cooldown_until = None;
            g.last_check_unix = Some(now);
            hook
        };
        self.emit_status();
        self.dispatch_hook(offline_hook);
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

        // Subordinate follow-master mode: share upstream master's campus auth status without competing to login.
        let follow_cfg = {
            let g = self.shared.lock().unwrap();
            if g.cfg.lan_follow_master {
                Some((
                    g.cfg_gen,
                    g.cfg.lan_master_url.clone(),
                    g.cfg.lan_master_password.clone(),
                    g.cfg.probe_urls.clone(),
                ))
            } else {
                None
            }
        };
        if let Some((cycle_gen, master_url, master_pw, probe_urls)) = follow_cfg {
            let now = self.now_unix();
            let local_ip = self
                .resolver
                .snapshot()
                .ipv4s
                .into_iter()
                .next()
                .unwrap_or_default();
            let (m_state, m_text, m_host) = if master_url.trim().is_empty() {
                (
                    "unconfigured".to_string(),
                    "未配置上位机局域网地址".to_string(),
                    String::new(),
                )
            } else {
                match self.peer_client.fetch_master_status(&master_url, &master_pw) {
                    Ok(ms) => {
                        if ms.follow_master {
                            (
                                "warning".to_string(),
                                "上位机本身也处于跟随模式，请勿循环跟随".to_string(),
                                ms.hostname,
                            )
                        } else {
                            let st = if ms.online {
                                "online".to_string()
                            } else {
                                ms.state.clone()
                            };
                            (st, ms.state_text, ms.hostname)
                        }
                    }
                    Err(e) => ("unreachable".to_string(), e, String::new()),
                }
            };
            if self.cancelled(tok) {
                return;
            }
            let prober = Prober::new(probe_urls, String::new(), Some(self.probe_agent.clone()));
            let (local_online, _) = prober.check();
            let changed = {
                let mut g = self.shared.lock().unwrap();
                if self.cancelled(tok) || g.cfg_gen != cycle_gen || !g.cfg.lan_follow_master {
                    return;
                }
                let c = g.state != EngineState::Following
                    || g.follow_master_state != m_state
                    || g.follow_master_text != m_text
                    || g.follow_local_online != Some(local_online);
                g.state = EngineState::Following;
                g.profile_silent = false;
                self.profile_silent_flag.store(false, Ordering::SeqCst);
                g.quiet_resume_unix = None;
                g.quiet_reason.clear();
                g.cooldown_until = None;
                g.last_attempts.clear();
                g.current_ip = local_ip;
                g.follow_master_state = m_state.clone();
                g.follow_master_text = m_text.clone();
                g.follow_master_host = m_host;
                g.follow_local_online = Some(local_online);
                g.last_check_unix = Some(now);
                c
            };
            if changed {
                self.log.info(format!(
                    "跟随上位机模式：上位机状态「{m_text}」，本机外网{}",
                    if local_online { "畅通" } else { "不可达" }
                ));
            }
            self.emit_status();
            return;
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
                        let now = self.now_unix();
                        let (changed, offline_hook) = {
                            let mut g = self.shared.lock().unwrap();
                            if g.cfg_gen != cycle_gen {
                                if attempt < 2 {
                                    continue;
                                }
                                return;
                            }
                            let hook = if g.state == EngineState::Online {
                                Some(build_hook_ctx_locked(
                                    &g,
                                    HookEvent::Offline,
                                    EngineState::Silent.key(),
                                    &reason,
                                    now,
                                ))
                            } else {
                                None
                            };
                            let c = g.state != EngineState::Silent
                                || g.active_profile_id != profile_id
                                || g.active_profile_name != profile_name
                                || !g.profile_silent
                                || g.profile_reason != reason;
                            g.active_profile_id = profile_id;
                            g.active_profile_name = profile_name;
                            g.profile_silent = true;
                            self.profile_silent_flag.store(true, Ordering::SeqCst);
                            g.profile_reason = reason.clone();
                            g.quiet_resume_unix = None;
                            g.quiet_reason.clear();
                            g.preferred_account.clear();
                            // Never keep the base portal / self-service address while silent.
                            g.effective_cfg = silent_effective_cfg(&base_cfg);
                            g.last_profile_key = None;
                            g.manual_account_override = false;
                            g.pending_preferred = false;
                            g.state = EngineState::Silent;
                            g.last_check_unix = Some(now);
                            if c {
                                g.current_name.clear();
                                g.current_full.clear();
                                g.current_ip.clear();
                                g.last_attempts.clear();
                                g.cooldown_until = None;
                            }
                            (c, hook)
                        };
                        if force {
                            self.log.warn(format!(
                                "当前处于静默情境（{reason}），已跳过强制登录以避免向非校园网发送凭据。"
                            ));
                        } else if changed {
                            self.log.info(format!("进入静默模式：{reason}"));
                        }
                        self.emit_status();
                        self.dispatch_hook(offline_hook);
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
                            self.profile_silent_flag.store(false, Ordering::SeqCst);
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
                            self.profile_silent_flag.store(false, Ordering::SeqCst);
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

        // Quiet hours guard (checked after Paused and Silent, before any network probe/login).
        let now = self.now_unix();
        if cfg.quiet_hours_enabled {
            if let Some(qa) =
                evaluate_quiet_windows(&cfg.quiet_windows, now, cfg.quiet_reconnect_delay_sec)
            {
                if !force {
                    let resume_hm = format_local_hm(qa.resume_unix);
                    let reason = format!(
                        "免打扰时段「{}」，将于 {} 自动恢复",
                        qa.window_label, resume_hm
                    );
                    let (changed, offline_hook) = {
                        let mut g = self.shared.lock().unwrap();
                        let hook = if g.state == EngineState::Online {
                            Some(build_hook_ctx_locked(
                                &g,
                                HookEvent::Offline,
                                EngineState::Quiet.key(),
                                &reason,
                                now,
                            ))
                        } else {
                            None
                        };
                        let c = g.state != EngineState::Quiet
                            || g.quiet_resume_unix != Some(qa.resume_unix)
                            || g.quiet_reason != reason;
                        g.state = EngineState::Quiet;
                        g.quiet_resume_unix = Some(qa.resume_unix);
                        g.quiet_reason = reason.clone();
                        g.last_check_unix = Some(now);
                        g.cooldown_until = None;
                        g.last_attempts.clear();
                        (c, hook)
                    };
                    if changed {
                        self.log.info(format!("进入免打扰模式：{reason}"));
                    }
                    self.emit_status();
                    self.dispatch_hook(offline_hook);
                    return;
                }
                self.log.info(format!(
                    "当前处于免打扰时段「{}」，已按手动触发要求临时执行一次检测/登录。",
                    qa.window_label
                ));
            }
        }
        {
            let mut g = self.shared.lock().unwrap();
            let was_quiet = g.state == EngineState::Quiet;
            if g.quiet_resume_unix.is_some() || !g.quiet_reason.is_empty() {
                g.quiet_resume_unix = None;
                g.quiet_reason.clear();
            }
            if was_quiet && !force {
                self.log.info("免打扰时段已结束，恢复自动检测。");
            }
        }

        let mut offline_reason: Option<String> = None;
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
                self.set_state_with_offline(EngineState::Failed, Some(&reason));
                return;
            }
            offline_reason = Some(reason);
        }

        self.login_cycle(&cfg, tok, offline_reason.as_deref());
    }

    fn login_cycle(&self, cfg: &Config, tok: &AtomicBool, offline_reason: Option<&str>) {
        if cfg.portal_host.is_empty() {
            self.set_not_on_campus(true);
            return;
        }
        let prev_online_on_force = {
            let g = self.shared.lock().unwrap();
            offline_reason.is_none() && g.state == EngineState::Online
        };
        self.set_state_with_offline(EngineState::Reconnecting, offline_reason);

        let (accts, load_err) = self.store.load();
        {
            self.shared.lock().unwrap().loaded_accounts = accts.len();
        }
        if let Some(err) = load_err {
            self.log.warn(format!("读取账号表：{err}"));
        }
        if accts.is_empty() {
            self.log.error("没有任何可用账号，无法登录。");
            let hook = if prev_online_on_force {
                let now = self.now_unix();
                let g = self.shared.lock().unwrap();
                Some(build_hook_ctx_locked(
                    &g,
                    HookEvent::Offline,
                    EngineState::Failed.key(),
                    "没有任何可用账号",
                    now,
                ))
            } else {
                None
            };
            self.set_state(EngineState::Failed);
            self.dispatch_hook(hook);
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

            let outcome = self.try_account(cfg, &prober, adapter.as_ref(), a, true, tok);
            if self.cancelled(tok) || self.is_paused() {
                return;
            }
            if outcome.ok {
                self.on_login_success(i, start_idx, a, &attempted, outcome.already_online);
                return;
            }
            let reason = outcome.reason;
            attempted.push(AttemptRecord {
                name: a.name.clone(),
                full: a.full.clone(),
                reason: reason.clone(),
            });

            let should_yellow = if i == 0 && total > 1 {
                let mut g = self.shared.lock().unwrap();
                if !g.primary_notified {
                    g.primary_notified = true;
                    !outcome.already_notified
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
            if outcome.portal_lost {
                self.log.warn("门户在重试期间失联，本轮止损（剩余账号不再尝试）。");
                let hook = if prev_online_on_force {
                    let now = self.now_unix();
                    let g = self.shared.lock().unwrap();
                    Some(build_hook_ctx_locked(
                        &g,
                        HookEvent::Offline,
                        EngineState::NotOnCampus.key(),
                        "校园网门户不可达",
                        now,
                    ))
                } else {
                    None
                };
                self.set_not_on_campus(false);
                self.dispatch_hook(hook);
                return;
            }
        }
        self.on_all_failed(attempted, prev_online_on_force);
    }

    fn switch_account_with_token(&self, index: usize, expected_full: Option<&str>, tok: &AtomicBool) {
        let base = self.config();
        if base.lan_follow_master {
            let msg = "当前处于跟随上位机模式，由上位机统一负责校园网认证，已跳过本机账号切换".to_string();
            self.log.warn(format!("切换账号已拒绝：{msg}。"));
            {
                let mut g = self.shared.lock().unwrap();
                g.last_attempts = vec![AttemptRecord {
                    name: String::new(),
                    full: String::new(),
                    reason: msg,
                }];
                g.last_check_unix = Some(self.now_unix());
            }
            self.emit_status();
            return;
        }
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
                self.profile_silent_flag.store(false, Ordering::SeqCst);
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
                    self.profile_silent_flag.store(false, Ordering::SeqCst);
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

        let (switch_delay, status_port, prev_ip, was_online_before_switch) = {
            let mut g = self.shared.lock().unwrap();
            let was_on = g.state == EngineState::Online;
            g.pause_requested = false;
            g.cooldown_until = None;
            g.quiet_resume_unix = None;
            g.quiet_reason.clear();
            g.last_check_unix = Some(self.now_unix());
            g.state = EngineState::Reconnecting;
            (
                g.switch_logout_delay,
                g.status_port,
                g.current_ip.clone(),
                was_on,
            )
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

        let outcome =
            self.try_account(&cfg, &prober, adapter.as_ref(), target, false, tok);
        if self.cancelled(tok) {
            if logged_out_old {
                let mut g = self.shared.lock().unwrap();
                g.current_name.clear();
                g.current_full.clear();
            }
            return;
        }
        let reason = outcome.reason;
        if outcome.ok {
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
            self.set_online_ex("手动切换账号成功", true);
            self.maybe_spawn_low_balance_check(target);
            return;
        }
        if outcome.portal_lost {
            self.log.warn(format!("手动切换账号『{}』期间门户失联。", target.name));
            let hook = if was_online_before_switch {
                let now = self.now_unix();
                let g = self.shared.lock().unwrap();
                Some(build_hook_ctx_locked(
                    &g,
                    HookEvent::Offline,
                    EngineState::NotOnCampus.key(),
                    "手动切换账号期间门户失联",
                    now,
                ))
            } else {
                None
            };
            self.set_not_on_campus(false);
            self.dispatch_hook(hook);
            return;
        }
        self.log.error(format!("手动切换账号『{}』失败：{reason}", target.name));
        let now = self.now_unix();
        let offline_hook = {
            let mut g = self.shared.lock().unwrap();
            let hook = if was_online_before_switch {
                Some(build_hook_ctx_locked(
                    &g,
                    HookEvent::Offline,
                    EngineState::Failed.key(),
                    &reason,
                    now,
                ))
            } else {
                None
            };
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
            g.last_check_unix = Some(now);
            hook
        };
        self.safe_notify(
            "red",
            "校园网 · 切换账号失败",
            &[
                format!("目标账号：{}", target.label()),
                format!("失败原因：{reason}"),
                format!("时间：{}", format_local_datetime(now)),
            ],
        );
        self.emit_status();
        self.dispatch_hook(offline_hook);
    }

    fn try_account(
        &self,
        cfg: &Config,
        prober: &Prober,
        adapter: &dyn Adapter,
        a: &Account,
        allow_already_online: bool,
        tok: &AtomicBool,
    ) -> TryAccountOutcome {
        let (retry_delay, switch_delay) = {
            let g = self.shared.lock().unwrap();
            (g.retry_delay, g.switch_logout_delay)
        };
        let mut reason = String::new();
        let mut kicked_once = false;
        let mut attempt = 1;

        while attempt <= cfg.login_retry_count {
            if self.cancelled(tok) || self.is_paused() {
                return TryAccountOutcome::fail("已手动下线".to_string(), false);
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
                        return TryAccountOutcome::fail(reason, true);
                    }
                    if attempt < cfg.login_retry_count && !self.sleep_interruptible(retry_delay, tok) {
                        return TryAccountOutcome::fail("已取消".to_string(), false);
                    }
                    attempt += 1;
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
                        return TryAccountOutcome::fail(reason, true);
                    }
                    if attempt < cfg.login_retry_count && !self.sleep_interruptible(retry_delay, tok) {
                        return TryAccountOutcome::fail("已取消".to_string(), false);
                    }
                    attempt += 1;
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
                    return TryAccountOutcome {
                        ok: true,
                        reason: String::new(),
                        portal_lost: false,
                        already_online: false,
                        already_notified: false,
                    };
                }
                if self.cancelled(tok) || self.is_paused() {
                    return TryAccountOutcome::fail("已手动下线".to_string(), false);
                }
                reason = format!("接口报成功，但 {} 秒内 AC 未放行", cfg.post_login_wait_sec);
                self.log.warn(format!("[{}] {reason}", a.name));
                if attempt < cfg.login_retry_count && !self.sleep_interruptible(retry_delay, tok) {
                    return TryAccountOutcome::fail("已取消".to_string(), false);
                }
                attempt += 1;
                continue;
            }

            self.log.warn(format!(
                "[{}] 登录失败：msg={} ret_code={}",
                a.name, res.msg, res.ret_code
            ));
            if is_device_limit_error(&res) {
                match cfg.device_limit_policy.as_str() {
                    POLICY_DEVICE_KICK_OLDEST => {
                        if !kicked_once {
                            kicked_once = true;
                            if self.try_kick_oldest_device(cfg, a, &ip, &mac) {
                                if !self.sleep_interruptible(switch_delay, tok) {
                                    return TryAccountOutcome::fail("已取消".to_string(), false);
                                }
                                // Retry immediately without consuming a retry slot (bounded by `kicked_once`).
                                continue;
                            }
                        } else {
                            self.log.warn(format!(
                                "[{}] 自动下线最早设备后仍提示在线设备已满，停止重试该账号。",
                                a.name
                            ));
                        }
                        let notified = self.notify_device_limit_once(a, &res.msg);
                        return TryAccountOutcome {
                            ok: false,
                            reason: res.msg,
                            portal_lost: false,
                            already_online: false,
                            already_notified: notified,
                        };
                    }
                    POLICY_DEVICE_SWITCH_ACCOUNT => {
                        self.log.warn(format!(
                            "[{}] 在线设备已满，按策略跳过当前账号切换备用账号",
                            a.name
                        ));
                        return TryAccountOutcome::fail(res.msg, false);
                    }
                    _ => {
                        let _ = POLICY_DEVICE_NOTIFY;
                        self.log.warn(format!(
                            "[{}] 在线设备已满（策略：仅提醒）：{}",
                            a.name, res.msg
                        ));
                        let notified = self.notify_device_limit_once(a, &res.msg);
                        return TryAccountOutcome {
                            ok: false,
                            reason: res.msg,
                            portal_lost: false,
                            already_online: false,
                            already_notified: notified,
                        };
                    }
                }
            }
            match classify(cfg, &res) {
                FailureKind::AlreadyOnline => {
                    if !allow_already_online {
                        self.log.warn("旧会话尚未完全退出（ret_code=2），重试注销并等待后重登...");
                        reason = "旧账号会话尚未完全下线，请稍后重试".to_string();
                        let _ = adapter.logout(&ip, &mac);
                        if attempt < cfg.login_retry_count
                            && !self.sleep_interruptible(retry_delay.max(switch_delay), tok)
                        {
                            return TryAccountOutcome::fail("已取消".to_string(), false);
                        }
                        attempt += 1;
                        continue;
                    }
                    let (online, _) = prober.check();
                    if online {
                        self.log.ok("服务端报本机地址已在线，且外网实测已通 —— 视为已登录。");
                        return TryAccountOutcome {
                            ok: true,
                            reason: String::new(),
                            portal_lost: false,
                            already_online: true,
                            already_notified: false,
                        };
                    }
                    self.log.warn("服务端报本机地址已在线，但外网实测仍不通。");
                    reason = "本机地址已在线但外网不通".to_string();
                    if attempt < cfg.login_retry_count && !self.sleep_interruptible(retry_delay, tok) {
                        return TryAccountOutcome::fail("已取消".to_string(), false);
                    }
                }
                FailureKind::Hard => {
                    self.log.warn(format!("  ↑ 命中硬拒绝（ret_code={}），不再重试该账号。", res.ret_code));
                    return TryAccountOutcome::fail(res.msg, false);
                }
                FailureKind::Soft => {
                    reason = res.msg;
                    if !tcp_reachable(&cfg.portal_host, cfg.portal_port, Duration::from_secs(3)) {
                        return TryAccountOutcome::fail(reason, true);
                    }
                    if attempt < cfg.login_retry_count && !self.sleep_interruptible(retry_delay, tok) {
                        return TryAccountOutcome::fail("已取消".to_string(), false);
                    }
                }
            }
            attempt += 1;
        }
        TryAccountOutcome::fail(
            if reason.is_empty() { "未知原因".to_string() } else { reason },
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
        self.set_online_ex("登录成功", false);
        self.maybe_spawn_low_balance_check(a);
    }

    fn try_kick_oldest_device(
        &self,
        cfg: &Config,
        a: &Account,
        local_ip: &str,
        local_mac: &str,
    ) -> bool {
        if cfg.self_service_url.trim().is_empty() {
            self.log.warn(format!(
                "[{}] 在线设备已满，但未配置自助服务地址，无法自动下线旧设备，回退为仅提醒。",
                a.name
            ));
            return false;
        }
        let Some(ss) = self.self_service.lock().unwrap().clone() else {
            self.log.warn(format!(
                "[{}] 在线设备已满，自助服务客户端未就绪，回退为仅提醒。",
                a.name
            ));
            return false;
        };
        ss.update_base_url(&cfg.self_service_url);
        let fetch = ss.fetch_account_info(a.bare_id(), &a.password, None);
        if fetch.needs_captcha {
            self.log.warn(format!(
                "[{}] 在线设备已满，自助服务需要验证码，无法自动下线旧设备，回退为仅提醒。",
                a.name
            ));
            return false;
        }
        let Some(info) = fetch.info.filter(|_| fetch.ok) else {
            self.log.warn(format!(
                "[{}] 在线设备已满，查询自助服务在线设备失败（{}），回退为仅提醒。",
                a.name, fetch.error_message
            ));
            return false;
        };
        let Some(victim) = pick_oldest_non_self_device(&info.online_devices, local_ip, local_mac)
        else {
            self.log.warn(format!(
                "[{}] 在线设备已满，但未找到可自动下线的其他在线设备，回退为仅提醒。",
                a.name
            ));
            return false;
        };
        let kick = ss.kick_device(&victim.session_id, Some(a.bare_id()));
        if !kick.ok {
            self.log.warn(format!(
                "[{}] 自动下线最早设备失败（session={}，{}），回退为仅提醒。",
                a.name, victim.session_id, kick.message
            ));
            return false;
        }
        let now_str = format_local_datetime(self.now_unix());
        self.log.ok(format!(
            "[{}] 在线设备已满，已自动下线最早设备（ip={} mac={} login={}），正在重新登录...",
            a.name, victim.ip, victim.mac, victim.login_time
        ));
        self.safe_notify(
            "blue",
            "校园网 · 已自动下线最早设备并重登",
            &[
                format!("账号：{}", a.label()),
                format!(
                    "已下线设备：{}（{}）",
                    if victim.ip.is_empty() { "未知 IP" } else { victim.ip.as_str() },
                    if victim.mac.is_empty() { "未知 MAC" } else { victim.mac.as_str() }
                ),
                format!("时间：{now_str}"),
            ],
        );
        true
    }

    fn notify_device_limit_once(&self, a: &Account, msg: &str) -> bool {
        let key = a.full.to_ascii_lowercase();
        let should_notify = {
            let mut g = self.shared.lock().unwrap();
            g.device_limit_notified.insert(key)
        };
        if should_notify {
            self.safe_notify(
                "yellow",
                "校园网 · 在线设备已满",
                &[
                    format!("账号：{}", a.label()),
                    format!("门户返回：{msg}"),
                    "可在自助服务页面手动下线其他设备，或调整设备数超限策略。".to_string(),
                    format!("时间：{}", format_local_datetime(self.now_unix())),
                ],
            );
        }
        should_notify
    }

    fn maybe_spawn_low_balance_check(&self, a: &Account) {
        let (cfg, silent) = {
            let g = self.shared.lock().unwrap();
            (g.effective_cfg.clone(), g.profile_silent)
        };
        let (enabled, _, cooldown_hours) = self.low_balance.live_config();
        if silent || !enabled || cfg.self_service_url.trim().is_empty() {
            return;
        }
        let Some(ss) = self.self_service.lock().unwrap().clone() else {
            return;
        };
        let bare_id = a.bare_id().to_string();
        if bare_id.is_empty() || a.password.is_empty() {
            return;
        }
        if !self
            .low_balance
            .claim_background_check(&bare_id, cooldown_hours)
        {
            return;
        }
        let tracker = self.low_balance.clone();
        let log = self.log.clone();
        let base_url = cfg.self_service_url.clone();
        let acct_name = a.name.clone();
        let password = a.password.clone();
        let _ = thread::Builder::new()
            .name("low-balance-check".to_string())
            .spawn(move || {
                ss.update_base_url(&base_url);
                let res = ss.fetch_account_info(&bare_id, &password, None);
                if tracker.is_stopped_or_silent() {
                    log.info(format!(
                        "低余额自动巡检结果已忽略（账号『{acct_name}』：守护已停止或当前处于静默网络）。"
                    ));
                    return;
                }
                let (live_enabled, live_threshold, live_cooldown_hours) = tracker.live_config();
                if !live_enabled {
                    return;
                }
                if res.needs_captcha {
                    log.info(format!(
                        "低余额自动巡检已跳过（账号『{acct_name}』自助服务需要验证码）。"
                    ));
                    return;
                }
                if !res.ok {
                    log.info(format!(
                        "低余额自动巡检未获取数据（账号『{acct_name}』）：{}",
                        res.error_message
                    ));
                    return;
                }
                if let Some(info) = res.info {
                    tracker.evaluate(
                        &acct_name,
                        &info,
                        live_enabled,
                        live_threshold,
                        live_cooldown_hours,
                    );
                }
            });
    }

    fn on_all_failed(&self, attempted: Vec<AttemptRecord>, prev_online_on_force: bool) {
        let now = self.now_unix();
        let (fail_count, mins, should_notify, offline_hook) = {
            let mut g = self.shared.lock().unwrap();
            let hook = if g.state == EngineState::Online || prev_online_on_force {
                let first_reason = attempted
                    .first()
                    .map(|r| r.reason.as_str())
                    .unwrap_or("所有账号登录失败");
                Some(build_hook_ctx_locked(
                    &g,
                    HookEvent::Offline,
                    EngineState::Failed.key(),
                    first_reason,
                    now,
                ))
            } else {
                None
            };
            g.fail_count = g.fail_count.saturating_add(1);
            let mins = (1u64 << (g.fail_count - 1).min(4)).min(10);
            g.cooldown_until = Some(Instant::now() + Duration::from_secs(mins * 60));
            g.last_attempts = attempted.clone();
            let sn = !g.failure_notified;
            g.failure_notified = true;
            g.state = EngineState::Failed;
            g.quiet_resume_unix = None;
            g.quiet_reason.clear();
            (g.fail_count, mins, sn, hook)
        };
        self.log.error(format!(
            "所有可用账号均未登录成功（第 {fail_count} 次全败，{mins} 分钟后重试）。"
        ));
        if should_notify {
            let mut lines = vec![format!("已尝试 {} 个账号：", attempted.len())];
            for t in &attempted {
                lines.push(format!("· {}（{}）—— {}", t.name, t.full, t.reason));
            }
            lines.push(format!("时间：{}", format_local_datetime(now)));
            self.safe_notify("red", "校园网 · 所有账号都登不上", &lines);
        }
        self.emit_status();
        self.dispatch_hook(offline_hook);
    }

    fn set_online(&self) {
        self.set_online_ex("网络已恢复", false);
    }

    fn set_online_ex(&self, reason: &str, force_hook: bool) {
        let now = self.now_unix();
        let (was_online, login_hook) = {
            let mut g = self.shared.lock().unwrap();
            let w = g.state == EngineState::Online;
            if g.pending_logout == 0 {
                g.pause_requested = false;
            }
            g.state = EngineState::Online;
            g.quiet_resume_unix = None;
            g.quiet_reason.clear();
            g.fail_count = 0;
            g.cooldown_until = None;
            g.failure_notified = false;
            g.primary_notified = false;
            g.device_limit_notified.clear();
            g.last_attempts.clear();
            let hook = if !w || force_hook {
                Some(build_hook_ctx_locked(
                    &g,
                    HookEvent::Login,
                    EngineState::Online.key(),
                    reason,
                    now,
                ))
            } else {
                None
            };
            (w, hook)
        };
        if !was_online {
            self.log.ok("网络已恢复。");
        }
        self.emit_status();
        self.dispatch_hook(login_hook);
    }

    fn set_not_on_campus(&self, host_empty: bool) {
        let now = self.now_unix();
        let (changed, offline_hook) = {
            let mut g = self.shared.lock().unwrap();
            let hook = if g.state == EngineState::Online {
                let reason = if host_empty {
                    "尚未配置门户地址"
                } else {
                    "校园网门户不可达"
                };
                Some(build_hook_ctx_locked(
                    &g,
                    HookEvent::Offline,
                    EngineState::NotOnCampus.key(),
                    reason,
                    now,
                ))
            } else {
                None
            };
            let c = g.state != EngineState::NotOnCampus;
            g.state = EngineState::NotOnCampus;
            g.quiet_resume_unix = None;
            g.quiet_reason.clear();
            if c {
                g.current_name.clear();
                g.current_full.clear();
            }
            (c, hook)
        };
        if changed {
            if host_empty {
                self.log.warn("尚未配置门户地址，暂不尝试登录。");
            } else {
                self.log.info("校园网门户不可达（Wi-Fi 未连接或不在校园网），暂不尝试登录。");
            }
        }
        self.emit_status();
        self.dispatch_hook(offline_hook);
    }

    fn set_state(&self, st: EngineState) {
        self.set_state_with_offline(st, None);
    }

    fn set_state_with_offline(&self, st: EngineState, offline_reason: Option<&str>) {
        let now = self.now_unix();
        let offline_hook = {
            let mut g = self.shared.lock().unwrap();
            let hook = if g.state == EngineState::Online && st != EngineState::Online {
                offline_reason.map(|r| build_hook_ctx_locked(&g, HookEvent::Offline, st.key(), r, now))
            } else {
                None
            };
            g.state = st;
            if st != EngineState::Quiet {
                g.quiet_resume_unix = None;
                g.quiet_reason.clear();
            }
            hook
        };
        self.emit_status();
        self.dispatch_hook(offline_hook);
    }

    fn dispatch_hook(&self, hook: Option<(String, i32, HookContext)>) {
        let Some((script, timeout, ctx)) = hook else {
            return;
        };
        if !self.is_stopped() {
            self.hooks.dispatch(&script, ctx, timeout, self.log.clone());
        }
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
    } else if g.state == EngineState::Following {
        if g.follow_master_state == "online" && g.follow_local_online == Some(true) {
            "跟随上位机 · 在线".to_string()
        } else if g.follow_master_state == "online" && g.follow_local_online == Some(false) {
            "跟随上位机 · 本机外网异常".to_string()
        } else if !g.follow_master_text.is_empty() {
            format!("跟随上位机 · {}", g.follow_master_text)
        } else {
            g.state.display_text().to_string()
        }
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
        quiet_active: g.state == EngineState::Quiet,
        quiet_resume_unix: if g.state == EngineState::Quiet {
            g.quiet_resume_unix
        } else {
            None
        },
        quiet_reason: if g.state == EngineState::Quiet {
            g.quiet_reason.clone()
        } else {
            String::new()
        },
        follow_master: g.cfg.lan_follow_master,
        follow_master_url: if g.cfg.lan_follow_master {
            g.cfg.lan_master_url.clone()
        } else {
            String::new()
        },
        follow_master_state: if g.cfg.lan_follow_master {
            g.follow_master_state.clone()
        } else {
            String::new()
        },
        follow_master_text: if g.cfg.lan_follow_master {
            g.follow_master_text.clone()
        } else {
            String::new()
        },
        follow_master_host: if g.cfg.lan_follow_master {
            g.follow_master_host.clone()
        } else {
            String::new()
        },
        follow_local_online: if g.cfg.lan_follow_master {
            g.follow_local_online
        } else {
            None
        },
    }
}

fn build_hook_ctx_locked(
    g: &Shared,
    event: HookEvent,
    state: &str,
    reason: &str,
    now_unix: i64,
) -> (String, i32, HookContext) {
    let script = match event {
        HookEvent::Login => g.cfg.hook_on_login.clone(),
        HookEvent::Offline => g.cfg.hook_on_offline.clone(),
    };
    let timeout = g.cfg.hook_timeout_sec;
    let ctx = HookContext {
        event,
        state: state.to_string(),
        account_name: g.current_name.clone(),
        ip: g.current_ip.clone(),
        portal: g.effective_cfg.portal_authority(),
        profile_name: g.active_profile_name.clone(),
        reason: reason.to_string(),
        timestamp: format_local_datetime(now_unix),
    };
    (script, timeout, ctx)
}

fn pick_oldest_non_self_device<'a>(
    devices: &'a [SelfServiceDevice],
    local_ip: &str,
    local_mac: &str,
) -> Option<&'a SelfServiceDevice> {
    let ip_trim = local_ip.trim();
    let mac_norm = normalize_mac(local_mac);
    devices
        .iter()
        .filter(|dev| {
            if dev.session_id.trim().is_empty() {
                return false;
            }
            if !ip_trim.is_empty() && !dev.ip.trim().is_empty() && dev.ip.trim() == ip_trim {
                return false;
            }
            if !mac_norm.is_empty()
                && !dev.mac.trim().is_empty()
                && normalize_mac(&dev.mac) == mac_norm
            {
                return false;
            }
            true
        })
        .max_by(|a, b| {
            a.use_time_seconds.cmp(&b.use_time_seconds).then_with(|| {
                match (
                    a.login_time.trim().is_empty(),
                    b.login_time.trim().is_empty(),
                ) {
                    (false, true) => std::cmp::Ordering::Greater,
                    (true, false) => std::cmp::Ordering::Less,
                    (true, true) => std::cmp::Ordering::Equal,
                    (false, false) => b.login_time.trim().cmp(a.login_time.trim()),
                }
            })
        })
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
