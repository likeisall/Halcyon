use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use halcyon_core::accounts::{default_carrier_options, AccountInput, AccountStore, PlaintextProtector};
use halcyon_core::config::{Config, ConfigPatch};
use halcyon_core::diag;
use halcyon_core::engine::{DiagResult, LoginEngine, Notifier};
#[cfg(windows)]
use halcyon_core::engine::EngineStatus;
use halcyon_core::hooks::{run_hook_sync, HookContext, HookEvent};
use halcyon_core::ipc::{
    EventBus, HttpRequest, HttpResponse, IpcClient, IpcInfo, IpcServer, RequestHandler, WebServer,
};
use halcyon_core::lan::{
    format_mac_colon, validate_lan_url, LanMonitor, LanNodeConfig, LanNodeConfigView,
    MasterStatusPayload, NodeTelemetryPayload, PeerHttpClient,
};
use halcyon_core::logging::Logger;
use halcyon_core::migrate;
use halcyon_core::netaddr::{NetAddrResolver, NetInfoProvider};
use halcyon_core::portal::discovery::{self, DiscoveryOptions, DiscoveryResult};
use halcyon_core::portal::{create_adapter, default_portal_agent, PortalSessionInfo};
use halcyon_core::presets;
use halcyon_core::selfservice::{SelfServiceClient, SelfServiceFetchResult};
use halcyon_core::traffic::TrafficMonitor;
use halcyon_core::update::{self, UpdateCheckResult};
use halcyon_core::util::{atomic_write, format_local_datetime, now_unix_secs};
use halcyon_core::webauth::{
    build_clear_session_cookie, build_session_cookie, hash_password, validate_password_policy,
    validate_web_listen_addr, WebAuthManager,
};
use halcyon_core::VERSION;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::assets::{APP_CSS, APP_ICO, APP_JS, INDEX_HTML};
use crate::platform::{self, NotifyHandle};

#[cfg(windows)]
use crate::tray::{self, TrayCallbacks, TrayUpdate};

const TRAFFIC_HISTORY_CAP: usize = 48;
const CHKSTATUS_MIN_INTERVAL: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
pub struct DaemonOptions {
    pub data_dir: PathBuf,
    pub exe_path: PathBuf,
    pub is_service: bool,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub headless: bool,
    pub open_ui_on_start: bool,
    pub allow_multi: bool,
    pub console_log: bool,
    pub web_listen_override: Option<String>,
}

pub fn resolve_data_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Some(env_dir) = std::env::var_os("HALCYON_DATA_DIR")
        .or_else(|| std::env::var_os("CAMPUSNET_DATA_DIR"))
    {
        let p = PathBuf::from(env_dir);
        if !p.as_os_str().is_empty() {
            return p;
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            return resolve_data_dir_from_exe_dir(parent);
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub fn resolve_data_dir_from_exe_dir(parent: &Path) -> PathBuf {
    // Scoop installation (`persist: "data"`) creates a directory junction at `<app>/data`.
    if parent.join("manifest.json").is_file()
        && parent.join("data").is_dir()
        && !parent.join("config.json").is_file()
        && !parent.join("accounts.txt").is_file()
    {
        return parent.join("data");
    }
    #[cfg(windows)]
    if is_under_program_files(parent) {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
            let p = PathBuf::from(local_app_data).join("Halcyon");
            if !p.as_os_str().is_empty() {
                return p;
            }
        }
    }
    #[cfg(unix)]
    if is_unix_system_bin_dir(parent) {
        let xdg = std::env::var_os("XDG_CONFIG_HOME");
        let home = std::env::var_os("HOME");
        return resolve_unix_data_dir_fallback(
            is_unix_root(),
            xdg.as_deref(),
            home.as_deref(),
        );
    }
    parent.to_path_buf()
}

#[cfg_attr(not(unix), allow(dead_code))]
fn is_unix_system_bin_dir(dir: &Path) -> bool {
    ["/usr/bin", "/usr/local/bin", "/bin", "/sbin", "/usr/sbin"]
        .iter()
        .any(|p| dir == Path::new(p))
}

#[cfg(unix)]
fn is_unix_root() -> bool {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(euid) = line
                .strip_prefix("Uid:")
                .and_then(|rest| rest.split_whitespace().nth(1))
            {
                return euid == "0";
            }
        }
    }
    std::env::var_os("USER").is_some_and(|u| u == "root")
}

#[cfg_attr(not(unix), allow(dead_code))]
fn resolve_unix_data_dir_fallback(
    is_root: bool,
    xdg_config_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> PathBuf {
    if is_root {
        return PathBuf::from("/etc/halcyon");
    }
    if let Some(xdg) = xdg_config_home {
        let p = PathBuf::from(xdg);
        if !p.as_os_str().is_empty() {
            return p.join("halcyon");
        }
    }
    if let Some(h) = home {
        let p = PathBuf::from(h);
        if !p.as_os_str().is_empty() && p != Path::new("/root") {
            return p.join(".config").join("halcyon");
        }
    }
    PathBuf::from("/etc/halcyon")
}

#[cfg(windows)]
fn is_under_program_files(dir: &Path) -> bool {
    let dir_low = dir.to_string_lossy().to_ascii_lowercase();
    for var in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
        if let Some(pf) = std::env::var_os(var) {
            let pf_low = PathBuf::from(pf)
                .to_string_lossy()
                .trim_end_matches(['\\', '/'])
                .to_ascii_lowercase();
            if !pf_low.is_empty()
                && (dir_low == pf_low
                    || dir_low.starts_with(&format!("{pf_low}\\"))
                    || dir_low.starts_with(&format!("{pf_low}/")))
            {
                return true;
            }
        }
    }
    false
}

pub fn current_exe_path() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("Halcyon.exe"))
}

fn env_status_port() -> u16 {
    std::env::var("HALCYON_STATUS_PORT")
        .or_else(|_| std::env::var("CAMPUSNET_STATUS_PORT"))
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(80)
}

pub fn make_account_store(data_dir: &Path, is_service: bool) -> Arc<AccountStore> {
    if is_service {
        #[cfg(windows)]
        let file = crate::platform::service::SERVICE_ACCOUNTS_FILE;
        #[cfg(not(windows))]
        let file = "accounts.txt";
        Arc::new(AccountStore::new(
            data_dir.join(file),
            platform::service_password_protector(),
            platform::service_file_restrictor(),
        ))
    } else {
        Arc::new(AccountStore::new(
            data_dir.join("accounts.txt"),
            platform::user_password_protector(),
            platform::user_file_restrictor(),
        ))
    }
}

struct ShutdownGate {
    flag: Mutex<bool>,
    cv: Condvar,
}

impl ShutdownGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            flag: Mutex::new(false),
            cv: Condvar::new(),
        })
    }

    fn trigger(&self) {
        let mut g = self.flag.lock().unwrap();
        *g = true;
        self.cv.notify_all();
    }

    fn wait(&self) {
        let mut g = self.flag.lock().unwrap();
        while !*g {
            g = self.cv.wait(g).unwrap();
        }
    }
}

#[derive(Default)]
#[cfg_attr(not(windows), allow(dead_code))]
struct ChildSlots {
    panel_pid: Option<u32>,
    panel_closed_at: Option<Instant>,
    ui_pid: Option<u32>,
}

pub struct UiChildManager {
    exe_path: PathBuf,
    data_dir: PathBuf,
    theme: Mutex<String>,
    slots: Arc<Mutex<ChildSlots>>,
}

impl UiChildManager {
    pub fn new(exe_path: PathBuf, data_dir: PathBuf, initial_theme: String) -> Arc<Self> {
        Arc::new(Self {
            exe_path,
            data_dir,
            theme: Mutex::new(initial_theme),
            slots: Arc::new(Mutex::new(ChildSlots::default())),
        })
    }

    pub fn set_theme(&self, theme: &str) {
        *self.theme.lock().unwrap() = theme.to_string();
    }

    #[cfg(windows)]
    pub fn toggle_panel(&self, ax: i32, ay: i32) {
        let mut g = self.slots.lock().unwrap();
        if let Some(pid) = g.panel_pid.take() {
            g.panel_closed_at = Some(Instant::now());
            drop(g);
            terminate_pid(pid);
            return;
        }
        if g.panel_closed_at
            .is_some_and(|t| t.elapsed() < Duration::from_millis(240))
        {
            return;
        }
        let theme = self.theme.lock().unwrap().clone();
        let mut cmd = std::process::Command::new(&self.exe_path);
        cmd.arg("panel")
            .arg("--data-dir")
            .arg(&self.data_dir)
            .arg("--anchor")
            .arg(format!("{ax},{ay}"))
            .arg("--theme")
            .arg(&theme)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        if let Ok(mut child) = cmd.spawn() {
            let pid = child.id();
            g.panel_pid = Some(pid);
            drop(g);
            let slots = self.slots.clone();
            let _ = thread::Builder::new()
                .name("panel-wait".into())
                .spawn(move || {
                    let _ = child.wait();
                    let mut sg = slots.lock().unwrap();
                    if sg.panel_pid == Some(pid) {
                        sg.panel_pid = None;
                        sg.panel_closed_at = Some(Instant::now());
                    }
                });
        }
    }

    #[cfg(windows)]
    pub fn close_panel(&self) {
        let pid = {
            let mut g = self.slots.lock().unwrap();
            let p = g.panel_pid.take();
            if p.is_some() {
                g.panel_closed_at = Some(Instant::now());
            }
            p
        };
        if let Some(pid) = pid {
            terminate_pid(pid);
        }
    }

    #[cfg(windows)]
    pub fn open_ui(&self) {
        self.close_panel();
        let mut g = self.slots.lock().unwrap();
        if let Some(_pid) = g.ui_pid {
            drop(g);
            if focus_window_by_title("Halcyon") {
                return;
            }
            g = self.slots.lock().unwrap();
        }
        let theme = self.theme.lock().unwrap().clone();
        let mut cmd = std::process::Command::new(&self.exe_path);
        cmd.arg("ui")
            .arg("--data-dir")
            .arg(&self.data_dir)
            .arg("--theme")
            .arg(&theme)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        if let Ok(mut child) = cmd.spawn() {
            let pid = child.id();
            g.ui_pid = Some(pid);
            drop(g);
            let slots = self.slots.clone();
            let _ = thread::Builder::new()
                .name("ui-wait".into())
                .spawn(move || {
                    let _ = child.wait();
                    let mut sg = slots.lock().unwrap();
                    if sg.ui_pid == Some(pid) {
                        sg.ui_pid = None;
                    }
                });
        }
    }

    #[cfg(not(windows))]
    pub fn open_ui(&self) {}

    pub fn close_all(&self) {
        #[cfg(windows)]
        {
            let (p, u) = {
                let mut g = self.slots.lock().unwrap();
                (g.panel_pid.take(), g.ui_pid.take())
            };
            if let Some(pid) = p {
                terminate_pid(pid);
            }
            if let Some(pid) = u {
                terminate_pid(pid);
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (&self.exe_path, &self.data_dir, &self.slots);
        }
    }
}

#[cfg(windows)]
fn terminate_pid(pid: u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if !h.is_null() {
            let _ = TerminateProcess(h, 0);
            CloseHandle(h);
        }
    }
}

#[cfg(windows)]
pub fn focus_window_by_title(title: &str) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE,
    };
    let w = crate::platform::security::to_wide(title);
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), w.as_ptr());
        if hwnd.is_null() {
            return false;
        }
        ShowWindow(hwnd, SW_RESTORE);
        SetForegroundWindow(hwnd);
        true
    }
}

struct ServiceBusNotifier {
    bus: Arc<EventBus>,
    enabled: AtomicBool,
}

impl ServiceBusNotifier {
    fn new(bus: Arc<EventBus>, enabled: bool) -> Self {
        Self {
            bus,
            enabled: AtomicBool::new(enabled),
        }
    }

    fn set_enabled(&self, on: bool) {
        self.enabled.store(on, Ordering::Relaxed);
    }

    fn publish_now(&self, accent: &str, title: &str, lines: &[String]) {
        self.bus.publish_json(
            "notify",
            &json!({
                "accent": accent,
                "title": title,
                "lines": lines,
            }),
        );
    }
}

impl Notifier for ServiceBusNotifier {
    fn notify(&self, accent: &str, title: &str, lines: &[String]) {
        if !self.enabled.load(Ordering::Relaxed) {
            return;
        }
        self.publish_now(accent, title, lines);
    }
}

enum DaemonNotifier {
    Local(NotifyHandle),
    ServiceBus(Arc<ServiceBusNotifier>),
}

impl DaemonNotifier {
    fn as_notifier(&self) -> Arc<dyn Notifier> {
        match self {
            Self::Local(h) => h.as_notifier(),
            Self::ServiceBus(s) => s.clone(),
        }
    }

    fn set_enabled(&self, on: bool) {
        match self {
            Self::Local(h) => h.set_enabled(on),
            Self::ServiceBus(s) => s.set_enabled(on),
        }
    }

    fn send_test(&self, bus: &EventBus, accent: &str, title: &str, body: &str) -> Result<bool, String> {
        match self {
            Self::Local(h) => h.send_test(accent, title, body).map(|()| false),
            Self::ServiceBus(s) => {
                if bus.subscriber_count() == 0 {
                    return Err(
                        "系统服务运行在 Session 0，无法直接弹窗；请保持桌面托盘前端运行后重试"
                            .to_string(),
                    );
                }
                s.publish_now(accent, title, &[body.to_string()]);
                Ok(true)
            }
        }
    }
}

/// Reads and decrypts legacy `from_dir/accounts.txt` in the current logged-in user session
/// (read-only; never mutates `from_dir` and never writes plaintext to disk) so that
/// `HalcyonService` (LocalSystem) can re-encrypt them into `service-accounts.txt`.
pub fn prepare_user_migrate_accounts(
    from_dir: &Path,
) -> (Option<Vec<AccountInput>>, Option<String>) {
    let acc_path = from_dir.join("accounts.txt");
    if !acc_path.is_file() {
        return (None, None);
    }
    let carriers = {
        let cfg_path = from_dir.join("config.json");
        if cfg_path.is_file() {
            let (cfg, _) = Config::load_read_only(&cfg_path);
            cfg.carriers
        } else {
            Config::default().carriers
        }
    };
    let store = AccountStore::new(acc_path, platform::user_password_protector(), None);
    store.set_carriers(carriers);
    let (list, warn) = store.load_read_only();
    let inputs: Vec<AccountInput> = list
        .into_iter()
        .map(|a| AccountInput {
            id: a.id,
            carrier: a.carrier,
            password: a.password,
            name: a.name,
            keep_password: false,
            prev_id: String::new(),
        })
        .collect();
    (Some(inputs), warn)
}

fn migrate_for_service(
    from_dir: &Path,
    data_dir: &Path,
    store: &AccountStore,
    decrypted_accounts: Option<&[AccountInput]>,
    accounts_warning: Option<&str>,
) -> migrate::MigrateResult {
    let mut res = migrate::MigrateResult {
        ok: false,
        imported_config: false,
        imported_accounts: false,
        backup_dir: String::new(),
        notes: Vec::new(),
        error: String::new(),
    };
    if !from_dir.is_dir() {
        res.error = format!("源目录不存在：{}", from_dir.display());
        return res;
    }
    let same_dir = match (fs::canonicalize(from_dir), fs::canonicalize(data_dir)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if same_dir && decrypted_accounts.is_none() {
        res.error = "源目录与当前数据目录相同，无需导入。".to_string();
        return res;
    }

    let src_cfg = from_dir.join("config.json");
    let src_acc = from_dir.join("accounts.txt");
    if !src_cfg.is_file() && !src_acc.is_file() && decrypted_accounts.is_none() {
        res.error = "源目录中未找到 config.json 或 accounts.txt。".to_string();
        return res;
    }

    let dst_cfg = data_dir.join("config.json");
    let dst_acc = data_dir.join("accounts.txt");
    #[cfg(windows)]
    let dst_svc_acc = data_dir.join(crate::platform::service::SERVICE_ACCOUNTS_FILE);
    #[cfg(not(windows))]
    let dst_svc_acc = data_dir.join("accounts.txt");

    let stamp = format_local_datetime(now_unix_secs())
        .replace(['-', ':'], "")
        .replace(' ', "_");
    let bak_dir = data_dir.join(format!("backup-before-migrate-{stamp}"));
    if dst_cfg.is_file() || dst_acc.is_file() || dst_svc_acc.is_file() {
        if let Err(e) = fs::create_dir_all(&bak_dir) {
            res.error = format!("创建备份目录失败：{e}");
            return res;
        }
        for (src, name) in [
            (&dst_cfg, "config.json"),
            (&dst_acc, "accounts.txt"),
            (&dst_svc_acc, "service-accounts.txt"),
        ] {
            if src.is_file() {
                if let Err(e) = fs::copy(src, bak_dir.join(name)) {
                    res.error = format!("备份现有 {name} 失败：{e}");
                    return res;
                }
            }
        }
        res.backup_dir = bak_dir.display().to_string();
        res.notes.push(format!("已备份现有配置至：{}", res.backup_dir));
    }

    let mut carriers = Config::default().carriers;
    if !same_dir && src_cfg.is_file() {
        let (mut loaded, err) = Config::load_read_only(&src_cfg);
        if let Some(e) = err {
            res.notes.push(format!("警告：旧 config.json 解析异常（{e}），已按默认值跳过"));
        } else {
            carriers = loaded.carriers.clone();
            let stripped_hooks =
                !loaded.hook_on_login.is_empty() || !loaded.hook_on_offline.is_empty();
            loaded.hook_on_login.clear();
            loaded.hook_on_offline.clear();
            if let Err(e) = loaded.save(&dst_cfg) {
                res.error = format!("写入新 config.json 失败：{e}");
                return res;
            }
            res.imported_config = true;
            res.notes.push("已成功导入并规范化 config.json。".to_string());
            if stripped_hooks {
                res.notes
                    .push("已按系统服务安全策略清空旧配置中的本地脚本 Hook 路径。".to_string());
            }
        }
    } else if dst_cfg.is_file() {
        let (loaded, _) = Config::load_read_only(&dst_cfg);
        carriers = loaded.carriers;
    }
    store.set_carriers(carriers.clone());

    if let Some(list) = decrypted_accounts {
        if !list.is_empty() {
            if let Err(e) = store.save_inputs(list) {
                res.error = format!("写入系统服务账号表失败：{e}");
                return res;
            }
            res.imported_accounts = true;
            res.notes.push(format!(
                "已将 {} 个旧版账号重加密导入系统服务（service-accounts.txt）。",
                list.len()
            ));
            if !same_dir && src_acc.is_file() {
                if let Ok(bytes) = fs::read(&src_acc) {
                    let restrict_opt = platform::ipc_file_restrictor(data_dir, true);
                    if let Some(ref r) = restrict_opt {
                        let cb = |p: &Path| r(p);
                        let _ = atomic_write(&dst_acc, &bytes, Some(&cb));
                    } else {
                        let _ = atomic_write(&dst_acc, &bytes, None);
                    }
                }
            }
        } else if let Some(w) = accounts_warning.filter(|s| !s.trim().is_empty()) {
            res.error = format!("未能从旧版 accounts.txt 解密出可用账号：{w}");
            return res;
        } else {
            res.notes.push("旧版 accounts.txt 中未包含有效账号行。".to_string());
        }
    } else if src_acc.is_file() {
        let raw_txt = fs::read_to_string(&src_acc).unwrap_or_default();
        if raw_txt.contains("dpapi:") {
            res.error = "旧版 accounts.txt 使用了当前用户 DPAPI 加密，系统服务无法直接解密；请通过客户端窗口或命令行执行导入。".to_string();
            return res;
        }
        let plain_store = AccountStore::new(src_acc.clone(), Arc::new(PlaintextProtector), None);
        plain_store.set_carriers(carriers);
        let (list, _) = plain_store.load_read_only();
        if !list.is_empty() {
            let inputs: Vec<AccountInput> = list
                .into_iter()
                .map(|a| AccountInput {
                    id: a.id,
                    carrier: a.carrier,
                    password: a.password,
                    name: a.name,
                    keep_password: false,
                    prev_id: String::new(),
                })
                .collect();
            if let Err(e) = store.save_inputs(&inputs) {
                res.error = format!("写入系统服务账号表失败：{e}");
                return res;
            }
            res.imported_accounts = true;
            res.notes.push(format!("已将 {} 个明文账号加密导入系统服务。", inputs.len()));
        }
    }

    res.ok = res.imported_config || res.imported_accounts;
    if !res.ok && res.error.is_empty() {
        res.error = "未能导入任何有效文件。".to_string();
    }
    res
}

struct AppState {
    data_dir: PathBuf,
    exe_path: PathBuf,
    cfg_path: PathBuf,
    mode: &'static str, // "user" | "service"
    status_port: u16,
    log: Arc<Logger>,
    notifier: DaemonNotifier,
    store: Arc<AccountStore>,
    net_info: Arc<dyn NetInfoProvider>,
    engine: Arc<LoginEngine>,
    self_service: Arc<SelfServiceClient>,
    traffic: Arc<TrafficMonitor>,
    lan: Arc<LanMonitor>,
    started_at: Instant,
    bus: Arc<EventBus>,
    web_auth: Arc<WebAuthManager>,
    web_server: Mutex<Option<WebServer>>,
    web_listen_active: Mutex<Option<String>>,
    ui_mgr: Arc<UiChildManager>,
    shutdown: Arc<ShutdownGate>,

    #[cfg(windows)]
    tray_tx: Mutex<Option<std::sync::mpsc::SyncSender<TrayUpdate>>>,

    last_session: Mutex<Option<PortalSessionInfo>>,
    last_session_at: Mutex<Option<Instant>>,
    session_syncing: AtomicBool,
    last_self_service: Mutex<Option<SelfServiceFetchResult>>,
    last_self_service_label: Mutex<Option<String>>,
    last_discovery: Mutex<Option<DiscoveryResult>>,
    last_diag: Mutex<Option<DiagResult>>,
    last_update: Mutex<Option<(UpdateCheckResult, Instant)>>,
    update_installing: AtomicBool,
    cfg_lock: Mutex<()>,
}

impl AppState {
    fn trigger_chkstatus_sync(self: &Arc<Self>, force: bool) {
        if !force {
            let recent = self
                .last_session_at
                .lock()
                .unwrap()
                .is_some_and(|t| t.elapsed() < CHKSTATUS_MIN_INTERVAL);
            if recent {
                return;
            }
        }
        if self
            .session_syncing
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let me = self.clone();
        let _ = thread::Builder::new()
            .name("chkstatus-sync".into())
            .spawn(move || {
                let cfg = me.engine.effective_config();
                if !cfg.portal_host.is_empty() && me.engine.status().state == "online" {
                    let adapter = create_adapter(
                        &cfg,
                        Some(default_portal_agent(cfg.insecure_tls)),
                        me.status_port,
                    );
                    let sess = adapter.session_status();
                    *me.last_session_at.lock().unwrap() = Some(Instant::now());
                    if let Some(ref s) = sess {
                        if s.online {
                            me.engine.apply_session_hint(&s.uid, &s.ipv4);
                        }
                    }
                    *me.last_session.lock().unwrap() = sess.clone();
                    me.bus.publish_json("session", &sess);
                }
                me.session_syncing.store(false, Ordering::SeqCst);
            });
    }

    fn reload_from_disk(&self) {
        let _cfg_guard = self.cfg_lock.lock().unwrap();
        let (cfg, err) = Config::load_read_only(&self.cfg_path);
        if let Some(e) = err {
            self.log.warn(format!("重载配置异常：{e}"));
        }
        self.notifier.set_enabled(cfg.notify_enabled);
        self.ui_mgr.set_theme(&cfg.ui_theme);
        self.web_auth.set_session_ttl_hours(cfg.web_session_ttl_hours);
        self.engine.reload(cfg.clone());
        let eff = self.engine.effective_config();
        self.self_service.update_base_url(&eff.self_service_url);
        self.engine.refresh_accounts();
        // Unconditional: clearing the last profile / only_matched flag must also leave Silent at once.
        self.engine.trigger_profile_reeval();
        self.bus.publish_json("config", &cfg.sanitized_for_api());
        let (views, warn) = self.store.load_views();
        self.bus.publish_json(
            "accounts",
            &json!({
                "accounts": views,
                "warning": warn,
                "carrier_options": default_carrier_options(&eff.carriers),
            }),
        );
    }

    fn request_shutdown(&self) {
        self.ui_mgr.close_all();
        #[cfg(windows)]
        if let Some(ref tx) = *self.tray_tx.lock().unwrap() {
            let _ = tx.try_send(TrayUpdate::Quit);
        }
        self.engine.stop();
        self.shutdown.trigger();
    }
}

/// Rejects requests that would send credentials/requests to the portal while the machine is on a
/// network configured as silent (re-evaluated live so a stale status flag cannot leak anything).
fn silent_guard(s: &AppState) -> Option<HttpResponse> {
    if s.engine.status().profile_silent || s.engine.silent_now().is_some() {
        return Some(HttpResponse::err_json(
            400,
            "当前网络处于非校园网静默状态，已跳过请求",
        ));
    }
    None
}

fn build_update_check_response(s: &AppState, res: &UpdateCheckResult, is_remote_web: bool) -> Value {
    let kind = platform::detect_install_kind(&s.exe_path);
    let has_verified_setup = res.setup_asset.is_some() && !res.checksums_url.is_empty();
    let can_install = !is_remote_web
        && cfg!(windows)
        && s.mode != "service"
        && kind != platform::InstallKind::Scoop
        && res.ok
        && res.has_update
        && has_verified_setup;
    let install_hint = if !res.ok || !res.has_update {
        String::new()
    } else if is_remote_web {
        "远程 Web 面板不支持拉起安装器升级，请在本机操作".to_string()
    } else if s.mode == "service" {
        "Windows 系统服务模式禁止自动执行安装程序，请点击「前往下载 ↗」或使用 CLI `Halcyon update --download` 校验下载后手动运行安装器".to_string()
    } else if kind == platform::InstallKind::Scoop {
        "当前通过 Scoop 安装，请在终端执行 scoop update halcyon 更新".to_string()
    } else if !cfg!(windows) {
        "Linux 版本请前往 Releases 或执行 halcyon update --download 下载校验归档包".to_string()
    } else if !has_verified_setup {
        "该版本缺少安装程序或 SHA256SUMS.txt，请前往 Releases 页面手动核对下载".to_string()
    } else if kind == platform::InstallKind::Inno {
        "将核对 SHA256SUMS.txt 后启动安装器原地覆盖升级（保留配置与账号）".to_string()
    } else {
        "当前为便携版：点击可核对 SHA256 后运行安装器，或前往 Releases 手动替换便携包".to_string()
    };
    let mut val = serde_json::to_value(res).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("install_kind".into(), json!(kind.as_str()));
        obj.insert("can_install".into(), json!(can_install));
        obj.insert("install_hint".into(), json!(install_hint));
    }
    val
}

struct ApiHandler {
    state: Arc<AppState>,
}

impl RequestHandler for ApiHandler {
    fn handle(&self, req: &HttpRequest) -> HttpResponse {
        let s = &self.state;
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/") => HttpResponse::bytes(200, "text/html; charset=utf-8", INDEX_HTML.as_bytes().to_vec()),
            ("GET", "/app.css") => HttpResponse::bytes(200, "text/css; charset=utf-8", APP_CSS.as_bytes().to_vec()),
            ("GET", "/app.js") => HttpResponse::bytes(200, "application/javascript; charset=utf-8", APP_JS.as_bytes().to_vec()),
            ("GET", "/favicon.ico") => HttpResponse::bytes(200, "image/x-icon", APP_ICO.to_vec()),

            ("GET", "/api/bootstrap") => {
                let status = s.engine.status();
                if status.state == "online" {
                    s.trigger_chkstatus_sync(false);
                }
                let cfg = s.engine.config();
                let eff = s.engine.effective_config();
                let network = s.engine.network_snapshot();
                let (accounts, accounts_warning) = s.store.load_views();
                let session = s.last_session.lock().unwrap().clone();
                let self_service = s.last_self_service.lock().unwrap().clone();
                let last_update = s
                    .last_update
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|(u, _)| build_update_check_response(s, u, req.is_remote_web));
                let autostart = platform::autostart_is_installed(&s.exe_path);
                let service = platform::query_service_status();
                let legacy_dirs = if req.is_remote_web {
                    Vec::new()
                } else {
                    platform::detect_legacy_dirs(&s.data_dir)
                };
                let active_listen = s.web_listen_active.lock().unwrap().clone();
                let web_listen = active_listen.unwrap_or_else(|| cfg.web_listen.clone());
                let lan_nodes_views: Vec<LanNodeConfigView> =
                    cfg.lan_nodes.iter().map(LanNodeConfigView::from).collect();
                let lan_follow_master_password_set = !cfg.lan_master_password.is_empty();
                let logs = s.log.tail(150);
                HttpResponse::ok_json(&json!({
                    "version": VERSION,
                    "mode": s.mode,
                    "install_kind": platform::detect_install_kind(&s.exe_path).as_str(),
                    "os": std::env::consts::OS,
                    "arch": std::env::consts::ARCH,
                    "is_windows": cfg!(windows),
                    "hostname": s.lan.local_hostname(),
                    "data_dir": s.data_dir.display().to_string(),
                    "status": status,
                    "session": session,
                    "config": cfg.sanitized_for_api(),
                    "network": network,
                    "accounts": accounts,
                    "accounts_warning": accounts_warning,
                    "carrier_options": default_carrier_options(&eff.carriers),
                    "presets_count": presets::all().len(),
                    "presets_meta": presets::load_report(),
                    "autostart": autostart,
                    "service": service,
                    "self_service": self_service,
                    "hooks_allowed": s.mode != "service" && !req.is_remote_web,
                    "web_panel": req.is_remote_web,
                    "web_listen": web_listen,
                    "web_password_set": s.web_auth.has_password(),
                    "web_active_sessions": s.web_auth.active_session_count(),
                    "lan_nodes": lan_nodes_views,
                    "lan_follow_master_password_set": lan_follow_master_password_set,
                    "low_balance_alert": s.engine.low_balance_alert(),
                    "legacy_dirs": legacy_dirs,
                    "logs": logs,
                    "last_update": last_update,
                }))
            }

            ("GET", "/api/web") => {
                let cfg = s.engine.config();
                let active_listen = s.web_listen_active.lock().unwrap().clone();
                HttpResponse::ok_json(&json!({
                    "ok": true,
                    "web_listen": cfg.web_listen,
                    "active_listen": active_listen,
                    "web_password_set": s.web_auth.has_password(),
                    "web_session_ttl_hours": cfg.web_session_ttl_hours,
                    "active_sessions": s.web_auth.active_session_count(),
                }))
            }

            ("POST", "/api/web/toggle") => {
                if req.is_remote_web {
                    return HttpResponse::err_json(
                        403,
                        "远程 Web 面板禁止启停局域网协作服务，请在本机操作",
                    );
                }
                #[derive(Deserialize, Default)]
                struct Body {
                    #[serde(default)]
                    enabled: bool,
                    #[serde(default)]
                    listen: String,
                    #[serde(default)]
                    password: String,
                }
                let b: Body = match req.body_json() {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(400, &e),
                };
                let _cfg_guard = s.cfg_lock.lock().unwrap();
                let mut cfg = s.engine.config();
                if !b.enabled {
                    cfg.web_listen.clear();
                    if let Err(e) = cfg.save(&s.cfg_path) {
                        return HttpResponse::err_json(500, &format!("保存配置失败：{e}"));
                    }
                    let old_ws = s.web_server.lock().unwrap().take();
                    if let Some(ws) = old_ws {
                        ws.stop();
                    }
                    *s.web_listen_active.lock().unwrap() = None;
                    s.engine.reload(cfg.clone());
                    s.bus.publish_json("config", &cfg.sanitized_for_api());
                    return HttpResponse::ok_json(&json!({
                        "ok": true,
                        "web_listen": "",
                        "active_listen": Value::Null,
                        "web_password_set": s.web_auth.has_password(),
                    }));
                }

                let target_listen = if b.listen.trim().is_empty() {
                    if cfg.web_listen.trim().is_empty() {
                        "0.0.0.0:17921".to_string()
                    } else {
                        cfg.web_listen.trim().to_string()
                    }
                } else {
                    b.listen.trim().to_string()
                };
                let bind_addr = match validate_web_listen_addr(&target_listen) {
                    Ok(Some(a)) => a,
                    Ok(None) => return HttpResponse::err_json(400, "监听地址不能为空"),
                    Err(e) => return HttpResponse::err_json(400, &e),
                };

                let prev_hash = cfg.web_password_hash.clone();
                let had_password = s.web_auth.has_password();
                let new_hash_opt = if !b.password.is_empty() {
                    if let Err(e) = validate_password_policy(&b.password) {
                        return HttpResponse::err_json(400, &e);
                    }
                    match hash_password(&b.password) {
                        Ok(h) => Some(h),
                        Err(e) => return HttpResponse::err_json(500, &e),
                    }
                } else if !had_password {
                    return HttpResponse::err_json(
                        400,
                        "首次开启局域网协作服务时请设置至少 8 位管理口令",
                    );
                } else {
                    None
                };

                // Stop existing WebServer before bind only if it occupies the same port;
                // otherwise keep it running so start/save failure leaves service intact.
                let same_port_running = s
                    .web_server
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|w| w.addr().port() == bind_addr.port());
                if same_port_running {
                    let old_ws = s.web_server.lock().unwrap().take();
                    if let Some(old_ws) = old_ws {
                        old_ws.stop();
                    }
                    *s.web_listen_active.lock().unwrap() = None;
                }

                // WebServer::start verifies `auth.has_password()`. Only apply transiently when no
                // password existed yet; keep existing password & sessions untouched until start + save succeed.
                let transient_auth_set = !had_password;
                if transient_auth_set {
                    if let Some(ref h) = new_hash_opt {
                        s.web_auth.update_password_hash(h.clone(), false);
                    }
                }

                let handler_arc: Arc<dyn RequestHandler> = Arc::new(ApiHandler {
                    state: self.state.clone(),
                });
                match WebServer::start(
                    bind_addr,
                    handler_arc,
                    s.bus.clone(),
                    s.web_auth.clone(),
                    VERSION.to_string(),
                ) {
                    Ok(ws) => {
                        let bound = ws.addr().to_string();
                        cfg.web_listen = target_listen;
                        if let Some(ref h) = new_hash_opt {
                            cfg.web_password_hash = h.clone();
                        }
                        if let Err(e) = cfg.save(&s.cfg_path) {
                            ws.stop();
                            if transient_auth_set {
                                s.web_auth.update_password_hash(prev_hash, false);
                            }
                            return HttpResponse::err_json(500, &format!("保存配置失败：{e}"));
                        }
                        let old_ws = s.web_server.lock().unwrap().replace(ws);
                        if let Some(old_ws) = old_ws {
                            old_ws.stop();
                        }
                        if let Some(h) = new_hash_opt {
                            s.web_auth.update_password_hash(h, true);
                        }
                        *s.web_listen_active.lock().unwrap() = Some(bound.clone());
                        s.engine.reload(cfg.clone());
                        s.bus.publish_json("config", &cfg.sanitized_for_api());
                        s.log.ok(format!("局域网协作服务已热启动：http://{bound}/"));
                        HttpResponse::ok_json(&json!({
                            "ok": true,
                            "web_listen": cfg.web_listen,
                            "active_listen": bound,
                            "web_password_set": s.web_auth.has_password(),
                        }))
                    }
                    Err(e) => {
                        if transient_auth_set {
                            s.web_auth.update_password_hash(prev_hash, false);
                        }
                        HttpResponse::err_json(500, &format!("启动局域网协作服务失败：{e}"))
                    }
                }
            }

            ("GET", "/api/node/master-status") => {
                let st = s.engine.status();
                let payload = MasterStatusPayload {
                    ok: true,
                    version: VERSION.to_string(),
                    hostname: s.lan.local_hostname(),
                    os: std::env::consts::OS.to_string(),
                    arch: std::env::consts::ARCH.to_string(),
                    online: st.state == "online",
                    state: st.state,
                    state_text: st.state_text,
                    portal: st.portal,
                    protocol: st.protocol,
                    last_check_unix: st.last_check_unix,
                    follow_master: st.follow_master,
                };
                HttpResponse::ok_json(&payload)
            }

            ("GET", "/api/node/telemetry") => {
                let st = s.engine.status();
                let cfg = s.engine.config();
                let ip = if !st.ip.is_empty() {
                    st.ip.clone()
                } else {
                    s.net_info
                        .snapshot()
                        .ipv4s
                        .into_iter()
                        .next()
                        .unwrap_or_default()
                };
                let mac = s
                    .net_info
                    .list_ipv4()
                    .into_iter()
                    .find(|i| !ip.is_empty() && i.ipv4 == ip)
                    .map(|i| format_mac_colon(&i.mac))
                    .unwrap_or_default();
                let snap = s.traffic.sample(if ip.is_empty() { None } else { Some(&ip) });
                let role = if cfg.lan_follow_master {
                    "subordinate"
                } else if !cfg.lan_nodes.is_empty() {
                    "master"
                } else {
                    "standalone"
                };
                let online = if st.follow_master {
                    st.follow_local_online.unwrap_or(false)
                } else {
                    st.state == "online"
                };
                let payload = NodeTelemetryPayload {
                    ok: true,
                    version: VERSION.to_string(),
                    hostname: s.lan.local_hostname(),
                    os: std::env::consts::OS.to_string(),
                    arch: std::env::consts::ARCH.to_string(),
                    role: role.to_string(),
                    state: st.state,
                    state_text: st.state_text,
                    online,
                    ip,
                    mac,
                    portal: st.portal,
                    follow_master: st.follow_master,
                    follow_master_state: st.follow_master_state,
                    follow_local_online: st.follow_local_online,
                    traffic: snap,
                    uptime_secs: s.started_at.elapsed().as_secs(),
                };
                HttpResponse::ok_json(&payload)
            }

            ("GET", "/api/lan/status") => {
                let iface_filter = req
                    .query
                    .get("iface")
                    .and_then(|v| v.trim().parse::<u32>().ok());
                let st = s.engine.status();
                let cfg = s.engine.config();
                let active_listen = s.web_listen_active.lock().unwrap().clone();
                let snap = s.lan.refresh(
                    &st,
                    &cfg,
                    iface_filter,
                    active_listen.as_deref(),
                    s.web_auth.has_password(),
                );
                HttpResponse::ok_json(&snap)
            }

            ("POST", "/api/lan/scan") => {
                #[derive(Deserialize, Default)]
                struct Body {
                    iface_index: Option<u32>,
                }
                let b: Body = req.body_json().unwrap_or_default();
                let st = s.engine.status();
                let cfg = s.engine.config();
                let active_listen = s.web_listen_active.lock().unwrap().clone();
                match s.lan.scan_subnet(
                    &st,
                    &cfg,
                    b.iface_index,
                    active_listen.as_deref(),
                    s.web_auth.has_password(),
                ) {
                    Ok(snap) => HttpResponse::ok_json(&snap),
                    Err(e) => HttpResponse::err_json(400, &e),
                }
            }

            ("POST", "/api/lan/clear-offline") => {
                let removed = s.lan.clear_offline();
                HttpResponse::ok_json(&json!({ "ok": true, "removed": removed }))
            }

            ("POST", "/api/lan/alias") => {
                #[derive(Deserialize, Default)]
                struct Body {
                    #[serde(default)]
                    key: String,
                    #[serde(default)]
                    alias: String,
                }
                let b: Body = match req.body_json() {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(400, &e),
                };
                let key = b.key.trim();
                if key.is_empty() {
                    return HttpResponse::err_json(400, "缺少设备 MAC 或 IP 标识");
                }
                let _cfg_guard = s.cfg_lock.lock().unwrap();
                let mut cfg = s.engine.config();
                let norm_key = if key.parse::<std::net::Ipv4Addr>().is_ok() {
                    key.to_string()
                } else {
                    let m = format_mac_colon(key);
                    if m.is_empty() {
                        return HttpResponse::err_json(400, "设备标识格式无效");
                    }
                    m
                };
                let val = b.alias.trim();
                if val.is_empty() {
                    cfg.lan_aliases.remove(&norm_key);
                } else {
                    cfg.lan_aliases
                        .insert(norm_key, val.chars().take(48).collect());
                }
                cfg.normalize();
                if let Err(e) = cfg.save(&s.cfg_path) {
                    return HttpResponse::err_json(500, &format!("保存备注失败：{e}"));
                }
                s.engine.reload(cfg.clone());
                s.bus.publish_json("config", &cfg.sanitized_for_api());
                HttpResponse::ok_json(&json!({ "ok": true, "lan_aliases": cfg.lan_aliases }))
            }

            ("GET", "/api/lan/nodes") => {
                let cfg = s.engine.config();
                let views: Vec<LanNodeConfigView> =
                    cfg.lan_nodes.iter().map(LanNodeConfigView::from).collect();
                HttpResponse::ok_json(&json!({ "ok": true, "nodes": views }))
            }

            ("POST", "/api/lan/nodes") => {
                if req.is_remote_web {
                    return HttpResponse::err_json(
                        403,
                        "远程 Web 面板禁止修改监控节点配置，请在本机操作",
                    );
                }
                #[derive(Deserialize, Default)]
                struct Body {
                    #[serde(default)]
                    id: String,
                    #[serde(default)]
                    name: String,
                    #[serde(default)]
                    url: String,
                    #[serde(default)]
                    password: String,
                    enabled: Option<bool>,
                }
                let b: Body = match req.body_json() {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(400, &e),
                };
                let norm_url = match validate_lan_url(&b.url) {
                    Ok(u) => u,
                    Err(e) => return HttpResponse::err_json(400, &e),
                };
                let _cfg_guard = s.cfg_lock.lock().unwrap();
                let mut cfg = s.engine.config();
                if !b.id.trim().is_empty() {
                    if let Some(existing) = cfg.lan_nodes.iter_mut().find(|n| n.id == b.id.trim()) {
                        existing.name = b.name.trim().to_string();
                        existing.url = norm_url;
                        if !b.password.is_empty() {
                            existing.password = b.password.trim().to_string();
                        }
                        if let Some(en) = b.enabled {
                            existing.enabled = en;
                        }
                    } else {
                        cfg.lan_nodes.push(LanNodeConfig {
                            id: b.id.trim().to_string(),
                            name: b.name.trim().to_string(),
                            url: norm_url,
                            password: b.password.trim().to_string(),
                            enabled: b.enabled.unwrap_or(true),
                        });
                    }
                } else {
                    let new_id = format!("node-{}", now_unix_secs());
                    cfg.lan_nodes.push(LanNodeConfig {
                        id: new_id,
                        name: b.name.trim().to_string(),
                        url: norm_url,
                        password: b.password.trim().to_string(),
                        enabled: b.enabled.unwrap_or(true),
                    });
                }
                cfg.normalize();
                if let Err(e) = cfg.save(&s.cfg_path) {
                    return HttpResponse::err_json(500, &format!("保存节点配置失败：{e}"));
                }
                s.engine.reload(cfg.clone());
                s.bus.publish_json("config", &cfg.sanitized_for_api());
                let views: Vec<LanNodeConfigView> =
                    cfg.lan_nodes.iter().map(LanNodeConfigView::from).collect();
                HttpResponse::ok_json(&json!({ "ok": true, "nodes": views }))
            }

            ("POST", "/api/lan/nodes/delete") => {
                if req.is_remote_web {
                    return HttpResponse::err_json(
                        403,
                        "远程 Web 面板禁止删除监控节点，请在本机操作",
                    );
                }
                #[derive(Deserialize, Default)]
                struct Body {
                    #[serde(default)]
                    id: String,
                }
                let b: Body = match req.body_json() {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(400, &e),
                };
                let _cfg_guard = s.cfg_lock.lock().unwrap();
                let mut cfg = s.engine.config();
                cfg.lan_nodes.retain(|n| n.id != b.id.trim());
                if let Err(e) = cfg.save(&s.cfg_path) {
                    return HttpResponse::err_json(500, &format!("保存配置失败：{e}"));
                }
                s.engine.reload(cfg.clone());
                s.bus.publish_json("config", &cfg.sanitized_for_api());
                let views: Vec<LanNodeConfigView> =
                    cfg.lan_nodes.iter().map(LanNodeConfigView::from).collect();
                HttpResponse::ok_json(&json!({ "ok": true, "nodes": views }))
            }

            ("POST", "/api/lan/nodes/test") => {
                if req.is_remote_web {
                    return HttpResponse::err_json(
                        403,
                        "远程 Web 面板禁止发起节点探测请求，请在本机操作",
                    );
                }
                #[derive(Deserialize, Default)]
                struct Body {
                    #[serde(default)]
                    url: String,
                    #[serde(default)]
                    password: String,
                    #[serde(default)]
                    node_id: String,
                    #[serde(default)]
                    mode: String, // "telemetry" | "master"
                }
                let b: Body = match req.body_json() {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(400, &e),
                };
                let cfg = s.engine.config();
                let (url, pw) = if b.mode == "master" {
                    let u = if b.url.trim().is_empty() {
                        cfg.lan_master_url.clone()
                    } else {
                        b.url.clone()
                    };
                    let p = if b.password.is_empty() {
                        cfg.lan_master_password.clone()
                    } else {
                        b.password.clone()
                    };
                    (u, p)
                } else {
                    let existing = cfg.lan_nodes.iter().find(|n| n.id == b.node_id.trim());
                    let u = if !b.url.trim().is_empty() {
                        b.url.clone()
                    } else {
                        existing.map(|n| n.url.clone()).unwrap_or_default()
                    };
                    let p = if !b.password.is_empty() {
                        b.password.clone()
                    } else {
                        existing.map(|n| n.password.clone()).unwrap_or_default()
                    };
                    (u, p)
                };
                let norm_url = match validate_lan_url(&url) {
                    Ok(u) => u,
                    Err(e) => return HttpResponse::err_json(400, &e),
                };
                if b.mode == "master" {
                    match s.lan.peer_client().fetch_master_status(&norm_url, &pw) {
                        Ok(ms) => HttpResponse::ok_json(&json!({ "ok": true, "master": ms })),
                        Err(e) => HttpResponse::err_json(400, &e),
                    }
                } else {
                    match s.lan.peer_client().fetch_node_telemetry(&norm_url, &pw) {
                        Ok(t) => HttpResponse::ok_json(&json!({ "ok": true, "telemetry": t })),
                        Err(e) => HttpResponse::err_json(400, &e),
                    }
                }
            }

            ("POST", "/api/lan/follow") => {
                if req.is_remote_web {
                    return HttpResponse::err_json(
                        403,
                        "远程 Web 面板禁止修改上位机跟随配置，请在本机操作",
                    );
                }
                #[derive(Deserialize, Default)]
                struct Body {
                    #[serde(default)]
                    enabled: bool,
                    #[serde(default)]
                    master_url: String,
                    #[serde(default)]
                    master_password: String,
                    #[serde(default)]
                    clear_password: bool,
                }
                let b: Body = match req.body_json() {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(400, &e),
                };
                let _cfg_guard = s.cfg_lock.lock().unwrap();
                let mut cfg = s.engine.config();
                let norm_url = if !b.master_url.trim().is_empty() {
                    match validate_lan_url(&b.master_url) {
                        Ok(u) => u,
                        Err(e) => return HttpResponse::err_json(400, &e),
                    }
                } else if b.enabled {
                    let cur = cfg.lan_master_url.trim();
                    if cur.is_empty() {
                        return HttpResponse::err_json(400, "开启跟随上位机模式前请填写上位机局域网地址");
                    }
                    match validate_lan_url(cur) {
                        Ok(u) => u,
                        Err(e) => return HttpResponse::err_json(400, &e),
                    }
                } else {
                    String::new()
                };
                cfg.lan_follow_master = b.enabled;
                if !norm_url.is_empty() {
                    cfg.lan_master_url = norm_url;
                }
                if b.clear_password {
                    cfg.lan_master_password.clear();
                } else if !b.master_password.is_empty() {
                    cfg.lan_master_password = b.master_password.trim().to_string();
                }
                cfg.normalize();
                if let Err(e) = cfg.save(&s.cfg_path) {
                    return HttpResponse::err_json(500, &format!("保存配置失败：{e}"));
                }
                s.engine.reload(cfg.clone());
                s.bus.publish_json("config", &cfg.sanitized_for_api());
                HttpResponse::ok_json(&json!({
                    "ok": true,
                    "lan_follow_master": cfg.lan_follow_master,
                    "lan_master_url": cfg.lan_master_url,
                    "lan_follow_master_password_set": !cfg.lan_master_password.is_empty(),
                }))
            }

            ("POST", "/api/auth/passwd") => {
                #[derive(Deserialize, Default)]
                struct Body {
                    #[serde(default)]
                    current_password: String,
                    #[serde(default)]
                    new_password: String,
                }
                let b: Body = match req.body_json() {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(400, &e),
                };
                if req.is_remote_web {
                    if b.current_password.is_empty() {
                        return HttpResponse::err_json(400, "请输入当前管理口令");
                    }
                    if !s.web_auth.verify_current_password(&b.current_password) {
                        return HttpResponse::err_json(403, "当前管理口令不正确");
                    }
                } else if !b.current_password.is_empty()
                    && s.web_auth.has_password()
                    && !s.web_auth.verify_current_password(&b.current_password)
                {
                    return HttpResponse::err_json(403, "当前管理口令不正确");
                }
                if let Err(e) = validate_password_policy(&b.new_password) {
                    return HttpResponse::err_json(400, &e);
                }
                let new_hash = match hash_password(&b.new_password) {
                    Ok(h) => h,
                    Err(e) => return HttpResponse::err_json(400, &e),
                };
                {
                    let _cfg_guard = s.cfg_lock.lock().unwrap();
                    let mut cfg = s.engine.config();
                    cfg.web_password_hash = new_hash.clone();
                    if let Err(e) = cfg.save(&s.cfg_path) {
                        return HttpResponse::err_json(500, &format!("保存配置失败: {e}"));
                    }
                    s.engine.reload(cfg);
                    s.web_auth.update_password_hash(new_hash, true);
                }
                s.log.info(if req.is_remote_web {
                    "已通过局域网 Web 面板更新管理口令，并已注销其他全部在线会话。"
                } else {
                    "已通过本机 IPC 更新 Web 管理口令，并已注销全部已有 Web 会话。"
                });
                let new_cookie = if req.is_remote_web {
                    let (sid, ttl) = s.web_auth.create_session_now(req.peer_ip);
                    Some(build_session_cookie(&sid, ttl))
                } else {
                    None
                };
                let mut resp = HttpResponse::ok_json(&json!({
                    "ok": true,
                    "web_password_set": true,
                    "active_sessions": s.web_auth.active_session_count(),
                }));
                if let Some(cookie) = new_cookie {
                    resp.extra_headers.push(("Set-Cookie", cookie));
                }
                resp
            }

            ("POST", "/api/auth/revoke-all") => {
                let prev = s.web_auth.active_session_count();
                s.web_auth.revoke_all_sessions();
                s.log.info(format!("已强制注销全部局域网 Web 会话（共 {prev} 个）。"));
                let mut resp = HttpResponse::ok_json(&json!({
                    "ok": true,
                    "revoked": prev,
                    "active_sessions": 0,
                }));
                if req.is_remote_web {
                    resp.extra_headers
                        .push(("Set-Cookie", build_clear_session_cookie()));
                }
                resp
            }

            ("GET", "/api/network") => HttpResponse::ok_json(&s.engine.network_snapshot()),

            ("GET", "/api/status") => {
                let st = s.engine.status();
                if req.query.get("sync").is_some_and(|v| v == "1" || v == "true") && st.state == "online" {
                    s.trigger_chkstatus_sync(true);
                }
                HttpResponse::ok_json(&st)
            }

            ("POST", "/api/login") => {
                #[derive(Deserialize, Default)]
                struct Body {
                    #[serde(default)]
                    force: bool,
                }
                let b: Body = req.body_json().unwrap_or_default();
                s.engine.kick(b.force);
                HttpResponse::ok_json(&json!({ "ok": true }))
            }

            ("POST", "/api/logout") => {
                s.engine.request_logout_and_pause();
                HttpResponse::ok_json(&json!({ "ok": true }))
            }

            ("POST", "/api/switch") => {
                if let Some(resp) = silent_guard(s) {
                    return resp;
                }
                if s.engine.config().lan_follow_master {
                    return HttpResponse::err_json(
                        400,
                        "当前处于跟随上位机模式，无法切换本机校园网账号",
                    );
                }
                #[derive(Deserialize, Default)]
                struct Body {
                    index: Option<usize>,
                    #[serde(default)]
                    expected_full: Option<String>,
                    #[serde(default)]
                    id: Option<String>,
                }
                let b: Body = match req.body_json() {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(400, &e),
                };
                let (idx, exp) = if let Some(i) = b.index {
                    (i, b.expected_full)
                } else if let Some(ref target_id) = b.id {
                    let (list, _) = s.store.load();
                    if let Some((i, a)) = list.iter().enumerate().find(|(_, a)| {
                        a.matches_uid(target_id) || a.name.eq_ignore_ascii_case(target_id.trim())
                    }) {
                        (i, Some(a.full.clone()))
                    } else {
                        return HttpResponse::err_json(404, "未找到匹配账号");
                    }
                } else {
                    return HttpResponse::err_json(400, "缺少 index 或 id 参数");
                };
                s.engine.request_switch_account(idx, exp);
                HttpResponse::ok_json(&json!({ "ok": true }))
            }

            ("GET", "/api/traffic") => {
                let ip = s.engine.status().ip;
                let snap = s.traffic.sample(if ip.is_empty() { None } else { Some(&ip) });
                HttpResponse::ok_json(&snap)
            }

            ("GET", "/api/accounts") => {
                let cfg = s.engine.effective_config();
                let (accounts, warning) = s.store.load_views();
                HttpResponse::ok_json(&json!({
                    "accounts": accounts,
                    "warning": warning,
                    "carrier_options": default_carrier_options(&cfg.carriers),
                }))
            }

            ("POST" | "PUT", "/api/accounts") => {
                let inputs: Vec<AccountInput> = if let Ok(v) = serde_json::from_slice::<Vec<AccountInput>>(&req.body) {
                    v
                } else {
                    #[derive(Deserialize)]
                    struct Wrap {
                        accounts: Vec<AccountInput>,
                    }
                    match req.body_json::<Wrap>() {
                        Ok(w) => w.accounts,
                        Err(e) => return HttpResponse::err_json(400, &e),
                    }
                };
                if let Err(e) = s.store.save_inputs(&inputs) {
                    return HttpResponse::err_json(400, &e);
                }
                s.engine.refresh_accounts();
                let cfg = s.engine.effective_config();
                let (accounts, warning) = s.store.load_views();
                let payload = json!({
                    "ok": true,
                    "accounts": accounts,
                    "warning": warning,
                    "carrier_options": default_carrier_options(&cfg.carriers),
                });
                s.bus.publish_json("accounts", &payload);
                HttpResponse::ok_json(&payload)
            }

            ("GET", "/api/config") => HttpResponse::ok_json(&s.engine.config().sanitized_for_api()),

            ("POST" | "PUT" | "PATCH", "/api/config") => {
                let raw_val: Value = match req.body_json() {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(400, &e),
                };
                if req.is_remote_web && raw_val.get("web_password_hash").is_some() {
                    return HttpResponse::err_json(
                        403,
                        "禁止通过 /api/config 修改管理口令，请使用 /api/auth/passwd",
                    );
                }
                let _cfg_guard = s.cfg_lock.lock().unwrap();
                let mut cfg = s.engine.config();
                let old_eff_carriers = s.engine.effective_config().carriers;
                let old_profiles = cfg.profiles.clone();
                let old_only_matched = cfg.profiles_only_matched;
                let old_low_balance = (cfg.low_balance_enabled, cfg.low_balance_threshold);
                let prev_hook_on_login = cfg.hook_on_login.clone();
                let prev_hook_on_offline = cfg.hook_on_offline.clone();
                let prev_hook_timeout_sec = cfg.hook_timeout_sec;
                let prev_web_password_hash = cfg.web_password_hash.clone();
                let prev_web_listen = cfg.web_listen.clone();
                let prev_lan_follow_master = cfg.lan_follow_master;
                let prev_lan_master_url = cfg.lan_master_url.clone();
                let prev_lan_master_password = cfg.lan_master_password.clone();
                let prev_lan_nodes = cfg.lan_nodes.clone();
                let is_reset =
                    raw_val.get("reset_defaults").and_then(|v| v.as_bool()) == Some(true);
                if is_reset {
                    cfg = Config::default();
                }
                if let Some(pid) = raw_val.get("apply_preset_id").and_then(|v| v.as_str()) {
                    if let Some(p) = presets::find(pid) {
                        cfg.apply_preset(&p);
                    } else {
                        return HttpResponse::err_json(404, "未找到对应高校预设");
                    }
                } else {
                    match serde_json::from_value::<ConfigPatch>(raw_val) {
                        Ok(mut patch) => {
                            if req.is_remote_web {
                                let hook_attempted = patch
                                    .hook_on_login
                                    .as_deref()
                                    .is_some_and(|v| v.trim() != prev_hook_on_login.trim())
                                    || patch
                                        .hook_on_offline
                                        .as_deref()
                                        .is_some_and(|v| v.trim() != prev_hook_on_offline.trim())
                                    || patch
                                        .hook_timeout_sec
                                        .is_some_and(|v| v.clamp(1, 120) != prev_hook_timeout_sec);
                                if hook_attempted {
                                    return HttpResponse::err_json(
                                        403,
                                        "远程 Web 面板禁止修改本机脚本 Hook 配置，请在本机通过 CLI 或 config.json 修改",
                                    );
                                }
                                let web_listen_attempted = patch
                                    .web_listen
                                    .as_deref()
                                    .is_some_and(|v| v.trim() != prev_web_listen.trim());
                                if web_listen_attempted {
                                    return HttpResponse::err_json(
                                        403,
                                        "远程 Web 面板禁止修改监听地址（web_listen），请在本机使用 halcyon web enable/disable 修改",
                                    );
                                }
                                let follow_attempted = patch
                                    .lan_follow_master
                                    .is_some_and(|v| v != prev_lan_follow_master)
                                    || patch
                                        .lan_master_url
                                        .as_deref()
                                        .is_some_and(|v| v.trim() != prev_lan_master_url.trim());
                                if follow_attempted {
                                    return HttpResponse::err_json(
                                        403,
                                        "远程 Web 面板禁止修改上位机跟随配置，请在本机操作",
                                    );
                                }
                                patch.hook_on_login = None;
                                patch.hook_on_offline = None;
                                patch.hook_timeout_sec = None;
                                patch.web_listen = None;
                                patch.lan_follow_master = None;
                                patch.lan_master_url = None;
                            } else {
                                if let Some(ref wl) = patch.web_listen {
                                    if let Err(e) = validate_web_listen_addr(wl) {
                                        return HttpResponse::err_json(400, &e);
                                    }
                                }
                                if let Some(u) = patch.lan_master_url.as_mut() {
                                    if !u.trim().is_empty() {
                                        match validate_lan_url(u) {
                                            Ok(norm) => *u = norm,
                                            Err(e) => return HttpResponse::err_json(400, &e),
                                        }
                                    }
                                }
                            }
                            if s.mode == "service" {
                                patch.hook_on_login = None;
                                patch.hook_on_offline = None;
                                patch.hook_timeout_sec = None;
                            }
                            patch.apply(&mut cfg);
                        }
                        Err(e) => return HttpResponse::err_json(400, &format!("配置字段无效: {e}")),
                    }
                }
                cfg.web_password_hash = prev_web_password_hash;
                if !is_reset || req.is_remote_web {
                    cfg.lan_master_password = prev_lan_master_password;
                    cfg.lan_nodes = prev_lan_nodes;
                }
                if is_reset || req.is_remote_web {
                    cfg.web_listen = prev_web_listen;
                }
                if req.is_remote_web {
                    cfg.lan_follow_master = prev_lan_follow_master;
                    cfg.lan_master_url = prev_lan_master_url;
                }
                if s.mode == "service" || req.is_remote_web {
                    cfg.hook_on_login = prev_hook_on_login;
                    cfg.hook_on_offline = prev_hook_on_offline;
                    cfg.hook_timeout_sec = prev_hook_timeout_sec;
                }
                if let Some(ref rule) = cfg.custom_rule {
                    if let Err(e) = rule.validate() {
                        return HttpResponse::err_json(400, &format!("自定义规则无效: {e}"));
                    }
                }
                if let Err(e) = cfg.save(&s.cfg_path) {
                    return HttpResponse::err_json(500, &format!("保存配置失败: {e}"));
                }
                let profiles_changed =
                    old_profiles != cfg.profiles || old_only_matched != cfg.profiles_only_matched;
                s.notifier.set_enabled(cfg.notify_enabled);
                s.ui_mgr.set_theme(&cfg.ui_theme);
                s.web_auth.set_session_ttl_hours(cfg.web_session_ttl_hours);
                s.engine.reload(cfg.clone());
                if cfg.low_balance_enabled
                    && s.engine.low_balance_alert().is_none()
                    && (!old_low_balance.0 || cfg.low_balance_threshold > old_low_balance.1)
                {
                    let cached_ss = s.last_self_service.lock().unwrap().clone();
                    let cached_label = s.last_self_service_label.lock().unwrap().clone();
                    if let Some(ss) = cached_ss {
                        if ss.ok {
                            if let Some(ref info) = ss.info {
                                let st = s.engine.status();
                                let matches_active = st.account_full.is_empty()
                                    || info
                                        .user_name
                                        .trim()
                                        .eq_ignore_ascii_case(st.account_full.trim())
                                    || {
                                        let (accts, _) = s.store.load();
                                        accts.iter().any(|a| {
                                            a.matches_uid(&st.account_full)
                                                && a.matches_uid(&info.user_name)
                                        })
                                    };
                                if matches_active {
                                    let label = cached_label
                                        .as_deref()
                                        .filter(|l| !l.trim().is_empty())
                                        .unwrap_or(info.user_name.as_str());
                                    s.engine.evaluate_self_service_balance(label, info);
                                }
                            }
                        }
                    }
                }
                let eff = s.engine.effective_config();
                s.self_service.update_base_url(&eff.self_service_url);
                if profiles_changed {
                    s.engine.trigger_profile_reeval();
                }
                let safe_cfg = cfg.sanitized_for_api();
                s.bus.publish_json("config", &safe_cfg);
                let (accounts, warning) = s.store.load_views();
                let carrier_options = default_carrier_options(&eff.carriers);
                if old_eff_carriers != eff.carriers {
                    s.bus.publish_json(
                        "accounts",
                        &json!({
                            "accounts": accounts,
                            "warning": warning,
                            "carrier_options": carrier_options,
                        }),
                    );
                }
                HttpResponse::ok_json(&json!({
                    "ok": true,
                    "config": safe_cfg,
                    "accounts": accounts,
                    "carrier_options": carrier_options,
                }))
            }

            ("GET", "/api/presets") => {
                let q = req.query.get("q").map(String::as_str).unwrap_or("");
                let origin_filter = req.query.get("origin").map(String::as_str).unwrap_or("");
                let mut list = presets::search(q);
                if origin_filter.eq_ignore_ascii_case("external") {
                    list.retain(|p| p.is_external());
                } else if origin_filter.eq_ignore_ascii_case("builtin") {
                    list.retain(|p| !p.is_external());
                }
                HttpResponse::ok_json(&list)
            }

            ("GET", "/api/presets/meta") => {
                HttpResponse::ok_json(&presets::load_report())
            }

            ("POST", "/api/presets/reload") => {
                let _cfg_guard = s.cfg_lock.lock().unwrap();
                let old_carriers = s.engine.effective_config().carriers;
                let dir = s.data_dir.join("presets");
                let report = presets::configure_external_dir(&dir);
                let all = presets::all();
                sync_engine_after_presets_change(s, &old_carriers);
                s.log.info(format!(
                    "已重新扫描外部预设：共 {} 条（内置 {}，外部 {}，覆盖 {}）",
                    report.total_count, report.builtin_count, report.external_count, report.override_count
                ));
                for w in &report.warnings {
                    s.log.warn(format!("外部预设警告：{w}"));
                }
                s.bus.publish_json("presets", &json!({ "presets": &all, "meta": &report }));
                HttpResponse::ok_json(&json!({
                    "ok": true,
                    "meta": report,
                    "presets": all,
                }))
            }

            ("POST", "/api/presets/validate") => {
                #[derive(Deserialize, Default)]
                struct Body {
                    #[serde(default)]
                    json: String,
                }
                let b: Body = match req.body_json() {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(400, &format!("请求 JSON 无效: {e}")),
                };
                match presets::validate_presets_json(&b.json) {
                    Ok(res) => HttpResponse::ok_json(&res),
                    Err(e) => HttpResponse::err_json(400, &e),
                }
            }

            ("POST", "/api/presets/import") => {
                #[derive(Deserialize, Default)]
                struct Body {
                    #[serde(default)]
                    json: String,
                    #[serde(default)]
                    filename: Option<String>,
                }
                let b: Body = match req.body_json() {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(400, &format!("请求 JSON 无效: {e}")),
                };
                let _cfg_guard = s.cfg_lock.lock().unwrap();
                let old_carriers = s.engine.effective_config().carriers;
                let dir = s.data_dir.join("presets");
                match presets::import_presets_json(&dir, &b.json, b.filename.as_deref()) {
                    Ok(mut res) => {
                        if presets::load_report().external_dir != dir.display().to_string() {
                            res.report = presets::configure_external_dir(&dir);
                        }
                        let all = presets::all();
                        sync_engine_after_presets_change(s, &old_carriers);
                        s.log.info(format!(
                            "已导入外部预设 {} 条（{} -> {}）",
                            res.imported_ids.len(),
                            res.imported_ids.join(", "),
                            res.saved_file
                        ));
                        s.bus.publish_json("presets", &json!({ "presets": &all, "meta": &res.report }));
                        HttpResponse::ok_json(&json!({
                            "ok": true,
                            "imported_ids": res.imported_ids,
                            "overridden_builtin_ids": res.overridden_builtin_ids,
                            "saved_file": res.saved_file,
                            "meta": res.report,
                            "presets": all,
                        }))
                    }
                    Err(e) => HttpResponse::err_json(400, &e),
                }
            }

            ("POST", "/api/presets/remove") => {
                #[derive(Deserialize, Default)]
                struct Body {
                    #[serde(default)]
                    id: String,
                }
                let b: Body = match req.body_json() {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(400, &format!("请求 JSON 无效: {e}")),
                };
                let _cfg_guard = s.cfg_lock.lock().unwrap();
                let old_carriers = s.engine.effective_config().carriers;
                let dir = s.data_dir.join("presets");
                match presets::remove_external_preset(&dir, &b.id) {
                    Ok((true, mut report)) => {
                        if presets::load_report().external_dir != dir.display().to_string() {
                            report = presets::configure_external_dir(&dir);
                        }
                        let all = presets::all();
                        sync_engine_after_presets_change(s, &old_carriers);
                        s.log.info(format!("已移除外部预设：{}", b.id.trim()));
                        s.bus.publish_json("presets", &json!({ "presets": &all, "meta": &report }));
                        HttpResponse::ok_json(&json!({
                            "ok": true,
                            "id": b.id.trim(),
                            "meta": report,
                            "presets": all,
                        }))
                    }
                    Ok((false, _)) => HttpResponse::err_json(404, "未找到对应的外部预设"),
                    Err(e) => HttpResponse::err_json(400, &e),
                }
            }

            ("POST", "/api/presets/export") => {
                #[derive(Deserialize, Default)]
                struct Body {
                    #[serde(default)]
                    id: String,
                    #[serde(default)]
                    name: String,
                    #[serde(default)]
                    campus: String,
                    #[serde(default)]
                    include_host: bool,
                }
                let b: Body = req.body_json().unwrap_or_default();
                let cfg = s.engine.config();
                match presets::export_config_as_preset(&cfg, &b.id, &b.name, &b.campus, b.include_host) {
                    Ok(preset) => {
                        let pretty = serde_json::to_string_pretty(&preset).unwrap_or_default();
                        HttpResponse::ok_json(&json!({
                            "ok": true,
                            "preset": preset,
                            "json": pretty,
                        }))
                    }
                    Err(e) => HttpResponse::err_json(400, &e),
                }
            }

            ("POST", "/api/discover") => {
                #[derive(Deserialize, Default)]
                struct Body {
                    #[serde(default)]
                    portal_hint: String,
                    #[serde(default)]
                    self_service_hint: String,
                    #[serde(default)]
                    apply: bool,
                    #[serde(default)]
                    allow_loopback: bool,
                }
                let b: Body = req.body_json().unwrap_or_default();
                let cfg = s.engine.config();
                let opts = DiscoveryOptions {
                    portal_hint: b.portal_hint,
                    existing_portal_host: cfg.portal_host.clone(),
                    existing_portal_port: cfg.portal_port,
                    existing_portal_scheme: cfg.portal_scheme.clone(),
                    self_service_hint: b.self_service_hint,
                    existing_self_service_url: cfg.self_service_url.clone(),
                    captive_probe_urls: Vec::new(),
                    allow_loopback: if req.is_remote_web { false } else { b.allow_loopback },
                };
                let res = discovery::discover(&opts, s.net_info.as_ref());
                *s.last_discovery.lock().unwrap() = Some(res.clone());
                if b.apply && (res.portal_found || res.self_service_found) {
                    let _cfg_guard = s.cfg_lock.lock().unwrap();
                    let old_carriers = s.engine.effective_config().carriers;
                    let mut next = s.engine.config();
                    res.apply_to_config(&mut next);
                    if let Err(e) = next.save(&s.cfg_path) {
                        s.log.warn(format!("应用探测结果保存失败：{e}"));
                    } else {
                        s.engine.reload(next.clone());
                        sync_engine_after_presets_change(s, &old_carriers);
                        s.bus.publish_json("config", &next.sanitized_for_api());
                    }
                }
                HttpResponse::ok_json(&res)
            }

            ("POST", "/api/discover/apply") => {
                let disc_opt = s.last_discovery.lock().unwrap().clone();
                let Some(disc) = disc_opt else {
                    return HttpResponse::err_json(404, "暂无可应用的探测结果，请先运行自动探测");
                };
                if !disc.portal_found && !disc.self_service_found {
                    return HttpResponse::err_json(400, "上次探测未发现可用门户或自助服务");
                }
                let _cfg_guard = s.cfg_lock.lock().unwrap();
                let old_carriers = s.engine.effective_config().carriers;
                let mut next = s.engine.config();
                disc.apply_to_config(&mut next);
                if let Err(e) = next.save(&s.cfg_path) {
                    return HttpResponse::err_json(500, &format!("保存配置失败: {e}"));
                }
                s.engine.reload(next.clone());
                let eff = s.engine.effective_config();
                s.self_service.update_base_url(&eff.self_service_url);
                s.store.set_carriers(eff.carriers.clone());
                let safe_next = next.sanitized_for_api();
                s.bus.publish_json("config", &safe_next);
                let (accounts, warning) = s.store.load_views();
                let carrier_options = default_carrier_options(&eff.carriers);
                if old_carriers != eff.carriers {
                    s.bus.publish_json(
                        "accounts",
                        &json!({
                            "accounts": accounts,
                            "warning": warning,
                            "carrier_options": carrier_options,
                        }),
                    );
                }
                HttpResponse::ok_json(&json!({
                    "ok": true,
                    "config": safe_next,
                    "accounts": accounts,
                    "carrier_options": carrier_options,
                }))
            }

            ("GET", "/api/diag") => {
                let res = s.engine.run_diag();
                *s.last_diag.lock().unwrap() = Some(res.clone());
                HttpResponse::ok_json(&res)
            }

            ("GET" | "POST", "/api/diag/export") => {
                let want_save = req
                    .query
                    .get("save")
                    .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
                if req.is_remote_web && want_save {
                    return HttpResponse::err_json(
                        403,
                        "远程 Web 面板禁止在主机本地保存诊断文件，请直接下载",
                    );
                }
                let cfg = s.engine.config();
                let (accounts, _) = s.store.load();
                let status = s.engine.status();
                let diag_res = match s.last_diag.lock().unwrap().clone() {
                    Some(d) => d,
                    None => s.engine.run_diag(),
                };
                let disc = s.last_discovery.lock().unwrap().clone();
                let logs = s.log.tail(400);
                let bundle = diag::build_bundle(VERSION, s.mode, &cfg, &accounts, status, diag_res, disc, &logs);
                let stamp = format_local_datetime(now_unix_secs())
                    .replace(['-', ':'], "")
                    .replace(' ', "-");
                let fname = format!("diag-{stamp}.json");
                if want_save {
                    let dst = s.data_dir.join(&fname);
                    let bytes = serde_json::to_vec_pretty(&bundle).unwrap_or_else(|_| b"{}".to_vec());
                    if let Err(e) = atomic_write(&dst, &bytes, None) {
                        return HttpResponse::err_json(500, &format!("写出诊断包失败: {e}"));
                    }
                    return HttpResponse::ok_json(&json!({
                        "ok": true,
                        "path": dst.display().to_string(),
                        "filename": fname,
                        "bundle": bundle,
                    }));
                }
                let mut resp = HttpResponse::ok_json(&bundle);
                resp.body = serde_json::to_vec_pretty(&bundle).unwrap_or_else(|_| b"{}".to_vec());
                resp.extra_headers.push((
                    "Content-Disposition",
                    format!("attachment; filename=\"{fname}\""),
                ));
                resp
            }

            ("GET", "/api/selfservice") => {
                if let Some(resp) = silent_guard(s) {
                    return resp;
                }
                let eff = s.engine.effective_config();
                s.self_service.update_base_url(&eff.self_service_url);
                let cached = s.last_self_service.lock().unwrap().clone();
                HttpResponse::ok_json(&json!({
                    "configured": !eff.self_service_url.trim().is_empty(),
                    "result": cached,
                }))
            }

            ("POST", "/api/selfservice") => {
                if let Some(resp) = silent_guard(s) {
                    return resp;
                }
                #[derive(Deserialize, Default)]
                struct Body {
                    account_index: Option<usize>,
                    #[serde(default)]
                    uid: Option<String>,
                    #[serde(default)]
                    captcha: Option<String>,
                }
                let b: Body = req.body_json().unwrap_or_default();
                let eff = s.engine.effective_config();
                s.self_service.update_base_url(&eff.self_service_url);
                let (uid, pwd, acct_label) = match pick_selfservice_account(s, b.account_index, b.uid.as_deref()) {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::ok_json(&json!({
                        "ok": false,
                        "needs_captcha": false,
                        "error_message": e,
                        "info": null,
                    })),
                };
                let mut res = s.self_service.fetch_account_info(&uid, &pwd, b.captcha.as_deref());
                if res.ok {
                    if let Some(ref mut info) = res.info {
                        s.self_service.populate_history(info);
                        let label = if !acct_label.trim().is_empty() {
                            acct_label.as_str()
                        } else if !uid.trim().is_empty() {
                            uid.as_str()
                        } else {
                            info.user_name.as_str()
                        };
                        *s.last_self_service_label.lock().unwrap() = Some(label.to_string());
                        s.engine.evaluate_self_service_balance(label, info);
                    }
                }
                if res.ok || res.needs_captcha {
                    *s.last_self_service.lock().unwrap() = Some(res.clone());
                }
                s.bus.publish_json("selfservice", &res);
                HttpResponse::ok_json(&res)
            }

            ("POST", "/api/selfservice/history") => {
                if let Some(resp) = silent_guard(s) {
                    return resp;
                }
                #[derive(Deserialize, Default)]
                struct Body {
                    #[serde(default)]
                    expected_uid: Option<String>,
                }
                let b: Body = req.body_json().unwrap_or_default();
                let eff = s.engine.effective_config();
                s.self_service.update_base_url(&eff.self_service_url);
                let hist = s.self_service.fetch_login_history(b.expected_uid.as_deref());
                let mut cached_guard = s.last_self_service.lock().unwrap();
                let devices = if let Some(ref mut cached) = *cached_guard {
                    if let Some(ref mut info) = cached.info {
                        if hist.ok {
                            info.login_history = hist.records.clone();
                            info.history_source = hist.source.clone();
                            info.history_devices = halcyon_core::selfservice::aggregate_history_devices(
                                &info.online_devices,
                                &info.login_history,
                            );
                        }
                        info.history_devices.clone()
                    } else {
                        halcyon_core::selfservice::aggregate_history_devices(&[], &hist.records)
                    }
                } else {
                    halcyon_core::selfservice::aggregate_history_devices(&[], &hist.records)
                };
                HttpResponse::ok_json(&json!({
                    "ok": hist.ok,
                    "source": hist.source,
                    "records": hist.records,
                    "devices": devices,
                    "error_message": hist.error_message,
                }))
            }

            ("POST", "/api/selfservice/captcha") => {
                if let Some(resp) = silent_guard(s) {
                    return resp;
                }
                #[derive(Deserialize, Default)]
                struct Body {
                    account_index: Option<usize>,
                    #[serde(default)]
                    uid: Option<String>,
                }
                let b: Body = req.body_json().unwrap_or_default();
                let eff = s.engine.effective_config();
                s.self_service.update_base_url(&eff.self_service_url);
                let (uid, _, _) = match pick_selfservice_account(s, b.account_index, b.uid.as_deref()) {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::ok_json(&json!({
                        "ok": false,
                        "needs_captcha": false,
                        "error_message": e,
                        "info": null,
                    })),
                };
                let res = s.self_service.refresh_captcha(&uid);
                HttpResponse::ok_json(&res)
            }

            ("POST", "/api/selfservice/kick") => {
                if let Some(resp) = silent_guard(s) {
                    return resp;
                }
                #[derive(Deserialize, Default)]
                struct Body {
                    #[serde(default)]
                    session_id: String,
                    #[serde(default)]
                    expected_uid: Option<String>,
                }
                let b: Body = match req.body_json() {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(400, &e),
                };
                let eff = s.engine.effective_config();
                s.self_service.update_base_url(&eff.self_service_url);
                let res = s.self_service.kick_device(&b.session_id, b.expected_uid.as_deref());
                HttpResponse::ok_json(&res)
            }

            ("GET", "/api/logs") => {
                let count = req
                    .query
                    .get("lines")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(200)
                    .clamp(1, 1000);
                HttpResponse::ok_json(&json!({ "lines": s.log.tail(count) }))
            }

            ("GET", "/api/autostart") => HttpResponse::ok_json(&json!({
                "enabled": platform::autostart_is_installed(&s.exe_path),
            })),

            ("POST", "/api/autostart") => {
                if req.is_remote_web {
                    return HttpResponse::err_json(403, "远程 Web 面板禁止修改本机开机自启配置");
                }
                #[derive(Deserialize)]
                struct Body {
                    enabled: bool,
                }
                let b: Body = match req.body_json() {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(400, &e),
                };
                match platform::autostart_set(&s.exe_path, b.enabled) {
                    Ok(()) => HttpResponse::ok_json(&json!({
                        "ok": true,
                        "enabled": platform::autostart_is_installed(&s.exe_path),
                    })),
                    Err(e) => HttpResponse::err_json(500, &e),
                }
            }

            ("GET", "/api/service") => HttpResponse::ok_json(&platform::query_service_status()),

            ("POST", "/api/service/install") => {
                if req.is_remote_web {
                    return HttpResponse::err_json(403, "远程 Web 面板禁止安装本机系统服务");
                }
                if s.mode == "service" {
                    return HttpResponse::ok_json(&json!({
                        "ok": true,
                        "service": platform::query_service_status(),
                        "message": "当前已在 Windows 系统服务模式下运行",
                    }));
                }
                #[cfg(windows)]
                {
                    let (accts, _) = s.store.load();
                    if accts.iter().any(|a| a.has_undecryptable_password()) {
                        return HttpResponse::err_json(
                            400,
                            "检测到有账号密码无法在当前账户解密，已中止安装服务以免写入空密码；请先重新填写密码。",
                        );
                    }
                    let payload = s.store.export_transfer_payload();
                    match platform::service::install_elevated(&s.exe_path, &s.data_dir, &payload) {
                        Ok(()) => {
                            let _ = platform::autostart_set(&s.exe_path, false);
                            s.log.ok("已安装并启动 Windows 系统服务 HalcyonService。");
                            HttpResponse::ok_json(&json!({
                                "ok": true,
                                "service": platform::query_service_status(),
                                "message": "系统服务已安装并启动，已关闭重复的用户态开机自启。下次重启程序将自动切换为轻量托盘前端。",
                            }))
                        }
                        Err(e) => HttpResponse::err_json(500, &e),
                    }
                }
                #[cfg(not(windows))]
                {
                    HttpResponse::err_json(400, "当前平台不支持 Windows 系统服务")
                }
            }

            ("POST", "/api/service/uninstall") => {
                if req.is_remote_web {
                    return HttpResponse::err_json(403, "远程 Web 面板禁止卸载本机系统服务");
                }
                if s.mode == "service" {
                    return HttpResponse::err_json(
                        400,
                        "当前运行在系统服务进程内，无法自我卸载；请在命令行执行 Halcyon service uninstall 或关闭服务模式后重试",
                    );
                }
                #[cfg(windows)]
                {
                    match platform::service::uninstall_elevated(&s.exe_path, &s.data_dir) {
                        Ok(()) => {
                            s.log.ok("已卸载 Windows 系统服务 HalcyonService，原 accounts.txt 已保留。");
                            HttpResponse::ok_json(&json!({
                                "ok": true,
                                "service": platform::query_service_status(),
                                "message": "系统服务已卸载，已清理服务凭据文件并保留原 accounts.txt。",
                            }))
                        }
                        Err(e) => HttpResponse::err_json(500, &e),
                    }
                }
                #[cfg(not(windows))]
                {
                    HttpResponse::err_json(400, "当前平台不支持 Windows 系统服务")
                }
            }

            ("POST", "/api/migrate") => {
                if req.is_remote_web {
                    return HttpResponse::err_json(
                        403,
                        "远程 Web 面板禁止执行本机目录迁移导入，请在本机操作",
                    );
                }
                #[derive(Deserialize)]
                struct Body {
                    from_dir: String,
                    #[serde(default)]
                    accounts: Option<Vec<AccountInput>>,
                    #[serde(default)]
                    accounts_warning: Option<String>,
                }
                let b: Body = match req.body_json() {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(400, &e),
                };
                let res = if s.mode == "service" {
                    migrate_for_service(
                        Path::new(&b.from_dir),
                        &s.data_dir,
                        &s.store,
                        b.accounts.as_deref(),
                        b.accounts_warning.as_deref(),
                    )
                } else {
                    let restrict_opt = platform::user_file_restrictor();
                    if let Some(ref r) = restrict_opt {
                        let cb = |p: &Path| r(p);
                        migrate::migrate_from_dir(Path::new(&b.from_dir), &s.data_dir, Some(&cb))
                    } else {
                        migrate::migrate_from_dir(Path::new(&b.from_dir), &s.data_dir, None)
                    }
                };
                if res.ok {
                    s.reload_from_disk();
                }
                HttpResponse::ok_json(&res)
            }

            ("GET" | "POST", "/api/update/check") => {
                let proxy = platform::system_proxy_url_for_data_dir(&s.data_dir);
                let res = update::check_latest(VERSION, proxy.as_deref());
                *s.last_update.lock().unwrap() = Some((res.clone(), Instant::now()));
                HttpResponse::ok_json(&build_update_check_response(s, &res, req.is_remote_web))
            }

            ("POST", "/api/update/install") => {
                if req.is_remote_web {
                    return HttpResponse::err_json(
                        403,
                        "远程 Web 面板不支持拉起安装器升级，请在本机操作",
                    );
                }
                if s.mode == "service" || platform::is_local_system() {
                    return HttpResponse::err_json(
                        403,
                        "Windows 系统服务模式下禁止自动下载并执行安装程序，请前往 Releases 页面以普通用户权限手动升级",
                    );
                }
                if !cfg!(windows) {
                    return HttpResponse::err_json(
                        400,
                        "当前平台不支持直接启动 Windows 安装程序，请前往 Releases 或使用 CLI `halcyon update --download` 手动校验下载",
                    );
                }
                #[derive(Deserialize, Default)]
                struct Body {
                    #[serde(default)]
                    force: bool,
                }
                let b: Body = req.body_json().unwrap_or_default();
                let kind = platform::detect_install_kind(&s.exe_path);
                if kind == platform::InstallKind::Scoop && !b.force {
                    return HttpResponse::err_json(
                        400,
                        "当前实例通过 Scoop 安装，请在终端执行 `scoop update halcyon` 升级以避免双份安装冲突",
                    );
                }
                if s.update_installing
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    return HttpResponse::err_json(409, "正在下载并校验更新，请稍候");
                }
                struct ResetFlag<'a>(&'a AtomicBool);
                impl Drop for ResetFlag<'_> {
                    fn drop(&mut self) {
                        self.0.store(false, Ordering::SeqCst);
                    }
                }
                let _guard = ResetFlag(&s.update_installing);

                let proxy = platform::system_proxy_url_for_data_dir(&s.data_dir);
                let cached = s.last_update.lock().unwrap().clone();
                let check = match cached {
                    Some((ref c, checked_at))
                        if checked_at.elapsed() < Duration::from_secs(15 * 60)
                            && c.ok
                            && c.has_update
                            && c.setup_asset.is_some()
                            && !c.checksums_url.is_empty() =>
                    {
                        c.clone()
                    }
                    _ => {
                        let fresh = update::check_latest(VERSION, proxy.as_deref());
                        *s.last_update.lock().unwrap() = Some((fresh.clone(), Instant::now()));
                        fresh
                    }
                };
                if !check.ok {
                    return HttpResponse::err_json(
                        502,
                        if check.error.is_empty() {
                            "检查更新失败"
                        } else {
                            &check.error
                        },
                    );
                }
                if !check.has_update {
                    return HttpResponse::err_json(
                        400,
                        &format!("当前已是最新版本（v{}）", check.current_version),
                    );
                }
                let Some(ref asset) = check.setup_asset else {
                    return HttpResponse::err_json(
                        400,
                        "该版本未附带 Windows 安装程序（setup.exe），请前往 Releases 页面手动下载",
                    );
                };
                if check.checksums_url.is_empty() {
                    return HttpResponse::err_json(
                        400,
                        "该版本缺少 SHA256SUMS.txt 校验清单，为确保安全已拒绝自动下载，请前往 Releases 核对",
                    );
                }

                let staging_dir = s.data_dir.join(".update-staging");
                update::clean_staging_dir(&staging_dir);
                let restrict_opt = platform::user_file_restrictor();
                let verified = match restrict_opt {
                    Some(ref r) => {
                        let cb = |p: &Path| r(p);
                        update::download_and_verify_asset(
                            asset,
                            &check.checksums_url,
                            &staging_dir,
                            proxy.as_deref(),
                            Some(&cb),
                        )
                    }
                    None => update::download_and_verify_asset(
                        asset,
                        &check.checksums_url,
                        &staging_dir,
                        proxy.as_deref(),
                        None,
                    ),
                };
                let dl = match verified {
                    Ok(v) => v,
                    Err(e) => {
                        s.log.warn(format!("更新包下载/校验失败：{e}"));
                        return HttpResponse::err_json(502, &e);
                    }
                };

                let target_dir = if matches!(
                    kind,
                    platform::InstallKind::Inno | platform::InstallKind::Portable
                ) {
                    s.exe_path.parent()
                } else {
                    None
                };
                if let Err(e) = platform::launch_installer(&dl.path, target_dir) {
                    update::clean_staging_dir(&staging_dir);
                    s.log.warn(format!("启动更新安装程序失败：{e}"));
                    return HttpResponse::err_json(500, &e);
                }
                s.log.info(format!(
                    "已校验并启动 v{} 安装程序（SHA256 {}…）",
                    check.latest_version,
                    &dl.sha256[..16]
                ));
                HttpResponse::ok_json(&json!({
                    "ok": true,
                    "version": check.latest_version,
                    "file_name": dl.file_name,
                    "sha256": dl.sha256,
                    "size": dl.size,
                    "launched": true,
                    "install_kind": kind.as_str(),
                }))
            }

            ("POST", "/api/hooks/test") => {
                if req.is_remote_web {
                    return HttpResponse::err_json(403, "远程 Web 面板禁止执行本机脚本 Hook");
                }
                if s.mode == "service" {
                    return HttpResponse::err_json(
                        403,
                        "Windows 系统服务模式下已强制禁用本地脚本 Hook，以防高权限提权风险",
                    );
                }
                #[derive(Deserialize, Default)]
                struct Body {
                    #[serde(default)]
                    event: String,
                    #[serde(default)]
                    path: Option<String>,
                    #[serde(default)]
                    timeout_sec: Option<i32>,
                }
                let b: Body = match req.body_json() {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(400, &e),
                };
                let hook_event = match b.event.trim().to_ascii_lowercase().as_str() {
                    "login" => HookEvent::Login,
                    "offline" => HookEvent::Offline,
                    _ => {
                        return HttpResponse::err_json(
                            400,
                            "无效的 Hook 事件类型（仅支持 login 或 offline）",
                        );
                    }
                };
                let cfg = s.engine.config();
                let script_path = b
                    .path
                    .as_deref()
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| match hook_event {
                        HookEvent::Login => cfg.hook_on_login.trim().to_string(),
                        HookEvent::Offline => cfg.hook_on_offline.trim().to_string(),
                    });
                if script_path.is_empty() {
                    return HttpResponse::err_json(400, "请先填写脚本路径");
                }
                let timeout_sec = b.timeout_sec.unwrap_or(cfg.hook_timeout_sec);
                let st = s.engine.status();
                let ctx = HookContext {
                    event: hook_event,
                    state: st.state,
                    account_name: st.account,
                    ip: st.ip,
                    portal: st.portal,
                    profile_name: st.active_profile_name,
                    reason: "manual test".to_string(),
                    timestamp: format_local_datetime(now_unix_secs()),
                };
                let res = run_hook_sync(&script_path, &ctx, timeout_sec);
                HttpResponse::ok_json(&res)
            }

            ("POST", "/api/notify/test") => {
                match s.notifier.send_test(
                    &s.bus,
                    "green",
                    "Halcyon · 测试通知",
                    "桌面通知工作正常。",
                ) {
                    Ok(via_tray) => HttpResponse::ok_json(&json!({
                        "ok": true,
                        "via": if via_tray { "service-tray" } else { "local" },
                    })),
                    Err(e) => HttpResponse::err_json(500, &e),
                }
            }

            ("POST", "/api/open-url") => {
                if req.is_remote_web {
                    return HttpResponse::err_json(
                        403,
                        "远程 Web 面板禁止在守护进程所在主机打开链接",
                    );
                }
                if s.mode == "service" || platform::is_local_system() {
                    return HttpResponse::err_json(
                        403,
                        "Windows 系统服务模式禁止以服务权限打开外部链接，请在桌面端或浏览器直接访问",
                    );
                }
                #[derive(Deserialize)]
                struct Body {
                    url: String,
                }
                let b: Body = match req.body_json() {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::err_json(400, &e),
                };
                match platform::open_url(&b.url) {
                    Ok(()) => HttpResponse::ok_json(&json!({ "ok": true })),
                    Err(e) => HttpResponse::err_json(400, &e),
                }
            }

            ("POST", "/api/open-ui") => {
                if req.is_remote_web {
                    return HttpResponse::err_json(403, "远程 Web 面板不支持在本机打开桌面窗口");
                }
                if s.mode == "service" {
                    s.bus.publish("open-ui", "{}".to_string());
                } else {
                    s.ui_mgr.open_ui();
                }
                HttpResponse::ok_json(&json!({ "ok": true }))
            }

            ("POST", "/api/quit") => {
                if req.is_remote_web {
                    return HttpResponse::err_json(
                        403,
                        "远程 Web 面板禁止关闭守护进程，请在本机使用 CLI 或服务管理器停止",
                    );
                }
                if s.mode == "service" {
                    s.bus.publish("quit-tray", "{}".to_string());
                    return HttpResponse::ok_json(&json!({
                        "ok": true,
                        "service_running": true,
                    }));
                }
                let me = s.clone();
                let _ = thread::spawn(move || {
                    thread::sleep(Duration::from_millis(80));
                    me.request_shutdown();
                });
                HttpResponse::ok_json(&json!({ "ok": true }))
            }

            _ => HttpResponse::err_json(404, "not found"),
        }
    }
}

fn sync_engine_after_presets_change(
    s: &AppState,
    old_carriers: &std::collections::BTreeMap<String, String>,
) {
    s.engine.reload(s.engine.config());
    let eff = s.engine.effective_config();
    s.self_service.update_base_url(&eff.self_service_url);
    s.store.set_carriers(eff.carriers.clone());
    if *old_carriers != eff.carriers {
        let (accounts, warning) = s.store.load_views();
        let carrier_options = default_carrier_options(&eff.carriers);
        s.bus.publish_json(
            "accounts",
            &json!({
                "accounts": accounts,
                "warning": warning,
                "carrier_options": carrier_options,
            }),
        );
    }
}

fn account_label(a: &halcyon_core::accounts::Account) -> String {
    let n = a.name.trim();
    if !n.is_empty() {
        n.to_string()
    } else {
        a.bare_id().to_string()
    }
}

fn pick_selfservice_account(
    s: &AppState,
    index: Option<usize>,
    uid: Option<&str>,
) -> Result<(String, String, String), String> {
    let (list, _) = s.store.load();
    if list.is_empty() {
        return Err("尚未添加账号".to_string());
    }
    if let Some(i) = index {
        if let Some(a) = list.get(i) {
            return Ok((a.bare_id().to_string(), a.password.clone(), account_label(a)));
        }
        return Err("指定账号序号不存在".to_string());
    }
    if let Some(u) = uid.map(str::trim).filter(|v| !v.is_empty()) {
        if let Some(a) = list.iter().find(|a| a.matches_uid(u)) {
            return Ok((a.bare_id().to_string(), a.password.clone(), account_label(a)));
        }
    }
    let st = s.engine.status();
    if !st.account_full.is_empty() {
        if let Some(a) = list.iter().find(|a| a.matches_uid(&st.account_full)) {
            return Ok((a.bare_id().to_string(), a.password.clone(), account_label(a)));
        }
    }
    Ok((
        list[0].bare_id().to_string(),
        list[0].password.clone(),
        account_label(&list[0]),
    ))
}

pub fn run_daemon(opts: DaemonOptions) -> i32 {
    let _ = fs::create_dir_all(&opts.data_dir);

    // Non-service desktop start: check if another daemon (or Windows service) is already live.
    if !opts.is_service && !opts.allow_multi {
        if let Some(client) = IpcClient::from_dir(&opts.data_dir) {
            let info = client.info().clone();
            if info.mode == "service" {
                #[cfg(windows)]
                if !opts.headless {
                    return run_service_tray_frontend(opts, info);
                }
                if opts.open_ui_on_start {
                    #[cfg(windows)]
                    {
                        let (cfg, _) = Config::load_read_only(&opts.data_dir.join("config.json"));
                        crate::webview::run_window(&opts.data_dir, &info, false, None, &cfg.ui_theme);
                    }
                }
                return 0;
            }
            if opts.open_ui_on_start {
                #[cfg(windows)]
                {
                    if !platform::single::signal_show_ui() {
                        let _ = client.post_json("/api/open-ui", &json!({}));
                    }
                }
            }
            return 0;
        }
    }

    let _single_guard = if !opts.is_service && !opts.allow_multi {
        match platform::acquire_single_instance(&opts.data_dir) {
            Some(g) => Some(g),
            None => {
                #[cfg(windows)]
                if opts.open_ui_on_start {
                    let _ = platform::single::signal_show_ui();
                }
                #[cfg(not(windows))]
                if opts.console_log {
                    eprintln!(
                        "Halcyon 已在运行（数据目录：{}）；如需强制多开请附加 --allow-multi。",
                        opts.data_dir.display()
                    );
                }
                return 0;
            }
        }
    } else {
        None
    };

    let cfg_path = opts.data_dir.join("config.json");
    let (cfg, cfg_err) = Config::load(&cfg_path);
    let log = Arc::new(Logger::new(Some(opts.data_dir.join("halcyon.log"))));
    log.set_console(opts.console_log);
    let mode_str: &'static str = if opts.is_service { "service" } else { "user" };
    log.info(format!(
        "Halcyon v{VERSION} 启动（模式={mode_str}，数据目录={}）",
        opts.data_dir.display()
    ));
    if let Some(e) = cfg_err {
        log.warn(format!("加载 config.json 异常（已使用默认值）：{e}"));
    }

    let preset_report = presets::configure_external_dir(&opts.data_dir.join("presets"));
    if preset_report.external_count > 0 {
        log.info(format!(
            "已加载外部预设 {} 条（覆盖内置 {} 条，总计 {} 条）",
            preset_report.external_count, preset_report.override_count, preset_report.total_count
        ));
    }
    for w in &preset_report.warnings {
        log.warn(format!("外部预设警告：{w}"));
    }

    let store = make_account_store(&opts.data_dir, opts.is_service);
    if !opts.is_service {
        store.ensure_exists();
    }
    store.set_carriers(cfg.carriers.clone());

    let net_info = platform::net_info_provider();
    let resolver = Arc::new(NetAddrResolver::new(
        cfg.portal_host.clone(),
        cfg.portal_port,
        cfg.wlan_user_ip.clone(),
        cfg.wlan_user_mac.clone(),
        net_info.clone(),
    ));
    let bus = Arc::new(EventBus::new());
    let notifier = if opts.is_service {
        DaemonNotifier::ServiceBus(Arc::new(ServiceBusNotifier::new(
            bus.clone(),
            cfg.notify_enabled,
        )))
    } else {
        DaemonNotifier::Local(platform::create_notifier(
            log.clone(),
            &opts.data_dir,
            cfg.notify_enabled,
        ))
    };
    let engine = Arc::new(LoginEngine::new(
        cfg.clone(),
        store.clone(),
        resolver,
        log.clone(),
        notifier.as_notifier(),
    ));
    let status_port = env_status_port();
    if status_port != 80 {
        engine.set_tuning(Duration::from_secs(3), Duration::from_millis(500), status_port);
    }

    let self_service = Arc::new(SelfServiceClient::new(&engine.effective_config().self_service_url));
    engine.set_self_service(self_service.clone());
    engine.set_hooks_allowed(!opts.is_service);
    {
        let bus_lb = bus.clone();
        engine.set_low_balance_callback(Arc::new(move |alert| {
            bus_lb.publish_json("low_balance", &alert);
        }));
    }
    let traffic = Arc::new(TrafficMonitor::new(TRAFFIC_HISTORY_CAP, platform::counter_reader()));
    let lan = Arc::new(LanMonitor::new(
        platform::lan_platform(),
        Arc::new(PeerHttpClient::new()),
    ));
    let ui_mgr = UiChildManager::new(opts.exe_path.clone(), opts.data_dir.clone(), cfg.ui_theme.clone());
    let shutdown = ShutdownGate::new();
    let web_auth = Arc::new(WebAuthManager::new(
        cfg.web_password_hash.clone(),
        cfg.web_session_ttl_hours,
    ));

    let state = Arc::new(AppState {
        data_dir: opts.data_dir.clone(),
        exe_path: opts.exe_path.clone(),
        cfg_path,
        mode: mode_str,
        status_port,
        log: log.clone(),
        notifier,
        store,
        net_info,
        engine: engine.clone(),
        self_service,
        traffic,
        lan,
        started_at: Instant::now(),
        bus: bus.clone(),
        web_auth: web_auth.clone(),
        web_server: Mutex::new(None),
        web_listen_active: Mutex::new(None),
        ui_mgr: ui_mgr.clone(),
        shutdown: shutdown.clone(),
        #[cfg(windows)]
        tray_tx: Mutex::new(None),
        last_session: Mutex::new(None),
        last_session_at: Mutex::new(None),
        session_syncing: AtomicBool::new(false),
        last_self_service: Mutex::new(None),
        last_self_service_label: Mutex::new(None),
        last_discovery: Mutex::new(None),
        last_diag: Mutex::new(None),
        last_update: Mutex::new(None),
        update_installing: AtomicBool::new(false),
        cfg_lock: Mutex::new(()),
    });

    let handler: Arc<dyn RequestHandler> = Arc::new(ApiHandler { state: state.clone() });
    let ipc_server = match IpcServer::start(handler.clone(), bus.clone(), None) {
        Ok(s) => s,
        Err(e) => {
            log.error(format!("启动本机 IPC 服务失败：{e}"));
            return 1;
        }
    };
    let ipc_info = IpcInfo {
        port: ipc_server.port(),
        token: ipc_server.token().to_string(),
        mode: mode_str.to_string(),
        pid: std::process::id(),
        version: VERSION.to_string(),
        started_at_unix: now_unix_secs(),
    };
    let restrict_opt = platform::ipc_file_restrictor(&opts.data_dir, opts.is_service);
    let write_res = if let Some(ref r) = restrict_opt {
        let cb = |p: &Path| r(p);
        ipc_info.write(&opts.data_dir, Some(&cb))
    } else {
        ipc_info.write(&opts.data_dir, None)
    };
    if let Err(e) = write_res {
        log.error(format!("写入 .ipc.json 失败：{e}"));
        ipc_server.stop();
        return 1;
    }

    // Optional LAN Web management panel (requires PBKDF2 password hash; never crashes daemon).
    let effective_web_listen = opts
        .web_listen_override
        .as_deref()
        .unwrap_or(&cfg.web_listen)
        .trim()
        .to_string();
    if !effective_web_listen.is_empty() {
        match validate_web_listen_addr(&effective_web_listen) {
            Ok(Some(bind_addr)) => match WebServer::start(
                bind_addr,
                handler.clone(),
                bus.clone(),
                web_auth.clone(),
                VERSION.to_string(),
            ) {
                Ok(ws) => {
                    let bound = ws.addr().to_string();
                    *state.web_server.lock().unwrap() = Some(ws);
                    *state.web_listen_active.lock().unwrap() = Some(bound.clone());
                    log.ok(format!(
                        "局域网 Web 管理面板已启动：http://{bound}/（仅限可信内网使用）"
                    ));
                }
                Err(e) => {
                    if !web_auth.has_password() {
                        log.warn(format!(
                            "局域网 Web 管理面板未启动（{effective_web_listen}）：尚未设置管理口令，请先执行 `halcyon web passwd` 设置口令后重启守护进程。"
                        ));
                    } else {
                        log.error(format!(
                            "启动局域网 Web 管理面板失败（{effective_web_listen}）：{e}"
                        ));
                    }
                }
            },
            Ok(None) => {}
            Err(e) => {
                log.error(format!("web_listen 配置无效（已跳过启动局域网 Web 面板）：{e}"));
            }
        }
    }

    // Bridge engine status changes to SSE (+ Windows tray + /drcom/chkstatus sync).
    let (sub_id, sub_rx) = engine.subscribe();
    let st_bridge = state.clone();
    let _ = thread::Builder::new()
        .name("status-bridge".into())
        .spawn(move || {
            let mut prev_state = String::new();
            let mut prev_profile = String::new();
            for st in sub_rx {
                let eff = st_bridge.engine.effective_config();
                st_bridge.self_service.update_base_url(&eff.self_service_url);
                st_bridge.bus.publish_json("status", &st);
                #[cfg(windows)]
                if let Some(ref tx) = *st_bridge.tray_tx.lock().unwrap() {
                    let _ = tx.try_send(TrayUpdate::Status(Box::new(st.clone())));
                }
                let profile_changed = prev_profile != st.active_profile_id;
                if st.state == "online" {
                    if prev_state != "online"
                        || profile_changed
                        || st.account_full.is_empty()
                        || st.ip.is_empty()
                    {
                        st_bridge.trigger_chkstatus_sync(profile_changed);
                    }
                } else if prev_state == "online" {
                    *st_bridge.last_session.lock().unwrap() = None;
                    st_bridge.bus.publish("session", "null".to_string());
                }
                prev_state = st.state;
                prev_profile = st.active_profile_id;
            }
        });

    // Bridge log lines to SSE.
    let (log_sub_id, log_rx) = log.subscribe();
    let bus_log = bus.clone();
    let _ = thread::Builder::new()
        .name("log-bridge".into())
        .spawn(move || {
            for line in log_rx {
                bus_log.publish_json("log", &line);
            }
        });

    // OS network/power & Unix signal watchers (zero polling).
    #[cfg(windows)]
    {
        let eng_net = engine.clone();
        platform::sysmon::start_network_and_power_watcher(move |reason| {
            eng_net.trigger_network_event(&reason);
        });
    }
    {
        let eng_net = engine.clone();
        platform::start_linux_net_watcher(move |reason| {
            eng_net.trigger_network_event(&reason);
        });
    }
    {
        let sd = shutdown.clone();
        let log_sig = log.clone();
        platform::start_unix_signal_watcher(move || {
            log_sig.info("收到终止信号（SIGINT/SIGTERM），正在优雅退出…");
            sd.trigger();
        });
    }

    // Start blocking engine loop in background thread.
    let eng_thread_ref = engine.clone();
    let eng_handle = thread::Builder::new()
        .name("login-engine".into())
        .spawn(move || eng_thread_ref.run())
        .ok();

    // Service stop watcher (zero polling via Condvar).
    #[cfg(windows)]
    if opts.is_service {
        let st_stop = state.clone();
        let _ = thread::Builder::new()
            .name("svc-stop-wait".into())
            .spawn(move || {
                platform::service::wait_for_stop();
                st_stop.request_shutdown();
            });
    }

    // Apply EcoQoS & trim startup working set on the persistent daemon.
    platform::enter_background_efficiency();

    #[cfg(windows)]
    let run_with_tray = !opts.headless && !opts.is_service;
    #[cfg(not(windows))]
    let run_with_tray = false;

    if run_with_tray {
        #[cfg(windows)]
        {
            let (tx, rx) = std::sync::mpsc::sync_channel::<TrayUpdate>(32);
            *state.tray_tx.lock().unwrap() = Some(tx);

            let ui_show = ui_mgr.clone();
            platform::single::spawn_show_ui_watcher(move || {
                ui_show.open_ui();
            });

            if opts.open_ui_on_start {
                ui_mgr.open_ui();
            }

            let ui_toggle = ui_mgr.clone();
            let ui_open = ui_mgr.clone();
            let eng_login = engine.clone();
            let eng_logout = engine.clone();
            let st_quit = state.clone();
            let log_ready = log.clone();
            let cb = TrayCallbacks {
                on_toggle_panel: Arc::new(move |ax, ay| ui_toggle.toggle_panel(ax, ay)),
                on_open_ui: Arc::new(move || ui_open.open_ui()),
                on_login: Arc::new(move |force| eng_login.kick(force)),
                on_logout: Arc::new(move || eng_logout.request_logout_and_pause()),
                on_quit: Arc::new(move || st_quit.request_shutdown()),
            };
            tray::run_tray(engine.status(), rx, cb, move |ok| {
                if !ok {
                    log_ready.warn("创建系统托盘图标失败（可能处于受限/无桌面会话），守护仍在后台运行。");
                }
            });
        }
    } else {
        shutdown.wait();
    }

    // Clean shutdown.
    ui_mgr.close_all();
    engine.stop();
    engine.unsubscribe(sub_id);
    log.unsubscribe(log_sub_id);
    if let Some(ws) = state.web_server.lock().unwrap().take() {
        ws.stop();
    }
    ipc_server.stop();
    IpcInfo::remove_if_owned(&opts.data_dir, &ipc_info.token);
    if let Some(h) = eng_handle {
        let _ = h.join();
    }
    log.info("Halcyon 守护进程已退出。");
    0
}

#[cfg(windows)]
fn run_service_tray_frontend(opts: DaemonOptions, initial_info: IpcInfo) -> i32 {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpStream;

    let _single = match platform::single::acquire() {
        Some(g) => g,
        None => {
            if opts.open_ui_on_start {
                let _ = platform::single::signal_show_ui();
            }
            return 0;
        }
    };

    let (cfg, _) = Config::load_read_only(&opts.data_dir.join("config.json"));
    let ui_mgr = UiChildManager::new(opts.exe_path.clone(), opts.data_dir.clone(), cfg.ui_theme);
    let client = IpcClient::new(initial_info.clone());
    let initial_status: EngineStatus = client
        .get_json("/api/status")
        .ok()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or(EngineStatus {
            state: "starting".into(),
            state_text: "连接服务中".into(),
            account: String::new(),
            account_full: String::new(),
            account_text: "未登录".into(),
            ip: String::new(),
            portal: String::new(),
            protocol: String::new(),
            interval: 60,
            cooldown_sec: 0,
            last_check_unix: None,
            last_attempts: Vec::new(),
            accounts: 0,
            paused: false,
            active_profile_id: String::new(),
            active_profile_name: String::new(),
            profile_silent: false,
            profile_reason: String::new(),
            quiet_active: false,
            quiet_resume_unix: None,
            quiet_reason: String::new(),
            follow_master: false,
            follow_master_url: String::new(),
            follow_master_state: String::new(),
            follow_master_text: String::new(),
            follow_master_host: String::new(),
            follow_local_online: None,
        });

    let (tx, rx) = std::sync::mpsc::sync_channel::<TrayUpdate>(32);
    let stopped = Arc::new(AtomicBool::new(false));
    let shared_info = Arc::new(Mutex::new(initial_info));

    let sse_tx = tx.clone();
    let sse_stop = stopped.clone();
    let sse_dir = opts.data_dir.clone();
    let sse_info = shared_info.clone();
    let sse_ui = ui_mgr.clone();
    let _ = thread::Builder::new()
        .name("service-tray-sse".into())
        .spawn(move || {
            while !sse_stop.load(Ordering::SeqCst) {
                let info = sse_info.lock().unwrap().clone();
                let addr = format!("127.0.0.1:{}", info.port);
                if let Ok(mut stream) = TcpStream::connect(&addr) {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(75)));
                    let req = format!(
                        "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n\r\n",
                        info.token
                    );
                    if stream.write_all(req.as_bytes()).is_ok() && stream.flush().is_ok() {
                        let mut reader = BufReader::new(stream);
                        let mut line = String::new();
                        // Skip HTTP response headers.
                        loop {
                            line.clear();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                break;
                            }
                            if line.trim().is_empty() {
                                break;
                            }
                        }
                        let mut ev_name = String::new();
                        while !sse_stop.load(Ordering::SeqCst) {
                            line.clear();
                            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                                break;
                            }
                            let t = line.trim_end_matches(['\r', '\n']);
                            if let Some(rest) = t.strip_prefix("event:") {
                                ev_name = rest.trim().to_string();
                            } else if let Some(rest) = t.strip_prefix("data:") {
                                let data = rest.trim();
                                match ev_name.as_str() {
                                    "status" => {
                                        if let Ok(st) = serde_json::from_str::<EngineStatus>(data) {
                                            let _ = sse_tx.try_send(TrayUpdate::Status(Box::new(st)));
                                        }
                                    }
                                    "open-ui" => sse_ui.open_ui(),
                                    "config" => {
                                        if let Ok(c) = serde_json::from_str::<Config>(data) {
                                            sse_ui.set_theme(&c.ui_theme);
                                        }
                                    }
                                    "notify" => {
                                        #[derive(Deserialize)]
                                        struct NotifyPayload {
                                            #[serde(default)]
                                            accent: String,
                                            #[serde(default)]
                                            title: String,
                                            #[serde(default)]
                                            lines: Vec<String>,
                                        }
                                        if let Ok(np) = serde_json::from_str::<NotifyPayload>(data) {
                                            let dir = sse_dir.clone();
                                            let _ = thread::Builder::new()
                                                .name("svc-tray-toast".into())
                                                .spawn(move || {
                                                    let accent = if np.accent.is_empty() {
                                                        "blue"
                                                    } else {
                                                        np.accent.as_str()
                                                    };
                                                    let body = np.lines.join("\n");
                                                    let _ = crate::platform::notify::send_toast_now(
                                                        &dir,
                                                        accent,
                                                        &np.title,
                                                        &body,
                                                    );
                                                });
                                        }
                                    }
                                    "quit-tray" | "shutdown" => {
                                        sse_stop.store(true, Ordering::SeqCst);
                                        let _ = sse_tx.try_send(TrayUpdate::Quit);
                                        break;
                                    }
                                    _ => {}
                                }
                            } else if t.is_empty() {
                                ev_name.clear();
                            }
                        }
                    }
                }
                if sse_stop.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_secs(2));
                if let Some(fresh) = IpcClient::from_dir(&sse_dir) {
                    let fi = fresh.info().clone();
                    if fi.mode == "service" {
                        *sse_info.lock().unwrap() = fi;
                        if let Ok(v) = fresh.get_json("/api/status") {
                            if let Ok(st) = serde_json::from_value::<EngineStatus>(v) {
                                let _ = sse_tx.try_send(TrayUpdate::Status(Box::new(st)));
                            }
                        }
                    }
                } else if !platform::query_service_status().running {
                    let _ = sse_tx.try_send(TrayUpdate::Quit);
                    break;
                }
            }
        });

    let ui_show = ui_mgr.clone();
    platform::single::spawn_show_ui_watcher(move || ui_show.open_ui());
    if opts.open_ui_on_start {
        ui_mgr.open_ui();
    }

    platform::enter_background_efficiency();

    let ui_toggle = ui_mgr.clone();
    let ui_open = ui_mgr.clone();
    let info_login = shared_info.clone();
    let info_logout = shared_info.clone();
    let stop_quit = stopped.clone();
    let ui_quit = ui_mgr.clone();
    let cb = TrayCallbacks {
        on_toggle_panel: Arc::new(move |ax, ay| ui_toggle.toggle_panel(ax, ay)),
        on_open_ui: Arc::new(move || ui_open.open_ui()),
        on_login: Arc::new(move |force| {
            let i = info_login.lock().unwrap().clone();
            let _ = thread::spawn(move || {
                let _ = IpcClient::new(i).post_json("/api/login", &json!({ "force": force }));
            });
        }),
        on_logout: Arc::new(move || {
            let i = info_logout.lock().unwrap().clone();
            let _ = thread::spawn(move || {
                let _ = IpcClient::new(i).post_json("/api/logout", &json!({}));
            });
        }),
        on_quit: Arc::new(move || {
            stop_quit.store(true, Ordering::SeqCst);
            ui_quit.close_all();
        }),
    };
    tray::run_tray(initial_status, rx, cb, |_| {});
    stopped.store(true, Ordering::SeqCst);
    ui_mgr.close_all();
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use halcyon_core::selfservice::SelfServiceAccountInfo;
    use halcyon_core::util::random_hex;

    struct DummyNetInfo;
    impl NetInfoProvider for DummyNetInfo {}

    fn make_test_handler(mode: &'static str, cfg: Config) -> (PathBuf, ApiHandler) {
        let dir = std::env::temp_dir().join(format!("cn_rt_api_{}", random_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");
        let mut cfg_copy = cfg;
        cfg_copy.save(&cfg_path).unwrap();

        let log = Arc::new(Logger::new(None));
        let bus = Arc::new(EventBus::new());
        let store = Arc::new(AccountStore::new(
            dir.join("accounts.txt"),
            Arc::new(PlaintextProtector),
            None,
        ));
        let net_info: Arc<dyn NetInfoProvider> = Arc::new(DummyNetInfo);
        let resolver = Arc::new(NetAddrResolver::new(
            cfg_copy.portal_host.clone(),
            cfg_copy.portal_port,
            cfg_copy.wlan_user_ip.clone(),
            cfg_copy.wlan_user_mac.clone(),
            net_info.clone(),
        ));
        let notifier = DaemonNotifier::ServiceBus(Arc::new(ServiceBusNotifier::new(
            bus.clone(),
            false,
        )));
        let engine = Arc::new(LoginEngine::new(
            cfg_copy.clone(),
            store.clone(),
            resolver,
            log.clone(),
            notifier.as_notifier(),
        ));
        let self_service = Arc::new(SelfServiceClient::new(&cfg_copy.self_service_url));
        engine.set_self_service(self_service.clone());
        engine.set_hooks_allowed(mode != "service");
        let bus_lb = bus.clone();
        engine.set_low_balance_callback(Arc::new(move |alert| {
            bus_lb.publish_json("low_balance", &alert);
        }));
        let traffic = Arc::new(TrafficMonitor::new(TRAFFIC_HISTORY_CAP, platform::counter_reader()));
        let lan = Arc::new(LanMonitor::new(
            Arc::new(halcyon_core::lan::NoopLanPlatform),
            Arc::new(PeerHttpClient::new()),
        ));
        let ui_mgr = UiChildManager::new(PathBuf::from("Halcyon.exe"), dir.clone(), "light".into());
        let shutdown = ShutdownGate::new();
        let web_auth = Arc::new(WebAuthManager::new(
            cfg_copy.web_password_hash.clone(),
            cfg_copy.web_session_ttl_hours,
        ));

        let state = Arc::new(AppState {
            data_dir: dir.clone(),
            exe_path: PathBuf::from("Halcyon.exe"),
            cfg_path,
            mode,
            status_port: 80,
            log,
            notifier,
            store,
            net_info,
            engine,
            self_service,
            traffic,
            lan,
            started_at: Instant::now(),
            bus,
            web_auth,
            web_server: Mutex::new(None),
            web_listen_active: Mutex::new(None),
            ui_mgr,
            shutdown,
            #[cfg(windows)]
            tray_tx: Mutex::new(None),
            last_session: Mutex::new(None),
            last_session_at: Mutex::new(None),
            session_syncing: AtomicBool::new(false),
            last_self_service: Mutex::new(None),
            last_self_service_label: Mutex::new(None),
            last_discovery: Mutex::new(None),
            last_diag: Mutex::new(None),
            last_update: Mutex::new(None),
            update_installing: AtomicBool::new(false),
            cfg_lock: Mutex::new(()),
        });
        (dir, ApiHandler { state })
    }

    fn make_req(method: &str, path: &str, body: Value) -> HttpRequest {
        HttpRequest {
            method: method.into(),
            path: path.into(),
            query: HashMap::new(),
            headers: HashMap::new(),
            body: if method == "GET" {
                Vec::new()
            } else {
                serde_json::to_vec(&body).unwrap()
            },
            is_remote_web: false,
            peer_ip: None,
        }
    }

    fn make_remote_req(method: &str, path: &str, body: Value) -> HttpRequest {
        let mut req = make_req(method, path, body);
        req.is_remote_web = true;
        req.peer_ip = Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 88)));
        req
    }

    #[test]
    fn hooks_test_returns_403_in_service_mode() {
        let (dir, handler) = make_test_handler("service", Config::default());
        let resp = handler.handle(&make_req(
            "POST",
            "/api/hooks/test",
            json!({ "event": "login", "path": "C:\\nonexistent.cmd" }),
        ));
        assert_eq!(resp.status, 403);
        let body: Value = serde_json::from_slice(&resp.body).unwrap();
        assert!(body["error"].as_str().unwrap_or("").contains("系统服务模式"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hooks_test_validates_and_runs_in_user_mode() {
        let (dir, handler) = make_test_handler("user", Config::default());

        // Invalid event -> 400
        let bad_ev = handler.handle(&make_req(
            "POST",
            "/api/hooks/test",
            json!({ "event": "bogus" }),
        ));
        assert_eq!(bad_ev.status, 400);

        // Missing path & empty config path -> 400
        let empty_path = handler.handle(&make_req(
            "POST",
            "/api/hooks/test",
            json!({ "event": "login" }),
        ));
        assert_eq!(empty_path.status, 400);

        // Real tiny script -> 200 ok
        #[cfg(windows)]
        let script = {
            let p = dir.join("hook_ok.cmd");
            fs::write(&p, "@echo off\r\necho EV=%HALCYON_EVENT% REASON=%HALCYON_REASON%\r\n").unwrap();
            p
        };
        #[cfg(not(windows))]
        let script = {
            use std::os::unix::fs::PermissionsExt;
            let p = dir.join("hook_ok.sh");
            fs::write(&p, "#!/bin/sh\necho EV=$HALCYON_EVENT REASON=$HALCYON_REASON\n").unwrap();
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).unwrap();
            p
        };

        let ok_resp = handler.handle(&make_req(
            "POST",
            "/api/hooks/test",
            json!({
                "event": "login",
                "path": script.display().to_string(),
                "timeout_sec": 10
            }),
        ));
        assert_eq!(ok_resp.status, 200);
        let body: Value = serde_json::from_slice(&ok_resp.body).unwrap();
        assert_eq!(body["ok"], Value::Bool(true));
        let out = body["output"].as_str().unwrap_or("");
        assert!(out.contains("EV=login"), "unexpected hook output: {out}");
        assert!(out.contains("REASON=manual test"), "unexpected hook output: {out}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn service_mode_config_post_blocks_hook_modifications() {
        let init_cfg = Config {
            hook_on_login: "C:\\existing.cmd".into(),
            hook_timeout_sec: 20,
            ..Default::default()
        };
        let (dir, handler) = make_test_handler("service", init_cfg);

        let resp = handler.handle(&make_req(
            "POST",
            "/api/config",
            json!({
                "quiet_hours_enabled": true,
                "hook_on_login": "C:\\evil.cmd",
                "hook_on_offline": "C:\\evil2.cmd",
                "hook_timeout_sec": 99
            }),
        ));
        assert_eq!(resp.status, 200);
        let cfg = handler.state.engine.config();
        assert!(cfg.quiet_hours_enabled);
        assert_eq!(cfg.hook_on_login, "C:\\existing.cmd");
        assert_eq!(cfg.hook_on_offline, "");
        assert_eq!(cfg.hook_timeout_sec, 20);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bootstrap_exposes_hooks_allowed_and_low_balance_alert() {
        let cfg_user = Config {
            low_balance_enabled: true,
            low_balance_threshold: 20.0,
            ..Default::default()
        };
        let (dir_u, h_user) = make_test_handler("user", cfg_user);
        let (dir_s, h_svc) = make_test_handler("service", Config::default());

        let b_svc: Value =
            serde_json::from_slice(&h_svc.handle(&make_req("GET", "/api/bootstrap", json!({}))).body)
                .unwrap();
        assert_eq!(b_svc["hooks_allowed"], Value::Bool(false));
        assert!(b_svc["low_balance_alert"].is_null());

        let b_u1: Value =
            serde_json::from_slice(&h_user.handle(&make_req("GET", "/api/bootstrap", json!({}))).body)
                .unwrap();
        assert_eq!(b_u1["hooks_allowed"], Value::Bool(true));
        assert!(b_u1["low_balance_alert"].is_null());

        let info = SelfServiceAccountInfo {
            user_name: "20260001".into(),
            real_name: String::new(),
            left_money: 8.5,
            status_text: "正常".into(),
            is_stopped: false,
            stop_reason: String::new(),
            package_name: String::new(),
            max_devices: 2,
            left_flow_kb: 0,
            use_flow_kb: 0,
            online_devices: Vec::new(),
            login_history: Vec::new(),
            history_devices: Vec::new(),
            history_source: String::new(),
            fetched_at_unix: now_unix_secs(),
        };
        h_user.state.engine.evaluate_self_service_balance("主账号", &info);

        let b_u2: Value =
            serde_json::from_slice(&h_user.handle(&make_req("GET", "/api/bootstrap", json!({}))).body)
                .unwrap();
        assert_eq!(b_u2["low_balance_alert"]["active"], Value::Bool(true));
        assert_eq!(b_u2["low_balance_alert"]["account_name"], Value::String("主账号".into()));

        // Disabling low_balance_enabled via POST /api/config clears the active alert.
        let r_off = h_user.handle(&make_req(
            "POST",
            "/api/config",
            json!({ "low_balance_enabled": false }),
        ));
        assert_eq!(r_off.status, 200);
        let b_u3: Value =
            serde_json::from_slice(&h_user.handle(&make_req("GET", "/api/bootstrap", json!({}))).body)
                .unwrap();
        assert!(b_u3["low_balance_alert"].is_null());

        let _ = fs::remove_dir_all(&dir_u);
        let _ = fs::remove_dir_all(&dir_s);
    }

    #[cfg(windows)]
    #[test]
    fn service_migrate_roundtrips_user_dpapi_to_machine_dpapi_readonly() {
        let base = std::env::temp_dir().join(format!("cn_svc_mig_{}", random_hex(6)));
        let src = base.join("legacy");
        let dst = base.join("service_dir");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dst).unwrap();

        // Prepare legacy WinUI-style config + current-user DPAPI encrypted accounts.txt
        fs::write(
            src.join("config.json"),
            r#"{"portal_host":"10.1.2.3","portal_port":801,"self_service_url":"http://10.1.2.4","hook_on_login":"C:\\user\\login.cmd","hook_on_offline":"C:\\user\\offline.cmd"}"#,
        )
        .unwrap();
        let legacy_store = AccountStore::new(
            src.join("accounts.txt"),
            platform::user_password_protector(),
            None,
        );
        legacy_store
            .save_inputs(&[AccountInput {
                id: "20260001".into(),
                carrier: "中国联通".into(),
                password: "test-secret-pwd!".into(),
                name: "主账号".into(),
                keep_password: false,
                prev_id: String::new(),
            }])
            .unwrap();
        let legacy_bytes_before = fs::read(src.join("accounts.txt")).unwrap();
        assert!(
            String::from_utf8_lossy(&legacy_bytes_before).contains("dpapi:"),
            "legacy accounts.txt should be user-DPAPI encrypted"
        );

        let svc_store = AccountStore::new(
            dst.join(crate::platform::service::SERVICE_ACCOUNTS_FILE),
            platform::service_password_protector(),
            None,
        );

        // Calling migrate_for_service without user-decrypted accounts must refuse dpapi: honestly
        let fail_res = migrate_for_service(&src, &dst, &svc_store, None, None);
        assert!(!fail_res.ok);
        assert!(fail_res.error.contains("DPAPI"));

        // User-session decrypt + service re-encrypt into service-accounts.txt
        let (acc_inputs, warn) = prepare_user_migrate_accounts(&src);
        let list = acc_inputs.expect("decrypted inputs");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].password, "test-secret-pwd!");

        let ok_res = migrate_for_service(&src, &dst, &svc_store, Some(&list), warn.as_deref());
        assert!(ok_res.ok && ok_res.imported_config && ok_res.imported_accounts);

        // Migrated service config must strip hook paths to prevent privilege escalation
        let (migrated_cfg, migrated_err) = Config::load_read_only(&dst.join("config.json"));
        assert!(migrated_err.is_none());
        assert!(migrated_cfg.hook_on_login.is_empty());
        assert!(migrated_cfg.hook_on_offline.is_empty());

        // Legacy source file must remain byte-for-byte untouched
        assert_eq!(fs::read(src.join("accounts.txt")).unwrap(), legacy_bytes_before);

        // Service store must decrypt from service-accounts.txt (dpapi-lm:)
        let svc_raw = fs::read_to_string(dst.join(crate::platform::service::SERVICE_ACCOUNTS_FILE)).unwrap();
        assert!(svc_raw.contains("dpapi-lm:"));
        assert!(!svc_raw.contains("test-secret-pwd!"));
        let (loaded, load_warn) = svc_store.load();
        assert!(load_warn.is_none());
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, "20260001");
        assert_eq!(loaded[0].password, "test-secret-pwd!");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn service_mode_blocks_update_install() {
        let (dir, handler) = make_test_handler("service", Config::default());
        let resp = handler.handle(&make_req("POST", "/api/update/install", json!({})));
        assert_eq!(resp.status, 403);
        let body: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body.get("ok").and_then(|v| v.as_bool()), Some(false));

        let open_resp = handler.handle(&make_req(
            "POST",
            "/api/open-url",
            json!({ "url": "https://github.com/likeisall/Halcyon/releases" }),
        ));
        assert_eq!(open_resp.status, 403);
        let open_body: Value = serde_json::from_slice(&open_resp.body).unwrap();
        assert_eq!(open_body.get("ok").and_then(|v| v.as_bool()), Some(false));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn scoop_data_dir_and_install_kind_detection() {
        let base = std::env::temp_dir().join(format!("cn_scoop_test_{}", random_hex(6)));
        let app_dir = base.join("scoop").join("apps").join("halcyon").join("3.1.0");
        let persist_data = app_dir.join("data");
        fs::create_dir_all(&persist_data).unwrap();
        fs::write(app_dir.join("manifest.json"), "{}").unwrap();

        assert_eq!(resolve_data_dir_from_exe_dir(&app_dir), persist_data);
        assert!(platform::is_scoop_dir(&app_dir));
        #[cfg(windows)]
        assert_eq!(
            platform::detect_install_kind(&app_dir.join("Halcyon.exe")),
            platform::InstallKind::Scoop
        );

        // If legacy config.json already sits in app root, preserve root dir instead of switching.
        fs::write(app_dir.join("config.json"), "{}").unwrap();
        assert_eq!(resolve_data_dir_from_exe_dir(&app_dir), app_dir);

        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn presets_api_validate_import_reload_export_and_remove() {
        let cfg = Config {
            protocol: "srun".into(),
            portal_scheme: "http".into(),
            portal_host: "198.51.100.55".into(),
            portal_port: 80,
            ac_id: "3".into(),
            ..Default::default()
        };
        let (dir, handler) = make_test_handler("user", cfg);

        // 1. Reject invalid preset JSON
        let bad = handler.handle(&make_req(
            "POST",
            "/api/presets/validate",
            json!({ "json": "{\"id\":\"bad!id\",\"name\":\"X\",\"protocol\":\"unknown\"}" }),
        ));
        assert_eq!(bad.status, 400);

        // 2. Validate & import a custom external preset
        let preset_json = r#"{
            "id": "api-test-campus",
            "name": "接口测试大学",
            "protocol": "custom",
            "portal_scheme": "http",
            "portal_port": 80,
            "custom_rule": {
                "version": 1,
                "login": {
                    "method": "post",
                    "path": "/auth",
                    "params": { "u": "{{account}}", "p": "{{password}}" },
                    "success_contains": ["OK"]
                }
            }
        }"#;
        let vresp = handler.handle(&make_req(
            "POST",
            "/api/presets/validate",
            json!({ "json": preset_json }),
        ));
        assert_eq!(vresp.status, 200);

        let iresp = handler.handle(&make_req(
            "POST",
            "/api/presets/import",
            json!({ "json": preset_json, "filename": "api-test-campus.json" }),
        ));
        assert_eq!(iresp.status, 200);
        let ibody: Value = serde_json::from_slice(&iresp.body).unwrap();
        assert_eq!(ibody["ok"], Value::Bool(true));
        assert_eq!(ibody["saved_file"], "api-test-campus.json");
        assert_eq!(ibody["meta"]["external_count"], 1);

        // 3. Export current config as clean preset (host hidden by default)
        let eresp = handler.handle(&make_req(
            "POST",
            "/api/presets/export",
            json!({ "id": "my-export", "name": "导出测试校", "include_host": false }),
        ));
        assert_eq!(eresp.status, 200);
        let ebody: Value = serde_json::from_slice(&eresp.body).unwrap();
        assert_eq!(ebody["preset"]["id"], "my-export");
        assert_eq!(ebody["preset"]["ac_id"], "3");
        assert_eq!(ebody["preset"]["portal_host"], "");

        // 4. Remove external preset and verify reload cleans up
        let rresp = handler.handle(&make_req(
            "POST",
            "/api/presets/remove",
            json!({ "id": "api-test-campus" }),
        ));
        assert_eq!(rresp.status, 200);
        let rbody: Value = serde_json::from_slice(&rresp.body).unwrap();
        assert_eq!(rbody["meta"]["external_count"], 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_and_bootstrap_never_leak_web_password_hash() {
        let hash = halcyon_core::webauth::hash_password_with_iterations("MyRouter#2026", 10_000)
            .unwrap();
        let cfg = Config {
            web_listen: "0.0.0.0:17890".into(),
            web_password_hash: hash.clone(),
            ..Default::default()
        };
        let (dir, handler) = make_test_handler("user", cfg);
        let (sse_id, sse_rx) = handler.state.bus.subscribe();

        let cfg_resp = handler.handle(&make_req("GET", "/api/config", json!({})));
        assert_eq!(cfg_resp.status, 200);
        let cfg_text = String::from_utf8_lossy(&cfg_resp.body);
        assert!(!cfg_text.contains(&hash));
        assert!(!cfg_text.contains("pbkdf2-sha256"));

        let boot_resp = handler.handle(&make_remote_req("GET", "/api/bootstrap", json!({})));
        assert_eq!(boot_resp.status, 200);
        let boot_text = String::from_utf8_lossy(&boot_resp.body);
        assert!(!boot_text.contains(&hash));
        assert!(!boot_text.contains("pbkdf2-sha256"));
        let boot_json: Value = serde_json::from_slice(&boot_resp.body).unwrap();
        assert_eq!(boot_json["web_panel"], Value::Bool(true));
        assert_eq!(boot_json["web_password_set"], Value::Bool(true));
        assert_eq!(boot_json["web_listen"], Value::String("0.0.0.0:17890".into()));
        assert_eq!(boot_json["hooks_allowed"], Value::Bool(false));

        let post_resp = handler.handle(&make_remote_req(
            "POST",
            "/api/config",
            json!({ "interval_seconds": 90 }),
        ));
        assert_eq!(post_resp.status, 200);
        let post_text = String::from_utf8_lossy(&post_resp.body);
        assert!(!post_text.contains(&hash));
        assert!(!post_text.contains("pbkdf2-sha256"));

        let sse_msg = sse_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert_eq!(sse_msg.event, "config");
        assert!(!sse_msg.data.contains(&hash));
        assert!(!sse_msg.data.contains("pbkdf2-sha256"));
        handler.state.bus.unsubscribe(sse_id);

        assert_eq!(handler.state.engine.config().web_password_hash, hash);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_web_blocks_dangerous_endpoints_and_hook_mutations() {
        let init_cfg = Config {
            hook_on_login: "/opt/local-login.sh".into(),
            hook_on_offline: "/opt/local-offline.sh".into(),
            hook_timeout_sec: 20,
            web_listen: "192.168.1.1:17890".into(),
            ..Default::default()
        };
        let (dir, handler) = make_test_handler("user", init_cfg);

        for (path, body) in [
            ("/api/hooks/test", json!({ "event": "login", "path": "/bin/sh" })),
            ("/api/quit", json!({})),
            ("/api/open-ui", json!({})),
            ("/api/open-url", json!({ "url": "https://example.com" })),
            ("/api/autostart", json!({ "enabled": true })),
            ("/api/service/install", json!({})),
            ("/api/service/uninstall", json!({})),
            ("/api/update/install", json!({})),
            ("/api/migrate", json!({ "from_dir": "/tmp" })),
        ] {
            let resp = handler.handle(&make_remote_req("POST", path, body));
            assert_eq!(resp.status, 403, "expected 403 on remote POST {path}");
        }

        // Remote /api/diag/export?save=1 (GET & POST) must be blocked with 403 and write no files
        for method in ["GET", "POST"] {
            let mut diag_save = make_remote_req(method, "/api/diag/export", json!({}));
            diag_save.query.insert("save".into(), "1".into());
            let resp = handler.handle(&diag_save);
            assert_eq!(resp.status, 403, "expected 403 on remote {method} /api/diag/export?save=1");
        }
        let mut diag_save_true = make_remote_req("GET", "/api/diag/export", json!({}));
        diag_save_true.query.insert("save".into(), "true".into());
        assert_eq!(handler.handle(&diag_save_true).status, 403);
        let written_diags = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("diag-"))
            .count();
        assert_eq!(written_diags, 0);

        // Hook mutation via POST /api/config must be rejected with 403
        let hook_mut = handler.handle(&make_remote_req(
            "POST",
            "/api/config",
            json!({ "hook_on_login": "/tmp/evil.sh" }),
        ));
        assert_eq!(hook_mut.status, 403);

        let timeout_mut = handler.handle(&make_remote_req(
            "POST",
            "/api/config",
            json!({ "hook_timeout_sec": 99 }),
        ));
        assert_eq!(timeout_mut.status, 403);

        let listen_mut = handler.handle(&make_remote_req(
            "POST",
            "/api/config",
            json!({ "web_listen": "0.0.0.0:9999" }),
        ));
        assert_eq!(listen_mut.status, 403);

        // Verify original hooks & web_listen remain untouched
        let cfg = handler.state.engine.config();
        assert_eq!(cfg.hook_on_login, "/opt/local-login.sh");
        assert_eq!(cfg.hook_on_offline, "/opt/local-offline.sh");
        assert_eq!(cfg.hook_timeout_sec, 20);
        assert_eq!(cfg.web_listen, "192.168.1.1:17890");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_reset_defaults_preserves_web_password_hash_and_web_listen() {
        let hash = halcyon_core::webauth::hash_password_with_iterations("KeepMeSafe#1", 10_000)
            .unwrap();
        let init_cfg = Config {
            interval_seconds: 180,
            hook_on_login: "/opt/local.sh".into(),
            web_listen: "0.0.0.0:17890".into(),
            web_password_hash: hash.clone(),
            ..Default::default()
        };
        let (dir, handler) = make_test_handler("user", init_cfg);

        // Remote reset_defaults preserves password hash, web_listen, AND local hooks
        let r_remote = handler.handle(&make_remote_req(
            "POST",
            "/api/config",
            json!({ "reset_defaults": true }),
        ));
        assert_eq!(r_remote.status, 200);
        let c1 = handler.state.engine.config();
        assert_eq!(c1.interval_seconds, 60);
        assert_eq!(c1.web_password_hash, hash);
        assert_eq!(c1.web_listen, "0.0.0.0:17890");
        assert_eq!(c1.hook_on_login, "/opt/local.sh");

        // Local reset_defaults also preserves password hash & web_listen
        let r_local = handler.handle(&make_req(
            "POST",
            "/api/config",
            json!({ "reset_defaults": true }),
        ));
        assert_eq!(r_local.status, 200);
        let c2 = handler.state.engine.config();
        assert_eq!(c2.web_password_hash, hash);
        assert_eq!(c2.web_listen, "0.0.0.0:17890");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn auth_passwd_and_revoke_all_lifecycle() {
        let init_hash =
            halcyon_core::webauth::hash_password_with_iterations("InitialPass#1", 10_000).unwrap();
        let cfg = Config {
            web_listen: "127.0.0.1:17890".into(),
            web_password_hash: init_hash,
            web_session_ttl_hours: 12,
            ..Default::default()
        };
        let (dir, handler) = make_test_handler("user", cfg);
        *handler.state.web_listen_active.lock().unwrap() = Some("127.0.0.1:17890".into());

        let (old_sid, _) = handler.state.web_auth.create_session_now(None);
        assert!(handler.state.web_auth.verify_session(&old_sid));

        // GET /api/web reports active session and listen addr
        let web_resp = handler.handle(&make_req("GET", "/api/web", json!({})));
        assert_eq!(web_resp.status, 200);
        let web_json: Value = serde_json::from_slice(&web_resp.body).unwrap();
        assert_eq!(web_json["web_password_set"], Value::Bool(true));
        assert_eq!(web_json["active_sessions"], json!(1));
        assert_eq!(web_json["active_listen"], json!("127.0.0.1:17890"));

        // Remote passwd without current_password -> 400
        let missing_cur = handler.handle(&make_remote_req(
            "POST",
            "/api/auth/passwd",
            json!({ "new_password": "NewStrongPass#2" }),
        ));
        assert_eq!(missing_cur.status, 400);

        // Remote passwd with wrong current_password -> 403
        let wrong_cur = handler.handle(&make_remote_req(
            "POST",
            "/api/auth/passwd",
            json!({ "current_password": "WrongPassword!", "new_password": "NewStrongPass#2" }),
        ));
        assert_eq!(wrong_cur.status, 403);
        assert!(handler.state.web_auth.verify_session(&old_sid));

        // Remote passwd with valid current_password -> 200, revokes old session, issues new cookie
        let ok_remote = handler.handle(&make_remote_req(
            "POST",
            "/api/auth/passwd",
            json!({ "current_password": "InitialPass#1", "new_password": "NewStrongPass#2" }),
        ));
        assert_eq!(ok_remote.status, 200);
        assert!(!handler.state.web_auth.verify_session(&old_sid));
        assert!(handler.state.web_auth.verify_current_password("NewStrongPass#2"));
        assert!(!handler.state.web_auth.verify_current_password("InitialPass#1"));
        let cookie_hdr = ok_remote
            .extra_headers
            .iter()
            .find(|(k, _)| *k == "Set-Cookie")
            .map(|(_, v)| v.as_str())
            .expect("Set-Cookie header expected");
        let new_sid = halcyon_core::webauth::parse_cookie_value(
            cookie_hdr,
            halcyon_core::webauth::SESSION_COOKIE_NAME,
        )
        .expect("session cookie value");
        assert!(handler.state.web_auth.verify_session(new_sid));

        // Verify persisted hash on disk matches new password
        let (disk_cfg, disk_err) = Config::load_read_only(&dir.join("config.json"));
        assert!(disk_err.is_none());
        assert!(halcyon_core::webauth::verify_password(
            "NewStrongPass#2",
            &disk_cfg.web_password_hash
        ));

        // Local IPC revoke-all kicks active session
        let rev_resp = handler.handle(&make_req("POST", "/api/auth/revoke-all", json!({})));
        assert_eq!(rev_resp.status, 200);
        assert!(!handler.state.web_auth.verify_session(new_sid));
        assert_eq!(handler.state.web_auth.active_session_count(), 0);

        // Local IPC passwd reset without current_password succeeds
        let ok_local = handler.handle(&make_req(
            "POST",
            "/api/auth/passwd",
            json!({ "new_password": "CliResetPass#3" }),
        ));
        assert_eq!(ok_local.status, 200);
        assert!(handler.state.web_auth.verify_current_password("CliResetPass#3"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unix_system_bin_dir_fallback_logic() {
        assert!(is_unix_system_bin_dir(Path::new("/usr/bin")));
        assert!(is_unix_system_bin_dir(Path::new("/usr/local/bin")));
        assert!(is_unix_system_bin_dir(Path::new("/sbin")));
        assert!(!is_unix_system_bin_dir(Path::new("/opt/halcyon")));

        assert_eq!(
            resolve_unix_data_dir_fallback(true, Some(OsStr::new("/home/u/.config")), Some(OsStr::new("/home/u"))),
            PathBuf::from("/etc/halcyon")
        );
        assert_eq!(
            resolve_unix_data_dir_fallback(false, Some(OsStr::new("/home/u/.xdg")), Some(OsStr::new("/home/u"))),
            PathBuf::from("/home/u/.xdg").join("halcyon")
        );
        assert_eq!(
            resolve_unix_data_dir_fallback(false, None, Some(OsStr::new("/home/u"))),
            PathBuf::from("/home/u").join(".config").join("halcyon")
        );
        assert_eq!(
            resolve_unix_data_dir_fallback(false, None, Some(OsStr::new("/root"))),
            PathBuf::from("/etc/halcyon")
        );
        assert_eq!(
            resolve_unix_data_dir_fallback(false, None, None),
            PathBuf::from("/etc/halcyon")
        );
    }

    #[test]
    fn lan_endpoints_enforce_ssrf_remote_boundary_and_secret_redaction() {
        let cfg = Config {
            lan_master_password: "MasterSecret#99".into(),
            ..Default::default()
        };
        let (dir, handler) = make_test_handler("user", cfg);

        // 1. Add valid LAN node via local IPC
        let add_ok = handler.handle(&make_req(
            "POST",
            "/api/lan/nodes",
            json!({
                "name": "树莓派",
                "url": "192.168.137.42:17921",
                "password": "NodeSecret#42"
            }),
        ));
        assert_eq!(add_ok.status, 200);
        let add_json: Value = serde_json::from_slice(&add_ok.body).unwrap();
        let node_id = add_json["nodes"][0]["id"].as_str().unwrap().to_string();
        assert_eq!(add_json["nodes"][0]["has_password"], json!(true));
        assert!(add_json["nodes"][0].get("password").is_none());

        // 2. Reject public IP / domain SSRF
        let ssrf_pub = handler.handle(&make_req(
            "POST",
            "/api/lan/nodes",
            json!({ "name": "bad", "url": "http://8.8.8.8:17921" }),
        ));
        assert_eq!(ssrf_pub.status, 400);
        let ssrf_dom = handler.handle(&make_req(
            "POST",
            "/api/lan/follow",
            json!({ "enabled": true, "master_url": "http://evil.example:17921" }),
        ));
        assert_eq!(ssrf_dom.status, 400);

        // 3. Remote Web panel cannot mutate nodes, follow-master, or web toggle (403)
        assert_eq!(
            handler
                .handle(&make_remote_req(
                    "POST",
                    "/api/lan/nodes",
                    json!({ "url": "192.168.137.50:17921" }),
                ))
                .status,
            403
        );
        assert_eq!(
            handler
                .handle(&make_remote_req(
                    "POST",
                    "/api/lan/nodes/delete",
                    json!({ "id": node_id }),
                ))
                .status,
            403
        );
        assert_eq!(
            handler
                .handle(&make_remote_req(
                    "POST",
                    "/api/lan/follow",
                    json!({ "enabled": true, "master_url": "http://192.168.137.1:17921" }),
                ))
                .status,
            403
        );
        assert_eq!(
            handler
                .handle(&make_remote_req(
                    "POST",
                    "/api/web/toggle",
                    json!({ "enabled": false }),
                ))
                .status,
            403
        );

        // 4. Config, bootstrap, master-status, and telemetry never leak peer/master passwords
        for path in [
            "/api/config",
            "/api/bootstrap",
            "/api/node/master-status",
            "/api/node/telemetry",
            "/api/lan/status",
        ] {
            let r = handler.handle(&make_req("GET", path, json!({})));
            assert_eq!(r.status, 200, "GET {path} failed");
            let body = String::from_utf8_lossy(&r.body);
            assert!(!body.contains("NodeSecret#42"), "{path} leaked node password");
            assert!(
                !body.contains("MasterSecret#99"),
                "{path} leaked master password"
            );
        }

        // 5. Device alias saves & normalizes MAC
        let alias_r = handler.handle(&make_req(
            "POST",
            "/api/lan/alias",
            json!({ "key": "AA-BB-CC-DD-EE-FF", "alias": "客厅主机" }),
        ));
        assert_eq!(alias_r.status, 200);
        let alias_j: Value = serde_json::from_slice(&alias_r.body).unwrap();
        assert_eq!(alias_j["lan_aliases"]["aa:bb:cc:dd:ee:ff"], json!("客厅主机"));

        // 6. Follow-master local save succeeds & blocks /api/switch
        let fol = handler.handle(&make_req(
            "POST",
            "/api/lan/follow",
            json!({
                "enabled": true,
                "master_url": "192.168.137.1:17921",
                "master_password": "UpdatedMaster#1"
            }),
        ));
        assert_eq!(fol.status, 200);
        let fol_j: Value = serde_json::from_slice(&fol.body).unwrap();
        assert_eq!(fol_j["lan_follow_master"], json!(true));
        assert_eq!(fol_j["lan_master_url"], json!("http://192.168.137.1:17921"));
        assert_eq!(fol_j["lan_follow_master_password_set"], json!(true));

        let switch_blocked = handler.handle(&make_req(
            "POST",
            "/api/switch",
            json!({ "index": 0 }),
        ));
        assert_eq!(switch_blocked.status, 400);

        // 7. POST /api/config rejects invalid lan_master_url
        let bad_master_cfg = handler.handle(&make_req(
            "POST",
            "/api/config",
            json!({ "lan_master_url": "http://8.8.8.8:17921" }),
        ));
        assert_eq!(bad_master_cfg.status, 400);

        // 8. Remote Web POST /api/config {"reset_defaults": true} preserves lan_nodes & lan_master_password
        let remote_reset = handler.handle(&make_remote_req(
            "POST",
            "/api/config",
            json!({ "reset_defaults": true }),
        ));
        assert_eq!(remote_reset.status, 200);
        let after_reset = handler.state.engine.config();
        assert_eq!(after_reset.lan_nodes.len(), 1);
        assert_eq!(after_reset.lan_nodes[0].id, node_id);
        assert_eq!(after_reset.lan_master_password, "UpdatedMaster#1");
        assert!(after_reset.lan_follow_master);
        assert_eq!(after_reset.lan_master_url, "http://192.168.137.1:17921");

        // 9. POST /api/lan/follow re-validates stored invalid lan_master_url when enabled with empty master_url
        let mut poisoned_cfg = handler.state.engine.config();
        poisoned_cfg.lan_follow_master = false;
        poisoned_cfg.lan_master_url = "http://8.8.8.8:17921".into();
        handler.state.engine.reload(poisoned_cfg);
        let follow_poisoned = handler.handle(&make_req(
            "POST",
            "/api/lan/follow",
            json!({ "enabled": true }),
        ));
        assert_eq!(follow_poisoned.status, 400);

        let _ = fs::remove_dir_all(&dir);
    }
}
