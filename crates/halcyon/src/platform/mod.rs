#[cfg(windows)]
pub mod autostart;
#[cfg(windows)]
pub mod dpapi;
#[cfg(windows)]
pub mod lan;
#[cfg(windows)]
pub mod net;
#[cfg(windows)]
pub mod notify;
#[cfg(windows)]
pub mod security;
#[cfg(windows)]
pub mod service;
#[cfg(windows)]
pub mod single;
#[cfg(windows)]
pub mod sysmon;

#[cfg(not(windows))]
mod unix;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use halcyon_core::accounts::{PasswordProtector, RestrictFn};
use halcyon_core::engine::Notifier;
use halcyon_core::lan::LanPlatform;
use halcyon_core::logging::Logger;
use halcyon_core::netaddr::NetInfoProvider;
use halcyon_core::traffic::CounterReader;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub supported: bool,
    pub installed: bool,
    pub running: bool,
    pub state_text: String,
    pub account: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InstallKind {
    Inno,
    Scoop,
    Portable,
    Linux,
}

impl InstallKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inno => "inno",
            Self::Scoop => "scoop",
            Self::Portable => "portable",
            Self::Linux => "linux",
        }
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
pub fn is_scoop_dir(dir: &Path) -> bool {
    if !dir.join("manifest.json").is_file() {
        return false;
    }
    let norm = dir
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    norm.contains("/scoop/apps/halcyon/") || norm.ends_with("/scoop/apps/halcyon")
}

pub fn detect_install_kind(exe_path: &Path) -> InstallKind {
    #[cfg(not(windows))]
    {
        let _ = exe_path;
        InstallKind::Linux
    }
    #[cfg(windows)]
    {
        if let Some(dir) = exe_path.parent() {
            if is_scoop_dir(dir) {
                return InstallKind::Scoop;
            }
            if security::is_inno_install_dir(dir) {
                return InstallKind::Inno;
            }
        }
        InstallKind::Portable
    }
}

pub fn launch_installer(installer_path: &Path, target_dir: Option<&Path>) -> Result<(), String> {
    #[cfg(windows)]
    {
        security::launch_installer(installer_path, target_dir)
    }
    #[cfg(not(windows))]
    {
        let _ = (installer_path, target_dir);
        Err("当前平台不支持直接启动 Windows 安装程序，请使用 --download 下载校验归档包".to_string())
    }
}

pub fn is_local_system() -> bool {
    #[cfg(windows)]
    {
        security::is_local_system()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn init_runtime() {
    #[cfg(windows)]
    {
        security::init_local_time_offset();
        security::enable_dpi_awareness();
    }
}

pub fn attach_parent_console() {
    #[cfg(windows)]
    security::attach_parent_console();
}

pub fn enter_background_efficiency() {
    #[cfg(windows)]
    {
        security::enable_eco_qos();
        security::trim_working_set();
    }
}

pub struct SingleInstanceGuard {
    #[cfg(windows)]
    _inner: single::SingleInstance,
    #[cfg(unix)]
    _inner: unix::UnixSingleLock,
    #[cfg(all(not(windows), not(unix)))]
    _inner: (),
}

pub fn acquire_single_instance(data_dir: &Path) -> Option<SingleInstanceGuard> {
    #[cfg(windows)]
    {
        let _ = data_dir;
        single::acquire().map(|_inner| SingleInstanceGuard { _inner })
    }
    #[cfg(unix)]
    {
        unix::acquire_single_instance(data_dir).map(|_inner| SingleInstanceGuard { _inner })
    }
    #[cfg(all(not(windows), not(unix)))]
    {
        let _ = data_dir;
        Some(SingleInstanceGuard { _inner: () })
    }
}

pub fn start_linux_net_watcher<F: Fn(String) + Send + Sync + 'static>(on_event: F) {
    #[cfg(target_os = "linux")]
    {
        unix::start_linux_net_watcher(on_event);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = on_event;
    }
}

pub fn start_unix_signal_watcher<F: Fn() + Send + 'static>(on_shutdown: F) {
    #[cfg(unix)]
    {
        unix::start_unix_signal_watcher(on_shutdown);
    }
    #[cfg(not(unix))]
    {
        let _ = on_shutdown;
    }
}

pub fn user_password_protector() -> Arc<dyn PasswordProtector> {
    #[cfg(windows)]
    {
        Arc::new(dpapi::DpapiProtector::user())
    }
    #[cfg(not(windows))]
    {
        Arc::new(halcyon_core::accounts::PlaintextProtector)
    }
}

pub fn service_password_protector() -> Arc<dyn PasswordProtector> {
    #[cfg(windows)]
    {
        Arc::new(dpapi::DpapiProtector::machine())
    }
    #[cfg(not(windows))]
    {
        Arc::new(halcyon_core::accounts::PlaintextProtector)
    }
}

pub fn user_file_restrictor() -> Option<RestrictFn> {
    #[cfg(windows)]
    {
        Some(Arc::new(|p: &Path| {
            let _ = security::restrict_file_user(p);
        }))
    }
    #[cfg(not(windows))]
    {
        Some(Arc::new(|p: &Path| {
            unix::chmod_600(p);
        }))
    }
}

pub fn service_file_restrictor() -> Option<RestrictFn> {
    #[cfg(windows)]
    {
        Some(Arc::new(|p: &Path| {
            let _ = security::restrict_file_service_only(p);
        }))
    }
    #[cfg(not(windows))]
    {
        user_file_restrictor()
    }
}

pub fn ipc_file_restrictor(data_dir: &Path, is_service: bool) -> Option<RestrictFn> {
    #[cfg(windows)]
    {
        if is_service {
            let owner_sid = std::fs::read_to_string(data_dir.join("service-owner.sid"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            return Some(Arc::new(move |p: &Path| {
                let _ = security::restrict_file_service_ipc(p, owner_sid.as_deref());
            }));
        }
        user_file_restrictor()
    }
    #[cfg(not(windows))]
    {
        let _ = (data_dir, is_service);
        user_file_restrictor()
    }
}

pub fn net_info_provider() -> Arc<dyn NetInfoProvider> {
    #[cfg(windows)]
    {
        Arc::new(net::WinNetInfo)
    }
    #[cfg(not(windows))]
    {
        Arc::new(unix::UnixNetInfo)
    }
}

pub fn counter_reader() -> Arc<dyn CounterReader> {
    #[cfg(windows)]
    {
        Arc::new(net::WinCounterReader)
    }
    #[cfg(not(windows))]
    {
        Arc::new(unix::LinuxCounterReader)
    }
}

pub fn lan_platform() -> Arc<dyn LanPlatform> {
    #[cfg(windows)]
    {
        Arc::new(lan::WinLanPlatform)
    }
    #[cfg(not(windows))]
    {
        Arc::new(unix::UnixLanPlatform)
    }
}

pub struct NotifyHandle {
    #[cfg(windows)]
    inner: Arc<notify::WinNotifier>,
    #[cfg(not(windows))]
    inner: Arc<halcyon_core::engine::NoopNotifier>,
}

impl NotifyHandle {
    pub fn as_notifier(&self) -> Arc<dyn Notifier> {
        self.inner.clone()
    }

    pub fn set_enabled(&self, enabled: bool) {
        #[cfg(windows)]
        self.inner.set_enabled(enabled);
        #[cfg(not(windows))]
        let _ = enabled;
    }

    pub fn send_test(&self, accent: &str, title: &str, body: &str) -> Result<(), String> {
        #[cfg(windows)]
        {
            self.inner.send_test(accent, title, body)
        }
        #[cfg(not(windows))]
        {
            let _ = (accent, title, body);
            Err("当前平台暂不支持桌面通知".to_string())
        }
    }
}

pub fn create_notifier(log: Arc<Logger>, data_dir: &Path, enabled: bool) -> NotifyHandle {
    #[cfg(windows)]
    {
        NotifyHandle {
            inner: Arc::new(notify::WinNotifier::new(log, data_dir.to_path_buf(), enabled)),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (log, data_dir, enabled);
        NotifyHandle {
            inner: Arc::new(halcyon_core::engine::NoopNotifier),
        }
    }
}

pub fn open_url(url: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        security::open_url(url)
    }
    #[cfg(not(windows))]
    {
        unix::open_url(url)
    }
}

pub fn system_proxy_url_for_data_dir(data_dir: &Path) -> Option<String> {
    #[cfg(windows)]
    {
        let owner_sid = std::fs::read_to_string(data_dir.join("service-owner.sid"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        security::get_system_proxy_for_owner_sid(owner_sid.as_deref())
    }
    #[cfg(not(windows))]
    {
        let _ = data_dir;
        None
    }
}

pub fn autostart_is_installed(exe: &Path) -> bool {
    #[cfg(windows)]
    {
        autostart::is_installed(exe)
    }
    #[cfg(not(windows))]
    {
        let _ = exe;
        false
    }
}

pub fn autostart_set(exe: &Path, enabled: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        if enabled {
            autostart::enable(exe)
        } else {
            autostart::disable()
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (exe, enabled);
        Err("当前平台暂不支持一键开机自启".to_string())
    }
}

pub fn query_service_status() -> ServiceStatus {
    #[cfg(windows)]
    {
        service::query_status()
    }
    #[cfg(not(windows))]
    {
        ServiceStatus {
            supported: false,
            installed: false,
            running: false,
            state_text: "当前平台不支持 Windows 服务".to_string(),
            account: String::new(),
        }
    }
}

pub fn detect_legacy_dirs(current_data_dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut cands: Vec<PathBuf> = Vec::new();
    let cur_canon = std::fs::canonicalize(current_data_dir).ok();

    #[cfg(windows)]
    {
        if let Some(svc_dir) = security::registered_service_dir() {
            cands.push(svc_dir);
        }
        if let Some(run_dir) = security::registered_autostart_dir() {
            cands.push(run_dir);
        }
    }

    if let Some(parent) = current_data_dir.parent() {
        for name in ["Halcyon", "CampusNet-WinUI", "CampusNet-v3", "CampusNet", "CampusNet-v2", "CampusNet-go"] {
            cands.push(parent.join(name));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent().and_then(|p| p.parent()) {
            for name in ["Halcyon", "CampusNet-WinUI", "CampusNet-v3", "CampusNet", "CampusNet-v2"] {
                cands.push(parent.join(name));
            }
        }
    }
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let base = PathBuf::from(local);
        cands.push(base.join("Programs").join("Halcyon"));
        cands.push(base.join("Halcyon"));
        cands.push(base.join("CampusNet-WinUI"));
        cands.push(base.join("CampusNet"));
    }

    for p in cands {
        if !p.is_dir() {
            continue;
        }
        if let (Some(ref cur), Ok(cand_c)) = (&cur_canon, std::fs::canonicalize(&p)) {
            if cur == &cand_c {
                continue;
            }
        }
        if p.join("config.json").is_file() || p.join("accounts.txt").is_file() {
            let s = p.display().to_string();
            if !out.iter().any(|x: &String| x.eq_ignore_ascii_case(&s)) {
                out.push(s);
            }
        }
    }
    out
}
