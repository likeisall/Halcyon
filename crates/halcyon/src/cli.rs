use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use halcyon_core::accounts::AccountInput;
use halcyon_core::config::Config;
use halcyon_core::diag;
use halcyon_core::engine::{EngineStatus, LoginEngine, NoopNotifier};
use halcyon_core::hooks::{run_hook_sync, HookContext, HookEvent};
use halcyon_core::ipc::{IpcClient, IpcInfo};
use halcyon_core::logging::Logger;
use halcyon_core::migrate;
use halcyon_core::netaddr::{NetAddrResolver, NetworkSnapshot};
use halcyon_core::portal::discovery::{self, DiscoveryOptions};
use halcyon_core::presets;
use halcyon_core::profiles::{suggest_subnet_cidr, NetworkProfile, PortalOverrides, ProfileMatch};
use halcyon_core::schedule::{
    parse_hhmm, QuietWindow, POLICY_DEVICE_KICK_OLDEST, POLICY_DEVICE_NOTIFY,
    POLICY_DEVICE_SWITCH_ACCOUNT,
};
use halcyon_core::selfservice::SelfServiceClient;
use halcyon_core::update;
use halcyon_core::util::{format_local_datetime, format_local_hm, now_unix_secs};
use halcyon_core::webauth::{
    hash_password, is_valid_password_hash, validate_password_policy, validate_web_listen_addr,
};
use halcyon_core::VERSION;
use serde::Serialize;
use serde_json::{json, Value};

use crate::platform;
use crate::runtime::{self, current_exe_path, make_account_store, resolve_data_dir, DaemonOptions};

#[derive(Default)]
struct Flags {
    json: bool,
    data_dir: Option<PathBuf>,
    allow_multi: bool,
    force: bool,
    once: bool,
    wait: bool,
    headless: bool,
    open_ui: bool,
    apply: bool,
    allow_loopback: bool,
    hint: Option<String>,
    self_hint: Option<String>,
    captcha: Option<String>,
    refresh_captcha: bool,
    uid: Option<String>,
    export: Option<String>,
    export_set: bool,
    download_dir: Option<PathBuf>,
    download_set: bool,
    anchor: Option<(i32, i32)>,
    theme: Option<String>,
    pipe: Option<String>,
    nonce: Option<String>,
    start: Option<String>,
    end: Option<String>,
    days: Option<String>,
    name: Option<String>,
    id: Option<String>,
    campus: Option<String>,
    include_host: bool,
    external_only: bool,
    threshold: Option<f64>,
    cooldown: Option<i32>,
    path: Option<String>,
    web_listen: Option<String>,
    password_stdin: bool,
}

fn parse_args(raw: &[String]) -> Result<(Vec<String>, Flags), String> {
    let mut pos = Vec::new();
    let mut f = Flags::default();
    let mut i = 0usize;
    while i < raw.len() {
        let a = raw[i].as_str();
        let next = |idx: &mut usize, name: &str| -> Result<String, String> {
            *idx += 1;
            raw.get(*idx)
                .cloned()
                .ok_or_else(|| format!("参数 {name} 缺少取值"))
        };
        match a {
            "--json" | "-json" => f.json = true,
            "--allow-multi" | "-allow-multi" => f.allow_multi = true,
            "--force" | "-force" => f.force = true,
            "--once" | "-once" => f.once = true,
            "--wait" | "-wait" => f.wait = true,
            "--headless" | "--foreground" | "-headless" => f.headless = true,
            "--open-ui" | "-open-ui" => f.open_ui = true,
            "--apply" | "-apply" => f.apply = true,
            "--allow-loopback" => f.allow_loopback = true,
            "--refresh-captcha" => f.refresh_captcha = true,
            "--include-host" => f.include_host = true,
            "--external" => f.external_only = true,
            "--password-stdin" => f.password_stdin = true,
            "--data-dir" | "-data-dir" => f.data_dir = Some(PathBuf::from(next(&mut i, a)?)),
            "--web-listen" => f.web_listen = Some(next(&mut i, a)?),
            "--hint" => f.hint = Some(next(&mut i, a)?),
            "--self-hint" => f.self_hint = Some(next(&mut i, a)?),
            "--captcha" => f.captcha = Some(next(&mut i, a)?),
            "--uid" => f.uid = Some(next(&mut i, a)?),
            "--theme" => f.theme = Some(next(&mut i, a)?),
            "--pipe" => f.pipe = Some(next(&mut i, a)?),
            "--nonce" => f.nonce = Some(next(&mut i, a)?),
            "--start" => f.start = Some(next(&mut i, a)?),
            "--end" => f.end = Some(next(&mut i, a)?),
            "--days" => f.days = Some(next(&mut i, a)?),
            "--name" => f.name = Some(next(&mut i, a)?),
            "--id" => f.id = Some(next(&mut i, a)?),
            "--campus" => f.campus = Some(next(&mut i, a)?),
            "--path" => f.path = Some(next(&mut i, a)?),
            "--threshold" => {
                let v = next(&mut i, a)?;
                let parsed = v
                    .trim()
                    .parse::<f64>()
                    .map_err(|_| "--threshold 必须为有效数字（单位：元）".to_string())?;
                if !parsed.is_finite() || parsed < 0.0 {
                    return Err("--threshold 必须为非负数字".to_string());
                }
                f.threshold = Some(parsed);
            }
            "--cooldown" => {
                let v = next(&mut i, a)?;
                let parsed = v
                    .trim()
                    .parse::<i32>()
                    .map_err(|_| "--cooldown 必须为整数（单位：小时）".to_string())?;
                if parsed < 1 {
                    return Err("--cooldown 必须为大于 0 的整数（小时）".to_string());
                }
                f.cooldown = Some(parsed);
            }
            "--anchor" => {
                let v = next(&mut i, a)?;
                let (xs, ys) = v
                    .split_once(',')
                    .ok_or_else(|| "--anchor 格式应为 X,Y".to_string())?;
                let x = xs.trim().parse::<i32>().map_err(|_| "--anchor X 无效")?;
                let y = ys.trim().parse::<i32>().map_err(|_| "--anchor Y 无效")?;
                f.anchor = Some((x, y));
            }
            "--export" => {
                f.export_set = true;
                if let Some(peek) = raw.get(i + 1) {
                    if !peek.starts_with('-') {
                        i += 1;
                        f.export = Some(peek.clone());
                    }
                }
            }
            "--download" => {
                f.download_set = true;
                if let Some(peek) = raw.get(i + 1) {
                    if !peek.starts_with('-') {
                        i += 1;
                        f.download_dir = Some(PathBuf::from(peek));
                    }
                }
            }
            // Legacy short commands preserved as positional tokens.
            "-background" | "--background" => pos.push("background".into()),
            "-diag" | "--diag" => pos.push("diag".into()),
            "-discover" | "--discover" => pos.push("discover".into()),
            "-install" | "--install" => pos.push("install".into()),
            "-uninstall" | "--uninstall" => pos.push("uninstall".into()),
            "-version" | "--version" | "-v" | "-V" => pos.push("version".into()),
            "-h" | "-help" | "--help" => pos.push("help".into()),
            other if other.starts_with("--data-dir=") => {
                f.data_dir = Some(PathBuf::from(&other["--data-dir=".len()..]));
            }
            other if other.starts_with("--web-listen=") => {
                f.web_listen = Some(other["--web-listen=".len()..].to_string());
            }
            other if other.starts_with('-') && other.len() > 1 => {
                return Err(format!("未知参数：{other}（使用 --help 查看帮助）"));
            }
            other => pos.push(other.to_string()),
        }
        i += 1;
    }
    Ok((pos, f))
}

fn print_json(v: &impl Serialize) {
    if let Ok(s) = serde_json::to_string_pretty(v) {
        println!("{s}");
    }
}

fn print_err(as_json: bool, msg: &str) {
    if as_json {
        print_json(&json!({ "ok": false, "error": msg }));
    } else {
        eprintln!("错误：{msg}");
    }
}

pub fn run() -> i32 {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let (pos, flags) = match parse_args(&raw) {
        Ok(v) => v,
        Err(e) => {
            platform::attach_parent_console();
            eprintln!("错误：{e}");
            return 2;
        }
    };

    let data_dir = resolve_data_dir(flags.data_dir.as_deref());
    let exe_path = current_exe_path();
    let cmd = pos.first().map(|s| s.to_ascii_lowercase());

    // No arguments -> double-click launcher: open daemon + main window (unless `-once`/`-force`).
    if cmd.is_none() && (flags.once || flags.force) {
        platform::attach_parent_console();
        return cmd_login(&data_dir, &flags);
    }

    let is_gui_or_daemon = matches!(
        cmd.as_deref(),
        None | Some("background") | Some("ui") | Some("panel") | Some("tray")
    ) || (cmd.as_deref() == Some("daemon") && !flags.headless)
        || (cmd.as_deref() == Some("service")
            && pos.get(1).is_some_and(|s| {
                matches!(
                    s.to_ascii_lowercase().as_str(),
                    "run" | "install-worker" | "uninstall-worker"
                )
            }));

    if !is_gui_or_daemon {
        platform::attach_parent_console();
    }

    if !matches!(cmd.as_deref(), Some("version") | Some("help")) {
        let _ = presets::configure_external_dir(&data_dir.join("presets"));
    }

    match cmd.as_deref() {
        None => runtime::run_daemon(DaemonOptions {
            data_dir,
            exe_path,
            is_service: false,
            headless: flags.headless,
            open_ui_on_start: true,
            allow_multi: flags.allow_multi,
            console_log: flags.headless,
            web_listen_override: flags.web_listen.clone(),
        }),
        Some("background") | Some("tray") => runtime::run_daemon(DaemonOptions {
            data_dir,
            exe_path,
            is_service: false,
            headless: false,
            open_ui_on_start: false,
            allow_multi: flags.allow_multi,
            console_log: false,
            web_listen_override: flags.web_listen.clone(),
        }),
        Some("daemon") => runtime::run_daemon(DaemonOptions {
            data_dir,
            exe_path,
            is_service: false,
            headless: flags.headless,
            open_ui_on_start: flags.open_ui,
            allow_multi: flags.allow_multi,
            console_log: flags.headless,
            web_listen_override: flags.web_listen.clone(),
        }),
        Some("web") => cmd_web(&data_dir, pos.get(1..).unwrap_or(&[]), &flags),
        Some("ui") => cmd_open_window(&data_dir, &exe_path, false, &flags),
        Some("panel") => cmd_open_window(&data_dir, &exe_path, true, &flags),
        Some("status") => cmd_status(&data_dir, &flags),
        Some("login") => cmd_login(&data_dir, &flags),
        Some("logout") => cmd_logout(&data_dir, &flags),
        Some("switch") => cmd_switch(&data_dir, pos.get(1).map(String::as_str), &flags),
        Some("discover") => cmd_discover(&data_dir, &flags),
        Some("diag") => cmd_diag(&data_dir, &flags),
        Some("selfservice") => cmd_selfservice(&data_dir, pos.get(1).map(String::as_str), &flags),
        Some("kick") => cmd_kick(&data_dir, pos.get(1).map(String::as_str), &flags),
        Some("presets") => cmd_presets(&data_dir, pos.get(1..).unwrap_or(&[]), &flags),
        Some("profiles") => cmd_profiles(&data_dir, pos.get(1..).unwrap_or(&[]), &flags),
        Some("schedule") => cmd_schedule(&data_dir, pos.get(1..).unwrap_or(&[]), &flags),
        Some("accounts") => cmd_accounts(&data_dir, pos.get(1..).unwrap_or(&[]), &flags),
        Some("migrate") => cmd_migrate(&data_dir, pos.get(1).map(String::as_str), &flags),
        Some("service") => cmd_service(&data_dir, &exe_path, pos.get(1).map(String::as_str), &flags),
        Some("install") => cmd_autostart(&exe_path, true, &flags),
        Some("uninstall") => cmd_autostart(&exe_path, false, &flags),
        Some("quit") => cmd_quit(&data_dir, &flags),
        Some("update") => cmd_update(pos.get(1..).unwrap_or(&[]), &data_dir, &exe_path, &flags),
        Some("version") => {
            if flags.json {
                print_json(&json!({
                    "name": "Halcyon",
                    "version": VERSION,
                    "os": std::env::consts::OS,
                    "arch": std::env::consts::ARCH,
                }));
            } else {
                println!("Halcyon v{VERSION} ({}/{})", std::env::consts::OS, std::env::consts::ARCH);
            }
            0
        }
        Some("help") => {
            print_help();
            0
        }
        Some(other) => {
            print_err(flags.json, &format!("未知子命令：{other}（使用 help 查看全部命令）"));
            2
        }
    }
}

fn cmd_open_window(data_dir: &Path, exe_path: &Path, is_panel: bool, flags: &Flags) -> i32 {
    #[cfg(not(windows))]
    {
        let _ = (data_dir, exe_path, is_panel, flags);
        print_err(flags.json, "当前平台为无头版本，不支持桌面窗口（请使用 daemon --headless 与 CLI）");
        1
    }
    #[cfg(windows)]
    {
        let ipc = match IpcInfo::read(data_dir).filter(|i| IpcClient::new(i.clone()).is_alive()) {
            Some(i) => i,
            None => {
                if is_panel {
                    return 3;
                }
                // Spawn background daemon and wait briefly for `.ipc.json`, then open window.
                let mut child_cmd = std::process::Command::new(exe_path);
                child_cmd
                    .arg("daemon")
                    .arg("--data-dir")
                    .arg(data_dir)
                    .arg("--open-ui")
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null());
                let _ = child_cmd.spawn();
                return 0;
            }
        };
        let theme = flags.theme.clone().unwrap_or_else(|| {
            let (cfg, _) = Config::load_read_only(&data_dir.join("config.json"));
            cfg.ui_theme
        });
        crate::webview::run_window(data_dir, &ipc, is_panel, flags.anchor, &theme);
        0
    }
}

fn cmd_status(data_dir: &Path, flags: &Flags) -> i32 {
    let Some(client) = IpcClient::from_dir(data_dir) else {
        if flags.json {
            print_json(&json!({ "running": false, "state": "stopped", "state_text": "未运行" }));
        } else {
            println!("Halcyon 未运行（数据目录：{}）", data_dir.display());
        }
        return 3;
    };
    match client.get_json("/api/status") {
        Ok(val) => {
            let st: Option<EngineStatus> = serde_json::from_value(val.clone()).ok();
            let mode = client.info().mode.as_str();
            if flags.json {
                let mut out = val;
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("running".into(), Value::Bool(true));
                    obj.insert("mode".into(), Value::String(mode.to_string()));
                }
                print_json(&out);
            } else if let Some(ref s) = st {
                println!("状态：{}（模式={}）", s.state_text, mode);
                if !s.active_profile_name.is_empty() || s.profile_silent {
                    let pname = if !s.active_profile_name.is_empty() {
                        s.active_profile_name.as_str()
                    } else {
                        "仅匹配模式"
                    };
                    let tag = if s.profile_silent { "静默" } else { "生效" };
                    if !s.profile_reason.is_empty() {
                        println!("情境：{pname}（{tag}，{}）", s.profile_reason);
                    } else {
                        println!("情境：{pname}（{tag}）");
                    }
                }
                if s.quiet_active || s.state == "quiet" {
                    if let Some(ts) = s.quiet_resume_unix {
                        let hm = format_local_hm(ts);
                        if !s.quiet_reason.is_empty() && !s.quiet_reason.contains(&hm) {
                            println!("免打扰：{}（预计 {} 复网重连）", s.quiet_reason, hm);
                        } else if !s.quiet_reason.is_empty() {
                            println!("免打扰：{}", s.quiet_reason);
                        } else {
                            println!("免打扰：生效中（预计 {} 复网重连）", hm);
                        }
                    } else if !s.quiet_reason.is_empty() {
                        println!("免打扰：{}", s.quiet_reason);
                    } else {
                        println!("免打扰：生效中（定时断网）");
                    }
                }
                println!("账号：{}", s.account_text);
                if !s.ip.is_empty() {
                    println!("IP：{}", s.ip);
                }
                if !s.portal.is_empty() {
                    println!("门户：{}（{}）", s.portal, s.protocol);
                }
                if s.cooldown_sec > 0 {
                    println!("冷却：{} 秒", s.cooldown_sec);
                }
            } else {
                println!("{val}");
            }
            match st.as_ref().map(|s| s.state.as_str()) {
                Some("online") => 0,
                Some("paused") => 4,
                _ => 3,
            }
        }
        Err(e) => {
            print_err(flags.json, &e);
            1
        }
    }
}

fn wait_daemon_settle(client: &IpcClient, timeout: Duration) -> Option<EngineStatus> {
    let deadline = Instant::now() + timeout;
    thread::sleep(Duration::from_millis(250));
    while Instant::now() < deadline {
        if let Ok(v) = client.get_json("/api/status") {
            if let Ok(st) = serde_json::from_value::<EngineStatus>(v) {
                if st.state != "reconnecting" && st.state != "starting" {
                    return Some(st);
                }
            }
        }
        thread::sleep(Duration::from_millis(400));
    }
    client
        .get_json("/api/status")
        .ok()
        .and_then(|v| serde_json::from_value(v).ok())
}

fn build_oneshot_engine(data_dir: &Path, is_service: bool) -> (Config, Arc<LoginEngine>) {
    let (cfg, _) = Config::load(&data_dir.join("config.json"));
    let log = Arc::new(Logger::new(Some(data_dir.join("halcyon.log"))));
    let store = make_account_store(data_dir, is_service);
    store.set_carriers(cfg.carriers.clone());
    let resolver = Arc::new(NetAddrResolver::new(
        cfg.portal_host.clone(),
        cfg.portal_port,
        cfg.wlan_user_ip.clone(),
        cfg.wlan_user_mac.clone(),
        platform::net_info_provider(),
    ));
    let eng = Arc::new(LoginEngine::new(
        cfg.clone(),
        store,
        resolver,
        log,
        Arc::new(NoopNotifier),
    ));
    let self_service = Arc::new(SelfServiceClient::new(&cfg.self_service_url));
    eng.set_self_service(self_service);
    eng.set_hooks_allowed(!is_service);
    (cfg, eng)
}

fn cmd_login(data_dir: &Path, flags: &Flags) -> i32 {
    if !flags.once {
        if let Some(client) = IpcClient::from_dir(data_dir) {
            if let Err(e) = client.post_json("/api/login", &json!({ "force": flags.force })) {
                print_err(flags.json, &e);
                return 1;
            }
            if flags.wait {
                if let Some(st) = wait_daemon_settle(&client, Duration::from_secs(20)) {
                    if flags.json {
                        print_json(&st);
                    } else {
                        println!("{}（{}）", st.state_text, st.account_text);
                    }
                    return if st.state == "online" { 0 } else { 3 };
                }
                print_err(flags.json, "等待守护状态收敛超时");
                return 3;
            }
            if flags.json {
                print_json(&json!({ "ok": true, "triggered": true }));
            } else {
                println!("已向后台守护发送登录请求。");
            }
            return 0;
        }
    }
    let (_, eng) = build_oneshot_engine(data_dir, false);
    eng.cycle_once(flags.force);
    let st = eng.status();
    if flags.json {
        print_json(&st);
    } else {
        println!("{}（{}）", st.state_text, st.account_text);
    }
    if st.state == "online" { 0 } else { 3 }
}

fn cmd_logout(data_dir: &Path, flags: &Flags) -> i32 {
    if let Some(client) = IpcClient::from_dir(data_dir) {
        if let Err(e) = client.post_json("/api/logout", &json!({})) {
            print_err(flags.json, &e);
            return 1;
        }
        if flags.json {
            print_json(&json!({ "ok": true }));
        } else {
            println!("已请求下线并暂停自动守护。");
        }
        return 0;
    }
    let (_, eng) = build_oneshot_engine(data_dir, false);
    eng.logout_and_pause_sync();
    if flags.json {
        print_json(&eng.status());
    } else {
        println!("已执行下线。");
    }
    0
}

fn cmd_switch(data_dir: &Path, target: Option<&str>, flags: &Flags) -> i32 {
    let Some(t) = target.map(str::trim).filter(|s| !s.is_empty()) else {
        print_err(flags.json, "用法：halcyon switch <序号|学号|名称>");
        return 2;
    };
    let parsed_idx = t.parse::<usize>().ok();
    if let Some(client) = IpcClient::from_dir(data_dir) {
        let body = if let Some(i) = parsed_idx {
            json!({ "index": i })
        } else {
            json!({ "id": t })
        };
        if let Err(e) = client.post_json("/api/switch", &body) {
            print_err(flags.json, &e);
            return 1;
        }
        if flags.wait {
            if let Some(st) = wait_daemon_settle(&client, Duration::from_secs(20)) {
                if flags.json {
                    print_json(&st);
                } else {
                    println!("{}（{}）", st.state_text, st.account_text);
                }
                return if st.state == "online" { 0 } else { 3 };
            }
            print_err(flags.json, "等待守护切换账号结果超时");
            return 3;
        }
        if flags.json {
            print_json(&json!({ "ok": true }));
        } else {
            println!("已请求切换账号：{t}");
        }
        return 0;
    }
    let store = make_account_store(data_dir, false);
    let (list, _) = store.load();
    let idx = if let Some(i) = parsed_idx {
        i
    } else if let Some((i, _)) = list
        .iter()
        .enumerate()
        .find(|(_, a)| a.matches_uid(t) || a.name.eq_ignore_ascii_case(t))
    {
        i
    } else {
        print_err(flags.json, "未找到匹配账号");
        return 1;
    };
    let (_, eng) = build_oneshot_engine(data_dir, false);
    eng.switch_account_sync(idx, None);
    let st = eng.status();
    if flags.json {
        print_json(&st);
    } else {
        println!("{}（{}）", st.state_text, st.account_text);
    }
    if st.state == "online" { 0 } else { 3 }
}

fn cmd_discover(data_dir: &Path, flags: &Flags) -> i32 {
    let body = json!({
        "portal_hint": flags.hint.clone().unwrap_or_default(),
        "self_service_hint": flags.self_hint.clone().unwrap_or_default(),
        "apply": flags.apply,
        "allow_loopback": flags.allow_loopback,
    });
    let res: discovery::DiscoveryResult = if let Some(client) = IpcClient::from_dir(data_dir) {
        match client.post_json("/api/discover", &body).and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string())) {
            Ok(r) => r,
            Err(e) => {
                print_err(flags.json, &e);
                return 1;
            }
        }
    } else {
        let cfg_path = data_dir.join("config.json");
        let (mut cfg, _) = Config::load_read_only(&cfg_path);
        let opts = DiscoveryOptions {
            portal_hint: flags.hint.clone().unwrap_or_default(),
            existing_portal_host: cfg.portal_host.clone(),
            existing_portal_port: cfg.portal_port,
            existing_portal_scheme: cfg.portal_scheme.clone(),
            self_service_hint: flags.self_hint.clone().unwrap_or_default(),
            existing_self_service_url: cfg.self_service_url.clone(),
            captive_probe_urls: Vec::new(),
            allow_loopback: flags.allow_loopback,
        };
        let r = discovery::discover(&opts, platform::net_info_provider().as_ref());
        if flags.apply && (r.portal_found || r.self_service_found) {
            r.apply_to_config(&mut cfg);
            let _ = cfg.save(&cfg_path);
        }
        r
    };

    if flags.json {
        print_json(&res);
    } else {
        if res.portal_found {
            let extra = if res.protocol == "srun" {
                let ac = if res.ac_id.is_empty() { "1" } else { res.ac_id.as_str() };
                format!("ac_id={ac}")
            } else if res.protocol == "ruijie" {
                "接口=InterFace.do".to_string()
            } else {
                format!("前缀={}", res.account_prefix)
            };
            println!(
                "已发现门户：{}://{}:{}（协议={}，{}）",
                res.portal_scheme, res.portal_host, res.portal_port, res.protocol, extra
            );
            if !res.matched_preset_name.is_empty() {
                println!("匹配预设：{}", res.matched_preset_name);
            }
        } else if !res.unsupported_vendor.is_empty() {
            println!("检测到暂不支持的认证系统：{}", res.unsupported_vendor);
        } else {
            println!("未发现 Dr.COM / ePortal / 深澜 / 锐捷门户。");
        }
        if res.self_service_found {
            println!("自助服务：{}", res.self_service_url);
        }
        for n in &res.notes {
            println!("  - {n}");
        }
    }
    if !res.unsupported_vendor.is_empty() {
        4
    } else if res.portal_found {
        0
    } else {
        3
    }
}

fn cmd_diag(data_dir: &Path, flags: &Flags) -> i32 {
    if flags.export_set {
        let bundle_val = if let Some(client) = IpcClient::from_dir(data_dir) {
            match client.get_json("/api/diag/export") {
                Ok(v) => v,
                Err(e) => {
                    print_err(flags.json, &e);
                    return 1;
                }
            }
        } else {
            let (cfg, eng) = build_oneshot_engine(data_dir, false);
            let store = make_account_store(data_dir, false);
            let (accounts, _) = store.load();
            let d = eng.run_diag();
            let log = Logger::new(Some(data_dir.join("halcyon.log")));
            serde_json::to_value(diag::build_bundle(
                VERSION,
                "cli",
                &cfg,
                &accounts,
                eng.status(),
                d,
                None,
                &log.tail(400),
            ))
            .unwrap_or(Value::Null)
        };
        let stamp = format_local_datetime(now_unix_secs())
            .replace(['-', ':'], "")
            .replace(' ', "-");
        let dst = flags
            .export
            .as_ref()
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join(format!("diag-{stamp}.json")));
        let pretty = serde_json::to_string_pretty(&bundle_val).unwrap_or_default();
        if let Err(e) = fs::write(&dst, pretty.as_bytes()) {
            print_err(flags.json, &format!("写入诊断包失败：{e}"));
            return 1;
        }
        if flags.json {
            print_json(&json!({ "ok": true, "path": dst.display().to_string() }));
        } else {
            println!("已导出脱敏诊断包：{}", dst.display());
        }
        return 0;
    }

    let val = if let Some(client) = IpcClient::from_dir(data_dir) {
        match client.get_json("/api/diag") {
            Ok(v) => v,
            Err(e) => {
                print_err(flags.json, &e);
                return 1;
            }
        }
    } else {
        let (_, eng) = build_oneshot_engine(data_dir, false);
        serde_json::to_value(eng.run_diag()).unwrap_or(Value::Null)
    };
    let online = val.get("online").and_then(|v| v.as_bool()).unwrap_or(false);
    if flags.json {
        print_json(&val);
    } else {
        println!("外网连通：{}", if online { "是" } else { "否" });
        println!(
            "门户可达：{}",
            if val.get("portal_ok").and_then(|v| v.as_bool()).unwrap_or(false) { "是" } else { "否" }
        );
        if let Some(arr) = val.get("probe_results").and_then(|v| v.as_array()) {
            for r in arr {
                let u = r.get("url").and_then(|v| v.as_str()).unwrap_or("");
                let ok = r.get("online").and_then(|v| v.as_bool()).unwrap_or(false);
                let reason = r.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                println!("  [{}] {u} -> {reason}", if ok { "OK" } else { "FAIL" });
            }
        }
        if let Some(arr) = val.get("self_check").and_then(|v| v.as_array()) {
            for s in arr {
                if let Some(txt) = s.as_str() {
                    println!("  自检：{txt}");
                }
            }
        }
    }
    if online { 0 } else { 3 }
}

fn cmd_selfservice(data_dir: &Path, target: Option<&str>, flags: &Flags) -> i32 {
    if let Some(client) = IpcClient::from_dir(data_dir) {
        let path = if flags.refresh_captcha {
            "/api/selfservice/captcha"
        } else {
            "/api/selfservice"
        };
        let mut body = serde_json::Map::new();
        if let Some(t) = target {
            if let Ok(i) = t.parse::<usize>() {
                body.insert("account_index".into(), json!(i));
            } else {
                body.insert("uid".into(), json!(t));
            }
        }
        if let Some(ref cap) = flags.captcha {
            body.insert("captcha".into(), json!(cap));
        }
        match client.post_json(path, &Value::Object(body)) {
            Ok(v) => {
                print_selfservice(&v, flags.json);
                return if v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false) { 0 } else { 1 };
            }
            Err(e) => {
                print_err(flags.json, &e);
                return 1;
            }
        }
    }
    let (cfg, _) = Config::load_read_only(&data_dir.join("config.json"));
    let store = make_account_store(data_dir, false);
    let (list, _) = store.load();
    if list.is_empty() {
        print_err(flags.json, "尚未配置账号");
        return 1;
    }
    let acc = target
        .and_then(|t| {
            t.parse::<usize>()
                .ok()
                .and_then(|i| list.get(i))
                .or_else(|| list.iter().find(|a| a.matches_uid(t)))
        })
        .unwrap_or(&list[0]);
    let ss = SelfServiceClient::new(&cfg.self_service_url);
    let mut res = if flags.refresh_captcha {
        ss.refresh_captcha(acc.bare_id())
    } else {
        ss.fetch_account_info(acc.bare_id(), &acc.password, flags.captcha.as_deref())
    };
    if res.ok {
        if let Some(ref mut info) = res.info {
            ss.populate_history(info);
        }
    }
    let v = serde_json::to_value(&res).unwrap_or(Value::Null);
    print_selfservice(&v, flags.json);
    if res.ok { 0 } else { 1 }
}

fn print_selfservice(v: &Value, as_json: bool) {
    if as_json {
        print_json(v);
        return;
    }
    if v.get("ok").and_then(|x| x.as_bool()) == Some(true) {
        if let Some(info) = v.get("info") {
            let bal = info.get("left_money").and_then(|x| x.as_f64()).unwrap_or(0.0);
            let pkg = info.get("package_name").and_then(|x| x.as_str()).unwrap_or("-");
            let st = info.get("status_text").and_then(|x| x.as_str()).unwrap_or("-");
            let devs = info.get("online_devices").and_then(|x| x.as_array()).map(|a| a.len()).unwrap_or(0);
            let hist_devs = info
                .get("history_devices")
                .and_then(|x| x.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            println!("余额：¥{bal:.2}  套餐：{pkg}  状态：{st}  在线设备：{devs}  登录过的设备：{hist_devs}");
            if let Some(arr) = info.get("history_devices").and_then(|x| x.as_array()) {
                for d in arr.iter().take(12) {
                    let name = d
                        .get("host_name")
                        .and_then(|x| x.as_str())
                        .filter(|s| !s.is_empty())
                        .or_else(|| d.get("terminal_type").and_then(|x| x.as_str()).filter(|s| !s.is_empty()))
                        .or_else(|| d.get("last_ip").and_then(|x| x.as_str()).filter(|s| !s.is_empty()))
                        .unwrap_or("未知设备");
                    let mac = d.get("mac").and_then(|x| x.as_str()).unwrap_or("");
                    let ip = d.get("last_ip").and_then(|x| x.as_str()).unwrap_or("");
                    let last = d.get("last_seen").and_then(|x| x.as_str()).unwrap_or("");
                    let cnt = d.get("login_count").and_then(|x| x.as_u64()).unwrap_or(0);
                    let online_tag = if d.get("online_now").and_then(|x| x.as_bool()) == Some(true) {
                        "[在线] "
                    } else {
                        ""
                    };
                    println!("  - {online_tag}{name}  MAC:{mac}  IP:{ip}  最近:{last}  ({cnt}次)");
                }
            }
        }
    } else if v.get("needs_captcha").and_then(|x| x.as_bool()) == Some(true) {
        println!("需要输入验证码（请在桌面界面完成，或传入 --captcha <CODE>）。");
    } else {
        let msg = v.get("error_message").and_then(|x| x.as_str()).unwrap_or("查询失败");
        println!("自助服务：{msg}");
    }
}

fn cmd_kick(data_dir: &Path, sid: Option<&str>, flags: &Flags) -> i32 {
    let Some(session_id) = sid.map(str::trim).filter(|s| !s.is_empty()) else {
        print_err(flags.json, "用法：halcyon kick <session_id> [--uid <UID>]");
        return 2;
    };
    let Some(client) = IpcClient::from_dir(data_dir) else {
        print_err(flags.json, "请先启动后台守护并执行一次 selfservice 登录会话后再踢设备");
        return 3;
    };
    let body = json!({
        "session_id": session_id,
        "expected_uid": flags.uid,
    });
    match client.post_json("/api/selfservice/kick", &body) {
        Ok(v) => {
            if flags.json {
                print_json(&v);
            } else {
                println!("{}", v.get("message").and_then(|x| x.as_str()).unwrap_or("完成"));
            }
            if v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false) { 0 } else { 1 }
        }
        Err(e) => {
            print_err(flags.json, &e);
            1
        }
    }
}

fn cmd_presets(data_dir: &Path, rest: &[String], flags: &Flags) -> i32 {
    let sub = rest.first().map(|s| s.to_ascii_lowercase());
    let ext_dir = data_dir.join("presets");
    match sub.as_deref() {
        Some("dir" | "info" | "meta") => {
            if let Some(client) = IpcClient::from_dir(data_dir) {
                if let Ok(v) = client.get_json("/api/presets/meta") {
                    if flags.json {
                        print_json(&v);
                    } else {
                        let d = v.get("external_dir").and_then(|x| x.as_str()).unwrap_or("");
                        let bi = v.get("builtin_count").and_then(|x| x.as_u64()).unwrap_or(0);
                        let ex = v.get("external_count").and_then(|x| x.as_u64()).unwrap_or(0);
                        let ov = v.get("override_count").and_then(|x| x.as_u64()).unwrap_or(0);
                        let tot = v.get("total_count").and_then(|x| x.as_u64()).unwrap_or(0);
                        println!("外部预设目录：{d}");
                        println!("预设统计：共 {tot} 条（内置 {bi}，外部 {ex}，覆盖内置 {ov}）");
                        if let Some(arr) = v.get("warnings").and_then(|x| x.as_array()) {
                            for w in arr {
                                if let Some(s) = w.as_str() {
                                    println!("  警告：{s}");
                                }
                            }
                        }
                    }
                    return 0;
                }
            }
            let report = presets::load_report();
            if flags.json {
                print_json(&report);
            } else {
                println!("外部预设目录：{}", ext_dir.display());
                println!(
                    "预设统计：共 {} 条（内置 {}，外部 {}，覆盖内置 {}）",
                    report.total_count, report.builtin_count, report.external_count, report.override_count
                );
                for w in &report.warnings {
                    println!("  警告：{w}");
                }
            }
            0
        }
        Some("validate") => {
            let Some(file) = rest.get(1).map(String::as_str) else {
                print_err(flags.json, "用法：halcyon presets validate <预设文件.json>");
                return 2;
            };
            if let Ok(meta) = fs::metadata(file) {
                if meta.len() > presets::MAX_EXTERNAL_FILE_BYTES {
                    print_err(
                        flags.json,
                        &format!(
                            "预设文件体积超过上限（最大 {} KB）",
                            presets::MAX_EXTERNAL_FILE_BYTES / 1024
                        ),
                    );
                    return 1;
                }
            }
            let raw = match fs::read(file) {
                Ok(b) => b,
                Err(e) => {
                    print_err(flags.json, &format!("读取预设文件失败：{e}"));
                    return 1;
                }
            };
            let text = halcyon_core::util::decode_text_bytes(&raw);
            match presets::validate_presets_json(&text) {
                Ok(res) => {
                    if flags.json {
                        print_json(&res);
                    } else {
                        println!("校验通过：共 {} 条有效预设：", res.presets.len());
                        for p in &res.presets {
                            println!("  - {} ({}) [{}]", p.id, p.display_name(), p.protocol);
                        }
                        for w in &res.warnings {
                            println!("  提示：{w}");
                        }
                    }
                    0
                }
                Err(e) => {
                    print_err(flags.json, &e);
                    1
                }
            }
        }
        Some("import") => {
            let Some(file) = rest.get(1).map(String::as_str) else {
                print_err(flags.json, "用法：halcyon presets import <预设文件.json>");
                return 2;
            };
            if let Ok(meta) = fs::metadata(file) {
                if meta.len() > presets::MAX_EXTERNAL_FILE_BYTES {
                    print_err(
                        flags.json,
                        &format!(
                            "预设文件体积超过上限（最大 {} KB）",
                            presets::MAX_EXTERNAL_FILE_BYTES / 1024
                        ),
                    );
                    return 1;
                }
            }
            let raw = match fs::read(file) {
                Ok(b) => b,
                Err(e) => {
                    print_err(flags.json, &format!("读取预设文件失败：{e}"));
                    return 1;
                }
            };
            let text = halcyon_core::util::decode_text_bytes(&raw);
            let fname = Path::new(file)
                .file_name()
                .and_then(|s| s.to_str())
                .map(str::to_string);
            if let Some(client) = IpcClient::from_dir(data_dir) {
                match client.post_json(
                    "/api/presets/import",
                    &json!({ "json": text, "filename": fname }),
                ) {
                    Ok(v) => {
                        if flags.json {
                            print_json(&v);
                        } else {
                            let saved = v.get("saved_file").and_then(|x| x.as_str()).unwrap_or("");
                            let cnt = v
                                .get("imported_ids")
                                .and_then(|x| x.as_array())
                                .map(|a| a.len())
                                .unwrap_or(0);
                            println!("已导入 {cnt} 条外部预设（保存为 {saved}，守护已热重载）");
                        }
                        return 0;
                    }
                    Err(e) => {
                        print_err(flags.json, &e);
                        return 1;
                    }
                }
            }
            match presets::import_presets_json(&ext_dir, &text, fname.as_deref()) {
                Ok(res) => {
                    if flags.json {
                        print_json(&res);
                    } else {
                        println!(
                            "已导入 {} 条外部预设（保存至 {}）",
                            res.imported_ids.len(),
                            ext_dir.join(&res.saved_file).display()
                        );
                    }
                    0
                }
                Err(e) => {
                    print_err(flags.json, &e);
                    1
                }
            }
        }
        Some("remove" | "rm" | "delete") => {
            let Some(id) = rest.get(1).map(String::as_str) else {
                print_err(flags.json, "用法：halcyon presets remove <预设ID>");
                return 2;
            };
            if let Some(client) = IpcClient::from_dir(data_dir) {
                match client.post_json("/api/presets/remove", &json!({ "id": id })) {
                    Ok(v) => {
                        if flags.json {
                            print_json(&v);
                        } else {
                            println!("已移除外部预设：{id}（守护已热重载）");
                        }
                        return 0;
                    }
                    Err(e) => {
                        print_err(flags.json, &e);
                        return 1;
                    }
                }
            }
            match presets::remove_external_preset(&ext_dir, id) {
                Ok((true, report)) => {
                    if flags.json {
                        print_json(&json!({ "ok": true, "id": id, "meta": report }));
                    } else {
                        println!("已移除外部预设：{id}");
                    }
                    0
                }
                Ok((false, _)) => {
                    print_err(flags.json, "未找到对应的外部预设");
                    1
                }
                Err(e) => {
                    print_err(flags.json, &e);
                    1
                }
            }
        }
        Some("reload") => {
            if let Some(client) = IpcClient::from_dir(data_dir) {
                match client.post_json("/api/presets/reload", &json!({})) {
                    Ok(v) => {
                        if flags.json {
                            print_json(&v);
                        } else {
                            let meta = v.get("meta");
                            let tot = meta.and_then(|m| m.get("total_count")).and_then(|x| x.as_u64()).unwrap_or(0);
                            let ex = meta.and_then(|m| m.get("external_count")).and_then(|x| x.as_u64()).unwrap_or(0);
                            println!("守护已重新加载预设：共 {tot} 条（外部 {ex} 条）");
                        }
                        return 0;
                    }
                    Err(e) => {
                        print_err(flags.json, &e);
                        return 1;
                    }
                }
            }
            let report = presets::reload();
            if flags.json {
                print_json(&report);
            } else {
                println!(
                    "已扫描外部预设目录：共 {} 条（内置 {}，外部 {}）",
                    report.total_count, report.builtin_count, report.external_count
                );
            }
            0
        }
        Some("export") => {
            let id = flags.id.as_deref().unwrap_or("");
            let name = flags.name.as_deref().unwrap_or("");
            let campus = flags.campus.as_deref().unwrap_or("");
            let preset_res = if let Some(client) = IpcClient::from_dir(data_dir) {
                client
                    .post_json(
                        "/api/presets/export",
                        &json!({
                            "id": id,
                            "name": name,
                            "campus": campus,
                            "include_host": flags.include_host,
                        }),
                    )
                    .and_then(|v| {
                        v.get("preset")
                            .cloned()
                            .ok_or_else(|| "导出响应缺少 preset 字段".to_string())
                    })
            } else {
                let (cfg, _) = Config::load_read_only(&data_dir.join("config.json"));
                presets::export_config_as_preset(&cfg, id, name, campus, flags.include_host)
                    .and_then(|p| serde_json::to_value(p).map_err(|e| e.to_string()))
            };
            let val = match preset_res {
                Ok(v) => v,
                Err(e) => {
                    print_err(flags.json, &e);
                    return 1;
                }
            };
            let pretty = serde_json::to_string_pretty(&val).unwrap_or_default();
            if flags.export_set {
                let pid = val.get("id").and_then(|x| x.as_str()).unwrap_or("preset");
                let dst = flags
                    .export
                    .as_ref()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| data_dir.join(format!("preset-{pid}.json")));
                if let Err(e) = fs::write(&dst, format!("{pretty}\n").as_bytes()) {
                    print_err(flags.json, &format!("写出预设文件失败：{e}"));
                    return 1;
                }
                if flags.json {
                    print_json(&json!({ "ok": true, "path": dst.display().to_string(), "preset": val }));
                } else {
                    println!("已导出纯净预设文件：{}", dst.display());
                }
            } else {
                println!("{pretty}");
            }
            0
        }
        _ => {
            let query_slice = if sub.as_deref() == Some("list") {
                rest.get(1..).unwrap_or(&[])
            } else {
                rest
            };
            let q = query_slice.join(" ");
            let list: Vec<presets::Preset> = if let Some(client) = IpcClient::from_dir(data_dir) {
                let mut url = format!(
                    "/api/presets?q={}",
                    halcyon_core::util::percent_encode(&q)
                );
                if flags.external_only {
                    url.push_str("&origin=external");
                }
                match client.get_json(&url) {
                    Ok(v) => serde_json::from_value::<Vec<presets::Preset>>(v).unwrap_or_else(|_| {
                        let mut fb = presets::search(&q);
                        if flags.external_only {
                            fb.retain(|p| p.is_external());
                        }
                        fb
                    }),
                    Err(_) => {
                        let mut fb = presets::search(&q);
                        if flags.external_only {
                            fb.retain(|p| p.is_external());
                        }
                        fb
                    }
                }
            } else {
                let mut fb = presets::search(&q);
                if flags.external_only {
                    fb.retain(|p| p.is_external());
                }
                fb
            };
            if flags.json {
                print_json(&list);
                return 0;
            }
            println!("共匹配 {} 条高校预设：", list.len());
            for p in list {
                let host = if p.portal_host.is_empty() {
                    "(待填写/探测)"
                } else {
                    &p.portal_host
                };
                let origin_tag = match p.origin.as_str() {
                    presets::ORIGIN_EXTERNAL => " [外部]",
                    presets::ORIGIN_OVERRIDE => " [覆盖]",
                    _ => "",
                };
                println!(
                    "  {:<20} {:<24} {:<14} {}://{}:{}{}",
                    p.id,
                    p.display_name(),
                    p.protocol,
                    p.portal_scheme,
                    host,
                    p.portal_port,
                    origin_tag
                );
            }
            0
        }
    }
}

fn collect_network_snapshot(data_dir: &Path) -> NetworkSnapshot {
    if let Some(client) = IpcClient::from_dir(data_dir) {
        if let Ok(v) = client.get_json("/api/network") {
            if let Ok(snap) = serde_json::from_value::<NetworkSnapshot>(v) {
                return snap;
            }
        }
    }
    platform::net_info_provider().snapshot()
}

fn suggested_subnets_for(snap: &NetworkSnapshot) -> Vec<String> {
    let mut out = Vec::new();
    for ip in &snap.ipv4s {
        if let Some(cidr) = suggest_subnet_cidr(ip) {
            if !out.contains(&cidr) {
                out.push(cidr);
            }
        }
    }
    out
}

fn load_config_for_profiles(data_dir: &Path) -> Result<(Config, Option<IpcClient>), String> {
    if let Some(client) = IpcClient::from_dir(data_dir) {
        let v = client.get_json("/api/config")?;
        let cfg: Config = serde_json::from_value(v).map_err(|e| format!("解析守护配置失败：{e}"))?;
        return Ok((cfg, Some(client)));
    }
    let cfg_path = data_dir.join("config.json");
    let (cfg, err) = Config::load_read_only(&cfg_path);
    if let Some(e) = err {
        // A missing file yields `(default, None)`; any error here means the file exists or could
        // not be read/parsed (including permission errors). Never fall back to defaults, or a
        // later `cfg.save()` would silently overwrite the user's original configuration.
        return Err(format!(
            "读取 config.json 失败（{e}），为避免覆盖原配置已中止；请修复或备份该文件后重试。"
        ));
    }
    Ok((cfg, None))
}

fn save_profiles_config(
    data_dir: &Path,
    client: Option<&IpcClient>,
    mut cfg: Config,
    patch: Value,
) -> Result<Config, String> {
    if let Some(c) = client {
        let v = c.post_json("/api/config", &patch)?;
        if let Some(cfg_v) = v.get("config") {
            if let Ok(updated) = serde_json::from_value::<Config>(cfg_v.clone()) {
                return Ok(updated);
            }
        }
        cfg.normalize();
        return Ok(cfg);
    }
    let cfg_path = data_dir.join("config.json");
    cfg.save(&cfg_path)?;
    Ok(cfg)
}

fn format_profile_matcher_summary(m: &ProfileMatch) -> String {
    let mut parts = Vec::new();
    if !m.ssids.is_empty() {
        parts.push(format!("SSID={}", m.ssids.join(",")));
    }
    if !m.gateways.is_empty() {
        parts.push(format!("网关={}", m.gateways.join(",")));
    }
    if !m.subnets.is_empty() {
        parts.push(format!("网段={}", m.subnets.join(",")));
    }
    if !m.adapters.is_empty() {
        parts.push(format!("网卡={}", m.adapters.join(",")));
    }
    if parts.is_empty() {
        "(无匹配条件)".to_string()
    } else {
        parts.join(" | ")
    }
}

fn cmd_profiles(data_dir: &Path, rest: &[String], flags: &Flags) -> i32 {
    let sub = rest
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "list".into());

    match sub.as_str() {
        "list" | "ls" => {
            let (cfg, _) = match load_config_for_profiles(data_dir) {
                Ok(v) => v,
                Err(e) => {
                    print_err(flags.json, &e);
                    return 1;
                }
            };
            if flags.json {
                print_json(&json!({
                    "profiles_only_matched": cfg.profiles_only_matched,
                    "profiles": cfg.profiles,
                }));
                return 0;
            }
            println!(
                "匹配模式：{}",
                if cfg.profiles_only_matched {
                    "仅匹配已配置情境（matched-only）"
                } else {
                    "所有网络默认启用（all）"
                }
            );
            if cfg.profiles.is_empty() {
                println!("暂无已配置的网络情境。");
                return 0;
            }
            for (i, p) in cfg.profiles.iter().enumerate() {
                let kind = if p.silent { "静默" } else { "校园网" };
                let state_tag = if p.enabled { "启用" } else { "停用" };
                let matcher = format_profile_matcher_summary(&p.matcher);
                let mut extras = Vec::new();
                if !p.silent {
                    if let Some(ref host) = p.overrides.portal_host {
                        extras.push(format!("门户={host}"));
                    } else if let Some(ref pid) = p.overrides.preset_id {
                        extras.push(format!("预设={pid}"));
                    }
                    if !p.preferred_account.is_empty() {
                        extras.push(format!("首选账号={}", p.preferred_account));
                    }
                }
                let extra_str = if extras.is_empty() {
                    String::new()
                } else {
                    format!("  [{}]", extras.join("，"))
                };
                println!(
                    "  [{}] {} ({}) [{}/{}]  {}{}",
                    i + 1,
                    p.name,
                    p.id,
                    kind,
                    state_tag,
                    matcher,
                    extra_str
                );
            }
            0
        }
        "snapshot" | "snap" => {
            let snap = collect_network_snapshot(data_dir);
            let suggested_subnets = suggested_subnets_for(&snap);
            if flags.json {
                print_json(&json!({
                    "ssids": snap.ssids,
                    "gateways": snap.gateways,
                    "ipv4s": snap.ipv4s,
                    "adapters": snap.adapters,
                    "dns_suffixes": snap.dns_suffixes,
                    "suggested_subnets": suggested_subnets,
                }));
                return 0;
            }
            let fmt_list = |xs: &[String]| -> String {
                if xs.is_empty() {
                    "(无)".to_string()
                } else {
                    xs.join(", ")
                }
            };
            println!("Wi-Fi SSID：{}", fmt_list(&snap.ssids));
            println!("默认网关：{}", fmt_list(&snap.gateways));
            println!("本机 IPv4：{}", fmt_list(&snap.ipv4s));
            println!("物理网卡：{}", fmt_list(&snap.adapters));
            println!("建议 /24 网段：{}", fmt_list(&suggested_subnets));
            if !snap.dns_suffixes.is_empty() {
                println!("DNS 后缀：{}", fmt_list(&snap.dns_suffixes));
            }
            0
        }
        "ignore-current" => {
            let custom_name = rest
                .get(1..)
                .map(|s| s.join(" "))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let snap = collect_network_snapshot(data_dir);
            let mut matcher = ProfileMatch::default();
            let default_label = if let Some(ssid) = snap.ssids.first() {
                matcher.ssids.push(ssid.clone());
                ssid.clone()
            } else if let Some(gw) = snap.gateways.first() {
                matcher.gateways.push(gw.clone());
                format!("网络 {gw}")
            } else if let Some(cidr) = snap.ipv4s.iter().find_map(|ip| suggest_subnet_cidr(ip)) {
                matcher.subnets.push(cidr.clone());
                format!("网段 {cidr}")
            } else if let Some(ad) = snap.adapters.first() {
                matcher.adapters.push(ad.clone());
                ad.clone()
            } else {
                print_err(
                    flags.json,
                    "暂未检测到当前网络的 SSID、网关、网段或物理网卡，无法自动生成静默规则",
                );
                return 3;
            };
            matcher.normalize();

            let (mut cfg, client) = match load_config_for_profiles(data_dir) {
                Ok(v) => v,
                Err(e) => {
                    print_err(flags.json, &e);
                    return 1;
                }
            };
            let label = custom_name.clone().unwrap_or(default_label);
            let mut reused = false;
            if let Some(existing) = cfg
                .profiles
                .iter_mut()
                .find(|p| p.silent && p.matcher == matcher)
            {
                existing.enabled = true;
                if let Some(ref cn) = custom_name {
                    existing.name = cn.clone();
                }
                reused = true;
            } else {
                let item = NetworkProfile {
                    id: String::new(),
                    name: label.clone(),
                    enabled: true,
                    silent: true,
                    matcher: matcher.clone(),
                    preferred_account: String::new(),
                    overrides: PortalOverrides::default(),
                };
                cfg.profiles.insert(0, item);
            }
            cfg.normalize();
            let patch = json!({ "profiles": cfg.profiles });
            let updated = match save_profiles_config(data_dir, client.as_ref(), cfg, patch) {
                Ok(c) => c,
                Err(e) => {
                    print_err(flags.json, &e);
                    return 1;
                }
            };
            let saved_profile = updated
                .profiles
                .iter()
                .find(|p| p.silent && p.matcher == matcher)
                .cloned();
            if flags.json {
                print_json(&json!({
                    "ok": true,
                    "reused": reused,
                    "profile": saved_profile,
                    "profiles_count": updated.profiles.len(),
                }));
            } else if reused {
                let shown = saved_profile
                    .as_ref()
                    .map(|p| p.name.as_str())
                    .unwrap_or(&label);
                println!(
                    "已重新启用静默情境「{shown}」（{}）。",
                    format_profile_matcher_summary(&matcher)
                );
            } else {
                let id_str = saved_profile
                    .as_ref()
                    .map(|p| p.id.as_str())
                    .unwrap_or("");
                println!(
                    "已添加静默情境「{label}」（id={id_str}，{}）。",
                    format_profile_matcher_summary(&matcher)
                );
            }
            0
        }
        "remove" | "rm" | "delete" => {
            let target = rest
                .get(1..)
                .map(|s| s.join(" "))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let Some(target) = target else {
                print_err(flags.json, "用法：halcyon profiles remove <id|名称>");
                return 2;
            };
            let (mut cfg, client) = match load_config_for_profiles(data_dir) {
                Ok(v) => v,
                Err(e) => {
                    print_err(flags.json, &e);
                    return 1;
                }
            };
            let idx = cfg
                .profiles
                .iter()
                .position(|p| p.id.eq_ignore_ascii_case(&target))
                .or_else(|| {
                    cfg.profiles
                        .iter()
                        .position(|p| p.name.eq_ignore_ascii_case(&target))
                });
            let Some(rm_idx) = idx else {
                print_err(flags.json, &format!("未找到匹配的网络情境：{target}"));
                return 1;
            };
            let removed = cfg.profiles.remove(rm_idx);
            let patch = json!({ "profiles": cfg.profiles });
            let updated = match save_profiles_config(data_dir, client.as_ref(), cfg, patch) {
                Ok(c) => c,
                Err(e) => {
                    print_err(flags.json, &e);
                    return 1;
                }
            };
            if flags.json {
                print_json(&json!({
                    "ok": true,
                    "removed": removed,
                    "profiles_count": updated.profiles.len(),
                }));
            } else {
                println!(
                    "已删除网络情境「{}」（id={}），剩余 {} 条。",
                    removed.name,
                    removed.id,
                    updated.profiles.len()
                );
            }
            0
        }
        "mode" => {
            let Some(val) = rest.get(1).map(|s| s.trim().to_ascii_lowercase()) else {
                print_err(flags.json, "用法：halcyon profiles mode <all|matched-only>");
                return 2;
            };
            let only_matched = match val.as_str() {
                "all" => false,
                "matched-only" => true,
                _ => {
                    print_err(flags.json, "无效模式：仅支持 all 或 matched-only");
                    return 2;
                }
            };
            let (mut cfg, client) = match load_config_for_profiles(data_dir) {
                Ok(v) => v,
                Err(e) => {
                    print_err(flags.json, &e);
                    return 1;
                }
            };
            cfg.profiles_only_matched = only_matched;
            let patch = json!({ "profiles_only_matched": only_matched });
            if let Err(e) = save_profiles_config(data_dir, client.as_ref(), cfg, patch) {
                print_err(flags.json, &e);
                return 1;
            }
            if flags.json {
                print_json(&json!({
                    "ok": true,
                    "mode": if only_matched { "matched-only" } else { "all" },
                    "profiles_only_matched": only_matched,
                }));
            } else if only_matched {
                println!("已切换为仅匹配模式（matched-only）：未命中情境的网络将自动静默。");
            } else {
                println!("已切换为默认模式（all）：未命中静默规则的网络将使用默认配置。");
            }
            0
        }
        _ => {
            print_err(
                flags.json,
                "用法：halcyon profiles [list|snapshot|ignore-current [名称]|remove <id|名称>|mode <all|matched-only>]",
            );
            2
        }
    }
}

fn parse_schedule_days(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut days = Vec::new();
    for part in trimmed.split([',', '，', ' ']) {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let d = p
            .parse::<u8>()
            .map_err(|_| format!("无效星期值：{p}（仅支持 1-7，如 1,2,3,4,5）"))?;
        if !(1..=7).contains(&d) {
            return Err(format!("无效星期值：{d}（仅支持 1=周一 .. 7=周日）"));
        }
        days.push(d);
    }
    days.sort_unstable();
    days.dedup();
    Ok(days)
}

fn format_days_zh(days: &[u8]) -> String {
    if days.is_empty() || days.len() == 7 {
        return "每天".to_string();
    }
    const NAMES: [&str; 7] = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"];
    days.iter()
        .filter_map(|&d| NAMES.get((d.saturating_sub(1)) as usize).copied())
        .collect::<Vec<_>>()
        .join(",")
}

fn device_policy_zh(policy: &str) -> &'static str {
    match policy {
        POLICY_DEVICE_KICK_OLDEST => "自动踢出最早在线设备并重连",
        POLICY_DEVICE_SWITCH_ACCOUNT => "自动切换至下一个备用账号",
        _ => "仅提醒，不自动踢设备",
    }
}

fn extract_ipc_error_detail(err: &str) -> (Option<u16>, String) {
    if let Some(rest) = err.strip_prefix("HTTP ") {
        if let Some((code_str, body)) = rest.split_once(':') {
            if let Ok(code) = code_str.trim().parse::<u16>() {
                let body_trim = body.trim();
                if let Ok(v) = serde_json::from_str::<Value>(body_trim) {
                    if let Some(msg) = v.get("error").and_then(|x| x.as_str()) {
                        return (Some(code), msg.to_string());
                    }
                }
                return (Some(code), body_trim.to_string());
            }
        }
    }
    (None, err.to_string())
}

fn cmd_schedule(data_dir: &Path, rest: &[String], flags: &Flags) -> i32 {
    let sub = rest
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "status".into());

    match sub.as_str() {
        "status" | "show" | "list" => {
            let (cfg, client) = match load_config_for_profiles(data_dir) {
                Ok(v) => v,
                Err(e) => {
                    print_err(flags.json, &e);
                    return 1;
                }
            };
            let daemon_online = client.is_some();
            let (hooks_allowed, low_balance_alert) = if let Some(ref c) = client {
                if let Ok(boot) = c.get_json("/api/bootstrap") {
                    let ha = boot
                        .get("hooks_allowed")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(c.info().mode != "service");
                    let lba = boot.get("low_balance_alert").cloned().unwrap_or(Value::Null);
                    (Some(ha), lba)
                } else {
                    (Some(c.info().mode != "service"), Value::Null)
                }
            } else {
                (None, Value::Null)
            };

            if flags.json {
                print_json(&json!({
                    "quiet_hours_enabled": cfg.quiet_hours_enabled,
                    "quiet_windows": cfg.quiet_windows,
                    "quiet_reconnect_delay_sec": cfg.quiet_reconnect_delay_sec,
                    "low_balance_enabled": cfg.low_balance_enabled,
                    "low_balance_threshold": cfg.low_balance_threshold,
                    "low_balance_cooldown_hours": cfg.low_balance_cooldown_hours,
                    "device_limit_policy": cfg.device_limit_policy,
                    "hook_on_login": cfg.hook_on_login,
                    "hook_on_offline": cfg.hook_on_offline,
                    "hook_timeout_sec": cfg.hook_timeout_sec,
                    "daemon_online": daemon_online,
                    "hooks_allowed": hooks_allowed,
                    "low_balance_alert": low_balance_alert,
                }));
                return 0;
            }

            println!(
                "定时断网免打扰：{}（复网延迟 {} 秒）",
                if cfg.quiet_hours_enabled { "已开启" } else { "未开启" },
                cfg.quiet_reconnect_delay_sec
            );
            if cfg.quiet_windows.is_empty() {
                println!("  暂无免打扰时段。");
            } else {
                for (i, w) in cfg.quiet_windows.iter().enumerate() {
                    let title = if w.name.is_empty() { "未命名时段" } else { w.name.as_str() };
                    let tag = if w.enabled { "启用" } else { "停用" };
                    println!(
                        "  [{}] {}  {}-{}  {}  [{}]",
                        i + 1,
                        title,
                        w.start,
                        w.end,
                        format_days_zh(&w.days),
                        tag
                    );
                }
            }
            println!(
                "低余额预警：{}（阈值 {:.2} 元，冷却 {} 小时）",
                if cfg.low_balance_enabled { "已开启" } else { "未开启" },
                cfg.low_balance_threshold,
                cfg.low_balance_cooldown_hours
            );
            if low_balance_alert.get("active").and_then(|v| v.as_bool()) == Some(true) {
                let acct = low_balance_alert
                    .get("account_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("-");
                let bal = low_balance_alert
                    .get("left_money")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                println!("  当前预警：账号『{acct}』余额 {bal:.2} 元");
            }
            println!(
                "设备数超限策略：{}（{}）",
                cfg.device_limit_policy,
                device_policy_zh(&cfg.device_limit_policy)
            );
            let login_h = if cfg.hook_on_login.is_empty() { "(未设置)" } else { cfg.hook_on_login.as_str() };
            let off_h = if cfg.hook_on_offline.is_empty() { "(未设置)" } else { cfg.hook_on_offline.as_str() };
            let allow_note = match hooks_allowed {
                Some(false) => "  [系统服务模式：已强制禁用]",
                Some(true) => "  [当前允许执行]",
                None => "",
            };
            println!(
                "脚本 Hook：登录后={login_h}  断网后={off_h}  超时={} 秒{allow_note}",
                cfg.hook_timeout_sec
            );
            0
        }
        "quiet" => {
            let action = rest.get(1).map(|s| s.to_ascii_lowercase());
            match action.as_deref() {
                Some("on") | Some("off") => {
                    let enabled = action.as_deref() == Some("on");
                    let (mut cfg, client) = match load_config_for_profiles(data_dir) {
                        Ok(v) => v,
                        Err(e) => {
                            print_err(flags.json, &e);
                            return 1;
                        }
                    };
                    cfg.quiet_hours_enabled = enabled;
                    let patch = json!({ "quiet_hours_enabled": enabled });
                    let updated = match save_profiles_config(data_dir, client.as_ref(), cfg, patch) {
                        Ok(c) => c,
                        Err(e) => {
                            print_err(flags.json, &e);
                            return 1;
                        }
                    };
                    if flags.json {
                        print_json(&json!({
                            "ok": true,
                            "quiet_hours_enabled": updated.quiet_hours_enabled,
                        }));
                    } else if updated.quiet_hours_enabled {
                        println!("已开启校园网定时断网免打扰。");
                    } else {
                        println!("已关闭校园网定时断网免打扰。");
                    }
                    0
                }
                Some("add") => {
                    let Some(start_raw) = flags.start.as_deref() else {
                        print_err(
                            flags.json,
                            "用法：halcyon schedule quiet add --start HH:MM --end HH:MM [--days 1,2,3,4,5] [--name <名称>]",
                        );
                        return 2;
                    };
                    let Some(end_raw) = flags.end.as_deref() else {
                        print_err(
                            flags.json,
                            "用法：halcyon schedule quiet add --start HH:MM --end HH:MM [--days 1,2,3,4,5] [--name <名称>]",
                        );
                        return 2;
                    };
                    let Some(start_m) = parse_hhmm(start_raw) else {
                        print_err(flags.json, &format!("无效开始时间：{start_raw}（格式应为 HH:MM）"));
                        return 2;
                    };
                    let Some(end_m) = parse_hhmm(end_raw) else {
                        print_err(flags.json, &format!("无效结束时间：{end_raw}（格式应为 HH:MM）"));
                        return 2;
                    };
                    if start_m == end_m {
                        print_err(flags.json, "开始时间与结束时间不能相同");
                        return 2;
                    }
                    let days = match flags.days.as_deref() {
                        Some(d) => match parse_schedule_days(d) {
                            Ok(v) => v,
                            Err(e) => {
                                print_err(flags.json, &e);
                                return 2;
                            }
                        },
                        None => Vec::new(),
                    };
                    let (mut cfg, client) = match load_config_for_profiles(data_dir) {
                        Ok(v) => v,
                        Err(e) => {
                            print_err(flags.json, &e);
                            return 1;
                        }
                    };
                    if cfg.quiet_windows.len() >= 16 {
                        print_err(flags.json, "免打扰时段最多支持 16 条，请先清理后再添加");
                        return 1;
                    }
                    let win = QuietWindow {
                        name: flags.name.clone().unwrap_or_default().trim().to_string(),
                        enabled: true,
                        start: format!("{:02}:{:02}", start_m / 60, start_m % 60),
                        end: format!("{:02}:{:02}", end_m / 60, end_m % 60),
                        days,
                    };
                    cfg.quiet_windows.push(win.clone());
                    cfg.normalize();
                    let patch = json!({ "quiet_windows": cfg.quiet_windows });
                    let updated = match save_profiles_config(data_dir, client.as_ref(), cfg, patch) {
                        Ok(c) => c,
                        Err(e) => {
                            print_err(flags.json, &e);
                            return 1;
                        }
                    };
                    if flags.json {
                        print_json(&json!({
                            "ok": true,
                            "window": win,
                            "quiet_windows": updated.quiet_windows,
                            "quiet_hours_enabled": updated.quiet_hours_enabled,
                        }));
                    } else {
                        let title = if win.name.is_empty() { "未命名时段" } else { win.name.as_str() };
                        println!(
                            "已添加免打扰时段「{title}」（{}-{}，{}），当前共 {} 条。",
                            win.start,
                            win.end,
                            format_days_zh(&win.days),
                            updated.quiet_windows.len()
                        );
                        if !updated.quiet_hours_enabled {
                            println!("提示：免打扰总开关当前未开启，可执行 halcyon schedule quiet on 启用。");
                        }
                    }
                    0
                }
                Some("clear") => {
                    let (mut cfg, client) = match load_config_for_profiles(data_dir) {
                        Ok(v) => v,
                        Err(e) => {
                            print_err(flags.json, &e);
                            return 1;
                        }
                    };
                    cfg.quiet_windows.clear();
                    let patch = json!({ "quiet_windows": [] });
                    if let Err(e) = save_profiles_config(data_dir, client.as_ref(), cfg, patch) {
                        print_err(flags.json, &e);
                        return 1;
                    }
                    if flags.json {
                        print_json(&json!({ "ok": true, "quiet_windows": [] }));
                    } else {
                        println!("已清空全部免打扰时段。");
                    }
                    0
                }
                _ => {
                    print_err(
                        flags.json,
                        "用法：halcyon schedule quiet <on|off|add --start HH:MM --end HH:MM [--days 1,2,3,4,5] [--name 名称]|clear>",
                    );
                    2
                }
            }
        }
        "policy" => {
            let Some(val) = rest.get(1).map(|s| s.trim().to_ascii_lowercase()) else {
                print_err(
                    flags.json,
                    "用法：halcyon schedule policy <notify|kick_oldest|switch_account>",
                );
                return 2;
            };
            let policy = match val.as_str() {
                POLICY_DEVICE_NOTIFY => POLICY_DEVICE_NOTIFY,
                POLICY_DEVICE_KICK_OLDEST => POLICY_DEVICE_KICK_OLDEST,
                POLICY_DEVICE_SWITCH_ACCOUNT => POLICY_DEVICE_SWITCH_ACCOUNT,
                _ => {
                    print_err(
                        flags.json,
                        "无效策略：仅支持 notify、kick_oldest 或 switch_account",
                    );
                    return 2;
                }
            };
            let (mut cfg, client) = match load_config_for_profiles(data_dir) {
                Ok(v) => v,
                Err(e) => {
                    print_err(flags.json, &e);
                    return 1;
                }
            };
            cfg.device_limit_policy = policy.to_string();
            let patch = json!({ "device_limit_policy": policy });
            let updated = match save_profiles_config(data_dir, client.as_ref(), cfg, patch) {
                Ok(c) => c,
                Err(e) => {
                    print_err(flags.json, &e);
                    return 1;
                }
            };
            if flags.json {
                print_json(&json!({
                    "ok": true,
                    "device_limit_policy": updated.device_limit_policy,
                }));
            } else {
                println!(
                    "已设置设备数超限策略：{}（{}）。",
                    device_policy_zh(&updated.device_limit_policy),
                    updated.device_limit_policy
                );
            }
            0
        }
        "balance" => {
            let action = rest.get(1).map(|s| s.trim().to_ascii_lowercase());
            let enabled = match action.as_deref() {
                Some("on") => true,
                Some("off") => false,
                _ => {
                    print_err(
                        flags.json,
                        "用法：halcyon schedule balance <on|off> [--threshold <元>] [--cooldown <小时>]",
                    );
                    return 2;
                }
            };
            let (mut cfg, client) = match load_config_for_profiles(data_dir) {
                Ok(v) => v,
                Err(e) => {
                    print_err(flags.json, &e);
                    return 1;
                }
            };
            cfg.low_balance_enabled = enabled;
            let mut patch_map = serde_json::Map::new();
            patch_map.insert("low_balance_enabled".into(), Value::Bool(enabled));
            if let Some(th) = flags.threshold {
                cfg.low_balance_threshold = th;
                patch_map.insert("low_balance_threshold".into(), json!(th));
            }
            if let Some(cd) = flags.cooldown {
                cfg.low_balance_cooldown_hours = cd;
                patch_map.insert("low_balance_cooldown_hours".into(), json!(cd));
            }
            let updated = match save_profiles_config(
                data_dir,
                client.as_ref(),
                cfg,
                Value::Object(patch_map),
            ) {
                Ok(c) => c,
                Err(e) => {
                    print_err(flags.json, &e);
                    return 1;
                }
            };
            if flags.json {
                print_json(&json!({
                    "ok": true,
                    "low_balance_enabled": updated.low_balance_enabled,
                    "low_balance_threshold": updated.low_balance_threshold,
                    "low_balance_cooldown_hours": updated.low_balance_cooldown_hours,
                }));
            } else {
                println!(
                    "低余额预警已{}（阈值 {:.2} 元，冷却 {} 小时）。",
                    if updated.low_balance_enabled { "开启" } else { "关闭" },
                    updated.low_balance_threshold,
                    updated.low_balance_cooldown_hours
                );
            }
            0
        }
        "hook" => {
            let action = rest.get(1).map(|s| s.to_ascii_lowercase());
            if action.as_deref() != Some("test") {
                print_err(
                    flags.json,
                    "用法：halcyon schedule hook test <login|offline> [--path <脚本路径>]",
                );
                return 2;
            }
            let ev_raw = rest.get(2).map(|s| s.trim().to_ascii_lowercase());
            let (hook_event, ev_str) = match ev_raw.as_deref() {
                Some("login") => (HookEvent::Login, "login"),
                Some("offline") => (HookEvent::Offline, "offline"),
                _ => {
                    print_err(
                        flags.json,
                        "用法：halcyon schedule hook test <login|offline> [--path <脚本路径>]",
                    );
                    return 2;
                }
            };
            if let Some(client) = IpcClient::from_dir(data_dir) {
                let mut body = serde_json::Map::new();
                body.insert("event".into(), Value::String(ev_str.to_string()));
                if let Some(ref p) = flags.path {
                    body.insert("path".into(), Value::String(p.clone()));
                }
                match client.post_json("/api/hooks/test", &Value::Object(body)) {
                    Ok(v) => {
                        if flags.json {
                            print_json(&v);
                        } else {
                            let ok = v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false);
                            let dur = v.get("duration_ms").and_then(|x| x.as_u64()).unwrap_or(0);
                            let code = v.get("exit_code").and_then(|x| x.as_i64());
                            let out = v.get("output").and_then(|x| x.as_str()).unwrap_or("");
                            let err = v.get("error").and_then(|x| x.as_str()).unwrap_or("");
                            if ok {
                                println!("Hook 测试成功（事件={ev_str}，耗时={dur}ms）");
                            } else {
                                println!(
                                    "Hook 测试失败（事件={ev_str}，退出码={:?}，耗时={dur}ms）：{err}",
                                    code
                                );
                            }
                            if !out.is_empty() {
                                println!("输出：\n{out}");
                            }
                        }
                        return if v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false) { 0 } else { 1 };
                    }
                    Err(e) => {
                        let (http_code, msg) = extract_ipc_error_detail(&e);
                        if http_code == Some(403) {
                            if flags.json {
                                print_json(&json!({ "ok": false, "status": 403, "error": msg }));
                            } else {
                                eprintln!("错误（403）：{msg}");
                            }
                            return 4;
                        }
                        print_err(flags.json, &msg);
                        return if http_code == Some(400) { 2 } else { 1 };
                    }
                }
            }

            let (cfg, _) = match load_config_for_profiles(data_dir) {
                Ok(v) => v,
                Err(e) => {
                    print_err(flags.json, &e);
                    return 1;
                }
            };
            let script_path = flags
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
                print_err(flags.json, "请先填写脚本路径");
                return 2;
            }
            let ctx = HookContext {
                event: hook_event,
                state: "offline".to_string(),
                account_name: String::new(),
                ip: String::new(),
                portal: cfg.portal_authority(),
                profile_name: String::new(),
                reason: "manual test".to_string(),
                timestamp: format_local_datetime(now_unix_secs()),
            };
            let res = run_hook_sync(&script_path, &ctx, cfg.hook_timeout_sec);
            if flags.json {
                print_json(&res);
            } else if res.ok {
                println!("Hook 本地测试成功（事件={ev_str}，耗时={}ms）", res.duration_ms);
                if !res.output.is_empty() {
                    println!("输出：\n{}", res.output);
                }
            } else {
                println!(
                    "Hook 本地测试失败（事件={ev_str}，退出码={:?}，耗时={}ms）：{}",
                    res.exit_code, res.duration_ms, res.error
                );
                if !res.output.is_empty() {
                    println!("输出：\n{}", res.output);
                }
            }
            if res.ok { 0 } else { 1 }
        }
        _ => {
            print_err(
                flags.json,
                "用法：halcyon schedule [status|quiet <on|off|add|clear>|policy <notify|kick_oldest|switch_account>|balance <on|off>|hook test <login|offline>]",
            );
            2
        }
    }
}

fn cmd_accounts(data_dir: &Path, rest: &[String], flags: &Flags) -> i32 {
    let sub = rest.first().map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "list".into());
    if let Some(client) = IpcClient::from_dir(data_dir) {
        if client.info().mode == "service" {
            if sub == "list" {
                match client.get_json("/api/accounts") {
                    Ok(v) => {
                        if flags.json {
                            print_json(&v);
                        } else {
                            let arr = v.get("accounts").and_then(|a| a.as_array());
                            if let Some(list) = arr {
                                if list.is_empty() {
                                    println!("暂无账号。");
                                } else {
                                    for a in list {
                                        let idx = a.get("index").and_then(|x| x.as_u64()).unwrap_or(0) + 1;
                                        let name = a.get("name").and_then(|x| x.as_str()).unwrap_or("");
                                        let id = a.get("id").and_then(|x| x.as_str()).unwrap_or("");
                                        let carrier = a.get("carrier").and_then(|x| x.as_str()).unwrap_or("");
                                        let pwd_ok = a.get("has_password").and_then(|x| x.as_bool()).unwrap_or(false);
                                        println!("[{idx}] {name}  {id}  ({carrier})  {}", if pwd_ok { "已保存密码" } else { "未填密码" });
                                    }
                                }
                            }
                        }
                        return 0;
                    }
                    Err(e) => {
                        print_err(flags.json, &e);
                        return 1;
                    }
                }
            } else {
                print_err(
                    flags.json,
                    "当前运行在系统服务模式，请通过图形界面修改账号，避免使用本地旧 accounts.txt 覆盖服务凭据。",
                );
                return 4;
            }
        }
    }
    let store = make_account_store(data_dir, false);
    let (cfg, _) = Config::load_read_only(&data_dir.join("config.json"));
    store.set_carriers(cfg.carriers);

    match sub.as_str() {
        "list" => {
            let (views, warn) = store.load_views();
            if flags.json {
                print_json(&json!({ "accounts": views, "warning": warn }));
            } else if views.is_empty() {
                println!("暂无账号。");
            } else {
                for a in views {
                    let role = if a.is_primary { "主" } else { "备" };
                    let pwd_tag = if a.undecryptable {
                        "无法解密"
                    } else if a.has_password {
                        if a.encrypted { "已加密" } else { "已设置" }
                    } else {
                        "未设置"
                    };
                    println!("  [{}] ({role}) {}  {}  {}  [{}]", a.index, a.name, a.full, a.carrier, pwd_tag);
                }
            }
            0
        }
        "add" => {
            let Some(id) = rest.get(1) else {
                print_err(flags.json, "用法：halcyon accounts add <学号> <密码> [运营商] [名称]");
                return 2;
            };
            let Some(pwd) = rest.get(2) else {
                print_err(flags.json, "用法：halcyon accounts add <学号> <密码> [运营商] [名称]");
                return 2;
            };
            let carrier = rest.get(3).cloned().unwrap_or_else(|| "校园网".into());
            let name = rest.get(4).cloned().unwrap_or_default();
            let (existing, _) = store.load_views();
            let mut inputs: Vec<AccountInput> = existing
                .into_iter()
                .map(|a| AccountInput {
                    name: a.name,
                    id: a.id,
                    carrier: a.carrier,
                    password: String::new(),
                    keep_password: true,
                    prev_id: String::new(),
                })
                .collect();
            inputs.push(AccountInput {
                name,
                id: id.clone(),
                carrier,
                password: pwd.clone(),
                keep_password: false,
                prev_id: String::new(),
            });
            save_accounts_via_ipc_or_store(data_dir, &store, &inputs, flags.json)
        }
        "remove" | "rm" | "delete" => {
            let Some(target) = rest.get(1) else {
                print_err(flags.json, "用法：halcyon accounts remove <序号|学号>");
                return 2;
            };
            let (existing, _) = store.load_views();
            let idx = target
                .parse::<usize>()
                .ok()
                .filter(|&i| i < existing.len())
                .or_else(|| existing.iter().position(|a| a.id.eq_ignore_ascii_case(target) || a.full.eq_ignore_ascii_case(target)));
            let Some(rm_idx) = idx else {
                print_err(flags.json, "未找到匹配账号");
                return 1;
            };
            let inputs: Vec<AccountInput> = existing
                .into_iter()
                .enumerate()
                .filter(|(i, _)| *i != rm_idx)
                .map(|(_, a)| AccountInput {
                    name: a.name,
                    id: a.id,
                    carrier: a.carrier,
                    password: String::new(),
                    keep_password: true,
                    prev_id: String::new(),
                })
                .collect();
            save_accounts_via_ipc_or_store(data_dir, &store, &inputs, flags.json)
        }
        "move" => {
            let (Some(fs), Some(ts)) = (rest.get(1), rest.get(2)) else {
                print_err(flags.json, "用法：halcyon accounts move <原序号> <新序号>");
                return 2;
            };
            let (Ok(from), Ok(to)) = (fs.parse::<usize>(), ts.parse::<usize>()) else {
                print_err(flags.json, "序号必须为非负整数");
                return 2;
            };
            let (mut existing, _) = store.load_views();
            if from >= existing.len() || to >= existing.len() {
                print_err(flags.json, "序号超出范围");
                return 2;
            }
            let item = existing.remove(from);
            existing.insert(to, item);
            let inputs: Vec<AccountInput> = existing
                .into_iter()
                .map(|a| AccountInput {
                    name: a.name,
                    id: a.id,
                    carrier: a.carrier,
                    password: String::new(),
                    keep_password: true,
                    prev_id: String::new(),
                })
                .collect();
            save_accounts_via_ipc_or_store(data_dir, &store, &inputs, flags.json)
        }
        _ => {
            print_err(flags.json, "用法：halcyon accounts [list|add|remove|move]");
            2
        }
    }
}

fn save_accounts_via_ipc_or_store(
    data_dir: &Path,
    store: &halcyon_core::accounts::AccountStore,
    inputs: &[AccountInput],
    as_json: bool,
) -> i32 {
    if let Some(client) = IpcClient::from_dir(data_dir) {
        match client.post_json("/api/accounts", &json!({ "accounts": inputs })) {
            Ok(v) => {
                if as_json {
                    print_json(&v);
                } else {
                    println!("已保存账号列表（共 {} 个）。", inputs.len());
                }
                return 0;
            }
            Err(e) => {
                print_err(as_json, &e);
                return 1;
            }
        }
    }
    match store.save_inputs(inputs) {
        Ok(()) => {
            if as_json {
                print_json(&json!({ "ok": true, "count": inputs.len() }));
            } else {
                println!("已保存账号列表（共 {} 个）。", inputs.len());
            }
            0
        }
        Err(e) => {
            print_err(as_json, &e);
            1
        }
    }
}

fn cmd_migrate(data_dir: &Path, from: Option<&str>, flags: &Flags) -> i32 {
    let Some(dir) = from.map(str::trim).filter(|s| !s.is_empty()) else {
        print_err(flags.json, "用法：halcyon migrate <旧版目录路径>");
        return 2;
    };
    if let Some(client) = IpcClient::from_dir(data_dir) {
        let body = if client.info().mode == "service" {
            let (accounts, accounts_warning) = runtime::prepare_user_migrate_accounts(Path::new(dir));
            json!({
                "from_dir": dir,
                "accounts": accounts,
                "accounts_warning": accounts_warning,
            })
        } else {
            json!({ "from_dir": dir })
        };
        match client.post_json("/api/migrate", &body) {
            Ok(v) => {
                if flags.json {
                    print_json(&v);
                } else if v.get("ok").and_then(|x| x.as_bool()) == Some(true) {
                    println!("导入完成。");
                    if let Some(notes) = v.get("notes").and_then(|x| x.as_array()) {
                        for n in notes {
                            if let Some(s) = n.as_str() {
                                println!("  - {s}");
                            }
                        }
                    }
                } else {
                    eprintln!("导入失败：{}", v.get("error").and_then(|x| x.as_str()).unwrap_or("未知错误"));
                }
                return if v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false) { 0 } else { 1 };
            }
            Err(e) => {
                print_err(flags.json, &e);
                return 1;
            }
        }
    }
    let restrict_opt = platform::user_file_restrictor();
    let res = if let Some(ref r) = restrict_opt {
        let cb = |p: &Path| r(p);
        migrate::migrate_from_dir(Path::new(dir), data_dir, Some(&cb))
    } else {
        migrate::migrate_from_dir(Path::new(dir), data_dir, None)
    };
    if flags.json {
        print_json(&res);
    } else if res.ok {
        for n in &res.notes {
            println!("  - {n}");
        }
    } else {
        eprintln!("导入失败：{}", res.error);
    }
    if res.ok { 0 } else { 1 }
}

fn cmd_service(data_dir: &Path, exe_path: &Path, sub: Option<&str>, flags: &Flags) -> i32 {
    let action = sub.unwrap_or("status").to_ascii_lowercase();
    match action.as_str() {
        "status" => {
            let st = platform::query_service_status();
            if flags.json {
                print_json(&st);
            } else {
                println!("Windows 服务：{}", st.state_text);
            }
            0
        }
        "install" => {
            #[cfg(windows)]
            {
                let store = make_account_store(data_dir, false);
                let (accts, _) = store.load();
                if accts.iter().any(|a| a.has_undecryptable_password()) {
                    print_err(
                        flags.json,
                        "检测到有账号密码无法在当前账户解密，已中止安装服务以免写入空密码；请先在界面重新填写密码。",
                    );
                    return 1;
                }
                let payload = store.export_transfer_payload();
                match platform::service::install_elevated(exe_path, data_dir, &payload) {
                    Ok(()) => {
                        let _ = platform::autostart_set(exe_path, false);
                        if flags.json {
                            print_json(&json!({ "ok": true, "service": platform::query_service_status() }));
                        } else {
                            println!("Windows 系统服务已安装并启动（已关闭重复的用户态开机自启）。");
                        }
                        0
                    }
                    Err(e) => {
                        print_err(flags.json, &e);
                        4
                    }
                }
            }
            #[cfg(not(windows))]
            {
                let _ = (data_dir, exe_path);
                print_err(flags.json, "当前平台不支持 Windows 系统服务");
                1
            }
        }
        "uninstall" => {
            #[cfg(windows)]
            {
                match platform::service::uninstall_elevated(exe_path, data_dir) {
                    Ok(()) => {
                        if flags.json {
                            print_json(&json!({ "ok": true, "service": platform::query_service_status() }));
                        } else {
                            println!("Windows 系统服务已卸载，原 accounts.txt 已保留。");
                        }
                        0
                    }
                    Err(e) => {
                        print_err(flags.json, &e);
                        4
                    }
                }
            }
            #[cfg(not(windows))]
            {
                let _ = (data_dir, exe_path);
                print_err(flags.json, "当前平台不支持 Windows 系统服务");
                1
            }
        }
        "run" => {
            #[cfg(windows)]
            {
                let exe = exe_path.to_path_buf();
                let web_listen_override = flags.web_listen.clone();
                let res = platform::service::dispatch(data_dir.to_path_buf(), move |dir, _stop| {
                    runtime::run_daemon(DaemonOptions {
                        data_dir: dir,
                        exe_path: exe.clone(),
                        is_service: true,
                        headless: true,
                        open_ui_on_start: false,
                        allow_multi: true,
                        console_log: false,
                        web_listen_override: web_listen_override.clone(),
                    });
                });
                if res.is_ok() { 0 } else { 1 }
            }
            #[cfg(not(windows))]
            {
                let _ = (data_dir, exe_path);
                1
            }
        }
        "install-worker" => {
            #[cfg(windows)]
            {
                let (Some(pipe), Some(nonce)) = (&flags.pipe, &flags.nonce) else {
                    return 2;
                };
                match platform::service::run_install_worker(exe_path, data_dir, pipe, nonce) {
                    Ok(()) => 0,
                    Err(_) => 1,
                }
            }
            #[cfg(not(windows))]
            {
                let _ = (data_dir, exe_path, flags);
                1
            }
        }
        "uninstall-worker" => {
            #[cfg(windows)]
            {
                match platform::service::run_uninstall_worker(data_dir) {
                    Ok(()) => 0,
                    Err(_) => 1,
                }
            }
            #[cfg(not(windows))]
            {
                let _ = (data_dir, exe_path);
                1
            }
        }
        "restart-worker" => {
            #[cfg(windows)]
            {
                let prev = flags.path.as_deref().map(Path::new);
                match platform::service::run_restart_worker(exe_path, data_dir, prev) {
                    Ok(()) => 0,
                    Err(_) => 1,
                }
            }
            #[cfg(not(windows))]
            {
                let _ = (data_dir, exe_path);
                1
            }
        }
        _ => {
            print_err(flags.json, "用法：halcyon service <status|install|uninstall>");
            2
        }
    }
}

fn cmd_autostart(exe_path: &Path, enable: bool, flags: &Flags) -> i32 {
    match platform::autostart_set(exe_path, enable) {
        Ok(()) => {
            if flags.json {
                print_json(&json!({ "ok": true, "enabled": enable }));
            } else if enable {
                println!("已开启当前用户开机自启。");
            } else {
                println!("已关闭当前用户开机自启。");
            }
            0
        }
        Err(e) => {
            print_err(flags.json, &e);
            1
        }
    }
}

fn cmd_quit(data_dir: &Path, flags: &Flags) -> i32 {
    let Some(client) = IpcClient::from_dir(data_dir) else {
        if flags.json {
            print_json(&json!({ "ok": true, "running": false }));
        } else {
            println!("守护进程未运行。");
        }
        return 0;
    };
    match client.post_json("/api/quit", &json!({})) {
        Ok(val) => {
            if val.get("service_running").and_then(|v| v.as_bool()) == Some(true) {
                if flags.json {
                    print_json(&val);
                } else {
                    println!("当前由 Windows 系统服务运行，已跳过退出用户守护。");
                }
                return 0;
            }
            // Wait briefly for daemon IPC file removal / clean shutdown.
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline && IpcInfo::read(data_dir).is_some() {
                thread::sleep(Duration::from_millis(60));
            }
            if flags.json {
                print_json(&json!({ "ok": true, "stopped": true }));
            } else {
                println!("已通知 Halcyon 守护进程退出。");
            }
            0
        }
        Err(e) => {
            print_err(flags.json, &e);
            1
        }
    }
}

fn cmd_update(args: &[String], data_dir: &Path, exe_path: &Path, flags: &Flags) -> i32 {
    let sub = args.first().map(|s| s.to_ascii_lowercase());
    let want_install = matches!(sub.as_deref(), Some("install"));
    let want_download = flags.download_set || matches!(sub.as_deref(), Some("download"));
    if want_install && want_download {
        print_err(flags.json, "--install 与 --download 不能同时使用");
        return 2;
    }
    if let Some(ref s) = sub {
        if s != "install" && s != "download" && s != "check" {
            print_err(
                flags.json,
                &format!("未知 update 子命令：{s}（支持 check / --install / --download [目录]）"),
            );
            return 2;
        }
    }

    let kind = platform::detect_install_kind(exe_path);
    let proxy = platform::system_proxy_url_for_data_dir(data_dir);
    let res = update::check_latest(VERSION, proxy.as_deref());
    if !res.ok {
        if flags.json {
            print_json(&res);
        } else {
            eprintln!("{}", res.error);
        }
        return 1;
    }

    if !want_install && !want_download {
        if flags.json {
            let mut v = serde_json::to_value(&res).unwrap_or_else(|_| json!({}));
            if let Some(obj) = v.as_object_mut() {
                obj.insert("install_kind".into(), json!(kind.as_str()));
            }
            print_json(&v);
            return 0;
        }
        if res.has_update {
            println!(
                "发现新版本：v{}（当前 v{}）\n发布页面：{}",
                res.latest_version, res.current_version, res.release_url
            );
            match kind {
                platform::InstallKind::Scoop => {
                    println!("提示：当前通过 Scoop 安装，建议运行 `scoop update halcyon` 更新。");
                }
                platform::InstallKind::Inno if cfg!(windows) => {
                    if res.setup_asset.is_some() && !res.checksums_url.is_empty() {
                        println!("原地升级：运行 `Halcyon update --install`（将校验 SHA256 后拉起安装器）");
                    }
                }
                platform::InstallKind::Portable if cfg!(windows) => {
                    if res.setup_asset.is_some() && !res.checksums_url.is_empty() {
                        println!(
                            "可选升级：运行 `Halcyon update --install` 校验并启动安装器，或 `--download` 校验下载便携包"
                        );
                    }
                }
                _ => {
                    if res.linux_asset.is_some() && !res.checksums_url.is_empty() {
                        println!("校验下载：运行 `halcyon update --download` 下载并核对 SHA256SUMS.txt");
                    }
                }
            }
        } else {
            println!("当前已是最新版本（v{}）。", res.current_version);
        }
        return 0;
    }

    if !res.has_update && !flags.force {
        if flags.json {
            print_json(&json!({
                "ok": true,
                "has_update": false,
                "current_version": res.current_version,
                "latest_version": res.latest_version,
            }));
        } else {
            println!("当前已是最新版本（v{}），无需更新。", res.current_version);
        }
        return 0;
    }

    if res.checksums_url.is_empty() {
        print_err(flags.json, "该版本未附带 SHA256SUMS.txt，为确保安全已中止下载");
        return 1;
    }

    if want_download {
        let asset = if cfg!(windows) {
            if kind == platform::InstallKind::Portable {
                res.portable_asset.as_ref().or(res.setup_asset.as_ref())
            } else {
                res.setup_asset.as_ref().or(res.portable_asset.as_ref())
            }
        } else {
            res.linux_asset.as_ref()
        };
        let Some(asset) = asset else {
            print_err(flags.json, "该版本未提供当前平台对应的发行包");
            return 1;
        };
        let dest_dir = flags
            .download_dir
            .clone()
            .or_else(|| {
                if sub.as_deref() == Some("download") {
                    args.get(1).map(PathBuf::from)
                } else {
                    None
                }
            })
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| data_dir.to_path_buf()));
        if !flags.json {
            println!("正在下载并校验 {} …", asset.name);
        }
        match update::download_and_verify_asset(
            asset,
            &res.checksums_url,
            &dest_dir,
            proxy.as_deref(),
            None,
        ) {
            Ok(dl) => {
                if flags.json {
                    print_json(&json!({
                        "ok": true,
                        "version": res.latest_version,
                        "file_name": dl.file_name,
                        "path": dl.path.display().to_string(),
                        "sha256": dl.sha256,
                        "size": dl.size,
                    }));
                } else {
                    println!(
                        "SHA256 校验通过！\n文件：{}\n大小：{} 字节\nSHA256：{}",
                        dl.path.display(),
                        dl.size,
                        dl.sha256
                    );
                }
                0
            }
            Err(e) => {
                print_err(flags.json, &e);
                1
            }
        }
    } else {
        // want_install
        if !cfg!(windows) {
            print_err(
                flags.json,
                "当前平台不支持直接启动 Windows 安装程序，请使用 `halcyon update --download`",
            );
            return 4;
        }
        let ipc_is_service = IpcInfo::read(data_dir).is_some_and(|i| i.mode == "service");
        let svc_running = platform::query_service_status().running;
        if ipc_is_service || svc_running || platform::is_local_system() {
            print_err(
                flags.json,
                "检测到 Windows 系统服务运行中或处于 LocalSystem 权限，禁止自动下载并执行安装程序，请以普通用户权限手动升级",
            );
            return 4;
        }
        if kind == platform::InstallKind::Scoop && !flags.force {
            print_err(
                flags.json,
                "当前通过 Scoop 安装，请运行 `scoop update halcyon` 更新（或附加 --force 强制使用安装器）",
            );
            return 4;
        }
        let Some(ref asset) = res.setup_asset else {
            print_err(flags.json, "该版本未提供 Windows 安装程序（setup.exe）");
            return 1;
        };
        let staging_dir = data_dir.join(".update-staging");
        update::clean_staging_dir(&staging_dir);
        let restrict_opt = platform::user_file_restrictor();
        if !flags.json {
            println!("正在下载并核对 SHA256SUMS.txt（{}）…", asset.name);
        }
        let verified = match restrict_opt {
            Some(ref r) => {
                let cb = |p: &Path| r(p);
                update::download_and_verify_asset(
                    asset,
                    &res.checksums_url,
                    &staging_dir,
                    proxy.as_deref(),
                    Some(&cb),
                )
            }
            None => update::download_and_verify_asset(
                asset,
                &res.checksums_url,
                &staging_dir,
                proxy.as_deref(),
                None,
            ),
        };
        let dl = match verified {
            Ok(v) => v,
            Err(e) => {
                print_err(flags.json, &e);
                return 1;
            }
        };
        let target_dir = if matches!(
            kind,
            platform::InstallKind::Inno | platform::InstallKind::Portable
        ) {
            exe_path.parent()
        } else {
            None
        };
        if let Err(e) = platform::launch_installer(&dl.path, target_dir) {
            update::clean_staging_dir(&staging_dir);
            print_err(flags.json, &e);
            return 1;
        }
        if flags.json {
            print_json(&json!({
                "ok": true,
                "version": res.latest_version,
                "file_name": dl.file_name,
                "sha256": dl.sha256,
                "size": dl.size,
                "launched": true,
                "install_kind": kind.as_str(),
            }));
        } else {
            println!(
                "SHA256 校验通过（{}…），已启动 v{} 安装程序。",
                &dl.sha256[..16],
                res.latest_version
            );
        }
        0
    }
}

fn read_password_from_stdin_line() -> Result<String, String> {
    let stdin = io::stdin();
    let mut line = String::new();
    let n = stdin
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("读取标准输入失败：{e}"))?;
    if n == 0 {
        return Err("标准输入为空，未读取到管理口令".to_string());
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn read_password_interactive(prompt: &str) -> Result<String, String> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();

    #[cfg(windows)]
    let (res, echo_disabled) = {
        use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Console::{
            GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE,
        };
        struct ConsoleEchoGuard {
            handle: HANDLE,
            orig_mode: u32,
        }
        impl Drop for ConsoleEchoGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = SetConsoleMode(self.handle, self.orig_mode);
                }
            }
        }
        let mut _guard = None;
        let mut disabled = false;
        unsafe {
            let h = GetStdHandle(STD_INPUT_HANDLE);
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                let mut mode: u32 = 0;
                if GetConsoleMode(h, &mut mode) != 0
                    && SetConsoleMode(h, mode & !ENABLE_ECHO_INPUT) != 0
                {
                    disabled = true;
                    _guard = Some(ConsoleEchoGuard {
                        handle: h,
                        orig_mode: mode,
                    });
                }
            }
        }
        let r = read_password_from_stdin_line();
        drop(_guard);
        (r, disabled)
    };

    #[cfg(unix)]
    let (res, echo_disabled) = {
        struct TermiosEchoGuard {
            orig: libc::termios,
        }
        impl Drop for TermiosEchoGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.orig);
                }
            }
        }
        let mut _guard = None;
        let mut disabled = false;
        unsafe {
            let mut orig: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(libc::STDIN_FILENO, &mut orig) == 0 {
                let mut no_echo = orig;
                no_echo.c_lflag &= !libc::ECHO;
                if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &no_echo) == 0 {
                    disabled = true;
                    _guard = Some(TermiosEchoGuard { orig });
                }
            }
        }
        let r = read_password_from_stdin_line();
        drop(_guard);
        (r, disabled)
    };

    #[cfg(not(any(windows, unix)))]
    let (res, echo_disabled) = (read_password_from_stdin_line(), false);

    if echo_disabled {
        eprintln!();
    }
    res
}

fn load_disk_config_strict(data_dir: &Path) -> Result<Config, String> {
    let cfg_path = data_dir.join("config.json");
    let (cfg, err) = Config::load_read_only(&cfg_path);
    if let Some(e) = err {
        return Err(format!(
            "读取 config.json 失败（{e}），为避免覆盖原配置已中止；请修复或备份该文件后重试。"
        ));
    }
    Ok(cfg)
}

fn cmd_web(data_dir: &Path, rest: &[String], flags: &Flags) -> i32 {
    let sub = rest
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "status".into());

    match sub.as_str() {
        "status" | "show" => {
            let client = IpcClient::from_dir(data_dir);
            let disk_cfg = match load_disk_config_strict(data_dir) {
                Ok(c) => c,
                Err(e) => {
                    if client.is_none() {
                        print_err(flags.json, &e);
                        return 1;
                    }
                    Config::default()
                }
            };
            let (daemon_running, web_listen, active_listen, web_password_set, ttl_hours, active_sessions) =
                if let Some(ref c) = client {
                    match c.get_json("/api/web") {
                        Ok(v) => (
                            true,
                            v.get("web_listen")
                                .and_then(|x| x.as_str())
                                .unwrap_or(&disk_cfg.web_listen)
                                .to_string(),
                            v.get("active_listen")
                                .and_then(|x| x.as_str())
                                .map(str::to_string),
                            v.get("web_password_set")
                                .and_then(|x| x.as_bool())
                                .unwrap_or_else(|| is_valid_password_hash(&disk_cfg.web_password_hash)),
                            v.get("web_session_ttl_hours")
                                .and_then(|x| x.as_u64())
                                .unwrap_or(u64::from(disk_cfg.web_session_ttl_hours)),
                            v.get("active_sessions").and_then(|x| x.as_u64()).unwrap_or(0),
                        ),
                        Err(e) => {
                            print_err(flags.json, &e);
                            return 1;
                        }
                    }
                } else {
                    (
                        false,
                        disk_cfg.web_listen.clone(),
                        None,
                        is_valid_password_hash(&disk_cfg.web_password_hash),
                        u64::from(disk_cfg.web_session_ttl_hours),
                        0,
                    )
                };

            if flags.json {
                print_json(&json!({
                    "ok": true,
                    "daemon_running": daemon_running,
                    "web_listen": web_listen,
                    "active_listen": active_listen,
                    "web_password_set": web_password_set,
                    "web_session_ttl_hours": ttl_hours,
                    "active_sessions": active_sessions,
                }));
            } else {
                println!(
                    "配置监听地址：{}",
                    if web_listen.is_empty() {
                        "(未启用)"
                    } else {
                        web_listen.as_str()
                    }
                );
                println!(
                    "管理口令：{}",
                    if web_password_set {
                        "已设置"
                    } else {
                        "未设置（请先运行 halcyon web passwd）"
                    }
                );
                println!("会话有效期：{ttl_hours} 小时");
                if daemon_running {
                    if let Some(ref active) = active_listen {
                        println!("运行状态：已监听 http://{active}/（活跃会话：{active_sessions}）");
                    } else if !web_listen.is_empty() {
                        println!("运行状态：守护进程运行中，但 Web 面板未监听（请重启守护进程使其生效）");
                    } else {
                        println!("运行状态：守护进程运行中，Web 面板未启用");
                    }
                } else {
                    println!("运行状态：守护进程未运行");
                }
            }
            0
        }
        "passwd" | "password" => {
            let new_password = if flags.password_stdin {
                match read_password_from_stdin_line() {
                    Ok(p) => p,
                    Err(e) => {
                        print_err(flags.json, &e);
                        return 2;
                    }
                }
            } else {
                let pw1 = match read_password_interactive("请输入新的 Web 管理口令（至少 8 位）：") {
                    Ok(p) => p,
                    Err(e) => {
                        print_err(flags.json, &e);
                        return 2;
                    }
                };
                if let Err(e) = validate_password_policy(&pw1) {
                    print_err(flags.json, &e);
                    return 2;
                }
                let pw2 = match read_password_interactive("请再次输入管理口令以确认：") {
                    Ok(p) => p,
                    Err(e) => {
                        print_err(flags.json, &e);
                        return 2;
                    }
                };
                if pw1 != pw2 {
                    print_err(flags.json, "两次输入的管理口令不一致");
                    return 2;
                }
                pw1
            };

            if let Err(e) = validate_password_policy(&new_password) {
                print_err(flags.json, &e);
                return 2;
            }

            if let Some(client) = IpcClient::from_dir(data_dir) {
                match client.post_json(
                    "/api/auth/passwd",
                    &json!({ "new_password": new_password }),
                ) {
                    Ok(_) => {
                        let web_info = client.get_json("/api/web").ok();
                        let web_listen = web_info
                            .as_ref()
                            .and_then(|v| v.get("web_listen"))
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string();
                        let active_listen = web_info
                            .as_ref()
                            .and_then(|v| v.get("active_listen"))
                            .and_then(|x| x.as_str())
                            .map(str::to_string);
                        if flags.json {
                            print_json(&json!({
                                "ok": true,
                                "web_password_set": true,
                                "daemon_notified": true,
                                "web_listen": web_listen,
                                "active_listen": active_listen,
                            }));
                        } else {
                            println!("已更新 Web 管理口令并通知运行中的守护进程生效（旧会话已全部注销）。");
                            if !web_listen.is_empty() && active_listen.is_none() {
                                println!("提示：已配置监听地址 {web_listen}，请重启守护进程/服务以启动 Web 面板。");
                            } else if web_listen.is_empty() {
                                println!("提示：可执行 `halcyon web enable 0.0.0.0:17890` 启用局域网 Web 面板。");
                            }
                        }
                        return 0;
                    }
                    Err(e) => {
                        let (_, msg) = extract_ipc_error_detail(&e);
                        print_err(flags.json, &msg);
                        return 1;
                    }
                }
            }

            let hash = match hash_password(&new_password) {
                Ok(h) => h,
                Err(e) => {
                    print_err(flags.json, &e);
                    return 2;
                }
            };
            let _ = fs::create_dir_all(data_dir);
            let mut cfg = match load_disk_config_strict(data_dir) {
                Ok(c) => c,
                Err(e) => {
                    print_err(flags.json, &e);
                    return 1;
                }
            };
            cfg.web_password_hash = hash;
            let cfg_path = data_dir.join("config.json");
            if let Err(e) = cfg.save(&cfg_path) {
                print_err(flags.json, &format!("保存 config.json 失败：{e}"));
                return 1;
            }
            if flags.json {
                print_json(&json!({
                    "ok": true,
                    "web_password_set": true,
                    "daemon_notified": false,
                    "web_listen": cfg.web_listen,
                    "active_listen": Value::Null,
                }));
            } else {
                println!("已保存 Web 管理口令至 {}。", cfg_path.display());
                if cfg.web_listen.is_empty() {
                    println!("提示：可执行 `halcyon web enable 0.0.0.0:17890` 启用局域网 Web 面板。");
                }
            }
            0
        }
        "enable" => {
            let addr_raw = rest
                .get(1)
                .map(String::as_str)
                .or(flags.web_listen.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let Some(addr_raw) = addr_raw else {
                print_err(
                    flags.json,
                    "用法：halcyon web enable <IP:端口>（例如 0.0.0.0:17890 或 192.168.1.1:17890）",
                );
                return 2;
            };
            let sock_addr = match validate_web_listen_addr(addr_raw) {
                Ok(Some(a)) => a,
                Ok(None) => {
                    print_err(flags.json, "监听地址不能为空，请提供 IP:端口（例如 0.0.0.0:17890）");
                    return 2;
                }
                Err(e) => {
                    print_err(flags.json, &e);
                    return 2;
                }
            };
            let normalized = sock_addr.to_string();
            let client = IpcClient::from_dir(data_dir);
            let password_set = if let Some(ref c) = client {
                c.get_json("/api/web")
                    .ok()
                    .and_then(|v| v.get("web_password_set").and_then(|x| x.as_bool()))
                    .unwrap_or_else(|| {
                        load_disk_config_strict(data_dir)
                            .is_ok_and(|cfg| is_valid_password_hash(&cfg.web_password_hash))
                    })
            } else {
                match load_disk_config_strict(data_dir) {
                    Ok(cfg) => is_valid_password_hash(&cfg.web_password_hash),
                    Err(e) => {
                        print_err(flags.json, &e);
                        return 1;
                    }
                }
            };
            if !password_set {
                print_err(
                    flags.json,
                    "尚未设置 Web 管理口令，拒绝启用局域网监听；请先执行 `halcyon web passwd` 设置口令。",
                );
                return 1;
            }
            if let Some(ref c) = client {
                if let Err(e) = c.post_json("/api/config", &json!({ "web_listen": normalized })) {
                    let (_, msg) = extract_ipc_error_detail(&e);
                    print_err(flags.json, &msg);
                    return 1;
                }
            } else {
                let _ = fs::create_dir_all(data_dir);
                let mut cfg = match load_disk_config_strict(data_dir) {
                    Ok(c) => c,
                    Err(e) => {
                        print_err(flags.json, &e);
                        return 1;
                    }
                };
                cfg.web_listen = normalized.clone();
                if let Err(e) = cfg.save(&data_dir.join("config.json")) {
                    print_err(flags.json, &format!("保存 config.json 失败：{e}"));
                    return 1;
                }
            }
            if flags.json {
                print_json(&json!({
                    "ok": true,
                    "web_listen": normalized,
                    "restart_required": true,
                }));
            } else {
                println!("已设置局域网 Web 监听地址：{normalized}");
                println!("提示：请重启 Halcyon 守护进程或系统服务以绑定新地址并启用 Web 面板。");
            }
            0
        }
        "disable" => {
            let client = IpcClient::from_dir(data_dir);
            let mut sessions_revoked = false;
            if let Some(ref c) = client {
                if let Err(e) = c.post_json("/api/config", &json!({ "web_listen": "" })) {
                    let (_, msg) = extract_ipc_error_detail(&e);
                    print_err(flags.json, &msg);
                    return 1;
                }
                if c.post_json("/api/auth/revoke-all", &json!({})).is_ok() {
                    sessions_revoked = true;
                }
            } else {
                let mut cfg = match load_disk_config_strict(data_dir) {
                    Ok(c) => c,
                    Err(e) => {
                        print_err(flags.json, &e);
                        return 1;
                    }
                };
                cfg.web_listen.clear();
                if let Err(e) = cfg.save(&data_dir.join("config.json")) {
                    print_err(flags.json, &format!("保存 config.json 失败：{e}"));
                    return 1;
                }
            }
            let running = client.is_some();
            if flags.json {
                print_json(&json!({
                    "ok": true,
                    "web_listen": "",
                    "sessions_revoked": sessions_revoked,
                    "restart_required": running,
                }));
            } else if running {
                println!("已关闭局域网 Web 监听配置，并已注销当前全部在线会话。重启守护进程后将停止监听端口。");
            } else {
                println!("已关闭局域网 Web 监听配置。");
            }
            0
        }
        "revoke" => {
            let Some(client) = IpcClient::from_dir(data_dir) else {
                if flags.json {
                    print_json(&json!({
                        "ok": true,
                        "daemon_running": false,
                        "revoked": 0,
                    }));
                } else {
                    println!("守护进程未运行，当前无活跃 Web 会话。");
                }
                return 0;
            };
            match client.post_json("/api/auth/revoke-all", &json!({})) {
                Ok(v) => {
                    let revoked = v.get("revoked").and_then(|x| x.as_u64()).unwrap_or(0);
                    if flags.json {
                        print_json(&v);
                    } else {
                        println!("已强制注销全部活跃 Web 会话（共 {revoked} 个）。");
                    }
                    0
                }
                Err(e) => {
                    let (_, msg) = extract_ipc_error_detail(&e);
                    print_err(flags.json, &msg);
                    1
                }
            }
        }
        _ => {
            print_err(
                flags.json,
                "用法：halcyon web [status|passwd [--password-stdin]|enable <IP:端口>|disable|revoke]",
            );
            2
        }
    }
}

fn print_help() {
    println!(
        "Halcyon v{VERSION} — 轻量级校园网自动登录守护与 CLI

用法：
  Halcyon                             启动守护并打开主窗口（已运行时唤起）
  Halcyon <子命令> [参数] [选项]

常用子命令：
  status                              查看当前守护与联网状态
  login [--force] [--once] [--wait]   触发登录（无守护时执行单次登录）
  logout                              下线并暂停自动守护
  switch <序号|学号|名称> [--wait]    手动切换账号
  discover [--hint H] [--apply]       自动探测校园网门户与自助服务
  diag [--export [文件]]              运行网络诊断或导出脱敏诊断包
  selfservice [序号|学号] [--captcha] 查询余额、套餐与在线设备
  kick <session_id> [--uid U]         强制下线指定在线设备
  presets [关键词|list|dir|validate|import|remove|reload|export]
                                      搜索内置与外部高校预设、校验导入与纯净导出
  profiles [list|snapshot|ignore-current|remove|mode]
                                      管理多网络情境与自动静默规则
  schedule [status|quiet|policy|balance|hook]
                                      管理免打扰时段、低余额预警、设备策略与脚本 Hook
  accounts [list|add|remove|move]     管理账号列表（永不回显密码）
  migrate <旧版目录>                  从 WinUI 3 / Go v1 目录安全导入（先备份）
  service <status|install|uninstall>  管理 Windows 系统服务（登录前联网）
  web [status|passwd|enable <地址>|disable|revoke]
                                      管理可选局域网 Web 面板与访问口令
  install / uninstall                 开启 / 关闭当前用户开机自启
  update [--install|--download [目录]] 手动检查更新 / SHA256 校验后升级或下载
  quit                                优雅退出当前用户态守护与托盘
  daemon [--headless] [--open-ui] [--web-listen <地址>]
                                      启动后台守护进程
  ui / panel                          独立打开主窗口 / Mini 悬浮窗
  version / help                      显示版本 / 帮助

兼容旧版短参数：
  -background  -diag  -discover  -once  -force  -install  -uninstall  -version  -allow-multi  -h

通用选项：
  --json                              以 JSON 输出结果
  --data-dir <目录>                   指定配置与数据目录（默认程序所在目录）
  --web-listen <IP:端口>              覆盖启动时的局域网 Web 监听地址
  --password-stdin                    从标准输入读取口令（配合 web passwd 使用）
  --allow-multi                       允许运行多个实例

退出码：
  0 成功/在线  1 一般错误  2 参数错误  3 离线/未运行/未发现  4 已暂停/不支持厂商/权限不足"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_supports_schedule_flags() {
        let raw: Vec<String> = [
            "schedule",
            "quiet",
            "add",
            "--start",
            "23:30",
            "--end",
            "06:00",
            "--days",
            "1,2,3,4,5",
            "--name",
            "工作日断网",
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let (pos, flags) = parse_args(&raw).unwrap();
        assert_eq!(pos, vec!["schedule", "quiet", "add"]);
        assert_eq!(flags.start.as_deref(), Some("23:30"));
        assert_eq!(flags.end.as_deref(), Some("06:00"));
        assert_eq!(flags.days.as_deref(), Some("1,2,3,4,5"));
        assert_eq!(flags.name.as_deref(), Some("工作日断网"));
        assert!(flags.json);
    }

    #[test]
    fn parse_schedule_days_validates_and_sorts() {
        assert_eq!(parse_schedule_days("5,1,3,1").unwrap(), vec![1, 3, 5]);
        assert!(parse_schedule_days("").unwrap().is_empty());
        assert!(parse_schedule_days("0").is_err());
        assert!(parse_schedule_days("8").is_err());
        assert!(parse_schedule_days("abc").is_err());
    }

    #[test]
    fn extract_ipc_error_detail_parses_403_json() {
        let raw = r#"HTTP 403: {"error":"Windows 系统服务模式下已强制禁用本地脚本 Hook"}"#;
        let (code, msg) = extract_ipc_error_detail(raw);
        assert_eq!(code, Some(403));
        assert!(msg.contains("系统服务模式"));
    }

    #[test]
    fn parse_args_supports_update_flags() {
        let raw1: Vec<String> = ["update", "--install", "--json"]
            .into_iter()
            .map(String::from)
            .collect();
        let (pos1, flags1) = parse_args(&raw1).unwrap();
        assert_eq!(pos1, vec!["update", "install"]);
        assert!(flags1.json);

        let raw2: Vec<String> = ["update", "--download", "out_dir"]
            .into_iter()
            .map(String::from)
            .collect();
        let (pos2, flags2) = parse_args(&raw2).unwrap();
        assert_eq!(pos2, vec!["update"]);
        assert!(flags2.download_set);
        assert_eq!(flags2.download_dir.as_deref(), Some(Path::new("out_dir")));
    }

    #[test]
    fn parse_args_supports_preset_flags() {
        let raw: Vec<String> = [
            "presets",
            "export",
            "--id",
            "demo-u",
            "--name",
            "示例大学",
            "--campus",
            "南区",
            "--include-host",
            "--export",
            "demo.json",
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let (pos, flags) = parse_args(&raw).unwrap();
        assert_eq!(pos, vec!["presets", "export"]);
        assert_eq!(flags.id.as_deref(), Some("demo-u"));
        assert_eq!(flags.name.as_deref(), Some("示例大学"));
        assert_eq!(flags.campus.as_deref(), Some("南区"));
        assert!(flags.include_host);
        assert!(flags.export_set);
        assert_eq!(flags.export.as_deref(), Some("demo.json"));
        assert!(flags.json);
    }

    #[test]
    fn parse_args_supports_web_flags() {
        let raw1: Vec<String> = [
            "daemon",
            "--headless",
            "--web-listen",
            "0.0.0.0:17890",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let (pos1, flags1) = parse_args(&raw1).unwrap();
        assert_eq!(pos1, vec!["daemon"]);
        assert!(flags1.headless);
        assert_eq!(flags1.web_listen.as_deref(), Some("0.0.0.0:17890"));

        let raw2: Vec<String> = [
            "web",
            "passwd",
            "--password-stdin",
            "--web-listen=192.168.1.1:17890",
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let (pos2, flags2) = parse_args(&raw2).unwrap();
        assert_eq!(pos2, vec!["web", "passwd"]);
        assert!(flags2.password_stdin);
        assert_eq!(flags2.web_listen.as_deref(), Some("192.168.1.1:17890"));
        assert!(flags2.json);
    }

    #[test]
    fn cmd_web_enable_requires_password_and_disable_preserves_hash() {
        let dir = std::env::temp_dir().join(format!(
            "cn_cli_web_{}",
            halcyon_core::util::random_hex(6)
        ));
        fs::create_dir_all(&dir).unwrap();
        let flags = Flags {
            json: true,
            ..Default::default()
        };

        // Enable without password must be refused
        assert_eq!(
            cmd_web(&dir, &["enable".into(), "0.0.0.0:17890".into()], &flags),
            1
        );

        // Write valid password hash to config.json
        let hash =
            halcyon_core::webauth::hash_password_with_iterations("RouterPass#2026", 10_000)
                .unwrap();
        let mut cfg = Config {
            web_password_hash: hash.clone(),
            ..Default::default()
        };
        cfg.save(&dir.join("config.json")).unwrap();

        // Invalid listen address rejected with exit code 2
        assert_eq!(
            cmd_web(&dir, &["enable".into(), "0.0.0.0:0".into()], &flags),
            2
        );
        assert_eq!(
            cmd_web(&dir, &["enable".into(), "not-an-addr".into()], &flags),
            2
        );

        // Valid listen address succeeds and preserves password hash
        assert_eq!(
            cmd_web(&dir, &["enable".into(), "192.168.1.1:17890".into()], &flags),
            0
        );
        let (after_en, err1) = Config::load_read_only(&dir.join("config.json"));
        assert!(err1.is_none());
        assert_eq!(after_en.web_listen, "192.168.1.1:17890");
        assert_eq!(after_en.web_password_hash, hash);

        // Status and revoke succeed cleanly offline
        assert_eq!(cmd_web(&dir, &["status".into()], &flags), 0);
        assert_eq!(cmd_web(&dir, &["revoke".into()], &flags), 0);

        // Disable clears web_listen while preserving web_password_hash
        assert_eq!(cmd_web(&dir, &["disable".into()], &flags), 0);
        let (after_dis, err2) = Config::load_read_only(&dir.join("config.json"));
        assert!(err2.is_none());
        assert!(after_dis.web_listen.is_empty());
        assert_eq!(after_dis.web_password_hash, hash);

        let _ = fs::remove_dir_all(&dir);
    }
}
