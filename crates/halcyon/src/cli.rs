use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use halcyon_core::accounts::AccountInput;
use halcyon_core::config::Config;
use halcyon_core::diag;
use halcyon_core::engine::{EngineStatus, LoginEngine, NoopNotifier};
use halcyon_core::ipc::IpcClient;
#[cfg(windows)]
use halcyon_core::ipc::IpcInfo;
use halcyon_core::logging::Logger;
use halcyon_core::migrate;
use halcyon_core::netaddr::{NetAddrResolver, NetworkSnapshot};
use halcyon_core::portal::discovery::{self, DiscoveryOptions};
use halcyon_core::presets;
use halcyon_core::profiles::{suggest_subnet_cidr, NetworkProfile, PortalOverrides, ProfileMatch};
use halcyon_core::selfservice::SelfServiceClient;
use halcyon_core::update;
use halcyon_core::util::{format_local_datetime, now_unix_secs};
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
    anchor: Option<(i32, i32)>,
    theme: Option<String>,
    pipe: Option<String>,
    nonce: Option<String>,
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
            "--data-dir" | "-data-dir" => f.data_dir = Some(PathBuf::from(next(&mut i, a)?)),
            "--hint" => f.hint = Some(next(&mut i, a)?),
            "--self-hint" => f.self_hint = Some(next(&mut i, a)?),
            "--captcha" => f.captcha = Some(next(&mut i, a)?),
            "--uid" => f.uid = Some(next(&mut i, a)?),
            "--theme" => f.theme = Some(next(&mut i, a)?),
            "--pipe" => f.pipe = Some(next(&mut i, a)?),
            "--nonce" => f.nonce = Some(next(&mut i, a)?),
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

    match cmd.as_deref() {
        None => runtime::run_daemon(DaemonOptions {
            data_dir,
            exe_path,
            is_service: false,
            headless: flags.headless,
            open_ui_on_start: true,
            allow_multi: flags.allow_multi,
            console_log: flags.headless,
        }),
        Some("background") | Some("tray") => runtime::run_daemon(DaemonOptions {
            data_dir,
            exe_path,
            is_service: false,
            headless: false,
            open_ui_on_start: false,
            allow_multi: flags.allow_multi,
            console_log: false,
        }),
        Some("daemon") => runtime::run_daemon(DaemonOptions {
            data_dir,
            exe_path,
            is_service: false,
            headless: flags.headless,
            open_ui_on_start: flags.open_ui,
            allow_multi: flags.allow_multi,
            console_log: flags.headless,
        }),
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
        Some("presets") => cmd_presets(pos.get(1..).unwrap_or(&[]), &flags),
        Some("profiles") => cmd_profiles(&data_dir, pos.get(1..).unwrap_or(&[]), &flags),
        Some("accounts") => cmd_accounts(&data_dir, pos.get(1..).unwrap_or(&[]), &flags),
        Some("migrate") => cmd_migrate(&data_dir, pos.get(1).map(String::as_str), &flags),
        Some("service") => cmd_service(&data_dir, &exe_path, pos.get(1).map(String::as_str), &flags),
        Some("install") => cmd_autostart(&exe_path, true, &flags),
        Some("uninstall") => cmd_autostart(&exe_path, false, &flags),
        Some("update") => cmd_update(&flags),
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
            println!(
                "已发现门户：{}://{}:{}（协议={}，前缀={}）",
                res.portal_scheme, res.portal_host, res.portal_port, res.protocol, res.account_prefix
            );
            if !res.matched_preset_name.is_empty() {
                println!("匹配预设：{}", res.matched_preset_name);
            }
        } else if !res.unsupported_vendor.is_empty() {
            println!("检测到暂不支持的认证系统：{}", res.unsupported_vendor);
        } else {
            println!("未发现 Dr.COM / ePortal 门户。");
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
    let res = if flags.refresh_captcha {
        ss.refresh_captcha(acc.bare_id())
    } else {
        ss.fetch_account_info(acc.bare_id(), &acc.password, flags.captcha.as_deref())
    };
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
            println!("余额：¥{bal:.2}  套餐：{pkg}  状态：{st}  在线设备：{devs}");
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

fn cmd_presets(rest: &[String], flags: &Flags) -> i32 {
    let q = rest.join(" ");
    let list = presets::search(&q);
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
        println!(
            "  {:<20} {:<24} {:<14} {}://{}:{}",
            p.id,
            p.display_name(),
            p.protocol,
            p.portal_scheme,
            host,
            p.portal_port
        );
    }
    0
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
        // A missing file yields `(default, None)`; any error here means the file exists but is
        // unreadable/corrupt. Never fall back to defaults, or a later `cfg.save()` would
        // silently overwrite the user's original configuration.
        if cfg_path.is_file() {
            return Err(format!(
                "读取 config.json 失败（{e}），为避免覆盖原配置已中止；请修复或备份该文件后重试。"
            ));
        }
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
                let res = platform::service::dispatch(data_dir.to_path_buf(), move |dir, _stop| {
                    runtime::run_daemon(DaemonOptions {
                        data_dir: dir,
                        exe_path: exe.clone(),
                        is_service: true,
                        headless: true,
                        open_ui_on_start: false,
                        allow_multi: true,
                        console_log: false,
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

fn cmd_update(flags: &Flags) -> i32 {
    let proxy = platform::system_proxy_url();
    let res = update::check_latest(VERSION, proxy.as_deref());
    if flags.json {
        print_json(&res);
        return if res.ok { 0 } else { 1 };
    }
    if !res.ok {
        eprintln!("{}", res.error);
        return 1;
    }
    if res.has_update {
        println!(
            "发现新版本：v{}（当前 v{}）\n下载地址：{}",
            res.latest_version, res.current_version, res.release_url
        );
    } else {
        println!("当前已是最新版本（v{}）。", res.current_version);
    }
    0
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
  presets [关键词]                    查看/搜索内置 33+ 所高校预设
  profiles [list|snapshot|ignore-current|remove|mode]
                                      管理多网络情境与自动静默规则
  accounts [list|add|remove|move]     管理账号列表（永不回显密码）
  migrate <旧版目录>                  从 WinUI 3 / Go v1 目录安全导入（先备份）
  service <status|install|uninstall>  管理 Windows 系统服务（登录前联网）
  install / uninstall                 开启 / 关闭当前用户开机自启
  update                              手动检查 GitHub Releases 最新版本
  daemon [--headless] [--open-ui]     启动后台守护进程
  ui / panel                          独立打开主窗口 / Mini 悬浮窗
  version / help                      显示版本 / 帮助

兼容旧版短参数：
  -background  -diag  -discover  -once  -force  -install  -uninstall  -version  -allow-multi  -h

通用选项：
  --json                              以 JSON 输出结果
  --data-dir <目录>                   指定配置与数据目录（默认程序所在目录）
  --allow-multi                       允许运行多个实例

退出码：
  0 成功/在线  1 一般错误  2 参数错误  3 离线/未运行/未发现  4 已暂停/不支持厂商/权限不足"
    );
}
