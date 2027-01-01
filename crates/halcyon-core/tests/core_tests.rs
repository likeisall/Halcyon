#![allow(clippy::field_reassign_with_default)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use halcyon_core::accounts::{Account, AccountInput, AccountStore, PasswordProtector, PlaintextProtector};
use halcyon_core::config::{
    normalize_self_service_url, sanitize_host, Config, ConfigPatch, PROTO_ACSETTING, PROTO_DRCOM,
    PROTO_EPORTAL, PROTO_EPORTAL_LEGACY,
};
use halcyon_core::diag::build_bundle;
use halcyon_core::engine::{DiagResult, LoginEngine, NoopNotifier, Notifier};
use halcyon_core::hooks::{run_hook_sync, HookContext, HookDispatcher, HookEvent};
use halcyon_core::ipc::{EventBus, HttpRequest, HttpResponse, IpcClient, IpcInfo, IpcServer, RequestHandler};
use halcyon_core::logging::Logger;
use halcyon_core::migrate::migrate_from_dir;
use halcyon_core::netaddr::{DefaultNetInfo, LocalIface, NetAddrResolver, NetInfoProvider, NetworkSnapshot};
use halcyon_core::portal::discovery::{discover, DiscoveryOptions};
use halcyon_core::portal::{
    classify, create_adapter, is_device_limit_error, parse_legacy_response, Adapter, DrComAdapter,
    FailureKind, LoginRequest, PortalResult,
};
use halcyon_core::presets;
use halcyon_core::probe::Prober;
use halcyon_core::profiles::{
    evaluate_profiles, normalize_profiles, suggest_subnet_cidr, NetworkProfile, PortalOverrides,
    ProfileDecision, ProfileMatch,
};
use halcyon_core::schedule::{
    evaluate_quiet_windows, normalize_quiet_windows, parse_hhmm, LowBalanceAlert, QuietWindow,
    POLICY_DEVICE_KICK_OLDEST, POLICY_DEVICE_NOTIFY, POLICY_DEVICE_SWITCH_ACCOUNT,
};
use halcyon_core::selfservice::{
    aggregate_history_devices, is_captcha_visible, parse_login_history_payload, resolve_url,
    SelfServiceAccountInfo, SelfServiceClient, SelfServiceDevice, SelfServiceLoginRecord,
};
use halcyon_core::traffic::{is_virtual_adapter, CounterReader, CounterSample, TrafficMonitor};
use halcyon_core::update::{
    check_url, check_url_for_test, download_and_verify_asset, download_and_verify_asset_for_test,
    is_trusted_download_url, is_trusted_release_url, is_newer, parse_sha256sums, sha256_file,
    sha256_hex, Sha256, UpdateAsset,
};
use halcyon_core::util::{format_local_hm, ipv4_to_hex, local_date_time, random_hex};

fn temp_dir(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("cn_test_{tag}_{}", random_hex(6)));
    fs::create_dir_all(&base).unwrap();
    base
}

struct MockHttp {
    port: u16,
    stop: Arc<AtomicBool>,
}

impl MockHttp {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&str, &str, &str) -> String + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let handler = Arc::new(handler);
        thread::spawn(move || {
            for conn in listener.incoming() {
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = conn else { continue };
                let h = handler.clone();
                thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                    let mut reader = BufReader::new(&stream);
                    let mut first = String::new();
                    if reader.read_line(&mut first).unwrap_or(0) == 0 {
                        return;
                    }
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let target = parts.next().unwrap_or("/").to_string();
                    let mut cl = 0usize;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            break;
                        }
                        if line == "\r\n" || line == "\n" {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                cl = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut body = vec![0u8; cl];
                    if cl > 0 {
                        let _ = reader.read_exact(&mut body);
                    }
                    drop(reader);
                    let resp = h(&method, &target, &String::from_utf8_lossy(&body));
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                });
            }
        });
        Self { port, stop }
    }
}

impl Drop for MockHttp {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(
            &format!("127.0.0.1:{}", self.port).parse().unwrap(),
            Duration::from_millis(50),
        );
    }
}

fn http_ok(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

#[test]
fn presets_cover_all_100_schools_and_tust_host_is_empty() {
    let all = presets::all();
    assert_eq!(all.len(), 282, "expected 5 generic + 277 school presets");
    let mut seen_ids = std::collections::HashSet::new();
    let mut seen_name_campus = std::collections::HashSet::new();
    for p in &all {
        assert!(
            presets::validate_preset(p).is_ok(),
            "builtin preset {} failed validation: {:?}",
            p.id,
            presets::validate_preset(p)
        );
        assert!(
            seen_ids.insert(p.id.to_ascii_lowercase()),
            "duplicate builtin preset id: {}",
            p.id
        );
        assert!(
            seen_name_campus.insert((p.name.trim().to_string(), p.campus.trim().to_string())),
            "duplicate builtin preset (name, campus): ({}, {}) [{}]",
            p.name,
            p.campus,
            p.id
        );
    }
    let school_srun = all
        .iter()
        .filter(|p| !p.id.starts_with("generic-") && p.protocol == halcyon_core::config::PROTO_SRUN)
        .count();
    let school_ruijie = all
        .iter()
        .filter(|p| !p.id.starts_with("generic-") && p.protocol == halcyon_core::config::PROTO_RUIJIE)
        .count();
    let school_drcom = all
        .iter()
        .filter(|p| {
            !p.id.starts_with("generic-")
                && p.protocol != halcyon_core::config::PROTO_SRUN
                && p.protocol != halcyon_core::config::PROTO_RUIJIE
        })
        .count();
    assert_eq!(school_drcom, 105, "expected 105 Dr.COM/Huawei school presets");
    assert_eq!(school_srun, 91, "expected 91 Srun school presets");
    assert_eq!(school_ruijie, 81, "expected 81 Ruijie school presets");
    let ucas = presets::find("ucas").unwrap();
    assert_eq!(ucas.protocol, halcyon_core::config::PROTO_SRUN);
    assert_eq!(ucas.portal_host, "portal.ucas.ac.cn");
    let hhu = presets::find("hhu").unwrap();
    assert_eq!(hhu.protocol, halcyon_core::config::PROTO_RUIJIE);
    assert_eq!(hhu.portal_scheme, "https");
    assert_eq!(hhu.portal_host, "eportal.hhu.edu.cn");
    let bjtu = presets::find("bjtu").unwrap();
    assert_eq!(bjtu.portal_scheme, "https");
    assert_eq!(bjtu.portal_port, 802);
    assert!(bjtu.insecure_tls);
    let nankai = presets::find("nankai").unwrap();
    assert_eq!(nankai.portal_scheme, "https");
    assert_eq!(nankai.portal_port, 804);
    let srun_http = presets::find("generic-srun").unwrap();
    assert_eq!(srun_http.protocol, halcyon_core::config::PROTO_SRUN);
    assert_eq!(srun_http.portal_port, 80);
    assert_eq!(srun_http.ac_id, "1");
    let srun_https = presets::find("generic-srun-https").unwrap();
    assert_eq!(srun_https.protocol, halcyon_core::config::PROTO_SRUN);
    assert_eq!(srun_https.portal_scheme, "https");
    assert_eq!(srun_https.portal_port, 443);
    let ruijie_http = presets::find("generic-ruijie").unwrap();
    assert_eq!(ruijie_http.protocol, halcyon_core::config::PROTO_RUIJIE);
    assert_eq!(ruijie_http.portal_port, 80);
    let ruijie_https = presets::find("generic-ruijie-https").unwrap();
    assert_eq!(ruijie_https.protocol, halcyon_core::config::PROTO_RUIJIE);
    assert_eq!(ruijie_https.portal_scheme, "https");
    assert_eq!(ruijie_https.portal_port, 443);
    let tust = presets::find("tust").unwrap();
    assert!(tust.portal_host.is_empty(), "TUST portal_host must stay empty");
    let szu = presets::find("szu-dorm").unwrap();
    assert_eq!(szu.account_prefix, ",1,");
    let szu_edu = presets::find("szu-edu").unwrap();
    assert_eq!(szu_edu.protocol, halcyon_core::config::PROTO_SRUN);
    assert_eq!(szu_edu.portal_host, "net.szu.edu.cn");
    let tsinghua = presets::find("tsinghua").unwrap();
    assert_eq!(tsinghua.protocol, halcyon_core::config::PROTO_SRUN);
    assert_eq!(tsinghua.portal_scheme, "https");
    assert_eq!(tsinghua.portal_host, "auth4.tsinghua.edu.cn");
    let buaa = presets::find("buaa").unwrap();
    assert_eq!(buaa.protocol, halcyon_core::config::PROTO_SRUN);
    assert_eq!(buaa.portal_host, "gw.buaa.edu.cn");
    let xidian = presets::find("xidian").unwrap();
    assert_eq!(xidian.protocol, halcyon_core::config::PROTO_SRUN);
    assert_eq!(xidian.carriers.get("中国电信").map(String::as_str), Some("@dx"));
    let hust = presets::find("hust").unwrap();
    assert_eq!(hust.protocol, halcyon_core::config::PROTO_RUIJIE);
    assert_eq!(hust.portal_host, "eportal.hust.edu.cn");
    let whu = presets::find("whu").unwrap();
    assert_eq!(whu.protocol, halcyon_core::config::PROTO_RUIJIE);
    let scu = presets::find("scu").unwrap();
    assert_eq!(scu.protocol, halcyon_core::config::PROTO_RUIJIE);
    let njupt = presets::find("njupt").unwrap();
    assert_eq!(njupt.portal_scheme, "https");
    assert_eq!(njupt.portal_port, 802);
    assert!(njupt.insecure_tls);
    assert_eq!(njupt.account_prefix, ",0,");
    let csu = presets::find("csu").unwrap();
    assert_eq!(csu.portal_scheme, "https");
    assert_eq!(csu.portal_port, 802);
    let lcu = presets::find("lcu").unwrap();
    assert_eq!(lcu.protocol, PROTO_ACSETTING);
    assert!(lcu.send_ipm);
    assert_eq!(lcu.http_method, "get");
    let aust_hn = presets::find("aust-hn").unwrap();
    assert_eq!(aust_hn.protocol, PROTO_DRCOM);
    assert_eq!(aust_hn.portal_port, 80);
    let ntst = presets::find("ntst").unwrap();
    assert_eq!(ntst.protocol, PROTO_EPORTAL_LEGACY);
    assert_eq!(ntst.account_prefix, ",0,");
    assert!(presets::search("南邮").is_empty()); // searches full name/id
    assert!(!presets::search("南京邮电").is_empty());
}

#[test]
fn config_compat_patch_and_normalization() {
    let dir = temp_dir("cfg");
    let p = dir.join("config.json");
    let legacy = r#"{
        "portal_host": "http://10.1.2.3:801/eportal/",
        "portal_port": 801,
        "interval_seconds": 5,
        "js_version": "4.2.1",
        "probe_urls": ["http://example.org/204"],
        "ui_surface": "mica",
        "ui_accent": "apple-blue",
        "self_service_url": "10.1.2.3:8080/Self/login/?foo=1"
    }"#;
    fs::write(&p, legacy).unwrap();
    let (mut cfg, err) = Config::load(&p);
    assert!(err.is_none());
    assert_eq!(cfg.portal_host, "10.1.2.3");
    assert_eq!(cfg.interval_seconds, 60); // <10 normalized to 60
    assert_eq!(cfg.js_version, "4.2.1");
    assert_eq!(cfg.self_service_url, "http://10.1.2.3:8080/Self/login");
    assert!(cfg.extra.contains_key("ui_surface"));
    // Legacy invalid ui_accent normalizes to default monochrome; default scale is 100.
    assert_eq!(cfg.ui_accent, "mono");
    assert_eq!(cfg.ui_font_scale, 100);

    // Partial patch must NOT reset probe_urls or js_version, and normalizes UI preferences.
    let patch = ConfigPatch {
        interval_seconds: Some(120),
        ui_accent: Some("teal".into()),
        ui_font_scale: Some(110),
        ..Default::default()
    };
    patch.apply(&mut cfg);
    assert_eq!(cfg.interval_seconds, 120);
    assert_eq!(cfg.js_version, "4.2.1");
    assert_eq!(cfg.probe_urls, vec!["http://example.org/204"]);
    assert_eq!(cfg.ui_accent, "teal");
    assert_eq!(cfg.ui_font_scale, 110);

    ConfigPatch {
        ui_font_scale: Some(135),
        ..Default::default()
    }
    .apply(&mut cfg);
    assert_eq!(cfg.ui_font_scale, 120);

    // Default port omitted.
    cfg.portal_scheme = "http".into();
    cfg.portal_port = 80;
    assert_eq!(cfg.portal_authority(), "10.1.2.3");
    cfg.portal_scheme = "https".into();
    cfg.portal_port = 443;
    assert_eq!(cfg.portal_authority(), "10.1.2.3");

    cfg.save(&p).unwrap();
    let saved = fs::read_to_string(&p).unwrap();
    assert!(saved.contains("ui_surface"));
    assert_eq!(sanitize_host("https://[fe80::1]:802/x"), "[fe80::1]");
    assert_eq!(normalize_self_service_url("javascript:alert(1)"), "");
    let _ = fs::remove_dir_all(dir);
}

struct XorProtector;
impl PasswordProtector for XorProtector {
    fn is_protected(&self, stored: &str) -> bool {
        stored.trim_start().starts_with("mock:")
    }
    fn protect(&self, plain: &str) -> Result<String, String> {
        let rev: String = plain.chars().rev().collect();
        Ok(format!("mock:{rev}"))
    }
    fn unprotect(&self, stored: &str) -> Option<String> {
        let rest = stored.trim().strip_prefix("mock:")?;
        if rest == "BAD" {
            return None;
        }
        Some(rest.chars().rev().collect())
    }
}

#[test]
fn account_store_encrypts_preserves_and_never_exposes_passwords() {
    let dir = temp_dir("acc");
    let p = dir.join("accounts.txt");
    fs::write(&p, "\u{FEFF}# comment\r\n20230001|中国联通|secret123|主号\r\n20230002|移动|mock:BAD|坏密文\r\n").unwrap();
    let store = AccountStore::new(p.clone(), Arc::new(XorProtector), None);
    let (list, warn) = store.load();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].full, "20230001@unicom");
    assert_eq!(list[0].password, "secret123");
    assert!(list[1].has_undecryptable_password());
    assert!(warn.unwrap_or_default().contains("无法在本机解密"));

    // File must now have encrypted password for first account and preserved ciphertext for second.
    let disk = fs::read_to_string(&p).unwrap();
    assert!(!disk.contains("secret123"));
    assert!(disk.contains("mock:321terces"));
    assert!(disk.contains("mock:BAD"));

    // Public views must NEVER contain passwords.
    let (views, _) = store.load_views();
    let json = serde_json::to_string(&views).unwrap();
    assert!(!json.contains("secret123"));
    assert!(!json.contains("321terces"));
    assert!(!json.contains("BAD"));

    // Save with empty password + keep_password=true preserves existing password.
    store
        .save_inputs(&[AccountInput {
            name: "改名主号".into(),
            id: "20230001".into(),
            carrier: "中国联通".into(),
            password: String::new(),
            keep_password: true,
            prev_id: String::new(),
        }])
        .unwrap();
    let (reloaded, _) = store.load();
    assert_eq!(reloaded[0].name, "改名主号");
    assert_eq!(reloaded[0].password, "secret123");

    // Reject pipe delimiter.
    let err = store.save_inputs(&[AccountInput {
        name: "bad".into(),
        id: "1".into(),
        carrier: "校园网".into(),
        password: "a|b".into(),
        keep_password: false,
        prev_id: String::new(),
    }]);
    assert!(err.is_err());

    // Custom carriers (LCU @dx).
    let mut custom = BTreeMap::new();
    custom.insert("中国电信".into(), "@dx".into());
    store.set_carriers(custom);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn prober_detects_204_upgrade_redirect_and_hijack() {
    let srv = MockHttp::start(|_, target, _| match target {
        "/204" => "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_string(),
        "/ok" => http_ok("hello world"),
        "/upgrade" => "HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1/ok\r\nConnection: close\r\n\r\n".to_string(),
        "/portal" => {
            "HTTP/1.1 302 Found\r\nLocation: http://10.9.9.9/eportal/index.jsp?wlanacip=10.0.0.1\r\nConnection: close\r\n\r\n".to_string()
        }
        "/hijack" => http_ok("<html><title>Dr.COM 注销页</title></html>"),
        "/meta" => http_ok("<meta http-equiv='refresh' content='0;url=http://10.9.9.9/a79.htm'>"),
        _ => "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n".to_string(),
    });
    let base = format!("http://127.0.0.1:{}", srv.port);
    let p = Prober::new(vec![], "10.9.9.9".into(), None);
    assert!(p.check_one(&format!("{base}/204")).online);
    assert!(p.check_one(&format!("{base}/ok")).online);
    assert!(p.check_one(&format!("{base}/upgrade")).online);
    let r_portal = p.check_one(&format!("{base}/portal"));
    assert!(!r_portal.online);
    assert!(r_portal.reason.contains("认证门户"));
    assert!(!p.check_one(&format!("{base}/hijack")).online);
    let r_meta = p.check_one(&format!("{base}/meta"));
    assert!(!r_meta.online);
    assert!(r_meta.redirect_url.contains("10.9.9.9"));
}

#[test]
fn portal_adapters_cover_all_four_protocols_and_prefixes() {
    let seen = Arc::new(Mutex::new(Vec::<(String, String, String)>::new()));
    let seen_bg = seen.clone();
    let srv = MockHttp::start(move |method, target, body| {
        seen_bg
            .lock()
            .unwrap()
            .push((method.to_string(), target.to_string(), body.to_string()));
        if target.starts_with("/eportal/portal/page/loadConfig") {
            return http_ok(r#"cb({"data":{"login_method":1,"en_md5":0,"account_prefix":1}})"#);
        }
        if target.starts_with("/eportal/portal/login") {
            return http_ok(r#"jsonpReturn({"result":1,"msg":"ok","ret_code":0});"#);
        }
        if target.contains("c=Portal&a=login") {
            return http_ok(r#"jsonpReturn({"result":"1","msg":"Portal ok"})"#);
        }
        if target.contains("c=ACSetting&a=Login") {
            if method == "POST" {
                return "HTTP/1.1 302 Found\r\nLocation: http://10.0.0.1/3.htm\r\nConnection: close\r\n\r\n".to_string();
            }
            return http_ok("<html><body>您已经成功登录</body></html>");
        }
        if target.starts_with("/drcom/login") {
            return http_ok("dr1003({\"result\":1,\"msg\":\"ok\"})");
        }
        if target.starts_with("/drcom/chkstatus") {
            return http_ok("dr1002({\"result\":1,\"uid\":\"20230001\",\"flow\":2048,\"time\":120,\"v4ip\":\"10.1.2.3\"})");
        }
        http_ok("{}")
    });

    // 1. ePortal with auto prefix (PC -> ,0,).
    let mut cfg = Config::default();
    cfg.portal_host = "127.0.0.1".into();
    cfg.portal_port = srv.port;
    cfg.protocol = PROTO_EPORTAL.into();
    cfg.account_prefix = "auto".into();
    cfg.terminal_type = 1;
    let ad = DrComAdapter::new(cfg.clone(), None, srv.port);
    let r = ad
        .login(&LoginRequest {
            account_full: "20230001@unicom",
            password: "pw",
            ip: "10.0.0.1",
            mac: "aabbccddeeff",
        })
        .unwrap();
    assert!(r.ok);
    let sess = ad.session_status().unwrap();
    assert!(sess.online);
    assert_eq!(sess.uid, "20230001");
    assert_eq!(sess.used_flow_kb, 2048);

    // 2. ePortal explicit ,1, (SZU dorm).
    cfg.account_prefix = ",1,".into();
    let ad2 = create_adapter(&cfg, None, srv.port);
    ad2.login(&LoginRequest {
        account_full: "20230001",
        password: "pw",
        ip: "10.0.0.1",
        mac: "",
    })
    .unwrap();

    // 3. ePortal legacy c=Portal.
    cfg.protocol = PROTO_EPORTAL_LEGACY.into();
    cfg.account_prefix = String::new();
    create_adapter(&cfg, None, srv.port)
        .login(&LoginRequest {
            account_full: "u1",
            password: "pw",
            ip: "10.0.0.1",
            mac: "",
        })
        .unwrap();

    // 4. ACSetting POST (CQNU) + GET with ipm (LCU).
    cfg.protocol = PROTO_ACSETTING.into();
    cfg.http_method = "post".into();
    cfg.account_prefix = ",0,".into();
    let r_ac_post = create_adapter(&cfg, None, srv.port)
        .login(&LoginRequest {
            account_full: "u2@telecom",
            password: "pw",
            ip: "10.0.0.1",
            mac: "aabbccddeeff",
        })
        .unwrap();
    assert!(r_ac_post.ok);

    cfg.http_method = "get".into();
    cfg.account_prefix = String::new();
    cfg.send_ipm = true;
    let r_ac_get = create_adapter(&cfg, None, srv.port)
        .login(&LoginRequest {
            account_full: "u3@dx",
            password: "pw",
            ip: "10.0.0.1",
            mac: "",
        })
        .unwrap();
    assert!(r_ac_get.ok);

    // 5. Classic /drcom/login GET.
    cfg.protocol = PROTO_DRCOM.into();
    cfg.http_method = "get".into();
    let r_dr = create_adapter(&cfg, None, srv.port)
        .login(&LoginRequest {
            account_full: "u4",
            password: "pw",
            ip: "10.0.0.1",
            mac: "",
        })
        .unwrap();
    assert!(r_dr.ok);

    let log = seen.lock().unwrap();
    assert!(log.iter().any(|(_, t, _)| t.contains("user_account=%2C0%2C20230001%40unicom")));
    assert!(log.iter().any(|(_, t, _)| t.contains("user_account=%2C1%2C20230001")));
    assert!(log.iter().any(|(_, t, _)| t.contains("c=Portal&a=login")));
    assert!(log.iter().any(|(m, t, b)| m == "POST" && t.contains("mac=aa-bb-cc-dd-ee-ff") && b.contains("DDDDD=%2C0%2Cu2%40telecom")));
    assert!(log.iter().any(|(m, t, _)| m == "GET" && t.contains("ipm=0a000001")));
    assert!(log.iter().any(|(_, t, _)| t.starts_with("/drcom/login?callback=dr1003")));

    assert_eq!(ipv4_to_hex("10.0.0.1"), "0a000001");
    let fail = parse_legacy_response(200, None, "Msg=04;msga='';").unwrap();
    assert!(!fail.ok);
    assert_eq!(classify(&cfg, &fail), FailureKind::Hard);
}

#[test]
fn discovery_detects_eportal_srun_and_ruijie() {
    let eportal_srv = MockHttp::start(|_, target, _| {
        if target == "/captive" {
            return "HTTP/1.1 302 Found\r\nLocation: http://10.0.0.1/a79.htm?wlanacip=10.2.3.4&wlanacname=AC01&wlanusermac=11-22-33-44-55-66\r\nConnection: close\r\n\r\n".to_string();
        }
        if target.starts_with("/eportal/portal/page/loadConfig") {
            return http_ok(r#"{"login_method":1,"en_md5":0,"account_prefix":1}"#);
        }
        if target == "/login/" {
            return http_ok(r#"<form action="/login/verify"><input name="checkcode" value="1"></form>"#);
        }
        "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n".to_string()
    });
    let opts = DiscoveryOptions {
        portal_hint: format!("127.0.0.1:{}", eportal_srv.port),
        self_service_hint: format!("http://127.0.0.1:{}", eportal_srv.port),
        captive_probe_urls: vec![format!("http://127.0.0.1:{}/captive", eportal_srv.port)],
        allow_loopback: true,
        ..Default::default()
    };
    let res = discover(&opts, &DefaultNetInfo);
    assert!(res.portal_found);
    assert_eq!(res.protocol, PROTO_EPORTAL);
    assert_eq!(res.account_prefix, "auto");
    assert_eq!(res.wlan_ac_ip, "10.2.3.4");
    assert_eq!(res.wlan_ac_name, "AC01");
    assert_eq!(res.wlan_user_mac, "112233445566");
    assert!(res.self_service_found);

    // Srun (now natively supported) & Ruijie (still unsupported) detection.
    let srun_srv = MockHttp::start(|_, target, _| {
        if target.starts_with("/cgi-bin/get_challenge") {
            return http_ok(
                r#"j({"challenge":"0123456789abcdef","client_ip":"192.0.2.45","ecode":0,"error":"ok","res":"ok","srun_ver":"SRunCGIAuthIntfSvr V1.18"})"#,
            );
        }
        "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n".to_string()
    });
    let srun_port = srun_srv.port;
    let srun_redir = MockHttp::start(move |_, _, _| {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{srun_port}/srun_portal_pc?ac_id=7&ip=192.0.2.45\r\nConnection: close\r\n\r\n"
        )
    });
    let srun_res = discover(
        &DiscoveryOptions {
            captive_probe_urls: vec![format!("http://127.0.0.1:{}/", srun_redir.port)],
            allow_loopback: true,
            ..Default::default()
        },
        &DefaultNetInfo,
    );
    assert!(srun_res.portal_found);
    assert_eq!(srun_res.protocol, halcyon_core::config::PROTO_SRUN);
    assert_eq!(srun_res.unsupported_vendor, "");
    assert_eq!(srun_res.ac_id, "7");
    assert_eq!(srun_res.portal_port, srun_port);
    let mut applied_cfg = Config::default();
    srun_res.apply_to_config(&mut applied_cfg);
    assert_eq!(applied_cfg.protocol, halcyon_core::config::PROTO_SRUN);
    assert_eq!(applied_cfg.ac_id, "7");
    assert_eq!(applied_cfg.account_prefix, "");

    let ruijie_api = MockHttp::start(|method, target, _| {
        if method == "POST" && target == "/eportal/InterFace.do?method=pageInfo" {
            return http_ok(r#"{"passwordEncrypt":"true","publicKeyExponent":"10001","publicKeyModulus":"a3f1c2d4"}"#);
        }
        "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n".to_string()
    });
    let ruijie_port = ruijie_api.port;
    let ruijie_srv = MockHttp::start(move |_, _, _| {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{ruijie_port}/eportal/index.jsp?wlanuserip=192.0.2.45&nasip=198.51.100.1\r\nConnection: close\r\n\r\n"
        )
    });
    let ruijie_res = discover(
        &DiscoveryOptions {
            captive_probe_urls: vec![format!("http://127.0.0.1:{}/", ruijie_srv.port)],
            allow_loopback: true,
            ..Default::default()
        },
        &DefaultNetInfo,
    );
    assert!(ruijie_res.portal_found);
    assert_eq!(ruijie_res.protocol, halcyon_core::config::PROTO_RUIJIE);
    assert_eq!(ruijie_res.unsupported_vendor, "");
    assert_eq!(ruijie_res.portal_port, ruijie_port);
    assert_eq!(ruijie_res.wlan_ac_ip, "198.51.100.1");
    let mut ruijie_cfg = Config::default();
    ruijie_res.apply_to_config(&mut ruijie_cfg);
    assert_eq!(ruijie_cfg.protocol, halcyon_core::config::PROTO_RUIJIE);
    assert_eq!(ruijie_cfg.http_method, "post");
    assert_eq!(ruijie_cfg.account_prefix, "");
}

#[test]
fn ruijie_config_defaults_presets_and_profile_overrides() {
    let mut cfg = Config {
        protocol: "ruijie".into(),
        portal_scheme: "http".into(),
        portal_port: 0,
        ..Config::default()
    };
    cfg.normalize();
    assert_eq!(cfg.protocol, halcyon_core::config::PROTO_RUIJIE);
    assert_eq!(cfg.portal_port, 80);

    let mut cfg_tls = Config {
        protocol: "ruijie".into(),
        portal_scheme: "https".into(),
        portal_port: 0,
        ..Config::default()
    };
    cfg_tls.normalize();
    assert_eq!(cfg_tls.portal_port, 443);

    let preset = halcyon_core::presets::find("generic-ruijie").expect("generic-ruijie preset");
    let mut from_preset = Config::default();
    from_preset.apply_preset(&preset);
    assert_eq!(from_preset.protocol, "ruijie");
    assert_eq!(from_preset.portal_port, 80);
    assert_eq!(from_preset.http_method, "post");

    let ov = halcyon_core::profiles::PortalOverrides {
        protocol: Some("ruijie".into()),
        ruijie_service: Some("internet".into()),
        ..Default::default()
    };
    let merged = ov.apply_to(&Config::default());
    assert_eq!(merged.protocol, "ruijie");
    assert_eq!(merged.ruijie_service, "internet");
}

#[test]
fn srun_config_defaults_presets_and_profile_overrides() {
    let mut cfg = Config {
        protocol: "srun".into(),
        portal_scheme: "http".into(),
        portal_port: 0,
        ..Config::default()
    };
    cfg.normalize();
    assert_eq!(cfg.protocol, halcyon_core::config::PROTO_SRUN);
    assert_eq!(cfg.portal_port, 80);

    let mut cfg_tls = Config {
        protocol: "srun".into(),
        portal_scheme: "https".into(),
        portal_port: 0,
        ..Config::default()
    };
    cfg_tls.normalize();
    assert_eq!(cfg_tls.portal_port, 443);

    let preset = halcyon_core::presets::find("generic-srun").expect("generic-srun preset");
    let mut from_preset = Config::default();
    from_preset.apply_preset(&preset);
    assert_eq!(from_preset.protocol, "srun");
    assert_eq!(from_preset.portal_port, 80);
    assert_eq!(from_preset.ac_id, "1");

    let ov = halcyon_core::profiles::PortalOverrides {
        protocol: Some("srun".into()),
        ac_id: Some("12".into()),
        ..Default::default()
    };
    let merged = ov.apply_to(&Config::default());
    assert_eq!(merged.protocol, "srun");
    assert_eq!(merged.ac_id, "12");
    assert!(is_device_limit_error(&halcyon_core::portal::PortalResult {
        ok: false,
        msg: "在线设备数已达上限（online_num_error）".into(),
        ret_code: "3".into(),
    }));
}

#[test]
fn self_service_dashboard_captcha_and_kick() {
    let srv = MockHttp::start(|method, target, body| {
        if target == "/login/" {
            return http_ok(r#"<form action="/login/verify"><input name="checkcode" value="cc99"><div id="randomDiv" class="hide"></div></form>"#);
        }
        if target.starts_with("/login/randomCode") {
            return http_ok("PNG");
        }
        if method == "POST" && target == "/login/verify" {
            assert!(body.contains("checkcode=cc99"));
            return "HTTP/1.1 302 Found\r\nLocation: /dashboard\r\nSet-Cookie: JSESSIONID=abc; Path=/\r\nConnection: close\r\n\r\n".to_string();
        }
        if target == "/dashboard" {
            return http_ok(r#"<script>(function(user){window.user=user||{};})({"userName":"20230001","userRealName":"Test","leftMoney":18.5,"useFlag":1,"leftFlow":10,"useFlow":2,"userGroup":{"ipMaxCount":3,"userGroupName":"标准套餐|dn=ou"}});</script><span class="label label-success">正常</span>"#);
        }
        if target == "/dashboard/getOnlineList" {
            return http_ok(r##"[{"sessionId":"s1","ip":"10.1.1.2","mac":"aabbccddeeff","terminalType":"#PC"}]"##);
        }
        if target.starts_with("/dashboard/tooffline?sessionid=s1") {
            return http_ok(r#"{"success":true,"msg":"ok"}"#);
        }
        "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n".to_string()
    });

    let client = SelfServiceClient::new(&format!("http://127.0.0.1:{}", srv.port));
    let r = client.fetch_account_info("20230001@unicom", "pw", None);
    assert!(r.ok, "err={}", r.error_message);
    let info = r.info.unwrap();
    assert_eq!(info.left_money, 18.5);
    assert_eq!(info.package_name, "标准套餐");
    assert_eq!(info.max_devices, 3);
    assert_eq!(info.online_devices.len(), 1);
    assert_eq!(info.online_devices[0].mac, "AA-BB-CC-DD-EE-FF");

    let kick = client.kick_device("s1", Some("20230001"));
    assert!(kick.ok);
    let wrong_uid = client.kick_device("s1", Some("99999999"));
    assert!(!wrong_uid.ok);

    assert!(!is_captcha_visible(r#"<div id="randomDiv" class="hide"></div>"#));
    assert!(!is_captcha_visible(r#"<div id="randomDiv" style="display: none"></div>"#));
    assert!(is_captcha_visible(r#"<div id="randomDiv" class="row"></div>"#));
    assert!(resolve_url("http://10.0.0.1:8080/Self", "http://evil.com/x").is_err());
    assert!(resolve_url("https://10.0.0.1/Self", "http://10.0.0.1/Self/dashboard").is_err());
}

#[test]
fn engine_failover_logout_pause_and_backoff() {
    let online = Arc::new(AtomicBool::new(false));
    let online_bg = online.clone();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = hits.clone();
    let srv = MockHttp::start(move |_, target, _| {
        if target == "/probe" {
            if online_bg.load(Ordering::SeqCst) {
                return "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_string();
            }
            return "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/login\r\nConnection: close\r\n\r\n".to_string();
        }
        if target.starts_with("/eportal/portal/login") {
            hits_bg.fetch_add(1, Ordering::SeqCst);
            if target.contains("baduser") {
                return http_ok(r#"{"result":0,"msg":"余额不足","ret_code":1}"#);
            }
            if target.contains("gooduser") {
                online_bg.store(true, Ordering::SeqCst);
                return http_ok(r#"{"result":1,"msg":"ok"}"#);
            }
        }
        if target.starts_with("/eportal/portal/logout") || target.starts_with("/drcom/logout") {
            online_bg.store(false, Ordering::SeqCst);
            return http_ok(r#"{"result":1,"msg":"ok"}"#);
        }
        "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n".to_string()
    });

    let dir = temp_dir("eng");
    let store = Arc::new(AccountStore::new(dir.join("accounts.txt"), Arc::new(PlaintextProtector), None));
    store
        .save_accounts(&[
            Account { line_no: 1, name: "主".into(), id: "baduser".into(), carrier: "校园网".into(), full: "baduser".into(), password: "p1".into(), preserved_ciphertext: None },
            Account { line_no: 2, name: "备".into(), id: "gooduser".into(), carrier: "校园网".into(), full: "gooduser".into(), password: "p2".into(), preserved_ciphertext: None },
        ])
        .unwrap();
    let mut cfg = Config::default();
    cfg.portal_host = "127.0.0.1".into();
    cfg.portal_port = srv.port;
    cfg.account_prefix = String::new();
    cfg.wlan_user_ip = "10.0.0.2".into();
    cfg.probe_urls = vec![format!("http://127.0.0.1:{}/probe", srv.port)];
    cfg.post_login_poll_sec = 1;
    cfg.post_login_wait_sec = 5;

    let resolver = Arc::new(NetAddrResolver::new("127.0.0.1".into(), srv.port, "10.0.0.2".into(), String::new(), Arc::new(DefaultNetInfo)));
    let log = Arc::new(Logger::new(None));
    let eng = LoginEngine::new(cfg, store, resolver, log, Arc::new(NoopNotifier));
    eng.set_tuning(Duration::from_millis(10), Duration::from_millis(10), srv.port);

    eng.cycle_once(false);
    let st = eng.status();
    assert_eq!(st.state, "online");
    assert_eq!(st.account_full, "gooduser");
    assert_eq!(hits.load(Ordering::SeqCst), 2, "hard fail must NOT retry primary");

    eng.logout_and_pause_sync();
    assert_eq!(eng.status().state, "paused");
    assert!(eng.is_paused());
    let before = hits.load(Ordering::SeqCst);
    eng.cycle_once(false);
    assert_eq!(hits.load(Ordering::SeqCst), before, "paused must ignore non-forced check");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn diag_bundle_redacts_all_secrets() {
    let mut cfg = Config::default();
    cfg.portal_host = "10.22.33.44".into();
    cfg.wlan_user_ip = "10.99.88.77".into();
    let accts = vec![Account {
        line_no: 1,
        name: "张三".into(),
        id: "20990001".into(),
        carrier: "中国联通".into(),
        full: "20990001@unicom".into(),
        password: "SuperSecret!Pass".into(),
        preserved_ciphertext: Some("dpapi:QUJDREVGR0hJSktMTU5PUA==".into()),
    }];
    let store = Arc::new(AccountStore::new(temp_dir("diag").join("a.txt"), Arc::new(PlaintextProtector), None));
    let eng = LoginEngine::new(
        cfg.clone(),
        store,
        Arc::new(NetAddrResolver::new("".into(), 0, "".into(), "".into(), Arc::new(DefaultNetInfo))),
        Arc::new(Logger::new(None)),
        Arc::new(NoopNotifier),
    );
    let logs = vec![
        "GET /login?user_account=20990001@unicom&user_password=SuperSecret!Pass".to_string(),
        "张三 dpapi:QUJDREVGR0hJSktMTU5PUA== host=10.22.33.44 upass=AnotherPwd".to_string(),
    ];
    let bundle = build_bundle(
        "3.0.0",
        "user",
        &cfg,
        &accts,
        eng.status(),
        DiagResult { probe_results: vec![], portal_ok: false, self_check: vec![], accounts: 1, online: false },
        None,
        &logs,
    );
    let json = serde_json::to_string(&bundle).unwrap();
    for forbidden in ["SuperSecret!Pass", "AnotherPwd", "20990001", "张三", "QUJDREVGR0hJSktMTU5PUA==", "10.22.33.44", "10.99.88.77"] {
        assert!(!json.contains(forbidden), "leaked {forbidden} in {json}");
    }
    assert!(json.contains("10.22.*.*"));
}

struct FakeCounter(Mutex<CounterSample>);
impl CounterReader for FakeCounter {
    fn read(&self, _: Option<&str>) -> Option<CounterSample> {
        Some(self.0.lock().unwrap().clone())
    }
}

#[test]
fn traffic_monitor_and_virtual_filter_and_migrate_and_update() {
    assert!(is_virtual_adapter("FlClash", "Wintun Userspace Tunnel"));
    assert!(is_virtual_adapter("tun0", ""));
    assert!(!is_virtual_adapter("WLAN", "Intel Wi-Fi 6E AX211"));

    let fc = Arc::new(FakeCounter(Mutex::new(CounterSample { id: "a".into(), name: "WLAN".into(), rx_bytes: 1000, tx_bytes: 500 })));
    let mon = TrafficMonitor::new(16, fc.clone());
    let t0 = Instant::now();
    let s1 = mon.sample_at(None, t0);
    assert_eq!(s1.down_bps, 0.0);
    {
        let mut g = fc.0.lock().unwrap();
        g.rx_bytes = 3000;
        g.tx_bytes = 1500;
    }
    let s2 = mon.sample_at(None, t0 + Duration::from_secs(2));
    assert!((s2.down_bps - 1000.0).abs() < 1.0);
    assert_eq!(s2.session_down_bytes, 2000);
    {
        let mut g = fc.0.lock().unwrap();
        g.rx_bytes = 13000;
    }
    let s3 = mon.sample_at(None, t0 + Duration::from_secs(20));
    assert_eq!(s3.down_bps, 0.0, "gap > 10s must suppress rate spike");
    assert_eq!(s3.session_down_bytes, 12000, "cumulative bytes preserved");

    // Migrate.
    let src = temp_dir("mig_src");
    let dst = temp_dir("mig_dst");
    fs::write(src.join("config.json"), r#"{"portal_host":"10.1.1.1","portal_port":801}"#).unwrap();
    fs::write(src.join("accounts.txt"), "1|校园网|p|主\n").unwrap();
    fs::write(dst.join("config.json"), r#"{"portal_host":"old"}"#).unwrap();
    let mr = migrate_from_dir(&src, &dst, None);
    assert!(mr.ok && mr.imported_config && mr.imported_accounts);
    assert!(!mr.backup_dir.is_empty());
    let _ = fs::remove_dir_all(src);
    let _ = fs::remove_dir_all(dst);

    // Update semver.
    assert!(is_newer("3.0.0", "3.0.1"));
    assert!(is_newer("2.2.2", "v3.0.0"));
    assert!(!is_newer("3.0.0", "3.0.0"));
    assert!(!is_newer("3.1.0", "3.0.9"));

    // Classify smoke.
    let cfg = Config::default();
    assert_eq!(classify(&cfg, &PortalResult { ok: false, msg: "x".into(), ret_code: "2".into() }), FailureKind::AlreadyOnline);
}

struct TestHandler;
impl RequestHandler for TestHandler {
    fn handle(&self, req: &HttpRequest) -> HttpResponse {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/api/status") => HttpResponse::ok_json(&serde_json::json!({"state": "online"})),
            ("POST", "/api/echo") => {
                let v: serde_json::Value = req.body_json().unwrap();
                HttpResponse::ok_json(&v)
            }
            _ => HttpResponse::err_json(404, "not found"),
        }
    }
}

#[test]
fn ipc_auth_and_client_roundtrip() {
    let bus = Arc::new(EventBus::new());
    let srv = IpcServer::start(Arc::new(TestHandler), bus, Some("secret-tok".into())).unwrap();

    // Unauthenticated request rejected with 401.
    let unauth = ureq::get(&format!("http://127.0.0.1:{}/api/status", srv.port())).call();
    assert!(matches!(unauth, Err(ureq::Error::Status(401, _))));

    // Authenticated client succeeds.
    let client = IpcClient::new(IpcInfo {
        port: srv.port(),
        token: "secret-tok".into(),
        mode: "user".into(),
        pid: 1,
        version: "3.0.0".into(),
        started_at_unix: 0,
    });
    assert!(client.is_alive());
    let st = client.get_json("/api/status").unwrap();
    assert_eq!(st["state"], "online");
    let echo = client.post_json("/api/echo", &serde_json::json!({"k": 42})).unwrap();
    assert_eq!(echo["k"], 42);
    srv.stop();
}

#[test]
fn audit_regression_fixes() {
    use halcyon_core::config::sanitize_host;
    use halcyon_core::portal::discovery::parse_scheme_host_port;
    use halcyon_core::portal::parse_legacy_response;
    use halcyon_core::util::{extract_charset, sanitize_secrets, starts_with_ascii_ci, strip_prefix_ascii_ci};

    // UTF-8 prefix helpers must never panic on multi-byte boundaries.
    assert!(!starts_with_ascii_ci("a密码", "dpapi:"));
    assert!(!starts_with_ascii_ci("12中文", "dpapi:"));
    assert_eq!(strip_prefix_ascii_ci("Bearer abc", "bearer "), Some("abc"));
    assert_eq!(strip_prefix_ascii_ci("密密麻麻", "bearer "), None);
    assert_eq!(sanitize_host("校园网门户"), "校园网门户");
    assert_eq!(parse_scheme_host_port("校园网门户").1, "xn--fcsq6xzvep41af8y");
    assert_eq!(extract_charset(Some("text/html; 字符集=utf-8")), None);
    assert_eq!(extract_charset(Some("text/html; charset=gbk")), Some("gbk".into()));

    // Pasting http://host:port over an https config must switch scheme to http.
    let mut cfg = Config {
        portal_scheme: "https".into(),
        portal_host: "http://10.0.0.1:801".into(),
        ..Config::default()
    };
    cfg.normalize();
    assert_eq!(cfg.portal_scheme, "http");
    assert_eq!(cfg.portal_host, "10.0.0.1");

    // Non-ASCII password must not panic in AccountStore::is_protected.
    struct DummyProt;
    impl PasswordProtector for DummyProt {
        fn protect(&self, p: &str) -> Result<String, String> { Ok(format!("dpapi:{p}")) }
        fn unprotect(&self, s: &str) -> Option<String> { s.strip_prefix("dpapi:").map(str::to_string) }
    }
    let dp = DummyProt;
    assert!(!dp.is_protected("a密码"));
    assert!(!dp.is_protected("12中文"));
    assert!(dp.is_protected("DPAPI:abc"));

    // Secret redaction covers JSON password, old_password/new_password, Bearer, and token.
    let red = sanitize_secrets(
        r#"{"password":"s1","old_password":"s2"} token=tok123 new_password=np Authorization: Bearer jwt.abc.def"#,
    );
    assert!(!red.contains("s1"));
    assert!(!red.contains("s2"));
    assert!(!red.contains("tok123"));
    assert!(!red.contains("np"));
    assert!(!red.contains("jwt.abc.def"));

    // Legacy response parser rejects explicit failure redirects and Msg error pages with empty UID=''.
    let r_redir =
        parse_legacy_response(302, Some("http://10.0.0.1/3.htm?ErrorMsg=fail&RetCode=1"), "")
            .unwrap();
    assert!(!r_redir.ok);
    assert_eq!(r_redir.msg, "fail");

    let r_html = parse_legacy_response(
        200,
        None,
        "<script>Msg=01;msga='密码错误';</script><title>DrCOM Web Login</title>UID=''",
    )
    .unwrap();
    assert!(!r_html.ok);
    assert_eq!(r_html.ret_code, "1");
}

struct MockNetInfo {
    ssids: Mutex<Vec<String>>,
    gateways: Mutex<Vec<String>>,
    ifaces: Mutex<Vec<LocalIface>>,
    dns: Mutex<Vec<String>>,
}

impl MockNetInfo {
    fn new(ssids: Vec<&str>, gateways: Vec<&str>, ifaces: Vec<LocalIface>, dns: Vec<&str>) -> Self {
        Self {
            ssids: Mutex::new(ssids.into_iter().map(String::from).collect()),
            gateways: Mutex::new(gateways.into_iter().map(String::from).collect()),
            ifaces: Mutex::new(ifaces),
            dns: Mutex::new(dns.into_iter().map(String::from).collect()),
        }
    }

    fn set(&self, ssids: Vec<&str>, gateways: Vec<&str>, ifaces: Vec<LocalIface>) {
        *self.ssids.lock().unwrap() = ssids.into_iter().map(String::from).collect();
        *self.gateways.lock().unwrap() = gateways.into_iter().map(String::from).collect();
        *self.ifaces.lock().unwrap() = ifaces;
    }
}

impl NetInfoProvider for MockNetInfo {
    fn list_ipv4(&self) -> Vec<LocalIface> {
        self.ifaces.lock().unwrap().clone()
    }
    fn default_gateways(&self) -> Vec<String> {
        self.gateways.lock().unwrap().clone()
    }
    fn dns_suffixes(&self) -> Vec<String> {
        self.dns.lock().unwrap().clone()
    }
    fn wifi_ssids(&self) -> Vec<String> {
        self.ssids.lock().unwrap().clone()
    }
}

#[test]
fn network_snapshot_filters_virtual_and_dedups() {
    let provider = MockNetInfo::new(
        vec![" TUST-WiFi ", "tust-wifi", ""],
        vec!["10.10.0.1", " 10.10.0.1 "],
        vec![
            LocalIface {
                name: "WLAN".into(),
                description: "Intel Wi-Fi 6E".into(),
                ipv4: "10.10.12.34".into(),
                mac: "aa:bb:cc:dd:ee:ff".into(),
                is_virtual: false,
            },
            LocalIface {
                name: "WLAN".into(),
                description: "Intel Wi-Fi 6E".into(),
                ipv4: "10.10.12.34".into(),
                mac: "aa:bb:cc:dd:ee:ff".into(),
                is_virtual: false,
            },
            LocalIface {
                name: "FlClash".into(),
                description: "Wintun Tunnel".into(),
                ipv4: "198.18.0.1".into(),
                mac: "00:00:00:00:00:00".into(),
                is_virtual: true,
            },
            LocalIface {
                name: "".into(),
                description: "Realtek PCIe GbE".into(),
                ipv4: "169.254.1.2".into(),
                mac: "11:22:33:44:55:66".into(),
                is_virtual: false,
            },
        ],
        vec!["campus.edu", "CAMPUS.EDU"],
    );
    let snap = provider.snapshot();
    assert_eq!(snap.ssids, vec!["TUST-WiFi"]);
    assert_eq!(snap.gateways, vec!["10.10.0.1"]);
    assert_eq!(snap.ipv4s, vec!["10.10.12.34"]);
    assert_eq!(snap.adapters, vec!["WLAN", "Realtek PCIe GbE"]);
    assert_eq!(snap.dns_suffixes, vec!["campus.edu"]);

    assert_eq!(suggest_subnet_cidr("10.10.12.34"), Some("10.10.12.0/24".into()));
    assert_eq!(suggest_subnet_cidr("127.0.0.1"), None);
    assert_eq!(suggest_subnet_cidr("invalid"), None);
}

#[test]
fn profile_matching_and_or_priority_empty_and_only_matched() {
    let snap = NetworkSnapshot {
        ssids: vec!["TUST-WiFi".into()],
        gateways: vec!["10.10.0.1".into()],
        ipv4s: vec!["10.10.12.34".into()],
        adapters: vec!["Intel Wi-Fi 6E WLAN".into()],
        dns_suffixes: vec![],
    };

    // Empty matcher NEVER matches.
    let empty = ProfileMatch::default();
    assert!(empty.is_empty());
    assert!(!empty.matches(&snap));
    let blank = ProfileMatch {
        ssids: vec!["  ".into()],
        ..Default::default()
    };
    assert!(blank.is_empty());
    assert!(!blank.matches(&snap));

    // SSID case-insensitive exact match (not substring).
    assert!(ProfileMatch {
        ssids: vec!["other".into(), "tust-wifi".into()],
        ..Default::default()
    }
    .matches(&snap));
    assert!(!ProfileMatch {
        ssids: vec!["TUST".into()],
        ..Default::default()
    }
    .matches(&snap));

    // Gateway exact, CIDR, and prefix (and exact IP must not falsely prefix-match).
    assert!(ProfileMatch {
        gateways: vec!["10.10.0.1".into()],
        ..Default::default()
    }
    .matches(&snap));
    assert!(!ProfileMatch {
        gateways: vec!["10.10.0.10".into()],
        ..Default::default()
    }
    .matches(&snap));
    assert!(ProfileMatch {
        gateways: vec!["10.10.0.0/16".into()],
        ..Default::default()
    }
    .matches(&snap));
    assert!(ProfileMatch {
        gateways: vec!["10.10.".into()],
        ..Default::default()
    }
    .matches(&snap));

    // Subnets: CIDR, exact, prefix.
    assert!(ProfileMatch {
        subnets: vec!["10.10.12.0/24".into()],
        ..Default::default()
    }
    .matches(&snap));
    assert!(ProfileMatch {
        subnets: vec!["10.10.12.34".into()],
        ..Default::default()
    }
    .matches(&snap));
    assert!(ProfileMatch {
        subnets: vec!["10.10.".into()],
        ..Default::default()
    }
    .matches(&snap));
    assert!(!ProfileMatch {
        subnets: vec!["10.11.0.0/16".into()],
        ..Default::default()
    }
    .matches(&snap));

    // Adapters: case-insensitive substring.
    assert!(ProfileMatch {
        adapters: vec!["wi-fi".into()],
        ..Default::default()
    }
    .matches(&snap));

    // AND across non-empty groups, OR within group.
    assert!(ProfileMatch {
        ssids: vec!["nope".into(), "TUST-WIFI".into()],
        gateways: vec!["10.10.0.1".into()],
        subnets: vec!["10.10.0.0/16".into()],
        adapters: vec!["wlan".into()],
    }
    .matches(&snap));
    assert!(!ProfileMatch {
        ssids: vec!["TUST-WIFI".into()],
        gateways: vec!["192.168.1.1".into()],
        ..Default::default()
    }
    .matches(&snap));

    // Order priority: disabled & empty skipped, first matching enabled rule wins.
    let mut cfg = Config::default();
    cfg.portal_host = "10.0.0.1".into();
    cfg.profiles = vec![
        NetworkProfile {
            id: "disabled-first".into(),
            name: "禁用优先".into(),
            enabled: false,
            silent: true,
            matcher: ProfileMatch { ssids: vec!["TUST-WiFi".into()], ..Default::default() },
            ..Default::default()
        },
        NetworkProfile {
            id: "empty-matcher".into(),
            name: "空规则".into(),
            enabled: true,
            silent: true,
            matcher: ProfileMatch::default(),
            ..Default::default()
        },
        NetworkProfile {
            id: "dorm-win".into(),
            name: "宿舍网".into(),
            enabled: true,
            silent: false,
            matcher: ProfileMatch { ssids: vec!["tust-wifi".into()], ..Default::default() },
            preferred_account: "acct2".into(),
            overrides: PortalOverrides {
                portal_host: Some("10.10.10.10".into()),
                ..Default::default()
            },
        },
        NetworkProfile {
            id: "second-silent".into(),
            name: "后面静默".into(),
            enabled: true,
            silent: true,
            matcher: ProfileMatch { gateways: vec!["10.10.0.1".into()], ..Default::default() },
            ..Default::default()
        },
    ];
    match evaluate_profiles(&cfg, &snap) {
        ProfileDecision::Active { profile_id, effective_cfg, preferred_account, .. } => {
            assert_eq!(profile_id, "dorm-win");
            assert_eq!(effective_cfg.portal_host, "10.10.10.10");
            assert_eq!(preferred_account, "acct2");
        }
        other => panic!("expected Active, got {other:?}"),
    }

    // Unmatched snapshot with profiles_only_matched = false vs true.
    let home_snap = NetworkSnapshot {
        ssids: vec!["Home-5G".into()],
        gateways: vec!["192.168.1.1".into()],
        ipv4s: vec!["192.168.1.50".into()],
        adapters: vec!["WLAN".into()],
        dns_suffixes: vec![],
    };
    cfg.profiles_only_matched = false;
    match evaluate_profiles(&cfg, &home_snap) {
        ProfileDecision::Default { effective_cfg } => {
            assert_eq!(effective_cfg.portal_host, "10.0.0.1");
        }
        other => panic!("expected Default, got {other:?}"),
    }
    cfg.profiles_only_matched = true;
    match evaluate_profiles(&cfg, &home_snap) {
        ProfileDecision::Silent { profile_id, reason, .. } => {
            assert!(profile_id.is_empty());
            assert!(reason.contains("仅匹配模式"));
        }
        other => panic!("expected Silent, got {other:?}"),
    }

    // Normalization fills missing ids uniquely, fills empty names, trims & dedups.
    let mut list = vec![
        NetworkProfile {
            id: "  ".into(),
            name: "  ".into(),
            matcher: ProfileMatch {
                ssids: vec![" Dorm ".into(), "dorm".into(), "".into()],
                ..Default::default()
            },
            ..Default::default()
        },
        NetworkProfile {
            id: "".into(),
            name: "宿舍".into(),
            matcher: ProfileMatch { gateways: vec!["10.1.0.1".into()], ..Default::default() },
            ..Default::default()
        },
        NetworkProfile {
            id: "".into(),
            name: "宿舍".into(),
            matcher: ProfileMatch { gateways: vec!["10.2.0.1".into()], ..Default::default() },
            ..Default::default()
        },
    ];
    normalize_profiles(&mut list);
    assert_eq!(list.len(), 3);
    assert_eq!(list[0].name, "Dorm");
    assert_eq!(list[0].matcher.ssids, vec!["Dorm"]);
    assert_eq!(list[0].id, "dorm");
    assert!(!list[1].id.is_empty() && !list[2].id.is_empty() && list[1].id != list[2].id);
}

#[test]
fn portal_overrides_preset_merge_and_legacy_config_compat() {
    let dir = temp_dir("prof_cfg");
    let p = dir.join("config.json");
    // Legacy config.json without profiles / profiles_only_matched must deserialize cleanly.
    fs::write(&p, r#"{"portal_host":"10.1.2.3","portal_port":801}"#).unwrap();
    let (mut cfg, err) = Config::load(&p);
    assert!(err.is_none());
    assert!(cfg.profiles.is_empty());
    assert!(!cfg.profiles_only_matched);

    // Preset + partial overrides: apply preset first, then explicit non-None fields, then normalize.
    let ov = PortalOverrides {
        preset_id: Some("njupt".into()),
        portal_host: Some("10.99.0.1".into()),
        portal_port: Some(8443),
        account_prefix: Some("".into()),
        wlan_ac_ip: Some("10.99.0.2".into()),
        wlan_ac_name: Some("AC-NJ".into()),
        self_service_url: Some("10.99.0.3:8080/Self/".into()),
        ..Default::default()
    };
    let eff = ov.apply_to(&cfg);
    assert_eq!(eff.preset_id, "njupt");
    assert_eq!(eff.portal_scheme, "https"); // from njupt preset
    assert!(eff.insecure_tls); // from njupt preset
    assert_eq!(eff.portal_host, "10.99.0.1"); // overridden
    assert_eq!(eff.portal_port, 8443); // overridden
    assert_eq!(eff.account_prefix, ""); // explicitly overridden to empty
    assert_eq!(eff.wlan_ac_ip, "10.99.0.2");
    assert_eq!(eff.wlan_ac_name, "AC-NJ");
    assert_eq!(eff.self_service_url, "http://10.99.0.3:8080/Self");

    // ConfigPatch updates profiles & profiles_only_matched and round-trips through save/load.
    let patch = ConfigPatch {
        profiles: Some(vec![NetworkProfile {
            id: "".into(),
            name: "家里".into(),
            enabled: true,
            silent: true,
            matcher: ProfileMatch { ssids: vec!["MyHome".into()], ..Default::default() },
            preferred_account: "".into(),
            overrides: PortalOverrides::default(),
        }]),
        profiles_only_matched: Some(true),
        ..Default::default()
    };
    patch.apply(&mut cfg);
    assert_eq!(cfg.profiles.len(), 1);
    assert!(cfg.profiles_only_matched);
    cfg.save(&p).unwrap();
    let (reloaded, err2) = Config::load(&p);
    assert!(err2.is_none());
    assert_eq!(reloaded.profiles.len(), 1);
    assert!(reloaded.profiles[0].silent);
    assert!(reloaded.profiles_only_matched);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn engine_silent_zero_traffic_and_switch_to_campus_profile_with_override_and_preferred_account() {
    let probe_hits = Arc::new(AtomicUsize::new(0));
    let probe_hits_bg = probe_hits.clone();
    let base_login_hits = Arc::new(AtomicUsize::new(0));
    let base_login_hits_bg = base_login_hits.clone();
    let override_login_hits = Arc::new(AtomicUsize::new(0));
    let override_login_hits_bg = override_login_hits.clone();
    let last_login_target = Arc::new(Mutex::new(String::new()));
    let last_login_target_bg = last_login_target.clone();
    let online = Arc::new(AtomicBool::new(false));
    let online_bg = online.clone();

    // Base portal + probe server
    let base_srv = MockHttp::start(move |_, target, _| {
        if target == "/probe" {
            probe_hits_bg.fetch_add(1, Ordering::SeqCst);
            if online_bg.load(Ordering::SeqCst) {
                return "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_string();
            }
            return "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/login\r\nConnection: close\r\n\r\n".to_string();
        }
        if target.starts_with("/eportal/portal/login") {
            base_login_hits_bg.fetch_add(1, Ordering::SeqCst);
            return http_ok(r#"{"result":1,"msg":"ok"}"#);
        }
        "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n".to_string()
    });

    // Override portal server (different port)
    let online_ov = online.clone();
    let override_srv = MockHttp::start(move |_, target, _| {
        if target.starts_with("/eportal/portal/login") {
            override_login_hits_bg.fetch_add(1, Ordering::SeqCst);
            *last_login_target_bg.lock().unwrap() = target.to_string();
            online_ov.store(true, Ordering::SeqCst);
            return http_ok(r#"{"result":1,"msg":"ok"}"#);
        }
        if target.starts_with("/eportal/portal/logout") || target.starts_with("/drcom/logout") {
            online_ov.store(false, Ordering::SeqCst);
            return http_ok(r#"{"result":1,"msg":"ok"}"#);
        }
        "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n".to_string()
    });

    let dir = temp_dir("eng_prof");
    let store = Arc::new(AccountStore::new(dir.join("accounts.txt"), Arc::new(PlaintextProtector), None));
    store
        .save_accounts(&[
            Account { line_no: 1, name: "主号".into(), id: "20230001".into(), carrier: "校园网".into(), full: "20230001".into(), password: "p1".into(), preserved_ciphertext: None },
            Account { line_no: 2, name: "宿舍专用".into(), id: "20230002".into(), carrier: "中国联通".into(), full: "20230002@unicom".into(), password: "p2".into(), preserved_ciphertext: None },
        ])
        .unwrap();

    let mut cfg = Config::default();
    cfg.portal_host = "127.0.0.1".into();
    cfg.portal_port = base_srv.port;
    cfg.account_prefix = String::new();
    cfg.wlan_user_ip = "10.10.12.34".into();
    cfg.probe_urls = vec![format!("http://127.0.0.1:{}/probe", base_srv.port)];
    cfg.post_login_poll_sec = 1;
    cfg.post_login_wait_sec = 5;
    cfg.profiles = vec![
        NetworkProfile {
            id: "home-silent".into(),
            name: "家里 Wi-Fi".into(),
            enabled: true,
            silent: true,
            matcher: ProfileMatch { ssids: vec!["Home-5G".into()], ..Default::default() },
            preferred_account: String::new(),
            overrides: PortalOverrides::default(),
        },
        NetworkProfile {
            id: "dorm-campus".into(),
            name: "宿舍校园网".into(),
            enabled: true,
            silent: false,
            matcher: ProfileMatch {
                ssids: vec!["Campus-Dorm".into()],
                subnets: vec!["10.10.12.0/24".into()],
                ..Default::default()
            },
            preferred_account: "宿舍专用".into(),
            overrides: PortalOverrides {
                portal_host: Some("127.0.0.1".into()),
                portal_port: Some(override_srv.port),
                ..Default::default()
            },
        },
    ];

    let net = Arc::new(MockNetInfo::new(
        vec!["Home-5G"],
        vec!["192.168.1.1"],
        vec![LocalIface {
            name: "WLAN".into(),
            description: "Wi-Fi".into(),
            ipv4: "192.168.1.50".into(),
            mac: "aa:bb:cc:dd:ee:ff".into(),
            is_virtual: false,
        }],
        vec![],
    ));
    let resolver = Arc::new(NetAddrResolver::new(
        "127.0.0.1".into(),
        base_srv.port,
        "10.10.12.34".into(),
        String::new(),
        net.clone(),
    ));
    let eng = LoginEngine::new(cfg, store, resolver, Arc::new(Logger::new(None)), Arc::new(NoopNotifier));
    eng.set_tuning(Duration::from_millis(10), Duration::from_millis(10), override_srv.port);

    // 1. On Home-5G -> Silent: ZERO probe hits, ZERO login hits (even with force=true).
    eng.cycle_once(false);
    let st = eng.status();
    assert_eq!(st.state, "silent");
    assert!(st.profile_silent);
    assert_eq!(st.active_profile_id, "home-silent");
    assert_eq!(st.active_profile_name, "家里 Wi-Fi");
    assert_eq!(probe_hits.load(Ordering::SeqCst), 0, "silent mode must issue 0 probes");
    assert_eq!(base_login_hits.load(Ordering::SeqCst), 0, "silent mode must issue 0 base logins");
    assert_eq!(override_login_hits.load(Ordering::SeqCst), 0, "silent mode must issue 0 override logins");

    eng.cycle_once(true);
    assert_eq!(eng.status().state, "silent");
    assert_eq!(probe_hits.load(Ordering::SeqCst), 0, "force in silent mode must not send credentials");
    assert_eq!(base_login_hits.load(Ordering::SeqCst), 0);
    assert_eq!(override_login_hits.load(Ordering::SeqCst), 0);

    // 2. Switch network to Campus-Dorm -> uses override portal & preferred account (index 1: 20230002@unicom).
    net.set(
        vec!["Campus-Dorm"],
        vec!["10.10.12.1"],
        vec![LocalIface {
            name: "WLAN".into(),
            description: "Wi-Fi".into(),
            ipv4: "10.10.12.34".into(),
            mac: "aa:bb:cc:dd:ee:ff".into(),
            is_virtual: false,
        }],
    );
    assert_eq!(eng.network_snapshot().ssids, vec!["Campus-Dorm"]);

    eng.cycle_once(false);
    let st2 = eng.status();
    assert_eq!(st2.state, "online");
    assert!(!st2.profile_silent);
    assert_eq!(st2.active_profile_id, "dorm-campus");
    assert_eq!(st2.active_profile_name, "宿舍校园网");
    assert_eq!(st2.portal, format!("127.0.0.1:{}", override_srv.port));
    assert_eq!(st2.account_full, "20230002@unicom");
    assert_eq!(eng.effective_config().portal_port, override_srv.port);
    assert_eq!(base_login_hits.load(Ordering::SeqCst), 0, "must hit override portal, not base portal");
    assert_eq!(override_login_hits.load(Ordering::SeqCst), 1);
    assert!(last_login_target.lock().unwrap().contains("20230002%40unicom"));

    // 3. Manual switch within the SAME profile must stick across reconnects.
    eng.switch_account_sync(0, Some("20230001"));
    assert_eq!(eng.status().account_full, "20230001");
    online.store(false, Ordering::SeqCst);
    eng.cycle_once(false);
    assert_eq!(eng.status().account_full, "20230001");
    assert!(last_login_target.lock().unwrap().contains("20230001"));

    // 4. Leave to Silent and return to Campus-Dorm -> preferred account applies again.
    net.set(vec!["Home-5G"], vec!["192.168.1.1"], vec![]);
    eng.cycle_once(false);
    assert_eq!(eng.status().state, "silent");
    online.store(false, Ordering::SeqCst);
    net.set(
        vec!["Campus-Dorm"],
        vec!["10.10.12.1"],
        vec![LocalIface {
            name: "WLAN".into(),
            description: "Wi-Fi".into(),
            ipv4: "10.10.12.34".into(),
            mac: "aa:bb:cc:dd:ee:ff".into(),
            is_virtual: false,
        }],
    );
    eng.cycle_once(false);
    assert_eq!(eng.status().state, "online");
    assert_eq!(eng.status().account_full, "20230002@unicom");

    // 5. trigger_profile_reeval smoke: queues background re-eval without panicking.
    eng.trigger_profile_reeval();

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn diag_bundle_redacts_profile_secrets_and_uses_effective_portal() {
    let mut cfg = Config::default();
    cfg.portal_host = "10.22.33.44".into();
    cfg.portal_port = 801;
    cfg.profiles_only_matched = true;
    cfg.profiles = vec![NetworkProfile {
        id: "secret-dorm".into(),
        name: "MyHome-SSID-Secret 宿舍".into(),
        enabled: true,
        silent: false,
        matcher: ProfileMatch {
            ssids: vec!["MyHome-SSID-Secret".into()],
            gateways: vec!["10.77.88.1".into()],
            subnets: vec!["10.77.88.0/24".into()],
            adapters: vec!["WLAN".into()],
        },
        preferred_account: "20998877@cmcc".into(),
        overrides: PortalOverrides {
            portal_host: Some("10.88.99.11".into()),
            portal_port: Some(802),
            wlan_ac_ip: Some("10.66.55.44".into()),
            wlan_ac_name: Some("AC-SECRET-09".into()),
            ..Default::default()
        },
    }];

    let net = Arc::new(MockNetInfo::new(
        vec!["MyHome-SSID-Secret"],
        vec!["10.77.88.1"],
        vec![LocalIface {
            name: "WLAN".into(),
            description: "Wi-Fi".into(),
            ipv4: "10.77.88.23".into(),
            mac: "aa:bb:cc:dd:ee:ff".into(),
            is_virtual: false,
        }],
        vec![],
    ));
    let store = Arc::new(AccountStore::new(temp_dir("diag_prof").join("a.txt"), Arc::new(PlaintextProtector), None));
    let eng = LoginEngine::new(
        cfg.clone(),
        store,
        Arc::new(NetAddrResolver::new("10.22.33.44".into(), 801, "".into(), "".into(), net)),
        Arc::new(Logger::new(None)),
        Arc::new(NoopNotifier),
    );
    // Run reload so effective_cfg reflects override portal, then synthesize matching status fields.
    eng.reload(cfg.clone());
    let mut st = eng.status();
    st.active_profile_id = "secret-dorm".into();
    st.active_profile_name = "MyHome-SSID-Secret 宿舍".into();
    st.profile_reason = "已匹配情境「MyHome-SSID-Secret 宿舍」 gw=10.77.88.1".into();

    let logs = vec![
        "matched ssid=MyHome-SSID-Secret gw=10.77.88.1 subnet=10.77.88.0/24".to_string(),
        "override portal=10.88.99.11 ac=10.66.55.44 acname=AC-SECRET-09 pref=20998877@cmcc".to_string(),
    ];
    let bundle = build_bundle(
        "3.1.0",
        "user",
        &cfg,
        &[],
        st,
        DiagResult { probe_results: vec![], portal_ok: false, self_check: vec![], accounts: 0, online: false },
        None,
        &logs,
    );
    assert_eq!(bundle.config.profiles_count, 1);
    assert!(bundle.config.profiles_only_matched);
    assert_eq!(bundle.status.portal, "10.88.*.*:802");

    let json = serde_json::to_string(&bundle).unwrap();
    for forbidden in [
        "MyHome-SSID-Secret",
        "10.77.88.1",
        "10.77.88.0/24",
        "10.88.99.11",
        "10.66.55.44",
        "AC-SECRET-09",
        "20998877@cmcc",
    ] {
        assert!(!json.contains(forbidden), "leaked {forbidden} in {json}");
    }
}


#[test]
fn engine_silent_blocks_switch_logout_diag_and_reload_leaves_silent() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = hits.clone();
    let srv = MockHttp::start(move |_, _, _| {
        hits_bg.fetch_add(1, Ordering::SeqCst);
        http_ok(r#"{"result":1,"msg":"ok"}"#)
    });
    let dir = temp_dir("eng_silent_guard");
    let store = Arc::new(AccountStore::new(dir.join("accounts.txt"), Arc::new(PlaintextProtector), None));
    store
        .save_accounts(&[Account {
            line_no: 1,
            name: "主号".into(),
            id: "20230001".into(),
            carrier: "校园网".into(),
            full: "20230001".into(),
            password: "p1".into(),
            preserved_ciphertext: None,
        }])
        .unwrap();

    let mut cfg = Config::default();
    cfg.portal_host = "127.0.0.1".into();
    cfg.portal_port = srv.port;
    cfg.self_service_url = format!("http://127.0.0.1:{}/selfservice", srv.port);
    cfg.probe_urls = vec![format!("http://127.0.0.1:{}/probe", srv.port)];
    cfg.profiles = vec![NetworkProfile {
        id: "home-silent".into(),
        name: "Home".into(),
        enabled: true,
        silent: true,
        matcher: ProfileMatch { ssids: vec!["Home-5G".into()], ..Default::default() },
        preferred_account: String::new(),
        overrides: PortalOverrides::default(),
    }];
    let net = Arc::new(MockNetInfo::new(vec!["Home-5G"], vec!["192.168.1.1"], vec![], vec![]));
    let resolver = Arc::new(NetAddrResolver::new("127.0.0.1".into(), srv.port, "10.1.2.3".into(), String::new(), net));
    let eng = LoginEngine::new(cfg.clone(), store, resolver, Arc::new(Logger::new(None)), Arc::new(NoopNotifier));
    eng.set_tuning(Duration::from_millis(10), Duration::from_millis(10), srv.port);

    eng.cycle_once(false);
    let st = eng.status();
    assert_eq!(st.state, "silent");
    assert!(st.ip.is_empty());
    assert!(st.portal.is_empty(), "silent status must not expose the base portal: {}", st.portal);
    let eff = eng.effective_config();
    assert!(eff.portal_host.is_empty() && eff.self_service_url.is_empty());
    assert_eq!(eng.config().portal_host, "127.0.0.1", "base config must stay untouched");

    // H1: none of these may touch the network while silent.
    eng.switch_account_sync(0, Some("20230001"));
    let st = eng.status();
    assert_eq!(st.state, "silent");
    assert!(st.last_attempts.iter().any(|a| a.reason.contains("静默")));
    let d = eng.run_diag();
    assert!(!d.portal_ok && !d.online && d.probe_results.is_empty());
    assert!(d.self_check.iter().any(|s| s.contains("静默")));
    eng.logout_and_pause_sync();
    assert_eq!(hits.load(Ordering::SeqCst), 0, "silent mode must send 0 HTTP requests");
    assert!(eng.status().paused);

    // M3-ish: clearing the profiles via reload leaves Silent immediately and restores the portal.
    let mut cleared = cfg.clone();
    cleared.profiles.clear();
    eng.reload(cleared);
    let st = eng.status();
    assert!(!st.profile_silent);
    assert!(st.active_profile_id.is_empty());
    assert_eq!(eng.effective_config().portal_host, "127.0.0.1");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn diag_bundle_redacts_profile_id_name_case_variants_and_preset_hosts() {
    let preset = presets::all()
        .into_iter()
        .find(|p| !p.portal_host.is_empty())
        .expect("a preset with portal_host");
    let mut cfg = Config::default();
    cfg.portal_host = "10.22.33.44".into();
    cfg.profiles = vec![
        NetworkProfile {
            id: "silent-tust-wifi".into(),
            name: "宿舍楼栋乙".into(),
            enabled: true,
            silent: true,
            matcher: ProfileMatch {
                ssids: vec!["TUST-WiFi".into()],
                adapters: vec!["MyOddAdapter".into()],
                ..Default::default()
            },
            preferred_account: String::new(),
            overrides: PortalOverrides::default(),
        },
        NetworkProfile {
            id: "preset-net".into(),
            name: "CustomCampusName".into(),
            enabled: true,
            silent: false,
            matcher: ProfileMatch { gateways: vec!["10.5.5.1".into()], ..Default::default() },
            preferred_account: String::new(),
            overrides: PortalOverrides {
                preset_id: Some(preset.id.clone()),
                self_service_url: Some("http://ss.secret-campus.example/selfservice".into()),
                ..Default::default()
            },
        },
    ];
    let store = Arc::new(AccountStore::new(temp_dir("diag_ci").join("a.txt"), Arc::new(PlaintextProtector), None));
    let eng = LoginEngine::new(
        cfg.clone(),
        store,
        Arc::new(NetAddrResolver::new("".into(), 0, "".into(), "".into(), Arc::new(DefaultNetInfo))),
        Arc::new(Logger::new(None)),
        Arc::new(NoopNotifier),
    );
    let mut st = eng.status();
    st.active_profile_id = "silent-tust-wifi".into();
    st.active_profile_name = "宿舍楼栋乙".into();
    st.profile_reason = "命中 tust-WIFI 情境「宿舍楼栋乙」 customcampusname".into();
    let logs = vec![
        format!("ssid=TUST-WiFi / tust-wifi / TUST-WIFI host={} adapter=myoddadapter", preset.portal_host),
        "已匹配网络情境「宿舍楼栋乙」 id=silent-tust-wifi name=CUSTOMCAMPUSNAME url=http://ss.secret-campus.example/selfservice"
            .to_string(),
    ];
    let bundle = build_bundle(
        "3.0.2",
        "user",
        &cfg,
        &[],
        st,
        DiagResult {
            probe_results: vec![],
            portal_ok: false,
            self_check: vec!["adapter MYODDADAPTER".into()],
            accounts: 0,
            online: false,
        },
        None,
        &logs,
    );
    assert_eq!(bundle.status.active_profile_id, "***");
    assert_eq!(bundle.status.active_profile_name, "***");
    let json = serde_json::to_string(&bundle).unwrap().to_lowercase();
    for forbidden in [
        "tust-wifi",
        "silent-tust-wifi",
        "宿舍楼栋乙",
        "customcampusname",
        "myoddadapter",
        "ss.secret-campus.example",
        preset.portal_host.to_lowercase().as_str(),
        "10.5.5.1",
    ] {
        assert!(!json.contains(forbidden), "leaked {forbidden} in {json}");
    }
}

struct RecordingNotifier {
    events: Mutex<Vec<(String, String, Vec<String>)>>,
}

impl RecordingNotifier {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }

    fn titles(&self) -> Vec<(String, String)> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .map(|(a, t, _)| (a.clone(), t.clone()))
            .collect()
    }
}

impl Notifier for RecordingNotifier {
    fn notify(&self, accent: &str, title: &str, lines: &[String]) {
        self.events
            .lock()
            .unwrap()
            .push((accent.to_string(), title.to_string(), lines.to_vec()));
    }
}

/// Helper: builds a Unix timestamp (seconds) that corresponds to the given local UTC+8 date/time.
fn utc8_ts(days_since_1970: i64, h: i64, m: i64, s: i64) -> i64 {
    days_since_1970 * 86_400 + h * 3600 + m * 60 + s - 8 * 3600
}

#[test]
fn local_date_time_weekday_anchors_and_format_hm() {
    // Default local offset is UTC+8.
    // 1970-01-01 08:00:00 +08:00 -> unix 0, Thursday (4)
    assert_eq!(local_date_time(0), (1970, 1, 1, 4, 8, 0, 0));
    assert_eq!(format_local_hm(0), "08:00");

    // 1970-01-01 00:00:00 +08:00 -> unix -28800, Thursday (4)
    assert_eq!(local_date_time(utc8_ts(0, 0, 0, 0)), (1970, 1, 1, 4, 0, 0, 0));

    // 2024-02-29 12:34:56 +08:00 (leap day, Thursday = 4; days = 19782)
    let leap = utc8_ts(19_782, 12, 34, 56);
    assert_eq!(local_date_time(leap), (2024, 2, 29, 4, 12, 34, 56));
    assert_eq!(format_local_hm(leap), "12:34");

    // 2026-12-29 23:45:07 +08:00 (Tuesday = 2; days = 20816)
    let tue = utc8_ts(20_816, 23, 45, 7);
    assert_eq!(local_date_time(tue), (2026, 12, 29, 2, 23, 45, 7));
    assert_eq!(format_local_hm(tue), "23:45");
}

#[test]
fn quiet_windows_parsing_normalization_and_evaluation() {
    assert_eq!(parse_hhmm("0:05"), Some(5));
    assert_eq!(parse_hhmm("23:30"), Some(23 * 60 + 30));
    assert_eq!(parse_hhmm("24:00"), None);
    assert_eq!(parse_hhmm("12:60"), None);
    assert_eq!(parse_hhmm("12:5"), None);
    assert_eq!(parse_hhmm("abc"), None);

    // Normalization trims, formats HH:MM, drops invalid/equal, sorts/dedups days, caps at 16.
    let mut wins = vec![
        QuietWindow {
            name: "  午休  ".into(),
            enabled: true,
            start: "9:05".into(),
            end: "11:30".into(),
            days: vec![5, 1, 5, 0, 8, 3],
        },
        QuietWindow {
            name: "equal".into(),
            enabled: true,
            start: "10:00".into(),
            end: "10:00".into(),
            days: vec![],
        },
        QuietWindow {
            name: "bad".into(),
            enabled: true,
            start: "99:00".into(),
            end: "06:00".into(),
            days: vec![],
        },
    ];
    for idx in 0..20 {
        wins.push(QuietWindow {
            name: format!("w{idx}"),
            enabled: true,
            start: "23:00".into(),
            end: "06:00".into(),
            days: vec![],
        });
    }
    normalize_quiet_windows(&mut wins);
    assert_eq!(wins.len(), 16);
    assert_eq!(wins[0].name, "午休");
    assert_eq!(wins[0].start, "09:05");
    assert_eq!(wins[0].end, "11:30");
    assert_eq!(wins[0].days, vec![1, 3, 5]);

    // Same-day window: 13:00 - 14:30 on Tuesday (2026-12-29, days=20816, dow=2).
    let same_day = vec![QuietWindow {
        name: "午休".into(),
        enabled: true,
        start: "13:00".into(),
        end: "14:30".into(),
        days: vec![2],
    }];
    assert!(evaluate_quiet_windows(&same_day, utc8_ts(20_816, 12, 59, 59), 5).is_none());
    let active = evaluate_quiet_windows(&same_day, utc8_ts(20_816, 13, 30, 0), 10).unwrap();
    assert_eq!(active.window_name, "午休");
    assert_eq!(active.window_label, "午休 (13:00-14:30)");
    assert_eq!(active.seconds_until_resume, 3600 + 10);
    assert_eq!(active.resume_unix, utc8_ts(20_816, 14, 30, 10));
    // Exact end boundary is NOT active.
    assert!(evaluate_quiet_windows(&same_day, utc8_ts(20_816, 14, 30, 0), 5).is_none());

    // Overnight window: Sun-Thu (days=[1,2,3,4,7]) 23:30 - 06:30.
    let overnight = vec![QuietWindow {
        name: "宿舍断网".into(),
        enabled: true,
        start: "23:30".into(),
        end: "06:30".into(),
        days: vec![1, 2, 3, 4, 7],
    }];
    // Tue 23:45 (dow=2) -> active, resumes Wed 06:30 + 5s.
    let before_mid = evaluate_quiet_windows(&overnight, utc8_ts(20_816, 23, 45, 0), 5).unwrap();
    assert_eq!(before_mid.resume_unix, utc8_ts(20_817, 6, 30, 5));
    // Wed 01:00 (dow=3, prev_dow=2 matches!) -> active, resumes Wed 06:30 + 5s.
    let after_mid = evaluate_quiet_windows(&overnight, utc8_ts(20_817, 1, 0, 0), 5).unwrap();
    assert_eq!(after_mid.resume_unix, utc8_ts(20_817, 6, 30, 5));
    // Sat 01:00 (2027-01-02, days=20820, dow=6, prev_dow=5 Friday NOT in days) -> inactive!
    assert!(evaluate_quiet_windows(&overnight, utc8_ts(20_820, 1, 0, 0), 5).is_none());
    // Mon 01:00 (2026-12-28, days=20815, dow=1, prev_dow=7 Sunday IN days!) -> active!
    let mon_early = evaluate_quiet_windows(&overnight, utc8_ts(20_815, 1, 0, 0), 5).unwrap();
    assert_eq!(mon_early.resume_unix, utc8_ts(20_815, 6, 30, 5));

    // Overlapping windows pick the LATEST resume_unix; disabled/invalid windows ignored; delay clamped to 300.
    let overlap = vec![
        QuietWindow {
            name: "短窗口".into(),
            enabled: true,
            start: "23:00".into(),
            end: "06:00".into(),
            days: vec![],
        },
        QuietWindow {
            name: "长窗口".into(),
            enabled: true,
            start: "23:30".into(),
            end: "07:00".into(),
            days: vec![],
        },
        QuietWindow {
            name: "已禁用".into(),
            enabled: false,
            start: "22:00".into(),
            end: "09:00".into(),
            days: vec![],
        },
    ];
    let best = evaluate_quiet_windows(&overlap, utc8_ts(20_816, 23, 40, 0), 999).unwrap();
    assert_eq!(best.window_name, "长窗口");
    assert_eq!(best.resume_unix, utc8_ts(20_817, 7, 0, 300));

    // Config & ConfigPatch normalization for P1.3 fields.
    let mut cfg = Config::default();
    let patch = ConfigPatch {
        quiet_hours_enabled: Some(true),
        quiet_reconnect_delay_sec: Some(500),
        low_balance_enabled: Some(true),
        low_balance_threshold: Some(f64::NAN),
        low_balance_cooldown_hours: Some(0),
        device_limit_policy: Some("INVALID".into()),
        hook_on_login: Some("  C:\\tmp\\login.cmd  ".into()),
        hook_timeout_sec: Some(999),
        ..Default::default()
    };
    patch.apply(&mut cfg);
    assert!(cfg.quiet_hours_enabled);
    assert_eq!(cfg.quiet_reconnect_delay_sec, 300);
    assert_eq!(cfg.low_balance_threshold, 10.0);
    assert_eq!(cfg.low_balance_cooldown_hours, 1);
    assert_eq!(cfg.device_limit_policy, POLICY_DEVICE_NOTIFY);
    assert_eq!(cfg.hook_on_login, "C:\\tmp\\login.cmd");
    assert_eq!(cfg.hook_timeout_sec, 120);
}

#[test]
fn engine_quiet_hours_suppresses_probes_allows_force_and_wakes_on_resume() {
    use std::sync::atomic::AtomicI64;

    let probe_hits = Arc::new(AtomicUsize::new(0));
    let login_hits = Arc::new(AtomicUsize::new(0));
    let online = Arc::new(AtomicBool::new(false));
    let probe_hits_bg = probe_hits.clone();
    let login_hits_bg = login_hits.clone();
    let online_bg = online.clone();

    let srv = MockHttp::start(move |_, target, _| {
        if target == "/probe" {
            probe_hits_bg.fetch_add(1, Ordering::SeqCst);
            if online_bg.load(Ordering::SeqCst) {
                return "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_string();
            }
            return "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/login\r\nConnection: close\r\n\r\n".to_string();
        }
        if target.starts_with("/eportal/portal/login") {
            login_hits_bg.fetch_add(1, Ordering::SeqCst);
            online_bg.store(true, Ordering::SeqCst);
            return http_ok(r#"{"result":1,"msg":"ok"}"#);
        }
        "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n".to_string()
    });

    let dir = temp_dir("eng_quiet");
    let store = Arc::new(AccountStore::new(dir.join("accounts.txt"), Arc::new(PlaintextProtector), None));
    store
        .save_accounts(&[Account {
            line_no: 1,
            name: "主号".into(),
            id: "20230001".into(),
            carrier: "校园网".into(),
            full: "20230001".into(),
            password: "p1".into(),
            preserved_ciphertext: None,
        }])
        .unwrap();

    let mut cfg = Config::default();
    cfg.portal_host = "127.0.0.1".into();
    cfg.portal_port = srv.port;
    cfg.account_prefix = String::new();
    cfg.wlan_user_ip = "10.0.0.9".into();
    cfg.probe_urls = vec![format!("http://127.0.0.1:{}/probe", srv.port)];
    cfg.interval_seconds = 60;
    cfg.post_login_poll_sec = 1;
    cfg.post_login_wait_sec = 5;
    cfg.quiet_hours_enabled = true;
    cfg.quiet_reconnect_delay_sec = 0;
    cfg.quiet_windows = vec![QuietWindow {
        name: "夜间断网".into(),
        enabled: true,
        start: "23:30".into(),
        end: "06:30".into(),
        days: vec![],
    }];

    let notifier = Arc::new(RecordingNotifier::new());
    let resolver = Arc::new(NetAddrResolver::new(
        "127.0.0.1".into(),
        srv.port,
        "10.0.0.9".into(),
        String::new(),
        Arc::new(DefaultNetInfo),
    ));
    let eng = Arc::new(LoginEngine::new(
        cfg,
        store,
        resolver,
        Arc::new(Logger::new(None)),
        notifier.clone(),
    ));
    eng.set_tuning(Duration::from_millis(10), Duration::from_millis(10), srv.port);

    // Clock inside quiet window: 02:00:00 +08:00
    let fake_now = Arc::new(AtomicI64::new(utc8_ts(20_817, 2, 0, 0)));
    let fake_now_ref = fake_now.clone();
    eng.set_now_provider(Arc::new(move || fake_now_ref.load(Ordering::SeqCst)));

    // 1. Non-forced check enters Quiet with ZERO probes, ZERO logins, ZERO toasts.
    eng.cycle_once(false);
    let st = eng.status();
    assert_eq!(st.state, "quiet");
    assert!(st.quiet_active);
    assert_eq!(st.quiet_resume_unix, Some(utc8_ts(20_817, 6, 30, 0)));
    assert!(st.quiet_reason.contains("夜间断网"));
    assert_eq!(probe_hits.load(Ordering::SeqCst), 0);
    assert_eq!(login_hits.load(Ordering::SeqCst), 0);
    assert!(notifier.titles().is_empty());

    // 2. Forced check bypasses quiet window and logs in.
    eng.cycle_once(true);
    let st_after_force = eng.status();
    assert_eq!(st_after_force.state, "online");
    assert!(!st_after_force.quiet_active);
    assert_eq!(st_after_force.quiet_resume_unix, None);
    assert_eq!(login_hits.load(Ordering::SeqCst), 1);

    // 3. Test run() waking promptly on resume (1s before end, NOT waiting 60s interval).
    online.store(false, Ordering::SeqCst);
    let base_real = Instant::now();
    let start_ts = utc8_ts(20_817, 6, 29, 59); // 1 second before 06:30:00
    eng.set_now_provider(Arc::new(move || {
        start_ts + base_real.elapsed().as_secs() as i64
    }));

    let eng_bg = eng.clone();
    let handle = thread::spawn(move || eng_bg.run());

    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if eng.status().state == "online" && login_hits.load(Ordering::SeqCst) >= 2 {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    eng.stop();
    let _ = handle.join();

    assert_eq!(eng.status().state, "online", "engine must wake promptly when quiet window ends");
    assert!(login_hits.load(Ordering::SeqCst) >= 2);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn device_limit_policies_notify_switch_and_kick_oldest_with_captcha_fallback() {
    // 1. Unit checks for is_device_limit_error.
    assert!(!is_device_limit_error(&PortalResult {
        ok: true,
        msg: "在线数达最大".into(),
        ret_code: "0".into(),
    }));
    for msg in [
        "当前账号在线终端数已达最大限制",
        "同时在线设备数超过最大限制",
        "IP数超限，请下线其他设备",
        "账号已在其他设备登录",
        "Max Online User Limit Exceeded",
        "Too many devices connected",
        "Already logged in on another terminal",
    ] {
        assert!(
            is_device_limit_error(&PortalResult {
                ok: false,
                msg: msg.into(),
                ret_code: "1".into(),
            }),
            "expected device limit match for: {msg}"
        );
    }
    assert!(!is_device_limit_error(&PortalResult {
        ok: false,
        msg: "密码错误".into(),
        ret_code: "1".into(),
    }));

    // 2. Policy: kick_oldest (kicks oldest non-self device, ignores self, retries immediately & succeeds).
    let kicked_sid = Arc::new(Mutex::new(String::new()));
    let kicked_sid_bg = kicked_sid.clone();
    let online = Arc::new(AtomicBool::new(false));
    let online_bg = online.clone();
    let login_calls = Arc::new(AtomicUsize::new(0));
    let login_calls_bg = login_calls.clone();
    let require_captcha = Arc::new(AtomicBool::new(false));
    let require_captcha_bg = require_captcha.clone();

    let srv = MockHttp::start(move |method, target, _| {
        if target == "/probe" {
            if online_bg.load(Ordering::SeqCst) {
                return "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_string();
            }
            return "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/login\r\nConnection: close\r\n\r\n".to_string();
        }
        if target.starts_with("/eportal/portal/login") {
            login_calls_bg.fetch_add(1, Ordering::SeqCst);
            if target.contains("backup") {
                online_bg.store(true, Ordering::SeqCst);
                return http_ok(r#"{"result":1,"msg":"ok"}"#);
            }
            if kicked_sid_bg.lock().unwrap().as_str() == "sid_oldest" {
                online_bg.store(true, Ordering::SeqCst);
                return http_ok(r#"{"result":1,"msg":"ok"}"#);
            }
            return http_ok(r#"{"result":0,"msg":"当前账号在线终端数已达最大限制","ret_code":1}"#);
        }
        if target == "/Self/login/" {
            let div = if require_captcha_bg.load(Ordering::SeqCst) {
                r#"<div id="randomDiv" class="row"></div>"#
            } else {
                r#"<div id="randomDiv" class="hide"></div>"#
            };
            return http_ok(&format!(
                r#"<form action="/Self/login/verify"><input name="checkcode" value="c1">{div}</form>"#
            ));
        }
        if target.starts_with("/Self/login/randomCode") {
            return http_ok("PNG");
        }
        if method == "POST" && target == "/Self/login/verify" {
            return "HTTP/1.1 302 Found\r\nLocation: /Self/dashboard\r\nSet-Cookie: JSESSIONID=k1; Path=/\r\nConnection: close\r\n\r\n".to_string();
        }
        if target == "/Self/dashboard" {
            return http_ok(r#"<script>(function(user){window.user=user||{};})({"userName":"20230001","leftMoney":50.0,"useFlag":1});</script><span class="label label-success">正常</span>"#);
        }
        if target == "/Self/dashboard/getOnlineList" {
            return http_ok(r#"[
                {"sessionId":"sid_self","ip":"10.10.0.5","mac":"aa-bb-cc-dd-ee-ff","useTime":99999,"loginTime":"2026-12-28 01:00:00"},
                {"sessionId":"sid_newer","ip":"10.10.0.88","mac":"11-22-33-44-55-66","useTime":120,"loginTime":"2026-12-29 10:00:00"},
                {"sessionId":"sid_oldest","ip":"10.10.0.99","mac":"66-55-44-33-22-11","useTime":7200,"loginTime":"2026-12-29 08:00:00"}
            ]"#);
        }
        if target.starts_with("/Self/dashboard/tooffline?sessionid=") {
            let sid = target.split("sessionid=").nth(1).unwrap_or("").to_string();
            *kicked_sid_bg.lock().unwrap() = sid;
            return http_ok(r#"{"success":true,"msg":"ok"}"#);
        }
        "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n".to_string()
    });

    let dir = temp_dir("eng_devlim");
    let store = Arc::new(AccountStore::new(dir.join("accounts.txt"), Arc::new(PlaintextProtector), None));
    store
        .save_accounts(&[Account {
            line_no: 1,
            name: "主号".into(),
            id: "20230001".into(),
            carrier: "校园网".into(),
            full: "20230001".into(),
            password: "p1".into(),
            preserved_ciphertext: None,
        }])
        .unwrap();

    let mut cfg = Config::default();
    cfg.portal_host = "127.0.0.1".into();
    cfg.portal_port = srv.port;
    cfg.account_prefix = String::new();
    cfg.wlan_user_ip = "10.10.0.5".into();
    cfg.wlan_user_mac = "aabbccddeeff".into();
    cfg.probe_urls = vec![format!("http://127.0.0.1:{}/probe", srv.port)];
    cfg.self_service_url = format!("http://127.0.0.1:{}/Self", srv.port);
    cfg.device_limit_policy = POLICY_DEVICE_KICK_OLDEST.into();
    cfg.login_retry_count = 1; // Must still retry once immediately after auto-kick!
    cfg.post_login_poll_sec = 1;
    cfg.post_login_wait_sec = 5;

    let notifier = Arc::new(RecordingNotifier::new());
    let resolver = Arc::new(NetAddrResolver::new(
        "127.0.0.1".into(),
        srv.port,
        "10.10.0.5".into(),
        "aabbccddeeff".into(),
        Arc::new(DefaultNetInfo),
    ));
    let eng = LoginEngine::new(cfg.clone(), store.clone(), resolver, Arc::new(Logger::new(None)), notifier.clone());
    eng.set_tuning(Duration::from_millis(10), Duration::from_millis(10), srv.port);
    eng.set_self_service(Arc::new(SelfServiceClient::new(&cfg.self_service_url)));

    eng.cycle_once(false);
    assert_eq!(eng.status().state, "online");
    assert_eq!(kicked_sid.lock().unwrap().as_str(), "sid_oldest");
    assert_eq!(login_calls.load(Ordering::SeqCst), 2);
    assert!(notifier
        .titles()
        .iter()
        .any(|(acc, t)| acc == "blue" && t == "校园网 · 已自动下线最早设备并重登"));

    // 3. Captcha fallback under kick_oldest: must fall back to yellow notify toast without looping.
    online.store(false, Ordering::SeqCst);
    kicked_sid.lock().unwrap().clear();
    require_captcha.store(true, Ordering::SeqCst);
    login_calls.store(0, Ordering::SeqCst);
    // Reset SelfServiceClient so it fetches fresh login page with captcha.
    eng.set_self_service(Arc::new(SelfServiceClient::new(&cfg.self_service_url)));
    eng.cycle_once(true);
    assert_eq!(eng.status().state, "failed");
    assert_eq!(login_calls.load(Ordering::SeqCst), 1);
    assert!(notifier
        .titles()
        .iter()
        .any(|(acc, t)| acc == "yellow" && t == "校园网 · 在线设备已满"));

    // 4. Policy: notify dedups toast across repeated failing cycles.
    let before_yellow = notifier
        .titles()
        .iter()
        .filter(|(_, t)| t == "校园网 · 在线设备已满")
        .count();
    let mut cfg_notify = cfg.clone();
    cfg_notify.device_limit_policy = POLICY_DEVICE_NOTIFY.into();
    cfg_notify.login_retry_count = 3;
    eng.reload(cfg_notify);
    login_calls.store(0, Ordering::SeqCst);
    eng.cycle_once(true);
    assert_eq!(login_calls.load(Ordering::SeqCst), 1, "notify must not waste retries");
    let after_yellow = notifier
        .titles()
        .iter()
        .filter(|(_, t)| t == "校园网 · 在线设备已满")
        .count();
    assert_eq!(after_yellow, before_yellow, "same failing account must dedup device limit toast");

    // 5. Policy: switch_account skips primary immediately and logs in with backup.
    store
        .save_accounts(&[
            Account {
                line_no: 1,
                name: "主号".into(),
                id: "20230001".into(),
                carrier: "校园网".into(),
                full: "20230001".into(),
                password: "p1".into(),
                preserved_ciphertext: None,
            },
            Account {
                line_no: 2,
                name: "备用".into(),
                id: "backup".into(),
                carrier: "校园网".into(),
                full: "backup".into(),
                password: "p2".into(),
                preserved_ciphertext: None,
            },
        ])
        .unwrap();

    // 4b. Primary account device-limit under notify with 2 accounts must NOT also emit generic "主账号登录失败".
    let notify2_notifier = Arc::new(RecordingNotifier::new());
    let mut cfg_notify2 = cfg.clone();
    cfg_notify2.device_limit_policy = POLICY_DEVICE_NOTIFY.into();
    let resolver2 = Arc::new(NetAddrResolver::new(
        "127.0.0.1".into(),
        srv.port,
        "10.10.0.5".into(),
        "aabbccddeeff".into(),
        Arc::new(DefaultNetInfo),
    ));
    let eng_notify2 = LoginEngine::new(
        cfg_notify2,
        store.clone(),
        resolver2,
        Arc::new(Logger::new(None)),
        notify2_notifier.clone(),
    );
    eng_notify2.set_tuning(Duration::from_millis(10), Duration::from_millis(10), srv.port);
    online.store(false, Ordering::SeqCst);
    eng_notify2.cycle_once(true);
    assert_eq!(eng_notify2.status().state, "online");
    assert_eq!(eng_notify2.status().account_full, "backup");
    let n2_titles = notify2_notifier.titles();
    assert!(
        n2_titles
            .iter()
            .any(|(a, t)| a == "yellow" && t == "校园网 · 在线设备已满"),
        "expected device limit toast in {n2_titles:?}"
    );
    assert!(
        !n2_titles
            .iter()
            .any(|(_, t)| t == "校园网 · 主账号登录失败"),
        "must not double-toast primary failure alongside device-limit toast: {n2_titles:?}"
    );

    online.store(false, Ordering::SeqCst);
    let mut cfg_sw = cfg.clone();
    cfg_sw.device_limit_policy = POLICY_DEVICE_SWITCH_ACCOUNT.into();
    cfg_sw.login_retry_count = 3;
    eng.reload(cfg_sw);
    eng.refresh_accounts();
    login_calls.store(0, Ordering::SeqCst);
    eng.cycle_once(true);
    assert_eq!(eng.status().state, "online");
    assert_eq!(eng.status().account_full, "backup");
    assert_eq!(login_calls.load(Ordering::SeqCst), 2, "must try primary once then backup once");

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn low_balance_evaluation_and_post_login_background_check_with_cooldown() {
    use std::sync::atomic::AtomicI64;

    let ss_hits = Arc::new(AtomicUsize::new(0));
    let ss_hits_bg = ss_hits.clone();
    let online = Arc::new(AtomicBool::new(false));
    let online_bg = online.clone();

    let srv = MockHttp::start(move |method, target, _| {
        if target == "/probe" {
            if online_bg.load(Ordering::SeqCst) {
                return "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_string();
            }
            return "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/login\r\nConnection: close\r\n\r\n".to_string();
        }
        if target.starts_with("/eportal/portal/login") {
            online_bg.store(true, Ordering::SeqCst);
            return http_ok(r#"{"result":1,"msg":"ok"}"#);
        }
        if target == "/Self/login/" {
            ss_hits_bg.fetch_add(1, Ordering::SeqCst);
            return http_ok(r#"<form action="/Self/login/verify"><input name="checkcode" value="c1"><div id="randomDiv" class="hide"></div></form>"#);
        }
        if target.starts_with("/Self/login/randomCode") {
            return http_ok("PNG");
        }
        if method == "POST" && target == "/Self/login/verify" {
            return "HTTP/1.1 302 Found\r\nLocation: /Self/dashboard\r\nSet-Cookie: JSESSIONID=b1; Path=/\r\nConnection: close\r\n\r\n".to_string();
        }
        if target == "/Self/dashboard" {
            return http_ok(r#"<script>(function(user){window.user=user||{};})({"userName":"20230001","leftMoney":5.5,"useFlag":1});</script><span class="label label-success">正常</span>"#);
        }
        if target == "/Self/dashboard/getOnlineList" {
            return http_ok("[]");
        }
        "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n".to_string()
    });

    let dir = temp_dir("eng_lowbal");
    let store = Arc::new(AccountStore::new(dir.join("accounts.txt"), Arc::new(PlaintextProtector), None));
    store
        .save_accounts(&[Account {
            line_no: 1,
            name: "主号".into(),
            id: "20230001".into(),
            carrier: "校园网".into(),
            full: "20230001".into(),
            password: "p1".into(),
            preserved_ciphertext: None,
        }])
        .unwrap();

    let mut cfg = Config::default();
    cfg.portal_host = "127.0.0.1".into();
    cfg.portal_port = srv.port;
    cfg.account_prefix = String::new();
    cfg.wlan_user_ip = "10.0.0.5".into();
    cfg.probe_urls = vec![format!("http://127.0.0.1:{}/probe", srv.port)];
    cfg.self_service_url = format!("http://127.0.0.1:{}/Self", srv.port);
    cfg.low_balance_enabled = true;
    cfg.low_balance_threshold = 10.0;
    cfg.low_balance_cooldown_hours = 24;
    cfg.post_login_poll_sec = 1;
    cfg.post_login_wait_sec = 5;

    let notifier = Arc::new(RecordingNotifier::new());
    let cb_events: Arc<Mutex<Vec<Option<LowBalanceAlert>>>> = Arc::new(Mutex::new(Vec::new()));
    let cb_events_bg = cb_events.clone();
    let fake_now = Arc::new(AtomicI64::new(1_750_000_000));
    let fake_now_ref = fake_now.clone();

    let resolver = Arc::new(NetAddrResolver::new(
        "127.0.0.1".into(),
        srv.port,
        "10.0.0.5".into(),
        String::new(),
        Arc::new(DefaultNetInfo),
    ));
    let eng = LoginEngine::new(cfg.clone(), store, resolver, Arc::new(Logger::new(None)), notifier.clone());
    eng.set_tuning(Duration::from_millis(10), Duration::from_millis(10), srv.port);
    eng.set_now_provider(Arc::new(move || fake_now_ref.load(Ordering::SeqCst)));
    eng.set_self_service(Arc::new(SelfServiceClient::new(&cfg.self_service_url)));
    eng.set_low_balance_callback(Arc::new(move |a| {
        cb_events_bg.lock().unwrap().push(a);
    }));

    // 1. Login triggers background low-balance check.
    eng.cycle_once(false);
    assert_eq!(eng.status().state, "online");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && eng.low_balance_alert().is_none() {
        thread::sleep(Duration::from_millis(25));
    }
    let alert = eng.low_balance_alert().expect("background check must populate low balance alert");
    assert!(alert.active);
    assert_eq!(alert.account_name, "主号");
    assert!((alert.left_money - 5.5).abs() < 1e-6);
    assert!((alert.threshold - 10.0).abs() < 1e-6);
    assert_eq!(
        notifier
            .titles()
            .iter()
            .filter(|(a, t)| a == "yellow" && t == "校园网 · 余额偏低提醒")
            .count(),
        1
    );

    // 2. Repeated manual evaluate within cooldown must NOT send duplicate toast.
    let low_info = SelfServiceAccountInfo {
        user_name: "20230001".into(),
        real_name: String::new(),
        left_money: 4.0,
        status_text: "正常".into(),
        is_stopped: false,
        stop_reason: String::new(),
        package_name: String::new(),
        max_devices: 2,
        left_flow_kb: 0,
        use_flow_kb: 0,
        online_devices: vec![],
        login_history: vec![],
        history_devices: vec![],
        history_source: String::new(),
        fetched_at_unix: 1_750_000_100,
    };
    eng.evaluate_self_service_balance("主号", &low_info);
    assert_eq!(
        notifier
            .titles()
            .iter()
            .filter(|(_, t)| t == "校园网 · 余额偏低提醒")
            .count(),
        1
    );

    // 3. Re-login within cooldown must NOT trigger another background self-service fetch.
    let hits_before = ss_hits.load(Ordering::SeqCst);
    online.store(false, Ordering::SeqCst);
    eng.cycle_once(false);
    thread::sleep(Duration::from_millis(120));
    assert_eq!(ss_hits.load(Ordering::SeqCst), hits_before);

    // 3b. Reconcile active LowBalanceAlert when reload() adjusts threshold:
    // Raising/changing threshold while still >= left_money (4.0 <= 8.0) updates alert & fires Some(updated).
    let mut cfg_chg = cfg.clone();
    cfg_chg.low_balance_threshold = 8.0;
    eng.reload(cfg_chg.clone());
    let updated = eng.low_balance_alert().expect("alert must stay active when 4.0 <= 8.0");
    assert!((updated.threshold - 8.0).abs() < 1e-6);
    assert!(cb_events
        .lock()
        .unwrap()
        .last()
        .and_then(|v| v.as_ref())
        .is_some_and(|a| (a.threshold - 8.0).abs() < 1e-6));

    // Lowering threshold below left_money (4.0 > 2.0) clears active alert & fires None.
    cfg_chg.low_balance_threshold = 2.0;
    eng.reload(cfg_chg);
    assert!(eng.low_balance_alert().is_none());
    assert!(cb_events.lock().unwrap().last().is_some_and(|v| v.is_none()));

    // Restore threshold=10.0, re-trigger alert, then verify recharge above threshold clears it.
    eng.reload(cfg.clone());
    eng.evaluate_self_service_balance("主号", &low_info);
    assert!(eng.low_balance_alert().is_some());

    // 4. Recharge above threshold clears the alert and fires callback with None.
    let ok_info = SelfServiceAccountInfo {
        left_money: 35.0,
        ..low_info
    };
    eng.evaluate_self_service_balance("主号", &ok_info);
    assert!(eng.low_balance_alert().is_none());
    assert!(cb_events.lock().unwrap().last().is_some_and(|v| v.is_none()));

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn hooks_run_sync_env_vars_sanitization_timeout_and_service_guard() {
    let dir = temp_dir("hooks_test");

    // 1. Path validation rejects empty, NUL, nonexistent, directory.
    let ctx = HookContext {
        event: HookEvent::Login,
        state: "online".into(),
        account_name: "主号".into(),
        ip: "10.1.2.3".into(),
        portal: "10.0.0.1:801".into(),
        profile_name: "宿舍".into(),
        reason: "登录成功".into(),
        timestamp: "2026-12-29 12:00:00".into(),
    };
    assert!(!run_hook_sync("", &ctx, 5).ok);
    assert!(!run_hook_sync("bad\0path.cmd", &ctx, 5).ok);
    assert!(!run_hook_sync("bad\"quote.cmd", &ctx, 5).ok);
    assert!(!run_hook_sync("bad\nline.cmd", &ctx, 5).ok);
    assert!(!run_hook_sync("bad\rline.cmd", &ctx, 5).ok);
    assert!(!run_hook_sync(&dir.join("missing.cmd").to_string_lossy(), &ctx, 5).ok);
    assert!(!run_hook_sync(&dir.to_string_lossy(), &ctx, 5).ok);

    #[cfg(windows)]
    {
        // Reject '%' in .bat/.cmd paths.
        let pct = dir.join("bad%PATH%.cmd");
        fs::write(&pct, "@echo off\r\necho hi\r\n").unwrap();
        let pct_res = run_hook_sync(&pct.to_string_lossy(), &ctx, 5);
        assert!(!pct_res.ok);
        assert!(pct_res.error.contains('%'));

        // Execute .cmd inside a directory with spaces, parentheses, and '&'.
        let tricky_dir = dir.join("dir (1) & test");
        fs::create_dir_all(&tricky_dir).unwrap();
        let tricky_cmd = tricky_dir.join("hook.cmd");
        fs::write(&tricky_cmd, "@echo off\r\necho TRICKY=%HALCYON_EVENT%:%HALCYON_IP%\r\n").unwrap();
        let tricky_res = run_hook_sync(&tricky_cmd.to_string_lossy(), &ctx, 10);
        assert!(
            tricky_res.ok,
            "tricky .cmd path failed: err={} out={}",
            tricky_res.error,
            tricky_res.output
        );
        assert!(
            tricky_res.output.contains("TRICKY=login:10.1.2.3"),
            "unexpected output: {}",
            tricky_res.output
        );
    }

    // 2. Real script verifying HALCYON_* env vars, absence of password env vars, and output sanitization.
    #[cfg(windows)]
    let (script_path, slow_path, marker_script) = {
        let p = dir.join("check_env.cmd");
        fs::write(
            &p,
            "@echo off\r\necho EV=%HALCYON_EVENT% ST=%HALCYON_STATE% IP=%HALCYON_IP% PT=%HALCYON_PORTAL% AC=%HALCYON_ACCOUNT_NAME%\r\necho PWD=%HALCYON_PASSWORD%\r\necho user_password=TopSecret999\r\n",
        )
        .unwrap();

        let slow = dir.join("slow.cmd");
        fs::write(&slow, "@echo off\r\n:loop\r\ngoto loop\r\n").unwrap();

        let marker = dir.join("marker.txt");
        let ms = dir.join("write_marker.cmd");
        fs::write(
            &ms,
            format!("@echo off\r\necho %HALCYON_EVENT%>>\"{}\"\r\n", marker.display()),
        )
        .unwrap();
        (p, slow, (ms, marker))
    };

    #[cfg(not(windows))]
    let (script_path, slow_path, marker_script) = {
        let p = dir.join("check_env.sh");
        fs::write(
            &p,
            "#!/bin/sh\necho \"EV=$HALCYON_EVENT ST=$HALCYON_STATE IP=$HALCYON_IP PT=$HALCYON_PORTAL AC=$HALCYON_ACCOUNT_NAME\"\necho \"PWD=$HALCYON_PASSWORD\"\necho \"user_password=TopSecret999\"\n",
        )
        .unwrap();

        let slow = dir.join("slow.sh");
        fs::write(&slow, "#!/bin/sh\nsleep 10\n").unwrap();

        let marker = dir.join("marker.txt");
        let ms = dir.join("write_marker.sh");
        fs::write(
            &ms,
            format!("#!/bin/sh\necho \"$HALCYON_EVENT\" >> \"{}\"\n", marker.display()),
        )
        .unwrap();
        (p, slow, (ms, marker))
    };

    let res = run_hook_sync(&script_path.to_string_lossy(), &ctx, 10);
    assert!(res.ok, "hook failed: err={} out={}", res.error, res.output);
    assert_eq!(res.exit_code, Some(0));
    assert!(!res.timed_out);
    assert!(res.output.contains("EV=login"));
    assert!(res.output.contains("ST=online"));
    assert!(res.output.contains("IP=10.1.2.3"));
    assert!(res.output.contains("PT=10.0.0.1:801"));
    assert!(res.output.contains("PWD="));
    assert!(!res.output.contains("TopSecret999"), "output must be sanitized: {}", res.output);
    assert!(res.output.contains("user_password=***"));

    // 3. Timeout kills runaway script promptly.
    let t0 = Instant::now();
    let slow_res = run_hook_sync(&slow_path.to_string_lossy(), &ctx, 1);
    assert!(!slow_res.ok);
    assert!(slow_res.timed_out);
    assert!(t0.elapsed() < Duration::from_secs(6));

    // 4. HookDispatcher blocks execution when allowed == false (service mode).
    let (ms_path, marker_file) = marker_script;
    let disp = HookDispatcher::new(false);
    let log = Arc::new(Logger::new(None));
    disp.dispatch(&ms_path.to_string_lossy(), ctx.clone(), 5, log.clone());
    thread::sleep(Duration::from_millis(150));
    assert!(!marker_file.exists(), "service mode must block hook execution");
    assert!(log.tail(10).iter().any(|l| l.contains("已禁用外部事件脚本")));

    // Re-enabling executes cleanly.
    disp.set_allowed(true);
    disp.dispatch(&ms_path.to_string_lossy(), ctx, 5, log);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !marker_file.exists() {
        thread::sleep(Duration::from_millis(30));
    }
    assert!(marker_file.exists(), "enabled dispatcher must run script");

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn diag_bundle_redacts_hooks_and_quiet_window_names_and_sets_p13_flags() {
    let mut cfg = Config::default();
    cfg.portal_host = "10.22.33.44".into();
    cfg.quiet_hours_enabled = true;
    cfg.quiet_windows = vec![QuietWindow {
        name: "宿舍十一点断网".into(),
        enabled: true,
        start: "23:00".into(),
        end: "06:30".into(),
        days: vec![],
    }];
    cfg.low_balance_enabled = true;
    cfg.device_limit_policy = POLICY_DEVICE_KICK_OLDEST.into();
    cfg.hook_on_login = r"C:\Users\alice\scripts\on_login.ps1".into();
    cfg.hook_on_offline = r"C:\Users\alice\scripts\on_offline.cmd".into();
    cfg.normalize();

    let dir = temp_dir("diag_p13");
    let store = Arc::new(AccountStore::new(dir.join("a.txt"), Arc::new(PlaintextProtector), None));
    let eng = LoginEngine::new(
        cfg.clone(),
        store,
        Arc::new(NetAddrResolver::new("".into(), 0, "".into(), "".into(), Arc::new(DefaultNetInfo))),
        Arc::new(Logger::new(None)),
        Arc::new(NoopNotifier),
    );
    let mut st = eng.status();
    st.quiet_active = true;
    st.quiet_reason = "免打扰时段「宿舍十一点断网 (23:00-06:30)」，将于 06:30 自动恢复".into();

    let logs = vec![
        r"触发事件脚本（event=login）：C:\Users\alice\scripts\on_login.ps1".to_string(),
        r"触发事件脚本（event=offline）：C:\Users\alice\scripts\on_offline.cmd".to_string(),
        "进入免打扰模式：宿舍十一点断网".to_string(),
    ];
    let bundle = build_bundle(
        "3.0.3",
        "user",
        &cfg,
        &[],
        st,
        DiagResult {
            probe_results: vec![],
            portal_ok: false,
            self_check: vec![],
            accounts: 0,
            online: false,
        },
        None,
        &logs,
    );

    assert!(bundle.config.quiet_hours_enabled);
    assert_eq!(bundle.config.quiet_windows_count, 1);
    assert!(bundle.config.low_balance_enabled);
    assert_eq!(bundle.config.device_limit_policy, POLICY_DEVICE_KICK_OLDEST);
    assert!(bundle.config.has_hook_on_login);
    assert!(bundle.config.has_hook_on_offline);

    let json = serde_json::to_string(&bundle).unwrap();
    for forbidden in [
        r"C:\Users\alice\scripts\on_login.ps1",
        r"C:\Users\alice\scripts\on_offline.cmd",
        "alice",
        "宿舍十一点断网",
    ] {
        assert!(!json.contains(forbidden), "leaked {forbidden} in {json}");
    }

    // Historical hook log lines must still be redacted even after hook_on_login/hook_on_offline are cleared.
    let cleared_cfg = Config::default();
    let hist_logs = vec![
        r"2026-12-29 12:00:00 [INFO ] 触发事件脚本（event=login）：C:\Users\bob\old_secret_login.ps1".to_string(),
        r"2026-12-29 12:05:00 [INFO ] 触发事件脚本（event=offline）：/home/charlie/old_offline.sh".to_string(),
    ];
    let hist_bundle = build_bundle(
        "3.0.3",
        "user",
        &cleared_cfg,
        &[],
        eng.status(),
        DiagResult {
            probe_results: vec![],
            portal_ok: false,
            self_check: vec![],
            accounts: 0,
            online: false,
        },
        None,
        &hist_logs,
    );
    let hist_json = serde_json::to_string(&hist_bundle).unwrap();
    for forbidden in ["bob", "old_secret_login.ps1", "charlie", "old_offline.sh"] {
        assert!(!hist_json.contains(forbidden), "leaked historical hook path {forbidden} in {hist_json}");
    }
    assert!(hist_json.contains("触发事件脚本（event=login）：***"));
    assert!(hist_json.contains("触发事件脚本（event=offline）：***"));

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn engine_hooks_are_edge_triggered_and_respect_hooks_allowed() {
    let online = Arc::new(AtomicBool::new(false));
    let online_bg = online.clone();
    let srv = MockHttp::start(move |_, target, _| {
        if target == "/probe" {
            if online_bg.load(Ordering::SeqCst) {
                return "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n".to_string();
            }
            return "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/login\r\nConnection: close\r\n\r\n".to_string();
        }
        if target.starts_with("/eportal/portal/login") {
            online_bg.store(true, Ordering::SeqCst);
            return http_ok(r#"{"result":1,"msg":"ok"}"#);
        }
        if target.starts_with("/eportal/portal/logout") || target.starts_with("/drcom/logout") {
            online_bg.store(false, Ordering::SeqCst);
            return http_ok(r#"{"result":1,"msg":"ok"}"#);
        }
        "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n".to_string()
    });

    let dir = temp_dir("eng_hooks_edge");
    let log_file = dir.join("events.txt");
    #[cfg(windows)]
    let hook_script = {
        let p = dir.join("record.cmd");
        fs::write(
            &p,
            format!(
                "@echo off\r\necho %HALCYON_EVENT%:%HALCYON_STATE%>>\"{}\"\r\n",
                log_file.display()
            ),
        )
        .unwrap();
        p
    };
    #[cfg(not(windows))]
    let hook_script = {
        let p = dir.join("record.sh");
        fs::write(
            &p,
            format!(
                "#!/bin/sh\necho \"$HALCYON_EVENT:$HALCYON_STATE\" >> \"{}\"\n",
                log_file.display()
            ),
        )
        .unwrap();
        p
    };

    let store = Arc::new(AccountStore::new(dir.join("accounts.txt"), Arc::new(PlaintextProtector), None));
    store
        .save_accounts(&[Account {
            line_no: 1,
            name: "主号".into(),
            id: "20230001".into(),
            carrier: "校园网".into(),
            full: "20230001".into(),
            password: "p1".into(),
            preserved_ciphertext: None,
        }])
        .unwrap();

    let mut cfg = Config::default();
    cfg.portal_host = "127.0.0.1".into();
    cfg.portal_port = srv.port;
    cfg.account_prefix = String::new();
    cfg.wlan_user_ip = "10.0.0.5".into();
    cfg.probe_urls = vec![format!("http://127.0.0.1:{}/probe", srv.port)];
    cfg.post_login_poll_sec = 1;
    cfg.post_login_wait_sec = 5;
    cfg.hook_on_login = hook_script.to_string_lossy().into_owned();
    cfg.hook_on_offline = hook_script.to_string_lossy().into_owned();
    cfg.hook_timeout_sec = 5;

    let resolver = Arc::new(NetAddrResolver::new(
        "127.0.0.1".into(),
        srv.port,
        "10.0.0.5".into(),
        String::new(),
        Arc::new(DefaultNetInfo),
    ));
    let eng = LoginEngine::new(
        cfg,
        store,
        resolver,
        Arc::new(Logger::new(None)),
        Arc::new(NoopNotifier),
    );
    eng.set_tuning(Duration::from_millis(10), Duration::from_millis(10), srv.port);

    // 1. Blocked while hooks_allowed == false (service mode).
    eng.set_hooks_allowed(false);
    eng.cycle_once(false);
    assert_eq!(eng.status().state, "online");
    thread::sleep(Duration::from_millis(150));
    assert!(!log_file.exists(), "hooks_allowed=false must prevent hook execution");

    // 2. Enable hooks, go offline -> fires offline:paused once; repeated logout does not re-fire.
    eng.set_hooks_allowed(true);
    eng.logout_and_pause_sync();
    eng.logout_and_pause_sync();

    // 3. Re-login -> fires login:online once; repeated online cycle does NOT re-fire.
    eng.cycle_once(true);
    assert_eq!(eng.status().state, "online");
    eng.cycle_once(false);
    eng.cycle_once(false);

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(&log_file) {
            let count = text.lines().filter(|l| !l.trim().is_empty()).count();
            if count >= 2 {
                break;
            }
        }
        thread::sleep(Duration::from_millis(30));
    }
    thread::sleep(Duration::from_millis(150));
    let final_lines: Vec<String> = fs::read_to_string(&log_file)
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(final_lines, vec!["offline:paused", "login:online"]);

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn sha256_fips_180_4_vectors_and_streaming() {
    // Empty input
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    // "abc"
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    // 56-byte boundary (triggers extra padding block)
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    // Multi-block streaming chunks + file hash
    let payload: Vec<u8> = (0..10_000).map(|i| (i * 31 % 251) as u8).collect();
    let expected = sha256_hex(&payload);
    let mut h = Sha256::new();
    for chunk in payload.chunks(17) {
        h.update(chunk);
    }
    assert_eq!(h.finalize_hex(), expected);

    let dir = temp_dir("sha256_file");
    let f = dir.join("sample.bin");
    fs::write(&f, &payload).unwrap();
    assert_eq!(sha256_file(&f).unwrap(), expected);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn parse_sha256sums_and_trusted_url_policy() {
    let h1 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let h2 = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
    let sums = format!(
        "\u{feff}# comment\n\
         {h1}  Halcyon-3.1.0-win-x64-setup.exe\n\
         {h2} *./Halcyon-3.1.0-win-x64-portable.zip\n\
         notahash  Halcyon-3.1.0-win-x64-setup.exe\n\
         {h1}  Halcyon/Halcyon.exe\n"
    );
    assert_eq!(
        parse_sha256sums(&sums, "Halcyon-3.1.0-win-x64-setup.exe").as_deref(),
        Some(h1)
    );
    assert_eq!(
        parse_sha256sums(&sums, "Halcyon-3.1.0-win-x64-portable.zip").as_deref(),
        Some(h2.to_ascii_lowercase().as_str())
    );
    assert_eq!(parse_sha256sums(&sums, "Halcyon.exe"), None);
    assert_eq!(parse_sha256sums(&sums, "missing.exe"), None);

    // Trusted URL allowlist
    assert!(is_trusted_release_url(
        "https://github.com/likeisall/Halcyon/releases/download/v3.1.0/Halcyon-3.1.0-win-x64-setup.exe"
    ));
    assert!(is_trusted_release_url(
        "https://api.github.com/repos/likeisall/Halcyon/releases/latest"
    ));
    assert!(is_trusted_download_url(
        "https://objects.githubusercontent.com/github-production-release-asset-123/file"
    ));
    assert!(is_trusted_download_url(
        "https://release-assets.githubusercontent.com/abc/file"
    ));

    // Rejected URLs (HTTP downgrade, foreign repo, spoofed host, userinfo)
    assert!(!is_trusted_release_url(
        "http://github.com/likeisall/Halcyon/releases/download/v3.1.0/a.exe"
    ));
    assert!(!is_trusted_release_url(
        "https://github.com/attacker/Halcyon/releases/download/v3.1.0/a.exe"
    ));
    assert!(!is_trusted_download_url(
        "https://objects.githubusercontent.com.evil.example/file"
    ));
    assert!(!is_trusted_download_url(
        "https://user:pass@github.com/likeisall/Halcyon/releases/download/v3.1.0/a.exe"
    ));
    assert!(!is_trusted_download_url("https://evil.example/payload.exe"));
    assert!(!is_trusted_release_url(
        "https://github.com:8443/likeisall/Halcyon/releases/download/v3.1.0/a.exe"
    ));
    assert!(!is_trusted_download_url(
        "https://objects.githubusercontent.com:8443/abc/file"
    ));
    // SemVer 2.0 numeric prerelease ordering
    assert!(is_newer("3.1.0-beta.2", "3.1.0-beta.10"));
    assert!(!is_newer("3.1.0-beta.10", "3.1.0-beta.2"));
}

#[test]
fn update_check_and_verified_download_end_to_end() {
    let installer_bytes = b"MZ-FAKE-HALCYON-SETUP-PAYLOAD-3.1.0-TEST".to_vec();
    let installer_sha = sha256_hex(&installer_bytes);
    let tampered_bytes = b"MZ-TAMPERED-INSTALLER-BYTES".to_vec();
    let oversized_bytes = vec![0x5Au8; 4096];
    let oversized_sha = sha256_hex(&oversized_bytes);

    let sums_ok = format!(
        "{installer_sha}  Halcyon-3.1.0-win-x64-setup.exe\n\
         {oversized_sha}  Halcyon-3.1.0-big.exe\n"
    );
    let sums_missing = format!("{installer_sha}  other-file.zip\n");

    let ib = installer_bytes.clone();
    let tb = tampered_bytes.clone();
    let ob = oversized_bytes.clone();
    let s_ok = sums_ok.clone();
    let s_miss = sums_missing.clone();

    let port_slot = Arc::new(std::sync::atomic::AtomicU16::new(0));
    let port_in = port_slot.clone();
    let srv = MockHttp::start(move |_method, path, _body| {
        match path {
            "/latest" => {
                // Uses loopback URLs so check_url accepts local assets, plus an evil asset that must be ignored.
                let host = format!("127.0.0.1:{}", port_in.load(Ordering::SeqCst));
                let body = format!(
                    r#"{{
                        "tag_name": "v3.1.0",
                        "html_url": "https://github.com/likeisall/Halcyon/releases/tag/v3.1.0",
                        "published_at": "2026-12-29T12:00:00Z",
                        "body": "Release 3.1.0 notes",
                        "assets": [
                            {{"name":"SHA256SUMS.txt","size":128,"browser_download_url":"http://{host}/sums"}},
                            {{"name":"Halcyon-3.1.0-win-x64-setup.exe","size":{},"browser_download_url":"http://{host}/setup-redir"}},
                            {{"name":"Halcyon-3.1.0-win-x64-portable.zip","size":1024,"browser_download_url":"https://evil.example/fake.zip"}}
                        ]
                    }}"#,
                    ib.len()
                );
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
            }
            "/sums" => format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                s_ok.len(),
                s_ok
            ),
            "/sums-missing" => format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                s_miss.len(),
                s_miss
            ),
            "/setup-redir" => {
                "HTTP/1.1 302 Found\r\nLocation: /setup-real\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            }
            "/setup-evil-redir" => {
                "HTTP/1.1 302 Found\r\nLocation: https://evil.example/bad.exe\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            }
            "/setup-real" => {
                let s = String::from_utf8_lossy(&ib);
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    ib.len(),
                    s
                )
            }
            "/setup-tampered" => {
                let s = String::from_utf8_lossy(&tb);
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    tb.len(),
                    s
                )
            }
            "/setup-big" => {
                let s = String::from_utf8_lossy(&ob);
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    ob.len(),
                    s
                )
            }
            _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_string(),
        }
    });
    port_slot.store(srv.port, Ordering::SeqCst);

    // 1. Production check_url refuses loopback HTTP; check_url_for_test parses assets and strips untrusted ones
    let prod_check = check_url(&format!("http://127.0.0.1:{}/latest", srv.port), "3.0.1", None);
    assert!(!prod_check.ok);
    let res = check_url_for_test(&format!("http://127.0.0.1:{}/latest", srv.port), "3.0.1", None);
    assert!(res.ok, "check_url error: {}", res.error);
    assert!(res.has_update);
    assert_eq!(res.latest_version, "3.1.0");
    assert!(res.setup_asset.is_some());
    assert!(res.portable_asset.is_none(), "untrusted external asset URL must be rejected");
    assert!(!res.checksums_url.is_empty());

    // 2. Production API must refuse local HTTP URLs
    let dir = temp_dir("update_dl");
    let setup = res.setup_asset.clone().unwrap();
    let prod_err = download_and_verify_asset(&setup, &res.checksums_url, &dir, None, None)
        .expect_err("production download must refuse non-HTTPS/non-GitHub URLs");
    assert!(prod_err.contains("不受信任"), "unexpected err: {prod_err}");

    // 3. Verified download with 302 redirect succeeds and matches SHA-256
    let dl = download_and_verify_asset_for_test(&setup, &res.checksums_url, &dir, 1024 * 1024)
        .expect("verified download should succeed");
    assert_eq!(dl.sha256, installer_sha);
    assert_eq!(dl.size, installer_bytes.len() as u64);
    assert_eq!(fs::read(&dl.path).unwrap(), installer_bytes);

    // 4. Tampered payload fails SHA-256 and leaves no files behind
    let dir_bad = temp_dir("update_tampered");
    let tampered_asset = UpdateAsset {
        name: "Halcyon-3.1.0-win-x64-setup.exe".into(),
        url: format!("http://127.0.0.1:{}/setup-tampered", srv.port),
        size: tampered_bytes.len() as u64,
    };
    let err = download_and_verify_asset_for_test(
        &tampered_asset,
        &res.checksums_url,
        &dir_bad,
        1024 * 1024,
    )
    .expect_err("tampered bytes must fail SHA256");
    assert!(err.contains("SHA256 校验不匹配"), "unexpected err: {err}");
    assert_eq!(
        fs::read_dir(&dir_bad).unwrap().count(),
        0,
        "temp files must be deleted on checksum mismatch"
    );

    // 5. Missing entry in SHA256SUMS.txt aborts
    let err = download_and_verify_asset_for_test(
        &setup,
        &format!("http://127.0.0.1:{}/sums-missing", srv.port),
        &dir_bad,
        1024 * 1024,
    )
    .expect_err("missing checksum entry must fail");
    assert!(err.contains("未找到"), "unexpected err: {err}");

    // 6. Redirect to untrusted domain is blocked
    let evil_redir_asset = UpdateAsset {
        name: "Halcyon-3.1.0-win-x64-setup.exe".into(),
        url: format!("http://127.0.0.1:{}/setup-evil-redir", srv.port),
        size: 64,
    };
    let err = download_and_verify_asset_for_test(
        &evil_redir_asset,
        &res.checksums_url,
        &dir_bad,
        1024 * 1024,
    )
    .expect_err("redirect to untrusted host must be blocked");
    assert!(err.contains("不受信任"), "unexpected err: {err}");

    // 7. Oversized stream aborts and removes temp file
    let big_asset = UpdateAsset {
        name: "Halcyon-3.1.0-big.exe".into(),
        url: format!("http://127.0.0.1:{}/setup-big", srv.port),
        size: 0, // pretend size unknown in metadata, verify streaming limit
    };
    let err =
        download_and_verify_asset_for_test(&big_asset, &res.checksums_url, &dir_bad, 1024)
            .expect_err("streaming size cap must abort");
    assert!(err.contains("安全上限"), "unexpected err: {err}");
    assert_eq!(
        fs::read_dir(&dir_bad).unwrap().count(),
        0,
        "temp files must be deleted on size overflow"
    );

    let _ = fs::remove_dir_all(dir);
    let _ = fs::remove_dir_all(dir_bad);
}

#[test]
fn selfservice_login_history_parsing_fallback_and_device_aggregation() {
    // 1. Positional 2D array from /dashboard/getLoginHistory (ms epoch, sec epoch, string date, #terminal)
    let raw_2d = r##"[
        [1798540000000, 1798543600000, "192.0.2.10", "00005e005301", 60, 12.5, 0, 0, "WorkLaptop", "#PC", "", 0],
        ["2026-12-28 09:00:00", "2026-12-28 10:30:00", "192.0.2.11", "00:00:5e:00:53:01", 5400, 2048, 0, 0, "", "PC"],
        [1798400000, 1798401800, "192.0.2.20", "00-00-5e-00-53-02", 1800, 512, 0, 0, "MyPhone", "#Mobile"],
        ["2026-12-27 08:00:00", "", "192.0.2.10", "00-00-00-00-00-00", 0, 0, 0, 0, "", ""]
    ]"##;
    let parsed = parse_login_history_payload(raw_2d);
    assert_eq!(parsed.len(), 4);
    assert_eq!(parsed[0].ip, "192.0.2.10");
    assert_eq!(parsed[0].mac, "00-00-5E-00-53-01");
    assert_eq!(parsed[0].terminal_type, "PC");
    assert_eq!(parsed[0].duration_seconds, 3600);
    assert_eq!(parsed[0].flow_kb, 12_800);

    // 2. Aggregation merges same MAC across IPs, links MAC-less record with unambiguous IP,
    //    doesn't double-count an active online session with matching login_time, and sorts online first.
    let online = vec![SelfServiceDevice {
        session_id: "s-online-1".into(),
        login_time: parsed[0].login_time.clone(),
        ip: "192.0.2.10".into(),
        mac: "00-00-5E-00-53-01".into(),
        use_time_seconds: 120,
        down_flow_kb: 100,
        up_flow_kb: 20,
        host_name: "WorkLaptop".into(),
        terminal_type: "PC".into(),
    }];
    let agg = aggregate_history_devices(&online, &parsed);
    assert_eq!(agg.len(), 2, "4 records + 1 online should collapse into 2 unique MAC devices");
    assert_eq!(agg[0].mac, "00-00-5E-00-53-01");
    assert!(agg[0].online_now);
    assert_eq!(agg[0].login_count, 3, "active session matching history login_time must not double count");
    assert_eq!(agg[0].last_ip, "192.0.2.10");
    assert_eq!(agg[0].ips.len(), 2);
    assert_eq!(agg[1].mac, "00-00-5E-00-53-02");
    assert!(!agg[1].online_now);
    assert_eq!(agg[1].login_count, 1);

    // 3. End-to-end HTTP fallback: /dashboard/getLoginHistory -> 404 => falls back to /bill/getUserOnlineLog
    let srv = MockHttp::start(|_method, path, _body| {
        if path == "/login/" {
            let b = r#"<form action="/login/verify" method="post"><input name="checkcode" value="cc1"><div id="randomDiv" class="hide"></div></form>"#;
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
        } else if path.starts_with("/login/randomCode") {
            "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
        } else if path == "/login/verify" {
            "HTTP/1.1 302 Found\r\nLocation: /dashboard\r\nSet-Cookie: JSESSIONID=hist-sess; Path=/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
        } else if path == "/dashboard" {
            let b = r#"<script>(function(user){window.user=user||{};})({"userName":"20260001","leftMoney":12.0,"useFlag":1,"userGroup":{"ipMaxCount":2}});</script>"#;
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
        } else if path == "/dashboard/getOnlineList" {
            let b = r#"[{"sessionId":"s1","loginTime":"2026-12-29 10:00:00","ip":"192.0.2.10","mac":"00005e005301","terminalType":"PC"}]"#;
            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
        } else if path == "/dashboard/getLoginHistory" {
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
        } else if path.starts_with("/bill/getUserOnlineLog") {
            let b = r#"{"total":2,"rows":[{"loginTime":"2026-12-29 08:00:00","logoutTime":"2026-12-29 09:00:00","userIp":"192.0.2.33","userMac":"00005e005303","time":60,"internetDownFlow":10.5,"terminalType":"iPhone"}]}"#;
            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len())
        } else {
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
        }
    });

    let client = SelfServiceClient::new(&format!("http://127.0.0.1:{}", srv.port));
    let mut res = client.fetch_account_info("20260001", "demo-pass-1", None);
    assert!(res.ok, "fetch error: {}", res.error_message);
    let info = res.info.as_mut().unwrap();
    client.populate_history(info);
    assert_eq!(info.history_source, "bill");
    assert_eq!(info.login_history.len(), 1);
    assert_eq!(info.history_devices.len(), 2);
    assert!(info.history_devices[0].online_now);
    assert_eq!(info.history_devices[1].mac, "00-00-5E-00-53-03");
    assert_eq!(info.history_devices[1].terminal_type, "iPhone");
    assert_eq!(info.login_history[0].duration_seconds, 3600);

    // Sanity check empty history keeps online devices in online_only mode
    let only_online = aggregate_history_devices(&info.online_devices, &[] as &[SelfServiceLoginRecord]);
    assert_eq!(only_online.len(), 1);
    assert!(only_online[0].online_now);
}

#[test]
fn custom_portal_rule_validation_and_security_guards() {
    use halcyon_core::portal::custom::{CustomPortalRule, CustomRequestRule};

    let mut rule = CustomPortalRule {
        version: 1,
        login: CustomRequestRule {
            method: "post_json".into(),
            path: "/portal/login".into(),
            params: BTreeMap::from([
                ("u".into(), "{{account}}".into()),
                ("p".into(), "{{password_b64}}".into()),
            ]),
            success_json: BTreeMap::from([("code".into(), "0".into())]),
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(rule.validate().is_ok());

    // SSRF / external URL rejected
    rule.login.path = "https://evil.example/steal".into();
    assert!(rule.validate().is_err());

    // Protocol-relative URL rejected
    rule.login.path = "//evil.example/steal".into();
    assert!(rule.validate().is_err());

    // Path traversal rejected
    rule.login.path = "/portal/../admin".into();
    assert!(rule.validate().is_err());

    // Forbidden header rejected
    rule.login.path = "/portal/login".into();
    rule.login.headers.insert("Host".into(), "evil.example".into());
    assert!(rule.validate().is_err());

    // CRLF header value rejected
    rule.login.headers.clear();
    rule.login.headers.insert("X-Test".into(), "a\r\nEvil: 1".into());
    assert!(rule.validate().is_err());

    // Invalid regex rejected
    rule.login.headers.clear();
    rule.login.success_regex = "([unclosed".into();
    assert!(rule.validate().is_err());

    // Missing success matcher rejected
    rule.login.success_regex.clear();
    rule.login.success_json.clear();
    assert!(rule.validate().is_err());
}

#[test]
fn custom_portal_rule_json_template_escaping_and_secret_scrubbing() {
    use halcyon_core::config::PROTO_CUSTOM;
    use halcyon_core::portal::custom::{CustomPortalRule, CustomRequestRule};

    let captured_body = Arc::new(Mutex::new(String::new()));
    let cap_clone = captured_body.clone();
    let srv = MockHttp::start(move |_method, _path, body| {
        *cap_clone.lock().unwrap() = body.to_string();
        http_ok(r#"{"ok":true,"msg":"放行成功"}"#)
    });

    let rule = CustomPortalRule {
        version: 1,
        login: CustomRequestRule {
            method: "post_json".into(),
            path: "/api/auth".into(),
            body_template: r#"{"user":"{{account}}","pass":"{{password}}"}"#.into(),
            success_json: BTreeMap::from([("ok".into(), "true".into())]),
            msg_json_path: "msg".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    let mut cfg = Config {
        protocol: PROTO_CUSTOM.into(),
        portal_host: "127.0.0.1".into(),
        portal_port: srv.port,
        custom_rule: Some(rule),
        ..Default::default()
    };
    cfg.normalize();

    let adapter = create_adapter(&cfg, Some(halcyon_core::portal::default_portal_agent(false)), srv.port);
    let special_pwd = "p\"a\\s\ns";
    let res = adapter
        .login(&LoginRequest {
            account_full: "20260001",
            password: special_pwd,
            ip: "192.0.2.11",
            mac: "00005e005301",
        })
        .unwrap();
    assert!(res.ok);
    assert_eq!(res.msg, "放行成功");

    // Verify JSON remained valid and properly escaped special quotes/backslashes/newlines
    let sent = captured_body.lock().unwrap().clone();
    let parsed: serde_json::Value = serde_json::from_str(&sent).expect("valid escaped JSON");
    assert_eq!(parsed["user"], "20260001");
    assert_eq!(parsed["pass"], special_pwd);

    // Unreachable portal must scrub secret password from returned error
    let bad_cfg = Config {
        protocol: PROTO_CUSTOM.into(),
        portal_host: "127.0.0.1".into(),
        portal_port: 1,
        custom_rule: cfg.custom_rule.clone(),
        ..Default::default()
    };
    let bad_adapter = create_adapter(&bad_cfg, Some(halcyon_core::portal::default_portal_agent(false)), 1);
    let err = bad_adapter
        .login(&LoginRequest {
            account_full: "20260001",
            password: "UltraSecretPwd987!",
            ip: "192.0.2.11",
            mac: "00005e005301",
        })
        .unwrap_err();
    assert!(!err.contains("UltraSecretPwd987!"));
}

#[test]
fn external_presets_registry_hot_merge_override_import_remove_and_export() {
    use halcyon_core::config::PROTO_CUSTOM;
    use halcyon_core::presets::{
        export_config_as_preset, import_presets_json, remove_external_preset,
        validate_presets_json, PresetRegistry, ORIGIN_BUILTIN, ORIGIN_EXTERNAL, ORIGIN_OVERRIDE,
    };

    let dir = temp_dir("ext_presets");
    // 1. Write one valid custom preset, one builtin override, and one malformed JSON file.
    fs::write(
        dir.join("01-custom.json"),
        r#"{
          "id": "demo-custom-u",
          "name": "示例自定义大学",
          "campus": "北校区",
          "vendor": "Custom",
          "protocol": "custom",
          "portal_scheme": "http",
          "portal_host": "192.0.2.88",
          "portal_port": 80,
          "custom_rule": {
            "version": 1,
            "login": {
              "method": "post",
              "path": "/login",
              "params": { "u": "{{account}}", "p": "{{password}}" },
              "success_contains": ["OK"]
            }
          }
        }"#,
    )
    .unwrap();
    fs::write(
        dir.join("02-override.json"),
        r#"{"presets":[{
          "id": "tust",
          "name": "天津科技大学（本地覆盖）",
          "vendor": "Dr.COM",
          "protocol": "eportal",
          "portal_scheme": "http",
          "portal_host": "",
          "portal_port": 801
        }]}"#,
    )
    .unwrap();
    fs::write(dir.join("99-broken.json"), "{ invalid json").unwrap();

    let mut reg = PresetRegistry::with_external_dir(&dir);
    let rep = reg.report();
    assert_eq!(rep.builtin_count, 282);
    assert_eq!(rep.external_count, 2);
    assert_eq!(rep.override_count, 1);
    assert_eq!(rep.total_count, 283);
    assert_eq!(rep.warnings.len(), 1);
    assert!(rep.warnings[0].contains("99-broken.json"));

    let custom = reg.find("demo-custom-u").unwrap();
    assert_eq!(custom.origin, ORIGIN_EXTERNAL);
    assert_eq!(custom.source_file, "01-custom.json");
    assert_eq!(custom.protocol, PROTO_CUSTOM);
    assert!(custom.custom_rule.is_some());

    let tust_ov = reg.find("tust").unwrap();
    assert_eq!(tust_ov.origin, ORIGIN_OVERRIDE);
    assert_eq!(tust_ov.name, "天津科技大学（本地覆盖）");

    // 2. Validate & import another preset via helper
    let import_json = r#"{"id":"demo-srun-u","name":"示例深澜大学","protocol":"srun","portal_scheme":"http","portal_port":80,"ac_id":"2"}"#;
    let vres = validate_presets_json(import_json).unwrap();
    assert!(vres.ok);
    assert_eq!(vres.presets.len(), 1);

    let imp = import_presets_json(&dir, import_json, Some("demo-srun-u.json")).unwrap();
    assert_eq!(imp.imported_ids, vec!["demo-srun-u"]);
    assert_eq!(imp.saved_file, "demo-srun-u.json");
    reg.reload();
    assert!(reg.find("demo-srun-u").is_some());

    // 3. Removing the override restores the builtin preset cleanly
    let (removed, _) = remove_external_preset(&dir, "tust").unwrap();
    assert!(removed);
    reg.reload();
    let tust_restored = reg.find("tust").unwrap();
    assert_eq!(tust_restored.origin, ORIGIN_BUILTIN);
    assert_eq!(tust_restored.name, "天津科技大学");
    assert!(tust_restored.portal_host.is_empty());

    // 4. Clean export never includes user IP/MAC/self_service/hooks and hides host by default
    let mut cfg = Config {
        protocol: "srun".into(),
        portal_scheme: "https".into(),
        portal_host: "198.51.100.77".into(),
        portal_port: 443,
        insecure_tls: true,
        ac_id: "5".into(),
        wlan_user_ip: "192.0.2.99".into(),
        wlan_user_mac: "001122334455".into(),
        self_service_url: "http://198.51.100.77:8080/Self".into(),
        hook_on_login: "C:\\secret\\script.cmd".into(),
        ..Default::default()
    };
    cfg.normalize();
    let exported = export_config_as_preset(&cfg, "my-school", "我的高校", "本部", false).unwrap();
    assert_eq!(exported.id, "my-school");
    assert_eq!(exported.protocol, "srun");
    assert_eq!(exported.ac_id, "5");
    assert!(exported.portal_host.is_empty());
    let exported_str = serde_json::to_string(&exported).unwrap();
    assert!(!exported_str.contains("198.51.100.77"));
    assert!(!exported_str.contains("192.0.2.99"));
    assert!(!exported_str.contains("001122334455"));
    assert!(!exported_str.contains("secret"));

    let exported_with_host = export_config_as_preset(&cfg, "my-school", "我的高校", "", true).unwrap();
    assert_eq!(exported_with_host.portal_host, "198.51.100.77");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn diag_bundle_includes_presets_summary_and_custom_rule_flag_without_leaks() {
    use halcyon_core::config::PROTO_CUSTOM;
    use halcyon_core::portal::custom::{CustomPortalRule, CustomRequestRule};

    let cfg = Config {
        preset_id: "generic-srun".into(),
        protocol: PROTO_CUSTOM.into(),
        portal_host: "198.51.100.42".into(),
        portal_port: 80,
        custom_rule: Some(CustomPortalRule {
            version: 1,
            login: CustomRequestRule {
                method: "post".into(),
                path: "/login".into(),
                success_contains: vec!["ok".into()],
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    let store = Arc::new(AccountStore::new(
        temp_dir("diag_custom").join("a.txt"),
        Arc::new(PlaintextProtector),
        None,
    ));
    let eng = LoginEngine::new(
        cfg.clone(),
        store,
        Arc::new(NetAddrResolver::new("".into(), 0, "".into(), "".into(), Arc::new(DefaultNetInfo))),
        Arc::new(Logger::new(None)),
        Arc::new(NoopNotifier),
    );
    let bundle = build_bundle(
        "3.2.0",
        "user",
        &cfg,
        &[],
        eng.status(),
        DiagResult {
            probe_results: vec![],
            portal_ok: false,
            self_check: vec![],
            accounts: 0,
            online: false,
        },
        None,
        &[],
    );
    assert!(bundle.config.has_custom_rule);
    assert_eq!(bundle.config.preset_origin, "builtin");
    assert_eq!(bundle.presets.builtin_count, 282);
    let dumped = serde_json::to_string(&bundle).unwrap();
    assert!(!dumped.contains("198.51.100.42"));
}

#[test]
fn blind_review_p2_security_and_edge_regressions() {
    use halcyon_core::config::{PROTO_CUSTOM, PROTO_RUIJIE};
    use halcyon_core::portal::custom::{
        render_template, CustomPortalRule, CustomPreLoginStep, CustomRequestRule,
    };
    use halcyon_core::portal::discovery::DiscoveryResult;
    use halcyon_core::portal::ruijie::rsa_encrypted_string_raw;
    use halcyon_core::portal::srun::parse_srun_portal_result;
    use halcyon_core::presets::{import_presets_json, parse_presets_json, PresetRegistry};
    use halcyon_core::util::sanitize_secrets;

    // 1. Ruijie RSA oversized key DoS rejection
    let huge_hex = "a".repeat(2048);
    assert!(rsa_encrypted_string_raw("pw", "10001", &huge_hex).is_err());

    // 2. Ruijie refuses silent plaintext downgrade on pageInfo 500 or missing RSA keys
    let rj_500 = MockHttp::start(|_, target, _| {
        if target.contains("method=pageInfo") {
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
        } else {
            http_ok(r#"{"result":"success"}"#)
        }
    });
    let rj_cfg = Config {
        protocol: PROTO_RUIJIE.into(),
        portal_host: "127.0.0.1".into(),
        portal_port: rj_500.port,
        probe_urls: vec![],
        ..Default::default()
    };
    let rj_adapter = create_adapter(&rj_cfg, Some(halcyon_core::portal::default_portal_agent(false)), rj_500.port);
    let err = rj_adapter
        .login(&LoginRequest {
            account_full: "20260001",
            password: "demo-pass-1",
            ip: "192.0.2.10",
            mac: "00005e005301",
        })
        .unwrap_err();
    assert!(err.contains("拒绝降级明文"), "unexpected err: {err}");

    // 3. Ruijie userIndex persists across newly created adapter instances for the same portal
    let seen_logout_idx = Arc::new(Mutex::new(String::new()));
    let seen_clone = seen_logout_idx.clone();
    let rj_idx_srv = MockHttp::start(move |_, target, body| {
        if target.contains("method=pageInfo") {
            http_ok(r#"{"passwordEncrypt":"false"}"#)
        } else if target.contains("method=login") {
            http_ok(r#"{"result":"success","userIndex":"idx_persist_777"}"#)
        } else if target.contains("method=getOnlineUserInfo") {
            http_ok(r#"{"result":"wait"}"#)
        } else if target.contains("method=logout") {
            *seen_clone.lock().unwrap() = body.to_string();
            http_ok(r#"{"result":"success"}"#)
        } else {
            "HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n".into()
        }
    });
    let rj_idx_cfg = Config {
        protocol: PROTO_RUIJIE.into(),
        portal_host: "127.0.0.1".into(),
        portal_port: rj_idx_srv.port,
        probe_urls: vec![],
        ..Default::default()
    };
    let a1 = create_adapter(&rj_idx_cfg, Some(halcyon_core::portal::default_portal_agent(false)), rj_idx_srv.port);
    assert!(
        a1.login(&LoginRequest {
            account_full: "20260001",
            password: "demo-pass-1",
            ip: "192.0.2.10",
            mac: "00005e005301",
        })
        .unwrap()
        .ok
    );
    drop(a1);
    let a2 = create_adapter(&rj_idx_cfg, Some(halcyon_core::portal::default_portal_agent(false)), rj_idx_srv.port);
    assert!(a2.logout("192.0.2.10", "00005e005301").unwrap().ok);
    assert!(seen_logout_idx.lock().unwrap().contains("userIndex=idx_persist_777"));

    // 4. Srun conflicting res=ok + error=password_error is NOT success; sanitize_secrets scrubs Srun params
    let srun_bad = parse_srun_portal_result(
        r#"j({"res":"ok","error":"password_error","ecode":"E2553","error_msg":""})"#,
        false,
    )
    .unwrap();
    assert!(!srun_bad.ok);
    let scrubbed = sanitize_secrets("GET /cgi-bin/srun_portal?username=20260001&info={SRBX1}abc&chksum=deadbeef");
    assert!(!scrubbed.contains("20260001"));
    assert!(!scrubbed.contains("{SRBX1}abc"));
    assert!(!scrubbed.contains("deadbeef"));

    // 5. Custom rule template OOM cap & post-render path/header injection & pre_login 500 abort
    let big_vars = BTreeMap::from([("t".to_string(), "A".repeat(4096))]);
    let big_tpl = "{{t}}".repeat(32);
    assert!(render_template(&big_tpl, &big_vars, false).is_err());

    let pre500_srv = MockHttp::start(|_, target, _| {
        if target == "/init" {
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
        } else {
            http_ok("OK")
        }
    });
    let mut pre_cfg = Config {
        protocol: PROTO_CUSTOM.into(),
        portal_host: "127.0.0.1".into(),
        portal_port: pre500_srv.port,
        custom_rule: Some(CustomPortalRule {
            version: 1,
            pre_login: Some(CustomPreLoginStep {
                path: "/init".into(),
                ..Default::default()
            }),
            login: CustomRequestRule {
                method: "post".into(),
                path: "/login".into(),
                success_contains: vec!["OK".into()],
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    pre_cfg.normalize();
    let pre_adapter = create_adapter(&pre_cfg, Some(halcyon_core::portal::default_portal_agent(false)), pre500_srv.port);
    assert!(
        pre_adapter
            .login(&LoginRequest {
                account_full: "20260001",
                password: "demo-pass-1",
                ip: "192.0.2.10",
                mac: "00005e005301",
            })
            .is_err()
    );

    // 6. Presets filename collision does not overwrite unrelated preset, reserved DOS name prefixed, >512KB rejected
    assert!(parse_presets_json(&" ".repeat(600 * 1024)).is_err());
    let pdir = temp_dir("presets_collision");
    let p1 = r#"{"id":"school-a","name":"学校A","protocol":"srun","portal_scheme":"http","portal_port":80}"#;
    let p2 = r#"{"id":"school-b","name":"学校B","protocol":"srun","portal_scheme":"http","portal_port":80}"#;
    let r1 = import_presets_json(&pdir, p1, Some("presets.json")).unwrap();
    let r2 = import_presets_json(&pdir, p2, Some("presets.json")).unwrap();
    assert_ne!(r1.saved_file, r2.saved_file);
    let r3 = import_presets_json(
        &pdir,
        r#"{"id":"con","name":"保留名学校","protocol":"srun","portal_scheme":"http","portal_port":80}"#,
        Some("con.json"),
    )
    .unwrap();
    assert_eq!(r3.saved_file, "preset-con.json");
    let reg = PresetRegistry::with_external_dir(&pdir);
    assert!(reg.find("school-a").is_some());
    assert!(reg.find("school-b").is_some());
    assert!(reg.find("con").is_some());
    let _ = fs::remove_dir_all(&pdir);

    // 7. Config::normalize clears stale custom_rule when switching away from custom & keeps post_json for custom
    let mut cfg_norm = Config {
        protocol: PROTO_CUSTOM.into(),
        http_method: "post_json".into(),
        custom_rule: pre_cfg.custom_rule.clone(),
        ..Default::default()
    };
    cfg_norm.normalize();
    assert_eq!(cfg_norm.http_method, "post_json");
    assert!(cfg_norm.custom_rule.is_some());
    cfg_norm.protocol = "srun".into();
    cfg_norm.normalize();
    assert!(cfg_norm.custom_rule.is_none());

    // 8. Diag redacts OS user paths, discovered host/notes, and DNS suffix in self_service_source
    let disc = DiscoveryResult {
        portal_found: true,
        portal_host: "198.51.100.88".into(),
        self_service_found: true,
        self_service_url: "http://198.51.100.89:8080/Self".into(),
        self_service_source: "DNS 后缀 (secret.edu.cn)".into(),
        notes: vec![
            "强制门户探测命中：http://198.51.100.88/portal".into(),
            "已确认自助服务：http://198.51.100.89:8080/Self（来源：DNS 后缀 (secret.edu.cn)）".into(),
        ],
        ..Default::default()
    };
    let logs = vec![
        r"Halcyon 启动（数据目录=C:\Users\AliceRealName\AppData\Local\Halcyon）".to_string(),
        "Linux 路径 /home/bobreal/halcyon".to_string(),
    ];
    let store = Arc::new(AccountStore::new(
        temp_dir("diag_blind").join("a.txt"),
        Arc::new(PlaintextProtector),
        None,
    ));
    let eng = LoginEngine::new(
        Config::default(),
        store,
        Arc::new(NetAddrResolver::new("".into(), 0, "".into(), "".into(), Arc::new(DefaultNetInfo))),
        Arc::new(Logger::new(None)),
        Arc::new(NoopNotifier),
    );
    let b = build_bundle(
        "3.2.0",
        "user",
        &Config::default(),
        &[],
        eng.status(),
        DiagResult {
            probe_results: vec![],
            portal_ok: false,
            self_check: vec![],
            accounts: 0,
            online: false,
        },
        Some(disc),
        &logs,
    );
    let dumped = serde_json::to_string(&b).unwrap();
    for leak in ["198.51.100.88", "198.51.100.89", "secret.edu.cn", "AliceRealName", "bobreal"] {
        assert!(!dumped.contains(leak), "leaked `{leak}` in diag bundle: {dumped}");
    }
}

fn raw_http_exchange(addr: std::net::SocketAddr, request: &str) -> (u16, String, String) {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

fn extract_set_cookie_sid(head: &str) -> Option<String> {
    for line in head.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("set-cookie") {
                if let Some(sid) = halcyon_core::webauth::parse_cookie_value(
                    v,
                    halcyon_core::webauth::SESSION_COOKIE_NAME,
                ) {
                    return Some(sid.to_string());
                }
            }
        }
    }
    None
}

fn open_web_sse(
    addr: std::net::SocketAddr,
    sid: &str,
) -> (std::io::BufReader<std::net::TcpStream>, String) {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpStream;

    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    let req = format!(
        "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: {}={sid}\r\n\r\n",
        addr.port(),
        halcyon_core::webauth::SESSION_COOKIE_NAME
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut reader = BufReader::new(stream);
    let mut header_block = String::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0, "unexpected EOF while reading SSE response headers");
        header_block.push_str(&line);
        if line == "\r\n" || line == "\n" {
            break;
        }
    }
    (reader, header_block)
}

#[test]
fn web_server_auth_csrf_rate_limit_sse_revocation_and_caps() {
    use halcyon_core::ipc::WebServer;
    use halcyon_core::webauth::{
        hash_password_with_iterations, WebAuthManager, SESSION_COOKIE_NAME,
    };
    use std::io::BufRead;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    struct RemoteEchoHandler;
    impl RequestHandler for RemoteEchoHandler {
        fn handle(&self, req: &HttpRequest) -> HttpResponse {
            match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/api/status") => HttpResponse::ok_json(&serde_json::json!({
                    "ok": true,
                    "is_remote_web": req.is_remote_web,
                })),
                ("POST", "/api/echo") => {
                    let v: serde_json::Value = req.body_json().unwrap();
                    HttpResponse::ok_json(&v)
                }
                _ => HttpResponse::err_json(404, "not found"),
            }
        }
    }

    let bus = Arc::new(EventBus::new());
    let bind_lo = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    // 1. Refuses to start without a configured password hash.
    let unconfigured = Arc::new(WebAuthManager::new(String::new(), 24));
    let start_err = WebServer::start(
        bind_lo,
        Arc::new(RemoteEchoHandler),
        bus.clone(),
        unconfigured,
        "3.2.0".into(),
    )
    .err()
    .expect("WebServer must reject empty password hash");
    assert_eq!(start_err.kind(), std::io::ErrorKind::PermissionDenied);

    // 2. Start configured WebServer.
    let initial_hash = hash_password_with_iterations("Admin#2026!", 10_000).unwrap();
    let auth = Arc::new(WebAuthManager::new(initial_hash, 24));
    let srv = WebServer::start(
        bind_lo,
        Arc::new(RemoteEchoHandler),
        bus.clone(),
        auth,
        "3.2.0".into(),
    )
    .unwrap();
    let addr = srv.addr();
    let host = format!("127.0.0.1:{}", addr.port());

    // 3. Unauthenticated gating: `/` -> 302 `/login`, `/login` -> 200 HTML, API/SSE -> 401.
    let (st, head, _) = raw_http_exchange(addr, &format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n"));
    assert_eq!(st, 302);
    assert!(head.contains("Location: /login"));

    let (st, _, body) =
        raw_http_exchange(addr, &format!("GET /login HTTP/1.1\r\nHost: {host}\r\n\r\n"));
    assert_eq!(st, 200);
    assert!(body.contains("/api/auth/login"));

    let (st, _, body) = raw_http_exchange(
        addr,
        &format!("GET /api/auth/status HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert_eq!(st, 200);
    assert!(body.contains("\"authenticated\":false"));

    let (st, _, _) = raw_http_exchange(
        addr,
        &format!("GET /api/status HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert_eq!(st, 401);

    let (st, _, _) = raw_http_exchange(
        addr,
        &format!("GET /api/events HTTP/1.1\r\nHost: {host}\r\n\r\n"),
    );
    assert_eq!(st, 401);

    // 4. CSRF rejection on login (missing header, wrong Origin, null Origin, smuggled Host userinfo/path).
    let login_body = r#"{"password":"Admin#2026!"}"#;
    let (st, _, _) = raw_http_exchange(
        addr,
        &format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n{login_body}",
            login_body.len()
        ),
    );
    assert_eq!(st, 403, "missing X-Requested-With must be rejected");

    for (hdr_host, hdr_origin, desc) in [
        (host.as_str(), "http://evil.example", "mismatched origin"),
        (host.as_str(), "null", "null origin"),
        (&format!("evil.com@{host}"), &format!("http://{host}"), "smuggled Host userinfo"),
        (&format!("{host}/extra"), &format!("http://{host}"), "smuggled Host path"),
        (&format!("{host}?q=1"), &format!("http://{host}"), "smuggled Host query"),
    ] {
        let (st, _, _) = raw_http_exchange(
            addr,
            &format!(
                "POST /api/auth/login HTTP/1.1\r\nHost: {hdr_host}\r\nOrigin: {hdr_origin}\r\nX-Requested-With: halcyon-web\r\nContent-Length: {}\r\n\r\n{login_body}",
                login_body.len()
            ),
        );
        assert_eq!(st, 403, "CSRF must reject {desc}");
    }

    // 5. Valid login sets HttpOnly SameSite=Strict cookie; cookie auth succeeds.
    let (st, head, _) = raw_http_exchange(
        addr,
        &format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nX-Requested-With: halcyon-web\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{login_body}",
            login_body.len()
        ),
    );
    assert_eq!(st, 200);
    assert!(head.contains("HttpOnly; SameSite=Strict; Path=/"));
    let sid1 = extract_set_cookie_sid(&head).expect("session cookie must be set");

    let (st, _, body) = raw_http_exchange(
        addr,
        &format!("GET /api/status HTTP/1.1\r\nHost: {host}\r\nCookie: {SESSION_COOKIE_NAME}={sid1}\r\n\r\n"),
    );
    assert_eq!(st, 200);
    assert!(body.contains("\"is_remote_web\":true"));

    // Authenticated mutating API still enforces CSRF.
    let echo_body = r#"{"msg":"hi"}"#;
    let (st, _, _) = raw_http_exchange(
        addr,
        &format!(
            "POST /api/echo HTTP/1.1\r\nHost: {host}\r\nCookie: {SESSION_COOKIE_NAME}={sid1}\r\nContent-Length: {}\r\n\r\n{echo_body}",
            echo_body.len()
        ),
    );
    assert_eq!(st, 403);
    let (st, _, body) = raw_http_exchange(
        addr,
        &format!(
            "POST /api/echo HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nX-Requested-With: halcyon-web\r\nCookie: {SESSION_COOKIE_NAME}={sid1}\r\nContent-Length: {}\r\n\r\n{echo_body}",
            echo_body.len()
        ),
    );
    assert_eq!(st, 200);
    assert!(body.contains("\"hi\""));

    // 6. Fresh login revokes pre-existing `cookie_sid`.
    let (st, head, _) = raw_http_exchange(
        addr,
        &format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nX-Requested-With: halcyon-web\r\nCookie: {SESSION_COOKIE_NAME}={sid1}\r\nContent-Length: {}\r\n\r\n{login_body}",
            login_body.len()
        ),
    );
    assert_eq!(st, 200);
    let sid2 = extract_set_cookie_sid(&head).expect("new session cookie must be set");
    assert_ne!(sid1, sid2);
    let (st, _, _) = raw_http_exchange(
        addr,
        &format!("GET /api/status HTTP/1.1\r\nHost: {host}\r\nCookie: {SESSION_COOKIE_NAME}={sid1}\r\n\r\n"),
    );
    assert_eq!(st, 401, "pre-existing sid must be revoked on fresh login");
    let (st, _, _) = raw_http_exchange(
        addr,
        &format!("GET /api/status HTTP/1.1\r\nHost: {host}\r\nCookie: {SESSION_COOKIE_NAME}={sid2}\r\n\r\n"),
    );
    assert_eq!(st, 200);

    // 7. SSE live disconnect on logout (and no post-logout events leaked).
    let (mut sse_reader, sse_head) = open_web_sse(addr, &sid2);
    assert!(sse_head.starts_with("HTTP/1.1 200 OK"));
    let mut line = String::new();
    sse_reader.read_line(&mut line).unwrap();
    assert!(line.contains(": connected"));
    line.clear();
    sse_reader.read_line(&mut line).unwrap(); // blank separator

    bus.publish("status", r#"{"phase":"before_logout"}"#.to_string());
    let mut ev_buf = String::new();
    for _ in 0..3 {
        line.clear();
        sse_reader.read_line(&mut line).unwrap();
        ev_buf.push_str(&line);
        if line == "\n" {
            break;
        }
    }
    assert!(ev_buf.contains("before_logout"), "expected SSE event, got: {ev_buf}");

    let (st, _, _) = raw_http_exchange(
        addr,
        &format!(
            "POST /api/auth/logout HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nX-Requested-With: halcyon-web\r\nCookie: {SESSION_COOKIE_NAME}={sid2}\r\nContent-Length: 0\r\n\r\n"
        ),
    );
    assert_eq!(st, 200);
    std::thread::sleep(Duration::from_millis(60));
    bus.publish("status", r#"{"phase":"after_logout"}"#.to_string());

    let mut rest = String::new();
    loop {
        line.clear();
        let n = sse_reader.read_line(&mut line).unwrap();
        if n == 0 {
            break;
        }
        rest.push_str(&line);
    }
    assert!(
        !rest.contains("after_logout"),
        "revoked SSE stream must close without delivering post-logout event: {rest}"
    );

    // 8. SSE live disconnect on password change (`update_password_hash(..., true)`).
    let (st, head, _) = raw_http_exchange(
        addr,
        &format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nX-Requested-With: halcyon-web\r\nContent-Length: {}\r\n\r\n{login_body}",
            login_body.len()
        ),
    );
    assert_eq!(st, 200);
    let sid3 = extract_set_cookie_sid(&head).unwrap();
    let (mut sse_pw_reader, _) = open_web_sse(addr, &sid3);
    line.clear();
    sse_pw_reader.read_line(&mut line).unwrap();
    assert!(line.contains(": connected"));

    let rotated_hash = hash_password_with_iterations("Rotated#2026!", 10_000).unwrap();
    srv.auth().update_password_hash(rotated_hash, true);
    std::thread::sleep(Duration::from_millis(60));
    bus.publish("log", r#"{"phase":"after_passwd"}"#.to_string());

    let mut rest_pw = String::new();
    loop {
        line.clear();
        let n = sse_pw_reader.read_line(&mut line).unwrap();
        if n == 0 {
            break;
        }
        rest_pw.push_str(&line);
    }
    assert!(
        !rest_pw.contains("after_passwd"),
        "SSE stream must close on password change: {rest_pw}"
    );

    // 9. Bounded concurrent SSE cap (8) prevents open tabs from starving HTTP API calls.
    let rotated_login = r#"{"password":"Rotated#2026!"}"#;
    let (st, head, _) = raw_http_exchange(
        addr,
        &format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nX-Requested-With: halcyon-web\r\nContent-Length: {}\r\n\r\n{rotated_login}",
            rotated_login.len()
        ),
    );
    assert_eq!(st, 200);
    let sid4 = extract_set_cookie_sid(&head).unwrap();

    let mut open_streams = Vec::new();
    for _ in 0..8 {
        let (mut rdr, h) = open_web_sse(addr, &sid4);
        assert!(h.starts_with("HTTP/1.1 200 OK"));
        let mut l = String::new();
        rdr.read_line(&mut l).unwrap();
        assert!(l.contains(": connected"));
        open_streams.push(rdr);
    }
    // 9th SSE stream is capped with 503.
    let (st, _, _) = raw_http_exchange(
        addr,
        &format!("GET /api/events HTTP/1.1\r\nHost: {host}\r\nCookie: {SESSION_COOKIE_NAME}={sid4}\r\n\r\n"),
    );
    assert_eq!(st, 503, "9th concurrent SSE stream must return 503");

    // Normal HTTP API call still succeeds while all 8 SSE streams are open!
    let (st, _, _) = raw_http_exchange(
        addr,
        &format!("GET /api/status HTTP/1.1\r\nHost: {host}\r\nCookie: {SESSION_COOKIE_NAME}={sid4}\r\n\r\n"),
    );
    assert_eq!(st, 200, "HTTP API must remain responsive while SSE cap is saturated");

    srv.auth().revoke_all_sessions();
    drop(open_streams);

    // 10. Rate limit returns HTTP 429 with Retry-After after 5 failed logins.
    let bad_login = r#"{"password":"WrongPassword!"}"#;
    for _ in 0..4 {
        let (st, _, _) = raw_http_exchange(
            addr,
            &format!(
                "POST /api/auth/login HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nX-Requested-With: halcyon-web\r\nContent-Length: {}\r\n\r\n{bad_login}",
                bad_login.len()
            ),
        );
        assert_eq!(st, 401);
    }
    let (st, head, _) = raw_http_exchange(
        addr,
        &format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\nX-Requested-With: halcyon-web\r\nContent-Length: {}\r\n\r\n{bad_login}",
            bad_login.len()
        ),
    );
    assert_eq!(st, 429);
    assert!(
        head.to_ascii_lowercase().contains("retry-after:"),
        "429 response must include Retry-After header: {head}"
    );

    srv.stop();
}

#[test]
fn web_server_wildcard_bind_stop_wakeup() {
    use halcyon_core::ipc::WebServer;
    use halcyon_core::webauth::{hash_password_with_iterations, WebAuthManager};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};

    struct DummyHandler;
    impl RequestHandler for DummyHandler {
        fn handle(&self, _req: &HttpRequest) -> HttpResponse {
            HttpResponse::ok_json(&serde_json::json!({"ok": true}))
        }
    }

    let hash = hash_password_with_iterations("Wildcard#2026!", 10_000).unwrap();
    let auth = Arc::new(WebAuthManager::new(hash, 24));
    let bus = Arc::new(EventBus::new());
    let srv = WebServer::start(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        Arc::new(DummyHandler),
        bus,
        auth,
        "3.2.0".into(),
    )
    .unwrap();
    let port = srv.addr().port();
    assert!(srv.addr().ip().is_unspecified());

    let lo_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let (st, _, _) = raw_http_exchange(
        lo_addr,
        &format!("GET /api/auth/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert_eq!(st, 200);

    srv.stop();

    // Confirm accept loop exited promptly via 0.0.0.0 -> 127.0.0.1 wake-up.
    let mut closed = false;
    for _ in 0..40 {
        if TcpStream::connect_timeout(&lo_addr, Duration::from_millis(50)).is_err() {
            closed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(closed, "WebServer bound to 0.0.0.0 did not stop promptly");
}

#[test]
fn sanitize_secrets_covers_current_password_and_literal_pbkdf2_mask() {
    use halcyon_core::util::sanitize_secrets;

    let sample = r#"{"current_password":"curSecret1","new_password":"newSecret2","web_password_hash":"pbkdf2-sha256$100000$0011223344556677$aabbccdd"} current_password=curForm1&web_password=webForm2 pbkdf2-sha256$100000$abcd$ef01"#;
    let red = sanitize_secrets(sample);
    for secret in ["curSecret1", "newSecret2", "0011223344556677", "aabbccdd", "curForm1", "webForm2", "abcd", "ef01"] {
        assert!(!red.contains(secret), "leaked `{secret}` in `{red}`");
    }
    assert!(
        red.contains("pbkdf2-sha256$***"),
        "expected literal `pbkdf2-sha256$***` in `{red}`"
    );
}

#[cfg(unix)]
#[test]
fn config_save_and_atomic_write_use_0600_on_unix() {
    use halcyon_core::util::atomic_write;
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("unix_0600");
    let cfg_path = dir.join("config.json");
    let mut cfg = Config::default();
    cfg.web_password_hash = "pbkdf2-sha256$10000$0011223344556677$aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899".into();
    cfg.save(&cfg_path).unwrap();
    let cfg_mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(cfg_mode, 0o600, "config.json must be 0600 on Unix");

    let secret_path = dir.join("secret.txt");
    atomic_write(&secret_path, b"secret", Some(&|_| {})).unwrap();
    let sec_mode = fs::metadata(&secret_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(sec_mode, 0o600, "restricted atomic_write must create temp file with mode 0600");
    let _ = fs::remove_dir_all(dir);
}

