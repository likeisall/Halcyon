#![cfg(windows)]

use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use halcyon_core::engine::EngineStatus;
use halcyon_core::util::format_local_hm;
use tao::event::{Event, StartCause};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use windows_sys::Win32::Foundation::POINT;
use windows_sys::Win32::UI::WindowsAndMessaging::GetCursorPos;

use crate::assets::icons;
use crate::platform::{security, sysmon};

#[derive(Debug, Clone)]
pub enum TrayUpdate {
    Status(Box<EngineStatus>),
    ThemeChanged,
    Quit,
}

#[derive(Clone)]
pub struct TrayCallbacks {
    pub on_toggle_panel: Arc<dyn Fn(i32, i32) + Send + Sync>,
    pub on_open_ui: Arc<dyn Fn() + Send + Sync>,
    pub on_login: Arc<dyn Fn(bool) + Send + Sync>,
    pub on_logout: Arc<dyn Fn() + Send + Sync>,
    pub on_quit: Arc<dyn Fn() + Send + Sync>,
}

/// Runs the event-driven Windows system tray on the current thread (zero polling!).
/// Left-click opens/toggles the Magpie-style Mini floating panel near the tray icon;
/// right-click shows a minimal fallback context menu.
pub fn run_tray(
    initial: EngineStatus,
    rx: Receiver<TrayUpdate>,
    cb: TrayCallbacks,
    on_ready: impl FnOnce(bool) + Send + 'static,
) {
    let event_loop = EventLoopBuilder::<TrayUpdate>::with_user_event().build();
    let proxy: EventLoopProxy<TrayUpdate> = event_loop.create_proxy();

    let proxy_rx = proxy.clone();
    std::thread::Builder::new()
        .name("tray-bridge".into())
        .spawn(move || {
            for msg in rx {
                let is_quit = matches!(msg, TrayUpdate::Quit);
                let _ = proxy_rx.send_event(msg);
                if is_quit {
                    break;
                }
            }
        })
        .ok();

    let proxy_theme = proxy.clone();
    sysmon::start_taskbar_theme_watcher(move || {
        let _ = proxy_theme.send_event(TrayUpdate::ThemeChanged);
    });

    let mut tray_holder: Option<TrayIcon> = None;
    let status_item = MenuItem::new(format_status_label(&initial), false, None);
    let m_login = MenuItem::new(login_menu_label(&initial.state), true, None);
    let m_logout = MenuItem::new("下线并暂停", logout_menu_enabled(&initial), None);
    let m_open = MenuItem::new("打开主窗口", true, None);
    let m_quit = MenuItem::new("退出", true, None);

    let id_login = m_login.id().clone();
    let id_logout = m_logout.id().clone();
    let id_open = m_open.id().clone();
    let id_quit = m_quit.id().clone();

    let menu = Menu::new();
    let _ = menu.append(&status_item);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&m_login);
    let _ = menu.append(&m_logout);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&m_open);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&m_quit);

    let last_state = Arc::new(Mutex::new((initial.state.clone(), security::is_light_taskbar())));
    let last_click = Arc::new(Mutex::new(Instant::now() - Duration::from_secs(5)));
    let mut ready_cb = Some(on_ready);

    // Note: tray_icon / muda deliver clicks via global channels; wake the event loop cleanly
    // when a click arrives so `ControlFlow::Wait` stays completely asleep at idle!
    let proxy_wake1 = proxy.clone();
    let cb_menu = cb.clone();
    let last_state_menu = last_state.clone();
    let id_l = id_login.clone();
    let id_o = id_logout.clone();
    let id_u = id_open.clone();
    let id_q = id_quit.clone();
    MenuEvent::set_event_handler(Some(move |ev: MenuEvent| {
        if ev.id == id_l {
            let force = should_force_manual_login(&last_state_menu.lock().unwrap().0);
            (cb_menu.on_login)(force);
        } else if ev.id == id_o {
            if last_state_menu.lock().unwrap().0 != "following" {
                (cb_menu.on_logout)();
            }
        } else if ev.id == id_u {
            (cb_menu.on_open_ui)();
        } else if ev.id == id_q {
            (cb_menu.on_quit)();
            let _ = proxy_wake1.send_event(TrayUpdate::Quit);
        }
    }));

    let cb_tray = cb.clone();
    let click_gate = last_click.clone();
    TrayIconEvent::set_event_handler(Some(move |ev: TrayIconEvent| {
        if let TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            position,
            rect,
            ..
        } = ev
        {
            let mut prev = click_gate.lock().unwrap();
            if prev.elapsed() < Duration::from_millis(220) {
                return;
            }
            *prev = Instant::now();
            drop(prev);

            let (ax, ay) = if rect.size.width > 0 && rect.size.height > 0 {
                (
                    rect.position.x as i32 + (rect.size.width as i32) / 2,
                    rect.position.y as i32,
                )
            } else if position.x != 0.0 || position.y != 0.0 {
                (position.x as i32, position.y as i32)
            } else {
                cursor_pos()
            };
            (cb_tray.on_toggle_panel)(ax, ay);
        }
    }));

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::NewEvents(StartCause::Init) => {
                let light = security::is_light_taskbar();
                let icon = make_icon(&initial.state, light);
                let mut builder = TrayIconBuilder::new()
                    .with_menu(Box::new(menu.clone()))
                    .with_menu_on_left_click(false)
                    .with_tooltip(format_tooltip(&initial));
                if let Some(ic) = icon {
                    builder = builder.with_icon(ic);
                }
                match builder.build() {
                    Ok(t) => {
                        tray_holder = Some(t);
                        if let Some(f) = ready_cb.take() {
                            f(true);
                        }
                    }
                    Err(_) => {
                        if let Some(f) = ready_cb.take() {
                            f(false);
                        }
                    }
                }
            }
            Event::UserEvent(TrayUpdate::Status(st)) => {
                let light = security::is_light_taskbar();
                let icon_changed = {
                    let mut g = last_state.lock().unwrap();
                    let changed = g.0 != st.state || g.1 != light;
                    g.0 = st.state.clone();
                    g.1 = light;
                    changed
                };
                status_item.set_text(format_status_label(&st));
                m_login.set_text(login_menu_label(&st.state));
                m_logout.set_enabled(logout_menu_enabled(&st));
                if let Some(ref t) = tray_holder {
                    let _ = t.set_tooltip(Some(format_tooltip(&st)));
                    if icon_changed {
                        if let Some(ic) = make_icon(&st.state, light) {
                            let _ = t.set_icon(Some(ic));
                        }
                    }
                }
            }
            Event::UserEvent(TrayUpdate::ThemeChanged) => {
                let light = security::is_light_taskbar();
                let st = {
                    let mut g = last_state.lock().unwrap();
                    g.1 = light;
                    g.0.clone()
                };
                if let Some(ref t) = tray_holder {
                    if let Some(ic) = make_icon(&st, light) {
                        let _ = t.set_icon(Some(ic));
                    }
                }
            }
            Event::UserEvent(TrayUpdate::Quit) => {
                tray_holder.take();
                *control_flow = ControlFlow::Exit;
            }
            _ => {}
        }
    });
}

fn should_force_manual_login(state: &str) -> bool {
    state == "quiet"
}

fn login_menu_label(state: &str) -> &'static str {
    match state {
        "following" => "刷新状态",
        "online" => "重新检测",
        _ => "立即登录",
    }
}

fn logout_menu_enabled(st: &EngineStatus) -> bool {
    !st.paused && st.state != "following"
}

fn make_icon(state: &str, light_taskbar: bool) -> Option<Icon> {
    let bytes = icons::tray_ico_for(state, light_taskbar);
    let (rgba, w, h) = icons::ico_to_rgba(bytes, 32)?;
    Icon::from_rgba(rgba, w, h).ok()
}

fn format_status_label(st: &EngineStatus) -> String {
    let prof = st.active_profile_name.trim();
    if st.state == "silent" {
        return if prof.is_empty() {
            format!("状态：{}", st.state_text)
        } else {
            format!("状态：静默（{prof}）")
        };
    }
    if st.state == "quiet" {
        let base = match st.quiet_resume_unix {
            Some(ts) => format!("状态：免打扰（至 {}）", format_local_hm(ts)),
            None => "状态：免打扰（定时断网）".to_string(),
        };
        return if prof.is_empty() {
            base
        } else {
            format!("{base} · {prof}")
        };
    }
    let base = if prof.is_empty() {
        format!("状态：{}", st.state_text)
    } else {
        format!("状态：{} · {prof}", st.state_text)
    };
    if st.cooldown_sec > 0 {
        format!("{base}（{}s）", st.cooldown_sec)
    } else {
        base
    }
}

fn truncate_utf16(s: &str, max_units: usize) -> String {
    let mut out = String::new();
    let mut units = 0usize;
    for ch in s.chars() {
        let need = ch.len_utf16();
        if units + need > max_units {
            break;
        }
        out.push(ch);
        units += need;
    }
    out
}

fn format_tooltip(st: &EngineStatus) -> String {
    let prof = st.active_profile_name.trim();
    let prof_suffix = if prof.is_empty() {
        String::new()
    } else {
        format!(" · {prof}")
    };
    let raw = match st.state.as_str() {
        "online" => {
            if st.ip.is_empty() {
                format!("Halcyon · 在线（{}）{prof_suffix}", st.account_text)
            } else {
                format!("Halcyon · 在线（{}）{}{prof_suffix}", st.account_text, st.ip)
            }
        }
        "reconnecting" => format!("Halcyon · 正在重连（{}）{prof_suffix}", st.account_text),
        "paused" => "Halcyon · 已手动下线".to_string(),
        "silent" => {
            if prof.is_empty() {
                "Halcyon · 静默（非校园网）".to_string()
            } else {
                format!("Halcyon · 静默（{prof}）")
            }
        }
        "quiet" => match st.quiet_resume_unix {
            Some(ts) => format!(
                "Halcyon · 免打扰（预计 {} 复网重连）{prof_suffix}",
                format_local_hm(ts)
            ),
            None => format!("Halcyon · 免打扰（定时断网）{prof_suffix}"),
        },
        "following" => format!("Halcyon · {}", st.state_text),
        "failed" => {
            if st.cooldown_sec > 0 {
                format!("Halcyon · 登录失败（{} 秒后重试）{prof_suffix}", st.cooldown_sec)
            } else {
                format!("Halcyon · 登录失败{prof_suffix}")
            }
        }
        "nocampus" => format!("Halcyon · 不在校园网{prof_suffix}"),
        _ => "Halcyon · 启动中…".to_string(),
    };
    // Windows NOTIFYICONDATAW::szTip holds at most 127 UTF-16 code units (plus NUL).
    truncate_utf16(&raw, 127)
}

fn cursor_pos() -> (i32, i32) {
    let mut pt = POINT { x: 0, y: 0 };
    unsafe { GetCursorPos(&mut pt) };
    (pt.x, pt.y)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_status(state: &str, state_text: &str) -> EngineStatus {
        EngineStatus {
            state: state.into(),
            state_text: state_text.into(),
            account: String::new(),
            account_full: String::new(),
            account_text: "主账号".into(),
            ip: "10.0.1.2".into(),
            portal: "10.0.0.1:801".into(),
            protocol: "eportal".into(),
            interval: 60,
            cooldown_sec: 0,
            last_check_unix: None,
            last_attempts: Vec::new(),
            accounts: 1,
            paused: false,
            active_profile_id: String::new(),
            active_profile_name: String::new(),
            profile_silent: state == "silent",
            profile_reason: String::new(),
            quiet_active: state == "quiet",
            quiet_resume_unix: None,
            quiet_reason: String::new(),
            follow_master: state == "following",
            follow_master_url: String::new(),
            follow_master_state: String::new(),
            follow_master_text: String::new(),
            follow_master_host: String::new(),
            follow_local_online: None,
        }
    }

    #[test]
    fn tray_icon_silent_uses_idle_icon() {
        assert_eq!(
            icons::tray_ico_for("silent", false),
            icons::tray_ico_for("nocampus", false)
        );
        assert_eq!(
            icons::tray_ico_for("silent", true),
            icons::tray_ico_for("paused", true)
        );
    }

    #[test]
    fn tray_icon_quiet_uses_idle_icon() {
        assert_eq!(
            icons::tray_ico_for("quiet", false),
            icons::tray_ico_for("nocampus", false)
        );
        assert_eq!(
            icons::tray_ico_for("quiet", true),
            icons::tray_ico_for("paused", true)
        );
        assert!(should_force_manual_login("quiet"));
        assert!(!should_force_manual_login("online"));
        assert!(!should_force_manual_login("silent"));
    }

    #[test]
    fn tray_label_and_tooltip_handle_quiet() {
        let mut st = sample_status("quiet", "免打扰（定时断网）");
        assert_eq!(format_status_label(&st), "状态：免打扰（定时断网）");
        assert_eq!(format_tooltip(&st), "Halcyon · 免打扰（定时断网）");

        let ts = 1_700_000_000i64;
        let expected_hm = format_local_hm(ts);
        st.quiet_resume_unix = Some(ts);
        assert_eq!(
            format_status_label(&st),
            format!("状态：免打扰（至 {expected_hm}）")
        );
        assert_eq!(
            format_tooltip(&st),
            format!("Halcyon · 免打扰（预计 {expected_hm} 复网重连）")
        );

        st.active_profile_name = "宿舍区".into();
        assert_eq!(
            format_status_label(&st),
            format!("状态：免打扰（至 {expected_hm}） · 宿舍区")
        );
        assert_eq!(
            format_tooltip(&st),
            format!("Halcyon · 免打扰（预计 {expected_hm} 复网重连） · 宿舍区")
        );
    }

    #[test]
    fn tray_label_and_tooltip_handle_silent_and_profile_name() {
        let mut st = sample_status("silent", "静默（非校园网）");
        assert_eq!(format_status_label(&st), "状态：静默（非校园网）");
        assert_eq!(format_tooltip(&st), "Halcyon · 静默（非校园网）");

        st.active_profile_name = "家里 Wi-Fi".into();
        assert_eq!(format_status_label(&st), "状态：静默（家里 Wi-Fi）");
        assert_eq!(format_tooltip(&st), "Halcyon · 静默（家里 Wi-Fi）");

        let mut on = sample_status("online", "在线");
        on.active_profile_name = "宿舍区".into();
        assert_eq!(format_status_label(&on), "状态：在线 · 宿舍区");
        assert_eq!(format_tooltip(&on), "Halcyon · 在线（主账号）10.0.1.2 · 宿舍区");

        on.active_profile_name = "很长的情境名称".repeat(30);
        let tip = format_tooltip(&on);
        assert!(tip.encode_utf16().count() <= 127);
    }

    #[test]
    fn tray_menu_disables_logout_and_uses_refresh_label_when_following() {
        let following = sample_status("following", "跟随上位机（在线）");
        assert_eq!(login_menu_label(&following.state), "刷新状态");
        assert!(!logout_menu_enabled(&following));

        let online = sample_status("online", "在线");
        assert_eq!(login_menu_label(&online.state), "重新检测");
        assert!(logout_menu_enabled(&online));

        let mut paused = sample_status("paused", "已手动下线");
        paused.paused = true;
        assert_eq!(login_menu_label(&paused.state), "立即登录");
        assert!(!logout_menu_enabled(&paused));
    }
}
