use serde::{Deserialize, Serialize};

use crate::util;

pub const POLICY_DEVICE_NOTIFY: &str = "notify";
pub const POLICY_DEVICE_KICK_OLDEST: &str = "kick_oldest";
pub const POLICY_DEVICE_SWITCH_ACCOUNT: &str = "switch_account";

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietWindow {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Start time in `"HH:MM"` (24-hour local time).
    pub start: String,
    /// End time in `"HH:MM"` (24-hour local time). `start > end` means overnight.
    pub end: String,
    /// Days of week (`1` = Monday ..= `7` = Sunday). Empty means every day.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub days: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietActive {
    pub window_name: String,
    pub window_label: String,
    pub resume_unix: i64,
    pub seconds_until_resume: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LowBalanceAlert {
    pub active: bool,
    pub account_name: String,
    pub left_money: f64,
    pub threshold: f64,
    pub checked_at_unix: i64,
}

/// Parses `"H:MM"` or `"HH:MM"` into minutes since midnight (`0..1440`).
pub fn parse_hhmm(s: &str) -> Option<u32> {
    let trimmed = s.trim();
    let (h_str, m_str) = trimmed.split_once(':')?;
    if h_str.is_empty()
        || h_str.len() > 2
        || m_str.len() != 2
        || !h_str.bytes().all(|b| b.is_ascii_digit())
        || !m_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let h: u32 = h_str.parse().ok()?;
    let m: u32 = m_str.parse().ok()?;
    if h >= 24 || m >= 60 {
        return None;
    }
    Some(h * 60 + m)
}

fn format_hhmm(mins: u32) -> String {
    format!("{:02}:{:02}", mins / 60, mins % 60)
}

/// Trims names, normalizes `start`/`end` to `"HH:MM"`, filters out invalid or `start == end`
/// entries, sorts/dedups `days` keeping only `1..=7`, and caps length at 16.
pub fn normalize_quiet_windows(windows: &mut Vec<QuietWindow>) {
    let mut normalized = Vec::with_capacity(windows.len().min(16));
    for mut w in windows.drain(..) {
        let (Some(start_m), Some(end_m)) = (parse_hhmm(&w.start), parse_hhmm(&w.end)) else {
            continue;
        };
        if start_m == end_m {
            continue;
        }
        w.name = w.name.trim().to_string();
        w.start = format_hhmm(start_m);
        w.end = format_hhmm(end_m);
        w.days.retain(|d| (1..=7).contains(d));
        w.days.sort_unstable();
        w.days.dedup();
        normalized.push(w);
        if normalized.len() >= 16 {
            break;
        }
    }
    *windows = normalized;
}

/// Evaluates all enabled quiet windows against `now_unix_secs` (using local offset).
/// If multiple windows match simultaneously, returns the one with the latest `resume_unix`.
pub fn evaluate_quiet_windows(
    windows: &[QuietWindow],
    now_unix_secs: i64,
    reconnect_delay_secs: i32,
) -> Option<QuietActive> {
    let delay = reconnect_delay_secs.clamp(0, 300) as i64;
    let (_, _, _, dow, hh, mm, ss) = util::local_date_time(now_unix_secs);
    let now_secs_of_day = (hh as i64) * 3600 + (mm as i64) * 60 + (ss as i64);
    let prev_dow = if dow == 1 { 7 } else { dow - 1 };

    let mut best: Option<QuietActive> = None;

    for w in windows {
        if !w.enabled {
            continue;
        }
        let (Some(start_m), Some(end_m)) = (parse_hhmm(&w.start), parse_hhmm(&w.end)) else {
            continue;
        };
        if start_m == end_m {
            continue;
        }
        let start_s = (start_m as i64) * 60;
        let end_s = (end_m as i64) * 60;

        let day_matches = |d: u8| w.days.is_empty() || w.days.contains(&d);

        let secs_until_end = if start_s < end_s {
            // Same-day window: [start, end)
            if day_matches(dow) && now_secs_of_day >= start_s && now_secs_of_day < end_s {
                Some(end_s - now_secs_of_day)
            } else {
                None
            }
        } else {
            // Overnight window: [start, 24:00) on `dow`, or [00:00, end) when `prev_dow` matched
            if day_matches(dow) && now_secs_of_day >= start_s {
                Some((86_400 - now_secs_of_day) + end_s)
            } else if day_matches(prev_dow) && now_secs_of_day < end_s {
                Some(end_s - now_secs_of_day)
            } else {
                None
            }
        };

        let Some(until_end) = secs_until_end else {
            continue;
        };
        let total_wait = until_end + delay;
        let resume_unix = now_unix_secs.saturating_add(total_wait);
        let seconds_until_resume = total_wait.max(0) as u64;

        let trimmed_name = w.name.trim();
        let time_span = format!("{}-{}", format_hhmm(start_m), format_hhmm(end_m));
        let window_label = if trimmed_name.is_empty() {
            time_span
        } else {
            format!("{trimmed_name} ({time_span})")
        };

        let candidate = QuietActive {
            window_name: trimmed_name.to_string(),
            window_label,
            resume_unix,
            seconds_until_resume,
        };

        if best
            .as_ref()
            .is_none_or(|cur| candidate.resume_unix > cur.resume_unix)
        {
            best = Some(candidate);
        }
    }

    best
}
