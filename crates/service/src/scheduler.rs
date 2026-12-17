//! Background scheduler: quick/full scans according to the schedule and a
//! daily rule-update check. Scans are skipped while paused, on battery (when
//! configured) or while the user is active (when "only when idle" is set).

use std::sync::Arc;
use std::thread;
use std::time::Duration;

use chrono::{Datelike, Duration as ChronoDuration, Local, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Timelike, Weekday};
use trustav_ipc::{ScanKind, ScanSource, ScheduleSettings};
use trustav_platform::sys;

use crate::state::AppState;
use crate::util::now;

pub fn spawn_scheduler(state: Arc<AppState>) {
    let _ = thread::Builder::new()
        .name("trustav-scheduler".into())
        .spawn(move || scheduler_loop(state));
}

fn scheduler_loop(state: Arc<AppState>) {
    // Let the service settle before the first tick.
    thread::sleep(Duration::from_secs(5));
    loop {
        tick(&state);
        thread::sleep(Duration::from_secs(20));
    }
}

fn sync_slot_this_week(now: chrono::DateTime<Local>, weekday: u8, hour: u8, minute: u8) -> i64 {
    let now_naive = now.naive_local();
    let monday = now_naive.date() - ChronoDuration::days(now_naive.weekday().num_days_from_monday() as i64);
    let target = monday + ChronoDuration::days(weekday.saturating_sub(1) as i64);
    let slot = NaiveDateTime::new(target, NaiveTime::from_hms_opt(hour as u32 % 24, minute as u32 % 60, 0).unwrap());
    Local.from_local_datetime(&slot).earliest().map(|d| d.timestamp()).unwrap_or(now.timestamp())
}

/// Most recent weekly slot not later than `now`.
fn last_weekly_slot(now: chrono::DateTime<Local>, weekday: u8, hour: u8, minute: u8) -> i64 {
    let this_week = sync_slot_this_week(now, weekday, hour, minute);
    if this_week > now.timestamp() {
        this_week - 7 * 86400
    } else {
        this_week
    }
}

fn monthly_slot(year: i32, month: u32, day: u32, hour: u8, minute: u8) -> Option<i64> {
    let date = NaiveDate::from_ymd_opt(year, month, day)?;
    let dt = NaiveDateTime::new(date, NaiveTime::from_hms_opt(hour as u32, minute as u32, 0)?);
    Local.from_local_datetime(&dt).earliest().map(|d| d.timestamp())
}

fn this_month_slot(now: chrono::DateTime<Local>, day: u8, hour: u8, minute: u8) -> Option<i64> {
    monthly_slot(now.year(), now.month(), day as u32, hour, minute)
}

fn last_monthly_slot(now: chrono::DateTime<Local>, day: u8, hour: u8, minute: u8) -> Option<i64> {
    let this_month = this_month_slot(now, day, hour, minute)?;
    if this_month <= now.timestamp() {
        return Some(this_month);
    }
    let (y, m) = if now.month() == 1 {
        (now.year() - 1, 12)
    } else {
        (now.year(), now.month() - 1)
    };
    monthly_slot(y, m, day as u32, hour, minute)
}

fn due_quick(now: chrono::DateTime<Local>, s: &ScheduleSettings) -> bool {
    if !s.quick_enabled {
        return false;
    }
    let Some(last) = s.last_quick_at else {
        let this_week = sync_slot_this_week(now, s.quick_weekday, s.quick_hour, s.quick_minute);
        return now.timestamp() >= this_week;
    };
    last < last_weekly_slot(now, s.quick_weekday, s.quick_hour, s.quick_minute)
}

fn due_full(now: chrono::DateTime<Local>, s: &ScheduleSettings) -> bool {
    if !s.full_enabled {
        return false;
    }
    let Some(this_month) = this_month_slot(now, s.full_day, s.full_hour, s.full_minute) else {
        return false;
    };
    match s.last_full_at {
        None => now.timestamp() >= this_month,
        Some(last) => {
            let slot = last_monthly_slot(now, s.full_day, s.full_hour, s.full_minute).unwrap_or(this_month);
            last < slot
        }
    }
}

fn conditions_ok(state: &AppState, schedule: &ScheduleSettings) -> bool {
    if state.is_paused() {
        return false;
    }
    if schedule.only_idle && sys::idle_seconds() < 300 {
        return false;
    }
    if schedule.skip_on_battery && sys::on_battery() {
        return false;
    }
    true
}

pub fn next_quick_run(schedule: &ScheduleSettings, from_ts: i64) -> Option<i64> {
    if !schedule.quick_enabled {
        return None;
    }
    let now = Local.timestamp_opt(from_ts, 0).single()?;
    let slot_this = sync_slot_this_week(now, schedule.quick_weekday, schedule.quick_hour, schedule.quick_minute);
    let last = schedule.last_quick_at.unwrap_or(i64::MIN);
    if last < slot_this && slot_this >= from_ts {
        Some(slot_this)
    } else if last < last_weekly_slot(now, schedule.quick_weekday, schedule.quick_hour, schedule.quick_minute) && slot_this > from_ts {
        Some(slot_this)
    } else {
        let upcoming = if slot_this > from_ts { slot_this } else { slot_this + 7 * 86400 };
        Some(upcoming)
    }
}

pub fn next_full_run(schedule: &ScheduleSettings, from_ts: i64) -> Option<i64> {
    if !schedule.full_enabled {
        return None;
    }
    let now = Local.timestamp_opt(from_ts, 0).single()?;
    let this_month = this_month_slot(now, schedule.full_day, schedule.full_hour, schedule.full_minute)?;
    if this_month > from_ts {
        return Some(this_month);
    }
    let (y, m) = if now.month() == 12 {
        (now.year() + 1, 1)
    } else {
        (now.year(), now.month() + 1)
    };
    monthly_slot(y, m, schedule.full_day as u32, schedule.full_hour, schedule.full_minute)
}

fn tick(state: &Arc<AppState>) {
    // Clear expired temporary pauses.
    let mut pause_expired = false;
    if let Ok(mut s) = state.settings.lock() {
        if let Some(until) = s.paused_until {
            if until <= now() {
                s.paused_until = None;
                pause_expired = true;
            }
        }
    }
    if pause_expired {
        state.persist_settings();
        state.events.add(
            "protection",
            "success",
            "Пауза защиты закончилась",
            "Защита снова активна",
            None,
            None,
        );
    }

    let schedule = state
        .settings
        .lock()
        .map(|s| s.schedule.clone())
        .unwrap_or_default();
    let now_local = Local::now();

    if !state.scan.lock().map(|s| s.is_busy()).unwrap_or(true) && conditions_ok(state, &schedule) {
        if due_quick(now_local, &schedule) {
            if let Err(e) = state.start_scan(ScanKind::Quick, None, ScanSource::Schedule, "") {
                tracing::warn!("scheduled quick scan not started: {e}");
            }
        } else if due_full(now_local, &schedule) {
            if let Err(e) = state.start_scan(ScanKind::Full, None, ScanSource::Schedule, "") {
                tracing::warn!("scheduled full scan not started: {e}");
            }
        }
    }

    // Automatic daily rules check.
    let (auto, last_check) = state
        .settings
        .lock()
        .map(|s| (s.update.auto_check, s.update.last_check_at))
        .unwrap_or((false, None));
    if auto && !state.effective_update_url().is_empty() {
        let due = match last_check {
            None => true,
            Some(ts) => now() - ts >= 24 * 3600,
        };
        if due {
            let _ = state.check_rule_update();
        }
    }
}

#[allow(dead_code)]
fn _weekday(_: Weekday) {}
