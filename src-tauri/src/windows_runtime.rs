//! Windows foreground observation, usage accounting, and fail-closed enforcement.
//!
//! The runtime deliberately keeps raw HWNDs, PIDs, paths, and process identity
//! inside this module. Policy assignment uses only the canonical executable
//! name supplied by the server (for example `notepad.exe`).

use super::{NativeForegroundAppObservation, ServerState};
use std::{ffi::OsString, os::windows::ffi::OsStringExt, path::Path, sync::{Arc, Mutex}, thread, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};
use timelimit_policy::{calendar_coordinates, remaining_time::{get_remaining_time_at, TimeLimitRule, UsedTimeItem}};
use timelimit_store::{CachedCategory, CachedRule, CachedUsage};
use windows::{core::PWSTR, Win32::{Foundation::{CloseHandle, FILETIME, HANDLE, HWND}, System::{Threading::{GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_ACCESS_RIGHTS, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE}}, UI::{Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO}, WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId}}}};

const POLL_INTERVAL: Duration = Duration::from_secs(1);
const IDLE_LIMIT: Duration = Duration::from_secs(5 * 60);
const MAX_POLICY_AGE: Duration = Duration::from_secs(10 * 60);

struct ProcessHandle(HANDLE);

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        unsafe { let _ = CloseHandle(self.0); }
    }
}

#[derive(Clone, Debug)]
struct ForegroundProcess {
    window: HWND,
    pid: u32,
    creation_time: u64,
    app_id: String,
    display_name: String,
}

fn filetime_value(value: FILETIME) -> u64 {
    (u64::from(value.dwHighDateTime) << 32) | u64::from(value.dwLowDateTime)
}

fn process_handle(pid: u32, access: PROCESS_ACCESS_RIGHTS) -> Option<ProcessHandle> {
    unsafe { OpenProcess(access, false, pid).ok().map(ProcessHandle) }
}

fn process_identity(pid: u32) -> Option<(u64, String)> {
    let handle = process_handle(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe { GetProcessTimes(handle.0, &mut created, &mut exited, &mut kernel, &mut user).ok()?; }
    let mut buffer = vec![0u16; 32_768];
    let mut length = u32::try_from(buffer.len()).ok()?;
    unsafe { QueryFullProcessImageNameW(handle.0, PROCESS_NAME_FORMAT(0), PWSTR(buffer.as_mut_ptr()), &mut length).ok()?; }
    let path = OsString::from_wide(&buffer[..length as usize]);
    let name = Path::new(&path).file_name()?.to_str()?.to_ascii_lowercase();
    let valid = name.len() > 4
        && name.ends_with(".exe")
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'));
    valid.then_some((filetime_value(created), name))
}

fn capture_foreground() -> Option<ForegroundProcess> {
    let window = unsafe { GetForegroundWindow() };
    if window.0.is_null() { return None; }
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(window, Some(&mut pid)); }
    if pid == 0 { return None; }
    let (creation_time, app_id) = process_identity(pid)?;
    Some(ForegroundProcess {
        window,
        pid,
        creation_time,
        display_name: app_id.clone(),
        app_id,
    })
}

fn eligible_active_session() -> bool {
    let mut input = LASTINPUTINFO { cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32, dwTime: 0 };
    if !unsafe { GetLastInputInfo(&mut input).as_bool() } { return false; }
    let now = unsafe { windows::Win32::System::SystemInformation::GetTickCount() };
    now.wrapping_sub(input.dwTime) < IDLE_LIMIT.as_millis() as u32
}

fn unix_ms() -> Option<u64> {
    SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|d| d.as_millis() as u64)
}

fn local_time_zone() -> Option<String> {
    iana_time_zone::get_timezone().ok()
}

fn current_usage(category: &CachedCategory, effects: &[timelimit_store::UsageEffect]) -> Vec<CachedUsage> {
    let mut usage = category.usage.clone();
    for effect in effects.iter().filter(|e| e.category_id == category.category_id) {
        if let Some(item) = usage.iter_mut().find(|item| item.day == effect.day_epoch) {
            item.used_ms = item.used_ms.saturating_add(effect.used_ms);
        } else {
            usage.push(CachedUsage { day: effect.day_epoch, used_ms: effect.used_ms, start_minute: 0, end_minute: 1_439 });
        }
    }
    usage
}

fn rule(value: &CachedRule) -> Option<TimeLimitRule> {
    TimeLimitRule::new(value.day_mask as i16, value.max_time_ms as i64, value.start_minute as i32, value.end_minute as i32, value.per_day, value.extra_time).ok()?.with_expiry(value.expires_at_ms).ok()
}

fn evaluate_category(category: &CachedCategory, now_ms: u64, time_zone: &str, effects: &[timelimit_store::UsageEffect]) -> Option<(u64, bool, u64)> {
    if category.temp_blocked && (category.temp_block_time_ms == 0 || now_ms <= category.temp_block_time_ms) { return Some((0, false, 0)); }
    if category.disable_limits_until_ms > now_ms { return None; }
    let coordinates = calendar_coordinates(now_ms, now_ms, time_zone)?;
    let rules = category.rules.iter().filter_map(rule).collect::<Vec<_>>();
    let usage = current_usage(category, effects).into_iter().filter_map(|item| UsedTimeItem::new(item.day as i64, item.used_ms as i64, item.start_minute as i32, item.end_minute as i32).ok()).collect::<Vec<_>>();
    let blocked = category.blocked_minute_ranges.iter().any(|range| {
        let minute = coordinates.day_of_week as u64 * 1_440 + coordinates.minute_of_day as u64;
        range.start_minute <= minute && minute < range.end_minute
    });
    if blocked { return Some((0, false, coordinates.day_of_epoch as u64)); }
    let extra_time_ms = if category.extra_time_day == -1 || category.extra_time_day == coordinates.day_of_epoch { i64::try_from(category.extra_time_ms).ok()? } else { 0 };
    let remaining = get_remaining_time_at(coordinates.day_of_week, coordinates.minute_of_day, &usage, &rules, extra_time_ms, coordinates.first_day_of_week_as_epoch_day, now_ms).ok()??;
    let default_ms = remaining.default_ms();
    let including_extra_ms = remaining.including_extra_time_ms();
    Some((if blocked { 0 } else { including_extra_ms }, !blocked && default_ms == 0 && including_extra_ms > 0, coordinates.day_of_epoch as u64))
}

fn terminate_if_same(process: &ForegroundProcess) {
    let Some(current) = capture_foreground() else { return; };
    if current.window != process.window || current.pid != process.pid || current.creation_time != process.creation_time || current.app_id != process.app_id { return; }
    let Some(handle) = process_handle(process.pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE) else { return; };
    let (mut created, mut exited, mut kernel, mut user) = (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
    if unsafe { GetProcessTimes(handle.0, &mut created, &mut exited, &mut kernel, &mut user) }.is_ok()
        && filetime_value(created) == process.creation_time { unsafe { let _ = TerminateProcess(handle.0, 1); } }
}

pub(crate) fn start(observer: Arc<Mutex<NativeForegroundAppObservation>>, server: ServerState) {
    thread::Builder::new().name("windows-enforcement".into()).spawn(move || {
        let mut last_tick = Instant::now();
        let mut interval = 0u64;
        let mut nonce = [0u8; 16];
        if getrandom::getrandom(&mut nonce).is_err() { return; }
        let session_id: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
        loop {
            let tick = Instant::now();
            let elapsed_ms = last_tick.elapsed().as_millis().min(1_000) as u64;
            last_tick = tick;
            let process = capture_foreground();
            if let Ok(mut current) = observer.lock() {
                *current = process.as_ref().map(|p| NativeForegroundAppObservation { state: "observed", bundle_id: Some(p.app_id.clone()), display_name: Some(p.display_name.clone()), pid: Some(p.pid), observed_at_monotonic_ms: None, session_eligible: eligible_active_session() }).unwrap_or_else(NativeForegroundAppObservation::unavailable);
            }
            // Drop both guards before sleeping, including every early return.
            (|| {
            let Some(process) = process else { return; };
            let Ok(mut connection) = server.connection.try_lock() else { return; };
            let Some(binding) = connection.policy_enrollment_binding().map(str::to_owned) else { return; };
            let Ok(mut store_guard) = server.store.lock() else { return; };
            let Some(store) = store_guard.as_mut() else { return; };
            let Ok(Some(snapshot)) = store.policy_snapshot() else { return; };
            let Some(now_ms) = unix_ms() else { return; };
            if snapshot.enrollment_binding != binding || snapshot.health != timelimit_store::PolicyHealth::Ready || now_ms / 1000 < snapshot.received_at_unix_seconds || now_ms / 1000 > snapshot.received_at_unix_seconds.saturating_add(MAX_POLICY_AGE.as_secs()) { return; }
            let Some(time_zone) = local_time_zone() else { return; };
            let Ok(effects) = store.local_usage_effects(&binding) else { return; };
            for category in &snapshot.policy.categories {
                let assigned = category.desktop_apps.iter().any(|app| app.platform == timelimit_store::DesktopPlatform::Windows && app.device_id == connection.status().own_device_id.clone().unwrap_or_default() && app.bundle_id == process.app_id);
                if !assigned { continue; }
                let Some((remaining, using_extra, day)) = evaluate_category(category, now_ms, &time_zone, &effects) else { continue; };
                if remaining == 0 { terminate_if_same(&process); break; }
                if eligible_active_session() && elapsed_ms > 0 {
                    let charge = elapsed_ms.min(remaining);
                    let extra = if using_extra { charge } else { 0 };
                    let used = charge.saturating_sub(extra);
                    if used > 0 || extra > 0 {
                        interval = interval.saturating_add(1);
                        let _ = connection.queue_supplied_daily_usage_delta(store, &category.category_id, day, &format!("windows-{session_id}-{interval}"), used, extra);
                    }
                }
                break;
            }
            })();
            thread::sleep(POLL_INTERVAL);
        }
    }).expect("Windows enforcement thread");
}

#[cfg(test)]
mod tests {
    use super::*;
    use timelimit_store::CachedMinuteRange;

    fn category() -> CachedCategory {
        CachedCategory {
            category_id: "CAT123".into(), title: "Test".into(),
            base_version: "ABCD".into(), assignment_version: "ABCD".into(),
            rules_version: "ABCD".into(), usage_version: "ABCD".into(),
            extra_time_ms: 0, extra_time_day: -1, temp_blocked: false,
            temp_block_time_ms: 0, disable_limits_until_ms: 0,
            blocked_minute_ranges: vec![], assigned_apps: vec![], desktop_apps: vec![],
            rules: vec![], usage: vec![],
        }
    }

    #[test]
    fn blocked_time_applies_without_a_duration_rule_and_respects_suspension() {
        let now = 1_767_225_600_000; // 2026-01-01 00:00 UTC
        let coordinates = calendar_coordinates(now, now, "UTC").unwrap();
        let minute = (coordinates.day_of_week * 1440 + coordinates.minute_of_day) as u64;
        let mut policy = category();
        policy.blocked_minute_ranges.push(CachedMinuteRange { start_minute: minute, end_minute: minute + 1 });
        assert_eq!(evaluate_category(&policy, now, "UTC", &[]).unwrap().0, 0);
        policy.disable_limits_until_ms = now + 1;
        assert!(evaluate_category(&policy, now, "UTC", &[]).is_none());
    }

    #[test]
    fn temporary_block_remains_active_at_expiry_boundary() {
        let now = 1_767_225_600_000;
        let mut policy = category();
        policy.temp_blocked = true;
        policy.temp_block_time_ms = now;
        assert_eq!(evaluate_category(&policy, now, "UTC", &[]).unwrap().0, 0);
        assert!(evaluate_category(&policy, now + 1, "UTC", &[]).is_none());
    }
}
