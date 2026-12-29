//! Windows foreground observation, usage accounting, and fail-closed enforcement.
//!
//! The runtime deliberately keeps raw HWNDs, PIDs, paths, and process identity
//! inside this module. Policy assignment uses only the canonical executable
//! name supplied by the server (for example `notepad.exe`).

use super::{NativeForegroundAppObservation, ServerState};
#[cfg(test)]
use std::time::{SystemTime, UNIX_EPOCH};
use std::{
    ffi::OsString,
    os::windows::ffi::OsStringExt,
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use timelimit_policy::{
    calendar_coordinates,
    remaining_time::{get_remaining_time_at, TimeLimitRule, UsedTimeItem},
};
use timelimit_store::{CachedCategory, CachedRule, CachedUsage};
use windows::{
    core::PWSTR,
    Win32::{
        Foundation::{CloseHandle, FILETIME, HANDLE, HWND},
        System::Threading::{
            GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
            PROCESS_ACCESS_RIGHTS, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
            PROCESS_TERMINATE,
        },
        UI::{
            Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO},
            WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId},
        },
    },
};

const POLL_INTERVAL: Duration = Duration::from_secs(1);
const IDLE_LIMIT: Duration = Duration::from_secs(5 * 60);
const MAX_POLICY_AGE: Duration = Duration::from_secs(10 * 60);

struct ProcessHandle(HANDLE);

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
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
    unsafe {
        GetProcessTimes(handle.0, &mut created, &mut exited, &mut kernel, &mut user).ok()?;
    }
    let mut buffer = vec![0u16; 32_768];
    let mut length = u32::try_from(buffer.len()).ok()?;
    unsafe {
        QueryFullProcessImageNameW(
            handle.0,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buffer.as_mut_ptr()),
            &mut length,
        )
        .ok()?;
    }
    let path = OsString::from_wide(&buffer[..length as usize]);
    let name = Path::new(&path).file_name()?.to_str()?.to_ascii_lowercase();
    let valid = name.len() > 4
        && name.ends_with(".exe")
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    valid.then_some((filetime_value(created), name))
}

fn capture_foreground() -> Option<ForegroundProcess> {
    let window = unsafe { GetForegroundWindow() };
    if window.0.is_null() {
        return None;
    }
    let mut pid = 0u32;
    unsafe {
        GetWindowThreadProcessId(window, Some(&mut pid));
    }
    if pid == 0 {
        return None;
    }
    let (creation_time, app_id) = process_identity(pid)?;
    Some(ForegroundProcess {
        window,
        pid,
        creation_time,
        display_name: app_id.clone(),
        app_id,
    })
}

#[link(name = "user32")]
unsafe extern "system" {
    fn OpenInputDesktop(flags: u32, inherit: i32, access: u32) -> *mut std::ffi::c_void;
    fn GetUserObjectInformationW(
        handle: *mut std::ffi::c_void,
        index: i32,
        info: *mut std::ffi::c_void,
        length: u32,
        needed: *mut u32,
    ) -> i32;
    fn CloseDesktop(handle: *mut std::ffi::c_void) -> i32;
}

fn eligible_active_session() -> bool {
    let desktop = unsafe { OpenInputDesktop(0, 0, 1) };
    if desktop.is_null() {
        return false;
    }
    let mut name = [0u16; 256];
    let mut needed = 0;
    let ok = unsafe {
        GetUserObjectInformationW(
            desktop,
            2,
            name.as_mut_ptr().cast(),
            std::mem::size_of_val(&name) as u32,
            &mut needed,
        )
    } != 0;
    unsafe {
        CloseDesktop(desktop);
    }
    let end = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    if !ok || !String::from_utf16_lossy(&name[..end]).eq_ignore_ascii_case("default") {
        return false;
    }
    let mut input = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    if !unsafe { GetLastInputInfo(&mut input).as_bool() } {
        return false;
    }
    let now = unsafe { windows::Win32::System::SystemInformation::GetTickCount() };
    now.wrapping_sub(input.dwTime) < IDLE_LIMIT.as_millis() as u32
}

#[cfg(test)]
fn unix_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_millis() as u64)
}

fn current_usage(
    category: &CachedCategory,
    effects: &[timelimit_store::UsageEffect],
) -> Vec<CachedUsage> {
    let mut usage = category.usage.clone();
    for effect in effects
        .iter()
        .filter(|e| e.category_id == category.category_id)
    {
        if let Some(item) = usage.iter_mut().find(|item| item.day == effect.day_epoch) {
            item.used_ms = item.used_ms.saturating_add(effect.used_ms);
        } else {
            usage.push(CachedUsage {
                day: effect.day_epoch,
                used_ms: effect.used_ms,
                start_minute: 0,
                end_minute: 1_439,
            });
        }
    }
    usage
}

fn rule(value: &CachedRule) -> Option<TimeLimitRule> {
    TimeLimitRule::new(
        i16::try_from(value.day_mask).ok()?,
        i64::try_from(value.max_time_ms).ok()?,
        i32::try_from(value.start_minute).ok()?,
        i32::try_from(value.end_minute).ok()?,
        value.per_day,
        value.extra_time,
    )
    .ok()?
    .with_expiry(value.expires_at_ms)
    .ok()
}

fn evaluate_category(
    category: &CachedCategory,
    now_ms: u64,
    time_zone: &str,
    effects: &[timelimit_store::UsageEffect],
) -> Option<(u64, u64, u64)> {
    if category.temp_blocked
        && (category.temp_block_time_ms == 0 || now_ms <= category.temp_block_time_ms)
    {
        return Some((0, 0, 0));
    }
    if category.disable_limits_until_ms > now_ms {
        return None;
    }
    let coordinates = calendar_coordinates(now_ms, now_ms, time_zone)?;
    let rules = category
        .rules
        .iter()
        .map(rule)
        .collect::<Option<Vec<_>>>()?;
    let usage = current_usage(category, effects)
        .into_iter()
        .map(|item| {
            UsedTimeItem::new(
                i64::try_from(item.day).ok()?,
                i64::try_from(item.used_ms).ok()?,
                i32::try_from(item.start_minute).ok()?,
                i32::try_from(item.end_minute).ok()?,
            )
            .ok()
        })
        .collect::<Option<Vec<_>>>()?;
    let blocked = category.blocked_minute_ranges.iter().any(|range| {
        let minute = coordinates.day_of_week as u64 * 1_440 + coordinates.minute_of_day as u64;
        range.start_minute <= minute && minute < range.end_minute
    });
    if blocked {
        return Some((0, 0, u64::try_from(coordinates.day_of_epoch).ok()?));
    }
    let extra_time_ms =
        if category.extra_time_day == -1 || category.extra_time_day == coordinates.day_of_epoch {
            i64::try_from(category.extra_time_ms).ok()?
        } else {
            0
        };
    let remaining = get_remaining_time_at(
        coordinates.day_of_week,
        coordinates.minute_of_day,
        &usage,
        &rules,
        extra_time_ms,
        coordinates.first_day_of_week_as_epoch_day,
        now_ms,
    )
    .ok()?;
    let Some(remaining) = remaining else {
        // Unlimited categories still accrue usage, just as on Android.
        return Some((
            u64::MAX,
            u64::MAX,
            u64::try_from(coordinates.day_of_epoch).ok()?,
        ));
    };
    let default_ms = remaining.default_ms();
    let including_extra_ms = remaining.including_extra_time_ms();
    Some((
        if blocked { 0 } else { including_extra_ms },
        default_ms,
        u64::try_from(coordinates.day_of_epoch).ok()?,
    ))
}

fn chargeable_interval(
    previous: Option<&ForegroundProcess>,
    current: Option<&ForegroundProcess>,
    was_eligible: bool,
    eligible: bool,
    elapsed: Duration,
) -> u64 {
    if was_eligible
        && eligible
        && current.is_some()
        && previous == current
        && elapsed <= POLL_INTERVAL + Duration::from_millis(250)
    {
        elapsed.as_millis() as u64
    } else {
        0
    }
}

fn terminate_if_same(process: &ForegroundProcess) {
    if matches!(
        process.app_id.as_str(),
        "explorer.exe"
            | "winlogon.exe"
            | "dwm.exe"
            | "taskmgr.exe"
            | "shellexperiencehost.exe"
            | "startmenuexperiencehost.exe"
            | "applicationframehost.exe"
    ) {
        return;
    }
    if process.pid <= 4 || process.pid == std::process::id() {
        return;
    }
    let Some(current) = capture_foreground() else {
        return;
    };
    if current.window != process.window
        || current.pid != process.pid
        || current.creation_time != process.creation_time
        || current.app_id != process.app_id
    {
        return;
    }
    let Some(handle) = process_handle(
        process.pid,
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
    ) else {
        return;
    };
    let (mut created, mut exited, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    if unsafe { GetProcessTimes(handle.0, &mut created, &mut exited, &mut kernel, &mut user) }
        .is_ok()
        && filetime_value(created) == process.creation_time
        && eligible_active_session()
        && capture_foreground().as_ref() == Some(process)
    {
        let mut critical = Default::default();
        if unsafe { windows::Win32::System::Threading::IsProcessCritical(handle.0, &mut critical) }
            .is_err()
            || critical.as_bool()
        {
            return;
        }
        if let Err(error) = unsafe { TerminateProcess(handle.0, 1) } {
            eprintln!("Windows termination failed: {error:?}");
        }
    }
}

pub(crate) fn start(observer: Arc<Mutex<NativeForegroundAppObservation>>, server: ServerState) {
    thread::Builder::new()
        .name("windows-enforcement".into())
        .spawn(move || {
            let mut last_tick = Instant::now();
            let mut previous: Option<ForegroundProcess> = None;
            let mut previous_eligible = false;
            let inventory = crate::enrollment::observed_app_storage();
            let mut last_recorded = None;
            let mut previous_policy: Option<(String, String, u64)> = None;
            let mut interval = 0u64;
            let mut pending: Option<(String, String, u64, String, u64, u64)> = None;
            let mut nonce = [0u8; 16];
            if getrandom::getrandom(&mut nonce).is_err() {
                return;
            }
            let session_id: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
            loop {
                let tick = Instant::now();
                let elapsed = tick.duration_since(last_tick);

                last_tick = tick;
                let process = capture_foreground();
                let eligible = eligible_active_session();
                let elapsed_ms = chargeable_interval(
                    previous.as_ref(),
                    process.as_ref(),
                    previous_eligible,
                    eligible,
                    elapsed,
                );
                previous = process.clone();
                previous_eligible = eligible;
                let prior_policy = previous_policy.take();
                if let Ok(mut current) = observer.lock() {
                    *current = process
                        .as_ref()
                        .map(|p| NativeForegroundAppObservation {
                            state: "observed",
                            bundle_id: Some(p.app_id.clone()),
                            display_name: Some(p.display_name.clone()),
                            pid: Some(p.pid),
                            observed_at_monotonic_ms: None,
                            session_eligible: eligible,
                        })
                        .unwrap_or_else(NativeForegroundAppObservation::unavailable);
                }
                // Drop both guards before sleeping, including every early return.
                (|| {
                    let Ok(mut connection) = server.connection.try_lock() else {
                        return;
                    };
                    let Some(binding) = connection.policy_enrollment_binding().map(str::to_owned)
                    else {
                        return;
                    };
                    if let Some(app) = process.as_ref().filter(|_| eligible) {
                        let identity = (binding.clone(), app.app_id.clone());
                        if last_recorded.as_ref() != Some(&identity) {
                            let observation = timelimit_protocol::ObservedDesktopApp {
                                canonical_id: format!("win:{}", app.app_id),
                                display_name: app.app_id.clone(),
                            };
                            if crate::enrollment::record_observed_app(
                                inventory.as_ref(),
                                &binding,
                                observation,
                            )
                            .is_ok()
                            {
                                last_recorded = Some(identity);
                            }
                        }
                    }
                    let Ok(mut store_guard) = server.store.lock() else {
                        return;
                    };
                    let Some(store) = store_guard.as_mut() else {
                        return;
                    };
                    if let Some((pending_binding, category, day, id, used, extra)) =
                        pending.as_ref()
                    {
                        if pending_binding != &binding {
                            return;
                        }
                        match connection.queue_supplied_daily_usage_delta(
                            store, category, *day, id, *used, *extra,
                        ) {
                            Ok(_) | Err(timelimit_protocol::Error::DuplicateUsageDelta) => {
                                pending = None
                            }
                            Err(error) => {
                                eprintln!("Windows usage retry failed: {error:?}");
                                return;
                            }
                        }
                    }
                    let Some(process) = process else {
                        return;
                    };
                    let Ok(Some(snapshot)) = store.policy_snapshot() else {
                        return;
                    };
                    let Some(clock) = connection.trusted_clock() else {
                        return;
                    };
                    let Ok((now_ms, latest_ms)) = clock.unix_ms_bounds(crate::monotonic::unix_ms())
                    else {
                        return;
                    };
                    // A rule boundary must not be evaluated on an uncertain minute.
                    if now_ms / 60_000 != latest_ms / 60_000 {
                        return;
                    }
                    if snapshot.enrollment_binding != binding
                        || snapshot.health != timelimit_store::PolicyHealth::Ready
                        || now_ms / 1000 < snapshot.received_at_unix_seconds
                        || now_ms / 1000
                            > snapshot
                                .received_at_unix_seconds
                                .saturating_add(MAX_POLICY_AGE.as_secs())
                    {
                        return;
                    }
                    let Ok(effects) = store.local_usage_effects(&binding) else {
                        return;
                    };
                    let Some(device_id) = connection.status().own_device_id.clone() else {
                        return;
                    };
                    let mut matching = snapshot.policy.categories.iter().flat_map(|category| {
                        category
                            .desktop_apps
                            .iter()
                            .filter(|app| {
                                app.platform == timelimit_store::DesktopPlatform::Windows
                                    && app.bundle_id == process.app_id
                            })
                            .map(move |app| (category, app))
                    });
                    let Some((category, app)) = matching.next() else {
                        return;
                    };
                    if matching.next().is_some() || app.device_id != device_id {
                        return;
                    }
                    // A daily snapshot cannot prove whether unresolved session
                    // actions are included in the server's aggregate history.
                    // Do not account or enforce this category on an ambiguous
                    // basis, even if a later policy no longer has session rules.
                    let Ok(session_effects) = store.local_session_effects(&binding) else {
                        return;
                    };
                    if session_effects
                        .iter()
                        .any(|effect| effect.category_id == category.category_id)
                    {
                        return;
                    }
                    let Some((remaining, normal_remaining, day)) =
                        evaluate_category(category, now_ms, clock.time_zone(), &effects)
                    else {
                        return;
                    };
                    let policy_key = (binding.clone(), category.category_id.clone(), day);
                    previous_policy = Some(policy_key.clone());
                    if remaining == 0 {
                        if eligible {
                            terminate_if_same(&process);
                        }
                        return;
                    }
                    if elapsed_ms > 0 && prior_policy.as_ref() == Some(&policy_key) {
                        let charge = elapsed_ms.min(remaining);
                        let used = charge.min(normal_remaining);
                        let extra = charge.saturating_sub(used);
                        if used > 0 || extra > 0 {
                            interval = interval.saturating_add(1);
                            let id = format!("windows-{session_id}-{interval}");
                            match connection.queue_supplied_daily_usage_delta(
                                store,
                                &category.category_id,
                                day,
                                &id,
                                used,
                                extra,
                            ) {
                                Ok(_) | Err(timelimit_protocol::Error::DuplicateUsageDelta) => (),
                                Err(error) => {
                                    eprintln!("Windows usage queue failed: {error:?}");
                                    pending = Some((
                                        binding.clone(),
                                        category.category_id.clone(),
                                        day,
                                        id,
                                        used,
                                        extra,
                                    ));
                                    previous = None;
                                    previous_eligible = false;
                                    previous_policy = None;
                                }
                            }
                        }
                    }
                })();
                thread::sleep(POLL_INTERVAL);
            }
        })
        .expect("Windows enforcement thread");
}

#[cfg(test)]
mod tests {
    use super::*;
    use timelimit_store::CachedMinuteRange;

    fn category() -> CachedCategory {
        CachedCategory {
            session_durations: vec![],
            category_id: "CAT123".into(),
            title: "Test".into(),
            base_version: "ABCD".into(),
            assignment_version: "ABCD".into(),
            rules_version: "ABCD".into(),
            usage_version: "ABCD".into(),
            extra_time_ms: 0,
            extra_time_day: -1,
            temp_blocked: false,
            temp_block_time_ms: 0,
            disable_limits_until_ms: 0,
            blocked_minute_ranges: vec![],
            assigned_apps: vec![],
            desktop_apps: vec![],
            rules: vec![],
            usage: vec![],
        }
    }

    #[test]
    #[ignore = "opens only the disposable window built by the Windows smoke harness"]
    fn windows_disposable_block() {
        let exe = std::path::PathBuf::from(std::env::var_os("TIMELIMIT_SMOKE_EXE").unwrap());
        let name = exe.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("tlsmoke") && name.ends_with(".exe"));
        let mut child = std::process::Command::new(&exe).spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(12);
        let mut seen = false;
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(seen);
                assert_eq!(status.code(), Some(1));
                return;
            }
            if let Some(app) =
                capture_foreground().filter(|p| p.pid == child.id() && p.app_id == name)
            {
                seen = true;
                let mut rule = category();
                rule.temp_blocked = true;
                if evaluate_category(&rule, unix_ms().unwrap(), "UTC", &[])
                    .unwrap()
                    .0
                    == 0
                    && eligible_active_session()
                {
                    terminate_if_same(&app);
                }
            }
            thread::sleep(Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!(
            "disposable app was not blocked: foreground={seen}, eligible={}",
            eligible_active_session()
        );
    }

    #[test]
    fn interval_requires_same_process_and_eligible_endpoints() {
        let process = ForegroundProcess {
            window: HWND::default(),
            pid: 7,
            creation_time: 42,
            app_id: "app.exe".into(),
            display_name: "app.exe".into(),
        };
        let mut other = process.clone();
        other.creation_time += 1;
        assert_eq!(
            chargeable_interval(
                Some(&process),
                Some(&process),
                true,
                true,
                Duration::from_secs(1)
            ),
            1000
        );
        assert_eq!(
            chargeable_interval(
                Some(&process),
                Some(&other),
                true,
                true,
                Duration::from_secs(1)
            ),
            0
        );
        assert_eq!(
            chargeable_interval(
                Some(&process),
                Some(&process),
                false,
                true,
                Duration::from_secs(1)
            ),
            0
        );
        assert_eq!(
            chargeable_interval(
                Some(&process),
                Some(&process),
                true,
                true,
                Duration::from_secs(2)
            ),
            0
        );
    }

    #[test]
    fn malformed_rule_is_not_silently_discarded() {
        let mut policy = category();
        policy.rules.push(CachedRule {
            session_duration_ms: 0,
            session_pause_ms: 0,
            rule_id: "r".into(),
            expires_at_ms: None,
            extra_time: false,
            day_mask: u64::MAX,
            max_time_ms: 1000,
            start_minute: 0,
            end_minute: 1439,
            per_day: true,
        });
        assert!(evaluate_category(&policy, 1_767_225_600_000, "UTC", &[]).is_none());
    }

    #[test]
    fn blocked_time_applies_without_a_duration_rule_and_respects_suspension() {
        let now = 1_767_225_600_000; // 2026-01-01 00:00 UTC
        let coordinates = calendar_coordinates(now, now, "UTC").unwrap();
        let minute = (coordinates.day_of_week * 1440 + coordinates.minute_of_day) as u64;
        let mut policy = category();
        policy.blocked_minute_ranges.push(CachedMinuteRange {
            start_minute: minute,
            end_minute: minute + 1,
        });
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
        assert_eq!(
            evaluate_category(&policy, now + 1, "UTC", &[]).unwrap().0,
            u64::MAX
        );
    }

    #[test]
    fn unlimited_categories_still_allow_usage_accounting() {
        let policy = category();
        let (remaining, normal, _) =
            evaluate_category(&policy, 1_767_225_600_000, "UTC", &[]).unwrap();
        assert_eq!((remaining, normal), (u64::MAX, u64::MAX));
    }
}
