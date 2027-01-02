//! Windows foreground observation, usage accounting, and fail-closed enforcement.
//!
//! The runtime deliberately keeps raw HWNDs, PIDs, paths, and process identity
//! inside native code. Policy names select only locally approved executions.

use super::{NativeForegroundAppObservation, ServerState};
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
use timelimit_store::{CachedCategory, CachedRule};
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

fn process_identity(handle: &ProcessHandle) -> Option<(u64, String)> {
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
    if !valid {
        return None;
    }
    let created = filetime_value(created);
    super::windows_identity::approved(handle.0, &name, path.to_str()?, created)?;
    Some((created, name))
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
    let handle = process_handle(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let (creation_time, app_id) = process_identity(&handle)?;
    let mut verified_pid = 0;
    unsafe {
        if GetForegroundWindow() != window {
            return None;
        }
        GetWindowThreadProcessId(window, Some(&mut verified_pid));
    }
    if verified_pid != pid {
        return None;
    }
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
    if !super::windows_session::active_console_unlocked() {
        return false;
    }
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
    now.wrapping_sub(input.dwTime) < super::windows_settings::load().idle_seconds * 1_000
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
    let usage = category
        .usage
        .iter()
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
    .ok()??;
    let default_ms = remaining.default_ms();
    let including_extra_ms = remaining.including_extra_time_ms();
    Some((
        including_extra_ms,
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
    let Some(handle) = process_handle(
        process.pid,
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
    ) else {
        return;
    };
    // Validate the actual termination handle, not just another lookup of the PID.
    if process_identity(&handle)
        .is_some_and(|(created, name)| created == process.creation_time && name == process.app_id)
    {
        let mut critical = Default::default();
        if unsafe { windows::Win32::System::Threading::IsProcessCritical(handle.0, &mut critical) }
            .is_err()
            || critical.as_bool()
        {
            return;
        }
        let mut pid = 0;
        if !eligible_active_session() || unsafe { GetForegroundWindow() } != process.window {
            return;
        }
        unsafe {
            GetWindowThreadProcessId(process.window, Some(&mut pid));
        }
        if pid != process.pid {
            return;
        }
        if let Err(error) = unsafe { TerminateProcess(handle.0, 1) } {
            eprintln!("Windows termination failed: {error:?}");
        }
    }
}

pub(super) fn publish_inventory(server: &ServerState) {
    let Ok(mut connection) = server.connection.lock() else {
        return;
    };
    let Some(binding) = connection.policy_enrollment_binding() else {
        return;
    };
    let Ok(apps) = super::enrollment::observed_app_storage().load(binding) else {
        return;
    };
    if apps.is_empty() || apps.iter().any(|app| !app.canonical_id.starts_with("win:")) {
        return;
    }
    let (Ok(encryptor), Ok(transport)) = (
        connection.desktop_inventory_encryptor(),
        timelimit_protocol::HttpTransport::new(),
    ) else {
        return;
    };
    let Ok(mut guard) = server.store.lock() else {
        return;
    };
    if let Some(store) = guard.as_mut() {
        let _ = connection.push_desktop_inventory_snapshot(&transport, store, &encryptor, apps);
    }
}

pub(crate) fn start(observer: Arc<Mutex<NativeForegroundAppObservation>>, server: ServerState) {
    thread::Builder::new()
        .name("windows-enforcement".into())
        .spawn(move || {
            let mut last_tick = super::monotonic::unix_ms();
            let mut previous: Option<ForegroundProcess> = None;
            let mut previous_eligible = false;
            let mut previous_policy = None;
            let mut warnings = super::windows_warning::WarningTracker::default();
            let inventory = super::enrollment::observed_app_storage();
            let mut last_recorded = None;
            let mut interval = 0u64;
            let mut pending: Option<(String, String, u64, String, u64, u64)> = None;
            let mut nonce = [0u8; 16];
            if getrandom::getrandom(&mut nonce).is_err() {
                return;
            }
            let session_id: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
            loop {
                let tick = Instant::now();
                let sampled_at = super::monotonic::unix_ms();
                let elapsed = Duration::from_millis(sampled_at.saturating_sub(last_tick));
                last_tick = sampled_at;
                let sampled_binding = server.connection.try_lock().ok().and_then(|connection| {
                    connection.policy_enrollment_binding().map(str::to_owned)
                });
                let eligible = sampled_binding.is_some() && eligible_active_session();
                let process = eligible.then(capture_foreground).flatten();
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
                    if sampled_binding.as_ref() != Some(&binding) {
                        return;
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
                    if tick.elapsed() > POLL_INTERVAL || !eligible_active_session() {
                        return;
                    }
                    let observed = (binding.clone(), process.app_id.clone());
                    if eligible && last_recorded.as_ref() != Some(&observed) {
                        let app = timelimit_protocol::ObservedDesktopApp {
                            canonical_id: format!("win:{}", process.app_id),
                            display_name: process.display_name.clone(),
                        };
                        if super::enrollment::record_observed_app(inventory.as_ref(), &binding, app)
                            .is_ok()
                        {
                            last_recorded = Some(observed);
                        }
                    }
                    let Ok(Some(mut snapshot)) = store.policy_snapshot() else {
                        return;
                    };
                    let Some(clock) = connection.trusted_clock() else {
                        return;
                    };
                    let Ok((now_ms, upper)) = clock.unix_ms_bounds(super::monotonic::unix_ms())
                    else {
                        return;
                    };
                    let time_zone = clock.time_zone();
                    if calendar_coordinates(now_ms, upper, time_zone).is_none() {
                        return;
                    };
                    if snapshot.enrollment_binding != binding
                        || snapshot.health != timelimit_store::PolicyHealth::Ready
                        || now_ms / 1000 < snapshot.received_at_unix_seconds
                        || upper / 1000
                            >= snapshot
                                .received_at_unix_seconds
                                .saturating_add(MAX_POLICY_AGE.as_secs())
                    {
                        return;
                    }
                    let Ok(effects) = store.local_usage_effects(&binding) else {
                        return;
                    };
                    if !super::windows_policy_activation::apply_usage_effects(
                        &mut snapshot,
                        &effects,
                    ) {
                        return;
                    }
                    let Some(device_id) = connection.status().own_device_id.clone() else {
                        return;
                    };
                    let mut matching = snapshot.policy.categories.iter().flat_map(|category| {
                        category
                            .desktop_apps
                            .iter()
                            .filter(|app| {
                                app.platform == timelimit_store::DesktopPlatform::Windows
                                    && app.device_id == device_id
                                    && app.bundle_id == process.app_id
                            })
                            .map(move |app| (category, app))
                    });
                    let Some((category, app)) = matching.next() else {
                        // Only an authenticated, locally approved foreground image reaches
                        // this point, and only after a fresh, valid policy was checked.
                        if super::windows_settings::load().block_unassigned {
                            terminate_if_same(&process);
                        }
                        return;
                    };
                    if matching.next().is_some() || app.device_id != device_id {
                        return;
                    }
                    let Some((remaining, normal_remaining, day)) =
                        evaluate_category(category, now_ms, time_zone)
                    else {
                        return;
                    };
                    if !eligible
                        || evaluate_category(category, upper, time_zone)
                            != Some((remaining, normal_remaining, day))
                    {
                        return;
                    }
                    let Some(fingerprint) =
                        super::windows_policy_activation::enforcement_fingerprint(
                            category, time_zone,
                        )
                    else {
                        return;
                    };
                    let policy_key = (binding.clone(), fingerprint, day);
                    let warning_key = format!(
                        "{binding}:{}:{day}:{}",
                        category.category_id, process.app_id
                    );
                    if warnings.observe(&warning_key, Some(Duration::from_millis(remaining))) {
                        match super::windows_warning::show_warning(&process.display_name) {
                            Some(result) => warnings.delivery_pending(&warning_key, result),
                            None => warnings.delivery_failed(&warning_key),
                        }
                    }
                    if remaining == 0 {
                        terminate_if_same(&process);
                        return;
                    }
                    previous_policy = Some(policy_key.clone());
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
            rule_id: "r".into(),
            expires_at_ms: None,
            extra_time: false,
            day_mask: u64::MAX,
            max_time_ms: 1000,
            start_minute: 0,
            end_minute: 1439,
            per_day: true,
        });
        assert!(evaluate_category(&policy, 1_767_225_600_000, "UTC").is_none());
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
        assert_eq!(evaluate_category(&policy, now, "UTC").unwrap().0, 0);
        policy.disable_limits_until_ms = now + 1;
        assert!(evaluate_category(&policy, now, "UTC").is_none());
    }

    #[test]
    fn temporary_block_remains_active_at_expiry_boundary() {
        let now = 1_767_225_600_000;
        let mut policy = category();
        policy.temp_blocked = true;
        policy.temp_block_time_ms = now;
        assert_eq!(evaluate_category(&policy, now, "UTC").unwrap().0, 0);
        assert!(evaluate_category(&policy, now + 1, "UTC").is_none());
    }
}
