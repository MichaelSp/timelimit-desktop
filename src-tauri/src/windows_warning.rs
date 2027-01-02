//! Native warning for an approaching Windows time limit.
//!
//! The tracker is independent of notification delivery: the runtime should
//! continue enforcing limits even if a warning cannot be displayed.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver},
};
use windows::{
    core::PCWSTR,
    Win32::UI::WindowsAndMessaging::{
        MessageBoxW, MB_ICONWARNING, MB_OK, MB_SETFOREGROUND, MB_TOPMOST,
    },
};

pub(super) use super::windows_decisions::WarningTracker;
static WARNING_OPEN: AtomicBool = AtomicBool::new(false);

/// Start a native warning without blocking enforcement. At most one dialog is
/// open at a time. Returns None if another dialog is open or spawning fails.
/// The receiver reports whether the native dialog was successfully displayed.
pub(super) fn show_warning(app_name: &str) -> Option<Receiver<bool>> {
    if WARNING_OPEN
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return None;
    }
    let name: String = app_name.chars().filter(|c| *c != '\0').take(200).collect();
    let (sender, receiver) = mpsc::channel();
    let spawned = std::thread::Builder::new().name("timelimit-warning".into()).spawn(move || {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) { WARNING_OPEN.store(false, Ordering::Release); }
        }
        let _reset = Reset;
        let text: Vec<u16> = format!("One minute or less remains for {name}. This app may be closed and unsaved work lost. Save now.").encode_utf16().chain(Some(0)).collect();
        let title: Vec<u16> = "TimeLimit".encode_utf16().chain(Some(0)).collect();
        let result = unsafe {
            MessageBoxW(None, PCWSTR(text.as_ptr()), PCWSTR(title.as_ptr()), MB_OK | MB_ICONWARNING | MB_SETFOREGROUND | MB_TOPMOST)
        };
        let _ = sender.send(result.0 != 0);
    });
    if spawned.is_err() {
        WARNING_OPEN.store(false, Ordering::Release);
        return None;
    }
    Some(receiver)
}
