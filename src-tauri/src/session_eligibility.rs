//! Public-API session eligibility checks for the macOS observer.
//!
//! Unlock state is deliberately unknown: the supported public APIs used here
//! do not expose a reliable current lock-screen query.

use std::time::Duration;
use std::{
    ffi::c_void,
    ptr::NonNull,
    sync::{Arc, Mutex},
};

use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObjectProtocol, ProtocolObject};
use objc2_app_kit::{
    NSWorkspace, NSWorkspaceDidWakeNotification, NSWorkspaceSessionDidBecomeActiveNotification,
    NSWorkspaceSessionDidResignActiveNotification, NSWorkspaceWillSleepNotification,
};
use objc2_foundation::{
    NSDate, NSDefaultRunLoopMode, NSNotification, NSNotificationCenter, NSOperationQueue, NSRunLoop,
};

// Keep aligned with spec/timelimit-desktop.md §6. Parent configurability is
// not wired yet; do not turn this local default into a claimed setting.
const MAX_IDLE: Duration = Duration::from_secs(5 * 60);
const ANY_INPUT_EVENT: u32 = !0;
const COMBINED_SESSION_STATE: i32 = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fact {
    Yes,
    No,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LifecycleEvent {
    SessionBecameActive,
    SessionResignedActive,
    WillSleep,
    DidWake,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LifecycleFacts {
    active: Fact,
    awake: Fact,
    session_generation: u64,
}

impl LifecycleFacts {
    fn starting() -> Self {
        Self {
            active: Fact::Unknown,
            awake: Fact::Yes, // The sampling process is executing now.
            session_generation: 0,
        }
    }

    fn apply(&mut self, event: LifecycleEvent) {
        match event {
            LifecycleEvent::SessionBecameActive => {
                self.session_generation = self.session_generation.wrapping_add(1);
                self.active = Fact::Yes;
            }
            LifecycleEvent::SessionResignedActive => {
                self.session_generation = self.session_generation.wrapping_add(1);
                self.active = Fact::No;
            }
            LifecycleEvent::WillSleep => self.awake = Fact::No,
            LifecycleEvent::DidWake => self.awake = Fact::Yes,
        }
    }

    fn initialize_active(&mut self, active: Fact) {
        // Observers register before the startup snapshot. Do not overwrite a
        // transition that arrived while the snapshot was being sampled.
        if self.session_generation == 0 {
            self.active = active;
        }
    }
}

/// Owns the NSWorkspace observer tokens and pumps the existing AppKit thread's
/// run loop. Drop unregisters all block observers before releasing their tokens.
pub(super) struct SessionNotifications {
    state: Arc<Mutex<LifecycleFacts>>,
    center: Retained<NSNotificationCenter>,
    tokens: Vec<Retained<ProtocolObject<dyn NSObjectProtocol>>>,
    run_loop: Retained<NSRunLoop>,
}

impl SessionNotifications {
    pub(super) fn register() -> Self {
        let workspace = NSWorkspace::sharedWorkspace();
        let center = workspace.notificationCenter();
        let state = Arc::new(Mutex::new(LifecycleFacts::starting()));
        let main_queue = NSOperationQueue::mainQueue();
        let mut tokens = Vec::with_capacity(4);

        let notification_names = unsafe {
            [
                (
                    NSWorkspaceSessionDidBecomeActiveNotification,
                    LifecycleEvent::SessionBecameActive,
                ),
                (
                    NSWorkspaceSessionDidResignActiveNotification,
                    LifecycleEvent::SessionResignedActive,
                ),
                (NSWorkspaceWillSleepNotification, LifecycleEvent::WillSleep),
                (NSWorkspaceDidWakeNotification, LifecycleEvent::DidWake),
            ]
        };
        for (name, event) in notification_names {
            let callback_state = Arc::clone(&state);
            let block = RcBlock::new(move |_notification: NonNull<NSNotification>| {
                if let Ok(mut facts) = callback_state.lock() {
                    facts.apply(event);
                }
            });
            // Notification names come from NSWorkspace; the block captures
            // only a thread-safe state handle and is explicitly copied by the
            // notification center for its retained observer token.
            let token = unsafe {
                center.addObserverForName_object_queue_usingBlock(
                    Some(name),
                    None,
                    Some(&main_queue),
                    &block,
                )
            };
            tokens.push(token);
        }

        let observer = Self {
            state,
            center,
            tokens,
            run_loop: NSRunLoop::currentRunLoop(),
        };
        observer.run_loop_turn();
        let snapshot = active_session_snapshot();
        if let Ok(mut facts) = observer.state.lock() {
            facts.initialize_active(snapshot);
        }
        observer
    }

    fn facts(&self) -> LifecycleFacts {
        self.state
            .lock()
            .map(|facts| *facts)
            .unwrap_or(LifecycleFacts {
                active: Fact::Unknown,
                awake: Fact::Unknown,
                session_generation: 0,
            })
    }

    pub(super) fn run_loop_turn(&self) {
        let deadline = NSDate::new().dateByAddingTimeInterval(0.05);
        let _ = self
            .run_loop
            .runMode_beforeDate(unsafe { NSDefaultRunLoopMode }, &deadline);
    }

    pub(super) fn eligible_now(&self) -> bool {
        foreground(self).is_eligible()
    }
}

impl Drop for SessionNotifications {
    fn drop(&mut self) {
        for token in &self.tokens {
            let token_object: &AnyObject = token.as_ref();
            unsafe { self.center.removeObserver(token_object) };
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SessionEligibility {
    active: Fact,
    awake: Fact,
    unlocked: Fact,
    idle: Fact,
}

impl SessionEligibility {
    pub(super) fn is_eligible(self) -> bool {
        self.active == Fact::Yes
            && self.awake == Fact::Yes
            && self.unlocked == Fact::Yes
            && self.idle == Fact::Yes
    }
}

fn idle_fact(idle_seconds: f64) -> Fact {
    if !idle_seconds.is_finite() || idle_seconds < 0.0 {
        Fact::Unknown
    } else if idle_seconds < MAX_IDLE.as_secs_f64() {
        Fact::Yes
    } else {
        Fact::No
    }
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGEventSourceSecondsSinceLastEventType(state_id: i32, event_type: u32) -> f64;
    fn CGSessionCopyCurrentDictionary() -> *const c_void;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFDictionaryGetValue(dictionary: *const c_void, key: *const c_void) -> *const c_void;
    fn CFBooleanGetValue(value: *const c_void) -> bool;
    fn CFStringCreateWithCString(
        allocator: *const c_void,
        string: *const i8,
        encoding: u32,
    ) -> *const c_void;
    fn CFRelease(value: *const c_void);
}

fn active_session_snapshot() -> Fact {
    let dictionary = unsafe { CGSessionCopyCurrentDictionary() };
    if dictionary.is_null() {
        return Fact::Unknown;
    }
    // CGSession.h defines these keys as CFSTR macros, not exported symbols.
    // Keep the literals in sync with Apple's public header.
    const UTF8: u32 = 0x0800_0100;
    let on_console_key = unsafe {
        CFStringCreateWithCString(
            std::ptr::null(),
            b"kCGSSessionOnConsoleKey\0".as_ptr().cast(),
            UTF8,
        )
    };
    let login_done_key = unsafe {
        CFStringCreateWithCString(
            std::ptr::null(),
            b"kCGSessionLoginDoneKey\0".as_ptr().cast(),
            UTF8,
        )
    };
    if on_console_key.is_null() || login_done_key.is_null() {
        if !on_console_key.is_null() {
            unsafe { CFRelease(on_console_key) };
        }
        if !login_done_key.is_null() {
            unsafe { CFRelease(login_done_key) };
        }
        unsafe { CFRelease(dictionary) };
        return Fact::Unknown;
    }
    let on_console = unsafe { CFDictionaryGetValue(dictionary, on_console_key) };
    let login_done = unsafe { CFDictionaryGetValue(dictionary, login_done_key) };
    unsafe {
        CFRelease(on_console_key);
        CFRelease(login_done_key);
    }
    let result = if on_console.is_null() || login_done.is_null() {
        Fact::Unknown
    } else if unsafe { CFBooleanGetValue(on_console) } && unsafe { CFBooleanGetValue(login_done) } {
        Fact::Yes
    } else {
        Fact::No
    };
    unsafe { CFRelease(dictionary) };
    result
}

/// Samples current process execution and public Quartz input-idle state. The
/// process can only execute while the machine is awake; Quartz failure is
/// unknown. No foreground/session fact is used as evidence that the screen is
/// unlocked.
pub(super) fn foreground(notifications: &SessionNotifications) -> SessionEligibility {
    let idle_seconds =
        unsafe { CGEventSourceSecondsSinceLastEventType(COMBINED_SESSION_STATE, ANY_INPUT_EVENT) };
    let lifecycle = notifications.facts();
    SessionEligibility {
        active: lifecycle.active,
        awake: lifecycle.awake,
        unlocked: Fact::Unknown,
        idle: idle_fact(idle_seconds),
    }
}

#[cfg(test)]
mod tests {
    use super::{idle_fact, Fact, LifecycleEvent, LifecycleFacts, SessionEligibility, MAX_IDLE};

    fn eligible_evidence() -> SessionEligibility {
        SessionEligibility {
            active: Fact::Yes,
            awake: Fact::Yes,
            unlocked: Fact::Yes,
            idle: Fact::Yes,
        }
    }

    #[test]
    fn requires_active_awake_unlocked_and_below_idle_limit() {
        assert!(eligible_evidence().is_eligible());

        for evidence in [
            SessionEligibility {
                active: Fact::No,
                ..eligible_evidence()
            },
            SessionEligibility {
                awake: Fact::No,
                ..eligible_evidence()
            },
            SessionEligibility {
                unlocked: Fact::No,
                ..eligible_evidence()
            },
            SessionEligibility {
                idle: Fact::No,
                ..eligible_evidence()
            },
        ] {
            assert!(!evidence.is_eligible());
        }
    }

    #[test]
    fn unknown_lock_state_fails_closed_even_when_other_checks_pass() {
        assert!(!SessionEligibility {
            unlocked: Fact::Unknown,
            ..eligible_evidence()
        }
        .is_eligible());
    }

    #[test]
    fn unknown_active_session_fails_closed_even_when_other_checks_pass() {
        assert!(!SessionEligibility {
            active: Fact::Unknown,
            ..eligible_evidence()
        }
        .is_eligible());
    }

    #[test]
    fn unknown_awake_or_idle_fails_closed() {
        for evidence in [
            SessionEligibility {
                awake: Fact::Unknown,
                ..eligible_evidence()
            },
            SessionEligibility {
                idle: Fact::Unknown,
                ..eligible_evidence()
            },
        ] {
            assert!(!evidence.is_eligible());
        }
    }

    #[test]
    fn idle_threshold_is_strict_and_invalid_samples_are_unknown() {
        assert_eq!(idle_fact(0.0), Fact::Yes);
        assert_eq!(idle_fact(MAX_IDLE.as_secs_f64() - 0.001), Fact::Yes);
        assert_eq!(idle_fact(MAX_IDLE.as_secs_f64()), Fact::No);
        assert_eq!(MAX_IDLE, std::time::Duration::from_secs(5 * 60));
        assert_eq!(idle_fact(f64::NAN), Fact::Unknown);
        assert_eq!(idle_fact(-1.0), Fact::Unknown);
    }

    #[test]
    fn production_observation_keeps_session_and_lock_unknown() {
        let sample = SessionEligibility {
            active: Fact::Unknown,
            awake: Fact::Yes,
            unlocked: Fact::Unknown,
            idle: Fact::Yes,
        };
        assert!(!sample.is_eligible());
    }

    #[test]
    fn startup_snapshot_does_not_overwrite_a_concurrent_session_transition() {
        let mut facts = LifecycleFacts::starting();
        facts.apply(LifecycleEvent::SessionResignedActive);
        facts.initialize_active(Fact::Yes);
        assert_eq!(facts.active, Fact::No);
    }

    #[test]
    fn power_events_do_not_suppress_the_startup_session_snapshot() {
        let mut facts = LifecycleFacts::starting();
        facts.apply(LifecycleEvent::WillSleep);
        facts.apply(LifecycleEvent::DidWake);
        facts.initialize_active(Fact::Yes);
        assert_eq!(facts.active, Fact::Yes);
        assert_eq!(facts.awake, Fact::Yes);
    }

    #[test]
    fn session_and_system_sleep_notifications_transition_only_their_own_facts() {
        let mut facts = LifecycleFacts::starting();
        facts.initialize_active(Fact::Yes);
        assert_eq!(facts.active, Fact::Yes);
        assert_eq!(facts.awake, Fact::Yes);

        facts.apply(LifecycleEvent::SessionResignedActive);
        assert_eq!(facts.active, Fact::No);
        assert_eq!(facts.awake, Fact::Yes);
        facts.apply(LifecycleEvent::SessionBecameActive);
        assert_eq!(facts.active, Fact::Yes);

        facts.apply(LifecycleEvent::WillSleep);
        assert_eq!(facts.awake, Fact::No);
        facts.apply(LifecycleEvent::DidWake);
        assert_eq!(facts.awake, Fact::Yes);
    }

    #[test]
    fn notification_gap_and_lock_evidence_remain_fail_closed() {
        let facts = LifecycleFacts {
            active: Fact::Unknown,
            awake: Fact::Unknown,
            session_generation: 0,
        };
        let sample = SessionEligibility {
            active: facts.active,
            awake: facts.awake,
            unlocked: Fact::Unknown,
            idle: Fact::Yes,
        };
        assert!(!sample.is_eligible());
    }
}
