//! macOS foreground identity bound to a retained AppKit application instance.
//! This stays native-only and is not connected to policy decisions.
#![allow(dead_code)] // Deliberately not wired to enforcement decisions yet.

mod code_identity;

use objc2::rc::autoreleasepool;
use objc2::rc::Retained;
use objc2::runtime::NSObjectProtocol;
use objc2_app_kit::{NSRunningApplication, NSWorkspace};
use objc2_foundation::{NSDate, NSDefaultRunLoopMode, NSRunLoop, NSThread};

pub(super) struct ForegroundTarget {
    application: Retained<NSRunningApplication>,
    bundle_id: String,
    display_name: String,
    pid: u32,
    code_identity: Option<code_identity::Evidence>,
}

fn is_current_target(
    target_terminated: bool,
    current_terminated: bool,
    same_instance: bool,
    exact_bundle_id: bool,
) -> bool {
    !target_terminated && !current_terminated && same_instance && exact_bundle_id
}

fn exact_raw_bundle_id(target: &str, current: &str) -> bool {
    target == current
}

fn revalidate_code_identity(
    evidence: Option<&code_identity::Evidence>,
    pid: u32,
    bundle_id: &str,
) -> Result<(), ()> {
    evidence.ok_or(())?.revalidate(pid, bundle_id)
}

impl ForegroundTarget {
    pub(super) fn capture() -> Result<Self, ()> {
        refresh_main_run_loop()?;
        autoreleasepool(|_| {
            let application = NSWorkspace::sharedWorkspace()
                .frontmostApplication()
                .ok_or(())?;
            if application.isTerminated() {
                return Err(());
            }
            let bundle_id = application.bundleIdentifier().ok_or(())?.to_string();
            let display_name = application.localizedName().ok_or(())?.to_string();
            let pid = u32::try_from(application.processIdentifier()).map_err(|_| ())?;
            if bundle_id.is_empty() || display_name.is_empty() || pid == 0 {
                return Err(());
            }
            Ok(Self {
                application,
                bundle_id,
                display_name,
                pid,
                // Security.framework validation is deferred. This capture runs
                // on AppKit's one-second observer path and must remain cheap.
                code_identity: None,
            })
        })
    }

    pub(super) fn bundle_id(&self) -> &str {
        &self.bundle_id
    }

    pub(super) fn display_name(&self) -> &str {
        &self.display_name
    }

    pub(super) fn pid(&self) -> u32 {
        self.pid
    }

    /// Stable for this retained NSRunningApplication object lifetime; unlike
    /// a PID, it distinguishes replacement instances during one observation.
    pub(super) fn instance_token(&self) -> u64 {
        (&*self.application as *const NSRunningApplication) as usize as u64
    }

    /// Refuse termination unless AppKit still reports the same process
    /// instance as frontmost, with the identity captured from that instance.
    pub(super) fn revalidate(&self) -> Result<(), ()> {
        refresh_main_run_loop()?;
        autoreleasepool(|_| {
            let current = NSWorkspace::sharedWorkspace()
                .frontmostApplication()
                .ok_or(())?;
            let exact_bundle_id = current
                .bundleIdentifier()
                .map(|id| id.to_string())
                .is_some_and(|id| exact_raw_bundle_id(&self.bundle_id, &id));
            if !is_current_target(
                self.application.isTerminated(),
                current.isTerminated(),
                self.application.isEqual(Some(&*current)),
                exact_bundle_id,
            ) {
                return Err(());
            }
            Ok(())
        })
    }

    /// Revalidate the retained process's code-signing evidence independently
    /// from policy eligibility and assignment.
    #[allow(dead_code)]
    pub(super) fn revalidate_code_identity(&self) -> Result<(), ()> {
        revalidate_code_identity(self.code_identity.as_ref(), self.pid, &self.bundle_id)
    }

    /// Capture code-signing evidence away from the latency-sensitive observer
    /// poll, then pin it to this retained AppKit process instance.
    #[allow(dead_code)]
    pub(super) fn capture_code_identity(&mut self) -> Result<(), ()> {
        let evidence = code_identity::Evidence::capture(self.pid, &self.bundle_id)?;
        let retained_pid = u32::try_from(self.application.processIdentifier()).map_err(|_| ())?;
        if self.application.isTerminated() || retained_pid != self.pid {
            return Err(());
        }
        self.code_identity = Some(evidence);
        Ok(())
    }

    /// Force-terminate the exact retained AppKit object after fresh validation.
    pub(super) fn force_terminate(&self) -> Result<(), ()> {
        // Keep the native action fail-closed even if a future caller is added:
        // bundle ID and retained AppKit identity alone are not enough. The
        // captured Security.framework evidence must still match this PID and
        // its current signing identity. This does not establish policy
        // assignment or session eligibility; those remain separate gates.
        self.revalidate_code_identity()?;
        self.revalidate()?;
        autoreleasepool(|_| self.application.forceTerminate().then_some(()).ok_or(()))
    }
}

/// Pump AppKit's owning service-thread run loop before reading time-varying
/// NSRunningApplication properties. The helper calls this immediately before
/// each synchronous foreground capture; revalidation refreshes itself.
pub(super) fn refresh_main_run_loop() -> Result<(), ()> {
    if !NSThread::isMainThread_class() {
        return Err(());
    }
    autoreleasepool(|_| {
        let _workspace = NSWorkspace::sharedWorkspace();
        let run_loop = NSRunLoop::currentRunLoop();
        let deadline = NSDate::dateWithTimeIntervalSinceNow(0.001);
        // SAFETY: this is Foundation's immutable, process-lifetime run-loop mode.
        let default_mode = unsafe { NSDefaultRunLoopMode };
        run_loop
            .runMode_beforeDate(default_mode, &deadline)
            .then_some(())
            .ok_or(())
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn missing_code_identity_cannot_pass_termination_precondition() {
        assert!(super::revalidate_code_identity(None, 42, "com.example.Editor").is_err());
    }

    #[test]
    fn target_revalidation_fails_closed_for_any_mismatch() {
        assert!(super::is_current_target(false, false, true, true));
        assert!(!super::is_current_target(true, false, true, true));
        assert!(!super::is_current_target(false, true, true, true));
        assert!(!super::is_current_target(false, false, false, true));
        assert!(!super::is_current_target(false, false, true, false));
        assert!(super::exact_raw_bundle_id(
            "com.example.Editor",
            "com.example.Editor"
        ));
        assert!(!super::exact_raw_bundle_id(
            "com.example.Editor",
            "com.example.editor"
        ));
    }
}
