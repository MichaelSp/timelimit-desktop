//! Identity matching and enforcement decisions. No observer or termination.
//!
//! Parsed identities are untrusted claims. Only a trusted native verifier may
//! supply a `VerifiedProcessInstance`; this slice deliberately has no public
//! constructor or deserializer for that evidence. The macOS adapter can compare a
//! claim with native boot and process-start timestamps, but deliberately reports
//! supported process coordinates as `UnsupportedApp` until it can independently
//! establish canonical bundle identity. Policy authentication, freshness and
//! atomic instance-bound termination remain unimplemented. An authorization must
//! never be executed as a bare PID kill.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidIdentity {
    AppId,
    Pid,
    BootId,
    CreationId,
}

/// Opaque local policy key, not a path, display name, PID, or proof of identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalAppId(String);

impl CanonicalAppId {
    /// Local syntax: 1..=255 lowercase ASCII letters, digits, dots, underscores
    /// or hyphens, starting with a letter/digit. No trimming or normalization.
    /// Platform-to-policy mapping and the server wire format are not defined here.
    pub fn parse(value: &str) -> Result<Self, InvalidIdentity> {
        if value.is_empty()
            || value.len() > 255
            || !value.as_bytes()[0].is_ascii_alphanumeric()
            || !value.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'_' | b'-')
            })
        {
            return Err(InvalidIdentity::AppId);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A claimed instance, never authority to terminate it. Creation identity must
/// distinguish every reuse of a PID within a boot; boot identity must distinguish
/// boots. Numeric validation alone cannot establish these native guarantees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessInstance {
    app_id: CanonicalAppId,
    pid: u32,
    boot_id: u128,
    creation_id: u128,
}

impl ProcessInstance {
    pub fn new(
        app_id: CanonicalAppId,
        pid: u32,
        boot_id: u128,
        creation_id: u128,
    ) -> Result<Self, InvalidIdentity> {
        if pid == 0 {
            return Err(InvalidIdentity::Pid);
        }
        if boot_id == 0 {
            return Err(InvalidIdentity::BootId);
        }
        if creation_id == 0 {
            return Err(InvalidIdentity::CreationId);
        }
        Ok(Self {
            app_id,
            pid,
            boot_id,
            creation_id,
        })
    }

    pub fn app_id(&self) -> &CanonicalAppId {
        &self.app_id
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn boot_id(&self) -> u128 {
        self.boot_id
    }

    pub fn creation_id(&self) -> u128 {
        self.creation_id
    }
}

/// Reserved for trusted local verification of a currently running supported app.
/// No production code can mint this evidence yet. Not cloneable or deserializable.
///
/// Frontend-like claims cannot be promoted to verified evidence:
/// ```compile_fail
/// use timelimit_enforcement::{CanonicalAppId, ProcessInstance, VerifiedProcessInstance};
/// let claim = ProcessInstance::new(CanonicalAppId::parse("app.example").unwrap(), 42, 1, 2).unwrap();
/// let forged = VerifiedProcessInstance { instance: claim };
/// ```
/// ```compile_fail
/// use timelimit_enforcement::{CanonicalAppId, ProcessInstance, VerifiedProcessInstance};
/// let claim = ProcessInstance::new(CanonicalAppId::parse("app.example").unwrap(), 42, 1, 2).unwrap();
/// let forged: VerifiedProcessInstance = claim.into();
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedProcessInstance {
    instance: ProcessInstance,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Allow,
    Block,
}

/// A trusted policy evaluator's assignment, not a frontend policy selection.
/// This module does not interpret server rules or authenticate policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyAssignment {
    Supported {
        app_id: CanonicalAppId,
        access: Access,
    },
    Missing,
    Unsupported,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verification {
    Current(VerifiedProcessInstance),
    Missing,
    Stale,
    Unknown,
    UnsupportedApp,
}

/// Fail-closed macOS process-coordinate query.
///
/// `libproc` binds the PID to the process start timestamp and `kern.boottime`
/// supplies the boot epoch. Even when both match the claim, this adapter returns
/// [`Verification::UnsupportedApp`]: a claimed canonical app ID is not proof of
/// the running bundle's identity. No production path in this module can mint a
/// [`VerifiedProcessInstance`].
///
/// This query is diagnostic identity groundwork, not a termination primitive.
#[cfg(target_os = "macos")]
pub fn query_macos_process_identity(candidate: &ProcessInstance) -> Verification {
    macos::query_process_identity(candidate)
}

#[cfg(target_os = "macos")]
mod macos {
    use std::{
        io,
        mem::{size_of, MaybeUninit},
        ptr,
    };

    use super::{ProcessInstance, Verification};

    const MICROSECONDS_PER_SECOND: u128 = 1_000_000;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct NativeCoordinates {
        boot_id: u128,
        creation_id: u128,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum QueryFailure {
        Missing,
        Unknown,
    }

    pub(super) fn query_process_identity(candidate: &ProcessInstance) -> Verification {
        classify(candidate, native_coordinates(candidate.pid()))
    }

    fn classify(
        candidate: &ProcessInstance,
        native: Result<NativeCoordinates, QueryFailure>,
    ) -> Verification {
        let native = match native {
            Ok(native) => native,
            Err(QueryFailure::Missing) => return Verification::Missing,
            Err(QueryFailure::Unknown) => return Verification::Unknown,
        };

        if native.boot_id != candidate.boot_id() || native.creation_id != candidate.creation_id() {
            return Verification::Stale;
        }

        // Matching native coordinates do not establish the claimed app ID.
        Verification::UnsupportedApp
    }

    fn native_coordinates(pid: u32) -> Result<NativeCoordinates, QueryFailure> {
        let pid = i32::try_from(pid).map_err(|_| QueryFailure::Missing)?;
        let boot_id = boot_id()?;
        let creation_id = process_creation_id(pid)?;
        Ok(NativeCoordinates {
            boot_id,
            creation_id,
        })
    }

    fn boot_id() -> Result<u128, QueryFailure> {
        let mut boot_time = MaybeUninit::<libc::timeval>::uninit();
        let mut size = size_of::<libc::timeval>();
        // SAFETY: `kern.boottime` is a read-only sysctl documented to return one
        // `timeval`; the buffer and length point to live, correctly sized values.
        let result = unsafe {
            libc::sysctlbyname(
                c"kern.boottime".as_ptr(),
                boot_time.as_mut_ptr().cast(),
                &mut size,
                ptr::null_mut(),
                0,
            )
        };
        if result != 0 || size != size_of::<libc::timeval>() {
            return Err(QueryFailure::Unknown);
        }
        // SAFETY: a successful exact-size sysctl call initialized the buffer.
        let boot_time = unsafe { boot_time.assume_init() };
        timestamp_id(boot_time.tv_sec, boot_time.tv_usec).ok_or(QueryFailure::Unknown)
    }

    fn process_creation_id(pid: i32) -> Result<u128, QueryFailure> {
        let mut info = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        let expected =
            i32::try_from(size_of::<libc::proc_bsdinfo>()).map_err(|_| QueryFailure::Unknown)?;
        // SAFETY: `info` is a writable buffer of the exact size requested for
        // `PROC_PIDTBSDINFO`; it is read only after an exact-size result.
        let bytes = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                expected,
            )
        };
        if bytes <= 0 {
            return match io::Error::last_os_error().raw_os_error() {
                Some(libc::ESRCH) => Err(QueryFailure::Missing),
                _ => Err(QueryFailure::Unknown),
            };
        }
        if bytes != expected {
            return Err(QueryFailure::Unknown);
        }
        // SAFETY: `proc_pidinfo` reported that it initialized the whole buffer.
        let info = unsafe { info.assume_init() };
        if info.pbi_pid != pid as u32 {
            return Err(QueryFailure::Unknown);
        }
        timestamp_id(info.pbi_start_tvsec, info.pbi_start_tvusec).ok_or(QueryFailure::Unknown)
    }

    fn timestamp_id<S, U>(seconds: S, microseconds: U) -> Option<u128>
    where
        S: TryInto<u128>,
        U: TryInto<u128>,
    {
        let seconds = seconds.try_into().ok()?;
        let microseconds = microseconds.try_into().ok()?;
        if seconds == 0 || microseconds >= MICROSECONDS_PER_SECOND {
            return None;
        }
        seconds
            .checked_mul(MICROSECONDS_PER_SECOND)?
            .checked_add(microseconds)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::CanonicalAppId;

        fn candidate() -> ProcessInstance {
            ProcessInstance::new(
                CanonicalAppId::parse("app.example").unwrap(),
                42,
                1_700_000_000_123_456,
                1_700_000_100_654_321,
            )
            .unwrap()
        }

        #[test]
        fn timestamp_ids_are_canonical_and_checked() {
            assert_eq!(timestamp_id(1_u64, 0_u64), Some(1_000_000));
            assert_eq!(timestamp_id(1_u64, 999_999_u64), Some(1_999_999));
            assert_eq!(timestamp_id(0_u64, 1_u64), None);
            assert_eq!(timestamp_id(1_u64, 1_000_000_u64), None);
            assert_eq!(timestamp_id(-1_i64, 0_i32), None);
            assert_eq!(timestamp_id(1_i64, -1_i32), None);
        }

        #[test]
        fn exact_native_coordinates_still_do_not_verify_app_identity() {
            let candidate = candidate();
            assert_eq!(
                classify(
                    &candidate,
                    Ok(NativeCoordinates {
                        boot_id: candidate.boot_id(),
                        creation_id: candidate.creation_id(),
                    })
                ),
                Verification::UnsupportedApp
            );
        }

        #[test]
        fn changed_native_coordinates_are_stale() {
            let candidate = candidate();
            for native in [
                NativeCoordinates {
                    boot_id: candidate.boot_id() + 1,
                    creation_id: candidate.creation_id(),
                },
                NativeCoordinates {
                    boot_id: candidate.boot_id(),
                    creation_id: candidate.creation_id() + 1,
                },
            ] {
                assert_eq!(classify(&candidate, Ok(native)), Verification::Stale);
            }
        }

        #[test]
        fn native_query_failures_never_produce_evidence() {
            let candidate = candidate();
            assert_eq!(
                classify(&candidate, Err(QueryFailure::Missing)),
                Verification::Missing
            );
            assert_eq!(
                classify(&candidate, Err(QueryFailure::Unknown)),
                Verification::Unknown
            );
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InactiveReason {
    MissingPolicy,
    UnsupportedPolicy,
    MissingTarget,
    MissingVerification,
    StaleVerification,
    UnknownIdentity,
    UnsupportedApp,
    AppMismatch,
    InstanceMismatch,
}

/// Immutable, single-use decision output. Contains the exact verified instance,
/// never an executable path. Future adapters must bind termination to this whole
/// identity and revalidate policy/freshness at execution, avoiding PID reuse races.
///
/// ```compile_fail
/// use timelimit_enforcement::{CanonicalAppId, ProcessInstance, TerminationAuthorization};
/// let claim = ProcessInstance::new(CanonicalAppId::parse("app.example").unwrap(), 42, 1, 2).unwrap();
/// let forged = TerminationAuthorization { instance: claim };
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct TerminationAuthorization {
    instance: ProcessInstance,
}

impl TerminationAuthorization {
    pub fn instance(&self) -> &ProcessInstance {
        &self.instance
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(TerminationAuthorization),
    /// Degraded/non-active, not unrestricted access. Carries no kill target.
    Inactive(InactiveReason),
}

/// Consumes current verification evidence. Neither a candidate nor policy alone
/// authorizes termination. Missing/unsupported/stale/mismatched data never allows
/// access or returns a termination target, including for an Allow assignment.
pub fn evaluate(
    policy: &PolicyAssignment,
    candidate: Option<&ProcessInstance>,
    verification: Verification,
) -> Decision {
    let (app_id, access) = match policy {
        PolicyAssignment::Supported { app_id, access } => (app_id, access),
        PolicyAssignment::Missing => return Decision::Inactive(InactiveReason::MissingPolicy),
        PolicyAssignment::Unsupported => {
            return Decision::Inactive(InactiveReason::UnsupportedPolicy)
        }
    };
    let Some(candidate) = candidate else {
        return Decision::Inactive(InactiveReason::MissingTarget);
    };
    let verified = match verification {
        Verification::Current(verified) => verified,
        Verification::Missing => return Decision::Inactive(InactiveReason::MissingVerification),
        Verification::Stale => return Decision::Inactive(InactiveReason::StaleVerification),
        Verification::Unknown => return Decision::Inactive(InactiveReason::UnknownIdentity),
        Verification::UnsupportedApp => return Decision::Inactive(InactiveReason::UnsupportedApp),
    };
    if candidate.app_id() != app_id || verified.instance.app_id() != app_id {
        return Decision::Inactive(InactiveReason::AppMismatch);
    }
    if candidate != &verified.instance {
        return Decision::Inactive(InactiveReason::InstanceMismatch);
    }
    match access {
        Access::Allow => Decision::Allow,
        Access::Block => Decision::Deny(TerminationAuthorization {
            instance: verified.instance,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(value: &str) -> CanonicalAppId {
        CanonicalAppId::parse(value).unwrap()
    }

    fn instance() -> ProcessInstance {
        ProcessInstance::new(app("app.example"), 42, 100, 200).unwrap()
    }

    fn policy(access: Access) -> PolicyAssignment {
        PolicyAssignment::Supported {
            app_id: app("app.example"),
            access,
        }
    }

    // Test-only trust seam. Not a native identity verifier.
    fn current(instance: ProcessInstance) -> Verification {
        Verification::Current(VerifiedProcessInstance { instance })
    }

    #[test]
    fn block_returns_only_the_exact_verified_instance() {
        let candidate = instance();
        let decision = evaluate(
            &policy(Access::Block),
            Some(&candidate),
            current(candidate.clone()),
        );
        let Decision::Deny(authorization) = decision else {
            panic!("expected verified termination authorization");
        };
        assert_eq!(authorization.instance(), &candidate);
        assert_eq!(authorization.instance().pid(), 42);
        assert_eq!(authorization.instance().boot_id(), 100);
        assert_eq!(authorization.instance().creation_id(), 200);
        assert_eq!(authorization.instance().app_id().as_str(), "app.example");
    }

    #[test]
    fn matching_allow_assignment_returns_no_termination_target() {
        let candidate = instance();
        assert_eq!(
            evaluate(
                &policy(Access::Allow),
                Some(&candidate),
                current(candidate.clone())
            ),
            Decision::Allow
        );
    }

    #[test]
    fn mismatches_never_allow_or_authorize_termination() {
        let original = instance();
        for access in [Access::Allow, Access::Block] {
            for (changed, reason) in [
                (
                    ProcessInstance::new(app("other.app"), 42, 100, 200).unwrap(),
                    InactiveReason::AppMismatch,
                ),
                (
                    ProcessInstance::new(app("app.example"), 43, 100, 200).unwrap(),
                    InactiveReason::InstanceMismatch,
                ),
                (
                    ProcessInstance::new(app("app.example"), 42, 101, 200).unwrap(),
                    InactiveReason::InstanceMismatch,
                ),
                (
                    ProcessInstance::new(app("app.example"), 42, 100, 201).unwrap(),
                    InactiveReason::InstanceMismatch,
                ),
            ] {
                // Covers changed current identity and forged/stale candidate.
                assert_eq!(
                    evaluate(&policy(access), Some(&original), current(changed.clone())),
                    Decision::Inactive(reason)
                );
                assert_eq!(
                    evaluate(&policy(access), Some(&changed), current(original.clone())),
                    Decision::Inactive(reason)
                );
            }
            let wrong_policy = PolicyAssignment::Supported {
                app_id: app("other.app"),
                access,
            };
            assert_eq!(
                evaluate(&wrong_policy, Some(&original), current(original.clone())),
                Decision::Inactive(InactiveReason::AppMismatch)
            );
        }
    }

    #[test]
    fn degraded_inputs_are_explicit_and_never_produce_targets() {
        let candidate = instance();
        for access in [Access::Allow, Access::Block] {
            for (verification, reason) in [
                (Verification::Missing, InactiveReason::MissingVerification),
                (Verification::Stale, InactiveReason::StaleVerification),
                (Verification::Unknown, InactiveReason::UnknownIdentity),
                (Verification::UnsupportedApp, InactiveReason::UnsupportedApp),
            ] {
                assert_eq!(
                    evaluate(&policy(access), Some(&candidate), verification),
                    Decision::Inactive(reason)
                );
            }
            assert_eq!(
                evaluate(&policy(access), None, current(candidate.clone())),
                Decision::Inactive(InactiveReason::MissingTarget)
            );
        }
        for (policy, reason) in [
            (PolicyAssignment::Missing, InactiveReason::MissingPolicy),
            (
                PolicyAssignment::Unsupported,
                InactiveReason::UnsupportedPolicy,
            ),
        ] {
            assert_eq!(
                evaluate(&policy, Some(&candidate), current(candidate.clone())),
                Decision::Inactive(reason)
            );
        }
    }

    #[test]
    fn malformed_identifiers_are_rejected_without_normalization() {
        for value in [
            "",
            " app.example",
            "app.example ",
            "App.Example",
            "/bin/app",
            "C:\\app.exe",
            "app/name",
            "app\0name",
            "app\nname",
            "ápp",
            "-app",
            ".app",
            "*",
        ] {
            assert_eq!(CanonicalAppId::parse(value), Err(InvalidIdentity::AppId));
        }
        assert!(CanonicalAppId::parse(&"a".repeat(255)).is_ok());
        assert_eq!(
            CanonicalAppId::parse(&"a".repeat(256)),
            Err(InvalidIdentity::AppId)
        );
        for (pid, boot_id, creation_id, error) in [
            (0, 100, 200, InvalidIdentity::Pid),
            (42, 0, 200, InvalidIdentity::BootId),
            (42, 100, 0, InvalidIdentity::CreationId),
        ] {
            assert_eq!(
                ProcessInstance::new(app("app.example"), pid, boot_id, creation_id),
                Err(error)
            );
        }
    }
}
