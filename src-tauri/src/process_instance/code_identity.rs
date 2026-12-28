//! Private, non-authorizing code-signing evidence for one observed macOS PID.
//! No path, Security.framework dictionary, or raw requirement leaves this module.

use sha2::{Digest, Sha256};
use std::{
    ffi::CStr,
    mem::MaybeUninit,
    os::raw::{c_char, c_int, c_void},
};

type CFTypeRef = *const c_void;
type CFMutableTypeRef = *mut c_void;
type CFIndex = isize;
type CFStringEncoding = u32;
type CFNumberType = c_int;
type OSStatus = i32;

const K_CF_STRING_ENCODING_UTF8: CFStringEncoding = 0x0800_0100;
const K_CF_NUMBER_SINT32_TYPE: CFNumberType = 3;
const K_SEC_CS_SIGNING_INFORMATION: u32 = 1 << 1;
const K_SEC_CS_REQUIREMENT_INFORMATION: u32 = 1 << 2;
const K_SEC_CODE_SIGNATURE_ADHOC: u32 = 0x0002;
const ERR_SEC_CS_UNSIGNED: OSStatus = -67062;
const PROC_PIDTBSDINFO: c_int = 3;
const MAX_IDENTITY_STRING_BYTES: usize = 4_096;
const MAX_REQUIREMENT_BYTES: usize = 64 * 1_024;

#[link(name = "Security", kind = "framework")]
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kSecGuestAttributePid: CFTypeRef;
    static kSecCodeInfoIdentifier: CFTypeRef;
    static kSecCodeInfoTeamIdentifier: CFTypeRef;
    static kSecCodeInfoFlags: CFTypeRef;
    static kSecCodeInfoDesignatedRequirement: CFTypeRef;

    fn SecCodeCopyGuestWithAttributes(
        host: CFTypeRef,
        attributes: CFTypeRef,
        flags: u32,
        guest: *mut CFMutableTypeRef,
    ) -> OSStatus;
    fn SecCodeCheckValidity(code: CFTypeRef, flags: u32, requirement: CFTypeRef) -> OSStatus;
    fn SecCodeCopySigningInformation(
        code: CFTypeRef,
        flags: u32,
        information: *mut CFMutableTypeRef,
    ) -> OSStatus;
    fn SecRequirementCopyData(
        requirement: CFTypeRef,
        flags: u32,
        data: *mut CFMutableTypeRef,
    ) -> OSStatus;

    fn CFNumberCreate(
        allocator: CFTypeRef,
        number_type: CFNumberType,
        value: *const c_void,
    ) -> CFMutableTypeRef;
    fn CFNumberGetValue(number: CFTypeRef, number_type: CFNumberType, value: *mut c_void) -> bool;
    fn CFDictionaryCreateMutable(
        allocator: CFTypeRef,
        capacity: CFIndex,
        key_callbacks: CFTypeRef,
        value_callbacks: CFTypeRef,
    ) -> CFMutableTypeRef;
    fn CFDictionarySetValue(dictionary: CFMutableTypeRef, key: CFTypeRef, value: CFTypeRef);
    fn CFDictionaryGetValue(dictionary: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
    fn CFStringGetLength(string: CFTypeRef) -> CFIndex;
    fn CFStringGetMaximumSizeForEncoding(length: CFIndex, encoding: CFStringEncoding) -> CFIndex;
    fn CFStringGetCString(
        string: CFTypeRef,
        buffer: *mut c_char,
        buffer_size: CFIndex,
        encoding: CFStringEncoding,
    ) -> bool;
    fn CFDataGetLength(data: CFTypeRef) -> CFIndex;
    fn CFDataGetBytePtr(data: CFTypeRef) -> *const u8;
    fn CFRelease(value: CFTypeRef);

    #[link_name = "kCFTypeDictionaryKeyCallBacks"]
    static CF_TYPE_DICTIONARY_KEY_CALLBACKS: c_void;
    #[link_name = "kCFTypeDictionaryValueCallBacks"]
    static CF_TYPE_DICTIONARY_VALUE_CALLBACKS: c_void;
}

#[link(name = "proc")]
unsafe extern "C" {
    fn proc_pidinfo(pid: c_int, flavor: c_int, arg: u64, buffer: *mut c_void, size: c_int)
        -> c_int;
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct ProcBsdInfo {
    flags: u32,
    status: u32,
    xstatus: u32,
    pid: u32,
    ppid: u32,
    uid: u32,
    gid: u32,
    ruid: u32,
    rgid: u32,
    svuid: u32,
    svgid: u32,
    reserved: u32,
    comm: [c_char; 16],
    name: [c_char; 32],
    nfiles: u32,
    pgid: u32,
    pjobc: u32,
    e_tdev: u32,
    e_tpgid: u32,
    nice: i32,
    start_sec: u64,
    start_usec: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ProcessIdentity {
    pid: u32,
    uid: u32,
    start_sec: u64,
    start_usec: u64,
}

#[derive(Clone, PartialEq, Eq)]
enum SignatureStatus {
    Valid,
    AdHoc,
    Unsigned,
    Unavailable,
    Invalid(OSStatus),
}

/// Deliberately private and non-serializable. Fields contain only stable identity
/// values and a digest, never a filesystem path or raw signing metadata.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Evidence {
    process: ProcessIdentity,
    app_identifier: Option<String>,
    team_id: Option<String>,
    signature_status: SignatureStatus,
    designated_requirement_sha256: Option<[u8; 32]>,
}

struct CfOwned(CFMutableTypeRef);

impl Drop for CfOwned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this wrapper owns a +1 CoreFoundation reference.
            unsafe { CFRelease(self.0) };
        }
    }
}

impl Evidence {
    pub(super) fn capture(pid: u32, expected_bundle_id: &str) -> Result<Self, ()> {
        Self::capture_process(pid, Some(expected_bundle_id))
    }

    fn capture_process(pid: u32, expected_bundle_id: Option<&str>) -> Result<Self, ()> {
        with_validated_bundle_id(expected_bundle_id, |expected_bundle_id| {
            Self::capture_validated_process(pid, expected_bundle_id)
        })
    }

    fn capture_validated_process(pid: u32, expected_bundle_id: Option<&str>) -> Result<Self, ()> {
        let before = process_identity(pid)?;
        // The foreground observer runs as the monitored user's LaunchAgent.
        if !same_uid(before.uid, unsafe { libc::geteuid() }) {
            return Err(());
        }
        let code = match code_for_pid(pid) {
            Ok(code) => code,
            Err(()) => {
                let after = process_identity(pid)?;
                if before != after {
                    return Err(());
                }
                return Ok(Self {
                    process: after,
                    app_identifier: expected_bundle_id.map(str::to_owned),
                    team_id: None,
                    signature_status: SignatureStatus::Unavailable,
                    designated_requirement_sha256: None,
                });
            }
        };
        // Apple requires successful dynamic validation before signing information
        // can be treated as valid. Unsigned and invalid states remain explicit.
        let validity = unsafe { SecCodeCheckValidity(code.0, 0, std::ptr::null()) };
        let mut evidence = if validity == ERR_SEC_CS_UNSIGNED {
            Self {
                process: before,
                app_identifier: expected_bundle_id.map(str::to_owned),
                team_id: None,
                signature_status: SignatureStatus::Unsigned,
                designated_requirement_sha256: None,
            }
        } else if validity != 0 {
            Self {
                process: before,
                app_identifier: expected_bundle_id.map(str::to_owned),
                team_id: None,
                signature_status: SignatureStatus::Invalid(validity),
                designated_requirement_sha256: None,
            }
        } else {
            let info = signing_information(code.0)?;
            let identifier = dictionary_string(info.0, unsafe { kSecCodeInfoIdentifier })?;
            if expected_bundle_id.is_some_and(|expected| identifier != expected) {
                return Err(());
            }
            let flags = dictionary_u32(info.0, unsafe { kSecCodeInfoFlags }).ok_or(())?;
            let team_id =
                dictionary_string_optional(info.0, unsafe { kSecCodeInfoTeamIdentifier })?;
            let requirement =
                dictionary_get(info.0, unsafe { kSecCodeInfoDesignatedRequirement }).ok_or(())?;
            let designated_requirement_sha256 = Some(requirement_hash(requirement)?);
            Self {
                process: before,
                app_identifier: Some(identifier),
                team_id,
                signature_status: if flags & K_SEC_CODE_SIGNATURE_ADHOC != 0 {
                    SignatureStatus::AdHoc
                } else {
                    SignatureStatus::Valid
                },
                designated_requirement_sha256,
            }
        };

        // Avoid pinning evidence if the PID exited or was reused during lookup.
        let after = process_identity(pid)?;
        if before != after {
            return Err(());
        }
        evidence.process = after;
        Ok(evidence)
    }

    pub(super) fn revalidate(&self, pid: u32, expected_bundle_id: &str) -> Result<(), ()> {
        let current = Self::capture(pid, expected_bundle_id)?;
        if self == &current && is_revalidatable_status(&self.signature_status) {
            Ok(())
        } else {
            Err(())
        }
    }
}

fn is_revalidatable_status(status: &SignatureStatus) -> bool {
    matches!(status, SignatureStatus::Valid | SignatureStatus::AdHoc)
}

fn same_uid(process_uid: u32, expected_uid: u32) -> bool {
    process_uid == expected_uid
}

fn validate_expected_bundle_id(expected_bundle_id: Option<&str>) -> Result<Option<&str>, ()> {
    match expected_bundle_id {
        Some(bundle_id)
            if !bundle_id.is_empty() && bundle_id.len() <= MAX_IDENTITY_STRING_BYTES =>
        {
            Ok(Some(bundle_id))
        }
        Some(_) => Err(()),
        None => Ok(None),
    }
}

fn with_validated_bundle_id<T>(
    expected_bundle_id: Option<&str>,
    capture: impl FnOnce(Option<&str>) -> Result<T, ()>,
) -> Result<T, ()> {
    let expected_bundle_id = validate_expected_bundle_id(expected_bundle_id)?;
    capture(expected_bundle_id)
}

fn checked_metadata_length(length: CFIndex, maximum: usize) -> Result<usize, ()> {
    if length <= 0 {
        return Err(());
    }
    let length = usize::try_from(length).map_err(|_| ())?;
    (length <= maximum).then_some(length).ok_or(())
}

fn process_identity(pid: u32) -> Result<ProcessIdentity, ()> {
    let mut info = MaybeUninit::<ProcBsdInfo>::zeroed();
    let result = unsafe {
        proc_pidinfo(
            i32::try_from(pid).map_err(|_| ())?,
            PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            i32::try_from(std::mem::size_of::<ProcBsdInfo>()).map_err(|_| ())?,
        )
    };
    if result != std::mem::size_of::<ProcBsdInfo>() as c_int {
        return Err(());
    }
    let info = unsafe { info.assume_init() };
    if info.pid != pid || info.start_sec == 0 {
        return Err(());
    }
    Ok(ProcessIdentity {
        pid,
        uid: info.uid,
        start_sec: info.start_sec,
        start_usec: info.start_usec,
    })
}

fn code_for_pid(pid: u32) -> Result<CfOwned, ()> {
    let pid_value = i32::try_from(pid).map_err(|_| ())?;
    let pid_number = unsafe {
        CFNumberCreate(
            std::ptr::null(),
            K_CF_NUMBER_SINT32_TYPE,
            (&pid_value as *const i32).cast(),
        )
    };
    if pid_number.is_null() {
        return Err(());
    }
    let pid_number = CfOwned(pid_number);
    let dictionary = unsafe {
        CFDictionaryCreateMutable(
            std::ptr::null(),
            1,
            (&CF_TYPE_DICTIONARY_KEY_CALLBACKS as *const c_void).cast(),
            (&CF_TYPE_DICTIONARY_VALUE_CALLBACKS as *const c_void).cast(),
        )
    };
    if dictionary.is_null() {
        return Err(());
    }
    let dictionary = CfOwned(dictionary);
    unsafe { CFDictionarySetValue(dictionary.0, kSecGuestAttributePid, pid_number.0) };
    let mut guest = std::ptr::null_mut();
    if unsafe { SecCodeCopyGuestWithAttributes(std::ptr::null(), dictionary.0, 0, &mut guest) } != 0
        || guest.is_null()
    {
        return Err(());
    }
    Ok(CfOwned(guest))
}

fn signing_information(code: CFTypeRef) -> Result<CfOwned, ()> {
    let mut information = std::ptr::null_mut();
    let flags = K_SEC_CS_SIGNING_INFORMATION | K_SEC_CS_REQUIREMENT_INFORMATION;
    if unsafe { SecCodeCopySigningInformation(code, flags, &mut information) } != 0
        || information.is_null()
    {
        return Err(());
    }
    Ok(CfOwned(information))
}

fn dictionary_get(dictionary: CFTypeRef, key: CFTypeRef) -> Option<CFTypeRef> {
    let value = unsafe { CFDictionaryGetValue(dictionary, key) };
    (!value.is_null()).then_some(value)
}

fn dictionary_string(dictionary: CFTypeRef, key: CFTypeRef) -> Result<String, ()> {
    cf_string(dictionary_get(dictionary, key).ok_or(())?)
}

fn dictionary_string_optional(dictionary: CFTypeRef, key: CFTypeRef) -> Result<Option<String>, ()> {
    dictionary_get(dictionary, key).map(cf_string).transpose()
}

fn dictionary_u32(dictionary: CFTypeRef, key: CFTypeRef) -> Option<u32> {
    let number = dictionary_get(dictionary, key)?;
    let mut value = 0i32;
    (unsafe {
        CFNumberGetValue(
            number,
            K_CF_NUMBER_SINT32_TYPE,
            (&mut value as *mut i32).cast(),
        )
    })
    .then(|| value as u32)
}

fn cf_string(value: CFTypeRef) -> Result<String, ()> {
    let length = unsafe { CFStringGetLength(value) };
    let capacity = unsafe { CFStringGetMaximumSizeForEncoding(length, K_CF_STRING_ENCODING_UTF8) };
    let capacity = checked_metadata_length(capacity, MAX_IDENTITY_STRING_BYTES)?;
    let mut buffer = vec![0u8; capacity.checked_add(1).ok_or(())?];
    if !unsafe {
        CFStringGetCString(
            value,
            buffer.as_mut_ptr().cast(),
            CFIndex::try_from(buffer.len()).map_err(|_| ())?,
            K_CF_STRING_ENCODING_UTF8,
        )
    } {
        return Err(());
    }
    let text = unsafe { CStr::from_ptr(buffer.as_ptr().cast()) }
        .to_str()
        .map_err(|_| ())?;
    if text.is_empty() {
        Err(())
    } else {
        Ok(text.to_owned())
    }
}

fn requirement_hash(requirement: CFTypeRef) -> Result<[u8; 32], ()> {
    let mut data = std::ptr::null_mut();
    if unsafe { SecRequirementCopyData(requirement, 0, &mut data) } != 0 || data.is_null() {
        return Err(());
    }
    let data = CfOwned(data);
    let length = unsafe { CFDataGetLength(data.0) };
    let bytes = unsafe { CFDataGetBytePtr(data.0) };
    let length = checked_metadata_length(length, MAX_REQUIREMENT_BYTES)?;
    if bytes.is_null() {
        return Err(());
    }
    let bytes = unsafe { std::slice::from_raw_parts(bytes, length) };
    Ok(Sha256::digest(bytes).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revalidation_rejects_identity_and_status_mismatches() {
        let process = ProcessIdentity {
            pid: 12,
            uid: 501,
            start_sec: 100,
            start_usec: 7,
        };
        let baseline = Evidence {
            process,
            app_identifier: Some("com.example.Editor".to_owned()),
            team_id: Some("ABCDE12345".to_owned()),
            signature_status: SignatureStatus::Valid,
            designated_requirement_sha256: Some([1; 32]),
        };
        assert!(
            baseline
                != Evidence {
                    process: ProcessIdentity {
                        start_sec: 101,
                        ..process
                    },
                    ..baseline.clone()
                }
        );
        assert!(
            baseline
                != Evidence {
                    process: ProcessIdentity {
                        uid: 502,
                        ..process
                    },
                    ..baseline.clone()
                }
        );
        assert!(
            baseline
                != Evidence {
                    app_identifier: Some("com.example.Other".to_owned()),
                    ..baseline.clone()
                }
        );
        assert!(
            baseline
                != Evidence {
                    team_id: None,
                    ..baseline.clone()
                }
        );
        assert!(
            baseline
                != Evidence {
                    designated_requirement_sha256: Some([2; 32]),
                    ..baseline.clone()
                }
        );
        assert!(
            baseline
                != Evidence {
                    signature_status: SignatureStatus::Invalid(-67050),
                    ..baseline.clone()
                }
        );
        assert!(matches!(
            SignatureStatus::Unsigned,
            SignatureStatus::Unsigned
        ));
        assert!(matches!(SignatureStatus::AdHoc, SignatureStatus::AdHoc));
        assert!(is_revalidatable_status(&SignatureStatus::Valid));
        assert!(is_revalidatable_status(&SignatureStatus::AdHoc));
        assert!(!is_revalidatable_status(&SignatureStatus::Unsigned));
        assert!(!is_revalidatable_status(&SignatureStatus::Unavailable));
        assert!(!is_revalidatable_status(&SignatureStatus::Invalid(-67062)));
        assert!(same_uid(501, 501));
        assert!(!same_uid(501, 502));
        assert_eq!(checked_metadata_length(10, 10), Ok(10));
        assert!(checked_metadata_length(11, 10).is_err());
        assert!(checked_metadata_length(0, 10).is_err());
        let bundle_id = "com.example.Editor";
        let validated = validate_expected_bundle_id(Some(bundle_id))
            .unwrap()
            .unwrap();
        assert!(std::ptr::eq(bundle_id, validated));
        assert!(validate_expected_bundle_id(Some("")).is_err());
        let oversized_bundle_id = "x".repeat(MAX_IDENTITY_STRING_BYTES + 1);
        assert!(validate_expected_bundle_id(Some(&oversized_bundle_id)).is_err());
        let capture_called = std::cell::Cell::new(false);
        let result = with_validated_bundle_id(Some(&oversized_bundle_id), |bundle_id| {
            capture_called.set(true);
            Ok(bundle_id.map(str::to_owned))
        });
        assert!(result.is_err());
        assert!(!capture_called.get());
        assert!(matches!(
            SignatureStatus::Invalid(-67062),
            SignatureStatus::Invalid(_)
        ));
    }

    #[test]
    fn native_process_code_identity_is_revalidated_when_signed() {
        use std::process::{Child, Command, Stdio};

        // Intel macOS can run unsigned Cargo test binaries. Use a signed
        // system executable and keep it alive on an empty pipe instead.
        struct SignedFixture(Child);
        impl Drop for SignedFixture {
            fn drop(&mut self) {
                // wait closes the child's stdin first, so cat sees EOF even
                // if an assertion panics and unwinds the test.
                let _ = self.0.wait();
            }
        }
        let fixture = SignedFixture(
            Command::new("/bin/cat")
                .stdin(Stdio::piped())
                .spawn()
                .expect("start signed macOS fixture"),
        );
        let pid = fixture.0.id();
        let started = std::time::Instant::now();
        let evidence = Evidence::capture_process(pid, None).expect("native process identity");
        let capture_elapsed = started.elapsed();
        assert!(matches!(
            evidence.signature_status,
            SignatureStatus::Valid | SignatureStatus::AdHoc
        ));
        let identifier = evidence
            .app_identifier
            .as_deref()
            .expect("signed identifier");
        let revalidate_started = std::time::Instant::now();
        evidence
            .revalidate(pid, identifier)
            .expect("same process evidence remains stable");
        eprintln!(
            "native code identity timings: capture={capture_elapsed:?}, revalidate={:?}",
            revalidate_started.elapsed()
        );
    }
}
