//! Local administrator opt-in for the Windows prototype. The approved installation
//! tree must stay administrator-managed. A digest alone cannot authenticate a
//! running image in a directory an unprivileged user can replace.
use super::windows_account::{account, approval};
use super::windows_decisions::parse;
use sha2::{Digest, Sha256};
use std::{fs::OpenOptions, io::Read, os::windows::fs::OpenOptionsExt};
use windows::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Threading::GetCurrentProcess;

// Only cache the last validated execution. The caller still rechecks the OS
// token, registry approval and file metadata on every foreground sample.
#[derive(PartialEq)]
struct CheckedImage {
    path: String,
    created: u64,
    digest: String,
    modified: std::time::SystemTime,
    length: u64,
}

thread_local! {
    static LAST_IMAGE: std::cell::RefCell<Option<CheckedImage>> = const { std::cell::RefCell::new(None) };
}

pub(super) fn approved(handle: HANDLE, app: &str, path: &str, created: u64) -> Option<()> {
    let owner = account(handle.0)?;
    if owner != account(unsafe { GetCurrentProcess() })? {
        return None;
    }
    let expected = parse(&approval(&owner.0, app)?, path, created)?;
    // Deny concurrent write/delete opens while reading; do not follow a leaf symlink.
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(0x00200000)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > 512 * 1024 * 1024 {
        return None;
    }
    let image = CheckedImage {
        path: path.to_owned(),
        created,
        digest: expected,
        modified: meta.modified().ok()?,
        length: meta.len(),
    };
    if LAST_IMAGE.with(|last| last.borrow().as_ref() == Some(&image)) {
        return Some(());
    }
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let n = file.read(&mut buffer).ok()?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
    }
    if format!("{:x}", digest.finalize()) != image.digest {
        return None;
    }
    LAST_IMAGE.with(|last| *last.borrow_mut() = Some(image));
    Some(())
}
