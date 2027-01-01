//! Local administrator opt-in for the Windows prototype. The approved installation
//! tree must stay administrator-managed. A digest alone cannot authenticate a
//! running image in a directory an unprivileged user can replace.
use super::windows_decisions::parse;
use sha2::{Digest, Sha256};
use std::{fs::OpenOptions, io::Read, os::windows::fs::OpenOptionsExt, ptr};
use windows::Win32::Foundation::HANDLE;
use windows_sys::Win32::{
    Foundation::CloseHandle,
    Security::{
        GetLengthSid, GetTokenInformation, TokenSessionId, TokenUser, TOKEN_QUERY, TOKEN_USER,
    },
    System::{
        Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ},
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

fn account(process: *mut std::ffi::c_void) -> Option<(String, u32)> {
    let mut token = ptr::null_mut();
    let mut user = [0usize; 128];
    let mut session = 0u32;
    let mut size = 0;
    // The aligned buffer holds TOKEN_USER plus its inline variable-length SID.
    unsafe {
        if OpenProcessToken(process, TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let ok = GetTokenInformation(
            token,
            TokenUser,
            user.as_mut_ptr().cast(),
            std::mem::size_of_val(&user) as u32,
            &mut size,
        ) != 0
            && GetTokenInformation(
                token,
                TokenSessionId,
                (&mut session as *mut u32).cast(),
                4,
                &mut size,
            ) != 0;
        CloseHandle(token);
        if !ok || session == 0 {
            return None;
        }
        let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let bytes = std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize);
        Some((bytes.iter().map(|b| format!("{b:02x}")).collect(), session))
    }
}

fn approval(sid: &str, app: &str) -> Option<String> {
    let key: Vec<u16> = format!(r"SOFTWARE\TimeLimitDesktop\Approved\{sid}")
        .encode_utf16()
        .chain([0])
        .collect();
    let name: Vec<u16> = app.encode_utf16().chain([0]).collect();
    let mut data = [0u16; 4096];
    let mut size = std::mem::size_of_val(&data) as u32;
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            data.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if result != 0 || size < 2 || size % 2 != 0 {
        return None;
    }
    String::from_utf16(&data[..size as usize / 2 - 1]).ok()
}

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
