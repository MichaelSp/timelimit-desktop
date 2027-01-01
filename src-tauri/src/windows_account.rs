use std::ptr;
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

pub(super) fn account(process: *mut std::ffi::c_void) -> Option<(String, u32)> {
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

pub(super) fn current_sid() -> Option<String> {
    account(unsafe { GetCurrentProcess() }).map(|(sid, _)| sid)
}

pub(super) fn approval(sid: &str, app: &str) -> Option<String> {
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
