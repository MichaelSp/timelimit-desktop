//! Require an explicit unlocked state in the worker's active console session.
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSActive, WTSFreeMemory, WTSGetActiveConsoleSessionId,
    WTSQuerySessionInformationW, WTSSessionInfoEx, WTSINFOEXW, WTS_CURRENT_SERVER_HANDLE,
    WTS_SESSIONSTATE_UNLOCK,
};

fn unlocked(session: u32, info: &WTSINFOEXW) -> bool {
    if info.Level != 1 || session == 0 || session == u32::MAX {
        return false;
    }
    // Level 1 identifies this member of the WTS information union.
    let details = unsafe { &info.Data.WTSInfoExLevel1 };
    details.SessionId == session
        && details.SessionState == WTSActive
        && details.SessionFlags == WTS_SESSIONSTATE_UNLOCK as i32
}

pub(super) fn active_console_unlocked() -> bool {
    let mut session = 0;
    let mut data = std::ptr::null_mut();
    let mut size = 0;
    unsafe {
        if ProcessIdToSessionId(std::process::id(), &mut session) == 0
            || session != WTSGetActiveConsoleSessionId()
            || WTSQuerySessionInformationW(
                WTS_CURRENT_SERVER_HANDLE,
                session,
                WTSSessionInfoEx,
                &mut data,
                &mut size,
            ) == 0
            || data.is_null()
        {
            return false;
        }
        let valid = size as usize >= std::mem::size_of::<WTSINFOEXW>()
            && unlocked(session, &*data.cast::<WTSINFOEXW>());
        WTSFreeMemory(data.cast());
        valid
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn session_requires_positive_matching_unlock_evidence() {
        let mut info = WTSINFOEXW::default();
        info.Level = 1;
        info.Data.WTSInfoExLevel1.SessionId = 7;
        info.Data.WTSInfoExLevel1.SessionState = WTSActive;
        assert!(!unlocked(7, &info));
        info.Data.WTSInfoExLevel1.SessionFlags = -1;
        assert!(!unlocked(7, &info));
        info.Data.WTSInfoExLevel1.SessionFlags = WTS_SESSIONSTATE_UNLOCK as i32;
        assert!(unlocked(7, &info));
        assert!(!unlocked(8, &info));
        info.Data.WTSInfoExLevel1.SessionState = 4;
        assert!(!unlocked(7, &info));
        info.Level = 0;
        assert!(!unlocked(7, &info));
    }
}
