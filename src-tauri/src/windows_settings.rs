//! Administrator-managed per-user Windows runtime settings.
use std::ptr;
use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD};

const DEFAULT_IDLE_SECONDS: u32 = 300;
const MAX_IDLE_SECONDS: u32 = 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Settings {
    pub idle_seconds: u32,
    pub block_unassigned: bool,
}

fn decode(idle: Option<u32>, block: Option<u32>) -> Settings {
    Settings {
        idle_seconds: idle
            .filter(|v| (1..=MAX_IDLE_SECONDS).contains(v))
            .unwrap_or(DEFAULT_IDLE_SECONDS),
        block_unassigned: block == Some(1),
    }
}

fn read_dword(sid: &str, name: &str) -> Option<u32> {
    let key: Vec<u16> = format!(r"SOFTWARE\TimeLimitDesktop\Settings\{sid}")
        .encode_utf16()
        .chain([0])
        .collect();
    let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut value = 0u32;
    let mut size = std::mem::size_of_val(&value) as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            name.as_ptr(),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            (&mut value as *mut u32).cast(),
            &mut size,
        )
    };
    (status == 0 && size == 4).then_some(value)
}

pub(super) fn load() -> Settings {
    let Some(sid) = super::windows_account::current_sid() else {
        return decode(None, None);
    };
    decode(
        read_dword(&sid, "IdleSeconds"),
        read_dword(&sid, "BlockUnassigned"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_require_explicit_valid_values() {
        assert_eq!(
            decode(None, None),
            Settings {
                idle_seconds: 300,
                block_unassigned: false
            }
        );
        assert_eq!(
            decode(Some(60), Some(1)),
            Settings {
                idle_seconds: 60,
                block_unassigned: true
            }
        );
        for idle in [0, 86_401, u32::MAX] {
            assert_eq!(decode(Some(idle), Some(2)), decode(None, None));
        }
    }
}
