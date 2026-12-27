//! Native-only preparation of observed Windows apps for encrypted inventory.
//!
//! This module deliberately does not serialize or send plaintext installed-app
//! actions. Android's installed-app base/diff uses a different encrypted
//! container and payload format, for which the desktop currently has no codec.
//! Observations are not an enumeration of installed applications.

use std::collections::BTreeMap;

const MAX_APPS: usize = 128;
const MAX_TITLE_BYTES: usize = 256;

/// Private-to-native data; callers must not log or expose it to the UI.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct InstalledApp {
    pub(crate) package_name: String,
    pub(crate) title: String,
    pub(crate) is_launchable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InventoryError {
    InvalidExecutable,
    InvalidTitle,
    TooManyApps,
}

/// Convert the canonical Windows policy executable name to the synthetic
/// installed-app package. This intentionally rejects paths and noncanonical
/// input; the foreground observer must supply the same canonical ID as policy.
pub(crate) fn package_for_executable(exe: &str) -> Result<String, InventoryError> {
    if exe.len() > 255
        || exe.len() <= 4
        || !exe.ends_with(".exe")
        || !exe.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
    {
        return Err(InventoryError::InvalidExecutable);
    }
    let mut result = String::with_capacity(13 + 2 * exe.len());
    result.push_str("windows.app.x");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in exe.bytes() {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 15) as usize] as char);
    }
    Ok(result)
}

/// Bounded, deterministic, additive set of observed apps. An observation does
/// not prove installation or uninstallation, so this never emits removals.
#[derive(Default)]
pub(crate) struct ObservedInventory {
    apps: BTreeMap<String, InstalledApp>,
}

impl ObservedInventory {
    pub(crate) fn observe(
        &mut self,
        canonical_exe: &str,
        title: &str,
    ) -> Result<bool, InventoryError> {
        let package_name = package_for_executable(canonical_exe)?;
        if title.trim().is_empty()
            || title.len() > MAX_TITLE_BYTES
            || title.chars().any(char::is_control)
        {
            return Err(InventoryError::InvalidTitle);
        }
        if !self.apps.contains_key(&package_name) && self.apps.len() >= MAX_APPS {
            return Err(InventoryError::TooManyApps);
        }
        let app = InstalledApp {
            package_name: package_name.clone(),
            title: title.to_owned(),
            is_launchable: true,
        };
        let changed = self.apps.get(&package_name) != Some(&app);
        if changed {
            self.apps.insert(package_name, app);
        }
        Ok(changed)
    }

    /// In-memory input for a future Android-compatible encrypted base encoder.
    /// Use recommendation `none`, no activities, and preserve the encrypted
    /// outbox's retry/ack semantics when wiring UPDATE_INSTALLED_APPS.
    pub(crate) fn snapshot(&self) -> Vec<InstalledApp> {
        self.apps.values().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_package_uses_lowercase_hex_of_canonical_utf8() {
        assert_eq!(
            package_for_executable("notepad.exe").unwrap(),
            "windows.app.x6e6f74657061642e657865"
        );
        for invalid in [
            "Notepad.exe",
            "win:notepad.exe",
            "c:\\notepad.exe",
            "../a.exe",
            ".exe",
            "é.exe",
            "a.exe\0",
        ] {
            assert_eq!(
                package_for_executable(invalid),
                Err(InventoryError::InvalidExecutable)
            );
        }
    }

    #[test]
    fn observations_are_deduplicated_sorted_and_update_titles() {
        let mut inventory = ObservedInventory::default();
        assert_eq!(inventory.observe("z.exe", "Z"), Ok(true));
        assert_eq!(inventory.observe("a.exe", "A"), Ok(true));
        assert_eq!(inventory.observe("a.exe", "A"), Ok(false));
        assert_eq!(inventory.observe("a.exe", "New"), Ok(true));
        let apps = inventory.snapshot();
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].title, "New");
        assert!(apps[0].is_launchable);
        assert_eq!(apps[1].title, "Z");
    }

    #[test]
    fn invalid_or_excess_observations_do_not_mutate_snapshot() {
        let mut inventory = ObservedInventory::default();
        assert_eq!(
            inventory.observe("a.exe", " \n"),
            Err(InventoryError::InvalidTitle)
        );
        for index in 0..MAX_APPS {
            inventory.observe(&format!("a{index}.exe"), "App").unwrap();
        }
        assert_eq!(
            inventory.observe("overflow.exe", "App"),
            Err(InventoryError::TooManyApps)
        );
        assert_eq!(inventory.snapshot().len(), MAX_APPS);
        assert_eq!(inventory.observe("a0.exe", "Updated"), Ok(true));
    }
}
