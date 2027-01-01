//! Pure Windows approval and warning decisions. No OS calls or storage.
use std::{
    collections::HashMap,
    sync::mpsc::{Receiver, TryRecvError},
    time::Duration,
};

const WARNING_WINDOW: Duration = Duration::from_secs(60);
#[derive(Default)]
pub(crate) struct WarningTracker {
    entries: HashMap<String, Entry>,
}

struct Entry {
    remaining: Duration,
    warned: bool,
    pending: Option<Receiver<bool>>,
}

impl WarningTracker {
    /// Track the asynchronous result of the current native dialog.
    pub(crate) fn delivery_pending(&mut self, key: &str, result: Receiver<bool>) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.pending = Some(result);
        }
    }

    /// Re-arm after a dialog could not be started, so the next poll can retry.
    pub(crate) fn delivery_failed(&mut self, key: &str) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.warned = false;
        }
    }

    /// Returns true once when a key enters its final minute. Unavailable
    /// observations leave the episode intact; an increase in remaining time
    /// starts a new episode, including a grant smaller than one minute.
    pub(crate) fn observe(&mut self, key: &str, remaining: Option<Duration>) -> bool {
        let Some(remaining) = remaining else {
            return false;
        };
        if self.entries.len() >= 1024 && !self.entries.contains_key(key) {
            self.entries.clear();
        }
        let entry = self.entries.entry(key.to_owned()).or_insert(Entry {
            remaining,
            warned: false,
            pending: None,
        });
        if let Some(result) = &entry.pending {
            match result.try_recv() {
                Ok(delivered) => {
                    entry.pending = None;
                    if !delivered {
                        entry.warned = false;
                    }
                }
                Err(TryRecvError::Disconnected) => {
                    entry.pending = None;
                    entry.warned = false;
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if remaining > entry.remaining || remaining > WARNING_WINDOW {
            entry.warned = false;
        }
        entry.remaining = remaining;
        if !entry.warned && !remaining.is_zero() && remaining <= WARNING_WINDOW {
            entry.warned = true;
            true
        } else {
            false
        }
    }
}

pub(crate) fn parse(record: &str, path: &str, created: u64) -> Option<String> {
    let mut fields = record.splitn(3, '|');
    let approved = fields.next()?.parse::<u64>().ok()?;
    let hash = fields.next()?;
    if approved == 0
        || created <= approved
        || fields.next()? != path
        || hash.len() != 64
        || !hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some(hash.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn secs(n: u64) -> Option<Duration> {
        Some(Duration::from_secs(n))
    }

    #[test]
    fn warns_once_per_key_and_preserves_state_across_unavailable_observations() {
        let mut tracker = WarningTracker::default();
        assert!(!tracker.observe("a", secs(61)));
        assert!(tracker.observe("a", secs(60)));
        assert!(!tracker.observe("a", None));
        assert!(tracker.observe("b", secs(30)));
        assert!(!tracker.observe("a", secs(59)));
        assert!(!tracker.observe("a", secs(0)));
    }

    #[test]
    fn new_grants_rearm_even_below_a_minute() {
        let mut tracker = WarningTracker::default();
        assert!(tracker.observe("a", secs(30)));
        assert!(!tracker.observe("a", secs(20)));
        assert!(tracker.observe("a", secs(40)));
        assert!(!tracker.observe("a", secs(39)));
        assert!(!tracker.observe("a", secs(120)));
        assert!(tracker.observe("a", secs(60)));
    }

    #[test]
    fn failed_warning_retries_without_rearming_successful_requests() {
        let mut tracker = WarningTracker::default();
        assert!(tracker.observe("app", secs(15)));
        tracker.delivery_failed("app");
        assert!(tracker.observe("app", secs(14)));
        assert!(!tracker.observe("app", secs(13)));
    }

    #[test]
    fn asynchronous_dialog_failure_retries_without_blocking() {
        let mut tracker = WarningTracker::default();
        let (sender, receiver) = std::sync::mpsc::channel();
        assert!(tracker.observe("app", secs(30)));
        tracker.delivery_pending("app", receiver);
        assert!(!tracker.observe("app", secs(29)));
        sender.send(false).unwrap();
        assert!(tracker.observe("app", secs(28)));
        let (sender, receiver) = std::sync::mpsc::channel();
        tracker.delivery_pending("app", receiver);
        sender.send(true).unwrap();
        assert!(!tracker.observe("app", secs(27)));
    }
    #[test]
    fn exact_path_and_post_approval_launch_required() {
        let record = format!("42|{}|C:\\Games\\game.exe", "ab".repeat(32));
        assert!(parse(&record, r"C:\Games\game.exe", 43).is_some());
        assert!(parse(&record, r"C:\Games\game.exe", 42).is_none());
        assert!(parse(&record, r"C:\Temp\game.exe", 43).is_none());
        assert!(parse("invalid", "", 43).is_none());
    }
}
