//! Deterministic accounting for one foreground interval. No clocks or observers.
//!
//! The caller supplies eligible/ineligible boundaries and monotonic milliseconds.
//! An epoch is a caller-assigned, strictly increasing boot generation, not wall time.
//! Only observed intervals in the same epoch can earn usage. This module does not
//! determine freshness, idle cutoffs, session eligibility, or policy boundaries.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Activate,
    Observe,
    Deactivate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    WrongEpoch,
    NonIncreasingTime,
    InvalidTransition,
    Overflow,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accounting {
    epoch: u64,
    last_ms: u64,
    active: bool,
    total_ms: u64,
}

impl Accounting {
    /// Starts inactive with no inferred usage before `monotonic_ms`.
    pub fn new(epoch: u64, monotonic_ms: u64) -> Self {
        Self {
            epoch,
            last_ms: monotonic_ms,
            active: false,
            total_ms: 0,
        }
    }

    pub fn total_ms(&self) -> u64 {
        self.total_ms
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Returns newly credited milliseconds. Errors leave all state unchanged.
    /// Every event must be strictly later than the preceding event in this epoch.
    /// Deactivation credits up to its boundary; activation credits no inactive time.
    pub fn observe(&mut self, epoch: u64, monotonic_ms: u64, event: Event) -> Result<u64, Error> {
        if epoch != self.epoch {
            return Err(Error::WrongEpoch);
        }
        if monotonic_ms <= self.last_ms {
            return Err(Error::NonIncreasingTime);
        }
        let active = match (self.active, event) {
            (false, Event::Activate) => true,
            (true, Event::Deactivate) => false,
            (_, Event::Observe) => self.active,
            _ => return Err(Error::InvalidTransition),
        };
        let delta = if self.active {
            monotonic_ms - self.last_ms
        } else {
            0
        };
        let total = self.total_ms.checked_add(delta).ok_or(Error::Overflow)?;
        self.last_ms = monotonic_ms;
        self.active = active;
        self.total_ms = total;
        Ok(delta)
    }

    /// Retains accumulated usage, but abandons the old interval without billing
    /// an unknown gap. The new epoch always starts inactive, at any timestamp.
    pub fn start_epoch(&mut self, epoch: u64, monotonic_ms: u64) -> Result<(), Error> {
        if epoch <= self.epoch {
            return Err(Error::WrongEpoch);
        }
        self.epoch = epoch;
        self.last_ms = monotonic_ms;
        self.active = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_conservation_is_independent_of_observation_frequency() {
        for step in [1, 7, 100, 999] {
            let mut accounting = Accounting::new(1, 0);
            assert_eq!(accounting.observe(1, 1, Event::Activate), Ok(0));
            let mut credited = 0;
            for time in (2..1001).step_by(step) {
                credited += accounting.observe(1, time, Event::Observe).unwrap();
            }
            credited += accounting.observe(1, 1001, Event::Deactivate).unwrap();
            assert_eq!(credited, 1000);
            assert_eq!(accounting.total_ms(), credited);
        }
    }

    #[test]
    fn inactive_time_does_not_count() {
        let mut accounting = Accounting::new(1, 0);
        assert_eq!(accounting.observe(1, 100, Event::Observe), Ok(0));
        assert_eq!(accounting.observe(1, 200, Event::Activate), Ok(0));
        assert_eq!(accounting.observe(1, 250, Event::Deactivate), Ok(50));
        assert_eq!(accounting.observe(1, 500, Event::Observe), Ok(0));
        assert_eq!(accounting.observe(1, 1000, Event::Activate), Ok(0));
        assert_eq!(accounting.observe(1, 1010, Event::Deactivate), Ok(10));
        assert_eq!(accounting.total_ms(), 60);
    }

    #[test]
    fn invalid_transitions_and_timestamps_leave_state_unchanged() {
        let mut accounting = Accounting::new(3, 10);
        let before = accounting.clone();
        assert_eq!(
            accounting.observe(3, 11, Event::Deactivate),
            Err(Error::InvalidTransition)
        );
        assert_eq!(accounting, before);
        accounting.observe(3, 20, Event::Activate).unwrap();
        for (epoch, time, event, error) in [
            (3, 21, Event::Activate, Error::InvalidTransition),
            (3, 20, Event::Observe, Error::NonIncreasingTime),
            (3, 19, Event::Observe, Error::NonIncreasingTime),
            (2, 30, Event::Observe, Error::WrongEpoch),
            (4, 30, Event::Observe, Error::WrongEpoch),
        ] {
            let before = accounting.clone();
            assert_eq!(accounting.observe(epoch, time, event), Err(error));
            assert_eq!(accounting, before);
        }
        assert_eq!(accounting.observe(3, 30, Event::Deactivate), Ok(10));
    }

    #[test]
    fn new_epochs_never_bill_gaps_or_resume_active_intervals() {
        let mut accounting = Accounting::new(1, 100);
        accounting.observe(1, 200, Event::Activate).unwrap();
        accounting.observe(1, 250, Event::Observe).unwrap();
        accounting.start_epoch(2, 0).unwrap();
        assert!(!accounting.is_active());
        assert_eq!(accounting.total_ms(), 50);
        assert_eq!(
            accounting.observe(1, 1000, Event::Observe),
            Err(Error::WrongEpoch)
        );
        assert_eq!(accounting.observe(2, 1000, Event::Activate), Ok(0));
        assert_eq!(accounting.observe(2, 1010, Event::Deactivate), Ok(10));
        for epoch in [1, 2] {
            let before = accounting.clone();
            assert_eq!(accounting.start_epoch(epoch, 0), Err(Error::WrongEpoch));
            assert_eq!(accounting, before);
        }
        assert_eq!(accounting.total_ms(), 60);
        assert_eq!(Accounting::new(3, 9000).total_ms(), 0);
    }

    #[test]
    fn overflow_does_not_advance_time_or_change_state() {
        let mut accounting = Accounting::new(1, 0);
        accounting.observe(1, 1, Event::Activate).unwrap();
        accounting.observe(1, u64::MAX, Event::Observe).unwrap();
        accounting.start_epoch(2, 0).unwrap();
        accounting.observe(2, 1, Event::Activate).unwrap();
        assert_eq!(accounting.observe(2, 2, Event::Observe), Ok(1));
        assert_eq!(accounting.total_ms(), u64::MAX);
        let before = accounting.clone();
        assert_eq!(
            accounting.observe(2, 3, Event::Deactivate),
            Err(Error::Overflow)
        );
        assert_eq!(accounting, before);
    }
}
