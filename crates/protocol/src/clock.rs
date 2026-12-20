//! In-memory server clock contract. No OS clock, persistence, or activation.
//!
//! All monotonic inputs must share one process/boot clock which advances during
//! suspend. The caller must discard anchors on restart or clock discontinuity.
//! A sample is trusted only as much as its authenticated HTTPS response.

use chrono_tz::Tz;

pub const MAX_SERVER_TIME_MS: u64 = 253_402_300_799_999;
pub const MAX_ROUND_TRIP_MS: u64 = 5_000;
pub const MAX_ANCHOR_AGE_MS: u64 = 300_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockSample {
    pub time_zone: String,
    pub server_time_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockError {
    InvalidSample,
    Backwards,
    Delayed,
    Stale,
}

pub(crate) fn valid_time_zone(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.parse::<Tz>().is_ok()
}

impl ClockSample {
    pub(crate) fn valid(&self) -> bool {
        (1..=MAX_SERVER_TIME_MS).contains(&self.server_time_ms) && valid_time_zone(&self.time_zone)
    }
}

/// Verified only for this process's monotonic domain; never cache or serialize.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedClock {
    sample: ClockSample,
    received_ms: u64,
    round_trip_ms: u64,
}

impl TrustedClock {
    /// The server timestamp falls within the measured request interval. Carry
    /// its full RTT as uncertainty instead of pretending receipt time is exact.
    /// `previous` must belong to the same authenticated enrollment.
    pub fn verify(
        sample: ClockSample,
        request_started_ms: u64,
        received_ms: u64,
        now_ms: u64,
        previous: Option<&Self>,
    ) -> Result<Self, ClockError> {
        if !sample.valid() {
            return Err(ClockError::InvalidSample);
        }
        let round_trip_ms = received_ms
            .checked_sub(request_started_ms)
            .ok_or(ClockError::Backwards)?;
        if round_trip_ms > MAX_ROUND_TRIP_MS {
            return Err(ClockError::Delayed);
        }
        if let Some(previous) = previous {
            let elapsed = request_started_ms
                .checked_sub(previous.received_ms)
                .ok_or(ClockError::Backwards)?;
            let minimum = previous
                .sample
                .server_time_ms
                .checked_add(elapsed)
                .ok_or(ClockError::InvalidSample)?;
            if sample.server_time_ms <= previous.sample.server_time_ms
                || sample.server_time_ms < minimum
            {
                return Err(ClockError::Backwards);
            }
        }
        let clock = Self {
            sample,
            received_ms,
            round_trip_ms,
        };
        clock.unix_ms_bounds(now_ms)?;
        Ok(clock)
    }

    pub fn time_zone(&self) -> &str {
        &self.sample.time_zone
    }

    /// Inclusive lower/upper Unix millisecond bounds. Callers must not classify
    /// a calendar boundary when the interval straddles it.
    pub fn unix_ms_bounds(&self, now_ms: u64) -> Result<(u64, u64), ClockError> {
        let elapsed = now_ms
            .checked_sub(self.received_ms)
            .ok_or(ClockError::Backwards)?;
        if elapsed > MAX_ANCHOR_AGE_MS {
            return Err(ClockError::Stale);
        }
        let lower = self
            .sample
            .server_time_ms
            .checked_add(elapsed)
            .ok_or(ClockError::InvalidSample)?;
        let upper = lower
            .checked_add(self.round_trip_ms)
            .ok_or(ClockError::InvalidSample)?;
        if upper > MAX_SERVER_TIME_MS {
            return Err(ClockError::InvalidSample);
        }
        Ok((lower, upper))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(ms: u64) -> ClockSample {
        ClockSample {
            time_zone: "Europe/Berlin".into(),
            server_time_ms: ms,
        }
    }

    #[test]
    fn advances_only_with_monotonic_time_and_carries_uncertainty() {
        let clock = TrustedClock::verify(sample(1_800_000_000_000), 100, 200, 250, None).unwrap();
        assert_eq!(clock.time_zone(), "Europe/Berlin");
        assert_eq!(
            clock.unix_ms_bounds(1_200),
            Ok((1_800_000_001_000, 1_800_000_001_100))
        );
        assert!(clock.unix_ms_bounds(200 + MAX_ANCHOR_AGE_MS).is_ok());
        assert_eq!(
            clock.unix_ms_bounds(201 + MAX_ANCHOR_AGE_MS),
            Err(ClockError::Stale)
        );
        assert_eq!(clock.unix_ms_bounds(199), Err(ClockError::Backwards));
    }

    #[test]
    fn rejects_bad_delayed_stale_and_backwards_samples() {
        for zone in [
            "",
            "../etc/localtime",
            "Invalid/Zone",
            "+01:00",
            " Europe/Berlin",
            "europe/berlin",
        ] {
            let mut bad = sample(10_000);
            bad.time_zone = zone.into();
            assert_eq!(
                TrustedClock::verify(bad, 0, 0, 0, None),
                Err(ClockError::InvalidSample)
            );
        }
        for ms in [0, MAX_SERVER_TIME_MS + 1, u64::MAX] {
            assert_eq!(
                TrustedClock::verify(sample(ms), 0, 0, 0, None),
                Err(ClockError::InvalidSample)
            );
        }
        assert_eq!(
            TrustedClock::verify(sample(MAX_SERVER_TIME_MS), 0, 1, 1, None),
            Err(ClockError::InvalidSample)
        );
        assert_eq!(
            TrustedClock::verify(sample(10_000), 2, 1, 2, None),
            Err(ClockError::Backwards)
        );
        assert_eq!(
            TrustedClock::verify(sample(10_000), 0, 1, 0, None),
            Err(ClockError::Backwards)
        );
        assert_eq!(
            TrustedClock::verify(
                sample(10_000),
                0,
                MAX_ROUND_TRIP_MS + 1,
                MAX_ROUND_TRIP_MS + 1,
                None
            ),
            Err(ClockError::Delayed)
        );
        assert_eq!(
            TrustedClock::verify(sample(10_000), 0, 1, MAX_ANCHOR_AGE_MS + 2, None),
            Err(ClockError::Stale)
        );
        let previous = TrustedClock::verify(sample(10_000), 0, 100, 100, None).unwrap();
        for ms in [9_999, 10_000, 10_899] {
            assert_eq!(
                TrustedClock::verify(sample(ms), 1_000, 1_100, 1_100, Some(&previous)),
                Err(ClockError::Backwards)
            );
        }
        assert!(TrustedClock::verify(sample(10_900), 1_000, 1_100, 1_100, Some(&previous)).is_ok());
        assert_eq!(
            TrustedClock::verify(sample(10_900), 99, 100, 100, Some(&previous)),
            Err(ClockError::Backwards)
        );
    }
}
