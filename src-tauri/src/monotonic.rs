//! Sleep-inclusive monotonic time for trusted server-clock measurements.
//!
//! `CLOCK_MONOTONIC_RAW` is Apple's sleep-inclusive continuous clock, unlike
//! Rust's `Instant` contract. Its nanosecond result is converted only by
//! division, so conversion cannot overflow.

use std::num::NonZeroU64;

const NANOS_PER_MILLI: NonZeroU64 = match NonZeroU64::new(1_000_000) {
    Some(value) => value,
    None => unreachable!(),
};

unsafe extern "C" {
    fn clock_gettime_nsec_np(clock_id: libc::clockid_t) -> u64;
}

/// Current sleep-inclusive monotonic milliseconds in this boot's clock domain.
pub(super) fn unix_ms() -> u64 {
    // The API returns nanoseconds directly and has no error sentinel; zero is
    // valid only at boot.
    let nanos = unsafe { clock_gettime_nsec_np(libc::CLOCK_MONOTONIC_RAW) };
    nanos / NANOS_PER_MILLI.get()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_returns_non_decreasing_monotonic_milliseconds() {
        let first = unix_ms();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let second = unix_ms();
        assert!(second >= first);
        assert!(second - first <= 1_000);
    }

    #[test]
    fn millisecond_conversion_cannot_overflow() {
        assert_eq!(u64::MAX / NANOS_PER_MILLI.get(), 18_446_744_073_709);
    }
}
