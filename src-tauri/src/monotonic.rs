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

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn clock_gettime_nsec_np(clock_id: libc::clockid_t) -> u64;
}

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn QueryInterruptTimePrecise(interrupt_time: *mut u64);
}
#[cfg(any(target_os = "windows", test))]
fn interrupt_time_ms(interrupt_time_100ns: u64) -> u64 {
    interrupt_time_100ns / 10_000
}

#[cfg(test)]
mod windows_tests {
    use super::*;

    #[test]
    fn converts_interrupt_time_100ns_units_to_milliseconds() {
        assert_eq!(interrupt_time_ms(0), 0);
        assert_eq!(interrupt_time_ms(9_999), 0);
        assert_eq!(interrupt_time_ms(10_000), 1);
        assert_eq!(interrupt_time_ms(u64::MAX), u64::MAX / 10_000);
    }
}

/// Current sleep-inclusive monotonic milliseconds in this boot's clock domain.
pub(super) fn unix_ms() -> u64 {
    #[cfg(target_os = "macos")]
    {
        // The API returns nanoseconds directly and has no error sentinel; zero is valid only at boot.
        let nanos = unsafe { clock_gettime_nsec_np(libc::CLOCK_MONOTONIC_RAW) };
        nanos / NANOS_PER_MILLI.get()
    }
    #[cfg(target_os = "windows")]
    {
        // Windows interrupt time is 100-ns units and includes sleep/hibernate.
        // QueryInterruptTimePrecise is available on the supported Windows 11 target.
        let mut interrupt_time = 0;
        unsafe { QueryInterruptTimePrecise(&mut interrupt_time) };
        interrupt_time_ms(interrupt_time)
    }
}

#[cfg(all(test, target_os = "macos"))]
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
