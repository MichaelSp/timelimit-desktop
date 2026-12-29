//! Read-only local status. No observer, policy evaluation, accounting, or enforcement.

pub mod category_hierarchy;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnforcementLevel {
    Observe,
}

impl EnforcementLevel {
    pub fn label(self) -> &'static str {
        "Observe only"
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    NotConfigured,
}

impl Health {
    pub fn label(self) -> &'static str {
        "Not configured — no observer or policy"
    }
}

/// `None` in status means unknown, never unlimited or zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemainingTime {
    LimitedSeconds(u64),
    Unlimited,
}

pub fn remaining_time_label(remaining: Option<RemainingTime>) -> String {
    match remaining {
        None => "Unknown".into(),
        Some(RemainingTime::Unlimited) => "Unlimited".into(),
        Some(RemainingTime::LimitedSeconds(seconds)) => format!("{seconds} seconds"),
    }
}

/// Android-compatible local calendar coordinates derived from a bounded Unix
/// time interval and an explicit IANA timezone. The interval is usable only if
/// both inclusive endpoints resolve to the same local date and minute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CalendarCoordinates {
    pub day_of_week: i32,
    pub day_of_epoch: i64,
    pub minute_of_day: i32,
    pub first_day_of_week_as_epoch_day: i64,
}

pub fn calendar_coordinates(
    lower_unix_ms: u64,
    upper_unix_ms: u64,
    time_zone: &str,
) -> Option<CalendarCoordinates> {
    use chrono::{DateTime, Datelike, Timelike, Utc};
    use chrono_tz::Tz;

    if lower_unix_ms > upper_unix_ms {
        return None;
    }
    let timezone = time_zone.parse::<Tz>().ok()?;
    let local = |millis: u64| {
        let millis = i64::try_from(millis).ok()?;
        let utc = DateTime::<Utc>::from_timestamp_millis(millis)?;
        Some(utc.with_timezone(&timezone))
    };
    let lower = local(lower_unix_ms)?;
    let upper = local(upper_unix_ms)?;
    if lower.date_naive() != upper.date_naive()
        || lower.hour() != upper.hour()
        || lower.minute() != upper.minute()
    {
        return None;
    }
    let day_of_week = lower.weekday().num_days_from_monday() as i32;
    let day_of_epoch = lower
        .date_naive()
        .signed_duration_since(chrono::NaiveDate::from_ymd_opt(1970, 1, 1)?)
        .num_days();
    Some(CalendarCoordinates {
        day_of_week,
        day_of_epoch,
        minute_of_day: (lower.hour() * 60 + lower.minute()) as i32,
        first_day_of_week_as_epoch_day: day_of_epoch - i64::from(day_of_week),
    })
}

#[cfg(test)]
mod calendar_tests {
    use super::calendar_coordinates;

    #[test]
    fn derives_android_calendar_fields_with_timezone_offset() {
        // 1970-01-04 23:30 UTC is Monday 00:30 in Berlin.
        let coordinates = calendar_coordinates(343_800_000, 343_800_999, "Europe/Berlin").unwrap();
        assert_eq!(coordinates.day_of_epoch, 4);
        assert_eq!(coordinates.day_of_week, 0);
        assert_eq!(coordinates.minute_of_day, 30);
        assert_eq!(coordinates.first_day_of_week_as_epoch_day, 4);
    }

    #[test]
    fn monday_index_and_week_start_work_across_week_boundary() {
        // 1970-01-04 Sunday 23:59 UTC.
        let sunday = calendar_coordinates(345_540_000, 345_540_000, "UTC").unwrap();
        assert_eq!(sunday.day_of_epoch, 3);
        assert_eq!(sunday.day_of_week, 6);
        assert_eq!(sunday.first_day_of_week_as_epoch_day, -3);
        // Monday 00:00 UTC starts a new week.
        let monday = calendar_coordinates(345_600_000, 345_600_000, "UTC").unwrap();
        assert_eq!(monday.day_of_epoch, 4);
        assert_eq!(monday.day_of_week, 0);
        assert_eq!(monday.first_day_of_week_as_epoch_day, 4);
    }

    #[test]
    fn rejects_uncertainty_crossing_a_minute_or_date() {
        assert!(calendar_coordinates(59_999, 60_000, "UTC").is_none());
        assert!(calendar_coordinates(86_399_999, 86_400_000, "UTC").is_none());
        assert!(calendar_coordinates(2, 1, "UTC").is_none());
    }

    #[test]
    fn dst_changes_use_each_endpoint_timezone_offset() {
        // Berlin spring-forward: 00:59 UTC -> 01:59 local, 01:00 UTC -> 03:00.
        assert!(
            calendar_coordinates(1_711_846_740_000, 1_711_846_800_000, "Europe/Berlin").is_none()
        );
        // A single instant after the transition maps to 03:00 local.
        assert_eq!(
            calendar_coordinates(1_711_846_800_000, 1_711_846_800_000, "Europe/Berlin")
                .unwrap()
                .minute_of_day,
            180
        );
        // Fall-back: the repeated 02:00 hour starts at 01:00 UTC.
        assert!(
            calendar_coordinates(1_729_990_740_000, 1_729_990_800_000, "Europe/Berlin").is_none()
        );
    }

    #[test]
    fn rejects_invalid_timezone_and_out_of_range_instants() {
        assert!(calendar_coordinates(0, 0, "not/a-zone").is_none());
        assert!(calendar_coordinates(u64::MAX, u64::MAX, "UTC").is_none());
    }
}

/// Android-compatible session-limit arithmetic. This does not account usage,
/// persist session history, or make an unsupported policy enforceable.
pub mod session_duration {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum InvalidData {
        DayMask,
        Minute,
        Duration,
        Timestamp,
        DayOfWeek,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Rule {
        day_mask: u8,
        start: u16,
        end: u16,
        maximum_ms: u32,
        pause_ms: u32,
        expires_at_ms: Option<u64>,
    }

    impl Rule {
        /// Android enables a session rule only when both durations are positive.
        pub fn new(
            day_mask: i32,
            start: i32,
            end: i32,
            maximum_ms: i32,
            pause_ms: i32,
            expires_at_ms: Option<u64>,
        ) -> Result<Self, InvalidData> {
            if !(0..=127).contains(&day_mask) {
                return Err(InvalidData::DayMask);
            }
            let (start, end) = minutes(start, end)?;
            if maximum_ms < 0 || pause_ms < 0 {
                return Err(InvalidData::Duration);
            }
            if expires_at_ms.is_some_and(|v| v == 0 || v > 9_007_199_254_740_991) {
                return Err(InvalidData::Timestamp);
            }
            Ok(Self {
                day_mask: day_mask as u8,
                start,
                end,
                maximum_ms: maximum_ms as u32,
                pause_ms: pause_ms as u32,
                expires_at_ms,
            })
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct History {
        start: u16,
        end: u16,
        maximum_ms: u32,
        pause_ms: u32,
        last_usage_ms: u64,
        duration_ms: u64,
    }

    impl History {
        pub fn new(
            start: i32,
            end: i32,
            maximum_ms: i32,
            pause_ms: i32,
            last_usage_ms: i64,
            duration_ms: i64,
        ) -> Result<Self, InvalidData> {
            let (start, end) = minutes(start, end)?;
            if maximum_ms <= 0 || pause_ms <= 0 || duration_ms < 0 {
                return Err(InvalidData::Duration);
            }
            let last_usage_ms = u64::try_from(last_usage_ms).map_err(|_| InvalidData::Timestamp)?;
            Ok(Self {
                start,
                end,
                maximum_ms: maximum_ms as u32,
                pause_ms: pause_ms as u32,
                last_usage_ms,
                duration_ms: duration_ms as u64,
            })
        }

        pub fn last_usage_ms(&self) -> u64 {
            self.last_usage_ms
        }
        pub fn duration_ms(&self) -> u64 {
            self.duration_ms
        }
        pub fn coordinates(&self) -> (u16, u16, u32, u32) {
            (self.start, self.end, self.maximum_ms, self.pause_ms)
        }
    }

    /// Applies one Android session slot to a category's history. The caller
    /// must persist the result atomically with the corresponding usage action.
    /// Android/server use a five-second tolerance when extending sessions.
    pub fn account_slot(
        history: &mut Vec<History>,
        slot: History,
        timestamp_ms: u64,
        used_ms: u64,
    ) -> Result<(), InvalidData> {
        if timestamp_ms == 0
            || timestamp_ms > 9_007_199_254_740_991
            || used_ms > i32::MAX as u64
            || used_ms > timestamp_ms
        {
            return Err(InvalidData::Timestamp);
        }
        let start = timestamp_ms - used_ms;
        let fits = |item: &History| {
            item.start >= slot.start
                && item.end <= slot.end
                && item.maximum_ms >= slot.maximum_ms
                && item.pause_ms <= slot.pause_ms
        };
        let extends = |item: &History| {
            i128::from(start) <= i128::from(item.last_usage_ms) + i128::from(item.pause_ms) - 5_000
        };
        let existing = history.iter().position(|item| {
            item.start == slot.start
                && item.end == slot.end
                && item.maximum_ms == slot.maximum_ms
                && item.pause_ms == slot.pause_ms
        });
        let baseline = match existing {
            Some(index) if extends(&history[index]) => history[index].duration_ms,
            _ => history
                .iter()
                .filter(|item| fits(item) && extends(item))
                .map(|item| item.duration_ms)
                .max()
                .unwrap_or(0),
        };
        let duration_ms = baseline
            .checked_add(used_ms)
            .filter(|v| *v <= 9_007_199_254_740_991)
            .ok_or(InvalidData::Duration)?;
        let updated = History {
            last_usage_ms: existing
                .map_or(timestamp_ms, |i| history[i].last_usage_ms.max(timestamp_ms)),
            duration_ms,
            ..slot
        };
        if let Some(index) = existing {
            history[index] = updated;
        } else {
            history.push(updated);
        }
        Ok(())
    }

    /// Apply all slots belonging to one usage action as a single operation.
    /// Slots are processed in wire order, matching the server transaction: a
    /// later slot may inherit an earlier slot's updated duration.
    /// Persistence and outbox atomicity remain the caller's responsibility.
    pub fn account_slots(
        history: &mut Vec<History>,
        slots: &[History],
        timestamp_ms: u64,
        used_ms: u64,
    ) -> Result<(), InvalidData> {
        let mut updated = history.clone();
        for (index, slot) in slots.iter().copied().enumerate() {
            if slots[..index].iter().any(|other| {
                (other.start, other.end, other.maximum_ms, other.pause_ms)
                    == (slot.start, slot.end, slot.maximum_ms, slot.pause_ms)
            }) {
                return Err(InvalidData::Duration);
            }
            account_slot(&mut updated, slot, timestamp_ms, used_ms)?;
        }
        *history = updated;
        Ok(())
    }

    fn minutes(start: i32, end: i32) -> Result<(u16, u16), InvalidData> {
        if start < 0 || end > 1439 || start > end {
            return Err(InvalidData::Minute);
        }
        Ok((start as u16, end as u16))
    }

    /// `now_lower_ms` is the lower bound of trusted time: a pause or expiry is
    /// treated as complete only once it has certainly elapsed. History must be
    /// complete for this category, including unreconciled local usage.
    pub fn remaining(
        rules: &[Rule],
        history: &[History],
        day_of_week: i32,
        minute_of_day: i32,
        now_lower_ms: u64,
    ) -> Result<Option<u64>, InvalidData> {
        if !(0..=6).contains(&day_of_week) {
            return Err(InvalidData::DayOfWeek);
        }
        minutes(minute_of_day, minute_of_day)?;
        if now_lower_ms > i64::MAX as u64 {
            return Err(InvalidData::Timestamp);
        }
        let mut result: Option<u64> = None;
        for rule in rules {
            if rule.maximum_ms == 0
                || rule.pause_ms == 0
                || rule
                    .expires_at_ms
                    .is_some_and(|expiry| expiry <= now_lower_ms)
                || rule.day_mask & (1 << day_of_week) == 0
                || minute_of_day < i32::from(rule.start)
                || minute_of_day > i32::from(rule.end)
            {
                continue;
            }
            let limit = history
                .iter()
                .filter(|item| {
                    item.start >= rule.start
                        && item.end <= rule.end
                        && item.maximum_ms >= rule.maximum_ms
                        && item.pause_ms <= rule.pause_ms
                        && item.last_usage_ms.saturating_add(u64::from(rule.pause_ms))
                            > now_lower_ms
                })
                .map(|item| u64::from(item.maximum_ms).saturating_sub(item.duration_ms))
                .min()
                .unwrap_or(u64::from(rule.maximum_ms));
            result = Some(result.map_or(limit, |old| old.min(limit)));
        }
        Ok(result)
    }
}

#[cfg(test)]
mod session_duration_tests {
    use super::session_duration::{
        account_slot, account_slots, remaining, History, InvalidData, Rule,
    };

    #[test]
    fn multi_slot_action_is_atomic_and_follows_server_order() {
        let narrow = History::new(100, 200, 80_000, 20_000, 0, 0).unwrap();
        let wide = History::new(0, 1439, 60_000, 30_000, 0, 0).unwrap();
        let mut history = vec![];
        account_slots(&mut history, &[narrow, wide], 100_000, 1_000).unwrap();
        assert_eq!(
            history.iter().map(History::duration_ms).collect::<Vec<_>>(),
            vec![1_000, 2_000]
        );
        let mut reversed = vec![];
        account_slots(&mut reversed, &[wide, narrow], 100_000, 1_000).unwrap();
        assert_eq!(
            reversed
                .iter()
                .map(History::duration_ms)
                .collect::<Vec<_>>(),
            vec![1_000, 1_000]
        );
        let before = history.clone();
        assert!(account_slots(&mut history, &[narrow, narrow], 101_000, 1_000).is_err());
        assert_eq!(history, before);
        assert!(account_slots(&mut history, &[wide], 1, 2).is_err());
        assert_eq!(history, before);
    }

    #[test]
    fn accounting_extends_and_resets_at_android_tolerance_boundary() {
        let slot = History::new(0, 1439, 60_000, 30_000, 0, 0).unwrap();
        let mut history = vec![];
        account_slot(&mut history, slot, 100_000, 1_000).unwrap();
        account_slot(&mut history, slot, 126_000, 1_000).unwrap();
        assert_eq!(history[0].duration_ms(), 2_000);
        account_slot(&mut history, slot, 152_001, 1_000).unwrap();
        assert_eq!(history[0].duration_ms(), 1_000);
        assert_eq!(history[0].last_usage_ms(), 152_001);
        let before = history.clone();
        assert_eq!(
            account_slot(&mut history, slot, 1, 2),
            Err(InvalidData::Timestamp)
        );
        assert_eq!(history, before);
    }

    #[test]
    fn new_slot_inherits_maximum_fitting_session_duration() {
        let old = History::new(100, 200, 80_000, 20_000, 100_000, 12_000).unwrap();
        let slot = History::new(0, 1439, 60_000, 30_000, 0, 0).unwrap();
        let mut history = vec![old];
        account_slot(&mut history, slot, 110_000, 1_000).unwrap();
        assert_eq!(history[1].duration_ms(), 13_000);
    }

    fn rule(max: i32, pause: i32) -> Rule {
        Rule::new(1, 60, 120, max, pause, None).unwrap()
    }

    #[test]
    fn pause_boundary_and_trusted_lower_bound() {
        let history = [History::new(60, 120, 100, 30, 1_000, 100).unwrap()];
        assert_eq!(
            remaining(&[rule(100, 30)], &history, 0, 60, 1_029),
            Ok(Some(0))
        );
        assert_eq!(
            remaining(&[rule(100, 30)], &history, 0, 120, 1_030),
            Ok(Some(100))
        );
        assert_eq!(
            remaining(&[rule(100, 30)], &history, 0, 121, 1_029),
            Ok(None)
        );
        assert_eq!(
            remaining(&[rule(100, 30)], &history, 1, 60, 1_029),
            Ok(None)
        );
    }

    #[test]
    fn android_matching_uses_slot_maximum_and_restrictive_intersection() {
        let history = [
            History::new(70, 100, 150, 20, 1_000, 110).unwrap(),
            History::new(59, 100, 100, 20, 1_000, 100).unwrap(),
            History::new(70, 100, 99, 20, 1_000, 99).unwrap(),
            History::new(70, 100, 100, 31, 1_000, 100).unwrap(),
        ];
        assert_eq!(
            remaining(&[rule(100, 30)], &history, 0, 70, 1_001),
            Ok(Some(40))
        );
        assert_eq!(
            remaining(&[rule(100, 30), rule(25, 10)], &history, 0, 70, 1_001),
            Ok(Some(25))
        );
    }

    #[test]
    fn disabled_expired_and_invalid_inputs() {
        let disabled = [rule(0, 30), rule(100, 0)];
        assert_eq!(remaining(&disabled, &[], 0, 60, 0), Ok(None));
        let expiring = Rule::new(1, 60, 120, 100, 30, Some(1000)).unwrap();
        assert_eq!(remaining(&[expiring], &[], 0, 60, 999), Ok(Some(100)));
        assert_eq!(remaining(&[expiring], &[], 0, 60, 1000), Ok(None));
        assert_eq!(Rule::new(128, 0, 1, 1, 1, None), Err(InvalidData::DayMask));
        assert_eq!(History::new(0, 1440, 1, 1, 0, 0), Err(InvalidData::Minute));
        assert_eq!(remaining(&[], &[], 7, 0, 0), Err(InvalidData::DayOfWeek));
    }
}

/// Android-compatible time-limit arithmetic, deliberately isolated from status/UI.
///
/// This is a pure calculation over caller-supplied local-day coordinates. It does
/// not establish a timezone, category membership, session eligibility, or whether
/// supplied usage is trustworthy.
pub mod remaining_time {
    pub const MINUTE_OF_DAY_MIN: i32 = 0;
    pub const MINUTE_OF_DAY_MAX: i32 = 1_439;
    const ALL_DAYS_MASK: i16 = 0b111_1111;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum InvalidData {
        DayMask,
        MaximumTime,
        MinuteOfDay,
        DayOfEpoch,
        UsedTime,
        DayOfWeek,
        ExtraTime,
        Overflow,
    }

    /// The rule fields used by Android `RemainingTime.kt`, plus server expiry
    /// metadata. No category, session, wire, or persistence fields live here.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct TimeLimitRule {
        expires_at_ms: Option<u64>,
        day_mask: u8,
        maximum_time_ms: u64,
        start_minute_of_day: u16,
        end_minute_of_day: u16,
        per_day: bool,
        apply_to_extra_time_usage: bool,
    }

    impl TimeLimitRule {
        pub fn new(
            day_mask: i16,
            maximum_time_ms: i64,
            start_minute_of_day: i32,
            end_minute_of_day: i32,
            per_day: bool,
            apply_to_extra_time_usage: bool,
        ) -> Result<Self, InvalidData> {
            if !(0..=ALL_DAYS_MASK).contains(&day_mask) {
                return Err(InvalidData::DayMask);
            }
            let maximum_time_ms =
                u64::try_from(maximum_time_ms).map_err(|_| InvalidData::MaximumTime)?;
            let (start_minute_of_day, end_minute_of_day) =
                checked_minute_range(start_minute_of_day, end_minute_of_day)?;
            Ok(Self {
                expires_at_ms: None,
                day_mask: day_mask as u8,
                maximum_time_ms,
                start_minute_of_day,
                end_minute_of_day,
                per_day,
                apply_to_extra_time_usage,
            })
        }

        /// Adds a server expiry. The caller supplies the lower end of the
        /// trusted clock interval when evaluating, so uncertainty keeps a rule
        /// active until expiry is certainly reached.
        pub fn with_expiry(mut self, expires_at_ms: Option<u64>) -> Result<Self, InvalidData> {
            if expires_at_ms.is_some_and(|expiry| expiry == 0 || expiry > 9_007_199_254_740_991) {
                return Err(InvalidData::MaximumTime);
            }
            self.expires_at_ms = expires_at_ms;
            Ok(self)
        }

        pub fn expires_at_ms(&self) -> Option<u64> {
            self.expires_at_ms
        }

        pub fn day_mask(&self) -> u8 {
            self.day_mask
        }
        pub fn maximum_time_ms(&self) -> u64 {
            self.maximum_time_ms
        }
        pub fn start_minute_of_day(&self) -> u16 {
            self.start_minute_of_day
        }
        pub fn end_minute_of_day(&self) -> u16 {
            self.end_minute_of_day
        }
        pub fn per_day(&self) -> bool {
            self.per_day
        }
        pub fn apply_to_extra_time_usage(&self) -> bool {
            self.apply_to_extra_time_usage
        }
    }

    /// One already-accounted Android usage slot. Multiple matching slots on one
    /// day do not add together: Android retains the largest value for that day.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct UsedTimeItem {
        day_of_epoch: i32,
        used_ms: u64,
        start_minute_of_day: u16,
        end_minute_of_day: u16,
    }

    impl UsedTimeItem {
        pub fn new(
            day_of_epoch: i64,
            used_ms: i64,
            start_minute_of_day: i32,
            end_minute_of_day: i32,
        ) -> Result<Self, InvalidData> {
            let day_of_epoch = i32::try_from(day_of_epoch)
                .ok()
                .filter(|day| *day >= 0)
                .ok_or(InvalidData::DayOfEpoch)?;
            let used_ms = u64::try_from(used_ms).map_err(|_| InvalidData::UsedTime)?;
            let (start_minute_of_day, end_minute_of_day) =
                checked_minute_range(start_minute_of_day, end_minute_of_day)?;
            Ok(Self {
                day_of_epoch,
                used_ms,
                start_minute_of_day,
                end_minute_of_day,
            })
        }

        pub fn day_of_epoch(&self) -> i32 {
            self.day_of_epoch
        }
        pub fn used_ms(&self) -> u64 {
            self.used_ms
        }
        pub fn start_minute_of_day(&self) -> u16 {
            self.start_minute_of_day
        }
        pub fn end_minute_of_day(&self) -> u16 {
            self.end_minute_of_day
        }
    }

    /// Result equivalent to Android's `RemainingTime`: `including_extra_time`
    /// never falls below `default`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct RemainingTime {
        including_extra_time_ms: u64,
        default_ms: u64,
    }

    impl RemainingTime {
        fn new(including_extra_time_ms: u64, default_ms: u64) -> Result<Self, InvalidData> {
            if including_extra_time_ms < default_ms {
                return Err(InvalidData::Overflow);
            }
            Ok(Self {
                including_extra_time_ms,
                default_ms,
            })
        }

        pub fn including_extra_time_ms(&self) -> u64 {
            self.including_extra_time_ms
        }
        pub fn default_ms(&self) -> u64 {
            self.default_ms
        }
        pub fn has_remaining_time(&self) -> bool {
            self.including_extra_time_ms > 0
        }
        pub fn using_extra_time(&self) -> bool {
            self.including_extra_time_ms > 0 && self.default_ms == 0
        }

        /// The restrictive intersection Android uses for independently active rules.
        pub fn restrictive_min(
            a: Option<Self>,
            b: Option<Self>,
        ) -> Result<Option<Self>, InvalidData> {
            match (a, b) {
                (None, other) | (other, None) => Ok(other),
                (Some(a), Some(b)) => Self::new(
                    a.including_extra_time_ms.min(b.including_extra_time_ms),
                    a.default_ms.min(b.default_ms),
                )
                .map(Some),
            }
        }
    }

    /// Returns rules active at this weekday/minute. Both start and end minutes are
    /// inclusive, matching Android.
    pub fn get_rules_related_to_day<'a>(
        day_of_week: i32,
        minute_of_day: i32,
        rules: &'a [TimeLimitRule],
    ) -> Result<Vec<&'a TimeLimitRule>, InvalidData> {
        validate_day_and_minute(day_of_week, minute_of_day)?;
        let bit = 1_u8 << day_of_week;
        Ok(rules
            .iter()
            .filter(|rule| {
                rule.day_mask & bit != 0
                    && minute_of_day >= i32::from(rule.start_minute_of_day)
                    && minute_of_day <= i32::from(rule.end_minute_of_day)
            })
            .collect())
    }

    /// Computes usage exactly as Android does. A matching usage slot must be
    /// wholly inside the rule's inclusive minute range; partial overlap is ignored.
    /// For selected-week rules, matching weekday slots are pooled across the week.
    /// For daily rules, only `day_of_week_for_daily_rule` is returned.
    pub fn get_used_time(
        used_times: &[UsedTimeItem],
        rule: &TimeLimitRule,
        first_day_of_week_as_epoch_day: i64,
        day_of_week_for_daily_rule: Option<i32>,
    ) -> Result<u64, InvalidData> {
        let first_day = checked_week_start(first_day_of_week_as_epoch_day)?;
        if let Some(day_of_week) = day_of_week_for_daily_rule {
            if !(0..=6).contains(&day_of_week) {
                return Err(InvalidData::DayOfWeek);
            }
        }
        let mut used_by_day = [0_u64; 7];
        for item in used_times {
            let offset = i64::from(item.day_of_epoch) - i64::from(first_day);
            if !(0..=6).contains(&offset) {
                continue;
            }
            let day = offset as usize;
            let day_mask_matches = rule.day_mask & (1_u8 << day) != 0;
            let day_matches = rule.per_day || day_mask_matches;
            let hour_matches = rule.start_minute_of_day <= item.start_minute_of_day
                && rule.end_minute_of_day >= item.end_minute_of_day;
            if day_matches && hour_matches {
                used_by_day[day] = used_by_day[day].max(item.used_ms);
            }
        }
        match day_of_week_for_daily_rule {
            Some(day) => Ok(used_by_day[day as usize]),
            None => used_by_day.into_iter().try_fold(0_u64, |total, used| {
                total.checked_add(used).ok_or(InvalidData::Overflow)
            }),
        }
    }

    /// Computes the active rule intersection and Android's extra-time behavior.
    /// `None` means no active rules, not unlimited time.
    pub fn get_remaining_time(
        day_of_week: i32,
        minute_of_day: i32,
        used_times: &[UsedTimeItem],
        rules: &[TimeLimitRule],
        extra_time_ms: i64,
        first_day_of_week_as_epoch_day: i64,
    ) -> Result<Option<RemainingTime>, InvalidData> {
        get_remaining_time_at(
            day_of_week,
            minute_of_day,
            used_times,
            rules,
            extra_time_ms,
            first_day_of_week_as_epoch_day,
            0,
        )
    }

    /// Evaluates rules at the conservative lower bound of trusted current
    /// time. Expiry equal to this instant is inactive; later expiry remains
    /// active even when the upper bound crosses it.
    pub fn get_remaining_time_at(
        day_of_week: i32,
        minute_of_day: i32,
        used_times: &[UsedTimeItem],
        rules: &[TimeLimitRule],
        extra_time_ms: i64,
        first_day_of_week_as_epoch_day: i64,
        now_lower_bound_ms: u64,
    ) -> Result<Option<RemainingTime>, InvalidData> {
        validate_day_and_minute(day_of_week, minute_of_day)?;
        let extra_time_ms = u64::try_from(extra_time_ms).map_err(|_| InvalidData::ExtraTime)?;
        let active: Vec<_> = rules
            .iter()
            .copied()
            .filter(|rule| {
                rule.expires_at_ms
                    .is_none_or(|expiry| expiry > now_lower_bound_ms)
            })
            .collect();
        let related = get_rules_related_to_day(day_of_week, minute_of_day, &active)?;
        let default = remaining_for_rules(
            used_times,
            &related,
            false,
            first_day_of_week_as_epoch_day,
            day_of_week,
        )?;
        let with_extra = remaining_for_rules(
            used_times,
            &related,
            true,
            first_day_of_week_as_epoch_day,
            day_of_week,
        )?;
        match (default, with_extra) {
            (None, None) => Ok(None),
            (Some(default), Some(with_extra)) => {
                let additional = with_extra
                    .checked_sub(default)
                    .ok_or(InvalidData::Overflow)?;
                RemainingTime::new(
                    default
                        .checked_add(extra_time_ms.min(additional))
                        .ok_or(InvalidData::Overflow)?,
                    default,
                )
                .map(Some)
            }
            (Some(default), None) => RemainingTime::new(
                default
                    .checked_add(extra_time_ms)
                    .ok_or(InvalidData::Overflow)?,
                default,
            )
            .map(Some),
            // `with_extra` filters a subset of `default`, so this is unreachable
            // for validated data and retained only as an invariant guard.
            (None, Some(_)) => Err(InvalidData::Overflow),
        }
    }

    fn remaining_for_rules(
        used_times: &[UsedTimeItem],
        rules: &[&TimeLimitRule],
        assume_maximal_extra_time: bool,
        first_day_of_week_as_epoch_day: i64,
        day_of_week: i32,
    ) -> Result<Option<u64>, InvalidData> {
        rules
            .iter()
            .filter(|rule| !assume_maximal_extra_time || rule.apply_to_extra_time_usage)
            .map(|rule| {
                let used = get_used_time(
                    used_times,
                    rule,
                    first_day_of_week_as_epoch_day,
                    if rule.per_day {
                        Some(day_of_week)
                    } else {
                        None
                    },
                )?;
                Ok(rule.maximum_time_ms.saturating_sub(used))
            })
            .try_fold(None, |minimum: Option<u64>, remaining| {
                let remaining = remaining?;
                Ok(Some(
                    minimum.map_or(remaining, |value| value.min(remaining)),
                ))
            })
    }

    fn checked_minute_range(start: i32, end: i32) -> Result<(u16, u16), InvalidData> {
        if !(MINUTE_OF_DAY_MIN..=MINUTE_OF_DAY_MAX).contains(&start)
            || !(MINUTE_OF_DAY_MIN..=MINUTE_OF_DAY_MAX).contains(&end)
            || start > end
        {
            return Err(InvalidData::MinuteOfDay);
        }
        Ok((start as u16, end as u16))
    }

    fn validate_day_and_minute(day_of_week: i32, minute_of_day: i32) -> Result<(), InvalidData> {
        if !(0..=6).contains(&day_of_week) {
            return Err(InvalidData::DayOfWeek);
        }
        if !(MINUTE_OF_DAY_MIN..=MINUTE_OF_DAY_MAX).contains(&minute_of_day) {
            return Err(InvalidData::MinuteOfDay);
        }
        Ok(())
    }

    fn checked_week_start(first_day: i64) -> Result<i32, InvalidData> {
        let first_day = i32::try_from(first_day)
            .ok()
            .filter(|day| *day >= 0)
            .ok_or(InvalidData::DayOfEpoch)?;
        first_day.checked_add(6).ok_or(InvalidData::Overflow)?;
        Ok(first_day)
    }
}

/// Private fields and a single constructor prevent invented protection/data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    enforcement_level: EnforcementLevel,
    health: Health,
    remaining_time: Option<RemainingTime>,
    active_category: Option<String>,
    policy_age_seconds: Option<u64>,
}

impl Status {
    pub fn local_observe() -> Self {
        Self {
            enforcement_level: EnforcementLevel::Observe,
            health: Health::NotConfigured,
            remaining_time: None,
            active_category: None,
            policy_age_seconds: None,
        }
    }

    pub fn enforcement_level(&self) -> EnforcementLevel {
        self.enforcement_level
    }

    pub fn health(&self) -> Health {
        self.health
    }

    pub fn remaining_time(&self) -> Option<RemainingTime> {
        self.remaining_time
    }

    pub fn active_category(&self) -> Option<&str> {
        self.active_category.as_deref()
    }

    pub fn policy_age_seconds(&self) -> Option<u64> {
        self.policy_age_seconds
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_status_cannot_claim_protection_or_measurements() {
        let status = Status::local_observe();
        assert_eq!(status.enforcement_level(), EnforcementLevel::Observe);
        assert_eq!(status.health(), Health::NotConfigured);
        assert_eq!(status.remaining_time(), None);
        assert_eq!(status.active_category(), None);
        assert_eq!(status.policy_age_seconds(), None);
        assert_eq!(status.enforcement_level().label(), "Observe only");
        assert!(status.health().label().contains("no observer or policy"));
    }

    #[test]
    fn unknown_unlimited_and_exhausted_are_distinct() {
        assert_eq!(remaining_time_label(None), "Unknown");
        assert_eq!(
            remaining_time_label(Some(RemainingTime::Unlimited)),
            "Unlimited"
        );
        assert_eq!(
            remaining_time_label(Some(RemainingTime::LimitedSeconds(0))),
            "0 seconds"
        );
    }

    #[test]
    fn remaining_time_rendering_does_not_round_or_overflow() {
        for seconds in [1, 59, 60, u64::MAX] {
            assert_eq!(
                remaining_time_label(Some(RemainingTime::LimitedSeconds(seconds))),
                format!("{seconds} seconds")
            );
        }
    }
}

#[cfg(test)]
mod remaining_time_tests {
    use super::remaining_time::*;

    fn rule(
        mask: i16,
        max: i64,
        start: i32,
        end: i32,
        per_day: bool,
        extra: bool,
    ) -> TimeLimitRule {
        TimeLimitRule::new(mask, max, start, end, per_day, extra).unwrap()
    }

    fn used(day: i64, millis: i64, start: i32, end: i32) -> UsedTimeItem {
        UsedTimeItem::new(day, millis, start, end).unwrap()
    }

    #[test]
    fn active_windows_are_inclusive_and_unrelated_rules_mean_none() {
        let rules = [rule(1, 100, 60, 120, false, true)];
        for minute in [60, 120] {
            assert!(get_remaining_time(0, minute, &[], &rules, 0, 100)
                .unwrap()
                .is_some());
        }
        assert_eq!(get_remaining_time(0, 59, &[], &rules, 0, 100), Ok(None));
        assert_eq!(get_remaining_time(1, 60, &[], &rules, 0, 100), Ok(None));
    }

    #[test]
    fn expiry_is_inactive_at_exact_instant_and_uncertainty_uses_lower_bound() {
        let expiring = rule(1, 100, 0, 1_439, true, true)
            .with_expiry(Some(1_000))
            .unwrap();
        let rules = [expiring];
        assert!(get_remaining_time_at(0, 0, &[], &rules, 0, 100, 999)
            .unwrap()
            .is_some());
        assert_eq!(
            get_remaining_time_at(0, 0, &[], &rules, 0, 100, 1_000),
            Ok(None)
        );
        // If trusted time spans 999..1001, the caller passes its lower bound.
        assert!(get_remaining_time_at(0, 0, &[], &rules, 0, 100, 999)
            .unwrap()
            .is_some());
        assert!(TimeLimitRule::new(1, 100, 0, 1_439, true, true)
            .unwrap()
            .with_expiry(Some(0))
            .is_err());
        assert!(TimeLimitRule::new(1, 100, 0, 1_439, true, true)
            .unwrap()
            .with_expiry(Some(9_007_199_254_740_992))
            .is_err());
    }

    #[test]
    fn selected_week_pool_uses_largest_slot_per_matching_day() {
        let rules = [rule(0b000_0101, 100, 0, 1_439, false, true)];
        let usage = [
            used(100, 10, 0, 1_439),
            used(100, 40, 0, 1_439),
            used(102, 30, 0, 1_439),
        ];
        let result = get_remaining_time(0, 0, &usage, &rules, 0, 100)
            .unwrap()
            .unwrap();
        assert_eq!(result.default_ms(), 30); // 100 - max(10, 40) - 30
    }

    #[test]
    fn per_day_rule_reads_only_the_selected_current_day() {
        let rules = [rule(0b000_0001, 100, 0, 1_439, true, true)];
        let usage = [used(100, 80, 0, 1_439), used(101, 30, 0, 1_439)];
        let result = get_remaining_time(0, 0, &usage, &rules, 0, 100)
            .unwrap()
            .unwrap();
        assert_eq!(result.default_ms(), 20);
    }

    #[test]
    fn overlapping_active_rules_take_the_most_restrictive_remaining_time() {
        let rules = [
            rule(1, 100, 0, 1_439, false, true),
            rule(1, 40, 0, 1_439, false, true),
        ];
        let result = get_remaining_time(0, 100, &[used(100, 10, 0, 1_439)], &rules, 0, 100)
            .unwrap()
            .unwrap();
        assert_eq!(result.default_ms(), 30);
    }

    #[test]
    fn extra_time_follows_android_rule_filtering() {
        let limited_extra = [
            rule(1, 100, 0, 1_439, false, false),
            rule(1, 160, 0, 1_439, false, true),
        ];
        let result = get_remaining_time(0, 0, &[used(100, 100, 0, 1_439)], &limited_extra, 99, 100)
            .unwrap()
            .unwrap();
        assert_eq!(
            (result.default_ms(), result.including_extra_time_ms()),
            (0, 60)
        );
        assert!(result.using_extra_time());

        let no_extra_rule = [rule(1, 100, 0, 1_439, false, false)];
        let result = get_remaining_time(0, 0, &[used(100, 100, 0, 1_439)], &no_extra_rule, 25, 100)
            .unwrap()
            .unwrap();
        assert_eq!(
            (result.default_ms(), result.including_extra_time_ms()),
            (0, 25)
        );
    }

    #[test]
    fn invalid_or_partially_overlapping_input_is_rejected_or_ignored() {
        assert_eq!(
            TimeLimitRule::new(128, 1, 0, 0, false, false),
            Err(InvalidData::DayMask)
        );
        assert_eq!(UsedTimeItem::new(0, -1, 0, 0), Err(InvalidData::UsedTime));
        let rules = [rule(1, 100, 60, 120, false, true)];
        let result = get_remaining_time(0, 60, &[used(100, 1, 59, 60)], &rules, 0, 100)
            .unwrap()
            .unwrap();
        assert_eq!(result.default_ms(), 100);
    }
}
