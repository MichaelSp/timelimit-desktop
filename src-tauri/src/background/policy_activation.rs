//! Native owner evaluation seam. Results cannot authorize usage writes or enforcement.

use crate::NativeForegroundAppObservation;
use sha2::{Digest, Sha256};
use std::time::Duration;
use timelimit_policy::remaining_time::{
    get_remaining_time_at, RemainingTime, TimeLimitRule, UsedTimeItem,
};
use timelimit_store::{DesktopPlatform, PolicyHealth, PolicySnapshot};

// Conservative evaluation freshness, not an offline enforcement allowance.
const MAX_POLICY_AGE_SECONDS: u64 = 120;
const MAX_OBSERVATION_AGE: Duration = Duration::from_secs(3);
pub(super) const PRE_EXHAUSTION_WARNING_MS: u64 = 60_000;

/// Stable hashes of raw server category inputs, computed before local usage
/// overlays consume grants. Usage versions and counters are excluded.
pub(super) fn enforcement_fingerprints(
    snapshot: &PolicySnapshot,
    time_zone: &str,
) -> std::collections::HashMap<String, [u8; 32]> {
    snapshot
        .policy
        .categories
        .iter()
        .filter_map(|category| {
            enforcement_fingerprint(category, time_zone)
                .map(|fingerprint| (category.category_id.clone(), fingerprint))
        })
        .collect()
}

/// Stable hash of actual category enforcement inputs, excluding accounting
/// values and version metadata. Grant increases are tracked from the validated
/// effective allowance separately.
pub(super) fn enforcement_fingerprint(
    category: &timelimit_store::CachedCategory,
    time_zone: &str,
) -> Option<[u8; 32]> {
    let mut assigned_apps = category.assigned_apps.clone();
    assigned_apps.sort();
    let mut desktop_apps = category
        .desktop_apps
        .iter()
        .map(|app| {
            let platform = match &app.platform {
                DesktopPlatform::Macos => "macos",
                DesktopPlatform::Windows => "windows",
            };
            (platform, app.bundle_id.as_str(), app.device_id.as_str())
        })
        .collect::<Vec<_>>();
    desktop_apps.sort_unstable();
    let mut rules = category
        .rules
        .iter()
        .map(serde_json::to_vec)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    rules.sort_unstable();
    let mut blocked_minute_ranges = category
        .blocked_minute_ranges
        .iter()
        .map(|range| (range.start_minute, range.end_minute))
        .collect::<Vec<_>>();
    blocked_minute_ranges.sort_unstable();
    let projection = (
        &category.category_id,
        category.extra_time_day,
        category.temp_blocked,
        category.temp_block_time_ms,
        category.disable_limits_until_ms,
        assigned_apps,
        desktop_apps,
        rules,
        blocked_minute_ranges,
        time_zone,
    );
    let encoded = serde_json::to_vec(&projection).ok()?;
    Some(Sha256::digest(encoded).into())
}

#[derive(Clone, Copy)]
pub(super) struct EvaluationTime {
    now_unix_seconds: u64,
    now_lower_bound_unix_ms: u64,
    now_upper_bound_unix_ms: u64,
    day_of_week: i32,
    minute_of_day: i32,
    first_day_of_week_as_epoch_day: i64,
    day_epoch: i64,
}

impl EvaluationTime {
    /// Validates arithmetic bounds only. The caller owns timezone/clock trust.
    pub(super) fn new(
        now_unix_seconds: u64,
        day_of_week: i32,
        minute_of_day: i32,
        first_day_of_week_as_epoch_day: i64,
    ) -> Option<Self> {
        if !(0..=6).contains(&day_of_week)
            || !(0..=1_439).contains(&minute_of_day)
            || !(0..=i64::from(i32::MAX) - 6).contains(&first_day_of_week_as_epoch_day)
        {
            return None;
        }
        let now_lower_bound_unix_ms = now_unix_seconds.checked_mul(1_000)?;
        Some(Self {
            now_unix_seconds,
            now_lower_bound_unix_ms,
            now_upper_bound_unix_ms: now_lower_bound_unix_ms,
            day_of_week,
            minute_of_day,
            first_day_of_week_as_epoch_day,
            day_epoch: 0,
        })
    }

    /// Builds evaluation coordinates only from the verified in-memory server
    /// anchor. A stale anchor or interval crossing a local minute is inactive.
    pub(super) fn from_trusted_clock(
        clock: &timelimit_protocol::clock::TrustedClock,
        monotonic_now_ms: u64,
    ) -> Option<Self> {
        let (lower, upper) = clock.unix_ms_bounds(monotonic_now_ms).ok()?;
        let coordinates = timelimit_policy::calendar_coordinates(lower, upper, clock.time_zone())?;
        let mut time = Self::new(
            upper / 1_000,
            coordinates.day_of_week,
            coordinates.minute_of_day,
            coordinates.first_day_of_week_as_epoch_day,
        )?;
        time.now_lower_bound_unix_ms = lower;
        time.now_upper_bound_unix_ms = upper;
        time.day_epoch = coordinates.day_of_epoch;
        Some(time)
    }
}

pub(super) struct EnrollmentIdentity<'a> {
    pub binding: &'a str,
    pub device_id: &'a str,
}

pub(super) struct ForegroundSample<'a> {
    pub observation: &'a NativeForegroundAppObservation,
    /// Caller-measured monotonic age, never inferred from cached wall time.
    pub age: Duration,
}

#[derive(serde::Serialize)]
pub(super) struct CategoryDashboard {
    categories: Vec<CategoryDashboardItem>,
}

#[derive(serde::Serialize)]
struct CategoryDashboardItem {
    id: String,
    name: String,
    used_millis: Option<u64>,
    remaining_millis: Option<u64>,
}

/// Presents only a fresh, identity-bound snapshot and the same trusted
/// calendar and local usage overlay used by native policy evaluation.
pub(super) fn category_dashboard(
    snapshot: &PolicySnapshot,
    binding: &str,
    clock: &timelimit_protocol::clock::TrustedClock,
    monotonic_now_ms: u64,
) -> Option<CategoryDashboard> {
    let time = EvaluationTime::from_trusted_clock(clock, monotonic_now_ms)?;
    if snapshot.health != PolicyHealth::Ready
        || snapshot.enrollment_binding != binding
        || time
            .now_unix_seconds
            .checked_sub(snapshot.received_at_unix_seconds)?
            > MAX_POLICY_AGE_SECONDS
    {
        return None;
    }
    let day = u64::try_from(time.day_epoch).ok()?;
    let mut categories = Vec::with_capacity(snapshot.policy.categories.len());
    for category in &snapshot.policy.categories {
        let used_millis = category
            .usage
            .iter()
            .filter(|item| item.day == day && item.start_minute == 0 && item.end_minute == 1439)
            .map(|item| item.used_ms)
            .max();
        let limits_disabled = time.now_upper_bound_unix_ms < category.disable_limits_until_ms;
        let minute = (time.day_of_week * 1_440 + time.minute_of_day) as u64;
        let blocked = (category.temp_blocked
            && (category.temp_block_time_ms == 0
                || time.now_lower_bound_unix_ms <= category.temp_block_time_ms))
            || (!limits_disabled
                && category
                    .blocked_minute_ranges
                    .iter()
                    .any(|range| range.start_minute <= minute && minute < range.end_minute));
        let remaining_millis = if blocked {
            Some(0)
        } else {
            category_remaining(category, time)?.map(|remaining| remaining.including_extra_time_ms())
        };
        categories.push(CategoryDashboardItem {
            id: category.category_id.clone(),
            name: category.title.clone(),
            used_millis,
            remaining_millis,
        });
    }
    categories.sort_by_cached_key(|category| (category.name.to_lowercase(), category.id.clone()));
    Some(CategoryDashboard { categories })
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct EvaluatedPolicy {
    pub category_id: String,
    pub remaining: Option<RemainingTime>,
    pub normal_remaining_ms: u64,
    pub extra_remaining_ms: u64,
    pub blocked_at_current_minute: bool,
    pub temporary_block_active: bool,
    pub day_epoch: u64,
}

impl EvaluatedPolicy {
    pub(super) fn counts_usage(&self) -> bool {
        self.remaining.is_some()
            && self
                .normal_remaining_ms
                .saturating_add(self.extra_remaining_ms)
                > 0
            && !self.blocked_at_current_minute
            && !self.temporary_block_active
    }
}

/// Identifies one candidate exhaustion episode. This is only for deterministic
/// de-duplication; it cannot authorize a notification or process action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ExhaustionEpisodeKey {
    /// Enforcement configuration hash excludes volatile usage/accounting.
    pub enforcement_fingerprint: [u8; 32],
    pub grant_generation: u64,
    pub binding: String,
    pub category_id: String,
    pub day_epoch: u64,
    pub bundle_id: String,
    /// Caller-provided token for the retained native instance. A PID alone is
    /// not sufficient; production integration must supply an exact-instance
    /// identity before using this machine for an action.
    pub instance_token: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct GrantGenerationKey {
    pub binding: String,
    pub category_id: String,
    pub enforcement_fingerprint: [u8; 32],
    pub day_epoch: u64,
}

/// Distinguishes newly available allowance from ordinary consumption and
/// server acknowledgement. The caller supplies only validated evaluated time.
#[derive(Default)]
pub(super) struct GrantGenerationTracker {
    key: Option<GrantGenerationKey>,
    last_available_ms: Option<u64>,
    generation: u64,
}

impl GrantGenerationTracker {
    pub(super) fn observe(
        &mut self,
        key: Option<GrantGenerationKey>,
        available_ms: Option<u64>,
    ) -> Option<u64> {
        let (Some(key), Some(available_ms)) = (key, available_ms) else {
            self.reset();
            return None;
        };
        if self.key.as_ref() != Some(&key) {
            self.key = Some(key);
            self.last_available_ms = Some(available_ms);
            self.generation = 0;
            return Some(self.generation);
        }
        let previous = self.last_available_ms?;
        if available_ms > previous {
            self.generation = self.generation.checked_add(1)?;
        }
        self.last_available_ms = Some(available_ms);
        Some(self.generation)
    }

    pub(super) fn reset(&mut self) {
        self.key = None;
        self.last_available_ms = None;
        self.generation = 0;
    }
}

/// Tracks one async native request. Episode changes discard the old request so
/// its completion cannot leave a newer episode permanently pending.
#[derive(Default)]
pub(super) struct WarningDeliveryCoordinator {
    episode: Option<ExhaustionEpisodeKey>,
    pending: Option<ExhaustionEpisodeKey>,
}

impl WarningDeliveryCoordinator {
    pub(super) fn reconcile(&mut self, episode: Option<&ExhaustionEpisodeKey>) -> bool {
        if self.episode.as_ref() == episode {
            return false;
        }
        self.episode = episode.cloned();
        self.pending = None;
        true
    }

    pub(super) fn begin(&mut self, episode: &ExhaustionEpisodeKey) -> bool {
        if self.episode.as_ref() != Some(episode) || self.pending.is_some() {
            return false;
        }
        self.pending = Some(episode.clone());
        true
    }

    pub(super) fn complete(&mut self, episode: &ExhaustionEpisodeKey) -> bool {
        if self.episode.as_ref() != Some(episode) || self.pending.as_ref() != Some(episode) {
            return false;
        }
        self.pending = None;
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ExhaustionTransition {
    None,
    Warn,
    Exhausted,
}

/// Emits one warning transition and one exhaustion transition per episode.
/// Missing/ineligible input or changed binding/assignment/app/instance clears
/// the episode; positive allowance clears it after exhaustion. This is a
/// decision primitive only;
/// callers still need native notification permission and an independent
/// termination authorization.
#[derive(Default)]
pub(super) struct ExhaustionWarningMachine {
    key: Option<ExhaustionEpisodeKey>,
    warned: bool,
    warning_pending: bool,
    exhausted: bool,
}

impl ExhaustionWarningMachine {
    pub(super) fn observe(
        &mut self,
        key: Option<ExhaustionEpisodeKey>,
        eligible: bool,
        remaining_ms: Option<u64>,
    ) -> ExhaustionTransition {
        let (Some(key), Some(remaining_ms)) = (key, remaining_ms) else {
            self.reset();
            return ExhaustionTransition::None;
        };
        if !eligible
            || key.binding.is_empty()
            || key.category_id.is_empty()
            || key.bundle_id.is_empty()
        {
            self.reset();
            return ExhaustionTransition::None;
        }
        if self.key.as_ref().is_some_and(|current| current != &key) {
            self.reset();
        }
        if remaining_ms > 0 {
            if self.exhausted {
                self.reset();
            }
            self.key = Some(key);
            if remaining_ms <= PRE_EXHAUSTION_WARNING_MS && !self.warned && !self.warning_pending {
                self.warning_pending = true;
                return ExhaustionTransition::Warn;
            }
            return ExhaustionTransition::None;
        }
        self.key.get_or_insert(key);
        if !self.warned && !self.warning_pending {
            self.warning_pending = true;
            return ExhaustionTransition::Warn;
        }
        if self.warning_pending {
            return ExhaustionTransition::None;
        }
        if !self.exhausted {
            self.exhausted = true;
            ExhaustionTransition::Exhausted
        } else {
            ExhaustionTransition::None
        }
    }

    pub(super) fn reset(&mut self) {
        self.key = None;
        self.warned = false;
        self.warning_pending = false;
        self.exhausted = false;
    }

    /// A warning remains pending until the system accepts its schedule.
    pub(super) fn warning_schedule_accepted(&mut self) {
        if self.warning_pending {
            self.warning_pending = false;
            self.warned = true;
        }
    }

    /// Allows a later retry when authorization or request scheduling failed.
    pub(super) fn warning_schedule_failed(&mut self) {
        self.warning_pending = false;
    }
}

/// Merges supported local daily effects as a full-day Android usage slot.
/// Taking max(server, baseline + delta) handles a lost receipt reply where the
/// server may already contain the action while its local effect remains.
pub(super) fn apply_usage_effects(
    snapshot: &mut timelimit_store::PolicySnapshot,
    effects: &[timelimit_store::UsageEffect],
) -> bool {
    let mut groups =
        std::collections::BTreeMap::<(String, u64), Vec<&timelimit_store::UsageEffect>>::new();
    for effect in effects {
        // Migrated overlays have no trustworthy action/receipt provenance.
        // Keep their durable record, but never turn them into enforcement.
        if effect.action_number.is_none() {
            return false;
        }
        groups
            .entry((effect.category_id.clone(), effect.day_epoch))
            .or_default()
            .push(effect);
    }
    let mut grant_groups =
        std::collections::BTreeMap::<String, Vec<&timelimit_store::UsageEffect>>::new();
    for effect in effects.iter().filter(|effect| effect.extra_ms > 0) {
        grant_groups
            .entry(effect.category_id.clone())
            .or_default()
            .push(effect);
    }
    for (category_id, mut group) in grant_groups {
        group.sort_by_key(|effect| effect.action_number);
        let Some(category) = snapshot
            .policy
            .categories
            .iter_mut()
            .find(|category| category.category_id == category_id)
        else {
            return false;
        };
        let mut available_grant = category.extra_time_ms;
        let grant_day = category.extra_time_day;
        if grant_day < -1 {
            return false;
        }
        for effect in group {
            if effect.extra_baseline_day != grant_day
                || effect.extra_baseline_ms != available_grant
                || (grant_day != -1 && grant_day != effect.day_epoch as i64)
            {
                return false;
            }
            available_grant = match available_grant.checked_sub(effect.extra_ms) {
                Some(remaining) => remaining,
                None => return false,
            };
        }
        category.extra_time_ms = available_grant;
    }
    for ((category_id, day_epoch), mut group) in groups {
        group.sort_by_key(|effect| effect.action_number);
        let Some(category) = snapshot
            .policy
            .categories
            .iter_mut()
            .find(|category| category.category_id == category_id)
        else {
            return false;
        };
        if category.usage.iter().any(|usage| {
            usage.day == day_epoch && (usage.start_minute != 0 || usage.end_minute != 1439)
        }) {
            return false;
        }
        let mut suffix = 0_u64;
        let mut expected = 0_u64;
        for effect in group.iter().rev() {
            suffix = suffix.saturating_add(effect.used_ms);
            expected = expected.max(effect.baseline_ms.saturating_add(suffix).min(86_400_000));
        }
        if let Some(usage) = category.usage.iter_mut().find(|usage| {
            usage.day == day_epoch && usage.start_minute == 0 && usage.end_minute == 1439
        }) {
            usage.used_ms = usage.used_ms.max(expected);
        } else {
            category.usage.push(timelimit_store::CachedUsage {
                day: day_epoch,
                used_ms: expected,
                start_minute: 0,
                end_minute: 1439,
            });
        }
    }
    true
}

/// Missing, stale, unsupported, or ambiguous inputs are inactive. `remaining`
/// stays None when no time rule applies; callers must not treat that as an
/// unlimited allowance or as permission to account usage. No storage or
/// protocol mutation capability is accepted by this function.
pub(super) fn evaluate(
    snapshot: Option<&PolicySnapshot>,
    enrollment: Option<EnrollmentIdentity<'_>>,
    sample: Option<ForegroundSample<'_>>,
    time: Option<EvaluationTime>,
) -> Option<EvaluatedPolicy> {
    let (snapshot, enrollment, sample, time) = (snapshot?, enrollment?, sample?, time?);
    if snapshot.health != PolicyHealth::Ready
        || enrollment.binding.len() != 64
        || !enrollment
            .binding
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || snapshot.enrollment_binding != enrollment.binding
        || enrollment.device_id.len() != 6
        || !enrollment
            .device_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric())
        || time
            .now_unix_seconds
            .checked_sub(snapshot.received_at_unix_seconds)?
            > MAX_POLICY_AGE_SECONDS
        || sample.age > MAX_OBSERVATION_AGE
        || sample.observation.state != "observed"
        || !sample.observation.session_eligible
        || !sample.observation.pid.is_some_and(|pid| pid > 0)
    {
        return None;
    }
    let bundle_id = sample.observation.bundle_id.as_deref()?;
    if bundle_id.is_empty() {
        return None;
    }
    // Legacy assigned_apps strings are deliberately never considered. A cache
    // with duplicate matching identities is ambiguous even within one category.
    let mut matching = snapshot.policy.categories.iter().flat_map(|category| {
        category.desktop_apps.iter().filter_map(move |app| {
            (app.platform == DesktopPlatform::Macos && app.bundle_id == bundle_id)
                .then_some((category, app))
        })
    });
    let (category, app) = matching.next()?;
    if matching.next().is_some() || app.device_id != enrollment.device_id {
        return None;
    }
    let remaining = category_remaining(category, time)?;
    let limits_temporarily_disabled =
        time.now_upper_bound_unix_ms < category.disable_limits_until_ms;
    Some(EvaluatedPolicy {
        category_id: category.category_id.clone(),
        normal_remaining_ms: remaining.map_or(0, |value| value.default_ms()),
        extra_remaining_ms: remaining.map_or(0, |value| {
            value
                .including_extra_time_ms()
                .saturating_sub(value.default_ms())
        }),
        remaining,
        blocked_at_current_minute: !limits_temporarily_disabled
            && category.blocked_minute_ranges.iter().any(|range| {
                let minute = (time.day_of_week * 1_440 + time.minute_of_day) as u64;
                range.start_minute <= minute && minute < range.end_minute
            }),
        temporary_block_active: category.temp_blocked
            && (category.temp_block_time_ms == 0
                || time.now_lower_bound_unix_ms <= category.temp_block_time_ms),
        day_epoch: u64::try_from(time.day_epoch).ok()?,
    })
}

fn category_remaining(
    category: &timelimit_store::CachedCategory,
    time: EvaluationTime,
) -> Option<Option<RemainingTime>> {
    let rules = category
        .rules
        .iter()
        .map(|rule| {
            TimeLimitRule::new(
                i16::try_from(rule.day_mask).ok()?,
                i64::try_from(rule.max_time_ms).ok()?,
                i32::try_from(rule.start_minute).ok()?,
                i32::try_from(rule.end_minute).ok()?,
                rule.per_day,
                rule.extra_time,
            )
            .ok()?
            .with_expiry(rule.expires_at_ms)
            .ok()
        })
        .collect::<Option<Vec<_>>>()?;
    let usage = category
        .usage
        .iter()
        .map(|usage| {
            UsedTimeItem::new(
                i64::try_from(usage.day).ok()?,
                i64::try_from(usage.used_ms).ok()?,
                i32::try_from(usage.start_minute).ok()?,
                i32::try_from(usage.end_minute).ok()?,
            )
            .ok()
        })
        .collect::<Option<Vec<_>>>()?;
    let extra_time_ms =
        if category.extra_time_day == -1 || category.extra_time_day == time.day_epoch {
            i64::try_from(category.extra_time_ms).ok()?
        } else {
            0
        };
    let limits_temporarily_disabled =
        time.now_upper_bound_unix_ms < category.disable_limits_until_ms;
    if limits_temporarily_disabled {
        Some(None)
    } else {
        get_remaining_time_at(
            time.day_of_week,
            time.minute_of_day,
            &usage,
            &rules,
            extra_time_ms,
            time.first_day_of_week_as_epoch_day,
            time.now_lower_bound_unix_ms,
        )
        .ok()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct UsageKey {
    pub generation: u64,
    pub binding: String,
    pub device_id: String,
    pub category_id: String,
    pub day_epoch: u64,
    pub bundle_id: String,
    pub pid: u32,
    pub normal_remaining_ms: u64,
    pub extra_remaining_ms: u64,
}

/// Converts consecutive eligible samples into bounded, same-identity segments.
/// Any gap over one segment or any identity boundary starts a fresh baseline.
pub(super) struct UsageSegmenter {
    key: Option<UsageKey>,
    last_ms: u64,
    accumulated_ms: u64,
    epoch: u64,
    accounting: timelimit_accounting::Accounting,
    active: bool,
    normal_remaining_ms: u64,
    extra_remaining_ms: u64,
    segment_used_ms: u64,
    segment_extra_ms: u64,
}

impl UsageSegmenter {
    pub(super) const MAX_SEGMENT_MS: u64 = 1_000;

    pub(super) fn new(now_ms: u64) -> Self {
        Self {
            key: None,
            last_ms: now_ms,
            accumulated_ms: 0,
            epoch: 1,
            accounting: timelimit_accounting::Accounting::new(1, now_ms),
            active: false,
            normal_remaining_ms: 0,
            extra_remaining_ms: 0,
            segment_used_ms: 0,
            segment_extra_ms: 0,
        }
    }

    pub(super) fn reset(&mut self, now_ms: u64) {
        self.key = None;
        self.last_ms = now_ms;
        self.accumulated_ms = 0;
        self.normal_remaining_ms = 0;
        self.extra_remaining_ms = 0;
        self.segment_used_ms = 0;
        self.segment_extra_ms = 0;
        self.restart_accounting(now_ms);
    }

    fn restart_accounting(&mut self, now_ms: u64) {
        self.epoch = self.epoch.saturating_add(1);
        self.accounting = timelimit_accounting::Accounting::new(self.epoch, now_ms);
        self.active = false;
    }

    pub(super) fn observe(
        &mut self,
        key: Option<UsageKey>,
        now_ms: u64,
    ) -> Option<(UsageKey, u64, u64)> {
        let Some(key) = key else {
            self.reset(now_ms);
            return None;
        };
        if self.key.as_ref() != Some(&key) || now_ms <= self.last_ms {
            self.normal_remaining_ms = key.normal_remaining_ms;
            self.extra_remaining_ms = key.extra_remaining_ms;
            self.segment_used_ms = 0;
            self.segment_extra_ms = 0;
            self.key = Some(key);
            self.last_ms = now_ms;
            self.accumulated_ms = 0;
            self.restart_accounting(now_ms.saturating_sub(1));
            if now_ms > 0 {
                let _ = self.accounting.observe(
                    self.epoch,
                    now_ms,
                    timelimit_accounting::Event::Activate,
                );
                self.active = true;
            }
            return None;
        }
        let delta = now_ms - self.last_ms;
        self.last_ms = now_ms;
        if delta > Self::MAX_SEGMENT_MS {
            self.normal_remaining_ms = key.normal_remaining_ms;
            self.extra_remaining_ms = key.extra_remaining_ms;
            self.segment_used_ms = 0;
            self.segment_extra_ms = 0;
            self.accumulated_ms = 0;
            self.restart_accounting(now_ms.saturating_sub(1));
            if now_ms > 0 {
                let _ = self.accounting.observe(
                    self.epoch,
                    now_ms,
                    timelimit_accounting::Event::Activate,
                );
                self.active = true;
            }
            return None;
        }
        let event = if self.active {
            timelimit_accounting::Event::Observe
        } else {
            timelimit_accounting::Event::Activate
        };
        let accounted = self.accounting.observe(self.epoch, now_ms, event).ok()?;
        self.active = true;
        let normal = accounted.min(self.normal_remaining_ms);
        self.normal_remaining_ms -= normal;
        let extra = accounted
            .saturating_sub(normal)
            .min(self.extra_remaining_ms);
        self.extra_remaining_ms -= extra;
        self.segment_used_ms = self.segment_used_ms.saturating_add(normal);
        self.segment_extra_ms = self.segment_extra_ms.saturating_add(extra);
        self.accumulated_ms = self
            .accumulated_ms
            .saturating_add(normal)
            .saturating_add(extra);
        let exhausted = self.normal_remaining_ms == 0 && self.extra_remaining_ms == 0;
        if self.accumulated_ms == 0 && exhausted {
            return None;
        }
        if self.accumulated_ms < Self::MAX_SEGMENT_MS && !exhausted {
            return None;
        }
        let used = self.segment_used_ms;
        let extra = self.segment_extra_ms;
        self.accumulated_ms = 0;
        self.segment_used_ms = 0;
        self.segment_extra_ms = 0;
        Some((key, used, extra))
    }
}

/// Constructs live inputs from only the stored policy, current enrollment,
/// fresh native observation, and verified server clock. Missing inputs clear
/// the active result.
pub(super) fn evaluate_live(
    snapshot: Option<&PolicySnapshot>,
    binding: Option<&str>,
    device_id: Option<&str>,
    observation: Option<&NativeForegroundAppObservation>,
    monotonic_now_ms: u64,
    clock: Option<&timelimit_protocol::clock::TrustedClock>,
) -> Option<EvaluatedPolicy> {
    let observation = observation?;
    let observed_at = observation.observed_at_monotonic_ms?;
    let age_ms = monotonic_now_ms.checked_sub(observed_at)?;
    evaluate(
        snapshot,
        Some(EnrollmentIdentity {
            binding: binding?,
            device_id: device_id?,
        }),
        Some(ForegroundSample {
            observation,
            age: Duration::from_millis(age_ms),
        }),
        EvaluationTime::from_trusted_clock(clock?, monotonic_now_ms),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use timelimit_protocol::clock::{ClockError, ClockSample, TrustedClock, MAX_ANCHOR_AGE_MS};
    use timelimit_store::{
        CachedCategory, CachedDesktopApp, CachedPolicy, CachedRule, CachedUsage,
    };

    const BINDING: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn trusted_clock(server_time_ms: u64, round_trip_ms: u64) -> TrustedClock {
        TrustedClock::verify(
            ClockSample {
                time_zone: "UTC".into(),
                server_time_ms,
            },
            100,
            100 + round_trip_ms,
            100 + round_trip_ms,
            None,
        )
        .unwrap()
    }

    #[test]
    fn trusted_clock_time_is_fail_closed_for_stale_or_straddling_bounds() {
        let clock = trusted_clock(1_800_000_000_000, 50);
        assert!(EvaluationTime::from_trusted_clock(&clock, 100 + MAX_ANCHOR_AGE_MS + 1).is_none());
        assert!(EvaluationTime::from_trusted_clock(&clock, 99).is_none());

        // The 20 ms monotonic advance makes the lower bound end at :59.990;
        // the 20 ms RTT uncertainty then crosses into the next minute.
        let crossing_minute = trusted_clock(1_800_000_059_970, 20);
        assert!(EvaluationTime::from_trusted_clock(&crossing_minute, 140).is_none());

        let stable = trusted_clock(1_800_000_000_000, 50);
        let time = EvaluationTime::from_trusted_clock(&stable, 150).unwrap();
        let (lower, upper) = stable.unix_ms_bounds(150).unwrap();
        assert_eq!(time.now_lower_bound_unix_ms, lower);
        let expected = timelimit_policy::calendar_coordinates(lower, upper, "UTC").unwrap();
        assert_eq!(time.day_of_week, expected.day_of_week);
        assert_eq!(time.minute_of_day, expected.minute_of_day);
        assert_eq!(
            time.first_day_of_week_as_epoch_day,
            expected.first_day_of_week_as_epoch_day
        );

        assert_eq!(
            TrustedClock::verify(
                ClockSample {
                    time_zone: "UTC".into(),
                    server_time_ms: 0,
                },
                100,
                100,
                100,
                None,
            ),
            Err(ClockError::InvalidSample)
        );
    }

    fn snapshot() -> PolicySnapshot {
        PolicySnapshot {
            enrollment_binding: BINDING.into(),
            full_version: 1,
            api_level: 1,
            received_at_unix_seconds: 1_000,
            health: PolicyHealth::Ready,
            policy: CachedPolicy {
                categories: vec![CachedCategory {
                    session_durations: vec![],
                    category_id: "cat001".into(),
                    title: "Study".into(),
                    base_version: "1".into(),
                    assignment_version: "1".into(),
                    rules_version: "1".into(),
                    usage_version: "1".into(),
                    extra_time_ms: 0,
                    extra_time_day: -1,
                    temp_blocked: false,
                    temp_block_time_ms: 0,
                    disable_limits_until_ms: 0,
                    blocked_minute_ranges: vec![],
                    assigned_apps: vec![],
                    desktop_apps: vec![CachedDesktopApp {
                        platform: DesktopPlatform::Macos,
                        bundle_id: "com.example.study".into(),
                        device_id: "dev001".into(),
                    }],
                    rules: vec![CachedRule {
                        session_duration_ms: 0,
                        session_pause_ms: 0,
                        rule_id: "r1".into(),
                        expires_at_ms: None,
                        extra_time: false,
                        day_mask: 127,
                        max_time_ms: 60_000,
                        start_minute: 0,
                        end_minute: 1_439,
                        per_day: true,
                    }],
                    usage: vec![CachedUsage {
                        day: 100,
                        used_ms: 10_000,
                        start_minute: 0,
                        end_minute: 1_439,
                    }],
                }],
            },
        }
    }

    #[test]
    fn dashboard_uses_current_day_overlay_and_extra_time() {
        let clock = trusted_clock(8_640_000_000, 0);
        let mut policy = snapshot();
        policy.received_at_unix_seconds = 8_640_000;
        policy.policy.categories[0].extra_time_ms = 20_000;
        assert!(apply_usage_effects(
            &mut policy,
            &[timelimit_store::UsageEffect {
                action_number: Some(1),
                category_id: "cat001".into(),
                day_epoch: 100,
                baseline_ms: 10_000,
                extra_baseline_ms: 20_000,
                extra_baseline_day: -1,
                used_ms: 5_000,
                extra_ms: 0,
            }]
        ));
        let result =
            serde_json::to_value(category_dashboard(&policy, BINDING, &clock, 100).unwrap())
                .unwrap();
        assert_eq!(result["categories"][0]["used_millis"], 15_000);
        assert_eq!(result["categories"][0]["remaining_millis"], 65_000);
    }

    #[test]
    fn dashboard_reports_zero_remaining_for_blocked_category_without_time_limit() {
        let clock = trusted_clock(8_640_000_000, 0);
        let mut policy = snapshot();
        policy.received_at_unix_seconds = 8_640_000;
        policy.policy.categories[0].rules.clear();
        policy.policy.categories[0].temp_blocked = true;
        let result =
            serde_json::to_value(category_dashboard(&policy, BINDING, &clock, 100).unwrap())
                .unwrap();
        assert_eq!(result["categories"][0]["remaining_millis"], 0);
    }

    #[test]
    fn dashboard_sorts_categories_and_does_not_add_overlapping_slots() {
        let clock = trusted_clock(8_640_000_000, 0);
        let mut policy = snapshot();
        policy.received_at_unix_seconds = 8_640_000;
        let mut second = policy.policy.categories[0].clone();
        second.category_id = "cat002".into();
        second.title = "Art".into();
        second.rules.clear();
        second.usage.push(CachedUsage {
            day: 100,
            used_ms: 20_000,
            start_minute: 0,
            end_minute: 1439,
        });
        second.usage.push(CachedUsage {
            day: 99,
            used_ms: 50_000,
            start_minute: 0,
            end_minute: 1439,
        });
        policy.policy.categories.push(second);
        let result =
            serde_json::to_value(category_dashboard(&policy, BINDING, &clock, 100).unwrap())
                .unwrap();
        assert_eq!(result["categories"][0]["id"], "cat002");
        assert_eq!(result["categories"][0]["used_millis"], 20_000);
        assert!(result["categories"][0]["remaining_millis"].is_null());
        assert_eq!(result["categories"][1]["id"], "cat001");
    }

    #[test]
    fn dashboard_rejects_stale_or_wrong_identity_and_preserves_unknown_usage() {
        let clock = trusted_clock(8_640_000_000, 0);
        let mut policy = snapshot();
        policy.received_at_unix_seconds = 8_640_000;
        policy.policy.categories[0].usage[0].start_minute = 30;
        policy.policy.categories[0].rules.clear();
        let result =
            serde_json::to_value(category_dashboard(&policy, BINDING, &clock, 100).unwrap())
                .unwrap();
        assert!(result["categories"][0]["used_millis"].is_null());
        assert!(result["categories"][0]["remaining_millis"].is_null());
        assert!(category_dashboard(&policy, "other", &clock, 100).is_none());
        assert!(category_dashboard(&policy, BINDING, &clock, 121_100).is_none());
        policy.health = PolicyHealth::UnsupportedPolicy;
        assert!(category_dashboard(&policy, BINDING, &clock, 100).is_none());
    }

    fn observed() -> NativeForegroundAppObservation {
        let mut observation = NativeForegroundAppObservation::observed(
            Some("com.example.study".into()),
            "Study".into(),
            42,
        );
        observation.observed_at_monotonic_ms = Some(100);
        observation
    }

    fn enrollment() -> EnrollmentIdentity<'static> {
        EnrollmentIdentity {
            binding: BINDING,
            device_id: "dev001",
        }
    }

    fn time() -> Option<EvaluationTime> {
        EvaluationTime::new(1_001, 0, 600, 100)
    }

    #[test]
    fn enforcement_fingerprint_is_stable_for_usage_and_sensitive_to_config() {
        let category = snapshot().policy.categories.remove(0);
        let fingerprint = enforcement_fingerprint(&category, "Europe/Berlin").unwrap();

        let mut usage_refresh = category.clone();
        usage_refresh.usage_version = "next-usage-version".into();
        usage_refresh.usage[0].used_ms += 5_000;
        usage_refresh.base_version = "next-policy-version".into();
        assert_eq!(
            enforcement_fingerprint(&usage_refresh, "Europe/Berlin"),
            Some(fingerprint)
        );

        let mut assigned = category.clone();
        assigned.desktop_apps[0].bundle_id = "com.example.other".into();
        assert_ne!(
            enforcement_fingerprint(&assigned, "Europe/Berlin"),
            Some(fingerprint)
        );

        let mut grant_change = category.clone();
        grant_change.extra_time_ms += 10_000;
        // Grant amount is volatile allowance, tracked after local overlays.
        assert_eq!(
            enforcement_fingerprint(&grant_change, "Europe/Berlin"),
            Some(fingerprint)
        );

        let mut rule_change = category.clone();
        rule_change.rules[0].max_time_ms += 1_000;
        assert_ne!(
            enforcement_fingerprint(&rule_change, "Europe/Berlin"),
            Some(fingerprint)
        );
        assert_ne!(enforcement_fingerprint(&category, "UTC"), Some(fingerprint));

        let mut reordered = category.clone();
        reordered.assigned_apps = vec!["z.app".into(), "a.app".into()];
        reordered.desktop_apps.push(CachedDesktopApp {
            platform: DesktopPlatform::Macos,
            bundle_id: "com.example.additional".into(),
            device_id: "dev001".into(),
        });
        reordered.rules.push(CachedRule {
            session_duration_ms: 0,
            session_pause_ms: 0,
            rule_id: "r0".into(),
            expires_at_ms: None,
            extra_time: false,
            day_mask: 1,
            max_time_ms: 30_000,
            start_minute: 0,
            end_minute: 1_439,
            per_day: true,
        });
        let ordered_fingerprint = enforcement_fingerprint(&reordered, "Europe/Berlin");
        reordered.assigned_apps.reverse();
        reordered.desktop_apps.reverse();
        reordered.rules.reverse();
        assert_eq!(
            enforcement_fingerprint(&reordered, "Europe/Berlin"),
            ordered_fingerprint
        );

        let mut raw_snapshot = snapshot();
        raw_snapshot.policy.categories[0].extra_time_ms = 20_000;
        let stored_fingerprints = enforcement_fingerprints(&raw_snapshot, "Europe/Berlin");
        let mut usage_refresh_snapshot = raw_snapshot.clone();
        usage_refresh_snapshot.full_version += 1;
        usage_refresh_snapshot.policy.categories[0].base_version = "next-policy-version".into();
        usage_refresh_snapshot.policy.categories[0].usage_version = "usage-next".into();
        usage_refresh_snapshot.policy.categories[0].usage[0].used_ms += 1_000;
        assert_eq!(
            enforcement_fingerprints(&usage_refresh_snapshot, "Europe/Berlin"),
            stored_fingerprints
        );
        let mut usage_overlay = raw_snapshot.clone();
        let effect = timelimit_store::UsageEffect {
            action_number: Some(1),
            category_id: "cat001".into(),
            day_epoch: 100,
            baseline_ms: 10_000,
            extra_baseline_ms: 20_000,
            extra_baseline_day: -1,
            used_ms: 1_000,
            extra_ms: 5_000,
        };
        assert!(apply_usage_effects(&mut usage_overlay, &[effect]));
        assert_eq!(usage_overlay.policy.categories[0].extra_time_ms, 15_000);
        assert_eq!(
            stored_fingerprints.get("cat001"),
            Some(
                &enforcement_fingerprint(&raw_snapshot.policy.categories[0], "Europe/Berlin")
                    .unwrap()
            )
        );
    }

    fn usage_key() -> UsageKey {
        UsageKey {
            generation: 1,
            binding: BINDING.into(),
            device_id: "dev001".into(),
            category_id: "cat001".into(),
            day_epoch: 100,
            bundle_id: "com.example.study".into(),
            pid: 42,
            normal_remaining_ms: 60_000,
            extra_remaining_ms: 0,
        }
    }

    #[test]
    fn usage_segments_require_contiguous_stable_identity_and_bound_gaps() {
        let key = usage_key();
        let mut segmenter = UsageSegmenter::new(0);
        assert_eq!(segmenter.observe(Some(key.clone()), 10), None);
        assert_eq!(segmenter.observe(Some(key.clone()), 510), None);
        assert_eq!(
            segmenter.observe(Some(key.clone()), 1_010),
            Some((key.clone(), 1_000, 0))
        );
        assert_eq!(segmenter.observe(Some(key.clone()), 3_010), None);
        assert_eq!(
            segmenter.observe(Some(key.clone()), 4_010),
            Some((key.clone(), 1_000, 0))
        );

        let mut changed = key.clone();
        changed.generation += 1;
        assert_eq!(segmenter.observe(Some(changed.clone()), 4_011), None);
        assert_eq!(
            segmenter.observe(Some(changed.clone()), 5_011),
            Some((changed, 1_000, 0))
        );
        segmenter.reset(5_012);
        assert_eq!(segmenter.observe(Some(key), 6_012), None);
    }

    #[test]
    fn usage_segments_split_at_normal_boundary_and_cap_at_scoped_grant() {
        let mut key = usage_key();
        key.normal_remaining_ms = 250;
        key.extra_remaining_ms = 350;
        let mut segmenter = UsageSegmenter::new(0);
        assert_eq!(segmenter.observe(Some(key.clone()), 1), None);
        assert_eq!(segmenter.observe(Some(key.clone()), 501), None);
        assert_eq!(
            segmenter.observe(Some(key.clone()), 601),
            Some((key, 250, 350))
        );
    }

    #[test]
    fn usage_identity_boundaries_discard_partial_segments() {
        let base = usage_key();
        let mut segmenter = UsageSegmenter::new(0);
        let mut start = 10;
        for changed in [
            UsageKey {
                binding: "b".repeat(64),
                ..base.clone()
            },
            UsageKey {
                device_id: "dev002".into(),
                ..base.clone()
            },
            UsageKey {
                category_id: "cat002".into(),
                ..base.clone()
            },
            UsageKey {
                day_epoch: 101,
                ..base.clone()
            },
            UsageKey {
                bundle_id: "com.example.other".into(),
                ..base.clone()
            },
            UsageKey {
                pid: 43,
                ..base.clone()
            },
        ] {
            assert_eq!(segmenter.observe(Some(base.clone()), start), None);
            assert_eq!(segmenter.observe(Some(changed.clone()), start + 500), None);
            assert_eq!(
                segmenter.observe(Some(changed.clone()), start + 1_500),
                Some((changed, 1_000, 0))
            );
            start += 2_000;
        }
    }

    fn check(
        snapshot: &PolicySnapshot,
        observation: &NativeForegroundAppObservation,
    ) -> Option<EvaluatedPolicy> {
        evaluate(
            Some(snapshot),
            Some(enrollment()),
            Some(ForegroundSample {
                observation,
                age: Duration::ZERO,
            }),
            time(),
        )
    }

    #[test]
    fn evaluator_applies_cached_rule_expiry_at_trusted_lower_bound() {
        let mut policy = snapshot();
        let observation = observed();

        policy.policy.categories[0].rules[0].expires_at_ms = Some(1_001_001);
        assert_eq!(
            check(&policy, &observation)
                .unwrap()
                .remaining
                .unwrap()
                .default_ms(),
            50_000
        );

        policy.policy.categories[0].rules[0].expires_at_ms = Some(1_001_000);
        assert_eq!(check(&policy, &observation).unwrap().remaining, None);

        // The upper end of trusted time may have crossed expiry while the
        // lower end has not; evaluation keeps the rule active until certain.
        let mut uncertain = EvaluationTime::new(1_001, 0, 600, 100).unwrap();
        uncertain.now_lower_bound_unix_ms = 1_000_999;
        policy.policy.categories[0].rules[0].expires_at_ms = Some(1_001_000);
        assert_eq!(
            evaluate(
                Some(&policy),
                Some(enrollment()),
                Some(ForegroundSample {
                    observation: &observation,
                    age: Duration::ZERO,
                }),
                Some(uncertain),
            )
            .unwrap()
            .remaining
            .unwrap()
            .default_ms(),
            50_000
        );
    }

    #[test]
    fn category_exceptions_use_conservative_clock_boundaries() {
        let policy = snapshot();
        let observation = observed();

        let mut indefinite = policy.clone();
        indefinite.policy.categories[0].temp_blocked = true;
        let indefinite_result = evaluate(
            Some(&indefinite),
            Some(enrollment()),
            Some(ForegroundSample {
                observation: &observation,
                age: Duration::ZERO,
            }),
            time(),
        )
        .unwrap();
        assert!(indefinite_result.temporary_block_active);

        let mut not_blocked = policy.clone();
        not_blocked.policy.categories[0].temp_block_time_ms = 2_000_000;
        let not_blocked_result = evaluate(
            Some(&not_blocked),
            Some(enrollment()),
            Some(ForegroundSample {
                observation: &observation,
                age: Duration::ZERO,
            }),
            time(),
        )
        .unwrap();
        assert!(!not_blocked_result.temporary_block_active);

        let mut blocked = policy.clone();
        let category = &mut blocked.policy.categories[0];
        category.temp_blocked = true;
        category.temp_block_time_ms = 1_001_000;
        category.disable_limits_until_ms = 1_001_001;
        category.blocked_minute_ranges = vec![timelimit_store::CachedMinuteRange {
            start_minute: 600,
            end_minute: 601,
        }];

        // Expiry equality stays blocked; the known upper bound is strictly
        // before DLU, so both limit decisions are suppressed.
        let mut exact_expiry = time().unwrap();
        exact_expiry.now_lower_bound_unix_ms = 1_001_000;
        exact_expiry.now_upper_bound_unix_ms = 1_001_000;
        let result = evaluate(
            Some(&blocked),
            Some(enrollment()),
            Some(ForegroundSample {
                observation: &observation,
                age: Duration::ZERO,
            }),
            Some(exact_expiry),
        )
        .unwrap();
        assert!(result.temporary_block_active);
        assert!(!result.blocked_at_current_minute);
        assert_eq!(result.remaining, None);

        // A trusted lower bound strictly past expiry clears the temporary
        // block, while upper-bound equality keeps limits active.
        let mut after_expiry = time().unwrap();
        after_expiry.now_lower_bound_unix_ms = 1_001_001;
        after_expiry.now_upper_bound_unix_ms = 1_001_001;
        let result = evaluate(
            Some(&blocked),
            Some(enrollment()),
            Some(ForegroundSample {
                observation: &observation,
                age: Duration::ZERO,
            }),
            Some(after_expiry),
        )
        .unwrap();
        assert!(!result.temporary_block_active);
        assert!(result.blocked_at_current_minute);
        assert!(result.remaining.is_some());

        // Uncertainty straddling both boundaries grants neither exception.
        let mut uncertain = time().unwrap();
        uncertain.now_lower_bound_unix_ms = 1_000_999;
        uncertain.now_upper_bound_unix_ms = 1_001_001;
        let result = evaluate(
            Some(&blocked),
            Some(enrollment()),
            Some(ForegroundSample {
                observation: &observation,
                age: Duration::ZERO,
            }),
            Some(uncertain),
        )
        .unwrap();
        assert!(result.temporary_block_active);
        assert!(result.blocked_at_current_minute);
        assert!(result.remaining.is_some());
    }

    #[test]
    fn live_input_construction_requires_fresh_bound_policy_and_trusted_clock() {
        let mut snapshot = snapshot();
        snapshot.received_at_unix_seconds = 1_800_000_000;
        let observation = observed();
        let clock = trusted_clock(1_800_000_000_000, 50);
        assert!(evaluate_live(
            Some(&snapshot),
            Some(BINDING),
            Some("dev001"),
            Some(&observation),
            150,
            Some(&clock),
        )
        .is_some());

        assert!(evaluate_live(
            Some(&snapshot),
            Some(BINDING),
            Some("dev001"),
            Some(&observation),
            3_201,
            Some(&clock),
        )
        .is_none());
        assert!(evaluate_live(
            Some(&snapshot),
            Some(BINDING),
            Some("dev001"),
            Some(&observation),
            99,
            Some(&clock),
        )
        .is_none());
        assert!(evaluate_live(
            Some(&snapshot),
            Some(BINDING),
            Some("dev001"),
            Some(&observation),
            150,
            None,
        )
        .is_none());
        assert!(evaluate_live(
            Some(&snapshot),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            Some("dev001"),
            Some(&observation),
            150,
            Some(&clock),
        )
        .is_none());
        assert!(evaluate_live(
            Some(&snapshot),
            Some(BINDING),
            Some("dev002"),
            Some(&observation),
            150,
            Some(&clock),
        )
        .is_none());

        let mut unsupported = snapshot;
        unsupported.health = PolicyHealth::UnsupportedPolicy;
        assert!(evaluate_live(
            Some(&unsupported),
            Some(BINDING),
            Some("dev001"),
            Some(&observation),
            150,
            Some(&clock),
        )
        .is_none());
    }

    #[test]
    fn matching_typed_bundle_evaluates_restrictive_rules_and_cached_usage() {
        let mut snapshot = snapshot();
        let mut restrictive = snapshot.policy.categories[0].rules[0].clone();
        restrictive.rule_id = "r2".into();
        restrictive.max_time_ms = 25_000;
        snapshot.policy.categories[0].rules.push(restrictive);
        let result = check(&snapshot, &observed()).unwrap();
        assert_eq!(result.category_id, "cat001");
        assert_eq!(result.remaining.unwrap().default_ms(), 15_000);
        assert_eq!(result.remaining.unwrap().including_extra_time_ms(), 15_000);
        snapshot.policy.categories[0].usage[0].used_ms = 30_000;
        assert_eq!(
            check(&snapshot, &observed())
                .unwrap()
                .remaining
                .unwrap()
                .default_ms(),
            0
        );
    }

    #[test]
    fn grant_applies_only_to_unscoped_or_matching_epoch_day() {
        let mut policy = snapshot();
        policy.policy.categories[0].extra_time_ms = 5_000;
        policy.policy.categories[0].rules.push(CachedRule {
            session_duration_ms: 0,
            session_pause_ms: 0,
            rule_id: "extra".into(),
            expires_at_ms: None,
            extra_time: true,
            day_mask: 127,
            max_time_ms: 120_000,
            start_minute: 0,
            end_minute: 1_439,
            per_day: true,
        });
        let current = check(&policy, &observed()).unwrap();
        assert_eq!(current.normal_remaining_ms, 50_000);
        assert_eq!(current.extra_remaining_ms, 5_000);

        policy.policy.categories[0].extra_time_day = 101;
        let other_day = check(&policy, &observed()).unwrap();
        assert_eq!(other_day.normal_remaining_ms, 50_000);
        assert_eq!(other_day.extra_remaining_ms, 0);

        policy.policy.categories[0].extra_time_day = -1;
        let unscoped = check(&policy, &observed()).unwrap();
        assert_eq!(unscoped.extra_remaining_ms, 5_000);
    }

    #[test]
    fn blocked_minute_decision_uses_monday_first_week_and_survives_no_time_rule() {
        for day in 0..=6 {
            let mut policy = snapshot();
            policy.policy.categories[0].rules.clear();
            policy.policy.categories[0].blocked_minute_ranges =
                vec![timelimit_store::CachedMinuteRange {
                    start_minute: day as u64 * 1_440,
                    end_minute: day as u64 * 1_440 + 1,
                }];
            let decision = evaluate(
                Some(&policy),
                Some(enrollment()),
                Some(ForegroundSample {
                    observation: &observed(),
                    age: Duration::ZERO,
                }),
                EvaluationTime::new(1_001, day, 0, 100),
            )
            .unwrap();
            assert!(decision.blocked_at_current_minute, "day {day}");
            assert_eq!(decision.remaining, None, "day {day}");
            assert!(!decision.counts_usage(), "day {day}");
        }
        let mut sunday_end = snapshot();
        sunday_end.policy.categories[0].blocked_minute_ranges =
            vec![timelimit_store::CachedMinuteRange {
                start_minute: 10_079,
                end_minute: 10_080,
            }];
        let sunday = evaluate(
            Some(&sunday_end),
            Some(enrollment()),
            Some(ForegroundSample {
                observation: &observed(),
                age: Duration::ZERO,
            }),
            EvaluationTime::new(1_001, 6, 1_439, 100),
        )
        .unwrap();
        assert!(sunday.blocked_at_current_minute);

        sunday_end.policy.categories[0].blocked_minute_ranges =
            vec![timelimit_store::CachedMinuteRange {
                start_minute: 10_079,
                end_minute: 10_080,
            }];
        let monday = evaluate(
            Some(&sunday_end),
            Some(enrollment()),
            Some(ForegroundSample {
                observation: &observed(),
                age: Duration::ZERO,
            }),
            EvaluationTime::new(1_001, 0, 0, 100),
        )
        .unwrap();
        assert!(!monday.blocked_at_current_minute);
        let range = timelimit_store::CachedMinuteRange {
            start_minute: 1_470,
            end_minute: 1_472,
        };
        sunday_end.policy.categories[0].blocked_minute_ranges = vec![range];
        for (minute, blocked) in [(29, false), (30, true), (31, true), (32, false)] {
            let decision = evaluate(
                Some(&sunday_end),
                Some(enrollment()),
                Some(ForegroundSample {
                    observation: &observed(),
                    age: Duration::ZERO,
                }),
                EvaluationTime::new(1_001, 1, minute, 100),
            )
            .unwrap();
            assert_eq!(
                decision.blocked_at_current_minute, blocked,
                "minute {minute}"
            );
        }
    }

    #[test]
    fn usage_accrual_requires_available_unblocked_allowance() {
        let mut decision = evaluate(
            Some(&snapshot()),
            Some(enrollment()),
            Some(ForegroundSample {
                observation: &observed(),
                age: Duration::ZERO,
            }),
            time(),
        )
        .unwrap();
        assert!(decision.counts_usage(), "positive allowance is eligible");

        decision.blocked_at_current_minute = true;
        assert!(
            !decision.counts_usage(),
            "blocked current minute is ineligible"
        );
        decision.blocked_at_current_minute = false;

        decision.temporary_block_active = true;
        assert!(
            !decision.counts_usage(),
            "active temporary block is ineligible"
        );
        decision.temporary_block_active = false;

        decision.normal_remaining_ms = 0;
        decision.extra_remaining_ms = 0;
        assert!(
            !decision.counts_usage(),
            "exhausted allowance is ineligible"
        );
    }

    #[test]
    fn local_daily_usage_affects_remaining_and_does_not_double_count_server_echo() {
        let first_effect = timelimit_store::UsageEffect {
            action_number: Some(1),
            category_id: "cat001".into(),
            day_epoch: 100,
            baseline_ms: 10_000,
            extra_baseline_ms: 0,
            extra_baseline_day: -1,
            used_ms: 20_000,
            extra_ms: 0,
        };
        let mut offline = snapshot();
        assert!(apply_usage_effects(
            &mut offline,
            std::slice::from_ref(&first_effect)
        ));
        assert_eq!(
            check(&offline, &observed())
                .unwrap()
                .remaining
                .unwrap()
                .default_ms(),
            30_000
        );

        let mut echoed = snapshot();
        echoed.policy.categories[0].usage[0].used_ms = 30_000;
        assert!(apply_usage_effects(&mut echoed, &[first_effect]));
        assert_eq!(echoed.policy.categories[0].usage[0].used_ms, 30_000);
        assert_eq!(
            check(&echoed, &observed())
                .unwrap()
                .remaining
                .unwrap()
                .default_ms(),
            30_000
        );

        let mut first_pull = snapshot();
        first_pull.policy.categories[0].usage[0].used_ms = 120;
        let mut older = effect();
        older.baseline_ms = 100;
        older.used_ms = 20;
        older.action_number = Some(0);
        let mut newer = effect();
        newer.baseline_ms = 120;
        newer.used_ms = 30;
        newer.action_number = Some(1);
        assert!(apply_usage_effects(&mut first_pull, &[older, newer]));
        assert_eq!(first_pull.policy.categories[0].usage[0].used_ms, 150);

        let mut second_pull = snapshot();
        second_pull.policy.categories[0].usage[0].used_ms = 200;
        let mut next_generation = effect();
        next_generation.baseline_ms = 200;
        next_generation.used_ms = 30;
        next_generation.action_number = Some(2);
        assert!(apply_usage_effects(&mut second_pull, &[next_generation]));
        assert_eq!(second_pull.policy.categories[0].usage[0].used_ms, 230);
    }

    #[test]
    fn usage_overlay_applies_pinned_extra_grant_and_rejects_mismatch() {
        let mut extra = snapshot();
        extra.policy.categories[0].extra_time_ms = 5;
        let consumption = timelimit_store::UsageEffect {
            extra_baseline_ms: 5,
            extra_baseline_day: -1,
            extra_ms: 1,
            ..effect()
        };
        assert!(apply_usage_effects(&mut extra, &[consumption.clone()]));
        assert_eq!(extra.policy.categories[0].extra_time_ms, 4);
        let mut mismatch = snapshot();
        mismatch.policy.categories[0].extra_time_ms = 4;
        assert!(!apply_usage_effects(&mut mismatch, &[consumption]));
        let mut partial = snapshot();
        partial.policy.categories[0].usage[0].end_minute = 600;
        assert!(!apply_usage_effects(&mut partial, &[effect()]));
        let mut legacy = snapshot();
        assert!(!apply_usage_effects(
            &mut legacy,
            &[timelimit_store::UsageEffect {
                action_number: None,
                baseline_ms: 120,
                used_ms: 20,
                ..effect()
            }],
        ));
    }

    #[test]
    fn migrated_usage_only_effects_remain_usable_without_a_grant_baseline() {
        let mut legacy = snapshot();
        let mut usage_only = effect();
        usage_only.extra_baseline_day = -2;
        usage_only.extra_baseline_ms = 0;
        assert!(apply_usage_effects(&mut legacy, &[usage_only]));
        assert_eq!(legacy.policy.categories[0].extra_time_ms, 0);
    }

    fn effect() -> timelimit_store::UsageEffect {
        timelimit_store::UsageEffect {
            action_number: Some(1),
            category_id: "cat001".into(),
            day_epoch: 100,
            baseline_ms: 10_000,
            extra_baseline_ms: 0,
            extra_baseline_day: -1,
            used_ms: 20_000,
            extra_ms: 0,
        }
    }

    #[test]
    fn mixed_case_native_bundle_id_matches_canonical_assignment_identity() {
        let mut snapshot = snapshot();
        snapshot.policy.categories[0].desktop_apps[0].bundle_id = "com.example.editor".into();
        let mut observation = observed();
        observation.bundle_id = timelimit_protocol::canonical_macos_bundle_id("com.example.Editor");

        assert_eq!(observation.bundle_id.as_deref(), Some("com.example.editor"));
        assert!(check(&snapshot, &observation).is_some());
    }

    #[test]
    fn missing_inputs_are_inactive() {
        let snapshot = snapshot();
        let observation = observed();
        let sample = || {
            Some(ForegroundSample {
                observation: &observation,
                age: Duration::ZERO,
            })
        };
        assert!(evaluate(None, Some(enrollment()), sample(), time()).is_none());
        assert!(evaluate(Some(&snapshot), None, sample(), time()).is_none());
        assert!(evaluate(Some(&snapshot), Some(enrollment()), None, time()).is_none());
        assert!(evaluate(Some(&snapshot), Some(enrollment()), sample(), None).is_none());
    }

    #[test]
    fn missing_legacy_mismatched_and_ambiguous_assignments_are_inactive() {
        let mut snapshot = snapshot();
        snapshot.policy.categories[0].desktop_apps.clear();
        snapshot.policy.categories[0]
            .assigned_apps
            .push("com.example.study".into());
        assert!(check(&snapshot, &observed()).is_none());
        snapshot.policy.categories[0]
            .desktop_apps
            .push(CachedDesktopApp {
                platform: DesktopPlatform::Macos,
                bundle_id: "com.example.other".into(),
                device_id: "dev001".into(),
            });
        assert!(check(&snapshot, &observed()).is_none());
        snapshot.policy.categories[0].desktop_apps[0].bundle_id = "com.example.study".into();
        snapshot.policy.categories[0].desktop_apps[0].device_id = "dev002".into();
        assert!(check(&snapshot, &observed()).is_none());
        snapshot.policy.categories[0].desktop_apps[0].device_id = "dev001".into();
        let duplicate = snapshot.policy.categories[0].desktop_apps[0].clone();
        snapshot.policy.categories[0].desktop_apps.push(duplicate);
        assert!(check(&snapshot, &observed()).is_none());
    }

    #[test]
    fn unsupported_wrong_binding_stale_and_future_snapshots_are_inactive() {
        for health in [PolicyHealth::Inactive, PolicyHealth::UnsupportedPolicy] {
            let mut snapshot = snapshot();
            snapshot.health = health;
            assert!(check(&snapshot, &observed()).is_none());
        }
        let mut snapshot = snapshot();
        snapshot.enrollment_binding = "b".repeat(64);
        assert!(check(&snapshot, &observed()).is_none());
        snapshot.enrollment_binding = BINDING.into();
        for received in [880, 1_002, u64::MAX] {
            snapshot.received_at_unix_seconds = received;
            assert!(check(&snapshot, &observed()).is_none());
        }
        snapshot.received_at_unix_seconds = 881;
        assert!(check(&snapshot, &observed()).is_some());
    }

    #[test]
    fn observer_failure_missing_identity_and_stale_samples_are_inactive() {
        let snapshot = snapshot();
        assert!(check(&snapshot, &NativeForegroundAppObservation::unavailable()).is_none());
        assert!(check(&snapshot, &crate::unsupported_platform_observation()).is_none());
        let mut observation = observed();
        observation.bundle_id = None;
        assert!(check(&snapshot, &observation).is_none());
        observation = observed();
        observation.pid = None;
        assert!(check(&snapshot, &observation).is_none());
        observation.pid = Some(0);
        assert!(check(&snapshot, &observation).is_none());
        observation = observed();
        assert!(evaluate(
            Some(&snapshot),
            Some(enrollment()),
            Some(ForegroundSample {
                observation: &observation,
                age: MAX_OBSERVATION_AGE + Duration::from_nanos(1),
            }),
            time()
        )
        .is_none());
    }

    #[test]
    fn invalid_time_or_cached_arithmetic_is_inactive() {
        for (day, minute, week) in [
            (-1, 0, 100),
            (7, 0, 100),
            (0, -1, 100),
            (0, 1_440, 100),
            (0, 0, -1),
            (0, 0, i64::from(i32::MAX)),
        ] {
            assert!(EvaluationTime::new(1_001, day, minute, week).is_none());
        }
        let mut snapshot = snapshot();
        snapshot.policy.categories[0].rules[0].max_time_ms = u64::MAX;
        assert!(check(&snapshot, &observed()).is_none());
        snapshot.policy.categories[0].rules[0].max_time_ms = 60_000;
        snapshot.policy.categories[0].usage[0].used_ms = u64::MAX;
        assert!(check(&snapshot, &observed()).is_none());
    }

    #[test]
    fn no_applicable_rules_preserve_an_unknown_time_result() {
        let mut snapshot = snapshot();
        snapshot.policy.categories[0].rules[0].day_mask = 2;
        let decision = check(&snapshot, &observed()).unwrap();
        assert_eq!(decision.remaining, None);
        assert!(!decision.blocked_at_current_minute);
        snapshot.policy.categories[0].rules.clear();
        let decision = check(&snapshot, &observed()).unwrap();
        assert_eq!(decision.remaining, None);
        assert!(!decision.blocked_at_current_minute);
    }

    #[test]
    fn session_ineligibility_keeps_policy_evaluation_inactive() {
        let snapshot = snapshot();
        let mut observation = observed();
        observation.session_eligible = false;
        assert!(check(&snapshot, &observation).is_none());
    }

    fn exhaustion_key() -> ExhaustionEpisodeKey {
        ExhaustionEpisodeKey {
            enforcement_fingerprint: [1; 32],
            grant_generation: 0,
            binding: BINDING.into(),
            category_id: "category-1".into(),
            day_epoch: 15,
            bundle_id: "com.example.Editor".into(),
            instance_token: 7,
        }
    }

    fn grant_key() -> GrantGenerationKey {
        GrantGenerationKey {
            binding: BINDING.into(),
            category_id: "category-1".into(),
            enforcement_fingerprint: [1; 32],
            day_epoch: 15,
        }
    }

    #[test]
    fn grant_generation_ignores_consumption_and_server_ack_but_counts_increases() {
        let mut tracker = GrantGenerationTracker::default();
        let key = grant_key();
        assert_eq!(tracker.observe(Some(key.clone()), Some(120_000)), Some(0));
        assert_eq!(tracker.observe(Some(key.clone()), Some(110_000)), Some(0));
        // Server acknowledgement and base-version refresh leave effective
        // available time unchanged, so do not create a new grant generation.
        assert_eq!(tracker.observe(Some(key.clone()), Some(110_000)), Some(0));
        assert_eq!(tracker.observe(Some(key.clone()), Some(110_000)), Some(0));
        // A small grant increments once even when still in the warning band.
        assert_eq!(tracker.observe(Some(key.clone()), Some(115_000)), Some(1));
        assert_eq!(tracker.observe(Some(key.clone()), Some(115_000)), Some(1));
        assert_eq!(tracker.observe(Some(key.clone()), Some(250_000)), Some(2));
        assert_eq!(tracker.observe(Some(key.clone()), Some(250_000)), Some(2));
        assert_eq!(tracker.observe(Some(key), Some(900_000)), Some(3));
    }

    #[test]
    fn small_grant_during_warning_window_rewarns_after_future_recross() {
        let mut tracker = GrantGenerationTracker::default();
        let mut machine = ExhaustionWarningMachine::default();
        let grant_key = grant_key();
        let mut episode = exhaustion_key();

        assert_eq!(
            tracker.observe(Some(grant_key.clone()), Some(55_000)),
            Some(0)
        );
        assert_eq!(
            machine.observe(Some(episode.clone()), true, Some(55_000)),
            ExhaustionTransition::Warn
        );
        machine.warning_schedule_accepted();

        let generation = tracker
            .observe(Some(grant_key.clone()), Some(65_000))
            .unwrap();
        assert_eq!(generation, 1);
        episode.grant_generation = generation;
        assert_eq!(
            machine.observe(Some(episode.clone()), true, Some(65_000)),
            ExhaustionTransition::None
        );
        assert_eq!(
            machine.observe(Some(episode.clone()), true, Some(60_001)),
            ExhaustionTransition::None
        );
        assert_eq!(
            machine.observe(Some(episode), true, Some(60_000)),
            ExhaustionTransition::Warn
        );
    }

    #[test]
    fn grant_generation_resets_for_config_or_day_changes_and_missing_input() {
        let mut tracker = GrantGenerationTracker::default();
        let key = grant_key();
        assert_eq!(tracker.observe(Some(key.clone()), Some(20_000)), Some(0));
        let mut config_change = key.clone();
        config_change.enforcement_fingerprint[0] ^= 1;
        assert_eq!(tracker.observe(Some(config_change), Some(20_000)), Some(0));
        let mut day_change = key.clone();
        day_change.day_epoch += 1;
        assert_eq!(tracker.observe(Some(day_change), Some(20_000)), Some(0));
        assert_eq!(tracker.observe(None, None), None);
        assert_eq!(tracker.observe(Some(key), Some(20_000)), Some(0));
    }

    #[test]
    fn warning_machine_emits_once_at_threshold_then_once_on_exhaustion() {
        let mut machine = ExhaustionWarningMachine::default();
        let key = exhaustion_key();
        assert_eq!(
            machine.observe(Some(key.clone()), true, Some(PRE_EXHAUSTION_WARNING_MS + 1)),
            ExhaustionTransition::None
        );
        assert_eq!(
            machine.observe(Some(key.clone()), true, Some(PRE_EXHAUSTION_WARNING_MS)),
            ExhaustionTransition::Warn
        );
        machine.warning_schedule_accepted();
        assert_eq!(
            machine.observe(Some(key.clone()), true, Some(1)),
            ExhaustionTransition::None
        );
        assert_eq!(
            machine.observe(Some(key.clone()), true, Some(0)),
            ExhaustionTransition::Exhausted
        );
        assert_eq!(
            machine.observe(Some(key), true, Some(0)),
            ExhaustionTransition::None
        );
    }

    #[test]
    fn failed_warning_schedule_retries_and_acceptance_still_deduplicates() {
        let mut machine = ExhaustionWarningMachine::default();
        let key = exhaustion_key();
        assert_eq!(
            machine.observe(Some(key.clone()), true, Some(60_000)),
            ExhaustionTransition::Warn
        );
        machine.warning_schedule_failed();
        assert_eq!(
            machine.observe(Some(key.clone()), true, Some(60_000)),
            ExhaustionTransition::Warn
        );
        assert_eq!(
            machine.observe(Some(key.clone()), true, Some(60_000)),
            ExhaustionTransition::None
        );
        machine.warning_schedule_accepted();
        assert_eq!(
            machine.observe(Some(key), true, Some(0)),
            ExhaustionTransition::Exhausted
        );
    }

    #[test]
    fn episode_switch_discards_old_async_request_and_allows_new_request() {
        let mut coordinator = WarningDeliveryCoordinator::default();
        let episode_a = exhaustion_key();
        let mut episode_b = episode_a.clone();
        episode_b.grant_generation += 1;

        assert!(coordinator.reconcile(Some(&episode_a)));
        assert!(coordinator.begin(&episode_a));
        assert!(!coordinator.reconcile(Some(&episode_a)));

        assert!(coordinator.reconcile(Some(&episode_b)));
        assert!(!coordinator.complete(&episode_a));
        assert!(coordinator.begin(&episode_b));
        assert!(coordinator.complete(&episode_b));
        assert!(!coordinator.complete(&episode_a));
    }

    #[test]
    fn warning_machine_resets_for_ineligible_missing_positive_or_changed_episode() {
        let mut machine = ExhaustionWarningMachine::default();
        let key = exhaustion_key();
        assert_eq!(
            machine.observe(Some(key.clone()), true, Some(60_000)),
            ExhaustionTransition::Warn
        );
        assert_eq!(
            machine.observe(Some(key.clone()), false, Some(0)),
            ExhaustionTransition::None
        );
        assert_eq!(
            machine.observe(Some(key.clone()), true, Some(0)),
            ExhaustionTransition::Warn
        );
        machine.warning_schedule_accepted();
        assert_eq!(
            machine.observe(Some(key.clone()), true, Some(0)),
            ExhaustionTransition::Exhausted
        );
        assert_eq!(
            machine.observe(None, true, Some(0)),
            ExhaustionTransition::None
        );
        assert_eq!(
            machine.observe(Some(key.clone()), true, Some(0)),
            ExhaustionTransition::Warn
        );
        machine.warning_schedule_accepted();
        assert_eq!(
            machine.observe(Some(key.clone()), true, Some(0)),
            ExhaustionTransition::Exhausted
        );
        assert_eq!(
            machine.observe(Some(key.clone()), true, Some(120_000)),
            ExhaustionTransition::None
        );
        assert_eq!(
            machine.observe(Some(key.clone()), true, Some(60_000)),
            ExhaustionTransition::Warn
        );
        machine.warning_schedule_accepted();

        let mut changed = key.clone();
        changed.enforcement_fingerprint[0] ^= 1;
        assert_eq!(
            machine.observe(Some(changed.clone()), true, Some(60_000)),
            ExhaustionTransition::Warn
        );
        machine.warning_schedule_accepted();
        changed.instance_token += 1;
        assert_eq!(
            machine.observe(Some(changed), true, Some(60_000)),
            ExhaustionTransition::Warn
        );
    }

    #[test]
    fn warning_machine_rejects_unbound_episode_keys() {
        let mut machine = ExhaustionWarningMachine::default();
        let mut key = exhaustion_key();
        key.binding.clear();
        assert_eq!(
            machine.observe(Some(key), true, Some(60_000)),
            ExhaustionTransition::None
        );
        assert_eq!(
            machine.observe(Some(exhaustion_key()), true, Some(60_000)),
            ExhaustionTransition::Warn
        );
    }

    #[test]
    fn already_exhausted_episode_warns_before_exhaustion_transition() {
        let mut machine = ExhaustionWarningMachine::default();
        let key = exhaustion_key();
        assert_eq!(
            machine.observe(Some(key.clone()), true, Some(0)),
            ExhaustionTransition::Warn
        );
        assert_eq!(
            machine.observe(Some(key.clone()), true, Some(0)),
            ExhaustionTransition::None
        );
        machine.warning_schedule_accepted();
        assert_eq!(
            machine.observe(Some(key), true, Some(0)),
            ExhaustionTransition::Exhausted
        );
    }
}
