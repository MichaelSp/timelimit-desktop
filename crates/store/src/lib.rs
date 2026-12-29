//! Local usage counter and opaque immutable outbox. No wire protocol or sync.
//!
//! Values are bounded by SQLite's signed 64-bit integer range. These are local
//! sequences, not server action numbers. Payload encoding and authoritative
//! acknowledgement evidence belong to a future protocol layer.

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

mod android_conflict;

const MAX_POLICY_BYTES: usize = 2 * 1024 * 1024;
const MAX_POLICY_ITEMS: usize = 4096;
const MAX_POLICY_TEXT_BYTES: usize = 512;
const MAX_JS_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_ANDROID_INT: u64 = i32::MAX as u64;
const MAX_INTERVAL_ID_BYTES: usize = 256;

fn nonnegative(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}

fn valid_usage_identity(enrollment_binding: &str, category_id: &str, day_epoch: u64) -> bool {
    enrollment_binding.len() == 64
        && enrollment_binding
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        && category_id.len() == 6
        && category_id.bytes().all(|byte| byte.is_ascii_alphanumeric())
        && day_epoch <= MAX_ANDROID_INT
}

fn payload_matches_usage(
    payload: &[u8],
    category_id: &str,
    day_epoch: u64,
    used_ms: u64,
    extra_ms: u64,
) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(payload) else {
        return false;
    };
    let Some(action) = value.as_object() else {
        return false;
    };
    action.len() == 3
        && action
            .keys()
            .all(|key| matches!(key.as_str(), "type" | "d" | "i"))
        && value.get("type").and_then(serde_json::Value::as_str) == Some("ADD_USED_TIME_V2")
        && value.get("d").and_then(serde_json::Value::as_u64) == Some(day_epoch)
        && value
            .get("i")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|items| {
                items.len() == 1
                    && items[0].as_object().is_some_and(|item| {
                        item.len() == 3
                            && item
                                .keys()
                                .all(|key| matches!(key.as_str(), "categoryId" | "tta" | "etts"))
                    })
                    && items[0]
                        .get("categoryId")
                        .and_then(serde_json::Value::as_str)
                        == Some(category_id)
                    && items[0].get("tta").and_then(serde_json::Value::as_u64) == Some(used_ms)
                    && items[0].get("etts").and_then(serde_json::Value::as_u64) == Some(extra_ms)
            })
}

fn session_payload_matches_usage(
    payload: &[u8],
    category_id: &str,
    day_epoch: u64,
    used_ms: u64,
    extra_ms: u64,
) -> bool {
    let Ok(mut action) = serde_json::from_slice::<serde_json::Value>(payload) else {
        return false;
    };
    let Some(object) = action.as_object_mut() else {
        return false;
    };
    let Some(timestamp) = object.remove("t").and_then(|v| v.as_u64()) else {
        return false;
    };
    if timestamp == 0 || timestamp > MAX_JS_SAFE_INTEGER || timestamp < used_ms {
        return false;
    }
    let Some(items) = object.get_mut("i").and_then(|v| v.as_array_mut()) else {
        return false;
    };
    if items.len() != 1 {
        return false;
    }
    let Some(item) = items[0].as_object_mut() else {
        return false;
    };
    let Some(slots) = item.remove("sdl").and_then(|v| v.as_array().cloned()) else {
        return false;
    };
    if slots.is_empty() || slots.len() > MAX_POLICY_ITEMS {
        return false;
    }
    let mut keys = std::collections::BTreeSet::new();
    for slot in slots {
        let Some(values) = slot.as_array() else {
            return false;
        };
        if values.len() != 4 {
            return false;
        }
        let Some(numbers) = values
            .iter()
            .map(|v| v.as_u64())
            .collect::<Option<Vec<_>>>()
        else {
            return false;
        };
        if numbers[0] > numbers[1]
            || numbers[1] > 1439
            || numbers[2] == 0
            || numbers[2] > MAX_ANDROID_INT
            || numbers[3] == 0
            || numbers[3] > MAX_ANDROID_INT
            || !keys.insert(numbers)
        {
            return false;
        }
    }
    serde_json::to_vec(&action).ok().is_some_and(|plain| {
        payload_matches_usage(&plain, category_id, day_epoch, used_ms, extra_ms)
    })
}

fn local_usage_floor(
    tx: &rusqlite::Transaction<'_>,
    enrollment_binding: &str,
    category_id: &str,
    day_epoch: u64,
) -> Result<u64, Error> {
    let mut statement = tx.prepare(
        "SELECT baseline_ms, used_ms FROM local_usage_effects
         WHERE enrollment_binding=?1 AND category_id=?2 AND day_epoch=?3 AND action_number>=0
         ORDER BY action_number",
    )?;
    let rows = statement.query_map(
        params![enrollment_binding, category_id, day_epoch as i64],
        |row| Ok((nonnegative(row, 0)?, nonnegative(row, 1)?)),
    )?;
    let effects = rows.collect::<Result<Vec<_>, _>>()?;
    let mut suffix = 0_u64;
    let mut floor = 0_u64;
    for (baseline, used) in effects.iter().rev() {
        suffix = suffix.checked_add(*used).ok_or(Error::Overflow)?;
        floor = floor.max(baseline.saturating_add(suffix).min(86_400_000));
    }
    Ok(floor)
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_pending: usize,
    pub max_payload_bytes: usize,
}

#[derive(Debug)]
pub enum Error {
    Database(rusqlite::Error),
    UnsupportedSchema(i64),
    InvalidLimits,
    ZeroUsage,
    InvalidPayload,
    QueueFull,
    InvalidSequence,
    InvalidAcknowledgement,
    DuplicateInterval,
    Overflow,
}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        Self::Database(error)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub total_ms: u64,
    pub last_sequence: u64,
    pub acknowledged_through: u64,
    pub pending_count: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    pub sequence: u64,
    pub payload: Vec<u8>,
}

/// Immutable desktop sync action. `payload` is the exact UTF-8 encodedAction
/// bytes used for both the wire request and checkpoint hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopPending {
    pub action_number: u64,
    pub enrollment_binding: String,
    pub payload: Vec<u8>,
}

/// Locally committed daily usage, separate from the server policy snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UsageOverlay {
    pub used_ms: u64,
    pub extra_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageEffect {
    /// `None` marks a pre-schema-9 aggregated overlay row.
    pub action_number: Option<u64>,
    pub category_id: String,
    pub day_epoch: u64,
    pub baseline_ms: u64,
    /// Grant amount observed atomically when this action was queued.
    pub extra_baseline_ms: u64,
    /// `-2` means the grant baseline predates schema 10 and is unknown.
    pub extra_baseline_day: i64,
    pub used_ms: u64,
    pub extra_ms: u64,
}

/// A session-bearing action retained independently of its delivery receipt.
/// The immutable payload supplies the timestamp and ordered slots for replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionEffect {
    pub action_number: u64,
    pub category_id: String,
    pub payload: Vec<u8>,
}

/// An allowlisted policy cache. It deliberately has no child/user record,
/// credential, server app-inventory record, ciphertext, or raw response field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedPolicy {
    pub categories: Vec<CachedCategory>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedCategory {
    pub category_id: String,
    pub title: String,
    pub base_version: String,
    pub assignment_version: String,
    pub rules_version: String,
    pub usage_version: String,
    #[serde(default)]
    pub extra_time_ms: u64,
    #[serde(default = "unscoped_extra_time_day")]
    pub extra_time_day: i64,
    /// Category temporary block state from the typed desktop policy.
    #[serde(default)]
    pub temp_blocked: bool,
    /// Unix millisecond expiry for a temporary block; zero means no expiry.
    #[serde(default)]
    pub temp_block_time_ms: u64,
    /// Unix millisecond end of category-level limit suspension.
    #[serde(default)]
    pub disable_limits_until_ms: u64,
    /// Monday-first minute-of-week ranges, each half-open [start, end).
    #[serde(default)]
    pub blocked_minute_ranges: Vec<CachedMinuteRange>,
    pub assigned_apps: Vec<String>,
    /// Explicit desktop identities, kept separate from legacy Android packages.
    #[serde(default)]
    pub desktop_apps: Vec<CachedDesktopApp>,
    pub rules: Vec<CachedRule>,
    pub usage: Vec<CachedUsage>,
    /// Server session history; never local, unreconciled usage.
    #[serde(default)]
    pub session_durations: Vec<CachedSessionDuration>,
}

fn unscoped_extra_time_day() -> i64 {
    -1
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedMinuteRange {
    pub start_minute: u64,
    pub end_minute: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedDesktopApp {
    pub platform: DesktopPlatform,
    pub bundle_id: String,
    pub device_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DesktopPlatform {
    Macos,
    Windows,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedRule {
    pub rule_id: String,
    /// Optional server expiry in Unix milliseconds. Absent means no expiry.
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    pub extra_time: bool,
    pub day_mask: u64,
    pub max_time_ms: u64,
    pub start_minute: u64,
    pub end_minute: u64,
    pub per_day: bool,
    #[serde(default)]
    pub session_duration_ms: u64,
    #[serde(default)]
    pub session_pause_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedSessionDuration {
    pub max_session_duration_ms: u64,
    pub session_pause_duration_ms: u64,
    pub start_minute: u64,
    pub end_minute: u64,
    pub last_usage_ms: u64,
    pub last_session_duration_ms: u64,
}

/// Replay immutable wire actions over a pinned server baseline, in action and
/// slot order. Invalid or incomplete inputs cannot establish reconciliation.
fn replay_session_effects(
    baseline: &[CachedSessionDuration],
    payloads: &[Vec<u8>],
) -> Option<Vec<CachedSessionDuration>> {
    use timelimit_policy::session_duration::{account_slots, History};
    let mut history = baseline
        .iter()
        .map(|item| {
            History::new(
                i32::try_from(item.start_minute).ok()?,
                i32::try_from(item.end_minute).ok()?,
                i32::try_from(item.max_session_duration_ms).ok()?,
                i32::try_from(item.session_pause_duration_ms).ok()?,
                i64::try_from(item.last_usage_ms).ok()?,
                i64::try_from(item.last_session_duration_ms).ok()?,
            )
            .ok()
        })
        .collect::<Option<Vec<_>>>()?;
    for payload in payloads {
        let value: serde_json::Value = serde_json::from_slice(payload).ok()?;
        let timestamp = value.get("t")?.as_u64()?;
        let item = value.get("i")?.as_array()?.first()?;
        let used = item.get("tta")?.as_u64()?;
        let slots = item
            .get("sdl")?
            .as_array()?
            .iter()
            .map(|slot| {
                let slot = slot.as_array()?;
                if slot.len() != 4 {
                    return None;
                }
                History::new(
                    i32::try_from(slot[0].as_u64()?).ok()?,
                    i32::try_from(slot[1].as_u64()?).ok()?,
                    i32::try_from(slot[2].as_u64()?).ok()?,
                    i32::try_from(slot[3].as_u64()?).ok()?,
                    0,
                    0,
                )
                .ok()
            })
            .collect::<Option<Vec<_>>>()?;
        account_slots(&mut history, &slots, timestamp, used).ok()?;
    }
    Some(
        history
            .iter()
            .map(|item| {
                let (start, end, maximum, pause) = item.coordinates();
                CachedSessionDuration {
                    start_minute: start.into(),
                    end_minute: end.into(),
                    max_session_duration_ms: maximum.into(),
                    session_pause_duration_ms: pause.into(),
                    last_usage_ms: item.last_usage_ms(),
                    last_session_duration_ms: item.duration_ms(),
                }
            })
            .collect(),
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedUsage {
    pub day: u64,
    pub used_ms: u64,
    pub start_minute: u64,
    pub end_minute: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicySnapshot {
    /// SHA-256 over canonical server, device ID, and credential identifier.
    pub enrollment_binding: String,
    pub full_version: u64,
    pub api_level: u64,
    pub received_at_unix_seconds: u64,
    pub health: PolicyHealth,
    pub policy: CachedPolicy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyHealth {
    Inactive,
    Ready,
    UnsupportedPolicy,
}

impl PolicyHealth {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inactive => "inactive",
            Self::Ready => "ready",
            Self::UnsupportedPolicy => "unsupported_policy",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "inactive" => Some(Self::Inactive),
            "ready" => Some(Self::Ready),
            "unsupported_policy" => Some(Self::UnsupportedPolicy),
            _ => None,
        }
    }
}

fn valid_policy_text(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_POLICY_TEXT_BYTES
        && !value.chars().any(char::is_control)
}

fn validate_policy_snapshot(snapshot: &PolicySnapshot) -> Result<(), Error> {
    if snapshot.enrollment_binding.len() != 64
        || !snapshot
            .enrollment_binding
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || snapshot.policy.categories.len() > MAX_POLICY_ITEMS
    {
        return Err(Error::InvalidPayload);
    }
    if snapshot.health == PolicyHealth::Ready && snapshot.policy.categories.is_empty() {
        return Err(Error::InvalidPayload);
    }
    let mut category_ids = std::collections::HashSet::new();
    let mut total_items = snapshot.policy.categories.len();
    for category in &snapshot.policy.categories {
        if !category_ids.insert(&category.category_id) {
            return Err(Error::InvalidPayload);
        }
        if ![
            category.category_id.as_str(),
            category.title.as_str(),
            category.base_version.as_str(),
            category.assignment_version.as_str(),
            category.rules_version.as_str(),
            category.usage_version.as_str(),
        ]
        .into_iter()
        .all(valid_policy_text)
        {
            return Err(Error::InvalidPayload);
        }
        total_items = total_items
            .checked_add(category.assigned_apps.len())
            .and_then(|value| value.checked_add(category.blocked_minute_ranges.len()))
            .and_then(|value| value.checked_add(category.rules.len()))
            .and_then(|value| value.checked_add(category.usage.len()))
            .and_then(|value| value.checked_add(category.session_durations.len()))
            .ok_or(Error::InvalidPayload)?;
        if category.extra_time_ms > i64::MAX as u64
            || !(-1..=i64::from(i32::MAX)).contains(&category.extra_time_day)
            || category.temp_block_time_ms > 9_007_199_254_740_991
            || category.disable_limits_until_ms > 9_007_199_254_740_991
        {
            return Err(Error::InvalidPayload);
        }
        if total_items > MAX_POLICY_ITEMS
            || !category
                .assigned_apps
                .iter()
                .all(|value| valid_policy_text(value))
            || !category.rules.iter().all(|rule| {
                valid_policy_text(&rule.rule_id)
                    && rule
                        .expires_at_ms
                        .is_none_or(|expiry| expiry > 0 && expiry <= 9_007_199_254_740_991)
                    && rule.day_mask <= 127
                    && rule.max_time_ms <= i64::MAX as u64
                    && rule.session_duration_ms <= i32::MAX as u64
                    && rule.session_pause_ms <= i32::MAX as u64
                    && rule.start_minute <= rule.end_minute
                    && rule.end_minute <= 1_439
            })
            || !category
                .blocked_minute_ranges
                .iter()
                .enumerate()
                .all(|(index, range)| {
                    range.start_minute < range.end_minute
                        && range.end_minute <= 10_080
                        && (index == 0
                            || category.blocked_minute_ranges[index - 1].end_minute
                                < range.start_minute)
                })
            || !category.usage.iter().all(|usage| {
                usage.day <= i32::MAX as u64
                    && usage.used_ms <= i64::MAX as u64
                    && usage.start_minute <= usage.end_minute
                    && usage.end_minute <= 1_439
            })
            || !category.session_durations.iter().all(|session| {
                session.max_session_duration_ms > 0
                    && session.max_session_duration_ms <= i32::MAX as u64
                    && session.session_pause_duration_ms > 0
                    && session.session_pause_duration_ms <= i32::MAX as u64
                    && session.start_minute <= session.end_minute
                    && session.end_minute <= 1_439
                    && session.last_usage_ms <= 9_007_199_254_740_991
                    && session.last_session_duration_ms <= 9_007_199_254_740_991
            })
            || (snapshot.health != PolicyHealth::UnsupportedPolicy
                && (!category.session_durations.is_empty()
                    || category
                        .rules
                        .iter()
                        .any(|rule| rule.session_duration_ms != 0 || rule.session_pause_ms != 0)))
        {
            return Err(Error::InvalidPayload);
        }
    }
    Ok(())
}

pub struct Store {
    connection: Connection,
    limits: Limits,
}

impl Store {
    /// Takes exclusive ownership of a connection. The caller chooses storage;
    /// this API does not accept paths. Version 0 initializes the current schema.
    /// Existing pending rows must fit the supplied limits, including on reopen.
    pub fn new(mut connection: Connection, limits: Limits) -> Result<Self, Error> {
        if limits.max_pending == 0 || limits.max_payload_bytes == 0 {
            return Err(Error::InvalidLimits);
        }
        connection.pragma_update(None, "synchronous", "FULL")?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 =
            transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
        match version {
            0 => transaction.execute_batch(
                "CREATE TABLE usage_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    total_ms INTEGER NOT NULL CHECK (typeof(total_ms) = 'integer' AND total_ms >= 0),
                    last_sequence INTEGER NOT NULL CHECK (typeof(last_sequence) = 'integer' AND last_sequence >= 0),
                    acknowledged_through INTEGER NOT NULL CHECK (typeof(acknowledged_through) = 'integer' AND acknowledged_through >= 0 AND acknowledged_through <= last_sequence)
                );
                INSERT INTO usage_state VALUES (1, 0, 0, 0);
                CREATE TABLE outbox (
                    sequence INTEGER PRIMARY KEY CHECK (sequence > 0),
                    payload BLOB NOT NULL CHECK (typeof(payload) = 'blob' AND length(payload) > 0)
                );
                CREATE TRIGGER outbox_immutable BEFORE UPDATE ON outbox
                    BEGIN SELECT RAISE(ABORT, 'immutable outbox'); END;
                CREATE TABLE policy_snapshot (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    enrollment_binding TEXT NOT NULL CHECK (length(enrollment_binding) = 64),
                    full_version INTEGER NOT NULL CHECK (typeof(full_version) = 'integer' AND full_version >= 0),
                    api_level INTEGER NOT NULL CHECK (typeof(api_level) = 'integer' AND api_level >= 0),
                    received_at_unix_seconds INTEGER NOT NULL CHECK (typeof(received_at_unix_seconds) = 'integer' AND received_at_unix_seconds >= 0),
                    health TEXT NOT NULL CHECK (health IN ('inactive', 'ready', 'unsupported_policy')),
                    policy BLOB NOT NULL CHECK (typeof(policy) = 'blob' AND length(policy) > 0 AND length(policy) <= 2097152)
                );
                CREATE TABLE desktop_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    next_inventory_counter INTEGER NOT NULL CHECK (next_inventory_counter >= 0),
                    next_action_number INTEGER NOT NULL CHECK (next_action_number >= 0)
                );
                INSERT INTO desktop_state VALUES (1, 0, 0);
                CREATE TABLE desktop_outbox (
                    action_number INTEGER PRIMARY KEY CHECK (action_number >= 0),
                    enrollment_binding TEXT NOT NULL CHECK (length(enrollment_binding) = 64),
                    payload BLOB NOT NULL CHECK (typeof(payload) = 'blob' AND length(payload) > 0)
                );
                CREATE TRIGGER desktop_outbox_immutable BEFORE UPDATE ON desktop_outbox
                    BEGIN SELECT RAISE(ABORT, 'immutable desktop outbox'); END;
                CREATE TABLE key_request_state (enrollment_binding TEXT PRIMARY KEY, cursor INTEGER NOT NULL CHECK (cursor >= 0));
                CREATE TABLE key_request_sender_state (enrollment_binding TEXT NOT NULL, sender_id TEXT NOT NULL, high_water INTEGER NOT NULL CHECK (high_water >= 0), PRIMARY KEY (enrollment_binding, sender_id));
                PRAGMA user_version = 6;",
            )?,
            1 => transaction.execute_batch(
                "CREATE TABLE policy_snapshot (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    enrollment_binding TEXT NOT NULL CHECK (length(enrollment_binding) = 64),
                    full_version INTEGER NOT NULL CHECK (typeof(full_version) = 'integer' AND full_version >= 0),
                    api_level INTEGER NOT NULL CHECK (typeof(api_level) = 'integer' AND api_level >= 0),
                    received_at_unix_seconds INTEGER NOT NULL CHECK (typeof(received_at_unix_seconds) = 'integer' AND received_at_unix_seconds >= 0),
                    health TEXT NOT NULL CHECK (health IN ('inactive', 'ready', 'unsupported_policy')),
                    policy BLOB NOT NULL CHECK (typeof(policy) = 'blob' AND length(policy) > 0 AND length(policy) <= 2097152)
                );
                CREATE TABLE desktop_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    next_inventory_counter INTEGER NOT NULL CHECK (next_inventory_counter >= 0),
                    next_action_number INTEGER NOT NULL CHECK (next_action_number >= 0)
                );
                INSERT INTO desktop_state VALUES (1, 0, 0);
                CREATE TABLE desktop_outbox (
                    action_number INTEGER PRIMARY KEY CHECK (action_number >= 0),
                    enrollment_binding TEXT NOT NULL CHECK (length(enrollment_binding) = 64),
                    payload BLOB NOT NULL CHECK (typeof(payload) = 'blob' AND length(payload) > 0)
                );
                CREATE TRIGGER desktop_outbox_immutable BEFORE UPDATE ON desktop_outbox
                    BEGIN SELECT RAISE(ABORT, 'immutable desktop outbox'); END;
                CREATE TABLE key_request_state (enrollment_binding TEXT PRIMARY KEY, cursor INTEGER NOT NULL CHECK (cursor >= 0));
                CREATE TABLE key_request_sender_state (enrollment_binding TEXT NOT NULL, sender_id TEXT NOT NULL, high_water INTEGER NOT NULL CHECK (high_water >= 0), PRIMARY KEY (enrollment_binding, sender_id));
                PRAGMA user_version = 6;",
            )?,
            2 => transaction.execute_batch(
                "DROP TABLE policy_snapshot;
                CREATE TABLE policy_snapshot (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    enrollment_binding TEXT NOT NULL CHECK (length(enrollment_binding) = 64),
                    full_version INTEGER NOT NULL CHECK (typeof(full_version) = 'integer' AND full_version >= 0),
                    api_level INTEGER NOT NULL CHECK (typeof(api_level) = 'integer' AND api_level >= 0),
                    received_at_unix_seconds INTEGER NOT NULL CHECK (typeof(received_at_unix_seconds) = 'integer' AND received_at_unix_seconds >= 0),
                    health TEXT NOT NULL CHECK (health IN ('inactive', 'ready', 'unsupported_policy')),
                    policy BLOB NOT NULL CHECK (typeof(policy) = 'blob' AND length(policy) > 0 AND length(policy) <= 2097152)
                );
                CREATE TABLE desktop_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    next_inventory_counter INTEGER NOT NULL CHECK (next_inventory_counter >= 0),
                    next_action_number INTEGER NOT NULL CHECK (next_action_number >= 0)
                );
                INSERT INTO desktop_state VALUES (1, 0, 0);
                CREATE TABLE desktop_outbox (
                    action_number INTEGER PRIMARY KEY CHECK (action_number >= 0),
                    enrollment_binding TEXT NOT NULL CHECK (length(enrollment_binding) = 64),
                    payload BLOB NOT NULL CHECK (typeof(payload) = 'blob' AND length(payload) > 0)
                );
                CREATE TRIGGER desktop_outbox_immutable BEFORE UPDATE ON desktop_outbox
                    BEGIN SELECT RAISE(ABORT, 'immutable desktop outbox'); END;
                CREATE TABLE key_request_state (enrollment_binding TEXT PRIMARY KEY, cursor INTEGER NOT NULL CHECK (cursor >= 0));
                CREATE TABLE key_request_sender_state (enrollment_binding TEXT NOT NULL, sender_id TEXT NOT NULL, high_water INTEGER NOT NULL CHECK (high_water >= 0), PRIMARY KEY (enrollment_binding, sender_id));
                PRAGMA user_version = 6;",
            )?,
            3 => transaction.execute_batch(
                "DROP TABLE policy_snapshot;
                CREATE TABLE policy_snapshot (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    enrollment_binding TEXT NOT NULL CHECK (length(enrollment_binding) = 64),
                    full_version INTEGER NOT NULL CHECK (typeof(full_version) = 'integer' AND full_version >= 0),
                    api_level INTEGER NOT NULL CHECK (typeof(api_level) = 'integer' AND api_level >= 0),
                    received_at_unix_seconds INTEGER NOT NULL CHECK (typeof(received_at_unix_seconds) = 'integer' AND received_at_unix_seconds >= 0),
                    health TEXT NOT NULL CHECK (health IN ('inactive', 'ready', 'unsupported_policy')),
                    policy BLOB NOT NULL CHECK (typeof(policy) = 'blob' AND length(policy) > 0 AND length(policy) <= 2097152)
                );
                CREATE TABLE key_request_state (enrollment_binding TEXT PRIMARY KEY, cursor INTEGER NOT NULL CHECK (cursor >= 0));
                CREATE TABLE key_request_sender_state (enrollment_binding TEXT NOT NULL, sender_id TEXT NOT NULL, high_water INTEGER NOT NULL CHECK (high_water >= 0), PRIMARY KEY (enrollment_binding, sender_id));
                PRAGMA user_version = 6;",
            )?,
            4 => transaction.execute_batch(
                "DROP TRIGGER desktop_outbox_immutable;
                 DROP TABLE desktop_outbox;
                 CREATE TABLE desktop_outbox (
                    action_number INTEGER PRIMARY KEY CHECK (action_number >= 0),
                    enrollment_binding TEXT NOT NULL CHECK (length(enrollment_binding) = 64),
                    payload BLOB NOT NULL CHECK (typeof(payload) = 'blob' AND length(payload) > 0)
                 );
                 CREATE TRIGGER desktop_outbox_immutable BEFORE UPDATE ON desktop_outbox
                    BEGIN SELECT RAISE(ABORT, 'immutable desktop outbox'); END;
                 CREATE TABLE key_request_state (enrollment_binding TEXT PRIMARY KEY, cursor INTEGER NOT NULL CHECK (cursor >= 0));
                 CREATE TABLE key_request_sender_state (enrollment_binding TEXT NOT NULL, sender_id TEXT NOT NULL, high_water INTEGER NOT NULL CHECK (high_water >= 0), PRIMARY KEY (enrollment_binding, sender_id));
                 PRAGMA user_version = 6;",
            )?,
            5 => transaction.execute_batch(
                "CREATE TABLE key_request_state (enrollment_binding TEXT PRIMARY KEY, cursor INTEGER NOT NULL CHECK (cursor >= 0));
                 CREATE TABLE key_request_sender_state (enrollment_binding TEXT NOT NULL, sender_id TEXT NOT NULL, high_water INTEGER NOT NULL CHECK (high_water >= 0), PRIMARY KEY (enrollment_binding, sender_id));
                 PRAGMA user_version = 6;",
            )?,
            6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 => (),
            other => return Err(Error::UnsupportedSchema(other)),
        }
        // Schema 7 adds an independent local usage overlay and interval
        // identities. Existing policy snapshots and outbox actions are kept.
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS local_usage_overlay (
                enrollment_binding TEXT NOT NULL CHECK (length(enrollment_binding) = 64),
                category_id TEXT NOT NULL CHECK (length(category_id) = 6),
                day_epoch INTEGER NOT NULL CHECK (typeof(day_epoch) = 'integer' AND day_epoch >= 0 AND day_epoch <= 2147483647),
                used_ms INTEGER NOT NULL CHECK (typeof(used_ms) = 'integer' AND used_ms >= 0),
                extra_ms INTEGER NOT NULL CHECK (typeof(extra_ms) = 'integer' AND extra_ms >= 0),
                PRIMARY KEY (enrollment_binding, category_id, day_epoch)
            );
            CREATE TABLE IF NOT EXISTS local_usage_intervals (
                enrollment_binding TEXT NOT NULL,
                category_id TEXT NOT NULL,
                day_epoch INTEGER NOT NULL,
                interval_id TEXT NOT NULL CHECK (length(interval_id) > 0 AND length(interval_id) <= 256),
                PRIMARY KEY (enrollment_binding, category_id, day_epoch, interval_id),
                FOREIGN KEY (enrollment_binding, category_id, day_epoch)
                    REFERENCES local_usage_overlay (enrollment_binding, category_id, day_epoch)
            );
            PRAGMA user_version = 7;",
        )?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS desktop_inflight_batch (
                enrollment_binding TEXT PRIMARY KEY CHECK (length(enrollment_binding) = 64),
                actions BLOB NOT NULL CHECK (typeof(actions) = 'blob' AND length(actions) > 0)
            );
            PRAGMA user_version = 8;",
        )?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS desktop_reconciliation (
                enrollment_binding TEXT PRIMARY KEY CHECK (length(enrollment_binding) = 64),
                acknowledged_through INTEGER NOT NULL CHECK (acknowledged_through >= 0)
            );
            CREATE TABLE IF NOT EXISTS local_usage_effects (
                enrollment_binding TEXT NOT NULL,
                action_number INTEGER NOT NULL CHECK (action_number >= -1),
                category_id TEXT NOT NULL CHECK (length(category_id) = 6),
                day_epoch INTEGER NOT NULL CHECK (day_epoch >= 0),
                baseline_ms INTEGER NOT NULL CHECK (baseline_ms >= 0),
                used_ms INTEGER NOT NULL CHECK (used_ms >= 0),
                extra_ms INTEGER NOT NULL CHECK (extra_ms >= 0),
                PRIMARY KEY (enrollment_binding, category_id, day_epoch, action_number)
            );
            PRAGMA user_version = 9;",
        )?;
        transaction.execute(
            "INSERT OR IGNORE INTO local_usage_effects
             (enrollment_binding, action_number, category_id, day_epoch, baseline_ms, used_ms, extra_ms)
             SELECT overlay.enrollment_binding, -1, overlay.category_id, overlay.day_epoch,
               coalesce((SELECT max(json_extract(usage.value, '$.used_ms'))
                 FROM policy_snapshot, json_each(policy_snapshot.policy, '$.categories') AS category,
                      json_each(category.value, '$.usage') AS usage
                 WHERE policy_snapshot.id=1
                   AND policy_snapshot.enrollment_binding=overlay.enrollment_binding
                   AND json_extract(category.value, '$.category_id')=overlay.category_id
                   AND json_extract(usage.value, '$.day')=overlay.day_epoch
                   AND json_extract(usage.value, '$.start_minute')=0
                   AND json_extract(usage.value, '$.end_minute')=1439), 0),
               overlay.used_ms, overlay.extra_ms
             FROM local_usage_overlay AS overlay
             WHERE (overlay.used_ms > 0 OR overlay.extra_ms > 0)
               AND NOT EXISTS (SELECT 1 FROM local_usage_effects AS effect
                 WHERE effect.enrollment_binding=overlay.enrollment_binding
                   AND effect.category_id=overlay.category_id
                   AND effect.day_epoch=overlay.day_epoch)",
            [],
        )?;
        if version < 10 {
            let columns = {
                let mut statement =
                    transaction.prepare("PRAGMA table_info(local_usage_effects)")?;
                let rows = statement.query_map([], |row| row.get::<_, String>(1))?;
                rows.collect::<Result<std::collections::HashSet<_>, _>>()?
            };
            if !columns.contains("extra_baseline_ms") {
                transaction.execute_batch("ALTER TABLE local_usage_effects ADD COLUMN extra_baseline_ms INTEGER NOT NULL DEFAULT 0 CHECK (extra_baseline_ms >= 0);")?;
            }
            if !columns.contains("extra_baseline_day") {
                transaction.execute_batch("ALTER TABLE local_usage_effects ADD COLUMN extra_baseline_day INTEGER NOT NULL DEFAULT -2 CHECK (extra_baseline_day >= -2);")?;
            }
        }
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS desktop_inventory_state (
                enrollment_binding TEXT PRIMARY KEY CHECK (length(enrollment_binding) = 64),
                snapshot_digest TEXT NOT NULL CHECK (length(snapshot_digest) = 64)
            );
            PRAGMA user_version = 11;",
        )?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS encrypted_inventory_state (
                enrollment_binding TEXT PRIMARY KEY CHECK (length(enrollment_binding) = 64),
                snapshot_digest TEXT NOT NULL CHECK (length(snapshot_digest) = 64)
            );
            PRAGMA user_version = 12;",
        )?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS local_session_effects (
                enrollment_binding TEXT NOT NULL CHECK (length(enrollment_binding) = 64),
                action_number INTEGER NOT NULL CHECK (action_number >= 0),
                category_id TEXT NOT NULL CHECK (length(category_id) = 6),
                payload BLOB NOT NULL CHECK (typeof(payload) = 'blob' AND length(payload) > 0),
                PRIMARY KEY (enrollment_binding, action_number)
            );
            PRAGMA user_version = 13;",
        )?;
        transaction.execute_batch(
            "CREATE TABLE IF NOT EXISTS local_session_anchors (
                enrollment_binding TEXT NOT NULL CHECK (length(enrollment_binding) = 64),
                category_id TEXT NOT NULL CHECK (length(category_id) = 6),
                history BLOB NOT NULL CHECK (typeof(history) = 'blob' AND length(history) > 0 AND length(history) <= 2097152),
                PRIMARY KEY (enrollment_binding, category_id)
            );
            PRAGMA user_version = 14;",
        )?;
        transaction.execute_batch(android_conflict::ANDROID_CONFLICT_SCHEMA)?;
        transaction.pragma_update(None, "user_version", 15)?;
        let (count, largest): (u64, u64) = transaction.query_row(
            "SELECT count(*), coalesce(max(length(payload)), 0) FROM outbox",
            [],
            |row| Ok((nonnegative(row, 0)?, nonnegative(row, 1)?)),
        )?;
        if count > limits.max_pending as u64 || largest > limits.max_payload_bytes as u64 {
            return Err(Error::InvalidLimits);
        }
        let (desktop_count, desktop_largest): (u64, u64) = transaction.query_row(
            "SELECT count(*), coalesce(max(length(payload)), 0) FROM desktop_outbox",
            [],
            |row| Ok((nonnegative(row, 0)?, nonnegative(row, 1)?)),
        )?;
        if desktop_count > limits.max_pending as u64
            || desktop_largest > limits.max_payload_bytes as u64
        {
            return Err(Error::InvalidLimits);
        }
        transaction.commit()?;
        Ok(Self { connection, limits })
    }

    pub fn status(&self) -> Result<Status, Error> {
        Ok(self.connection.query_row(
            "SELECT total_ms, last_sequence, acknowledged_through, (SELECT count(*) FROM outbox)
             FROM usage_state WHERE id = 1",
            [],
            |row| {
                Ok(Status {
                    total_ms: nonnegative(row, 0)?,
                    last_sequence: nonnegative(row, 1)?,
                    acknowledged_through: nonnegative(row, 2)?,
                    pending_count: nonnegative(row, 3)?,
                })
            },
        )?)
    }

    pub fn policy_snapshot(&self) -> Result<Option<PolicySnapshot>, Error> {
        self.connection
            .query_row(
                "SELECT enrollment_binding, full_version, api_level, received_at_unix_seconds, health, policy FROM policy_snapshot WHERE id = 1",
                [],
                |row| {
                    let health: String = row.get(4)?;
                    let health = PolicyHealth::parse(&health).ok_or(rusqlite::Error::InvalidQuery)?;
                    let policy: Vec<u8> = row.get(5)?;
                    let policy = serde_json::from_slice(&policy).map_err(|_| rusqlite::Error::InvalidQuery)?;
                    Ok(PolicySnapshot {
                        enrollment_binding: row.get(0)?,
                        full_version: nonnegative(row, 1)?,
                        api_level: nonnegative(row, 2)?,
                        received_at_unix_seconds: nonnegative(row, 3)?,
                        health,
                        policy,
                    })
                },
            )
            .optional()
            .map_err(Error::from)
            .and_then(|snapshot| {
                if let Some(snapshot) = &snapshot {
                    validate_policy_snapshot(snapshot)?;
                }
                Ok(snapshot)
            })
    }

    /// Atomically replaces the allowlisted snapshot. Raw server JSON is never
    /// accepted by this API or written to SQLite.
    pub fn save_policy_snapshot(&mut self, snapshot: &PolicySnapshot) -> Result<(), Error> {
        for value in [
            snapshot.full_version,
            snapshot.api_level,
            snapshot.received_at_unix_seconds,
        ] {
            if value > i64::MAX as u64 {
                return Err(Error::Overflow);
            }
        }
        validate_policy_snapshot(snapshot)?;
        let policy = serde_json::to_vec(&snapshot.policy).map_err(|_| Error::InvalidPayload)?;
        if policy.is_empty() || policy.len() > MAX_POLICY_BYTES {
            return Err(Error::InvalidPayload);
        }
        self.connection.execute(
            "INSERT INTO policy_snapshot (id, enrollment_binding, full_version, api_level, received_at_unix_seconds, health, policy)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET enrollment_binding = excluded.enrollment_binding, full_version = excluded.full_version,
                api_level = excluded.api_level, received_at_unix_seconds = excluded.received_at_unix_seconds,
                health = excluded.health, policy = excluded.policy",
            params![snapshot.enrollment_binding, snapshot.full_version as i64, snapshot.api_level as i64,
                snapshot.received_at_unix_seconds as i64, snapshot.health.as_str(), policy],
        )?;
        Ok(())
    }

    /// Invalidates the current enrollment's cache after a malformed pull. A
    /// failed parse must never leave a previously ready policy usable.
    pub fn invalidate_policy_snapshot(&mut self, enrollment_binding: &str) -> Result<(), Error> {
        self.connection.execute(
            "UPDATE policy_snapshot SET health = 'inactive', policy = ?1 WHERE id = 1 AND enrollment_binding = ?2",
            params![serde_json::to_vec(&CachedPolicy { categories: vec![] }).map_err(|_| Error::InvalidPayload)?, enrollment_binding],
        )?;
        Ok(())
    }

    /// Returns copies; modifying them cannot change persisted payloads.
    pub fn pending(&self) -> Result<Vec<Pending>, Error> {
        let mut statement = self
            .connection
            .prepare("SELECT sequence, payload FROM outbox ORDER BY sequence")?;
        let rows = statement.query_map([], |row| {
            Ok(Pending {
                sequence: nonnegative(row, 0)?,
                payload: row.get(1)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Atomically allocates exactly the next sequence, adds usage, and retains
    /// its payload. `expected_sequence` rejects stale/duplicate/skipped writes;
    /// retry transmission by reading `pending`, never by committing again.
    pub fn commit_usage(
        &mut self,
        expected_sequence: u64,
        delta_ms: u64,
        payload: &[u8],
    ) -> Result<u64, Error> {
        if delta_ms == 0 {
            return Err(Error::ZeroUsage);
        }
        if payload.is_empty() || payload.len() > self.limits.max_payload_bytes {
            return Err(Error::InvalidPayload);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (total, last, count): (u64, u64, u64) = transaction.query_row(
            "SELECT total_ms, last_sequence, (SELECT count(*) FROM outbox) FROM usage_state WHERE id = 1",
            [], |row| Ok((nonnegative(row, 0)?, nonnegative(row, 1)?, nonnegative(row, 2)?)),
        )?;
        let sequence = last
            .checked_add(1)
            .filter(|value| *value <= i64::MAX as u64)
            .ok_or(Error::Overflow)?;
        if expected_sequence != sequence {
            return Err(Error::InvalidSequence);
        }
        if count >= self.limits.max_pending as u64 {
            return Err(Error::QueueFull);
        }
        let total = total
            .checked_add(delta_ms)
            .filter(|value| *value <= i64::MAX as u64)
            .ok_or(Error::Overflow)?;
        transaction.execute(
            "UPDATE usage_state SET total_ms = ?1, last_sequence = ?2 WHERE id = 1",
            params![total as i64, sequence as i64],
        )?;
        transaction.execute(
            "INSERT INTO outbox (sequence, payload) VALUES (?1, ?2)",
            params![sequence as i64, payload],
        )?;
        transaction.commit()?;
        Ok(sequence)
    }

    /// Retires a known contiguous prefix without changing usage or reusing
    /// sequences. Equal acknowledgements are idempotent; backward/future ones
    /// are rejected. This does not interpret a server response as proof of usage.
    pub fn acknowledge_through(&mut self, sequence: u64) -> Result<(), Error> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (last, acknowledged): (u64, u64) = transaction.query_row(
            "SELECT last_sequence, acknowledged_through FROM usage_state WHERE id = 1",
            [],
            |row| Ok((nonnegative(row, 0)?, nonnegative(row, 1)?)),
        )?;
        if sequence < acknowledged || sequence > last {
            return Err(Error::InvalidAcknowledgement);
        }
        transaction.execute("DELETE FROM outbox WHERE sequence <= ?1", [sequence as i64])?;
        transaction.execute(
            "UPDATE usage_state SET acknowledged_through = ?1 WHERE id = 1",
            [sequence as i64],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Persistently burns a nonce counter before encryption. A crash after this
    /// call deliberately leaves a gap; reuse would break AES-GCM nonce safety.
    pub fn reserve_inventory_counter(&mut self) -> Result<i64, Error> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let counter: i64 = transaction.query_row(
            "SELECT next_inventory_counter FROM desktop_state WHERE id = 1",
            [],
            |row| row.get(0),
        )?;
        let next = counter.checked_add(1).ok_or(Error::Overflow)?;
        transaction.execute(
            "UPDATE desktop_state SET next_inventory_counter = ?1 WHERE id = 1",
            [next],
        )?;
        transaction.commit()?;
        Ok(counter)
    }

    /// Atomically assigns one server action number and retains the exact
    /// encodedAction bytes. Retries must read this row, never call this again.
    pub fn queue_desktop_action(
        &mut self,
        enrollment_binding: &str,
        payload: &[u8],
    ) -> Result<u64, Error> {
        if enrollment_binding.len() != 64
            || !enrollment_binding
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || payload.is_empty()
            || payload.len() > self.limits.max_payload_bytes
        {
            return Err(Error::InvalidPayload);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pending: i64 =
            transaction.query_row("SELECT count(*) FROM desktop_outbox", [], |row| row.get(0))?;
        if pending >= self.limits.max_pending as i64 {
            return Err(Error::QueueFull);
        }
        let action_number: i64 = transaction.query_row(
            "SELECT next_action_number FROM desktop_state WHERE id = 1",
            [],
            |row| row.get(0),
        )?;
        if action_number < 0 || action_number as u64 > MAX_JS_SAFE_INTEGER {
            return Err(Error::InvalidSequence);
        }
        let next = action_number.checked_add(1).ok_or(Error::Overflow)?;
        transaction.execute(
            "INSERT INTO desktop_outbox (action_number, enrollment_binding, payload) VALUES (?1, ?2, ?3)",
            params![action_number, enrollment_binding, payload],
        )?;
        transaction.execute(
            "UPDATE desktop_state SET next_action_number = ?1 WHERE id = 1",
            [next],
        )?;
        transaction.commit()?;
        u64::try_from(action_number).map_err(|_| Error::Overflow)
    }

    pub fn desktop_inventory_snapshot_matches(
        &self,
        enrollment_binding: &str,
        snapshot_digest: &str,
    ) -> Result<bool, Error> {
        if enrollment_binding.len() != 64
            || !enrollment_binding
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || snapshot_digest.len() != 64
            || !snapshot_digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(Error::InvalidPayload);
        }
        let existing: Option<String> = self
            .connection
            .query_row(
                "SELECT snapshot_digest FROM desktop_inventory_state WHERE enrollment_binding=?1",
                [enrollment_binding],
                |row| row.get(0),
            )
            .optional()?;
        Ok(existing.as_deref() == Some(snapshot_digest))
    }

    /// Atomically queues a capability action and a complete inventory snapshot
    /// only when its deterministic plaintext digest differs from the last
    /// queued snapshot. The digest contains no app records or ciphertext.
    pub fn queue_desktop_inventory_snapshot(
        &mut self,
        enrollment_binding: &str,
        capability_payload: &[u8],
        inventory_payload: &[u8],
        snapshot_digest: &str,
    ) -> Result<bool, Error> {
        if enrollment_binding.len() != 64
            || !enrollment_binding
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || snapshot_digest.len() != 64
            || !snapshot_digest.bytes().all(|byte| byte.is_ascii_hexdigit())
            || capability_payload.is_empty()
            || inventory_payload.is_empty()
            || capability_payload.len() > self.limits.max_payload_bytes
            || inventory_payload.len() > self.limits.max_payload_bytes
        {
            return Err(Error::InvalidPayload);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous: Option<String> = tx
            .query_row(
                "SELECT snapshot_digest FROM desktop_inventory_state WHERE enrollment_binding=?1",
                [enrollment_binding],
                |row| row.get(0),
            )
            .optional()?;
        if previous.as_deref() == Some(snapshot_digest) {
            return Ok(false);
        }
        let pending_for_binding: i64 = tx.query_row(
            "SELECT count(*) FROM desktop_outbox WHERE enrollment_binding=?1",
            [enrollment_binding],
            |row| row.get(0),
        )?;
        if pending_for_binding != 0 {
            return Err(Error::InvalidPayload);
        }
        let pending: i64 =
            tx.query_row("SELECT count(*) FROM desktop_outbox", [], |row| row.get(0))?;
        if pending + 2 > self.limits.max_pending as i64 {
            return Err(Error::QueueFull);
        }
        let first: i64 = tx.query_row(
            "SELECT next_action_number FROM desktop_state WHERE id=1",
            [],
            |row| row.get(0),
        )?;
        if first < 0 || first as u64 > MAX_JS_SAFE_INTEGER {
            return Err(Error::InvalidSequence);
        }
        let second = first.checked_add(1).ok_or(Error::Overflow)?;
        let next = second.checked_add(1).ok_or(Error::Overflow)?;
        if second as u64 > MAX_JS_SAFE_INTEGER {
            return Err(Error::InvalidSequence);
        }
        tx.execute(
            "INSERT INTO desktop_outbox (action_number,enrollment_binding,payload) VALUES (?1,?2,?3),(?4,?2,?5)",
            params![first, enrollment_binding, capability_payload, second, inventory_payload],
        )?;
        tx.execute(
            "UPDATE desktop_state SET next_action_number=?1 WHERE id=1",
            [next],
        )?;
        tx.execute(
            "INSERT INTO desktop_inventory_state (enrollment_binding,snapshot_digest) VALUES (?1,?2)
             ON CONFLICT(enrollment_binding) DO UPDATE SET snapshot_digest=excluded.snapshot_digest",
            params![enrollment_binding, snapshot_digest],
        )?;
        tx.commit()?;
        Ok(true)
    }

    pub fn has_encrypted_inventory(&self, binding: &str) -> Result<bool, Error> {
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM encrypted_inventory_state WHERE enrollment_binding=?1)",
            [binding],
            |row| row.get(0),
        )?)
    }

    pub fn encrypted_inventory_matches(&self, binding: &str, digest: &str) -> Result<bool, Error> {
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM encrypted_inventory_state WHERE enrollment_binding=?1 AND snapshot_digest=?2)",
            params![binding, digest], |row| row.get(0),
        )?)
    }

    pub fn queue_encrypted_inventory_snapshot(
        &mut self,
        enrollment_binding: &str,
        payload: &[u8],
        snapshot_digest: &str,
    ) -> Result<Option<u64>, Error> {
        let valid_hex = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
        let action: serde_json::Value =
            serde_json::from_slice(payload).map_err(|_| Error::InvalidPayload)?;
        let valid_action = action.as_object().is_some_and(|object| {
            object.len() == 4
                && action
                    .get("d")
                    .and_then(|v| v.as_str())
                    .is_some_and(|d| !d.is_empty())
                && action.get("type").and_then(|v| v.as_str()) == Some("UPDATE_INSTALLED_APPS")
                && action
                    .get("b")
                    .and_then(|v| v.as_str())
                    .is_some_and(|b| !b.is_empty())
                && action.get("w").and_then(|v| v.as_bool()).is_some()
        });
        if !valid_hex(enrollment_binding)
            || !valid_hex(snapshot_digest)
            || payload.len() > self.limits.max_payload_bytes
            || !valid_action
        {
            return Err(Error::InvalidPayload);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous: Option<String> = tx
            .query_row(
                "SELECT snapshot_digest FROM encrypted_inventory_state WHERE enrollment_binding=?1",
                [enrollment_binding],
                |row| row.get(0),
            )
            .optional()?;
        if previous.as_deref() == Some(snapshot_digest) {
            return Ok(None);
        }
        let pending: i64 =
            tx.query_row("SELECT count(*) FROM desktop_outbox", [], |row| row.get(0))?;
        if pending >= self.limits.max_pending as i64 {
            return Err(Error::QueueFull);
        }
        let number: i64 = tx.query_row(
            "SELECT next_action_number FROM desktop_state WHERE id=1",
            [],
            |row| row.get(0),
        )?;
        if number < 0 || number as u64 > MAX_JS_SAFE_INTEGER {
            return Err(Error::InvalidSequence);
        }
        let next = number.checked_add(1).ok_or(Error::Overflow)?;
        tx.execute("INSERT INTO desktop_outbox (action_number,enrollment_binding,payload) VALUES (?1,?2,?3)", params![number, enrollment_binding, payload])?;
        tx.execute(
            "UPDATE desktop_state SET next_action_number=?1 WHERE id=1",
            [next],
        )?;
        tx.execute("INSERT INTO encrypted_inventory_state (enrollment_binding,snapshot_digest) VALUES (?1,?2) ON CONFLICT(enrollment_binding) DO UPDATE SET snapshot_digest=excluded.snapshot_digest", params![enrollment_binding, snapshot_digest])?;
        tx.commit()?;
        Ok(Some(number as u64))
    }

    pub fn pending_desktop_actions(
        &self,
        enrollment_binding: &str,
    ) -> Result<Vec<DesktopPending>, Error> {
        let mut statement = self
            .connection
            .prepare("SELECT action_number, enrollment_binding, payload FROM desktop_outbox WHERE enrollment_binding = ?1 ORDER BY action_number")?;
        let rows = statement.query_map([enrollment_binding], |row| {
            Ok(DesktopPending {
                action_number: nonnegative(row, 0)?,
                enrollment_binding: row.get(1)?,
                payload: row.get(2)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Pins the oldest bounded action prefix for an enrollment. Once written,
    /// newly queued actions cannot change the request used on retry.
    pub fn desktop_inflight_batch(
        &mut self,
        enrollment_binding: &str,
        max_actions: usize,
    ) -> Result<Vec<DesktopPending>, Error> {
        if max_actions == 0 || max_actions > 50 {
            return Err(Error::InvalidLimits);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let saved: Option<Vec<u8>> = tx
            .query_row(
                "SELECT actions FROM desktop_inflight_batch WHERE enrollment_binding = ?1",
                [enrollment_binding],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(saved) = saved {
            let batch: Vec<DesktopPending> =
                serde_json::from_slice(&saved).map_err(|_| Error::InvalidPayload)?;
            let structurally_valid = !batch.is_empty()
                && batch.len() <= max_actions
                && batch.iter().enumerate().all(|(index, item)| {
                    item.enrollment_binding == enrollment_binding
                        && !item.payload.is_empty()
                        && item.payload.len() <= self.limits.max_payload_bytes
                        && std::str::from_utf8(&item.payload).is_ok()
                        && item.action_number <= i64::MAX as u64
                        && (index == 0 || batch[index - 1].action_number < item.action_number)
                });
            if !structurally_valid {
                return Err(Error::InvalidAcknowledgement);
            }
            let current_prefix = {
                let mut statement = tx.prepare(
                    "SELECT action_number, enrollment_binding, payload FROM desktop_outbox WHERE enrollment_binding = ?1 ORDER BY action_number LIMIT ?2",
                )?;
                let rows = statement.query_map(
                    params![enrollment_binding, batch.len() as i64],
                    |row| {
                        Ok(DesktopPending {
                            action_number: nonnegative(row, 0)?,
                            enrollment_binding: row.get(1)?,
                            payload: row.get(2)?,
                        })
                    },
                )?;
                rows.collect::<Result<Vec<_>, _>>()?
            };
            if batch != current_prefix {
                return Err(Error::InvalidAcknowledgement);
            }
            tx.commit()?;
            return Ok(batch);
        }
        let batch = {
            let mut statement = tx.prepare(
                "SELECT action_number, enrollment_binding, payload FROM desktop_outbox WHERE enrollment_binding = ?1 ORDER BY action_number LIMIT ?2",
            )?;
            let rows =
                statement.query_map(params![enrollment_binding, max_actions as i64], |row| {
                    Ok(DesktopPending {
                        action_number: nonnegative(row, 0)?,
                        enrollment_binding: row.get(1)?,
                        payload: row.get(2)?,
                    })
                })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        if !batch.is_empty() {
            let encoded = serde_json::to_vec(&batch).map_err(|_| Error::InvalidPayload)?;
            tx.execute(
                "INSERT INTO desktop_inflight_batch (enrollment_binding, actions) VALUES (?1, ?2)",
                params![enrollment_binding, encoded],
            )?;
        }
        tx.commit()?;
        Ok(batch)
    }

    /// Receipt acknowledgment validates the exact durable batch and retires
    /// that prefix plus its pin in one transaction. Local usage overlays and
    /// interval identities are deliberately untouched.
    pub fn acknowledge_desktop_batch(
        &mut self,
        enrollment_binding: &str,
        batch: &[DesktopPending],
    ) -> Result<(), Error> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let saved: Vec<u8> = tx
            .query_row(
                "SELECT actions FROM desktop_inflight_batch WHERE enrollment_binding = ?1",
                [enrollment_binding],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(Error::InvalidAcknowledgement)?;
        let expected = serde_json::to_vec(batch).map_err(|_| Error::InvalidAcknowledgement)?;
        if saved != expected
            || batch.is_empty()
            || batch
                .iter()
                .any(|item| item.enrollment_binding != enrollment_binding)
        {
            return Err(Error::InvalidAcknowledgement);
        }
        for item in batch {
            let payload: Option<Vec<u8>> = tx.query_row(
                "SELECT payload FROM desktop_outbox WHERE enrollment_binding = ?1 AND action_number = ?2",
                params![enrollment_binding, item.action_number as i64],
                |row| row.get(0),
            ).optional()?;
            if payload.as_deref() != Some(item.payload.as_slice()) {
                return Err(Error::InvalidAcknowledgement);
            }
        }
        let last = batch
            .last()
            .ok_or(Error::InvalidAcknowledgement)?
            .action_number;
        tx.execute(
            "DELETE FROM desktop_outbox WHERE enrollment_binding = ?1 AND action_number <= ?2",
            params![enrollment_binding, last as i64],
        )?;
        tx.execute(
            "INSERT INTO desktop_reconciliation (enrollment_binding, acknowledged_through)
             VALUES (?1, ?2)
             ON CONFLICT(enrollment_binding) DO UPDATE SET acknowledged_through = max(acknowledged_through, excluded.acknowledged_through)",
            params![enrollment_binding, last as i64],
        )?;
        tx.execute(
            "DELETE FROM desktop_inflight_batch WHERE enrollment_binding = ?1",
            [enrollment_binding],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Reads locally committed daily usage. This is a storage overlay only; it
    /// is not policy evaluation, eligibility, or authoritative server usage.
    pub fn local_usage_overlay(
        &self,
        enrollment_binding: &str,
        category_id: &str,
        day_epoch: u64,
    ) -> Result<UsageOverlay, Error> {
        if !valid_usage_identity(enrollment_binding, category_id, day_epoch) {
            return Err(Error::InvalidPayload);
        }
        self.connection
            .query_row(
                "SELECT used_ms, extra_ms FROM local_usage_overlay
             WHERE enrollment_binding = ?1 AND category_id = ?2 AND day_epoch = ?3",
                params![enrollment_binding, category_id, day_epoch as i64],
                |row| {
                    Ok(UsageOverlay {
                        used_ms: nonnegative(row, 0)?,
                        extra_ms: nonnegative(row, 1)?,
                    })
                },
            )
            .optional()
            .map(|value| value.unwrap_or_default())
            .map_err(Error::Database)
    }

    pub fn reconciliation_through(&self, enrollment_binding: &str) -> Result<Option<u64>, Error> {
        self.connection.query_row(
            "SELECT acknowledged_through FROM desktop_reconciliation WHERE enrollment_binding = ?1",
            [enrollment_binding],
            |row| nonnegative(row, 0),
        ).optional().map_err(Error::Database)
    }

    /// Returns the next globally allocated action number. This is a causal
    /// frontier for distinguishing actions committed after a status request.
    pub fn desktop_action_frontier(&self) -> Result<u64, Error> {
        self.connection
            .query_row(
                "SELECT next_action_number FROM desktop_state WHERE id = 1",
                [],
                |row| nonnegative(row, 0),
            )
            .map_err(Error::Database)
    }

    pub fn local_usage_effects(&self, enrollment_binding: &str) -> Result<Vec<UsageEffect>, Error> {
        let mut statement = self.connection.prepare(
            "SELECT action_number, category_id, day_epoch, baseline_ms, used_ms, extra_ms,
                    extra_baseline_ms, extra_baseline_day
             FROM local_usage_effects WHERE enrollment_binding = ?1
             ORDER BY category_id, day_epoch, action_number",
        )?;
        let rows = statement.query_map([enrollment_binding], |row| {
            Ok(UsageEffect {
                action_number: match row.get::<_, i64>(0)? {
                    -1 => None,
                    value if value >= 0 => Some(value as u64),
                    value => return Err(rusqlite::Error::IntegralValueOutOfRange(0, value)),
                },
                category_id: row.get(1)?,
                day_epoch: nonnegative(row, 2)?,
                baseline_ms: nonnegative(row, 3)?,
                used_ms: nonnegative(row, 4)?,
                extra_ms: nonnegative(row, 5)?,
                extra_baseline_ms: nonnegative(row, 6)?,
                extra_baseline_day: row.get(7)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Installs a complete supported pull and retires only acknowledged effects
    /// proven present in its full-day usage rows, in one SQLite transaction.
    pub fn save_policy_snapshot_after_receipt(
        &mut self,
        snapshot: &PolicySnapshot,
        acknowledged_through: u64,
    ) -> Result<(), Error> {
        self.save_policy_snapshot_after_pull(snapshot, Some(acknowledged_through), None)
    }

    /// Installs a full pull, reconciles only receipt-proven effects, and
    /// rebases effects committed after the captured action frontier.
    pub fn save_policy_snapshot_after_pull(
        &mut self,
        snapshot: &PolicySnapshot,
        acknowledged_through: Option<u64>,
        captured_action_frontier: Option<u64>,
    ) -> Result<(), Error> {
        validate_policy_snapshot(snapshot)?;
        if snapshot.health == PolicyHealth::UnsupportedPolicy {
            return Err(Error::InvalidPayload);
        }
        let encoded = serde_json::to_vec(&snapshot.policy).map_err(|_| Error::InvalidPayload)?;
        if encoded.is_empty()
            || encoded.len() > MAX_POLICY_BYTES
            || acknowledged_through.is_some_and(|through| through > i64::MAX as u64)
            || captured_action_frontier.is_some_and(|frontier| frontier > i64::MAX as u64)
        {
            return Err(Error::InvalidPayload);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(acknowledged_through) = acknowledged_through {
            let boundary: Option<u64> = tx.query_row(
                "SELECT acknowledged_through FROM desktop_reconciliation WHERE enrollment_binding = ?1",
                [&snapshot.enrollment_binding], |row| nonnegative(row, 0),
            ).optional()?;
            if !boundary.is_some_and(|through| through >= acknowledged_through) {
                return Err(Error::InvalidAcknowledgement);
            }
        }
        let effects = {
            let mut statement = tx.prepare(
                "SELECT action_number, category_id, day_epoch, baseline_ms, used_ms, extra_ms,
                        extra_baseline_ms, extra_baseline_day
                 FROM local_usage_effects WHERE enrollment_binding = ?1
                 ORDER BY category_id, day_epoch, action_number",
            )?;
            let rows = statement.query_map([&snapshot.enrollment_binding], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    nonnegative(row, 2)?,
                    nonnegative(row, 3)?,
                    nonnegative(row, 4)?,
                    nonnegative(row, 5)?,
                    nonnegative(row, 6)?,
                    row.get::<_, i64>(7)?,
                ))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let conflict_ranges: Vec<(i64, i64)> = {
            let mut statement = tx.prepare(
                "SELECT first_action, last_action FROM android_conflict_batch WHERE enrollment_binding=?1"
            )?;
            let rows = statement.query_map([&snapshot.enrollment_binding], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let is_ambiguous = |action: i64| {
            conflict_ranges
                .iter()
                .any(|&(first, last)| first <= action && action <= last)
        };
        let mut all_groups =
            std::collections::BTreeMap::<(String, u64), Vec<(i64, u64, u64, u64, u64, i64)>>::new();
        let mut acknowledged_groups =
            std::collections::BTreeMap::<(String, u64), Vec<(u64, u64, i64, u64, u64)>>::new();
        let mut acknowledged_grant_groups =
            std::collections::BTreeMap::<(String, i64), Vec<(i64, u64, i64, u64)>>::new();
        for (action, category, day, baseline, used, extra, extra_baseline, extra_day) in &effects {
            all_groups
                .entry((category.clone(), *day))
                .or_default()
                .push((
                    *action,
                    *baseline,
                    *used,
                    *extra,
                    *extra_baseline,
                    *extra_day,
                ));
            if !is_ambiguous(*action)
                && acknowledged_through
                    .is_some_and(|through| *action >= 0 && (*action as u64) <= through)
            {
                acknowledged_groups
                    .entry((category.clone(), *day))
                    .or_default()
                    .push((*baseline, *extra_baseline, *extra_day, *used, *extra));
                acknowledged_grant_groups
                    .entry((category.clone(), *extra_day))
                    .or_default()
                    .push((*action, *extra_baseline, *extra_day, *extra));
            }
        }
        let mut grant_proofs = std::collections::BTreeMap::<(String, i64), bool>::new();
        for ((category, grant_day), mut group) in acknowledged_grant_groups {
            group.sort_by_key(|(action, _, _, _)| *action);
            let mut expected_grant = None;
            let mut coherent = grant_day >= -1;
            for (_, amount, scope, extra) in &group {
                if *scope != grant_day || expected_grant.is_some_and(|expected| expected != *amount)
                {
                    coherent = false;
                }
                expected_grant = amount.checked_sub(*extra);
                if expected_grant.is_none() {
                    coherent = false;
                }
            }
            let pulled = snapshot
                .policy
                .categories
                .iter()
                .find(|item| item.category_id == category)
                .map(|item| (item.extra_time_ms, item.extra_time_day));
            grant_proofs.insert(
                (category, grant_day),
                coherent && pulled == expected_grant.map(|amount| (amount, grant_day)),
            );
        }
        let mut covered = std::collections::HashSet::new();
        for ((category, day), group_effects) in acknowledged_groups {
            let server_used = snapshot
                .policy
                .categories
                .iter()
                .find(|item| item.category_id == category)
                .and_then(|item| {
                    item.usage
                        .iter()
                        .filter(|usage| {
                            usage.day == day && usage.start_minute == 0 && usage.end_minute == 1439
                        })
                        .map(|usage| usage.used_ms)
                        .max()
                })
                .unwrap_or(0);
            let mut expected = 0_u64;
            let mut suffix = 0_u64;
            let mut has_extra = false;
            for (baseline, _, _, used, extra) in group_effects.iter().rev() {
                suffix = suffix.checked_add(*used).ok_or(Error::Overflow)?;
                has_extra |= *extra != 0;
                expected = expected.max(baseline.saturating_add(suffix).min(86_400_000));
            }
            let grant_day = group_effects.first().map(|effect| effect.2).unwrap_or(-2);
            let grant_matches = grant_proofs
                .get(&(category.clone(), grant_day))
                .copied()
                .unwrap_or(false);
            let usage_matches = if has_extra {
                server_used == expected
            } else {
                server_used >= expected
            };
            if usage_matches
                && (!has_extra || (grant_matches && (grant_day == -1 || grant_day == day as i64)))
            {
                covered.insert((category, day));
            }
        }
        tx.execute(
            "INSERT INTO policy_snapshot VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET enrollment_binding=excluded.enrollment_binding,
             full_version=excluded.full_version, api_level=excluded.api_level,
             received_at_unix_seconds=excluded.received_at_unix_seconds,
             health=excluded.health, policy=excluded.policy",
            params![
                snapshot.enrollment_binding,
                snapshot.full_version as i64,
                snapshot.api_level as i64,
                snapshot.received_at_unix_seconds as i64,
                snapshot.health.as_str(),
                encoded
            ],
        )?;
        for (action, category, day, _, used, extra, _, _) in effects {
            if action < 0
                || is_ambiguous(action)
                || !acknowledged_through.is_some_and(|through| action as u64 <= through)
                || !covered.contains(&(category.clone(), day))
            {
                continue;
            }
            tx.execute(
                "DELETE FROM local_usage_effects WHERE enrollment_binding=?1 AND action_number=?2 AND category_id=?3 AND day_epoch=?4",
                params![snapshot.enrollment_binding, action, category, day as i64],
            )?;
            tx.execute("UPDATE local_usage_overlay SET used_ms=max(0, used_ms-?1), extra_ms=max(0, extra_ms-?2) WHERE enrollment_binding=?3 AND category_id=?4 AND day_epoch=?5", params![used as i64, extra as i64, snapshot.enrollment_binding, category, day as i64])?;
        }
        for ((category, day), effects) in all_groups {
            let legacy = effects.iter().any(|(action, _, _, _, _, _)| *action < 0);
            if legacy || captured_action_frontier.is_none() {
                continue;
            }
            let baseline: u64 = snapshot
                .policy
                .categories
                .iter()
                .find(|item| item.category_id == category)
                .and_then(|item| {
                    item.usage
                        .iter()
                        .filter(|usage| {
                            usage.day == day && usage.start_minute == 0 && usage.end_minute == 1439
                        })
                        .map(|usage| usage.used_ms)
                        .max()
                })
                .unwrap_or(0);
            let pre_pull: Vec<_> = effects
                .iter()
                .filter(|(action, _, _, _, _, _)| {
                    *action >= 0
                        && (*action as u64) < captured_action_frontier.unwrap()
                        && !acknowledged_through.is_some_and(|through| {
                            (*action as u64) <= through
                                && covered.contains(&(category.clone(), day))
                        })
                })
                .collect();
            let mut pre_pull_suffix = 0_u64;
            let mut pre_pull_floor = 0_u64;
            for (_, effect_baseline, used, _, _, _) in pre_pull.iter().rev() {
                pre_pull_suffix = pre_pull_suffix.checked_add(*used).ok_or(Error::Overflow)?;
                pre_pull_floor = pre_pull_floor.max(
                    effect_baseline
                        .saturating_add(pre_pull_suffix)
                        .min(86_400_000),
                );
            }
            let post_pull_baseline = baseline.max(pre_pull_floor);
            for (action, _, _, _, _, _) in &effects {
                if *action < 0 || (*action as u64) < captured_action_frontier.unwrap() {
                    continue;
                }
                tx.execute(
                    "UPDATE local_usage_effects SET baseline_ms=?1 WHERE enrollment_binding=?2 AND category_id=?3 AND day_epoch=?4 AND action_number=?5",
                    params![post_pull_baseline as i64, snapshot.enrollment_binding, category, day as i64, action],
                )?;
            }
        }
        if let Some(acknowledged_through) = acknowledged_through {
            // Aggregate session history does not prove action provenance; retain the receipt fence.
            let remaining: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM local_usage_effects WHERE enrollment_binding=?1 AND action_number<=?2 UNION ALL SELECT 1 FROM local_session_effects WHERE enrollment_binding=?1 AND action_number<=?2)",
                params![snapshot.enrollment_binding, acknowledged_through as i64], |row| row.get(0),
            )?;
            if !remaining {
                tx.execute("DELETE FROM desktop_reconciliation WHERE enrollment_binding=?1 AND acknowledged_through<=?2", params![snapshot.enrollment_binding, acknowledged_through as i64])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Atomically records a supplied immutable ADD_USED_TIME_V2 action, its
    /// local daily overlay, and its interval identity. The store does not
    /// observe usage or determine whether the supplied interval was eligible.
    pub fn commit_supplied_daily_usage_delta(
        &mut self,
        enrollment_binding: &str,
        category_id: &str,
        day_epoch: u64,
        interval_id: &str,
        used_ms: u64,
        extra_ms: u64,
        payload: &[u8],
    ) -> Result<u64, Error> {
        self.commit_supplied_usage(
            enrollment_binding,
            category_id,
            day_epoch,
            interval_id,
            used_ms,
            extra_ms,
            payload,
            false,
        )
    }

    /// Queue a session-bearing action and retain its exact replay input in the
    /// same transaction as the daily effect, interval tombstone and outbox.
    /// Session effects are not retired by a delivery receipt or daily pull.
    pub fn commit_supplied_session_usage_delta(
        &mut self,
        enrollment_binding: &str,
        category_id: &str,
        day_epoch: u64,
        interval_id: &str,
        used_ms: u64,
        extra_ms: u64,
        payload: &[u8],
    ) -> Result<u64, Error> {
        self.commit_supplied_usage(
            enrollment_binding,
            category_id,
            day_epoch,
            interval_id,
            used_ms,
            extra_ms,
            payload,
            true,
        )
    }

    fn commit_supplied_usage(
        &mut self,
        enrollment_binding: &str,
        category_id: &str,
        day_epoch: u64,
        interval_id: &str,
        used_ms: u64,
        extra_ms: u64,
        payload: &[u8],
        sessions: bool,
    ) -> Result<u64, Error> {
        if !valid_usage_identity(enrollment_binding, category_id, day_epoch)
            || interval_id.is_empty()
            || interval_id.len() > MAX_INTERVAL_ID_BYTES
            || interval_id.chars().any(char::is_control)
            || [used_ms, extra_ms]
                .iter()
                .any(|value| *value > MAX_ANDROID_INT)
            || (used_ms == 0 && extra_ms == 0)
            || payload.is_empty()
            || payload.len() > self.limits.max_payload_bytes
            || !(if sessions {
                session_payload_matches_usage(payload, category_id, day_epoch, used_ms, extra_ms)
            } else {
                payload_matches_usage(payload, category_id, day_epoch, used_ms, extra_ms)
            })
        {
            return Err(if used_ms == 0 && extra_ms == 0 {
                Error::ZeroUsage
            } else {
                Error::InvalidPayload
            });
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let duplicate: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM local_usage_intervals
             WHERE enrollment_binding = ?1 AND category_id = ?2 AND day_epoch = ?3 AND interval_id = ?4)",
            params![enrollment_binding, category_id, day_epoch as i64, interval_id],
            |row| row.get(0),
        )?;
        if duplicate {
            return Err(Error::DuplicateInterval);
        }
        let pending: i64 =
            tx.query_row("SELECT count(*) FROM desktop_outbox", [], |row| row.get(0))?;
        if pending >= self.limits.max_pending as i64 {
            return Err(Error::QueueFull);
        }
        let number: i64 = tx.query_row(
            "SELECT next_action_number FROM desktop_state WHERE id = 1",
            [],
            |row| row.get(0),
        )?;
        if number < 0 || number as u64 > MAX_JS_SAFE_INTEGER {
            return Err(Error::InvalidSequence);
        }
        let next = number.checked_add(1).ok_or(Error::Overflow)?;
        let overlay = tx
            .query_row(
                "SELECT used_ms, extra_ms FROM local_usage_overlay
             WHERE enrollment_binding = ?1 AND category_id = ?2 AND day_epoch = ?3",
                params![enrollment_binding, category_id, day_epoch as i64],
                |row| Ok((nonnegative(row, 0)?, nonnegative(row, 1)?)),
            )
            .optional()?;
        let (current_used, current_extra) = overlay.unwrap_or_default();
        let new_used = current_used
            .checked_add(used_ms)
            .filter(|value| *value <= i64::MAX as u64)
            .ok_or(Error::Overflow)?;
        let new_extra = current_extra
            .checked_add(extra_ms)
            .filter(|value| *value <= i64::MAX as u64)
            .ok_or(Error::Overflow)?;
        let grant = tx
            .query_row(
                "SELECT coalesce(json_extract(category.value, '$.extra_time_ms'), 0),
                    coalesce(json_extract(category.value, '$.extra_time_day'), -1)
             FROM policy_snapshot, json_each(policy_snapshot.policy, '$.categories') AS category
             WHERE policy_snapshot.id=1 AND policy_snapshot.enrollment_binding=?1
               AND json_extract(category.value, '$.category_id')=?2",
                params![enrollment_binding, category_id],
                |row| Ok((nonnegative(row, 0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?
            .unwrap_or((0, -2));
        let prior_effects = {
            let mut statement = tx.prepare(
                "SELECT extra_baseline_ms, extra_baseline_day, extra_ms
                 FROM local_usage_effects WHERE enrollment_binding=?1 AND category_id=?2
                   AND (?4=-1 OR day_epoch=?3)
                 ORDER BY action_number",
            )?;
            let rows = statement.query_map(
                params![enrollment_binding, category_id, day_epoch as i64, grant.1],
                |row| {
                    Ok((
                        nonnegative(row, 0)?,
                        row.get::<_, i64>(1)?,
                        nonnegative(row, 2)?,
                    ))
                },
            )?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let mut available_grant = grant.0;
        if let Some((first_amount, first_day, _)) = prior_effects.first().copied() {
            if first_day == -2 {
                if extra_ms != 0
                    || prior_effects
                        .iter()
                        .any(|(_, _, prior_extra)| *prior_extra != 0)
                {
                    return Err(Error::InvalidPayload);
                }
                available_grant = 0;
            } else if first_day < -1 || grant != (first_amount, first_day) {
                return Err(Error::InvalidPayload);
            } else {
                available_grant = first_amount;
                for (baseline, scope, prior_extra) in &prior_effects {
                    if *scope != first_day || *baseline != available_grant {
                        return Err(Error::InvalidPayload);
                    }
                    available_grant = available_grant
                        .checked_sub(*prior_extra)
                        .ok_or(Error::InvalidPayload)?;
                }
            }
        }
        if extra_ms > 0
            && (grant.1 < -1
                || (grant.1 != -1 && grant.1 != day_epoch as i64)
                || extra_ms > available_grant)
        {
            return Err(Error::InvalidPayload);
        }
        let server_baseline_ms = tx.query_row(
            "SELECT coalesce(max(json_extract(usage.value, '$.used_ms')), 0) FROM policy_snapshot, json_each(policy_snapshot.policy, '$.categories') AS category, json_each(category.value, '$.usage') AS usage
             WHERE policy_snapshot.id=1 AND policy_snapshot.enrollment_binding=?1
             AND json_extract(category.value, '$.category_id')=?2
             AND json_extract(usage.value, '$.day')=?3
             AND json_extract(usage.value, '$.start_minute')=0 AND json_extract(usage.value, '$.end_minute')=1439",
            params![enrollment_binding, category_id, day_epoch as i64], |row| nonnegative(row, 0),
        )?;
        let baseline_ms = server_baseline_ms.max(local_usage_floor(
            &tx,
            enrollment_binding,
            category_id,
            day_epoch,
        )?);
        tx.execute(
            "INSERT INTO local_usage_overlay (enrollment_binding, category_id, day_epoch, used_ms, extra_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(enrollment_binding, category_id, day_epoch) DO UPDATE SET used_ms = excluded.used_ms, extra_ms = excluded.extra_ms",
            params![enrollment_binding, category_id, day_epoch as i64, new_used as i64, new_extra as i64],
        )?;
        tx.execute(
            "INSERT INTO local_usage_intervals VALUES (?1, ?2, ?3, ?4)",
            params![
                enrollment_binding,
                category_id,
                day_epoch as i64,
                interval_id
            ],
        )?;
        tx.execute(
            "INSERT INTO desktop_outbox (action_number, enrollment_binding, payload) VALUES (?1, ?2, ?3)",
            params![number, enrollment_binding, payload],
        )?;
        if sessions {
            // An anchor is trustworthy only when no older session action is
            // already awaiting proof; never invent one during migration.
            let existing: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM local_session_effects WHERE enrollment_binding=?1 AND category_id=?2)", params![enrollment_binding, category_id], |row| row.get(0))?;
            if !existing {
                let history: Option<String> = tx.query_row(
                    "SELECT coalesce(json_extract(category.value, '$.session_durations'), '[]') FROM policy_snapshot, json_each(policy_snapshot.policy, '$.categories') AS category WHERE policy_snapshot.id=1 AND policy_snapshot.enrollment_binding=?1 AND json_extract(category.value, '$.category_id')=?2",
                    params![enrollment_binding, category_id], |row| row.get(0),
                ).optional()?;
                if let Some(history) = history {
                    tx.execute("INSERT OR REPLACE INTO local_session_anchors (enrollment_binding, category_id, history) VALUES (?1, ?2, ?3)", params![enrollment_binding, category_id, history.as_bytes()])?;
                }
            }
            tx.execute("INSERT INTO local_session_effects (enrollment_binding, action_number, category_id, payload) VALUES (?1, ?2, ?3, ?4)", params![enrollment_binding, number, category_id, payload])?;
        }
        tx.execute(
            "INSERT INTO local_usage_effects
             (enrollment_binding, action_number, category_id, day_epoch, baseline_ms, used_ms, extra_ms, extra_baseline_ms, extra_baseline_day)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                enrollment_binding,
                number,
                category_id,
                day_epoch as i64,
                baseline_ms as i64,
                used_ms as i64,
                extra_ms as i64,
                available_grant as i64,
                grant.1
            ],
        )?;
        tx.execute(
            "UPDATE desktop_state SET next_action_number = ?1 WHERE id = 1",
            [next],
        )?;
        tx.commit()?;
        u64::try_from(number).map_err(|_| Error::Overflow)
    }

    /// Ordered replay inputs. They remain until session-specific reconciliation
    /// is implemented; callers must not treat a receipt as proof of inclusion.
    pub fn local_session_effects(
        &self,
        enrollment_binding: &str,
    ) -> Result<Vec<SessionEffect>, Error> {
        let mut statement = self.connection.prepare("SELECT action_number, category_id, payload FROM local_session_effects WHERE enrollment_binding=?1 ORDER BY action_number")?;
        let rows = statement.query_map([enrollment_binding], |row| {
            Ok(SessionEffect {
                action_number: nonnegative(row, 0)?,
                category_id: row.get(1)?,
                payload: row.get(2)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Project the locally queued actions from their pinned pre-action history.
    /// This is not a reconciliation proof or a complete view of other devices;
    /// it must not be used to activate policy or retire effects.
    pub fn projected_session_history(
        &self,
        enrollment_binding: &str,
        category_id: &str,
    ) -> Result<Option<Vec<CachedSessionDuration>>, Error> {
        let anchor: Option<Vec<u8>> = self.connection.query_row(
            "SELECT history FROM local_session_anchors WHERE enrollment_binding=?1 AND category_id=?2",
            params![enrollment_binding, category_id], |row| row.get(0),
        ).optional()?;
        let Some(anchor) = anchor else {
            return Ok(None);
        };
        let baseline = serde_json::from_slice::<Vec<CachedSessionDuration>>(&anchor)
            .map_err(|_| Error::InvalidPayload)?;
        let effects = self
            .local_session_effects(enrollment_binding)?
            .into_iter()
            .filter(|effect| effect.category_id == category_id)
            .map(|effect| effect.payload)
            .collect::<Vec<_>>();
        replay_session_effects(&baseline, &effects)
            .map(Some)
            .ok_or(Error::InvalidPayload)
    }

    /// Current server key-request cursor, scoped to one enrollment identity.
    pub fn key_request_cursor(&self, enrollment_binding: &str) -> Result<u64, Error> {
        self.connection.query_row(
            "SELECT coalesce((SELECT cursor FROM key_request_state WHERE enrollment_binding = ?1), 0)",
            [enrollment_binding],
            |row| nonnegative(row, 0),
        ).map_err(Error::Database)
    }

    pub fn key_request_sender_high_water(
        &self,
        enrollment_binding: &str,
        sender_id: &str,
    ) -> Result<Option<u64>, Error> {
        self.connection.query_row(
            "SELECT high_water FROM key_request_sender_state WHERE enrollment_binding = ?1 AND sender_id = ?2",
            params![enrollment_binding, sender_id],
            |row| nonnegative(row, 0),
        ).optional().map_err(Error::Database)
    }

    /// Atomically advances a server request and, when present, commits its
    /// immutable reply action and authenticated sender replay watermark.
    /// `None` payload advances past an authenticated-list entry without reply.
    pub fn commit_key_request_progress(
        &mut self,
        enrollment_binding: &str,
        server_sequence: u64,
        sender: Option<(&str, u64)>,
        payload: Option<&[u8]>,
    ) -> Result<Option<u64>, Error> {
        if enrollment_binding.len() != 64
            || !enrollment_binding.bytes().all(|b| b.is_ascii_hexdigit())
            || server_sequence == 0
            || server_sequence > i64::MAX as u64
            || sender
                .is_some_and(|(id, seq)| id.is_empty() || id.len() > 256 || seq > i64::MAX as u64)
            || payload.is_some_and(|bytes| {
                bytes.is_empty() || bytes.len() > self.limits.max_payload_bytes
            })
        {
            return Err(Error::InvalidPayload);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cursor: Option<i64> = tx
            .query_row(
                "SELECT cursor FROM key_request_state WHERE enrollment_binding = ?1",
                [enrollment_binding],
                |row| row.get(0),
            )
            .optional()?;
        if cursor.is_some_and(|value| server_sequence <= value as u64) {
            tx.commit()?;
            return Ok(None);
        }
        let mut action_number = None;
        if let Some(bytes) = payload {
            let pending: i64 =
                tx.query_row("SELECT count(*) FROM desktop_outbox", [], |row| row.get(0))?;
            if pending >= self.limits.max_pending as i64 {
                return Err(Error::QueueFull);
            }
            let number: i64 = tx.query_row(
                "SELECT next_action_number FROM desktop_state WHERE id = 1",
                [],
                |row| row.get(0),
            )?;
            if number < 0 || number as u64 > MAX_JS_SAFE_INTEGER {
                return Err(Error::InvalidSequence);
            }
            let next = number.checked_add(1).ok_or(Error::Overflow)?;
            tx.execute("INSERT INTO desktop_outbox (action_number, enrollment_binding, payload) VALUES (?1, ?2, ?3)", params![number, enrollment_binding, bytes])?;
            tx.execute(
                "UPDATE desktop_state SET next_action_number = ?1 WHERE id = 1",
                [next],
            )?;
            action_number = Some(u64::try_from(number).map_err(|_| Error::Overflow)?);
        }
        if let Some((sender_id, sequence)) = sender {
            let previous: Option<i64> = tx.query_row("SELECT high_water FROM key_request_sender_state WHERE enrollment_binding = ?1 AND sender_id = ?2", params![enrollment_binding, sender_id], |row| row.get(0)).optional()?;
            if previous.is_none_or(|value| sequence > value as u64) {
                tx.execute("INSERT INTO key_request_sender_state VALUES (?1, ?2, ?3) ON CONFLICT(enrollment_binding, sender_id) DO UPDATE SET high_water = excluded.high_water", params![enrollment_binding, sender_id, sequence as i64])?;
            }
        }
        tx.execute("INSERT INTO key_request_state VALUES (?1, ?2) ON CONFLICT(enrollment_binding) DO UPDATE SET cursor = excluded.cursor", params![enrollment_binding, server_sequence as i64])?;
        tx.commit()?;
        Ok(action_number)
    }

    /// Retires only a contiguous server-confirmed desktop prefix.
    pub fn acknowledge_desktop_through(
        &mut self,
        enrollment_binding: &str,
        action_number: u64,
    ) -> Result<(), Error> {
        if action_number > i64::MAX as u64 {
            return Err(Error::InvalidAcknowledgement);
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pinned: bool = transaction.query_row(
            "SELECT EXISTS(SELECT 1 FROM desktop_inflight_batch WHERE enrollment_binding = ?1)",
            [enrollment_binding],
            |row| row.get(0),
        )?;
        if pinned {
            return Err(Error::InvalidAcknowledgement);
        }
        let max: Option<i64> = transaction.query_row(
            "SELECT max(action_number) FROM desktop_outbox WHERE enrollment_binding = ?1",
            [enrollment_binding],
            |row| row.get(0),
        )?;
        if max.is_none_or(|value| action_number > value as u64) {
            return Err(Error::InvalidAcknowledgement);
        }
        transaction.execute(
            "DELETE FROM desktop_outbox WHERE enrollment_binding = ?1 AND action_number <= ?2",
            params![enrollment_binding, action_number as i64],
        )?;
        transaction.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn cached_rules_without_expiry_remain_readable() {
        let rule: CachedRule = serde_json::from_value(serde_json::json!({
            "rule_id": "legacy",
            "extra_time": false,
            "day_mask": 127,
            "max_time_ms": 60000,
            "start_minute": 0,
            "end_minute": 1439,
            "per_day": true
        }))
        .unwrap();
        assert_eq!(rule.expires_at_ms, None);
        assert_eq!((rule.session_duration_ms, rule.session_pause_ms), (0, 0));
    }

    #[test]
    fn session_snapshot_roundtrip_is_unsupported_and_cannot_be_ready() {
        let mut store = memory();
        let mut snapshot = ready_snapshot(0);
        snapshot.health = PolicyHealth::UnsupportedPolicy;
        snapshot.policy.categories[0]
            .session_durations
            .push(CachedSessionDuration {
                max_session_duration_ms: 100,
                session_pause_duration_ms: 30,
                start_minute: 0,
                end_minute: 1439,
                last_usage_ms: 500,
                last_session_duration_ms: 90,
            });
        store.save_policy_snapshot(&snapshot).unwrap();
        assert_eq!(store.policy_snapshot().unwrap(), Some(snapshot.clone()));
        snapshot.health = PolicyHealth::Ready;
        assert!(matches!(
            store.save_policy_snapshot(&snapshot),
            Err(Error::InvalidPayload)
        ));
        snapshot.health = PolicyHealth::UnsupportedPolicy;
        snapshot.policy.categories[0].session_durations[0].end_minute = 1440;
        assert!(matches!(
            store.save_policy_snapshot(&snapshot),
            Err(Error::InvalidPayload)
        ));
    }

    #[test]
    fn old_category_json_defaults_session_history() {
        let mut value = serde_json::to_value(&ready_snapshot(0).policy).unwrap();
        value["categories"][0]
            .as_object_mut()
            .unwrap()
            .remove("session_durations");
        let decoded: CachedPolicy = serde_json::from_value(value).unwrap();
        assert!(decoded.categories[0].session_durations.is_empty());
    }
    const LIMITS: Limits = Limits {
        max_pending: 2,
        max_payload_bytes: 4,
    };
    const ENROLLMENT_BINDING: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn memory() -> Store {
        Store::new(Connection::open_in_memory().unwrap(), LIMITS).unwrap()
    }

    fn usage_store() -> Store {
        Store::new(
            Connection::open_in_memory().unwrap(),
            Limits {
                max_pending: 8,
                max_payload_bytes: 1024,
            },
        )
        .unwrap()
    }

    fn usage_payload(category: &str, day: u64, used: u64, extra: u64) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "type": "ADD_USED_TIME_V2",
            "d": day,
            "i": [{"categoryId": category, "tta": used, "etts": extra}]
        }))
        .unwrap()
    }

    fn ready_snapshot(used_ms: u64) -> PolicySnapshot {
        PolicySnapshot {
            enrollment_binding: ENROLLMENT_BINDING.into(),
            full_version: 1,
            api_level: 9,
            received_at_unix_seconds: 10,
            health: PolicyHealth::Ready,
            policy: CachedPolicy {
                categories: vec![CachedCategory {
                    session_durations: vec![],
                    category_id: "ABC123".into(),
                    title: "Study".into(),
                    base_version: "b".into(),
                    assignment_version: "a".into(),
                    rules_version: "r".into(),
                    usage_version: "u".into(),
                    extra_time_ms: 1_000,
                    extra_time_day: -1,
                    temp_blocked: false,
                    temp_block_time_ms: 0,
                    disable_limits_until_ms: 0,
                    blocked_minute_ranges: vec![],
                    assigned_apps: vec![],
                    desktop_apps: vec![],
                    rules: vec![],
                    usage: vec![CachedUsage {
                        day: 20,
                        used_ms,
                        start_minute: 0,
                        end_minute: 1439,
                    }],
                }],
            },
        }
    }

    fn ready_snapshot_with_grant(
        used_ms: u64,
        extra_time_ms: u64,
        extra_time_day: i64,
    ) -> PolicySnapshot {
        let mut snapshot = ready_snapshot(used_ms);
        snapshot.policy.categories[0].extra_time_ms = extra_time_ms;
        snapshot.policy.categories[0].extra_time_day = extra_time_day;
        snapshot
    }

    fn snapshot(store: &Store) -> (Status, Vec<Pending>) {
        (store.status().unwrap(), store.pending().unwrap())
    }

    fn temporary_path(label: &str) -> std::path::PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "timelimit-store-{label}-{}-{}.sqlite",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        path
    }

    #[test]
    fn rejects_invalid_writes_without_changing_any_state() {
        let mut store = memory();
        store.commit_usage(1, 10, b"one").unwrap();
        let before = snapshot(&store);
        for (sequence, delta, payload) in [
            (0, 1, &b"x"[..]),
            (1, 1, b"x"),
            (3, 1, b"x"),
            (2, 0, b"x"),
            (2, 1, b""),
            (2, 1, b"large"),
            (2, u64::MAX, b"x"),
            (2, i64::MAX as u64, b"x"),
        ] {
            assert!(store.commit_usage(sequence, delta, payload).is_err());
            assert_eq!(snapshot(&store), before);
        }
        store.commit_usage(2, 20, b"two").unwrap();
        let before = snapshot(&store);
        assert!(matches!(
            store.commit_usage(3, 1, b"x"),
            Err(Error::QueueFull)
        ));
        assert_eq!(snapshot(&store), before);
    }

    #[test]
    fn insert_failure_rolls_back_counter_and_sequence_updates() {
        let mut store = memory();
        store.commit_usage(1, 10, b"one").unwrap();
        store.connection.execute_batch("CREATE TRIGGER fail_insert BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT, 'injected failure'); END;").unwrap();
        let before = snapshot(&store);
        assert!(matches!(
            store.commit_usage(2, 20, b"two"),
            Err(Error::Database(_))
        ));
        assert_eq!(snapshot(&store), before);
        store
            .connection
            .execute_batch("DROP TRIGGER fail_insert;")
            .unwrap();
        assert_eq!(store.commit_usage(2, 20, b"two").unwrap(), 2);
    }

    #[test]
    fn sequence_overflow_leaves_state_unchanged() {
        let mut store = memory();
        store
            .connection
            .execute(
                "UPDATE usage_state SET last_sequence = ?1, acknowledged_through = ?1",
                [i64::MAX],
            )
            .unwrap();
        let before = snapshot(&store);
        assert!(matches!(
            store.commit_usage(i64::MAX as u64 + 1, 1, b"x"),
            Err(Error::Overflow)
        ));
        assert_eq!(snapshot(&store), before);
    }

    #[test]
    fn acknowledgement_is_bounded_idempotent_and_preserves_counters() {
        let mut store = memory();
        store.commit_usage(1, 10, b"one").unwrap();
        store.commit_usage(2, 20, b"two").unwrap();
        store.acknowledge_through(1).unwrap();
        let before = snapshot(&store);
        store.acknowledge_through(1).unwrap();
        for sequence in [0, 3, u64::MAX] {
            assert!(matches!(
                store.acknowledge_through(sequence),
                Err(Error::InvalidAcknowledgement)
            ));
            assert_eq!(snapshot(&store), before);
        }
        assert_eq!(store.status().unwrap().total_ms, 30);
        assert_eq!(store.pending().unwrap()[0].sequence, 2);
        store.commit_usage(3, 40, b"next").unwrap();
        store.acknowledge_through(3).unwrap();
        assert_eq!(
            store.status().unwrap(),
            Status {
                total_ms: 70,
                last_sequence: 3,
                acknowledged_through: 3,
                pending_count: 0
            }
        );
    }

    #[test]
    fn desktop_counter_and_action_numbers_survive_restart_without_reuse() {
        let path = temporary_path("desktop-counter");
        {
            let mut store = Store::new(
                Connection::open(&path).unwrap(),
                Limits {
                    max_pending: 4,
                    max_payload_bytes: 16,
                },
            )
            .unwrap();
            assert_eq!(store.reserve_inventory_counter().unwrap(), 0);
            assert_eq!(
                store
                    .queue_desktop_action(ENROLLMENT_BINDING, b"one")
                    .unwrap(),
                0
            );
        }
        {
            let mut store = Store::new(
                Connection::open(&path).unwrap(),
                Limits {
                    max_pending: 4,
                    max_payload_bytes: 16,
                },
            )
            .unwrap();
            // Counter zero remains burned even though encryption could have
            // crashed before an outbox action was committed.
            assert_eq!(store.reserve_inventory_counter().unwrap(), 1);
            assert_eq!(
                store
                    .queue_desktop_action(ENROLLMENT_BINDING, b"two")
                    .unwrap(),
                1
            );
            assert_eq!(
                store
                    .pending_desktop_actions(ENROLLMENT_BINDING)
                    .unwrap()
                    .iter()
                    .map(|item| item.action_number)
                    .collect::<Vec<_>>(),
                vec![0, 1]
            );
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn reopen_preserves_usage_sequences_and_exact_payloads() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "timelimit-store-{}-{}.sqlite",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        // Reserve a fresh file without overwriting any previous test's database.
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        let expected;
        {
            let mut store = Store::new(
                Connection::open(&path).unwrap(),
                Limits {
                    max_pending: 8,
                    max_payload_bytes: 1024,
                },
            )
            .unwrap();
            store.commit_usage(1, 10, b"\0\xff").unwrap();
            store.commit_usage(2, 20, b"two").unwrap();
            let mut copy = store.pending().unwrap();
            copy[0].payload.clear();
            assert!(store
                .connection
                .execute(
                    "UPDATE outbox SET payload = ?1 WHERE sequence = 1",
                    [b"edit".as_slice()]
                )
                .is_err());
            expected = snapshot(&store);
        }
        {
            let mut store = Store::new(
                Connection::open(&path).unwrap(),
                Limits {
                    max_pending: 8,
                    max_payload_bytes: 1024,
                },
            )
            .unwrap();
            assert_eq!(snapshot(&store), expected);
            assert_eq!(
                store.pending().unwrap(),
                vec![
                    Pending {
                        sequence: 1,
                        payload: b"\0\xff".to_vec()
                    },
                    Pending {
                        sequence: 2,
                        payload: b"two".to_vec()
                    }
                ]
            );
            assert!(matches!(
                store.commit_usage(2, 20, b"two"),
                Err(Error::InvalidSequence)
            ));
            store.acknowledge_through(1).unwrap();
            store.commit_usage(3, 30, b"next").unwrap();
        }
        {
            let store = Store::new(Connection::open(&path).unwrap(), LIMITS).unwrap();
            assert_eq!(
                store.status().unwrap(),
                Status {
                    total_ms: 60,
                    last_sequence: 3,
                    acknowledged_through: 1,
                    pending_count: 2
                }
            );
            assert_eq!(
                store
                    .pending()
                    .unwrap()
                    .iter()
                    .map(|item| item.sequence)
                    .collect::<Vec<_>>(),
                vec![2, 3]
            );
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn initializes_schema_and_rejects_unknown_versions_or_invalid_limits() {
        let store = memory();
        assert_eq!(
            store
                .connection
                .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
                .unwrap(),
            15
        );
        assert_eq!(store.status().unwrap().total_ms, 0);
        let connection = Connection::open_in_memory().unwrap();
        connection.pragma_update(None, "user_version", 16).unwrap();
        assert!(matches!(
            Store::new(connection, LIMITS),
            Err(Error::UnsupportedSchema(16))
        ));
        for limits in [
            Limits {
                max_pending: 0,
                ..LIMITS
            },
            Limits {
                max_payload_bytes: 0,
                ..LIMITS
            },
        ] {
            assert!(matches!(
                Store::new(Connection::open_in_memory().unwrap(), limits),
                Err(Error::InvalidLimits)
            ));
        }
    }

    #[test]
    fn session_effect_and_outbox_commit_together_and_survive_reopen() {
        let limits = Limits {
            max_payload_bytes: 4096,
            ..LIMITS
        };
        let path = std::env::temp_dir().join(format!(
            "timelimit-session-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let payload = br#"{"type":"ADD_USED_TIME_V2","d":20000,"t":50000,"i":[{"categoryId":"ABC123","tta":1000,"etts":0,"sdl":[[0,1439,60000,30000]]}]}"#;
        {
            let mut store = Store::new(Connection::open(&path).unwrap(), limits).unwrap();
            let number = store
                .commit_supplied_session_usage_delta(
                    ENROLLMENT_BINDING,
                    "ABC123",
                    20000,
                    "session-1",
                    1000,
                    0,
                    payload,
                )
                .unwrap();
            assert_eq!(
                store.local_session_effects(ENROLLMENT_BINDING).unwrap()[0].action_number,
                number
            );
            assert!(matches!(
                store.commit_supplied_session_usage_delta(
                    ENROLLMENT_BINDING,
                    "ABC123",
                    20000,
                    "session-1",
                    1000,
                    0,
                    payload
                ),
                Err(Error::DuplicateInterval)
            ));
            assert!(store
                .commit_supplied_session_usage_delta(
                    ENROLLMENT_BINDING,
                    "ABC123",
                    20000,
                    "session-2",
                    999,
                    0,
                    payload
                )
                .is_err());
            assert_eq!(
                store
                    .pending_desktop_actions(ENROLLMENT_BINDING)
                    .unwrap()
                    .len(),
                1
            );
        }
        {
            let mut store = Store::new(Connection::open(&path).unwrap(), limits).unwrap();
            assert_eq!(
                store.local_session_effects(ENROLLMENT_BINDING).unwrap()[0].payload,
                payload
            );
            assert_eq!(
                store.pending_desktop_actions(ENROLLMENT_BINDING).unwrap()[0].payload,
                payload
            );
            let batch = store
                .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
                .unwrap();
            store
                .acknowledge_desktop_batch(ENROLLMENT_BINDING, &batch)
                .unwrap();
            assert!(store
                .pending_desktop_actions(ENROLLMENT_BINDING)
                .unwrap()
                .is_empty());
            assert_eq!(
                store
                    .local_session_effects(ENROLLMENT_BINDING)
                    .unwrap()
                    .len(),
                1
            );
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn session_replay_follows_wire_order_and_ambiguous_pull_retains_effects() {
        let mut store = usage_store();
        store.save_policy_snapshot(&ready_snapshot(100)).unwrap();
        let payload = br#"{"type":"ADD_USED_TIME_V2","d":20,"t":50000,"i":[{"categoryId":"ABC123","tta":1000,"etts":0,"sdl":[[0,100,80000,20000],[0,1439,60000,30000]]}]}"#;
        store
            .commit_supplied_session_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                20,
                "ordered",
                1000,
                0,
                payload,
            )
            .unwrap();
        let projection = store
            .projected_session_history(ENROLLMENT_BINDING, "ABC123")
            .unwrap()
            .unwrap();
        assert_eq!(
            projection
                .iter()
                .map(|item| item.last_session_duration_ms)
                .collect::<Vec<_>>(),
            vec![1000, 2000]
        );
        let batch = store
            .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
            .unwrap();
        store
            .acknowledge_desktop_batch(ENROLLMENT_BINDING, &batch)
            .unwrap();
        // Even a daily aggregate that includes the delta does not prove which
        // action or device contributed the observed session history.
        store
            .save_policy_snapshot_after_receipt(&ready_snapshot(1100), 0)
            .unwrap();
        assert_eq!(
            store
                .local_session_effects(ENROLLMENT_BINDING)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store.reconciliation_through(ENROLLMENT_BINDING).unwrap(),
            Some(0)
        );
        let mut ambiguous = ready_snapshot(1100);
        ambiguous.health = PolicyHealth::UnsupportedPolicy;
        ambiguous.policy.categories[0].session_durations = projection;
        assert!(store
            .save_policy_snapshot_after_receipt(&ambiguous, 0)
            .is_err());
        assert_eq!(
            store
                .local_session_effects(ENROLLMENT_BINDING)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn schema_six_migrates_to_current_with_empty_usage_overlay() {
        let path = temporary_path("schema-6-to-7");
        {
            let store = Store::new(Connection::open(&path).unwrap(), LIMITS).unwrap();
            store
                .connection
                .execute_batch(
                    "DROP TABLE local_usage_intervals;
                 DROP TABLE local_usage_overlay;
                 PRAGMA user_version = 6;",
                )
                .unwrap();
        }
        {
            let store = Store::new(Connection::open(&path).unwrap(), LIMITS).unwrap();
            assert_eq!(
                store
                    .connection
                    .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
                    .unwrap(),
                15
            );
            assert_eq!(
                store
                    .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20)
                    .unwrap(),
                UsageOverlay::default()
            );
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn inflight_batch_boundaries_ack_validation_and_migration_preserve_data() {
        let path = temporary_path("schema-7-to-8-inflight");
        {
            let mut store = Store::new(
                Connection::open(&path).unwrap(),
                Limits {
                    max_pending: 128,
                    max_payload_bytes: 800 * 1024,
                },
            )
            .unwrap();
            for count in [1usize, 49, 50, 51] {
                for _ in 0..count {
                    store
                        .queue_desktop_action(ENROLLMENT_BINDING, b"x")
                        .unwrap();
                }
                let batch = store
                    .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
                    .unwrap();
                assert_eq!(batch.len(), count.min(50));
                // Simulate a schema-7 installation: rows and overlays already
                // exist, but no in-flight batch table has been introduced.
                store
                    .connection
                    .execute("DELETE FROM desktop_inflight_batch", [])
                    .unwrap();
                store
                    .acknowledge_desktop_through(
                        ENROLLMENT_BINDING,
                        batch.last().unwrap().action_number,
                    )
                    .unwrap();
            }
            let remaining = store.pending_desktop_actions(ENROLLMENT_BINDING).unwrap();
            if let Some(last) = remaining.last() {
                store
                    .acknowledge_desktop_through(ENROLLMENT_BINDING, last.action_number)
                    .unwrap();
            }
            store
                .queue_desktop_action(ENROLLMENT_BINDING, b"keep")
                .unwrap();
            store
                .connection
                .execute(
                    "INSERT INTO local_usage_overlay VALUES (?1, 'ABC123', 20, 50, 4)",
                    [ENROLLMENT_BINDING],
                )
                .unwrap();
            store
                .connection
                .execute(
                    "INSERT INTO local_usage_intervals VALUES (?1, 'ABC123', 20, 'interval')",
                    [ENROLLMENT_BINDING],
                )
                .unwrap();
            store
                .connection
                .execute_batch("DROP TABLE desktop_inflight_batch; PRAGMA user_version = 7;")
                .unwrap();
        }
        {
            let mut store = Store::new(Connection::open(&path).unwrap(), LIMITS).unwrap();
            let rows = store.pending_desktop_actions(ENROLLMENT_BINDING).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].payload, b"keep");
            assert_eq!(
                store
                    .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20)
                    .unwrap(),
                UsageOverlay {
                    used_ms: 50,
                    extra_ms: 4
                }
            );
            let batch = store
                .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
                .unwrap();
            assert!(matches!(
                store.acknowledge_desktop_through(
                    ENROLLMENT_BINDING,
                    batch.last().unwrap().action_number
                ),
                Err(Error::InvalidAcknowledgement)
            ));
            assert_eq!(
                store.pending_desktop_actions(ENROLLMENT_BINDING).unwrap(),
                rows
            );
            assert_eq!(
                store
                    .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
                    .unwrap(),
                batch
            );
            let mut changed = batch.clone();
            changed[0].payload = b"changed".to_vec();
            assert!(matches!(
                store.acknowledge_desktop_batch(ENROLLMENT_BINDING, &changed),
                Err(Error::InvalidAcknowledgement)
            ));
            assert_eq!(
                store.pending_desktop_actions(ENROLLMENT_BINDING).unwrap(),
                rows
            );
            store
                .connection
                .execute_batch(
                    "CREATE TRIGGER fail_inflight_clear BEFORE DELETE ON desktop_inflight_batch
                 BEGIN SELECT RAISE(ABORT, 'test failure'); END;",
                )
                .unwrap();
            assert!(store
                .acknowledge_desktop_batch(ENROLLMENT_BINDING, &batch)
                .is_err());
            assert_eq!(
                store.pending_desktop_actions(ENROLLMENT_BINDING).unwrap(),
                rows
            );
            assert_eq!(
                store
                    .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
                    .unwrap(),
                batch
            );
            store
                .connection
                .execute_batch("DROP TRIGGER fail_inflight_clear;")
                .unwrap();
            store
                .acknowledge_desktop_batch(ENROLLMENT_BINDING, &batch)
                .unwrap();
            assert!(store
                .pending_desktop_actions(ENROLLMENT_BINDING)
                .unwrap()
                .is_empty());
            assert_eq!(
                store.connection.query_row(
                    "SELECT count(*) FROM local_usage_intervals WHERE enrollment_binding = ?1 AND interval_id = 'interval'",
                    [ENROLLMENT_BINDING],
                    |row| row.get::<_, i64>(0),
                ).unwrap(),
                1
            );
            assert_eq!(
                store
                    .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20)
                    .unwrap(),
                UsageOverlay {
                    used_ms: 50,
                    extra_ms: 4
                }
            );
            assert!(matches!(
                store.acknowledge_desktop_batch(ENROLLMENT_BINDING, &batch),
                Err(Error::InvalidAcknowledgement)
            ));
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn malformed_or_stale_inflight_batch_fails_before_use() {
        let mut store = Store::new(
            Connection::open_in_memory().unwrap(),
            Limits {
                max_pending: 8,
                max_payload_bytes: 64,
            },
        )
        .unwrap();
        store
            .queue_desktop_action(ENROLLMENT_BINDING, b"valid")
            .unwrap();
        let batch = store
            .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
            .unwrap();

        let mut malformed = batch.clone();
        malformed[0].payload = vec![0xff];
        store
            .connection
            .execute(
                "UPDATE desktop_inflight_batch SET actions = ?1 WHERE enrollment_binding = ?2",
                params![serde_json::to_vec(&malformed).unwrap(), ENROLLMENT_BINDING],
            )
            .unwrap();
        assert!(matches!(
            store.desktop_inflight_batch(ENROLLMENT_BINDING, 50),
            Err(Error::InvalidAcknowledgement)
        ));

        store
            .connection
            .execute(
                "UPDATE desktop_inflight_batch SET actions = ?1 WHERE enrollment_binding = ?2",
                params![serde_json::to_vec(&batch).unwrap(), ENROLLMENT_BINDING],
            )
            .unwrap();
        store
            .connection
            .execute(
                "DELETE FROM desktop_outbox WHERE enrollment_binding = ?1 AND action_number = ?2",
                params![ENROLLMENT_BINDING, batch[0].action_number as i64],
            )
            .unwrap();
        assert!(matches!(
            store.desktop_inflight_batch(ENROLLMENT_BINDING, 50),
            Err(Error::InvalidAcknowledgement)
        ));
    }

    #[test]
    fn key_request_reply_cursor_and_replay_state_commit_atomically_per_enrollment() {
        let mut store = Store::new(
            Connection::open_in_memory().unwrap(),
            Limits {
                max_pending: 2,
                max_payload_bytes: 64,
            },
        )
        .unwrap();
        let other = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        assert_eq!(store.key_request_cursor(ENROLLMENT_BINDING).unwrap(), 0);
        let action = store
            .commit_key_request_progress(
                ENROLLMENT_BINDING,
                8,
                Some(("PARENT", 17)),
                Some(b"immutable"),
            )
            .unwrap();
        assert_eq!(action, Some(0));
        assert_eq!(store.key_request_cursor(ENROLLMENT_BINDING).unwrap(), 8);
        assert_eq!(store.key_request_cursor(other).unwrap(), 0);
        assert_eq!(
            store
                .key_request_sender_high_water(ENROLLMENT_BINDING, "PARENT")
                .unwrap(),
            Some(17)
        );
        assert_eq!(
            store.pending_desktop_actions(ENROLLMENT_BINDING).unwrap()[0].payload,
            b"immutable"
        );
        assert_eq!(
            store
                .commit_key_request_progress(
                    ENROLLMENT_BINDING,
                    8,
                    Some(("PARENT", 18)),
                    Some(b"different")
                )
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .key_request_sender_high_water(ENROLLMENT_BINDING, "PARENT")
                .unwrap(),
            Some(17)
        );

        store.connection.execute_batch("CREATE TRIGGER reject_reply BEFORE INSERT ON desktop_outbox BEGIN SELECT RAISE(ABORT, 'test'); END;").unwrap();
        assert!(store
            .commit_key_request_progress(other, 2, Some(("PARENT", 1)), Some(b"nope"))
            .is_err());
        assert_eq!(store.key_request_cursor(other).unwrap(), 0);
        assert_eq!(
            store
                .key_request_sender_high_water(other, "PARENT")
                .unwrap(),
            None
        );

        store.connection.execute_batch(
            "DROP TRIGGER reject_reply;
             CREATE TRIGGER reject_cursor BEFORE INSERT ON key_request_state BEGIN SELECT RAISE(ABORT, 'test'); END;",
        ).unwrap();
        assert!(store
            .commit_key_request_progress(other, 3, Some(("PARENT", 2)), Some(b"late failure"))
            .is_err());
        assert_eq!(store.key_request_cursor(other).unwrap(), 0);
        assert_eq!(
            store
                .key_request_sender_high_water(other, "PARENT")
                .unwrap(),
            None
        );
        assert!(store.pending_desktop_actions(other).unwrap().is_empty());

        store
            .connection
            .execute_batch("DROP TRIGGER reject_cursor;")
            .unwrap();
        assert_eq!(
            store
                .queue_desktop_action(other, b"after rollback")
                .unwrap(),
            1
        );
    }

    #[test]
    fn desktop_queue_capacity_and_js_sequence_bounds_are_atomic() {
        let mut store = memory();
        assert_eq!(
            store
                .queue_desktop_action(ENROLLMENT_BINDING, b"one")
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .queue_desktop_action(ENROLLMENT_BINDING, b"two")
                .unwrap(),
            1
        );
        assert!(matches!(
            store.queue_desktop_action(ENROLLMENT_BINDING, b"full"),
            Err(Error::QueueFull)
        ));
        let other = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        assert!(matches!(
            store.queue_desktop_action(other, b"else"),
            Err(Error::QueueFull)
        ));
        store
            .acknowledge_desktop_through(ENROLLMENT_BINDING, 1)
            .unwrap();
        assert_eq!(store.queue_desktop_action(other, b"else").unwrap(), 2);
        assert_eq!(
            store
                .pending_desktop_actions(ENROLLMENT_BINDING)
                .unwrap()
                .len(),
            0
        );
        assert_eq!(store.pending_desktop_actions(other).unwrap().len(), 1);

        store
            .connection
            .execute(
                "UPDATE desktop_state SET next_action_number = ?1 WHERE id = 1",
                [9_007_199_254_740_992_i64],
            )
            .unwrap();
        assert!(matches!(
            store.queue_desktop_action(
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                b"max"
            ),
            Err(Error::InvalidSequence)
        ));
        let next: i64 = store
            .connection
            .query_row(
                "SELECT next_action_number FROM desktop_state WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(next, 9_007_199_254_740_992_i64);
    }

    #[test]
    fn policy_snapshot_survives_restart_with_allowlisted_policy_data() {
        let path = temporary_path("policy-snapshot");
        {
            let mut store = Store::new(Connection::open(&path).unwrap(), LIMITS).unwrap();
            store
                .save_policy_snapshot(&PolicySnapshot {
                    enrollment_binding: "a".repeat(64),
                    full_version: 7,
                    api_level: 9,
                    received_at_unix_seconds: 123,
                    health: PolicyHealth::UnsupportedPolicy,
                    policy: CachedPolicy { categories: vec![] },
                })
                .unwrap();
            assert_eq!(
                store.policy_snapshot().unwrap().unwrap().health,
                PolicyHealth::UnsupportedPolicy
            );
        }
        let store = Store::new(Connection::open(&path).unwrap(), LIMITS).unwrap();
        assert_eq!(
            store.policy_snapshot().unwrap(),
            Some(PolicySnapshot {
                enrollment_binding: "a".repeat(64),
                full_version: 7,
                api_level: 9,
                received_at_unix_seconds: 123,
                health: PolicyHealth::UnsupportedPolicy,
                policy: CachedPolicy { categories: vec![] },
            })
        );
        let columns: Vec<String> = store
            .connection
            .prepare("PRAGMA table_info(policy_snapshot)")
            .unwrap()
            .query_map([], |row| row.get(1))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            columns,
            [
                "id",
                "enrollment_binding",
                "full_version",
                "api_level",
                "received_at_unix_seconds",
                "health",
                "policy"
            ]
        );
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn blocked_minute_ranges_are_validated_and_persisted_across_reopen() {
        let path = temporary_path("blocked-minute-policy");
        let mut policy = ready_snapshot(100);
        policy.policy.categories[0].blocked_minute_ranges = vec![
            CachedMinuteRange {
                start_minute: 0,
                end_minute: 1,
            },
            CachedMinuteRange {
                start_minute: 10_079,
                end_minute: 10_080,
            },
        ];
        {
            let mut store = Store::new(Connection::open(&path).unwrap(), LIMITS).unwrap();
            store.save_policy_snapshot(&policy).unwrap();
            assert_eq!(store.policy_snapshot().unwrap(), Some(policy.clone()));
        }
        let mut store = Store::new(Connection::open(&path).unwrap(), LIMITS).unwrap();
        assert_eq!(store.policy_snapshot().unwrap(), Some(policy));

        let mut malformed = ready_snapshot(100);
        malformed.policy.categories[0].blocked_minute_ranges = vec![CachedMinuteRange {
            start_minute: 10_080,
            end_minute: 10_081,
        }];
        assert!(matches!(
            store.save_policy_snapshot(&malformed),
            Err(Error::InvalidPayload)
        ));
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn receipt_fence_survives_restart_and_only_matching_later_pull_retires_covered_effects() {
        let path = temporary_path("usage-reconcile");
        let limits = Limits {
            max_pending: 8,
            max_payload_bytes: 1024,
        };
        {
            let mut store = Store::new(Connection::open(&path).unwrap(), limits).unwrap();
            store.save_policy_snapshot(&ready_snapshot(100)).unwrap();
            let first = usage_payload("ABC123", 20, 20, 0);
            assert_eq!(
                store
                    .commit_supplied_daily_usage_delta(
                        ENROLLMENT_BINDING,
                        "ABC123",
                        20,
                        "one",
                        20,
                        0,
                        &first,
                    )
                    .unwrap(),
                0
            );
            let batch = store
                .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
                .unwrap();
            store
                .acknowledge_desktop_batch(ENROLLMENT_BINDING, &batch)
                .unwrap();
            assert_eq!(
                store.reconciliation_through(ENROLLMENT_BINDING).unwrap(),
                Some(0)
            );
            assert_eq!(
                store.local_usage_effects(ENROLLMENT_BINDING).unwrap()[0].baseline_ms,
                100
            );
            let second = usage_payload("ABC123", 20, 30, 0);
            store
                .commit_supplied_daily_usage_delta(
                    ENROLLMENT_BINDING,
                    "ABC123",
                    20,
                    "two",
                    30,
                    0,
                    &second,
                )
                .unwrap();
        }
        {
            let mut store = Store::new(Connection::open(&path).unwrap(), limits).unwrap();
            assert_eq!(
                store.reconciliation_through(ENROLLMENT_BINDING).unwrap(),
                Some(0)
            );
            assert_eq!(
                store
                    .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20)
                    .unwrap()
                    .used_ms,
                50
            );
            let unsupported = PolicySnapshot {
                health: PolicyHealth::UnsupportedPolicy,
                policy: CachedPolicy { categories: vec![] },
                ..ready_snapshot(120)
            };
            assert!(store
                .save_policy_snapshot_after_receipt(&unsupported, 0)
                .is_err());
            assert_eq!(
                store.reconciliation_through(ENROLLMENT_BINDING).unwrap(),
                Some(0)
            );
            assert_eq!(
                store
                    .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20)
                    .unwrap()
                    .used_ms,
                50
            );
            store
                .save_policy_snapshot_after_receipt(&ready_snapshot(120), 0)
                .unwrap();
            assert_eq!(
                store
                    .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20)
                    .unwrap()
                    .used_ms,
                30
            );
            assert_eq!(
                store.reconciliation_through(ENROLLMENT_BINDING).unwrap(),
                None
            );
            assert_eq!(
                store.local_usage_effects(ENROLLMENT_BINDING).unwrap()[0].used_ms,
                30
            );
            assert_eq!(
                store.local_usage_effects(ENROLLMENT_BINDING).unwrap()[0].baseline_ms,
                120
            );
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn ambiguous_usage_survives_later_receipt_and_large_server_totals() {
        let mut store = usage_store();
        store.save_policy_snapshot(&ready_snapshot(100)).unwrap();
        store
            .commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                20,
                "conflict",
                20,
                0,
                &usage_payload("ABC123", 20, 20, 0),
            )
            .unwrap();
        let batch = store
            .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
            .unwrap();
        store
            .quarantine_android_conflict(ENROLLMENT_BINDING, &batch)
            .unwrap();
        store
            .commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                20,
                "later",
                30,
                0,
                &usage_payload("ABC123", 20, 30, 0),
            )
            .unwrap();
        let later = store
            .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
            .unwrap();
        store
            .acknowledge_desktop_batch(ENROLLMENT_BINDING, &later)
            .unwrap();
        store
            .save_policy_snapshot_after_receipt(&ready_snapshot(10_000), 1)
            .unwrap();
        let remaining = store.local_usage_effects(ENROLLMENT_BINDING).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].action_number, Some(0));
        assert_eq!(
            store
                .android_conflict_batches(ENROLLMENT_BINDING)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn surviving_effect_rebases_to_snapshot_that_includes_prior_server_usage() {
        let mut store = usage_store();
        store.save_policy_snapshot(&ready_snapshot(100)).unwrap();
        let first = usage_payload("ABC123", 20, 20, 0);
        store
            .commit_supplied_daily_usage_delta(ENROLLMENT_BINDING, "ABC123", 20, "a", 20, 0, &first)
            .unwrap();
        let batch = store
            .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
            .unwrap();
        store
            .acknowledge_desktop_batch(ENROLLMENT_BINDING, &batch)
            .unwrap();
        store
            .save_policy_snapshot_after_receipt(&ready_snapshot(200), 0)
            .unwrap();
        let second = usage_payload("ABC123", 20, 30, 0);
        store
            .commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                20,
                "b",
                30,
                0,
                &second,
            )
            .unwrap();
        let effects = store.local_usage_effects(ENROLLMENT_BINDING).unwrap();
        assert_eq!(effects.len(), 1);
        assert_eq!(effects[0].action_number, Some(1));
        assert_eq!(effects[0].baseline_ms, 200);
        assert_eq!(effects[0].used_ms, 30);
    }

    #[test]
    fn older_receipt_pull_preserves_floor_and_post_fence_usage_is_additive() {
        let mut store = usage_store();
        store.save_policy_snapshot(&ready_snapshot(100)).unwrap();
        store
            .commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                20,
                "acked",
                20,
                0,
                &usage_payload("ABC123", 20, 20, 0),
            )
            .unwrap();
        let batch = store
            .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
            .unwrap();
        store
            .acknowledge_desktop_batch(ENROLLMENT_BINDING, &batch)
            .unwrap();
        let action_frontier = store.desktop_action_frontier().unwrap();
        store
            .commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                20,
                "newer",
                30,
                0,
                &usage_payload("ABC123", 20, 30, 0),
            )
            .unwrap();

        // This pull is below the old expected floor and cannot retire A.
        store
            .save_policy_snapshot_after_pull(&ready_snapshot(110), Some(0), Some(action_frontier))
            .unwrap();
        let retained = store.local_usage_effects(ENROLLMENT_BINDING).unwrap();
        assert_eq!(retained.len(), 2);
        assert_eq!(retained[0].baseline_ms, 100);
        assert_eq!(retained[0].used_ms, 20);
        assert_eq!(retained[1].baseline_ms, 120);
        assert_eq!(retained[1].used_ms, 30);

        // B is beyond the pinned fence, so its delta remains additive above
        // the authoritative server floor fetched by this pull.
        store
            .save_policy_snapshot_after_pull(&ready_snapshot(150), Some(0), Some(action_frontier))
            .unwrap();
        let retained = store.local_usage_effects(ENROLLMENT_BINDING).unwrap();
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].action_number, Some(1));
        assert_eq!(retained[0].baseline_ms, 150);
        assert_eq!(retained[0].used_ms, 30);
    }

    #[test]
    fn post_fence_usage_adds_above_snapshot_then_converges_after_its_receipt() {
        let mut store = usage_store();
        store.save_policy_snapshot(&ready_snapshot(100)).unwrap();
        store
            .commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                20,
                "acked",
                20,
                0,
                &usage_payload("ABC123", 20, 20, 0),
            )
            .unwrap();
        let batch = store
            .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
            .unwrap();
        store
            .acknowledge_desktop_batch(ENROLLMENT_BINDING, &batch)
            .unwrap();
        let pinned_fence = store.reconciliation_through(ENROLLMENT_BINDING).unwrap();
        assert_eq!(pinned_fence, Some(0));
        let action_frontier = store.desktop_action_frontier().unwrap();
        assert_eq!(action_frontier, 1);

        // A is covered by the captured fence. B is appended before the pull
        // snapshot is installed, so it must add above the authoritative 200.
        store
            .commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                20,
                "post-fence",
                30,
                0,
                &usage_payload("ABC123", 20, 30, 0),
            )
            .unwrap();
        store
            .save_policy_snapshot_after_pull(
                &ready_snapshot(200),
                pinned_fence,
                Some(action_frontier),
            )
            .unwrap();
        let effects = store.local_usage_effects(ENROLLMENT_BINDING).unwrap();
        assert_eq!(effects.len(), 1);
        assert_eq!(effects[0].action_number, Some(1));
        assert_eq!(effects[0].baseline_ms, 200);
        assert_eq!(effects[0].used_ms, 30);

        let batch = store
            .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
            .unwrap();
        store
            .acknowledge_desktop_batch(ENROLLMENT_BINDING, &batch)
            .unwrap();
        store
            .save_policy_snapshot_after_receipt(&ready_snapshot(230), 1)
            .unwrap();
        assert!(store
            .local_usage_effects(ENROLLMENT_BINDING)
            .unwrap()
            .is_empty());
        assert_eq!(
            store
                .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20)
                .unwrap()
                .used_ms,
            0
        );
    }

    #[test]
    fn post_pull_action_frontier_handles_snapshot_with_no_receipt_fence() {
        let mut store = usage_store();
        store.save_policy_snapshot(&ready_snapshot(100)).unwrap();
        let captured_frontier = store.desktop_action_frontier().unwrap();
        assert_eq!(captured_frontier, 0);

        // Pull has fetched 200, but B commits before the response is installed.
        store
            .commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                20,
                "between-pull-and-install",
                30,
                0,
                &usage_payload("ABC123", 20, 30, 0),
            )
            .unwrap();
        store
            .save_policy_snapshot_after_pull(&ready_snapshot(200), None, Some(captured_frontier))
            .unwrap();
        let effect = store
            .local_usage_effects(ENROLLMENT_BINDING)
            .unwrap()
            .remove(0);
        assert_eq!(effect.action_number, Some(0));
        assert_eq!(effect.baseline_ms, 200);
        assert_eq!(effect.used_ms, 30);
    }

    #[test]
    fn extra_time_effect_requires_exact_receipt_and_full_pull_grant_evidence() {
        let mut store = usage_store();
        store.save_policy_snapshot(&ready_snapshot(100)).unwrap();
        let payload = usage_payload("ABC123", 20, 20, 5);
        store
            .commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                20,
                "extra",
                20,
                5,
                &payload,
            )
            .unwrap();
        let batch = store
            .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
            .unwrap();
        store
            .acknowledge_desktop_batch(ENROLLMENT_BINDING, &batch)
            .unwrap();

        store
            .save_policy_snapshot_after_receipt(&ready_snapshot(125), 0)
            .unwrap();
        assert_eq!(
            store.reconciliation_through(ENROLLMENT_BINDING).unwrap(),
            Some(0)
        );
        let effect = store
            .local_usage_effects(ENROLLMENT_BINDING)
            .unwrap()
            .remove(0);
        assert_eq!(effect.extra_ms, 5);
        assert_eq!(effect.baseline_ms, 100);
        assert_eq!(
            store
                .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20)
                .unwrap()
                .extra_ms,
            5
        );
        store
            .save_policy_snapshot_after_receipt(&ready_snapshot_with_grant(125, 995, -1), 0)
            .unwrap();
        assert_eq!(
            store.local_usage_effects(ENROLLMENT_BINDING).unwrap().len(),
            1
        );
        store
            .save_policy_snapshot_after_receipt(&ready_snapshot_with_grant(120, 995, -1), 0)
            .unwrap();
        assert!(store
            .local_usage_effects(ENROLLMENT_BINDING)
            .unwrap()
            .is_empty());
        assert_eq!(
            store
                .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20)
                .unwrap()
                .extra_ms,
            0
        );
    }

    #[test]
    fn queued_extra_consumption_cannot_exceed_scoped_grant_or_reuse_it_after_restart() {
        let path = temporary_path("extra-grant-cap");
        let payload = usage_payload("ABC123", 20, 10, 4);
        {
            let mut store = Store::new(
                Connection::open(&path).unwrap(),
                Limits {
                    max_pending: 8,
                    max_payload_bytes: 1024,
                },
            )
            .unwrap();
            store
                .save_policy_snapshot(&ready_snapshot_with_grant(100, 4, 20))
                .unwrap();
            store
                .commit_supplied_daily_usage_delta(
                    ENROLLMENT_BINDING,
                    "ABC123",
                    20,
                    "bounded-extra",
                    10,
                    4,
                    &payload,
                )
                .unwrap();
            let effect = store.local_usage_effects(ENROLLMENT_BINDING).unwrap()[0].clone();
            assert_eq!(effect.extra_baseline_ms, 4);
            assert_eq!(effect.extra_baseline_day, 20);
            assert_eq!(effect.extra_ms, 4);
        }
        {
            let mut store = Store::new(
                Connection::open(&path).unwrap(),
                Limits {
                    max_pending: 8,
                    max_payload_bytes: 1024,
                },
            )
            .unwrap();
            assert!(matches!(
                store.commit_supplied_daily_usage_delta(
                    ENROLLMENT_BINDING,
                    "ABC123",
                    20,
                    "reused-extra",
                    10,
                    1,
                    &usage_payload("ABC123", 20, 10, 1),
                ),
                Err(Error::InvalidPayload)
            ));
            assert_eq!(
                store.local_usage_effects(ENROLLMENT_BINDING).unwrap()[0].extra_ms,
                4
            );
            assert!(matches!(
                store.commit_supplied_daily_usage_delta(
                    ENROLLMENT_BINDING,
                    "ABC123",
                    21,
                    "wrong-day",
                    10,
                    1,
                    &usage_payload("ABC123", 21, 10, 1),
                ),
                Err(Error::InvalidPayload)
            ));
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn unscoped_grant_is_shared_across_epoch_days_and_reconciles_as_one_balance() {
        let mut store = usage_store();
        store
            .save_policy_snapshot(&ready_snapshot_with_grant(100, 4, -1))
            .unwrap();
        store
            .commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                20,
                "day-20",
                10,
                3,
                &usage_payload("ABC123", 20, 10, 3),
            )
            .unwrap();
        assert!(matches!(
            store.commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                21,
                "over-cap-day-21",
                20,
                2,
                &usage_payload("ABC123", 21, 20, 2),
            ),
            Err(Error::InvalidPayload)
        ));
        store
            .commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                21,
                "day-21",
                20,
                1,
                &usage_payload("ABC123", 21, 20, 1),
            )
            .unwrap();
        let effects = store.local_usage_effects(ENROLLMENT_BINDING).unwrap();
        assert_eq!(effects[0].extra_baseline_ms, 4);
        assert_eq!(effects[1].extra_baseline_ms, 1);

        let batch = store
            .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
            .unwrap();
        store
            .acknowledge_desktop_batch(ENROLLMENT_BINDING, &batch)
            .unwrap();
        let mut pull = ready_snapshot_with_grant(110, 0, -1);
        pull.policy.categories[0].usage.push(CachedUsage {
            day: 21,
            used_ms: 20,
            start_minute: 0,
            end_minute: 1439,
        });
        store.save_policy_snapshot_after_receipt(&pull, 1).unwrap();
        assert!(store
            .local_usage_effects(ENROLLMENT_BINDING)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn schema_eight_overlay_backfill_survives_unrelated_receipt_and_keeps_tombstone_row() {
        let path = temporary_path("legacy-overlay-backfill");
        let limits = Limits {
            max_pending: 8,
            max_payload_bytes: 1024,
        };
        {
            let mut store = Store::new(Connection::open(&path).unwrap(), limits).unwrap();
            store.save_policy_snapshot(&ready_snapshot(100)).unwrap();
            let payload = usage_payload("ABC123", 20, 20, 0);
            store
                .commit_supplied_daily_usage_delta(
                    ENROLLMENT_BINDING,
                    "ABC123",
                    20,
                    "legacy",
                    20,
                    0,
                    &payload,
                )
                .unwrap();
            store
                .connection
                .execute_batch(
                    "DROP TABLE local_usage_effects;
                 DROP TABLE desktop_reconciliation;
                 PRAGMA user_version=8;",
                )
                .unwrap();
        }
        {
            let mut store = Store::new(Connection::open(&path).unwrap(), limits).unwrap();
            let effects = store.local_usage_effects(ENROLLMENT_BINDING).unwrap();
            assert_eq!(effects.len(), 1);
            assert_eq!(effects[0].action_number, None);
            assert_eq!(effects[0].baseline_ms, 100);
            let batch = store
                .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
                .unwrap();
            store
                .acknowledge_desktop_batch(ENROLLMENT_BINDING, &batch)
                .unwrap();
            store
                .save_policy_snapshot_after_receipt(&ready_snapshot(120), 0)
                .unwrap();
            let effects = store.local_usage_effects(ENROLLMENT_BINDING).unwrap();
            assert_eq!(effects.len(), 1);
            assert_eq!(effects[0].action_number, None);
            assert_eq!(effects[0].used_ms, 20);
            assert_eq!(effects[0].baseline_ms, 100);
            assert_eq!(
                store.reconciliation_through(ENROLLMENT_BINDING).unwrap(),
                Some(0)
            );
            assert_eq!(
                store
                    .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20)
                    .unwrap()
                    .used_ms,
                20
            );
            assert!(matches!(
                store.commit_supplied_daily_usage_delta(
                    ENROLLMENT_BINDING,
                    "ABC123",
                    20,
                    "legacy",
                    20,
                    0,
                    &usage_payload("ABC123", 20, 20, 0),
                ),
                Err(Error::DuplicateInterval)
            ));
            let foreign_key_violations: i64 = store
                .connection
                .query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(foreign_key_violations, 0);
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn supplied_usage_is_atomic_persistent_and_coexists_with_inventory_actions() {
        let path = temporary_path("usage-overlay");
        let payload = usage_payload("ABC123", 20_000, 50, 5);
        {
            let mut store = Store::new(
                Connection::open(&path).unwrap(),
                Limits {
                    max_pending: 2,
                    max_payload_bytes: 1024,
                },
            )
            .unwrap();
            store.save_policy_snapshot(&ready_snapshot(0)).unwrap();
            assert_eq!(
                store
                    .queue_desktop_action(ENROLLMENT_BINDING, b"inventory")
                    .unwrap(),
                0
            );
            assert_eq!(
                store
                    .commit_supplied_daily_usage_delta(
                        ENROLLMENT_BINDING,
                        "ABC123",
                        20_000,
                        "interval-1",
                        50,
                        5,
                        &payload,
                    )
                    .unwrap(),
                1
            );
            assert_eq!(
                store
                    .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20_000)
                    .unwrap(),
                UsageOverlay {
                    used_ms: 50,
                    extra_ms: 5
                }
            );
        }
        let store = Store::new(
            Connection::open(&path).unwrap(),
            Limits {
                max_pending: 2,
                max_payload_bytes: 1024,
            },
        )
        .unwrap();
        assert_eq!(
            store
                .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20_000)
                .unwrap(),
            UsageOverlay {
                used_ms: 50,
                extra_ms: 5
            }
        );
        let pending = store.pending_desktop_actions(ENROLLMENT_BINDING).unwrap();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[1].action_number, 1);
        assert_eq!(pending[1].payload, payload);
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn encrypted_inventory_retries_exact_bytes_and_deduplicates_across_restart() {
        let path = temporary_path("encrypted-inventory");
        let limits = Limits {
            max_pending: 2,
            max_payload_bytes: 1024,
        };
        let a = br#"{ "type":"UPDATE_INSTALLED_APPS", "b":"YWJj","d":"YWJj", "w":false }"#;
        let b = br#"{"type":"UPDATE_INSTALLED_APPS","b":"ZGVm","d":"ZGVm","w":false}"#;
        let first;
        {
            let mut store = Store::new(Connection::open(&path).unwrap(), limits).unwrap();
            assert_eq!(
                store
                    .queue_encrypted_inventory_snapshot(ENROLLMENT_BINDING, a, &"a".repeat(64))
                    .unwrap(),
                Some(0)
            );
            first = store
                .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
                .unwrap();
            assert_eq!(first[0].payload, a);
            assert_eq!(
                store
                    .queue_encrypted_inventory_snapshot(ENROLLMENT_BINDING, b, &"b".repeat(64))
                    .unwrap(),
                Some(1)
            );
            assert!(matches!(
                store.queue_encrypted_inventory_snapshot(ENROLLMENT_BINDING, a, &"c".repeat(64)),
                Err(Error::QueueFull)
            ));
        }
        {
            let mut store = Store::new(Connection::open(&path).unwrap(), limits).unwrap();
            assert_eq!(
                store
                    .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
                    .unwrap(),
                first
            );
            assert_eq!(
                store
                    .queue_encrypted_inventory_snapshot(ENROLLMENT_BINDING, a, &"b".repeat(64))
                    .unwrap(),
                None
            );
            store
                .acknowledge_desktop_batch(ENROLLMENT_BINDING, &first)
                .unwrap();
            let second = store
                .desktop_inflight_batch(ENROLLMENT_BINDING, 50)
                .unwrap();
            assert_eq!(second[0].payload, b);
            store
                .acknowledge_desktop_batch(ENROLLMENT_BINDING, &second)
                .unwrap();
            assert_eq!(
                store
                    .queue_encrypted_inventory_snapshot(ENROLLMENT_BINDING, a, &"c".repeat(64))
                    .unwrap(),
                Some(2)
            );
            assert!(matches!(
                store.queue_encrypted_inventory_snapshot(
                    ENROLLMENT_BINDING,
                    br#"{"type":"UPDATE_INSTALLED_APPS","d":"YWJj","w":true}"#,
                    &"d".repeat(64)
                ),
                Err(Error::InvalidPayload)
            ));
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn complete_inventory_digest_deduplicates_and_new_state_waits_for_pending_receipt() {
        let mut store = Store::new(
            Connection::open_in_memory().unwrap(),
            Limits {
                max_pending: 8,
                max_payload_bytes: 1024,
            },
        )
        .unwrap();
        let digest_a = "a".repeat(64);
        let digest_b = "b".repeat(64);
        assert!(store
            .queue_desktop_inventory_snapshot(
                ENROLLMENT_BINDING,
                b"capability",
                b"snapshot-a",
                &digest_a,
            )
            .unwrap());
        let first = store.pending_desktop_actions(ENROLLMENT_BINDING).unwrap();
        assert_eq!(first.len(), 2);
        assert!(!store
            .queue_desktop_inventory_snapshot(
                ENROLLMENT_BINDING,
                b"capability",
                b"snapshot-a-different-ciphertext",
                &digest_a,
            )
            .unwrap());
        assert_eq!(
            store.pending_desktop_actions(ENROLLMENT_BINDING).unwrap(),
            first
        );
        assert!(matches!(
            store.queue_desktop_inventory_snapshot(
                ENROLLMENT_BINDING,
                b"capability",
                b"snapshot-b",
                &digest_b,
            ),
            Err(Error::InvalidPayload)
        ));
        store
            .acknowledge_desktop_through(ENROLLMENT_BINDING, first[1].action_number)
            .unwrap();
        assert!(store
            .queue_desktop_inventory_snapshot(
                ENROLLMENT_BINDING,
                b"capability",
                b"snapshot-b",
                &digest_b,
            )
            .unwrap());
        assert_eq!(
            store.pending_desktop_actions(ENROLLMENT_BINDING).unwrap()[1].payload,
            b"snapshot-b"
        );
    }

    #[test]
    fn global_pending_limit_survives_reopen_and_queue_full_rolls_back_every_lane() {
        let path = temporary_path("global-desktop-queue");
        let other = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let limits = Limits {
            max_pending: 2,
            max_payload_bytes: 1024,
        };
        {
            let mut store = Store::new(Connection::open(&path).unwrap(), limits).unwrap();
            assert_eq!(
                store
                    .queue_desktop_action(ENROLLMENT_BINDING, b"one")
                    .unwrap(),
                0
            );
            assert_eq!(store.queue_desktop_action(other, b"two").unwrap(), 1);
        }
        {
            let mut store = Store::new(Connection::open(&path).unwrap(), limits).unwrap();
            let first_before = store.pending_desktop_actions(ENROLLMENT_BINDING).unwrap();
            let other_before = store.pending_desktop_actions(other).unwrap();
            assert_eq!(first_before.len(), 1);
            assert_eq!(other_before.len(), 1);
            assert!(matches!(
                store.queue_desktop_action(other, b"full"),
                Err(Error::QueueFull)
            ));
            assert!(matches!(
                store.commit_key_request_progress(ENROLLMENT_BINDING, 1, None, Some(b"reply")),
                Err(Error::QueueFull)
            ));
            let payload = usage_payload("ABC123", 20, 5, 1);
            assert!(matches!(
                store.commit_supplied_daily_usage_delta(
                    ENROLLMENT_BINDING,
                    "ABC123",
                    20,
                    "interval",
                    5,
                    1,
                    &payload
                ),
                Err(Error::QueueFull)
            ));
            assert_eq!(
                store
                    .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20)
                    .unwrap(),
                UsageOverlay::default()
            );
            assert_eq!(store.key_request_cursor(ENROLLMENT_BINDING).unwrap(), 0);
            assert_eq!(
                store.pending_desktop_actions(ENROLLMENT_BINDING).unwrap(),
                first_before
            );
            assert_eq!(store.pending_desktop_actions(other).unwrap(), other_before);
            let next: i64 = store
                .connection
                .query_row(
                    "SELECT next_action_number FROM desktop_state WHERE id = 1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(next, 2);

            store
                .acknowledge_desktop_through(ENROLLMENT_BINDING, 0)
                .unwrap();
            store.save_policy_snapshot(&ready_snapshot(0)).unwrap();
            assert_eq!(
                store
                    .commit_supplied_daily_usage_delta(
                        ENROLLMENT_BINDING,
                        "ABC123",
                        20,
                        "interval",
                        5,
                        1,
                        &payload
                    )
                    .unwrap(),
                2
            );
            assert_eq!(
                store
                    .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20)
                    .unwrap(),
                UsageOverlay {
                    used_ms: 5,
                    extra_ms: 1
                }
            );
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn duplicate_or_invalid_supplied_usage_leaves_everything_unchanged() {
        let mut store = usage_store();
        store.save_policy_snapshot(&ready_snapshot(0)).unwrap();
        let payload = usage_payload("ABC123", 20, 40, 2);
        store
            .commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                20,
                "interval",
                40,
                2,
                &payload,
            )
            .unwrap();
        let before_overlay = store
            .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20)
            .unwrap();
        let before_pending = store.pending_desktop_actions(ENROLLMENT_BINDING).unwrap();
        assert!(matches!(
            store.commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                20,
                "interval",
                40,
                2,
                &payload
            ),
            Err(Error::DuplicateInterval)
        ));
        assert_eq!(
            store
                .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20)
                .unwrap(),
            before_overlay
        );
        assert_eq!(
            store.pending_desktop_actions(ENROLLMENT_BINDING).unwrap(),
            before_pending
        );
        for (category, day, interval, used, extra, bytes) in [
            ("ABC123", 20, "bad", 40, 2, b"{}".as_slice()),
            (
                "ABC123",
                MAX_ANDROID_INT + 1,
                "bad",
                40,
                2,
                payload.as_slice(),
            ),
            ("ABC123", 20, "bad", 0, 0, payload.as_slice()),
            ("bad", 20, "bad", 40, 2, payload.as_slice()),
        ] {
            assert!(store
                .commit_supplied_daily_usage_delta(
                    ENROLLMENT_BINDING,
                    category,
                    day,
                    interval,
                    used,
                    extra,
                    bytes
                )
                .is_err());
            assert_eq!(
                store
                    .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20)
                    .unwrap(),
                before_overlay
            );
            assert_eq!(
                store.pending_desktop_actions(ENROLLMENT_BINDING).unwrap(),
                before_pending
            );
        }
    }

    #[test]
    fn interval_identity_survives_acknowledgement_and_reopen() {
        let path = temporary_path("usage-interval-retention");
        let payload = usage_payload("ABC123", 20, 40, 2);
        {
            let mut store = Store::new(
                Connection::open(&path).unwrap(),
                Limits {
                    max_pending: 8,
                    max_payload_bytes: 1024,
                },
            )
            .unwrap();
            store.save_policy_snapshot(&ready_snapshot(0)).unwrap();
            store
                .commit_supplied_daily_usage_delta(
                    ENROLLMENT_BINDING,
                    "ABC123",
                    20,
                    "durable-interval",
                    40,
                    2,
                    &payload,
                )
                .unwrap();
            store
                .acknowledge_desktop_through(ENROLLMENT_BINDING, 0)
                .unwrap();
            assert!(store
                .pending_desktop_actions(ENROLLMENT_BINDING)
                .unwrap()
                .is_empty());
        }
        {
            let mut reopened = Store::new(
                Connection::open(&path).unwrap(),
                Limits {
                    max_pending: 8,
                    max_payload_bytes: 1024,
                },
            )
            .unwrap();
            assert!(matches!(
                reopened.commit_supplied_daily_usage_delta(
                    ENROLLMENT_BINDING,
                    "ABC123",
                    20,
                    "durable-interval",
                    40,
                    2,
                    &payload
                ),
                Err(Error::DuplicateInterval)
            ));
            assert_eq!(
                reopened
                    .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20)
                    .unwrap(),
                UsageOverlay {
                    used_ms: 40,
                    extra_ms: 2
                }
            );
            assert!(reopened
                .pending_desktop_actions(ENROLLMENT_BINDING)
                .unwrap()
                .is_empty());
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn supplied_usage_transaction_failure_rolls_back_overlay_identity_and_action_number() {
        let mut store = usage_store();
        store.save_policy_snapshot(&ready_snapshot(0)).unwrap();
        store.connection.execute_batch("CREATE TRIGGER fail_usage_action BEFORE INSERT ON desktop_outbox WHEN NEW.payload != X'7B7D' BEGIN SELECT RAISE(ABORT, 'injected failure'); END;").unwrap();
        let payload = usage_payload("ABC123", 20, 40, 2);
        assert!(matches!(
            store.commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                20,
                "interval",
                40,
                2,
                &payload
            ),
            Err(Error::Database(_))
        ));
        assert_eq!(
            store
                .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20)
                .unwrap(),
            UsageOverlay::default()
        );
        assert!(store
            .pending_desktop_actions(ENROLLMENT_BINDING)
            .unwrap()
            .is_empty());
        store
            .connection
            .execute_batch("DROP TRIGGER fail_usage_action;")
            .unwrap();
        assert_eq!(
            store
                .commit_supplied_daily_usage_delta(
                    ENROLLMENT_BINDING,
                    "ABC123",
                    20,
                    "interval",
                    40,
                    2,
                    &payload
                )
                .unwrap(),
            0
        );
    }

    #[test]
    fn supplied_usage_overlay_isolated_by_enrollment_category_and_day() {
        let mut store = usage_store();
        let mut snapshot = ready_snapshot(0);
        let mut other_category = ready_snapshot(0).policy.categories[0].clone();
        other_category.category_id = "XYZ789".into();
        snapshot.policy.categories.push(other_category);
        store.save_policy_snapshot(&snapshot).unwrap();
        let payload = usage_payload("ABC123", 20, 40, 0);
        store
            .commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                20,
                "same-id",
                40,
                0,
                &payload,
            )
            .unwrap();
        let accumulated = usage_payload("ABC123", 20, 7, 0);
        store
            .commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                20,
                "next-interval",
                7,
                0,
                &accumulated,
            )
            .unwrap();
        let other_enrollment = "b".repeat(64);
        let other_category_payload = usage_payload("XYZ789", 20, 10, 0);
        store
            .commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "XYZ789",
                20,
                "same-id",
                10,
                0,
                &other_category_payload,
            )
            .unwrap();
        let mut other_snapshot = ready_snapshot(0);
        other_snapshot.enrollment_binding = other_enrollment.clone();
        store.save_policy_snapshot(&other_snapshot).unwrap();
        store
            .commit_supplied_daily_usage_delta(
                &other_enrollment,
                "ABC123",
                20,
                "same-id",
                40,
                0,
                &payload,
            )
            .unwrap();
        let next_day_payload = usage_payload("ABC123", 21, 5, 0);
        store
            .commit_supplied_daily_usage_delta(
                ENROLLMENT_BINDING,
                "ABC123",
                21,
                "same-id",
                5,
                0,
                &next_day_payload,
            )
            .unwrap();
        assert_eq!(
            store
                .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 20)
                .unwrap(),
            UsageOverlay {
                used_ms: 47,
                extra_ms: 0
            }
        );
        assert_eq!(
            store
                .local_usage_overlay(&other_enrollment, "ABC123", 20)
                .unwrap(),
            UsageOverlay {
                used_ms: 40,
                extra_ms: 0
            }
        );
        assert_eq!(
            store
                .local_usage_overlay(ENROLLMENT_BINDING, "XYZ789", 20)
                .unwrap(),
            UsageOverlay {
                used_ms: 10,
                extra_ms: 0
            }
        );
        assert_eq!(
            store
                .local_usage_overlay(ENROLLMENT_BINDING, "ABC123", 21)
                .unwrap(),
            UsageOverlay {
                used_ms: 5,
                extra_ms: 0
            }
        );
    }
}
