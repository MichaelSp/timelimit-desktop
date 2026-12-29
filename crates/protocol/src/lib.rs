//! Legacy enrollment and bounded policy-status connectivity only. No enforcement.
//! Credentials and server payloads never implement Serialize or Debug.

pub mod clock;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    io::Read,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use timelimit_inventory::Encryptor;
use timelimit_keyexchange::{
    authenticate_type3_request, respond_to_type3_request, EnrollmentSecrets, Type3KeyRequest,
};
use timelimit_store::{
    CachedCategory, CachedDesktopApp, CachedPolicy, CachedRule, CachedSessionDuration, CachedUsage,
    DesktopPlatform, Store,
};
use url::{Host, Url};
use zeroize::Zeroizing;

pub const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_DESKTOP_ACTIONS_PER_REQUEST: usize = 50;
const ANDROID_INT_MAX: u64 = i32::MAX as u64;
pub const LIMITATION: &str = "When protected credential storage is available, device credentials are kept only in the OS credential store. No monitoring, policy evaluation, or enforcement is active.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidUrl,
    InvalidInput,
    Transport,
    NetworkFailure,
    HttpStatus,
    ResponseTooLarge,
    InvalidResponse,
    AlreadyRegistered,
    NotRegistered,
    CredentialStorage,
    DesktopSyncUnavailable,
    DuplicateUsageDelta,
}

enum PullStatusError {
    Error(Error),
    UnsupportedRequest,
}

impl Error {
    /// Fixed messages only: never expose server bodies, URLs or credential-bearing errors.
    pub fn message(self) -> &'static str {
        match self {
            Self::InvalidUrl => "Use an HTTPS server base URL without credentials, query, or fragment. HTTP is allowed only on loopback.",
            Self::InvalidInput => "Enter a registration code, device name, and model (at most 256 bytes each).",
            Self::Transport => "Server request failed or timed out. If enrolling, the code may already have been consumed; check the parent app before trying another code.",
            Self::NetworkFailure => "A server network request failed or timed out.",
            Self::HttpStatus => "Server rejected the request. Check the server and parent registration code.",
            Self::ResponseTooLarge => "Server response exceeded the size limit. Enrollment may have succeeded on the server; check the parent app.",
            Self::InvalidResponse => "Server returned an invalid response. Enrollment may have succeeded on the server; check the parent app.",
            Self::AlreadyRegistered => "Already registered. Use Sync status.",
            Self::NotRegistered => "Register a device first.",
            Self::CredentialStorage => "Protected credential storage is unavailable. No durable registration was saved.",
            Self::DesktopSyncUnavailable => "Desktop sync capability is unavailable. Sync status successfully before retrying inventory.",
            Self::DuplicateUsageDelta => "This supplied daily usage interval was already committed.",
        }
    }
}

/// Non-secret enrollment data. Implementations must never put the associated
/// credential into metadata, logs, or a serialized value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentMetadata {
    pub server_url: String,
    pub own_device_id: String,
    /// SHA-256 identifier for the keyring item, never the credential itself.
    pub credential_id: String,
}

/// A credential is deliberately neither serializable nor debuggable.
pub struct EnrollmentCredential {
    token: Zeroizing<String>,
    secrets: EnrollmentSecrets,
}

impl EnrollmentCredential {
    pub fn new(value: String, secrets: EnrollmentSecrets) -> Self {
        Self {
            token: Zeroizing::new(value),
            secrets,
        }
    }

    fn as_str(&self) -> &str {
        self.token.as_str()
    }

    pub fn secrets(&self) -> &EnrollmentSecrets {
        &self.secrets
    }

    pub fn matches_token(&self, token: &str) -> bool {
        self.token.as_str() == token
    }
}

pub struct RestoredEnrollment {
    pub metadata: EnrollmentMetadata,
    pub credential: EnrollmentCredential,
}

/// Fixed, credential-free storage failure. Backends must map their native
/// errors here instead of exposing them to the webview or logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnrollmentStorageError;

/// Injectable persistence boundary. A successful `save` means both the OS
/// credential and the non-secret metadata are durable.
pub trait EnrollmentStorage: Send {
    fn load(&self) -> Result<Option<RestoredEnrollment>, EnrollmentStorageError>;
    fn save(
        &self,
        metadata: &EnrollmentMetadata,
        credential: &str,
    ) -> Result<EnrollmentCredential, EnrollmentStorageError>;
}

impl<T: EnrollmentStorage + ?Sized> EnrollmentStorage for Box<T> {
    fn load(&self) -> Result<Option<RestoredEnrollment>, EnrollmentStorageError> {
        (**self).load()
    }

    fn save(
        &self,
        metadata: &EnrollmentMetadata,
        credential: &str,
    ) -> Result<EnrollmentCredential, EnrollmentStorageError> {
        (**self).save(metadata, credential)
    }
}

/// A base URL can include a deployment prefix, but not an API endpoint.
pub fn validate_server_url(input: &str) -> Result<Url, Error> {
    if !(input.starts_with("https://") || input.starts_with("http://"))
        || input.len() > 2048
        || input.chars().any(char::is_whitespace)
        || input.contains('\\')
    {
        return Err(Error::InvalidUrl);
    }
    let mut url = Url::parse(input).map_err(|_| Error::InvalidUrl)?;
    let loopback = match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        // Resolve literal localhost using the OS, never suffix matches.
        Some(Host::Domain(name)) => name == "localhost",
        None => return Err(Error::InvalidUrl),
    };
    if !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url
            .path()
            .trim_end_matches('/')
            .ends_with("/child/add-device")
        || url
            .path()
            .trim_end_matches('/')
            .ends_with("/sync/pull-status")
    {
        return Err(Error::InvalidUrl);
    }
    if !url.path().ends_with('/') {
        url.set_path(&format!("{}/", url.path()));
    }
    Ok(url)
}

pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Injectable for contract tests. Implementations must bound I/O time and bytes.
pub trait Transport {
    fn post(&self, url: Url, body: Value) -> Result<HttpResponse, Error>;
    fn get(&self, _url: Url) -> Result<HttpResponse, Error> {
        Err(Error::Transport)
    }
}

pub struct HttpTransport(reqwest::blocking::Client);

impl HttpTransport {
    pub fn new() -> Result<Self, Error> {
        reqwest::blocking::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map(Self)
            .map_err(|_| Error::Transport)
    }
}

impl Transport for HttpTransport {
    fn post(&self, url: Url, body: Value) -> Result<HttpResponse, Error> {
        let response = self
            .0
            .post(url)
            .json(&body)
            .send()
            .map_err(|_| Error::NetworkFailure)?;
        let status = response.status().as_u16();
        if response
            .content_length()
            .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
        {
            return Err(Error::ResponseTooLarge);
        }
        let mut body = Vec::new();
        response
            .take(MAX_RESPONSE_BYTES as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|_| Error::NetworkFailure)?;
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(Error::ResponseTooLarge);
        }
        Ok(HttpResponse { status, body })
    }

    fn get(&self, url: Url) -> Result<HttpResponse, Error> {
        let response = self.0.get(url).send().map_err(|_| Error::NetworkFailure)?;
        let status = response.status().as_u16();
        if response
            .content_length()
            .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
        {
            return Err(Error::ResponseTooLarge);
        }
        let mut body = Vec::new();
        response
            .take(MAX_RESPONSE_BYTES as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|_| Error::NetworkFailure)?;
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(Error::ResponseTooLarge);
        }
        Ok(HttpResponse { status, body })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RegisterRequest<'a> {
    register_token: &'a str,
    child_device: NewDevice<'a>,
    device_name: &'a str,
}

#[derive(Serialize)]
struct NewDevice<'a> {
    model: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegistrationResponse {
    device_auth_token: String,
    own_device_id: String,
    data: ServerStatus,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerStatus {
    #[serde(deserialize_with = "deserialize_safe_integer")]
    full_version: u64,
    #[serde(deserialize_with = "deserialize_safe_integer")]
    api_level: u64,
}

fn deserialize_safe_integer<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<u64, D::Error> {
    let level = u64::deserialize(deserializer)?;
    if level > 9_007_199_254_740_991 {
        return Err(serde::de::Error::custom(
            "value exceeds JavaScript safe integer range",
        ));
    }
    Ok(level)
}

/// Coarse classification only. It is never an enforcement authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyHealth {
    Inactive,
    Ready,
    UnsupportedPolicy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicySnapshot {
    pub full_version: u64,
    pub api_level: u64,
    pub health: PolicyHealth,
    pub desktop_sync_v1: bool,
    pub policy: CachedPolicy,
    /// Unverified, memory-only server sample; never activation authority.
    pub clock_sample: Option<clock::ClockSample>,
    /// Receipt fence observed before this full pull began.
    pub reconcile_through: Option<u64>,
    /// Next action number observed before this full pull began.
    pub captured_usage_frontier: Option<u64>,
}

const MAX_ITEMS: usize = 4096;
const MAX_TEXT_BYTES: usize = 512;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Parses the actual pull-status shape without retaining its sensitive or
/// high-cardinality contents. A delta or a feature we cannot prove equivalent
/// to the isolated RemainingTime core is explicitly inactive/unsupported.
pub fn parse_policy_snapshot(value: &Value) -> Result<PolicySnapshot, Error> {
    let object = value.as_object().ok_or(Error::InvalidResponse)?;
    let full_version = safe_number(object.get("fullVersion"))?;
    let api_level = safe_number(object.get("apiLevel"))?;
    if !has_supported_desktop_sync(object.get("desktopSync")) {
        return Ok(PolicySnapshot {
            full_version,
            api_level,
            health: PolicyHealth::UnsupportedPolicy,
            desktop_sync_v1: false,
            policy: CachedPolicy { categories: vec![] },
            clock_sample: None,
            reconcile_through: None,
            captured_usage_frontier: None,
        });
    }
    if let Some(policy) = object.get("desktopPolicy") {
        return parse_desktop_policy(policy, full_version, api_level);
    }
    let required = ["categoryBase", "categoryApp", "rules", "usedTimes", "apps"];
    if required.iter().any(|name| !object.contains_key(*name)) {
        return Ok(PolicySnapshot {
            full_version,
            api_level,
            health: PolicyHealth::UnsupportedPolicy,
            desktop_sync_v1: true,
            policy: CachedPolicy { categories: vec![] },
            clock_sample: None,
            reconcile_through: None,
            captured_usage_frontier: None,
        });
    }
    let mut unsupported = object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "fullVersion"
                | "apiLevel"
                | "categoryBase"
                | "categoryApp"
                | "rules"
                | "usedTimes"
                | "apps"
                | "message"
                | "desktopSync"
        )
    });
    if let Some(message) = object.get("message") {
        unsupported |= !message
            .as_str()
            .is_some_and(|message| message.len() <= MAX_TEXT_BYTES);
    }
    let bases = array(object.get("categoryBase"))?;
    let assignments = array(object.get("categoryApp"))?;
    let rules = array(object.get("rules"))?;
    let used = array(object.get("usedTimes"))?;
    let apps = array(object.get("apps"))?;
    for item in bases {
        unsupported |= valid_category_base(item)?;
    }
    for item in assignments {
        unsupported |= valid_assignment(item)?;
    }
    for item in rules {
        unsupported |= valid_rules(item)?;
    }
    for item in used {
        unsupported |= valid_used_times(item)?;
    }
    // A full base has exactly one corresponding assignment/rule/usage record
    // per category. Duplicates and unmatched deltas are never merged locally.
    let base_ids = category_ids(bases)?;
    let assignment_ids = category_ids(assignments)?;
    let rule_ids = category_ids(rules)?;
    let used_ids = category_ids(used)?;
    unsupported |= base_ids.len() != bases.len()
        || assignment_ids.len() != assignments.len()
        || rule_ids.len() != rules.len()
        || used_ids.len() != used.len()
        || assignment_ids != base_ids
        || rule_ids != base_ids
        || used_ids != base_ids;
    // The legacy wire's Android package inventory has no verified desktop
    // identity mapping. Even a well-formed non-empty inventory is unsupported.
    if !apps.is_empty() {
        unsupported = true;
    }
    let has_policy =
        !bases.is_empty() || !assignments.is_empty() || !rules.is_empty() || !used.is_empty();
    let policy = build_cached_policy(bases, assignments, rules, used)?;
    Ok(PolicySnapshot {
        full_version,
        api_level,
        health: if unsupported {
            PolicyHealth::UnsupportedPolicy
        } else if has_policy {
            PolicyHealth::Ready
        } else {
            PolicyHealth::Inactive
        },
        desktop_sync_v1: true,
        policy,
        clock_sample: None,
        reconcile_through: None,
        captured_usage_frontier: None,
    })
}

fn build_cached_policy(
    bases: &[Value],
    assignments: &[Value],
    rule_groups: &[Value],
    usage_groups: &[Value],
) -> Result<CachedPolicy, Error> {
    let mut total_items = bases.len();
    let mut categories = Vec::with_capacity(bases.len());
    for base in bases {
        let base = object(base)?;
        let category_id = text(base.get("categoryId"))?;
        let assignment = assignments
            .iter()
            .find(|item| {
                item.as_object()
                    .and_then(|item| item.get("categoryId"))
                    .and_then(Value::as_str)
                    == Some(category_id)
            })
            .map(object)
            .transpose()?;
        let rule_group = rule_groups
            .iter()
            .find(|item| {
                item.as_object()
                    .and_then(|item| item.get("categoryId"))
                    .and_then(Value::as_str)
                    == Some(category_id)
            })
            .map(object)
            .transpose()?;
        let usage_group = usage_groups
            .iter()
            .find(|item| {
                item.as_object()
                    .and_then(|item| item.get("categoryId"))
                    .and_then(Value::as_str)
                    == Some(category_id)
            })
            .map(object)
            .transpose()?;

        let assigned_apps = assignment
            .map(|item| array(item.get("apps")))
            .transpose()?
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .map(|app| text(Some(app)).map(str::to_owned))
            .collect::<Result<Vec<_>, _>>()?;
        let rules = rule_group
            .map(|item| array(item.get("rules")))
            .transpose()?
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .map(|rule| {
                let rule = object(rule)?;
                Ok(CachedRule {
                    rule_id: text(rule.get("id"))?.to_owned(),
                    expires_at_ms: optional_expiry(rule.get("e")),
                    extra_time: bool_value(rule.get("extraTime"))?,
                    day_mask: safe_number(rule.get("dayMask"))?,
                    max_time_ms: safe_number(rule.get("maxTime"))?,
                    start_minute: safe_number(rule.get("start"))?,
                    end_minute: safe_number(rule.get("end"))?,
                    per_day: bool_value(rule.get("perDay"))?,
                    session_duration_ms: safe_number(rule.get("session"))?,
                    session_pause_ms: safe_number(rule.get("pause"))?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let usage = usage_group
            .map(|item| array(item.get("times")))
            .transpose()?
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .map(|usage| {
                let usage = object(usage)?;
                Ok(CachedUsage {
                    day: safe_number(usage.get("day"))?,
                    used_ms: safe_number(usage.get("time"))?,
                    start_minute: safe_number(usage.get("start"))?,
                    end_minute: safe_number(usage.get("end"))?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let session_durations = usage_group
            .map(|item| array(item.get("sessionDurations")))
            .transpose()?
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .map(parse_session_duration)
            .collect::<Result<Vec<_>, Error>>()?;
        total_items = total_items
            .checked_add(assigned_apps.len())
            .and_then(|value| value.checked_add(rules.len()))
            .and_then(|value| value.checked_add(usage.len()))
            .and_then(|value| value.checked_add(session_durations.len()))
            .ok_or(Error::InvalidResponse)?;
        if total_items > MAX_ITEMS {
            return Err(Error::InvalidResponse);
        }
        categories.push(CachedCategory {
            category_id: category_id.to_owned(),
            title: text(base.get("title"))?.to_owned(),
            base_version: text(base.get("version"))?.to_owned(),
            extra_time_ms: safe_number(base.get("extraTime"))?,
            extra_time_day: extra_time_day(base.get("extraTimeDay"))?,
            assignment_version: assignment
                .map(|item| text(item.get("version")))
                .transpose()?
                .unwrap_or("")
                .to_owned(),
            rules_version: rule_group
                .map(|item| text(item.get("version")))
                .transpose()?
                .unwrap_or("")
                .to_owned(),
            usage_version: usage_group
                .map(|item| text(item.get("version")))
                .transpose()?
                .unwrap_or("")
                .to_owned(),
            temp_blocked: false,
            temp_block_time_ms: 0,
            disable_limits_until_ms: 0,
            blocked_minute_ranges: vec![],
            assigned_apps,
            desktop_apps: vec![],
            rules,
            usage,
            session_durations,
        });
    }
    Ok(CachedPolicy { categories })
}

/// The optional typed lane is a complete replacement snapshot. Failure never
/// falls back to Android mappings or retains partially parsed desktop mappings.
fn parse_desktop_policy(
    value: &Value,
    full_version: u64,
    api_level: u64,
) -> Result<PolicySnapshot, Error> {
    let inactive = || PolicySnapshot {
        full_version,
        api_level,
        health: PolicyHealth::UnsupportedPolicy,
        desktop_sync_v1: true,
        policy: CachedPolicy { categories: vec![] },
        clock_sample: None,
        reconcile_through: None,
        captured_usage_frontier: None,
    };
    let descriptor = object(value)?;
    let version = descriptor.get("version").and_then(Value::as_u64);
    if !matches!(version, Some(1 | 2))
        || descriptor.len() != if version == Some(2) { 9 } else { 7 }
        || descriptor.keys().any(|key| {
            !(matches!(
                key.as_str(),
                "version"
                    | "deviceId"
                    | "childId"
                    | "categoryBase"
                    | "assignments"
                    | "rules"
                    | "usedTimes"
            ) || (version == Some(2) && matches!(key.as_str(), "timeZone" | "serverTimeMs")))
        })
    {
        return Ok(inactive());
    }
    let clock_sample = if version == Some(2) {
        let sample = clock::ClockSample {
            time_zone: text(descriptor.get("timeZone"))?.to_owned(),
            server_time_ms: safe_number(descriptor.get("serverTimeMs"))?,
        };
        if !sample.valid() {
            return Err(Error::InvalidResponse);
        }
        Some(sample)
    } else {
        None
    };
    let device_id = family_scoped_id(descriptor.get("deviceId"))?;
    let child_id = family_scoped_id(descriptor.get("childId"))?;
    let bases = array(descriptor.get("categoryBase"))?;
    let category_controls = bases
        .iter()
        .map(|base| {
            let base = object(base)?;
            let category_id = family_scoped_id(base.get("categoryId"))?.to_owned();
            let encoded = text_or_empty(base.get("blockedTimes"))?;
            let ranges = parse_blocked_minute_ranges(encoded);
            let temp_blocked = bool_value(base.get("tempBlocked"))?;
            let temp_block_time_ms = safe_number(base.get("tempBlockTime"))?;
            let disable_limits_until_ms = safe_number(base.get("dlu"))?;
            Ok((
                category_id,
                ranges,
                temp_blocked,
                temp_block_time_ms,
                disable_limits_until_ms,
            ))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    if category_controls
        .iter()
        .any(|(_, ranges, _, _, _)| ranges.is_none())
    {
        return Ok(inactive());
    }
    let assignments = array(descriptor.get("assignments"))?;
    let rules = array(descriptor.get("rules"))?;
    let used = array(descriptor.get("usedTimes"))?;
    let mut count = bases.len() + assignments.len();
    let mut unsupported = false;
    for base in bases {
        let base = object(base)?;
        let category_id = family_scoped_id(base.get("categoryId"))?;
        if family_scoped_id(base.get("childId"))? != child_id {
            return Ok(inactive());
        }
        let blocked = category_controls
            .iter()
            .find(|(id, _, _, _, _)| id == category_id)
            .and_then(|(_, ranges, _, _, _)| ranges.as_ref())
            .map_or(0, Vec::len);
        count += blocked + array(base.get("networks"))?.len() + array(base.get("atw"))?.len();
    }
    for group in rules {
        let group = object(group)?;
        let items = array(group.get("rules"))?;
        count += items.len();
        let mut ids = HashSet::new();
        for rule in items {
            unsupported |= !ids.insert(text(object(rule)?.get("id"))?);
        }
    }
    for group in used {
        let group = object(group)?;
        let items = array(group.get("times"))?;
        count += items.len() + array(group.get("sessionDurations"))?.len();
        let mut slots = HashSet::new();
        for usage in items {
            let usage = object(usage)?;
            unsupported |= !slots.insert((
                safe_number(usage.get("day"))?,
                safe_number(usage.get("start"))?,
                safe_number(usage.get("end"))?,
            ));
        }
    }
    if count > MAX_ITEMS
        || serde_json::to_vec(value)
            .map_err(|_| Error::InvalidResponse)?
            .len()
            > 512 * 1024
    {
        return Err(Error::InvalidResponse);
    }
    let category_ids = category_ids(bases)?;
    let mut identities = HashSet::new();
    let mut typed = Vec::with_capacity(assignments.len());
    for assignment in assignments {
        let item = object(assignment)?;
        if item.len() != 3
            || item
                .keys()
                .any(|key| !matches!(key.as_str(), "categoryId" | "platform" | "bundleId"))
        {
            return Ok(inactive());
        }
        let category_id = family_scoped_id(item.get("categoryId"))?;
        let platform = item.get("platform").and_then(Value::as_str);
        let bundle_id = text(item.get("bundleId"))?;
        let valid_identity = match platform {
            Some("macos") => valid_bundle_id(bundle_id),
            Some("windows") => valid_windows_app_id(bundle_id),
            _ => false,
        };
        if !valid_identity || !identities.insert(bundle_id) || !category_ids.contains(category_id) {
            return Ok(inactive());
        }
        typed.push((
            category_id,
            CachedDesktopApp {
                platform: if platform == Some("macos") {
                    DesktopPlatform::Macos
                } else {
                    DesktopPlatform::Windows
                },
                bundle_id: bundle_id.to_ascii_lowercase(),
                device_id: device_id.to_owned(),
            },
        ));
    }
    if unsupported {
        return Ok(inactive());
    }
    // Reuse all conservative category/rule/usage checks. Never feed typed
    // identities through the legacy package-string assignment parser.
    let empty_assignments: Vec<Value> = bases
        .iter()
        .map(|base| {
            json!({
                "categoryId": base["categoryId"], "version": "desktop-v1", "apps": []
            })
        })
        .collect();
    let mut legacy_bases = bases.clone();
    for base in &mut legacy_bases {
        base["blockedTimes"] = json!("");
        // These controls are validated and retained separately above. The
        // legacy parser intentionally continues to reject them as unsupported.
        base["tempBlocked"] = json!(false);
        base["tempBlockTime"] = json!(0);
        base["dlu"] = json!(0);
    }
    let mut snapshot = parse_policy_snapshot(&json!({
        "fullVersion": full_version, "apiLevel": api_level, "desktopSync": {"version": 1},
        "categoryBase": legacy_bases, "categoryApp": empty_assignments,
        "rules": rules, "usedTimes": used, "apps": []
    }))?;
    if snapshot.health == PolicyHealth::UnsupportedPolicy {
        return Ok(inactive());
    }
    for category in &mut snapshot.policy.categories {
        let controls = category_controls
            .iter()
            .find(|(id, _, _, _, _)| id == &category.category_id);
        category.blocked_minute_ranges = controls
            .and_then(|(_, ranges, _, _, _)| ranges.as_ref())
            .cloned()
            .unwrap_or_default();
        if let Some((_, _, temp_blocked, temp_block_time_ms, disable_limits_until_ms)) = controls {
            category.temp_blocked = *temp_blocked;
            category.temp_block_time_ms = *temp_block_time_ms;
            category.disable_limits_until_ms = *disable_limits_until_ms;
        }
        category.desktop_apps = typed
            .iter()
            .filter(|(id, _)| *id == category.category_id)
            .map(|(_, app)| app.clone())
            .collect();
        category
            .desktop_apps
            .sort_by(|a, b| a.bundle_id.cmp(&b.bundle_id));
        category.assignment_version = checkpoint_hash(
            &serde_json::to_vec(&category.desktop_apps).map_err(|_| Error::InvalidResponse)?,
        );
    }
    // No desktop assignment means there is no actionable desktop policy.
    if assignments.is_empty() {
        snapshot.health = PolicyHealth::Inactive;
    }
    snapshot.clock_sample = clock_sample;
    Ok(snapshot)
}

/// Android ImmutableBitmaskJson stores alternating set/clear boundaries.
/// Accept only its canonical decimal encoding and sorted, disjoint, nonadjacent
/// half-open ranges within Monday 00:00 through Sunday 24:00.
fn parse_blocked_minute_ranges(encoded: &str) -> Option<Vec<timelimit_store::CachedMinuteRange>> {
    if encoded.is_empty() {
        return Some(vec![]);
    }
    let values = encoded
        .split(',')
        .map(|part| {
            if part.is_empty() || (part.len() > 1 && part.starts_with('0')) {
                return None;
            }
            let value = part.parse::<u64>().ok()?;
            (value.to_string() == part && value <= 10_080).then_some(value)
        })
        .collect::<Option<Vec<_>>>()?;
    if values.is_empty() || values.len() % 2 != 0 {
        return None;
    }
    let mut ranges = Vec::with_capacity(values.len() / 2);
    for pair in values.chunks_exact(2) {
        let (start_minute, end_minute) = (pair[0], pair[1]);
        if start_minute >= end_minute
            || ranges
                .last()
                .is_some_and(|prior: &timelimit_store::CachedMinuteRange| {
                    prior.end_minute >= start_minute
                })
        {
            return None;
        }
        ranges.push(timelimit_store::CachedMinuteRange {
            start_minute,
            end_minute,
        });
    }
    Some(ranges)
}

fn family_scoped_id(value: Option<&Value>) -> Result<&str, Error> {
    text(value).and_then(|id| {
        if id.len() == 6 && id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            Ok(id)
        } else {
            Err(Error::InvalidResponse)
        }
    })
}

fn valid_bundle_id(value: &str) -> bool {
    value.len() <= 255
        && value.contains('.')
        && value.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && part
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && part
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
        })
}

fn valid_windows_app_id(value: &str) -> bool {
    value.len() <= 255
        && value.to_ascii_lowercase() == value
        && value.ends_with(".exe")
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
        && value.len() > 4
}

/// Returns the one policy identity used for a macOS bundle ID. AppKit's raw
/// spelling is kept by the retained process target for exact revalidation.
pub fn canonical_macos_bundle_id(value: &str) -> Option<String> {
    let raw = value.strip_prefix("mac:").unwrap_or(value);
    let canonical = raw.to_ascii_lowercase();
    valid_bundle_id(&canonical).then_some(canonical)
}

/// Converts either a raw AppKit bundle ID or an inventory ID to its stable
/// encrypted-inventory identity.
pub fn canonical_macos_inventory_id(value: &str) -> Option<String> {
    canonical_macos_bundle_id(value).map(|bundle_id| format!("mac:{bundle_id}"))
}

pub fn canonical_windows_app_id(value: &str) -> Option<String> {
    let raw = value.strip_prefix("win:").unwrap_or(value);
    let canonical = raw.to_ascii_lowercase();
    valid_windows_app_id(&canonical).then_some(canonical)
}

pub fn canonical_windows_inventory_id(value: &str) -> Option<String> {
    canonical_windows_app_id(value).map(|app| format!("win:{app}"))
}

/// Apply a complete server `categoryApp` snapshot to an already validated
/// device-scoped policy. Non-Windows packages are ignored; malformed reserved
/// Windows packages fail the entire update. An empty list removes assignments.
/// The caller must establish that both snapshots belong to the same device and
/// synchronization point; categoryApp by itself carries no device identity.
pub fn apply_windows_category_apps(
    policy: &mut CachedPolicy,
    assignments: &Value,
    device_id: &str,
) -> Result<(), Error> {
    family_scoped_id(Some(&Value::String(device_id.to_owned())))?;
    let records = array(Some(assignments))?;
    let mut ids = HashSet::new();
    let mut apps_seen = HashSet::new();
    let mut updates = Vec::new();
    let mut count = 0usize;
    for record in records {
        let item = object(record)?;
        if item.len() != 3 || !item.contains_key("apps") || !item.contains_key("version") {
            return Err(Error::InvalidResponse);
        }
        let id = family_scoped_id(item.get("categoryId"))?;
        let version = text(item.get("version"))?;
        if !ids.insert(id)
            || !policy
                .categories
                .iter()
                .any(|category| category.category_id == id)
        {
            return Err(Error::InvalidResponse);
        }
        let packages = array(item.get("apps"))?;
        count = count
            .checked_add(packages.len())
            .ok_or(Error::InvalidResponse)?;
        if count > MAX_ITEMS {
            return Err(Error::InvalidResponse);
        }
        let mut mapped = Vec::new();
        for package in packages {
            let package = text(Some(package))?;
            if let Some(hex) = package.strip_prefix("windows.app.x") {
                if hex.is_empty()
                    || hex.len() % 2 != 0
                    || !hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(Error::InvalidResponse);
                }
                let bytes = hex
                    .as_bytes()
                    .chunks_exact(2)
                    .map(|pair| {
                        let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
                        digit(pair[0]) * 16 + digit(pair[1])
                    })
                    .collect::<Vec<_>>();
                let app = String::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
                if !valid_windows_app_id(&app) || !apps_seen.insert(app.clone()) {
                    return Err(Error::InvalidResponse);
                }
                mapped.push(CachedDesktopApp {
                    platform: DesktopPlatform::Windows,
                    bundle_id: app,
                    device_id: device_id.to_owned(),
                });
            }
        }
        mapped.sort_by(|a, b| a.bundle_id.cmp(&b.bundle_id));
        updates.push((id.to_owned(), version.to_owned(), mapped));
    }
    if ids.len() != policy.categories.len() {
        return Err(Error::InvalidResponse);
    }
    for (id, version, mapped) in updates {
        let category = policy
            .categories
            .iter_mut()
            .find(|category| category.category_id == id)
            .ok_or(Error::InvalidResponse)?;
        category
            .desktop_apps
            .retain(|app| app.platform != DesktopPlatform::Windows || app.device_id != device_id);
        category.desktop_apps.extend(mapped);
        category.assignment_version = version;
    }
    Ok(())
}

/// The desktop policy parser accepts only the explicitly versioned server
/// capability. Missing, expanded, malformed, and future versions fail closed.
fn has_supported_desktop_sync(value: Option<&Value>) -> bool {
    let Some(Value::Object(descriptor)) = value else {
        return false;
    };
    descriptor.len() == 1 && descriptor.get("version").and_then(Value::as_u64) == Some(1)
}

fn object(value: &Value) -> Result<&serde_json::Map<String, Value>, Error> {
    value.as_object().ok_or(Error::InvalidResponse)
}
fn array(value: Option<&Value>) -> Result<&Vec<Value>, Error> {
    value
        .and_then(Value::as_array)
        .filter(|items| items.len() <= MAX_ITEMS)
        .ok_or(Error::InvalidResponse)
}
fn safe_number(value: Option<&Value>) -> Result<u64, Error> {
    value
        .and_then(Value::as_u64)
        .filter(|value| *value <= MAX_SAFE_INTEGER)
        .ok_or(Error::InvalidResponse)
}

fn optional_expiry(value: Option<&Value>) -> Option<u64> {
    value
        .and_then(Value::as_u64)
        .filter(|expiry| *expiry > 0 && *expiry <= MAX_SAFE_INTEGER)
}
fn text(value: Option<&Value>) -> Result<&str, Error> {
    value
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= MAX_TEXT_BYTES)
        .ok_or(Error::InvalidResponse)
}
fn text_or_empty(value: Option<&Value>) -> Result<&str, Error> {
    value
        .and_then(Value::as_str)
        .filter(|value| value.len() <= MAX_TEXT_BYTES)
        .ok_or(Error::InvalidResponse)
}
fn bool_value(value: Option<&Value>) -> Result<bool, Error> {
    value.and_then(Value::as_bool).ok_or(Error::InvalidResponse)
}

fn category_ids(items: &[Value]) -> Result<HashSet<&str>, Error> {
    items
        .iter()
        .map(|item| text(object(item)?.get("categoryId")))
        .collect()
}

fn valid_category_base(value: &Value) -> Result<bool, Error> {
    let item = object(value)?;
    for key in ["categoryId", "childId", "title", "version"] {
        text(item.get(key))?;
    }
    text_or_empty(item.get("blockedTimes"))?;
    text_or_empty(item.get("parentCategoryId"))?;
    for key in [
        "extraTime",
        "tempBlockTime",
        "timeWarnings",
        "mblCharging",
        "mblMobile",
        "sort",
        "dlu",
        "flags",
        "blockNotificationDelay",
    ] {
        safe_number(item.get(key))?;
    }
    let extra_time_ms = safe_number(item.get("extraTime"))?;
    let extra_time_day = extra_time_day(item.get("extraTimeDay"))?;
    if extra_time_ms > i64::MAX as u64 || extra_time_day < -1 {
        return Ok(true);
    }
    bool_value(item.get("tempBlocked"))?;
    bool_value(item.get("blockAllNotifications"))?;
    let networks = array(item.get("networks"))?;
    for network in networks {
        let network = object(network)?;
        text(network.get("itemId"))?;
        text(network.get("hashedNetworkId"))?;
    }
    let warnings = array(item.get("atw"))?;
    for warning in warnings {
        safe_number(Some(warning))?;
    }
    let unsupported = item.keys().any(|key| {
        !matches!(
            key.as_str(),
            "categoryId"
                | "childId"
                | "title"
                | "blockedTimes"
                | "extraTime"
                | "extraTimeDay"
                | "tempBlocked"
                | "tempBlockTime"
                | "version"
                | "parentCategoryId"
                | "blockAllNotifications"
                | "timeWarnings"
                | "mblCharging"
                | "mblMobile"
                | "sort"
                | "networks"
                | "dlu"
                | "flags"
                | "blockNotificationDelay"
                | "atw"
        )
    });
    Ok(unsupported
        || text_or_empty(item.get("parentCategoryId"))? != ""
        || text_or_empty(item.get("blockedTimes"))? != ""
        || bool_value(item.get("tempBlocked"))?
        || safe_number(item.get("tempBlockTime"))? != 0
        || bool_value(item.get("blockAllNotifications"))?
        || safe_number(item.get("dlu"))? != 0
        || safe_number(item.get("flags"))? != 0
        || !networks.is_empty()
        || !warnings.is_empty())
}

fn extra_time_day(value: Option<&Value>) -> Result<i64, Error> {
    let day = value
        .and_then(Value::as_i64)
        .ok_or(Error::InvalidResponse)?;
    if !(-1..=i64::from(i32::MAX)).contains(&day) {
        return Err(Error::InvalidResponse);
    }
    Ok(day)
}

fn valid_assignment(value: &Value) -> Result<bool, Error> {
    let item = object(value)?;
    text(item.get("categoryId"))?;
    text(item.get("version"))?;
    let apps = array(item.get("apps"))?;
    for app in apps {
        text(Some(app))?;
    }
    Ok(item.len() != 3 || !apps.is_empty()) // non-empty package mapping is not a desktop identity mapping
}

fn valid_rules(value: &Value) -> Result<bool, Error> {
    let item = object(value)?;
    text(item.get("categoryId"))?;
    text(item.get("version"))?;
    let rules = array(item.get("rules"))?;
    let mut unsupported = item.len() != 3;
    for rule in rules {
        let rule = object(rule)?;
        for key in ["id"] {
            text(rule.get(key))?;
        }
        let day_mask = safe_number(rule.get("dayMask"))?;
        let max = safe_number(rule.get("maxTime"))?;
        let start = safe_number(rule.get("start"))?;
        let end = safe_number(rule.get("end"))?;
        let session = safe_number(rule.get("session"))?;
        let pause = safe_number(rule.get("pause"))?;
        bool_value(rule.get("extraTime"))?;
        bool_value(rule.get("perDay"))?;
        let expiry_valid = match rule.get("e") {
            None | Some(Value::Null) => true,
            Some(value) => value
                .as_u64()
                .is_some_and(|expiry| expiry > 0 && expiry <= MAX_SAFE_INTEGER),
        };
        if rule.keys().any(|key| {
            !matches!(
                key.as_str(),
                "id" | "dayMask"
                    | "maxTime"
                    | "start"
                    | "end"
                    | "session"
                    | "pause"
                    | "extraTime"
                    | "perDay"
                    | "e"
            )
        }) || (rule.len() != 9 && rule.len() != 10)
            || !expiry_valid
            || day_mask > 127
            || start > end
            || end > 1439
            || max > i64::MAX as u64
            || session != 0
            || pause != 0
        {
            unsupported = true;
        }
    }
    Ok(unsupported)
}

fn valid_used_times(value: &Value) -> Result<bool, Error> {
    let item = object(value)?;
    text(item.get("categoryId"))?;
    text(item.get("version"))?;
    let times = array(item.get("times"))?;
    let sessions = array(item.get("sessionDurations"))?;
    let mut unsupported = item.len() != 4 || !sessions.is_empty();
    let mut session_keys = HashSet::new();
    for session in sessions {
        let session = parse_session_duration(session)?;
        if !session_keys.insert((
            session.max_session_duration_ms,
            session.session_pause_duration_ms,
            session.start_minute,
            session.end_minute,
        )) {
            return Err(Error::InvalidResponse);
        }
    }
    for time in times {
        let time = object(time)?;
        let day = safe_number(time.get("day"))?;
        let used = safe_number(time.get("time"))?;
        let start = safe_number(time.get("start"))?;
        let end = safe_number(time.get("end"))?;
        if time.len() != 4
            || day > i32::MAX as u64
            || used > i64::MAX as u64
            || start > end
            || end > 1439
            || start != 0
            || end != 1439
        {
            unsupported = true;
        }
    }
    Ok(unsupported)
}

fn parse_session_duration(value: &Value) -> Result<CachedSessionDuration, Error> {
    let item = object(value)?;
    if item.len() != 6
        || item
            .keys()
            .any(|key| !matches!(key.as_str(), "md" | "spd" | "sm" | "em" | "l" | "d"))
    {
        return Err(Error::InvalidResponse);
    }
    let session = CachedSessionDuration {
        max_session_duration_ms: safe_number(item.get("md"))?,
        session_pause_duration_ms: safe_number(item.get("spd"))?,
        start_minute: safe_number(item.get("sm"))?,
        end_minute: safe_number(item.get("em"))?,
        last_usage_ms: safe_number(item.get("l"))?,
        last_session_duration_ms: safe_number(item.get("d"))?,
    };
    if session.max_session_duration_ms == 0
        || session.max_session_duration_ms > i32::MAX as u64
        || session.session_pause_duration_ms == 0
        || session.session_pause_duration_ms > i32::MAX as u64
        || session.start_minute > session.end_minute
        || session.end_minute > 1439
    {
        return Err(Error::InvalidResponse);
    }
    Ok(session)
}

/// Only a 400 response to the opt-in v2 descriptor triggers a legacy retry.
/// Transport failures and other HTTP statuses remain visible to the caller.
fn request_pull_status(
    transport: &impl Transport,
    base: &Url,
    body: Value,
) -> Result<Value, PullStatusError> {
    let response = transport
        .post(
            base.join("sync/pull-status")
                .map_err(|_| PullStatusError::Error(Error::InvalidUrl))?,
            body,
        )
        .map_err(PullStatusError::Error)?;
    if response.status == 400 {
        return Err(PullStatusError::UnsupportedRequest);
    }
    if !(200..300).contains(&response.status) {
        return Err(PullStatusError::Error(Error::HttpStatus));
    }
    if response.body.len() > MAX_RESPONSE_BYTES {
        return Err(PullStatusError::Error(Error::ResponseTooLarge));
    }
    serde_json::from_slice(&response.body)
        .map_err(|_| PullStatusError::Error(Error::InvalidResponse))
}

fn request<T: DeserializeOwned>(
    transport: &impl Transport,
    base: &Url,
    path: &str,
    body: Value,
) -> Result<T, Error> {
    let response = transport.post(base.join(path).map_err(|_| Error::InvalidUrl)?, body)?;
    if !(200..300).contains(&response.status) {
        return Err(Error::HttpStatus);
    }
    if response.body.len() > MAX_RESPONSE_BYTES {
        return Err(Error::ResponseTooLarge);
    }
    serde_json::from_slice(&response.body).map_err(|_| Error::InvalidResponse)
}

/// Minimal local observation. It is serialized only into the native Keychain
/// inventory item or encrypted format-3 container, never exposed to UI/logs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedDesktopApp {
    pub canonical_id: String,
    pub display_name: String,
}

impl ObservedDesktopApp {
    pub fn valid(&self) -> bool {
        [self.canonical_id.as_str(), self.display_name.as_str()]
            .iter()
            .all(|value| {
                !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
            })
    }
}

pub const MAX_DESKTOP_INVENTORY_APPS: usize = 128;
pub const MAX_DESKTOP_INVENTORY_BYTES: usize = 32 * 1024;

fn valid_desktop_inventory(apps: &[ObservedDesktopApp]) -> bool {
    !apps.is_empty()
        && apps.len() <= MAX_DESKTOP_INVENTORY_APPS
        && apps.iter().all(ObservedDesktopApp::valid)
        && serde_json::to_vec(apps)
            .is_ok_and(|encoded| encoded.len() <= MAX_DESKTOP_INVENTORY_BYTES)
}

fn canonical_action(value: Value) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(&value).map_err(|_| Error::InvalidInput)
}

fn checkpoint_hash(payload: &[u8]) -> String {
    format!("{:x}", Sha256::digest(payload))
}

fn hmac_sha256(key: &[u8], message_parts: &[&[u8]]) -> [u8; 32] {
    let mut key_block = [0_u8; 64];
    if key.len() > key_block.len() {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36_u8; 64];
    let mut outer_pad = [0x5c_u8; 64];
    for index in 0..key_block.len() {
        inner_pad[index] ^= key_block[index];
        outer_pad[index] ^= key_block[index];
    }
    let mut inner = Sha256::new();
    inner.update(inner_pad);
    for part in message_parts {
        inner.update(part);
    }
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    outer.finalize().into()
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn desktop_status_action() -> Result<Vec<u8>, Error> {
    // This is deliberately the first action before an inventory action: the
    // server persists it as the desktop capability gate for the latter.
    canonical_action(json!({
        "type": "UPDATE_DEVICE_STATUS",
        "didReboot": false,
        "isQOrLaterNow": false,
        "addedManipulationFlags": 0,
        "platformType": "desktop",
        "platformLevel": 1
    }))
}

fn inventory_action(ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
    canonical_action(json!({
        "type": "UPDATE_DESKTOP_INVENTORY",
        "data": BASE64.encode(ciphertext)
    }))
}

/// Encodes one explicitly supplied daily usage delta in Android milliseconds.
/// This transport primitive does not observe or accrue local usage.
pub fn encode_add_used_time_v2(
    category_id: &str,
    day_epoch: u64,
    used_ms: u64,
    extra_ms: u64,
) -> Result<Vec<u8>, Error> {
    if category_id.len() != 6
        || !category_id.bytes().all(|byte| byte.is_ascii_alphanumeric())
        || [day_epoch, used_ms, extra_ms]
            .iter()
            .any(|value| *value > ANDROID_INT_MAX)
    {
        return Err(Error::InvalidInput);
    }
    canonical_action(json!({
        "type": "ADD_USED_TIME_V2",
        "d": day_epoch,
        "i": [{ "categoryId": category_id, "tta": used_ms, "etts": extra_ms }]
    }))
}

/// A session slot in Android's ADD_USED_TIME_V2 action, in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SessionDurationSlot {
    pub start_minute: u16,
    pub end_minute: u16,
    pub max_session_duration_ms: u32,
    pub session_pause_duration_ms: u32,
}

/// Encodes an Android session-aware action. This is only an encoding primitive:
/// callers must durably commit matching local session effects with the outbox.
pub fn encode_add_used_time_v2_with_sessions(
    category_id: &str,
    day_epoch: u64,
    used_ms: u64,
    extra_ms: u64,
    trusted_timestamp_ms: u64,
    slots: &[SessionDurationSlot],
) -> Result<Vec<u8>, Error> {
    // Reuse existing validation and preserve exactly the old payload when the
    // session extension is absent.
    let legacy = encode_add_used_time_v2(category_id, day_epoch, used_ms, extra_ms)?;
    if slots.is_empty() {
        return if trusted_timestamp_ms == 0 {
            Ok(legacy)
        } else {
            Err(Error::InvalidInput)
        };
    }
    if trusted_timestamp_ms == 0
        || trusted_timestamp_ms > MAX_SAFE_INTEGER
        || trusted_timestamp_ms < used_ms
        || slots.len() > MAX_ITEMS
    {
        return Err(Error::InvalidInput);
    }
    let mut sorted = slots.to_vec();
    sorted.sort_unstable();
    if sorted.windows(2).any(|pair| pair[0] == pair[1])
        || sorted.iter().any(|slot| {
            slot.start_minute > slot.end_minute
                || slot.end_minute > 1439
                || slot.max_session_duration_ms == 0
                || u64::from(slot.max_session_duration_ms) > ANDROID_INT_MAX
                || slot.session_pause_duration_ms == 0
                || u64::from(slot.session_pause_duration_ms) > ANDROID_INT_MAX
        })
    {
        return Err(Error::InvalidInput);
    }
    let encoded_slots: Vec<_> = sorted
        .iter()
        .map(|slot| {
            json!([
                slot.start_minute,
                slot.end_minute,
                slot.max_session_duration_ms,
                slot.session_pause_duration_ms
            ])
        })
        .collect();
    canonical_action(json!({
        "type": "ADD_USED_TIME_V2", "d": day_epoch, "t": trusted_timestamp_ms,
        "i": [{ "categoryId": category_id, "tta": used_ms, "etts": extra_ms, "sdl": encoded_slots }]
    }))
}

struct Enrollment {
    server: Url,
    token: Zeroizing<String>,
    _secrets: EnrollmentSecrets,
    own_device_id: String,
    policy_binding: String,
    api_level: Option<u64>,
    last_sync: Option<u64>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionStatus {
    pub registered: bool,
    pub server_url: Option<String>,
    pub own_device_id: Option<String>,
    pub api_level: Option<u64>,
    pub last_sync_unix_seconds: Option<u64>,
    pub last_error: Option<&'static str>,
    pub credential_storage: CredentialStorageStatus,
    pub limitation: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CredentialStorageStatus {
    Ready,
    Unavailable,
}

pub struct Connection<S: EnrollmentStorage> {
    storage: S,
    enrollment: Option<Enrollment>,
    last_error: Option<Error>,
    credential_storage: CredentialStorageStatus,
    desktop_sync_v1: bool,
    #[cfg(target_os = "windows")]
    android_standard_upload: bool,
    trusted_clock: Option<clock::TrustedClock>,
    own_device_public_key: Option<Option<[u8; 32]>>,
    public_key_upload_receipt: Option<String>,
    pending_type3: Vec<PendingType3>,
    device_signing_keys: std::collections::HashMap<String, [u8; 32]>,
}

struct PendingType3 {
    server_sequence: u64,
    sender_id: String,
    sender_sequence: u64,
    device_id: Option<String>,
    category_id: Option<String>,
    data_type: i32,
    temp_key: Vec<u8>,
    signature: Vec<u8>,
}

fn android_inventory_key(secrets: &EnrollmentSecrets, kind: i32) -> Zeroizing<[u8; 16]> {
    let material = Zeroizing::new(hmac_sha256(
        &secrets.encode()[..],
        &[b"TimeLimit Windows app inventory v1\0", &kind.to_be_bytes()],
    ));
    Zeroizing::new(material[..16].try_into().expect("fixed key size"))
}

impl<S: EnrollmentStorage> Connection<S> {
    /// Restores only a complete, valid metadata and OS-credential pair.
    pub fn new(storage: S) -> Self {
        let mut connection = Self {
            storage,
            enrollment: None,
            last_error: None,
            credential_storage: CredentialStorageStatus::Ready,
            desktop_sync_v1: false,
            #[cfg(target_os = "windows")]
            android_standard_upload: false,
            trusted_clock: None,
            own_device_public_key: None,
            public_key_upload_receipt: None,
            pending_type3: Vec::new(),
            device_signing_keys: std::collections::HashMap::new(),
        };
        connection.reload_enrollment();
        connection
    }

    /// Recheck protected storage before background work. Losing access clears
    /// the in-memory credential; an unchanged enrollment retains sync state.
    pub fn reload_enrollment(&mut self) {
        let previous = self.enrollment.take();
        self.credential_storage = CredentialStorageStatus::Ready;
        match self.storage.load() {
            Ok(Some(restored)) => {
                if let Ok(server) = validate_server_url(&restored.metadata.server_url) {
                    if valid_device_id(&restored.metadata.own_device_id)
                        && valid_token(restored.credential.as_str())
                        && valid_credential_id(&restored.metadata.credential_id)
                        && restored.metadata.credential_id
                            == credential_id(restored.credential.as_str())
                    {
                        self.enrollment = Some(Enrollment {
                            policy_binding: policy_enrollment_binding(&restored.metadata),
                            server,
                            token: restored.credential.token,
                            _secrets: restored.credential.secrets,
                            own_device_id: restored.metadata.own_device_id,
                            api_level: None,
                            last_sync: None,
                        });
                    } else {
                        self.credential_storage = CredentialStorageStatus::Unavailable;
                        self.last_error = Some(Error::CredentialStorage);
                    }
                } else {
                    self.credential_storage = CredentialStorageStatus::Unavailable;
                    self.last_error = Some(Error::CredentialStorage);
                }
            }
            Ok(None) => (),
            Err(_) => {
                self.credential_storage = CredentialStorageStatus::Unavailable;
                self.last_error = Some(Error::CredentialStorage);
            }
        }
        let mut same_binding = false;
        match (previous, self.enrollment.as_mut()) {
            (Some(previous), Some(current))
                if previous.policy_binding == current.policy_binding =>
            {
                same_binding = true;
                current.api_level = previous.api_level;
                current.last_sync = previous.last_sync;
            }
            _ => {
                self.desktop_sync_v1 = false;
                if self.credential_storage == CredentialStorageStatus::Ready {
                    self.last_error = None;
                }
            }
        }
        if !same_binding {
            self.trusted_clock = None;
            self.own_device_public_key = None;
            self.public_key_upload_receipt = None;
            self.pending_type3.clear();
            self.device_signing_keys.clear();
        }
    }

    pub fn status(&self) -> ConnectionStatus {
        let enrollment = self.enrollment.as_ref();
        ConnectionStatus {
            registered: enrollment.is_some(),
            server_url: enrollment.map(|e| e.server.to_string()),
            own_device_id: enrollment.map(|e| e.own_device_id.clone()),
            api_level: enrollment.and_then(|e| e.api_level),
            last_sync_unix_seconds: enrollment.and_then(|e| e.last_sync),
            last_error: self.last_error.map(Error::message),
            credential_storage: self.credential_storage,
            limitation: LIMITATION,
        }
    }

    /// Opaque non-secret identity used to prevent a cached policy from one
    /// enrollment being consumed after metadata is replaced.
    pub fn policy_enrollment_binding(&self) -> Option<&str> {
        self.enrollment
            .as_ref()
            .map(|enrollment| enrollment.policy_binding.as_str())
    }

    /// In-memory verified server time. Callers must supply a current monotonic
    /// timestamp to `unix_ms_bounds`; this accessor does not establish freshness.
    pub fn trusted_clock(&self) -> Option<&clock::TrustedClock> {
        self.trusted_clock.as_ref()
    }

    pub fn register(
        &mut self,
        transport: &impl Transport,
        server: &str,
        code: &str,
        name: &str,
        model: &str,
    ) -> Result<(), Error> {
        if self.enrollment.is_some() {
            return Err(Error::AlreadyRegistered);
        }
        let server = validate_server_url(server)?;
        if [code, name, model]
            .iter()
            .any(|s| s.trim().is_empty() || s.len() > 256 || s.chars().any(char::is_control))
        {
            return Err(Error::InvalidInput);
        }
        let body = serde_json::to_value(RegisterRequest {
            register_token: code,
            child_device: NewDevice { model },
            device_name: name,
        })
        .map_err(|_| Error::InvalidInput)?;
        let mut response: RegistrationResponse =
            request(transport, &server, "child/add-device", body)?;
        let token = Zeroizing::new(std::mem::take(&mut response.device_auth_token));
        // Current server tokens and family-local IDs are alphanumeric (32 / 6).
        // Checking them also prevents credential reflection via ownDeviceId.
        if !valid_token(&token) || !valid_device_id(&response.own_device_id) {
            return Err(Error::InvalidResponse);
        }
        let _ = response.data.full_version;
        let metadata = EnrollmentMetadata {
            server_url: server.to_string(),
            own_device_id: response.own_device_id.clone(),
            credential_id: credential_id(&token),
        };
        let credential = self.storage.save(&metadata, &token).map_err(|_| {
            self.credential_storage = CredentialStorageStatus::Unavailable;
            self.last_error = Some(Error::CredentialStorage);
            Error::CredentialStorage
        })?;
        self.enrollment = Some(Enrollment {
            policy_binding: policy_enrollment_binding(&metadata),
            server,
            token: credential.token,
            _secrets: credential.secrets,
            own_device_id: metadata.own_device_id,
            api_level: Some(response.data.api_level),
            last_sync: None,
        });
        self.credential_storage = CredentialStorageStatus::Ready;
        self.last_error = None;
        Ok(())
    }

    pub fn sync(&mut self, transport: &impl Transport) -> Result<PolicySnapshot, Error> {
        self.trusted_clock = None;
        self.sync_inner(transport, None, 0, None, None)
    }

    /// Pull, verify own key publication, and consume bounded type-3 requests
    /// using the enrollment-scoped durable cursor.
    pub fn sync_with_store(
        &mut self,
        transport: &impl Transport,
        store: &mut Store,
    ) -> Result<PolicySnapshot, Error> {
        self.sync_with_store_clock(transport, store, None)
    }

    pub fn sync_with_store_and_monotonic_clock(
        &mut self,
        transport: &impl Transport,
        store: &mut Store,
        mut monotonic_ms: impl FnMut() -> u64,
    ) -> Result<PolicySnapshot, Error> {
        self.sync_with_store_clock(transport, store, Some(&mut monotonic_ms))
    }

    fn sync_with_store_clock(
        &mut self,
        transport: &impl Transport,
        store: &mut Store,
        monotonic_ms: Option<&mut dyn FnMut() -> u64>,
    ) -> Result<PolicySnapshot, Error> {
        #[cfg(target_os = "windows")]
        if monotonic_ms.is_some() {
            self.android_standard_upload = true;
        }
        let binding = self
            .enrollment
            .as_ref()
            .ok_or(Error::NotRegistered)?
            .policy_binding
            .clone();
        // A full pull can only establish a safe reconciliation point after
        // every queued usage action has a receipt. Retry those exact actions
        // before capturing the fence; unrelated best-effort actions stay on
        // their existing post-pull path.
        loop {
            let pending = store
                .pending_desktop_actions(&binding)
                .map_err(|_| Error::Transport)?;
            let usage_actions: std::collections::HashSet<_> = store
                .local_usage_effects(&binding)
                .map_err(|_| Error::Transport)?
                .into_iter()
                .filter_map(|effect| effect.action_number)
                .collect();
            if !pending
                .iter()
                .any(|item| usage_actions.contains(&item.action_number))
            {
                break;
            }
            let previous_len = pending.len();
            self.transmit_desktop_outbox(transport, store)?;
            let remaining = store
                .pending_desktop_actions(&binding)
                .map_err(|_| Error::Transport)?;
            if remaining.len() >= previous_len
                && remaining
                    .iter()
                    .any(|item| usage_actions.contains(&item.action_number))
            {
                return Err(Error::Transport);
            }
        }
        let cursor = store
            .key_request_cursor(&binding)
            .map_err(|_| Error::Transport)?;
        let reconcile_before_pull = store
            .reconciliation_through(&binding)
            .map_err(|_| Error::Transport)?;
        let usage_frontier_before_pull = store
            .desktop_action_frontier()
            .map_err(|_| Error::Transport)?;
        let snapshot = match monotonic_ms {
            Some(clock) => self.sync_inner(
                transport,
                Some(clock),
                cursor,
                reconcile_before_pull,
                Some(usage_frontier_before_pull),
            )?,
            None => self.sync_inner(
                transport,
                None,
                cursor,
                reconcile_before_pull,
                Some(usage_frontier_before_pull),
            )?,
        };
        // The status pull owns policy freshness. Key publication and request
        // replies are durable best-effort work; their failures must not discard
        // a valid policy sample, and an uncommitted cursor remains retryable.
        if matches!(self.publish_device_public_key(transport, store), Ok(true)) {
            if store
                .pending_desktop_actions(&binding)
                .is_ok_and(|pending| !pending.is_empty())
            {
                let _ = self.transmit_desktop_outbox(transport, store);
            }
            if self.consume_inventory_requests(store, transport).is_ok()
                && store
                    .pending_desktop_actions(&binding)
                    .is_ok_and(|pending| !pending.is_empty())
            {
                let _ = self.transmit_desktop_outbox(transport, store);
            }
        }
        Ok(snapshot)
    }

    /// Pulls status while measuring the v2 request in the caller's monotonic
    /// clock domain. The callback must be sleep-inclusive and process-local.
    pub fn sync_with_monotonic_clock(
        &mut self,
        transport: &impl Transport,
        mut monotonic_ms: impl FnMut() -> u64,
    ) -> Result<PolicySnapshot, Error> {
        self.sync_inner(transport, Some(&mut monotonic_ms), 0, None, None)
    }

    fn sync_inner(
        &mut self,
        transport: &impl Transport,
        mut monotonic_ms: Option<&mut dyn FnMut() -> u64>,
        request_cursor: u64,
        reconcile_through: Option<u64>,
        captured_usage_frontier: Option<u64>,
    ) -> Result<PolicySnapshot, Error> {
        self.own_device_public_key = None;
        self.pending_type3.clear();
        self.device_signing_keys.clear();
        let enrollment = self.enrollment.as_mut().ok_or(Error::NotRegistered)?;
        // Always request a complete typed policy; do not advertise unrelated
        // Android clientLevel features.
        let request_status = |policy_version: Option<u8>| {
            let mut status = json!({
                "devices": "", "apps": {}, "categories": {}, "users": "",
                "desktopSync": {"version": 1}
            });
            status["kri"] = json!(request_cursor);
            if let Some(version) = policy_version {
                status["desktopPolicy"] = json!({"version": version});
            }
            request_pull_status(
                transport,
                &enrollment.server,
                json!({"deviceAuthToken": enrollment.token.as_str(), "status": status}),
            )
        };
        let request_started_ms = monotonic_ms.as_mut().map(|clock| clock());
        #[cfg(not(target_os = "windows"))]
        let v2_result = request_status(Some(2));
        #[cfg(target_os = "windows")]
        let v2_result = request_status(if monotonic_ms.is_some() {
            None
        } else {
            Some(2)
        });
        let received_ms = monotonic_ms.as_mut().map(|clock| clock());
        let result: Result<Value, Error> = match v2_result {
            Ok(data) => Ok(data),
            Err(PullStatusError::UnsupportedRequest) => {
                request_status(None).map_err(|error| match error {
                    PullStatusError::Error(error) => error,
                    PullStatusError::UnsupportedRequest => Error::HttpStatus,
                })
            }
            Err(PullStatusError::Error(error)) => Err(error),
        };
        match result {
            Ok(data) => {
                let (device_public_key, device_keys) =
                    parse_device_signing_keys(data.get("devices"), &enrollment.own_device_id)?;
                let pending_type3 = parse_type3_requests(data.get("krq"))?;
                if data.get("desktopPolicy").is_some_and(|policy| {
                    policy.get("deviceId").and_then(Value::as_str)
                        != Some(enrollment.own_device_id.as_str())
                }) {
                    self.last_error = Some(Error::InvalidResponse);
                    return Err(Error::InvalidResponse);
                }
                #[cfg(target_os = "windows")]
                let standard_timezone =
                    if monotonic_ms.is_some() && data.get("desktopPolicy").is_none() {
                        match parse_android_windows_policy(&data, &enrollment.own_device_id) {
                            Ok(result) => Some(result),
                            Err(error) => {
                                self.trusted_clock = None;
                                self.last_error = Some(error);
                                return Err(error);
                            }
                        }
                    } else {
                        None
                    };
                #[cfg(target_os = "windows")]
                let parsed = match standard_timezone.as_ref() {
                    Some((snapshot, _)) => Ok(snapshot.clone()),
                    None => parse_policy_snapshot(&data),
                };
                #[cfg(not(target_os = "windows"))]
                let parsed = parse_policy_snapshot(&data);
                let mut snapshot = match parsed {
                    Ok(snapshot) => snapshot,
                    Err(error) => {
                        if data
                            .pointer("/desktopPolicy/version")
                            .and_then(Value::as_u64)
                            == Some(2)
                        {
                            self.trusted_clock = None;
                        }
                        self.last_error = Some(error);
                        return Err(error);
                    }
                };
                #[cfg(target_os = "windows")]
                if let Some((_, timezone)) = standard_timezone {
                    if let (Some(timezone), Some(clock)) = (timezone, monotonic_ms.as_mut()) {
                        let start = clock();
                        let response = transport.get(
                            enrollment
                                .server
                                .join("time")
                                .map_err(|_| Error::InvalidUrl)?,
                        );
                        let received = clock();
                        let sample = response
                            .ok()
                            .filter(|r| {
                                (200..300).contains(&r.status) && r.body.len() <= MAX_RESPONSE_BYTES
                            })
                            .and_then(|r| serde_json::from_slice::<Value>(&r.body).ok())
                            .and_then(|v| v.get("ms").and_then(Value::as_u64))
                            .map(|ms| clock::ClockSample {
                                time_zone: timezone,
                                server_time_ms: ms,
                            });
                        self.trusted_clock = sample.and_then(|sample| {
                            clock::TrustedClock::verify(
                                sample,
                                start,
                                received,
                                clock(),
                                self.trusted_clock.as_ref(),
                            )
                            .ok()
                        });
                    } else {
                        self.trusted_clock = None;
                    }
                } else {
                    apply_windows_snapshot(&mut snapshot, &data, &enrollment.own_device_id)?;
                }
                snapshot.reconcile_through = reconcile_through;
                snapshot.captured_usage_frontier = captured_usage_frontier;
                if let (Some(clock), Some(start), Some(received)) =
                    (monotonic_ms.as_mut(), request_started_ms, received_ms)
                {
                    if let Some(sample) = snapshot.clock_sample.clone() {
                        self.trusted_clock = clock::TrustedClock::verify(
                            sample,
                            start,
                            received,
                            clock(),
                            self.trusted_clock.as_ref(),
                        )
                        .ok();
                    }
                }
                enrollment.api_level = Some(snapshot.api_level);
                self.desktop_sync_v1 = snapshot.desktop_sync_v1;
                enrollment.last_sync = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .ok()
                    .map(|d| d.as_secs());
                self.own_device_public_key = if snapshot.desktop_sync_v1 {
                    device_public_key
                } else {
                    None
                };
                if snapshot.desktop_sync_v1 {
                    self.device_signing_keys = device_keys;
                    self.pending_type3 = pending_type3;
                }
                self.last_error = None;
                Ok(snapshot)
            }
            Err(error) => {
                self.last_error = Some(error);
                Err(error)
            }
        }
    }

    /// Creates the current enrollment's format-3 encryptor.
    pub fn desktop_inventory_encryptor(&self) -> Result<Encryptor, Error> {
        let enrollment = self.enrollment.as_ref().ok_or(Error::NotRegistered)?;
        Encryptor::new(&*enrollment._secrets.inventory_key(), 0).map_err(|_| Error::InvalidInput)
    }

    /// Computes a keyed digest for local snapshot deduplication. SQLite stores
    /// this marker, never a dictionary-testable hash of the app set.
    pub fn desktop_inventory_snapshot_digest(&self, plaintext: &[u8]) -> Result<String, Error> {
        let enrollment = self.enrollment.as_ref().ok_or(Error::NotRegistered)?;
        let key = enrollment._secrets.inventory_key();
        let digest = hmac_sha256(
            &*key,
            &[
                b"TimeLimit desktop inventory snapshot digest v1\0",
                plaintext,
            ],
        );
        Ok(hex_bytes(&digest))
    }

    pub fn push_windows_inventory(
        &mut self,
        transport: &impl Transport,
        store: &mut Store,
        apps: Vec<(String, String)>,
    ) -> Result<(), Error> {
        use timelimit_inventory::android_snapshot::{encrypt, App, Recommendation, Snapshot};
        let enrollment = self.enrollment.as_ref().ok_or(Error::NotRegistered)?;
        let binding = &enrollment.policy_binding;
        if !self.desktop_sync_v1
            || self.own_device_public_key != Some(Some(enrollment._secrets.signing_public_key()))
        {
            return Err(Error::DesktopSyncUnavailable);
        }
        if !store
            .pending_desktop_actions(binding)
            .map_err(|_| Error::Transport)?
            .is_empty()
        {
            return self.transmit_desktop_outbox(transport, store);
        }
        let plaintext = serde_json::to_vec(&apps).map_err(|_| Error::InvalidInput)?;
        if apps.is_empty()
            || apps.len() > MAX_DESKTOP_INVENTORY_APPS
            || plaintext.len() > MAX_DESKTOP_INVENTORY_BYTES
        {
            return Err(Error::InvalidInput);
        }
        let digest = self.desktop_inventory_snapshot_digest(&plaintext)?;
        if store
            .encrypted_inventory_matches(binding, &digest)
            .map_err(|_| Error::Transport)?
        {
            return Ok(());
        }
        let mut snapshot = Snapshot::default();
        for (package_name, title) in apps {
            if !package_name.starts_with("windows.app.x")
                || title.is_empty()
                || title.len() > 256
                || title.chars().any(char::is_control)
            {
                return Err(Error::InvalidInput);
            }
            snapshot.apps.push(App {
                package_name,
                title,
                is_launchable: true,
                recommendation: Recommendation::None,
            });
        }
        let counter = store
            .reserve_inventory_counter()
            .map_err(|_| Error::Transport)?;
        let encrypted = encrypt(
            &*android_inventory_key(&enrollment._secrets, 1),
            0,
            counter,
            &snapshot,
        )
        .map_err(|_| Error::InvalidInput)?;
        let diff = timelimit_inventory::android_snapshot::encrypt_empty_diff(
            &*android_inventory_key(&enrollment._secrets, 2),
            0,
            counter,
            0,
            counter,
        )
        .map_err(|_| Error::InvalidInput)?;
        let action = canonical_action(
            json!({"type":"UPDATE_INSTALLED_APPS","b":BASE64.encode(encrypted),"d":BASE64.encode(diff),"w":false}),
        )?;
        if store
            .queue_encrypted_inventory_snapshot(binding, &action, &digest)
            .map_err(|_| Error::Transport)?
            .is_some()
        {
            self.transmit_desktop_outbox(transport, store)?;
        }
        Ok(())
    }

    /// Encrypts and queues a complete bounded desktop inventory snapshot. The
    /// counter reservation commits before encryption; a lost response reuses
    /// immutable outbox bytes. Callers retain the cumulative app set locally.
    pub fn push_desktop_inventory_snapshot(
        &mut self,
        transport: &impl Transport,
        store: &mut Store,
        encryptor: &Encryptor,
        observations: Vec<ObservedDesktopApp>,
    ) -> Result<(), Error> {
        let enrollment_binding = self
            .enrollment
            .as_ref()
            .ok_or(Error::NotRegistered)?
            .policy_binding
            .clone();
        if !self.desktop_sync_v1 {
            return Err(Error::DesktopSyncUnavailable);
        }
        let pending = store
            .pending_desktop_actions(&enrollment_binding)
            .map_err(|_| Error::Transport)?;
        // A capability registration may have lost its reply. Flush the exact
        // status action first, then retain this observation in a new inventory
        // action. An existing inventory outbox is retried instead: never
        // replace it with a newer observation before its receipt arrives.
        let capability_only = pending.len() == 1 && pending[0].payload == desktop_status_action()?;
        if !pending.is_empty() {
            self.transmit_desktop_outbox(transport, store)?;
            if !capability_only {
                return Ok(());
            }
        }
        let observations: Vec<_> = observations
            .into_iter()
            .map(|observation| {
                Ok(ObservedDesktopApp {
                    canonical_id: canonical_macos_inventory_id(&observation.canonical_id)
                        .ok_or(Error::InvalidInput)?,
                    display_name: observation.display_name,
                })
            })
            .collect::<Result<_, Error>>()?;
        if !valid_desktop_inventory(&observations) {
            return Err(Error::InvalidInput);
        }
        // The format is intentionally small and versioned. Raw paths, PIDs,
        // credentials, and observer evidence stay local.
        let plaintext = canonical_action(json!({
            "format": 3,
            "platform": "desktop",
            "apps": observations.iter().map(|app| json!({ "id": app.canonical_id, "displayName": app.display_name })).collect::<Vec<_>>()
        }))?;
        let digest = self.desktop_inventory_snapshot_digest(&plaintext)?;
        if store
            .desktop_inventory_snapshot_matches(&enrollment_binding, &digest)
            .map_err(|_| Error::Transport)?
        {
            return Ok(());
        }
        let counter = store
            .reserve_inventory_counter()
            .map_err(|_| Error::Transport)?;
        let ciphertext = encryptor
            .encrypt(counter, &plaintext)
            .map_err(|_| Error::Transport)?;
        store
            .queue_desktop_inventory_snapshot(
                &enrollment_binding,
                &desktop_status_action()?,
                &inventory_action(&ciphertext)?,
                &digest,
            )
            .map_err(|_| Error::Transport)?;

        self.transmit_desktop_outbox(transport, store)
    }

    /// Durably queues one caller-supplied daily usage delta in milliseconds.
    /// Delivery is retried from the stored outbox by sync; this method never
    /// sends, so a transport error cannot make callers enqueue the delta again.
    /// The macOS runtime calls this after its native accounting path supplies
    /// a bounded, fully eligible interval; this method never observes apps or
    /// decides whether caller-supplied usage is permitted.
    pub fn queue_supplied_daily_usage_delta(
        &mut self,
        store: &mut Store,
        category_id: &str,
        day_epoch: u64,
        interval_id: &str,
        used_ms: u64,
        extra_ms: u64,
    ) -> Result<u64, Error> {
        let binding = self
            .enrollment
            .as_ref()
            .ok_or(Error::NotRegistered)?
            .policy_binding
            .clone();
        let action = encode_add_used_time_v2(category_id, day_epoch, used_ms, extra_ms)?;
        store
            .commit_supplied_daily_usage_delta(
                &binding,
                category_id,
                day_epoch,
                interval_id,
                used_ms,
                extra_ms,
                &action,
            )
            .map_err(|error| match error {
                timelimit_store::Error::DuplicateInterval => Error::DuplicateUsageDelta,
                _ => Error::Transport,
            })
    }

    /// Queue the exact ordered session action with its durable local replay
    /// record. This does not activate unsupported session policies.
    pub fn queue_supplied_session_usage_delta(
        &mut self,
        store: &mut Store,
        category_id: &str,
        day_epoch: u64,
        interval_id: &str,
        used_ms: u64,
        extra_ms: u64,
        trusted_timestamp_ms: u64,
        slots: &[SessionDurationSlot],
    ) -> Result<u64, Error> {
        let binding = self
            .enrollment
            .as_ref()
            .ok_or(Error::NotRegistered)?
            .policy_binding
            .clone();
        if slots.is_empty() {
            return Err(Error::InvalidInput);
        }
        let action = encode_add_used_time_v2_with_sessions(
            category_id,
            day_epoch,
            used_ms,
            extra_ms,
            trusted_timestamp_ms,
            slots,
        )?;
        store
            .commit_supplied_session_usage_delta(
                &binding,
                category_id,
                day_epoch,
                interval_id,
                used_ms,
                extra_ms,
                &action,
            )
            .map_err(|error| match error {
                timelimit_store::Error::DuplicateInterval => Error::DuplicateUsageDelta,
                _ => Error::Transport,
            })
    }

    /// Registers the persisted desktop capability before a format-3 key is
    /// available. This contains no inventory or local identity.
    pub fn register_desktop_capability(
        &mut self,
        transport: &impl Transport,
        store: &mut Store,
    ) -> Result<(), Error> {
        let enrollment_binding = self
            .enrollment
            .as_ref()
            .ok_or(Error::NotRegistered)?
            .policy_binding
            .clone();
        if store
            .pending_desktop_actions(&enrollment_binding)
            .map_err(|_| Error::Transport)?
            .is_empty()
        {
            store
                .queue_desktop_action(&enrollment_binding, &desktop_status_action()?)
                .map_err(|_| Error::Transport)?;
        }
        self.transmit_desktop_outbox(transport, store)
    }

    /// Publish the enrollment-bound key only after a supported full pull says
    /// this device has no key. A receipt records delivery, never trust; a later
    /// pull must return the exact key before this returns `true`.
    pub fn publish_device_public_key(
        &mut self,
        transport: &impl Transport,
        store: &mut Store,
    ) -> Result<bool, Error> {
        let enrollment = self.enrollment.as_ref().ok_or(Error::NotRegistered)?;
        let binding = enrollment.policy_binding.clone();
        let expected = enrollment._secrets.signing_public_key();
        match self.own_device_public_key {
            Some(Some(actual)) if actual == expected => return Ok(true),
            Some(Some(_)) => return Err(Error::InvalidResponse),
            Some(None) => (),
            None => return Err(Error::DesktopSyncUnavailable),
        }
        let action = canonical_action(json!({
            "type": "UPLOAD_DEVICE_PUBLIC_KEY",
            "key": BASE64.encode(expected)
        }))?;

        // Resolve every uncertain older action before allocating a new number.
        let pending = store
            .pending_desktop_actions(&binding)
            .map_err(|_| Error::Transport)?;
        if !pending.is_empty() {
            let includes_key = pending.iter().any(|item| item.payload == action);
            self.transmit_desktop_outbox(transport, store)?;
            if includes_key {
                self.public_key_upload_receipt = Some(binding);
                return Ok(false);
            }
        }
        if self.public_key_upload_receipt.as_deref() == Some(binding.as_str()) {
            return Ok(false);
        }
        store
            .queue_desktop_action(&binding, &action)
            .map_err(|_| Error::Transport)?;
        self.transmit_desktop_outbox(transport, store)?;
        self.public_key_upload_receipt = Some(binding);
        Ok(false)
    }

    fn consume_inventory_requests(
        &mut self,
        store: &mut Store,
        transport: &impl Transport,
    ) -> Result<(), Error> {
        let binding = self
            .enrollment
            .as_ref()
            .ok_or(Error::NotRegistered)?
            .policy_binding
            .clone();
        if !store
            .pending_desktop_actions(&binding)
            .map_err(|_| Error::Transport)?
            .is_empty()
        {
            // The caller already made this sync turn's send attempt. Do not
            // allocate new replies behind an uncertain request on a retry.
            return Err(Error::Transport);
        }
        let enrollment = self.enrollment.as_ref().ok_or(Error::NotRegistered)?;
        let own_id = enrollment.own_device_id.clone();
        let secrets = &enrollment._secrets;
        // desktopSync filters the server queue to type 3. Once an enrollment
        // publishes Android inventory, use only its type 1/2 stream for the
        // durable cursor. Never replace policy or signing keys with this pull.
        let android = store
            .has_encrypted_inventory(&binding)
            .map_err(|_| Error::Transport)?;
        if android {
            let cursor = store
                .key_request_cursor(&binding)
                .map_err(|_| Error::Transport)?;
            let data = request_pull_status(transport, &enrollment.server, json!({
                "deviceAuthToken": enrollment.token.as_str(),
                "status": {"clientLevel":4,"devices":"","apps":{},"categories":{},"users":"","kri":cursor}
            })).map_err(|_| Error::Transport)?;
            self.pending_type3 = parse_type3_requests(data.get("krq"))?;
        }
        for request in &self.pending_type3 {
            let cursor = store
                .key_request_cursor(&binding)
                .map_err(|_| Error::Transport)?;
            if request.server_sequence <= cursor {
                continue;
            }
            if android
                && (!matches!(request.data_type, 1 | 2)
                    || request.device_id.as_deref() != Some(own_id.as_str())
                    || request.category_id.is_some())
            {
                store
                    .commit_key_request_progress(&binding, request.server_sequence, None, None)
                    .map_err(|_| Error::Transport)?;
                continue;
            }
            let Some(sender_key) = self.device_signing_keys.get(&request.sender_id) else {
                // Keep this and every later request for the next full pull.
                break;
            };
            let request_view = Type3KeyRequest {
                server_sequence_number: request.server_sequence,
                sender_sequence_number: request.sender_sequence as i64,
                device_id: request.device_id.as_deref(),
                category_id: request.category_id.as_deref(),
                data_type: request.data_type,
                temp_key: &request.temp_key,
                signature: &request.signature,
            };
            let authenticated = authenticate_type3_request(sender_key, &request_view).is_ok();
            if authenticated {
                let previous = store
                    .key_request_sender_high_water(&binding, &request.sender_id)
                    .map_err(|_| Error::Transport)?;
                if previous.is_some_and(|sequence| request.sender_sequence <= sequence) {
                    store
                        .commit_key_request_progress(&binding, request.server_sequence, None, None)
                        .map_err(|_| Error::Transport)?;
                    continue;
                }
                let response = if android {
                    timelimit_keyexchange::respond_to_android_request(
                        secrets,
                        &own_id,
                        sender_key,
                        request_view,
                        &android_inventory_key(secrets, request.data_type),
                    )
                } else {
                    respond_to_type3_request(secrets, &own_id, sender_key, request_view)
                };
                if let Ok(response) = response {
                    let action = canonical_action(json!({
                        "type": "REPLY_TO_KEY_REQUEST",
                        "rsn": response.request_server_sequence_number,
                        "tempKey": BASE64.encode(response.temp_key),
                        "encryptedKey": BASE64.encode(response.encrypted_key),
                        "signature": BASE64.encode(response.signature)
                    }))?;
                    store
                        .commit_key_request_progress(
                            &binding,
                            request.server_sequence,
                            Some((&request.sender_id, request.sender_sequence)),
                            Some(&action),
                        )
                        .map_err(|_| Error::Transport)?;
                    continue;
                }
                // Authenticated but unsupported target/type/category or an
                // unusable low-order key: consume safely and remember replay.
                store
                    .commit_key_request_progress(
                        &binding,
                        request.server_sequence,
                        Some((&request.sender_id, request.sender_sequence)),
                        None,
                    )
                    .map_err(|_| Error::Transport)?;
            } else {
                // Invalid signature is a server-listed reject; it cannot pin
                // later requests or manufacture a sender replay watermark.
                store
                    .commit_key_request_progress(&binding, request.server_sequence, None, None)
                    .map_err(|_| Error::Transport)?;
            }
        }
        Ok(())
    }

    fn transmit_desktop_outbox(
        &mut self,
        transport: &impl Transport,
        store: &mut Store,
    ) -> Result<(), Error> {
        let enrollment = self.enrollment.as_ref().ok_or(Error::NotRegistered)?;
        let batch = store
            .desktop_inflight_batch(&enrollment.policy_binding, MAX_DESKTOP_ACTIONS_PER_REQUEST)
            .map_err(|_| Error::Transport)?;
        let target = batch.last().ok_or(Error::Transport)?;
        let id = target.action_number.to_string();
        let payload_sha256 = checkpoint_hash(&target.payload);
        let actions = batch
            .iter()
            .map(|item| {
                let encoded_action =
                    std::str::from_utf8(&item.payload).map_err(|_| Error::InvalidResponse)?;
                Ok(json!({
                    "encodedAction": encoded_action,
                    "sequenceNumber": item.action_number,
                    "integrity": "",
                    "type": "appLogic",
                    "userId": ""
                }))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let mut body = json!({
            "deviceAuthToken": enrollment.token.as_str(),
            "actions": actions,
        });
        #[cfg(target_os = "windows")]
        let standard_upload = self.android_standard_upload;
        #[cfg(not(target_os = "windows"))]
        let standard_upload = false;
        if !standard_upload {
            body["desktopCheckpoint"] = json!({ "id": id, "payloadSha256": payload_sha256 });
        }
        let response: Value = request(transport, &enrollment.server, "sync/push-actions", body)?;
        match response.get("shouldDoFullSync").and_then(Value::as_bool) {
            Some(false) => {}
            Some(true) if standard_upload => {
                store
                    .quarantine_android_conflict(&enrollment.policy_binding, &batch)
                    .map_err(|_| Error::Transport)?;
                return Ok(());
            }
            Some(true) => return Err(Error::DesktopSyncUnavailable),
            None => return Err(Error::InvalidResponse),
        }
        if !standard_upload {
            let receipt = response
                .get("desktopReceipt")
                .and_then(Value::as_object)
                .ok_or(Error::InvalidResponse)?;
            let receipt_id = receipt.get("id").and_then(Value::as_str);
            let receipt_hash = receipt.get("payloadSha256").and_then(Value::as_str);
            let accepted = receipt.get("acceptedThrough").and_then(Value::as_u64);
            if receipt.len() != 3
                || receipt_id != Some(id.as_str())
                || receipt_hash != Some(payload_sha256.as_str())
                || accepted != Some(target.action_number)
            {
                return Err(Error::InvalidResponse);
            }
        }
        store
            .acknowledge_desktop_batch(&enrollment.policy_binding, &batch)
            .map_err(|_| Error::Transport)?;
        self.last_error = None;
        Ok(())
    }
}

fn valid_token(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// `Some(None)` means a complete supported list contained exactly one own
/// record and that record omitted `pk`. `None` means unavailable or malformed.
#[cfg(test)]
fn parse_own_device_public_key(
    value: Option<&Value>,
    own_device_id: &str,
) -> Option<Option<[u8; 32]>> {
    parse_device_signing_keys(value, own_device_id).ok()?.0
}

fn parse_device_signing_keys(
    value: Option<&Value>,
    own_device_id: &str,
) -> Result<
    (
        Option<Option<[u8; 32]>>,
        std::collections::HashMap<String, [u8; 32]>,
    ),
    Error,
> {
    let Some(value) = value else {
        return Ok((None, std::collections::HashMap::new()));
    };
    let devices = value.as_object().ok_or(Error::InvalidResponse)?;
    let version_valid = match devices.get("version") {
        Some(Value::String(version)) => {
            version.len() == 4 && version.bytes().all(|b| b.is_ascii_alphanumeric())
        }
        Some(value) => safe_number(Some(value)).is_ok(),
        None => false,
    };
    if !version_valid {
        return Err(Error::InvalidResponse);
    }
    let records = devices
        .get("data")
        .and_then(Value::as_array)
        .ok_or(Error::InvalidResponse)?;
    if records.len() > 8192 {
        return Err(Error::InvalidResponse);
    }
    let mut own_key = None;
    let mut own_count = 0;
    let mut seen = HashSet::new();
    let mut signing_keys = std::collections::HashMap::new();
    for record in records {
        let record = record.as_object().ok_or(Error::InvalidResponse)?;
        let device_id = record
            .get("deviceId")
            .and_then(Value::as_str)
            .ok_or(Error::InvalidResponse)?;
        if !valid_device_id(device_id) {
            return Err(Error::InvalidResponse);
        }
        if !seen.insert(device_id.to_owned()) {
            return Err(Error::InvalidResponse);
        }
        if device_id == own_device_id {
            own_count += 1;
            if own_count != 1 {
                return Err(Error::InvalidResponse);
            }
            own_key = Some(match record.get("pk") {
                None => None,
                Some(Value::String(encoded)) => {
                    let decoded = BASE64.decode(encoded).map_err(|_| Error::InvalidResponse)?;
                    Some(decoded.try_into().map_err(|_| Error::InvalidResponse)?)
                }
                Some(_) => return Err(Error::InvalidResponse),
            });
        }
        if let Some(Value::String(encoded)) = record.get("pk") {
            if let Ok(decoded) = BASE64.decode(encoded) {
                if let Ok(key) = <[u8; 32]>::try_from(decoded) {
                    signing_keys.insert(device_id.to_owned(), key);
                }
            }
        }
    }
    if own_count == 1 {
        Ok((own_key, signing_keys))
    } else {
        Err(Error::InvalidResponse)
    }
}

#[cfg(any(test, target_os = "windows"))]
fn parse_android_windows_policy(
    data: &Value,
    device_id: &str,
) -> Result<(PolicySnapshot, Option<String>), Error> {
    let full_version = safe_number(data.get("fullVersion"))?;
    let api_level = safe_number(data.get("apiLevel"))?;
    let unsupported = || PolicySnapshot {
        full_version,
        api_level,
        health: PolicyHealth::UnsupportedPolicy,
        desktop_sync_v1: has_supported_desktop_sync(data.get("desktopSync")),
        policy: CachedPolicy { categories: vec![] },
        clock_sample: None,
        reconcile_through: None,
        captured_usage_frontier: None,
    };
    let devices = array(data.pointer("/devices/data"))?;
    let mut matching = devices.iter().filter(|d| d["deviceId"] == device_id);
    let Some(device) = matching.next() else {
        return Ok((unsupported(), None));
    };
    if matching.next().is_some() {
        return Err(Error::InvalidResponse);
    }
    let child_id = match family_scoped_id(device.get("currentUserId")) {
        Ok(id) => id,
        Err(_) => return Ok((unsupported(), None)),
    };
    let users = array(data.pointer("/users/data"))?;
    let mut matching = users.iter().filter(|u| u["id"] == child_id);
    let Some(child) = matching.next() else {
        return Ok((unsupported(), None));
    };
    if matching.next().is_some() {
        return Err(Error::InvalidResponse);
    }
    let timezone = text(child.get("timeZone"))?;
    if child["type"] != "child"
        || child["disableLimitsUntil"] != 0
        || child["flags"] != 0
        || child["categoryForNotAssignedApps"] != ""
        || child["blockedTimes"] != ""
        || (child["relaxPrimaryDevice"] != true && child["currentDevice"] != device_id)
        || !clock::valid_time_zone(timezone)
    {
        return Ok((unsupported(), None));
    }
    let bases: Vec<Value> = match data.get("categoryBase") {
        Some(value) => array(Some(value))?
            .iter()
            .filter(|c| c["childId"] == child_id)
            .cloned()
            .collect(),
        None => vec![],
    };
    let ids = category_ids(&bases)?;
    if ids.len() != bases.len() {
        return Err(Error::InvalidResponse);
    }
    let groups = |key| -> Result<Vec<Value>, Error> {
        match data.get(key) {
            Some(value) => Ok(array(Some(value))?
                .iter()
                .filter(|g| g["categoryId"].as_str().is_some_and(|id| ids.contains(id)))
                .cloned()
                .collect()),
            None if ids.is_empty() => Ok(vec![]),
            None => Err(Error::InvalidResponse),
        }
    };
    let descriptor = json!({
        "version":1, "deviceId":device_id, "childId":child_id,
        "categoryBase":bases, "assignments":[], "rules":groups("rules")?, "usedTimes":groups("usedTimes")?
    });
    let mut snapshot = parse_desktop_policy(&descriptor, full_version, api_level)?;
    snapshot.desktop_sync_v1 = has_supported_desktop_sync(data.get("desktopSync"));
    if snapshot.health == PolicyHealth::UnsupportedPolicy {
        return Ok((snapshot, None));
    }
    if !snapshot.policy.categories.is_empty() {
        if data.get("categoryApp").is_none() {
            return Err(Error::InvalidResponse);
        }
        merge_windows_assignments(&mut snapshot.policy, data, device_id)?;
        snapshot.health = PolicyHealth::Ready;
    }
    Ok((snapshot, Some(timezone.to_owned())))
}

#[cfg(any(test, target_os = "windows"))]
fn apply_windows_snapshot(
    snapshot: &mut PolicySnapshot,
    data: &Value,
    device: &str,
) -> Result<(), Error> {
    // A valid typed policy with no native assignments starts inactive.
    // Only a timed, supported snapshot can acquire Android-side mappings.
    if snapshot.clock_sample.is_none() || snapshot.health == PolicyHealth::UnsupportedPolicy {
        return Ok(());
    }
    merge_windows_assignments(&mut snapshot.policy, data, device)?;
    if snapshot
        .policy
        .categories
        .iter()
        .flat_map(|c| &c.desktop_apps)
        .any(|app| app.platform == DesktopPlatform::Windows && app.device_id == device)
    {
        snapshot.health = PolicyHealth::Ready;
    }
    Ok(())
}

#[cfg(any(test, target_os = "windows"))]
fn merge_windows_assignments(
    policy: &mut CachedPolicy,
    data: &Value,
    device: &str,
) -> Result<(), Error> {
    // The full response spans the family, but the verified desktop policy
    // contains only the assigned child's categories. Prefer native mappings.
    if policy
        .categories
        .iter()
        .flat_map(|c| &c.desktop_apps)
        .any(|app| app.platform == DesktopPlatform::Windows)
    {
        return Ok(());
    }
    let Some(rows) = data.get("categoryApp") else {
        return Ok(());
    };
    let rows = array(Some(rows))?;
    if rows.len() > MAX_ITEMS {
        return Err(Error::InvalidResponse);
    }
    let selected = rows
        .iter()
        .filter(|row| {
            policy
                .categories
                .iter()
                .any(|c| row["categoryId"] == c.category_id)
        })
        .cloned()
        .collect();
    apply_windows_category_apps(policy, &Value::Array(selected), device)
}

fn parse_type3_requests(value: Option<&Value>) -> Result<Vec<PendingType3>, Error> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let requests = value.as_array().ok_or(Error::InvalidResponse)?;
    if requests.len() > 32 {
        return Err(Error::InvalidResponse);
    }
    let mut parsed = Vec::with_capacity(requests.len());
    let mut previous = 0;
    for value in requests {
        let item = value.as_object().ok_or(Error::InvalidResponse)?;
        if item.keys().any(|key| {
            !matches!(
                key.as_str(),
                "srvSeq"
                    | "senId"
                    | "senSeq"
                    | "deviceId"
                    | "categoryId"
                    | "type"
                    | "tempKey"
                    | "signature"
            )
        }) {
            return Err(Error::InvalidResponse);
        }
        let server_sequence =
            safe_number(item.get("srvSeq")).map_err(|_| Error::InvalidResponse)?;
        let sender_sequence =
            safe_number(item.get("senSeq")).map_err(|_| Error::InvalidResponse)?;
        let sender_id = item
            .get("senId")
            .and_then(Value::as_str)
            .ok_or(Error::InvalidResponse)?;
        if server_sequence == 0
            || server_sequence <= previous
            || server_sequence > MAX_SAFE_INTEGER
            || sender_sequence > MAX_SAFE_INTEGER
            || !valid_device_id(sender_id)
            || item.len() < 6
            || item.len() > 8
        {
            return Err(Error::InvalidResponse);
        }
        previous = server_sequence;
        let device_id = item
            .get("deviceId")
            .map(|v| v.as_str().map(str::to_owned).ok_or(Error::InvalidResponse))
            .transpose()?;
        let category_id = item
            .get("categoryId")
            .map(|v| v.as_str().map(str::to_owned).ok_or(Error::InvalidResponse))
            .transpose()?;
        if device_id.as_ref().is_some_and(|s| s.len() > 256)
            || category_id.as_ref().is_some_and(|s| s.len() > 256)
        {
            return Err(Error::InvalidResponse);
        }
        let data_type = item
            .get("type")
            .and_then(Value::as_i64)
            .and_then(|v| i32::try_from(v).ok())
            .ok_or(Error::InvalidResponse)?;
        let temp_key = item
            .get("tempKey")
            .and_then(Value::as_str)
            .ok_or(Error::InvalidResponse)?;
        let signature = item
            .get("signature")
            .and_then(Value::as_str)
            .ok_or(Error::InvalidResponse)?;
        if temp_key.len() > 256 || signature.len() > 256 {
            return Err(Error::InvalidResponse);
        }
        parsed.push(PendingType3 {
            server_sequence,
            sender_id: sender_id.to_owned(),
            sender_sequence,
            device_id,
            category_id,
            data_type,
            temp_key: BASE64
                .decode(temp_key)
                .map_err(|_| Error::InvalidResponse)?,
            signature: BASE64
                .decode(signature)
                .map_err(|_| Error::InvalidResponse)?,
        });
    }
    Ok(parsed)
}

fn valid_device_id(value: &str) -> bool {
    value.len() == 6 && value.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// Stable non-secret keyring-item identifier for a credential.
pub fn credential_id(credential: &str) -> String {
    format!("{:x}", Sha256::digest(credential.as_bytes()))
}

fn policy_enrollment_binding(metadata: &EnrollmentMetadata) -> String {
    let mut digest = Sha256::new();
    digest.update(metadata.server_url.as_bytes());
    digest.update([0]);
    digest.update(metadata.own_device_id.as_bytes());
    digest.update([0]);
    digest.update(metadata.credential_id.as_bytes());
    format!("{:x}", digest.finalize())
}

fn valid_credential_id(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection as SqliteConnection;
    use std::cell::RefCell;
    use timelimit_keyexchange::{EnrollmentSecrets, KeyPair, KeyRequestSignedData};
    use timelimit_store::Limits;

    fn full_snapshot() -> Value {
        json!({
            "fullVersion": 1, "apiLevel": 9, "desktopSync":{"version":1}, "categoryBase": [{
                "categoryId":"cat", "childId":"child", "title":"Study", "blockedTimes":"",
                "extraTime":0, "extraTimeDay":0, "tempBlocked":false, "tempBlockTime":0,
                "version":"v", "parentCategoryId":"", "blockAllNotifications":false,
                "timeWarnings":0, "mblCharging":0, "mblMobile":0, "sort":0, "networks":[],
                "dlu":0, "flags":0, "blockNotificationDelay":0, "atw":[]
            }],
            "categoryApp":[{"categoryId":"cat","apps":[],"version":"v"}],
            "rules":[{"categoryId":"cat","version":"v","rules":[{
                "id":"rule", "extraTime":false, "dayMask":127, "maxTime":60000,
                "start":0, "end":1439, "session":0, "pause":0, "perDay":true
            }]}],
            "usedTimes":[{"categoryId":"cat","times":[],"sessionDurations":[],"version":"v"}],
            "apps":[]
        })
    }

    fn save_usage_grant(store: &mut Store, binding: &str, grant_ms: u64) {
        store
            .save_policy_snapshot(&timelimit_store::PolicySnapshot {
                enrollment_binding: binding.into(),
                full_version: 1,
                api_level: 9,
                received_at_unix_seconds: 1,
                health: timelimit_store::PolicyHealth::Ready,
                policy: CachedPolicy {
                    categories: vec![CachedCategory {
                        session_durations: vec![],
                        category_id: "ABC123".into(),
                        title: "Study".into(),
                        base_version: "b".into(),
                        assignment_version: "a".into(),
                        rules_version: "r".into(),
                        usage_version: "u".into(),
                        extra_time_ms: grant_ms,
                        extra_time_day: -1,
                        temp_blocked: false,
                        temp_block_time_ms: 0,
                        disable_limits_until_ms: 0,
                        blocked_minute_ranges: vec![],
                        assigned_apps: vec![],
                        desktop_apps: vec![],
                        rules: vec![],
                        usage: vec![CachedUsage {
                            day: 20_000,
                            used_ms: 0,
                            start_minute: 0,
                            end_minute: 1439,
                        }],
                    }],
                },
            })
            .unwrap();
    }

    #[test]
    fn extracts_complete_supported_snapshot_without_retaining_raw_payload() {
        let snapshot = parse_policy_snapshot(&full_snapshot()).unwrap();
        assert_eq!(snapshot.health, PolicyHealth::Ready);
        assert_eq!(snapshot.full_version, 1);
        assert_eq!(snapshot.policy.categories.len(), 1);
        let category = &snapshot.policy.categories[0];
        assert_eq!(category.category_id, "cat");
        assert_eq!(category.title, "Study");
        assert_eq!(category.rules[0].rule_id, "rule");
        // Snapshot has no token or raw JSON field.
        assert!(!format!("{snapshot:?}").contains("deviceAuthToken"));
    }

    #[test]
    fn rule_expiry_is_optional_and_future_expiry_is_cached() {
        let missing = parse_policy_snapshot(&full_snapshot()).unwrap();
        assert_eq!(missing.health, PolicyHealth::Ready);
        assert_eq!(missing.policy.categories[0].rules[0].expires_at_ms, None);

        let mut future = full_snapshot();
        future["rules"][0]["rules"][0]["e"] = json!(1_900_000_000_000_u64);
        let parsed = parse_policy_snapshot(&future).unwrap();
        assert_eq!(parsed.health, PolicyHealth::Ready);
        assert_eq!(
            parsed.policy.categories[0].rules[0].expires_at_ms,
            Some(1_900_000_000_000)
        );
    }

    #[test]
    fn malformed_rule_expiry_marks_snapshot_unsupported() {
        for expiry in [
            json!(0),
            json!(-1),
            json!("1900000000000"),
            json!(9_007_199_254_740_992_u64),
        ] {
            let mut value = full_snapshot();
            value["rules"][0]["rules"][0]["e"] = expiry;
            let parsed = parse_policy_snapshot(&value).unwrap();
            assert_eq!(parsed.health, PolicyHealth::UnsupportedPolicy);
        }
    }

    fn desktop_snapshot() -> Value {
        let mut legacy = full_snapshot();
        legacy["categoryBase"][0]["categoryId"] = json!("CAT123");
        legacy["categoryBase"][0]["childId"] = json!("CHD123");
        legacy["rules"][0]["categoryId"] = json!("CAT123");
        legacy["usedTimes"][0]["categoryId"] = json!("CAT123");
        json!({
            "fullVersion": 1, "apiLevel": 9, "desktopSync": {"version": 1},
            // Actual responses can also carry Android deltas; these never
            // contribute identities or category data to the typed lane.
            "categoryApp": [{"categoryId": "CAT123", "apps": ["com.android.app"], "version":"v"}],
            "devices": {"opaque": "legacy"},
            "desktopPolicy": {
                "version": 1, "deviceId": "DEV123", "childId": "CHD123",
                "categoryBase": legacy["categoryBase"], "rules": legacy["rules"],
                "usedTimes": legacy["usedTimes"],
                "assignments": [{"categoryId":"CAT123", "platform":"macos", "bundleId":"com.example.study"}]
            }
        })
    }

    #[test]
    fn typed_desktop_mapping_is_separate_and_round_trips_in_cache() {
        let snapshot = parse_policy_snapshot(&desktop_snapshot()).unwrap();
        assert_eq!(snapshot.health, PolicyHealth::Ready);
        let category = &snapshot.policy.categories[0];
        assert!(category.assigned_apps.is_empty());
        assert_eq!(
            category.desktop_apps,
            vec![CachedDesktopApp {
                platform: DesktopPlatform::Macos,
                bundle_id: "com.example.study".into(),
                device_id: "DEV123".into()
            }]
        );
        let bytes = serde_json::to_vec(&snapshot.policy).unwrap();
        assert_eq!(
            serde_json::from_slice::<CachedPolicy>(&bytes).unwrap(),
            snapshot.policy
        );
        let mut empty = desktop_snapshot();
        empty["desktopPolicy"]["assignments"] = json!([]);
        assert_eq!(
            parse_policy_snapshot(&empty).unwrap().health,
            PolicyHealth::Inactive
        );
    }

    #[test]
    fn android_windows_projection_scopes_child_and_requires_complete_groups() {
        let typed = desktop_snapshot();
        let mut data = json!({
            "fullVersion":1, "apiLevel":9,
            "devices":{"data":[{"deviceId":"DEV123","currentUserId":"CHD123"}]},
            "users":{"data":[{"id":"CHD123","type":"child","timeZone":"Europe/Berlin",
                "disableLimitsUntil":0,"flags":0,"categoryForNotAssignedApps":"",
                "blockedTimes":"","relaxPrimaryDevice":true,"currentDevice":""}]},
            "categoryBase":typed["desktopPolicy"]["categoryBase"],
            "rules":typed["desktopPolicy"]["rules"], "usedTimes":typed["desktopPolicy"]["usedTimes"],
            "categoryApp":[{"categoryId":"CAT123","version":"v1","apps":["windows.app.x6e6f74657061642e657865"]}]
        });
        let mut other = data["categoryBase"][0].clone();
        other["childId"] = json!("CHD999");
        other["categoryId"] = json!("CAT999");
        data["categoryBase"].as_array_mut().unwrap().push(other);
        let (snapshot, timezone) = parse_android_windows_policy(&data, "DEV123").unwrap();
        assert_eq!(timezone.as_deref(), Some("Europe/Berlin"));
        assert_eq!(snapshot.health, PolicyHealth::Ready);
        assert_eq!(snapshot.policy.categories.len(), 1);
        assert_eq!(
            snapshot.policy.categories[0].desktop_apps[0].bundle_id,
            "notepad.exe"
        );
        data["rules"] = json!([]);
        assert_ne!(
            parse_android_windows_policy(&data, "DEV123")
                .unwrap()
                .0
                .health,
            PolicyHealth::Ready
        );
        data["users"]["data"][0]["type"] = json!("parent");
        assert_eq!(
            parse_android_windows_policy(&data, "DEV123")
                .unwrap()
                .0
                .health,
            PolicyHealth::UnsupportedPolicy
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn standard_conflict_does_not_prevent_a_fresh_policy_pull() {
        struct Server {
            pulls: std::cell::Cell<u32>,
        }
        impl Transport for Server {
            fn post(&self, _: Url, body: Value) -> Result<HttpResponse, Error> {
                let result = if body.get("deviceAuthToken").is_none() {
                    json!({"deviceAuthToken":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","ownDeviceId":"DEV123","data":{"fullVersion":0,"apiLevel":9}})
                } else if body.get("actions").is_some() {
                    assert!(body.get("desktopCheckpoint").is_none());
                    json!({"shouldDoFullSync":true})
                } else {
                    self.pulls.set(self.pulls.get() + 1);
                    let fixture = desktop_snapshot();
                    json!({"fullVersion":1,"apiLevel":9,
                        "devices":{"version":1,"data":[{"deviceId":"DEV123","currentUserId":"CHD123"}]},
                        "users":{"data":[{"id":"CHD123","type":"child","timeZone":"Europe/Berlin",
                            "disableLimitsUntil":0,"flags":0,"categoryForNotAssignedApps":"",
                            "blockedTimes":"","relaxPrimaryDevice":true,"currentDevice":""}]},
                        "categoryBase":fixture["desktopPolicy"]["categoryBase"], "rules":fixture["desktopPolicy"]["rules"],
                        "usedTimes":fixture["desktopPolicy"]["usedTimes"],
                        "categoryApp":[{"categoryId":"CAT123","version":"v1","apps":["windows.app.x6e6f74657061642e657865"]}]
                    })
                };
                Ok(HttpResponse {
                    status: 200,
                    body: serde_json::to_vec(&result).unwrap(),
                })
            }
            fn get(&self, _: Url) -> Result<HttpResponse, Error> {
                Ok(HttpResponse {
                    status: 200,
                    body: br#"{"ms":1800000000000}"#.to_vec(),
                })
            }
        }
        let server = Server {
            pulls: std::cell::Cell::new(0),
        };
        let mut connection = Connection::new(TestStorage);
        connection
            .register(&server, "http://localhost:8080", "code", "name", "model")
            .unwrap();
        let binding = connection.policy_enrollment_binding().unwrap().to_owned();
        let mut store = Store::new(
            SqliteConnection::open_in_memory().unwrap(),
            Limits {
                max_pending: 64,
                max_payload_bytes: 800 * 1024,
            },
        )
        .unwrap();
        connection
            .queue_supplied_daily_usage_delta(&mut store, "CAT123", 20, "interval", 1000, 0)
            .unwrap();
        let mut times = [100, 150, 200, 250, 250].into_iter();
        let snapshot = connection
            .sync_with_store_and_monotonic_clock(&server, &mut store, || times.next().unwrap())
            .unwrap();
        assert_eq!(snapshot.health, PolicyHealth::Ready);
        assert_eq!(server.pulls.get(), 1);
        assert!(store.pending_desktop_actions(&binding).unwrap().is_empty());
        assert_eq!(store.android_conflict_batches(&binding).unwrap().len(), 1);
        assert_eq!(store.local_usage_effects(&binding).unwrap().len(), 1);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn standard_android_upload_acknowledges_only_unambiguous_response() {
        struct AndroidUpload(bool);
        impl Transport for AndroidUpload {
            fn post(&self, _: Url, body: Value) -> Result<HttpResponse, Error> {
                assert!(body.get("desktopCheckpoint").is_none());
                assert_eq!(body["actions"].as_array().unwrap().len(), 1);
                Ok(HttpResponse {
                    status: 200,
                    body: serde_json::to_vec(&json!({"shouldDoFullSync":self.0})).unwrap(),
                })
            }
        }
        let registration = RetryTransport::default();
        let mut connection = Connection::new(TestStorage);
        connection
            .register(
                &registration,
                "http://localhost:8080",
                "code",
                "name",
                "model",
            )
            .unwrap();
        connection.android_standard_upload = true;
        let binding = connection.policy_enrollment_binding().unwrap().to_owned();
        let mut store = Store::new(
            SqliteConnection::open_in_memory().unwrap(),
            Limits {
                max_pending: 64,
                max_payload_bytes: 800 * 1024,
            },
        )
        .unwrap();
        connection
            .queue_supplied_daily_usage_delta(&mut store, "ABC123", 20_000, "interval-1", 1_000, 0)
            .unwrap();
        connection
            .transmit_desktop_outbox(&AndroidUpload(false), &mut store)
            .unwrap();
        assert!(store.pending_desktop_actions(&binding).unwrap().is_empty());
        assert_eq!(store.local_usage_effects(&binding).unwrap().len(), 1);
        connection
            .queue_supplied_daily_usage_delta(&mut store, "ABC123", 20_000, "interval-2", 1_000, 0)
            .unwrap();
        connection
            .transmit_desktop_outbox(&AndroidUpload(true), &mut store)
            .unwrap();
        assert!(store.pending_desktop_actions(&binding).unwrap().is_empty());
        assert_eq!(store.android_conflict_batches(&binding).unwrap().len(), 1);
        assert_eq!(store.local_usage_effects(&binding).unwrap().len(), 2);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_standard_pull_uses_android_time_without_desktop_policy() {
        struct AndroidServer {
            time_ok: bool,
        }
        impl Transport for AndroidServer {
            fn post(&self, _: Url, body: Value) -> Result<HttpResponse, Error> {
                if body.get("deviceAuthToken").is_none() {
                    return Ok(HttpResponse {
                        status: 200,
                        body: serde_json::to_vec(&json!({
                            "deviceAuthToken":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                            "ownDeviceId":"DEV123", "data":{"fullVersion":0,"apiLevel":9}
                        }))
                        .unwrap(),
                    });
                }
                assert!(body["status"].get("desktopPolicy").is_none());
                let fixture = desktop_snapshot();
                let response = json!({
                    "fullVersion":1, "apiLevel":9,
                    "devices":{"version":1,"data":[{"deviceId":"DEV123","currentUserId":"CHD123"}]},
                    "users":{"data":[{"id":"CHD123","type":"child","timeZone":"Europe/Berlin",
                        "disableLimitsUntil":0,"flags":0,"categoryForNotAssignedApps":"",
                        "blockedTimes":"","relaxPrimaryDevice":true,"currentDevice":""}]},
                    "categoryBase":fixture["desktopPolicy"]["categoryBase"],
                    "rules":fixture["desktopPolicy"]["rules"], "usedTimes":fixture["desktopPolicy"]["usedTimes"],
                    "categoryApp":[{"categoryId":"CAT123","version":"v1","apps":["windows.app.x6e6f74657061642e657865"]}]
                });
                Ok(HttpResponse {
                    status: 200,
                    body: serde_json::to_vec(&response).unwrap(),
                })
            }
            fn get(&self, url: Url) -> Result<HttpResponse, Error> {
                assert_eq!(url.path(), "/time");
                if !self.time_ok {
                    return Err(Error::NetworkFailure);
                }
                Ok(HttpResponse {
                    status: 200,
                    body: br#"{"ms":1800000000000}"#.to_vec(),
                })
            }
        }
        let transport = AndroidServer { time_ok: true };
        let mut connection = Connection::new(TestStorage);
        connection
            .register(&transport, "http://localhost:8080", "code", "name", "model")
            .unwrap();
        let mut times = [100, 150, 200, 250, 250].into_iter();
        let snapshot = connection
            .sync_with_monotonic_clock(&transport, || times.next().unwrap())
            .unwrap();
        assert_eq!(snapshot.health, PolicyHealth::Ready);
        assert_eq!(
            snapshot.policy.categories[0].desktop_apps[0].bundle_id,
            "notepad.exe"
        );
        assert_eq!(
            connection.trusted_clock().unwrap().time_zone(),
            "Europe/Berlin"
        );
        let mut times = [300, 350, 400, 450].into_iter();
        connection
            .sync_with_monotonic_clock(&AndroidServer { time_ok: false }, || times.next().unwrap())
            .unwrap();
        assert!(connection.trusted_clock().is_none());
    }

    #[test]
    fn windows_mapping_activates_only_a_supported_timed_snapshot() {
        let mut data = desktop_snapshot();
        data["desktopPolicy"]["assignments"] = json!([]);
        data["categoryApp"][0]["apps"] = json!(["windows.app.x6e6f74657061642e657865"]);
        let mut legacy = parse_policy_snapshot(&data).unwrap();
        apply_windows_snapshot(&mut legacy, &data, "DEV123").unwrap();
        assert_eq!(legacy.health, PolicyHealth::Inactive);
        data["desktopPolicy"]["version"] = json!(2);
        data["desktopPolicy"]["timeZone"] = json!("Europe/Berlin");
        data["desktopPolicy"]["serverTimeMs"] = json!(1_800_000_000_000_u64);
        let mut timed = parse_policy_snapshot(&data).unwrap();
        assert_eq!(timed.health, PolicyHealth::Inactive);
        apply_windows_snapshot(&mut timed, &data, "DEV123").unwrap();
        assert_eq!(timed.health, PolicyHealth::Ready);
        assert_eq!(
            timed.policy.categories[0].desktop_apps[0].bundle_id,
            "notepad.exe"
        );
    }

    #[test]
    fn windows_sync_filters_other_children_and_preserves_native_assignments() {
        let mut policy = parse_policy_snapshot(&desktop_snapshot()).unwrap().policy;
        let data = json!({"categoryApp":[
            {"categoryId":"CAT123","version":"v1","apps":["windows.app.x6e6f74657061642e657865"]},
            {"categoryId":"CAT456","version":"v1","apps":["windows.app.x6261642e657865"]}
        ]});
        merge_windows_assignments(&mut policy, &data, "DEV123").unwrap();
        assert!(policy.categories[0]
            .desktop_apps
            .iter()
            .any(|a| a.bundle_id == "notepad.exe"));
        let before = policy.clone();
        merge_windows_assignments(&mut policy, &json!({"categoryApp":[]}), "DEV123").unwrap();
        assert_eq!(policy, before);
    }

    #[test]
    fn windows_category_app_adapter_replaces_and_rejects_atomically() {
        let mut policy = parse_policy_snapshot(&desktop_snapshot()).unwrap().policy;
        let assignment = json!([{"categoryId":"CAT123", "version":"v1", "apps":["com.android.app", "windows.app.x6e6f74657061642e657865"]}]);
        apply_windows_category_apps(&mut policy, &assignment, "DEV123").unwrap();
        assert!(policy.categories[0]
            .desktop_apps
            .iter()
            .any(|app| app.platform == DesktopPlatform::Windows && app.bundle_id == "notepad.exe"));
        let before = policy.clone();
        for bad in [
            "windows.app.x",
            "windows.app.x6",
            "windows.app.xFF",
            "windows.app.xff",
            "windows.app.x4e6f74657061642e657865",
            "windows.app.x2e657865",
        ] {
            let invalid = json!([{"categoryId":"CAT123", "version":"v2", "apps":[bad]}]);
            assert_eq!(
                apply_windows_category_apps(&mut policy, &invalid, "DEV123"),
                Err(Error::InvalidResponse)
            );
            assert_eq!(policy, before);
        }
        assert_eq!(
            apply_windows_category_apps(&mut policy, &json!([]), "DEV123"),
            Err(Error::InvalidResponse)
        );
        let duplicate = json!([{"categoryId":"CAT123", "version":"v2", "apps":["windows.app.x6e6f74657061642e657865", "windows.app.x6e6f74657061642e657865"]}]);
        assert_eq!(
            apply_windows_category_apps(&mut policy, &duplicate, "DEV123"),
            Err(Error::InvalidResponse)
        );
        apply_windows_category_apps(
            &mut policy,
            &json!([{"categoryId":"CAT123", "version":"v3", "apps":[]}]),
            "DEV123",
        )
        .unwrap();
        assert_eq!(policy.categories[0].desktop_apps.len(), 1);
        assert_eq!(
            policy.categories[0].desktop_apps[0].platform,
            DesktopPlatform::Macos
        );
        assert_eq!(policy.categories[0].assignment_version, "v3");
    }

    #[test]
    fn windows_desktop_mapping_accepts_canonical_executable_ids() {
        let mut snapshot = desktop_snapshot();
        snapshot["desktopPolicy"]["assignments"] = json!([
            {"categoryId":"CAT123", "platform":"windows", "bundleId":"notepad.exe"}
        ]);
        let parsed = parse_policy_snapshot(&snapshot).unwrap();
        assert_eq!(parsed.health, PolicyHealth::Ready);
        assert_eq!(
            parsed.policy.categories[0].desktop_apps,
            vec![CachedDesktopApp {
                platform: DesktopPlatform::Windows,
                bundle_id: "notepad.exe".into(),
                device_id: "DEV123".into()
            }]
        );
        assert_eq!(
            canonical_windows_app_id("win:Notepad.EXE").as_deref(),
            Some("notepad.exe")
        );
        assert_eq!(
            canonical_windows_inventory_id("notepad.exe").as_deref(),
            Some("win:notepad.exe")
        );

        for invalid in [
            "C:\\Windows\\notepad.exe",
            "notepad",
            "Notepad.exe",
            "notepad!.exe",
        ] {
            snapshot["desktopPolicy"]["assignments"][0]["bundleId"] = json!(invalid);
            assert_eq!(
                parse_policy_snapshot(&snapshot).unwrap().health,
                PolicyHealth::UnsupportedPolicy
            );
        }
    }

    #[test]
    fn typed_category_exceptions_are_cached_but_legacy_remains_unsupported() {
        let mut typed = desktop_snapshot();
        typed["desktopPolicy"]["categoryBase"][0]["tempBlocked"] = json!(true);
        typed["desktopPolicy"]["categoryBase"][0]["tempBlockTime"] = json!(1_900_000_000_000_u64);
        typed["desktopPolicy"]["categoryBase"][0]["dlu"] = json!(1_900_000_000_001_u64);
        let parsed = parse_policy_snapshot(&typed).unwrap();
        assert_eq!(parsed.health, PolicyHealth::Ready);
        let category = &parsed.policy.categories[0];
        assert!(category.temp_blocked);
        assert_eq!(category.temp_block_time_ms, 1_900_000_000_000);
        assert_eq!(category.disable_limits_until_ms, 1_900_000_000_001);

        let mut legacy = full_snapshot();
        legacy["categoryBase"][0]["tempBlocked"] = json!(true);
        legacy["categoryBase"][0]["tempBlockTime"] = json!(1_900_000_000_000_u64);
        legacy["categoryBase"][0]["dlu"] = json!(1_900_000_000_001_u64);
        assert_eq!(
            parse_policy_snapshot(&legacy).unwrap().health,
            PolicyHealth::UnsupportedPolicy
        );

        typed["desktopPolicy"]["categoryBase"][0]["tempBlockTime"] =
            json!(9_007_199_254_740_992_u64);
        assert_eq!(parse_policy_snapshot(&typed), Err(Error::InvalidResponse));

        typed["desktopPolicy"]["categoryBase"][0]["tempBlockTime"] = json!(0);
        typed["desktopPolicy"]["categoryBase"][0]["dlu"] = json!(-1);
        assert_eq!(parse_policy_snapshot(&typed), Err(Error::InvalidResponse));

        typed["desktopPolicy"]["categoryBase"][0]
            .as_object_mut()
            .unwrap()
            .remove("tempBlocked");
        assert_eq!(parse_policy_snapshot(&typed), Err(Error::InvalidResponse));
    }

    #[test]
    fn category_extra_grant_accepts_sentinel_and_day_scope_but_rejects_bad_days() {
        let mut typed = desktop_snapshot();
        typed["desktopPolicy"]["categoryBase"][0]["extraTime"] = json!(5_000);
        typed["desktopPolicy"]["categoryBase"][0]["extraTimeDay"] = json!(-1);
        let parsed = parse_policy_snapshot(&typed).unwrap();
        assert_eq!(parsed.health, PolicyHealth::Ready);
        let category = &parsed.policy.categories[0];
        assert_eq!(category.extra_time_ms, 5_000);
        assert_eq!(category.extra_time_day, -1);

        typed["desktopPolicy"]["categoryBase"][0]["extraTimeDay"] = json!(20);
        let parsed = parse_policy_snapshot(&typed).unwrap();
        assert_eq!(parsed.policy.categories[0].extra_time_day, 20);

        for invalid_day in [-2, i64::from(i32::MAX) + 1] {
            typed["desktopPolicy"]["categoryBase"][0]["extraTimeDay"] = json!(invalid_day);
            assert_eq!(parse_policy_snapshot(&typed), Err(Error::InvalidResponse));
        }
        typed["desktopPolicy"]["categoryBase"][0]["extraTime"] = json!(-1);
        typed["desktopPolicy"]["categoryBase"][0]["extraTimeDay"] = json!(-1);
        assert_eq!(parse_policy_snapshot(&typed), Err(Error::InvalidResponse));
    }

    #[test]
    fn blocked_minute_bitmask_is_strict_and_cached_as_canonical_ranges() {
        assert_eq!(parse_blocked_minute_ranges(""), Some(vec![]));
        assert_eq!(
            parse_blocked_minute_ranges("0,1,10079,10080")
                .unwrap()
                .len(),
            2
        );
        for malformed in [
            "0", "1,1", "2,1", "0,2,2,3", "0,1,1,2", "0,10081", "00,1", "0,,1", "0,1,",
        ] {
            assert!(
                parse_blocked_minute_ranges(malformed).is_none(),
                "{malformed}"
            );
        }
        let mut snapshot = desktop_snapshot();
        snapshot["desktopPolicy"]["categoryBase"][0]["blockedTimes"] = json!("0,1,10079,10080");
        let parsed = parse_policy_snapshot(&snapshot).unwrap();
        assert_eq!(parsed.health, PolicyHealth::Ready);
        assert_eq!(
            parsed.policy.categories[0].blocked_minute_ranges,
            vec![
                timelimit_store::CachedMinuteRange {
                    start_minute: 0,
                    end_minute: 1
                },
                timelimit_store::CachedMinuteRange {
                    start_minute: 10_079,
                    end_minute: 10_080
                },
            ]
        );
        let cached = serde_json::to_vec(&parsed.policy).unwrap();
        assert_eq!(
            serde_json::from_slice::<CachedPolicy>(&cached).unwrap(),
            parsed.policy
        );
        snapshot["desktopPolicy"]["categoryBase"][0]["blockedTimes"] = json!("0,1,1,2");
        let malformed = parse_policy_snapshot(&snapshot).unwrap();
        assert_eq!(malformed.health, PolicyHealth::UnsupportedPolicy);
        assert!(malformed.policy.categories.is_empty());
    }

    #[test]
    fn invalid_typed_snapshots_never_fall_back_to_legacy_or_partial_policy() {
        let paths_and_values = [
            ("/desktopPolicy/version", json!(2)),
            ("/desktopPolicy/deviceId", json!("bad/path")),
            ("/desktopPolicy/childId", json!("OTHER1")),
            ("/desktopPolicy/categoryBase/0/flags", json!(1)),
            ("/desktopPolicy/assignments/0/platform", json!("android")),
            ("/desktopPolicy/assignments/0/categoryId", json!("OTHER1")),
            (
                "/desktopPolicy/assignments/0/bundleId",
                json!("/Applications/App.app"),
            ),
            (
                "/desktopPolicy/assignments/0/bundleId",
                json!("com.Example.App"),
            ),
            ("/desktopPolicy/assignments/0/bundleId", json!("com..app")),
            ("/desktopPolicy/assignments/0/bundleId", json!("com.-app")),
            (
                "/desktopPolicy/assignments/0/bundleId",
                json!(format!("com.{}", "a".repeat(64))),
            ),
            ("/desktopPolicy/rules", json!([])),
            ("/desktopPolicy/usedTimes", json!(null)),
        ];
        for (path, value) in paths_and_values {
            let mut snapshot = desktop_snapshot();
            *snapshot.pointer_mut(path).unwrap() = value;
            match parse_policy_snapshot(&snapshot) {
                Err(Error::InvalidResponse) => {}
                Ok(parsed) => {
                    assert_eq!(parsed.health, PolicyHealth::UnsupportedPolicy, "{path}");
                    assert!(parsed.policy.categories.is_empty(), "{path}");
                }
                _ => panic!("unexpected parser failure at {path}"),
            }
        }
        for path in [
            "/desktopPolicy",
            "/desktopPolicy/assignments/0",
            "/desktopPolicy/rules/0/rules/0",
        ] {
            let mut snapshot = desktop_snapshot();
            snapshot
                .pointer_mut(path)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("unknown".into(), json!(true));
            assert_eq!(
                parse_policy_snapshot(&snapshot).unwrap().health,
                PolicyHealth::UnsupportedPolicy
            );
        }
        for path in [
            "/desktopPolicy/assignments",
            "/desktopPolicy/categoryBase",
            "/desktopPolicy/rules/0/rules",
        ] {
            let mut snapshot = desktop_snapshot();
            let items = snapshot.pointer_mut(path).unwrap().as_array_mut().unwrap();
            items.push(items[0].clone());
            assert_eq!(
                parse_policy_snapshot(&snapshot).unwrap().health,
                PolicyHealth::UnsupportedPolicy
            );
        }
        let mut excessive = desktop_snapshot();
        excessive["desktopPolicy"]["assignments"] =
            json!(vec![
                excessive["desktopPolicy"]["assignments"][0].clone();
                MAX_ITEMS + 1
            ]);
        assert_eq!(
            parse_policy_snapshot(&excessive),
            Err(Error::InvalidResponse)
        );
    }

    #[test]
    fn legacy_package_names_never_become_desktop_identities() {
        let mut snapshot = full_snapshot();
        snapshot["categoryApp"][0]["apps"] = json!(["com.example.study"]);
        let parsed = parse_policy_snapshot(&snapshot).unwrap();
        assert_eq!(parsed.health, PolicyHealth::UnsupportedPolicy);
        assert!(parsed.policy.categories[0].desktop_apps.is_empty());
    }

    #[test]
    fn rejects_unsafe_numbers_and_malformed_required_arrays() {
        let mut unsafe_number = full_snapshot();
        unsafe_number["rules"][0]["rules"][0]["maxTime"] = json!(MAX_SAFE_INTEGER + 1);
        assert_eq!(
            parse_policy_snapshot(&unsafe_number),
            Err(Error::InvalidResponse)
        );
        let mut malformed = full_snapshot();
        malformed["apps"] = json!({});
        assert_eq!(
            parse_policy_snapshot(&malformed),
            Err(Error::InvalidResponse)
        );
    }

    #[test]
    fn delta_and_unsupported_features_are_inactive() {
        let delta = json!({"fullVersion":1,"apiLevel":9});
        assert_eq!(
            parse_policy_snapshot(&delta).unwrap().health,
            PolicyHealth::UnsupportedPolicy
        );
        let mut session = full_snapshot();
        session["rules"][0]["rules"][0]["session"] = json!(1);
        assert_eq!(
            parse_policy_snapshot(&session).unwrap().health,
            PolicyHealth::UnsupportedPolicy
        );
        let mut hierarchy = full_snapshot();
        hierarchy["categoryBase"][0]["parentCategoryId"] = json!("parent");
        assert_eq!(
            parse_policy_snapshot(&hierarchy).unwrap().health,
            PolicyHealth::UnsupportedPolicy
        );
    }

    #[test]
    fn partial_day_usage_and_session_durations_are_unsupported() {
        let mut partial = full_snapshot();
        partial["usedTimes"][0]["times"] = json!([{
            "day": 20, "time": 1000, "start": 10, "end": 1439
        }]);
        assert_eq!(
            parse_policy_snapshot(&partial).unwrap().health,
            PolicyHealth::UnsupportedPolicy
        );
        let mut session = full_snapshot();
        session["usedTimes"][0]["sessionDurations"] = json!([{
            "md": 10, "spd": 10, "sm": 0, "em": 1439, "l": 0, "d": 0
        }]);
        session["rules"][0]["rules"][0]["session"] = json!(100);
        session["rules"][0]["rules"][0]["pause"] = json!(30);
        let parsed = parse_policy_snapshot(&session).unwrap();
        assert_eq!(parsed.health, PolicyHealth::UnsupportedPolicy);
        let category = &parsed.policy.categories[0];
        assert_eq!(
            (
                category.rules[0].session_duration_ms,
                category.rules[0].session_pause_ms
            ),
            (100, 30)
        );
        assert_eq!(category.session_durations[0].max_session_duration_ms, 10);
        assert_eq!(category.session_durations[0].end_minute, 1439);
        session["usedTimes"][0]["sessionDurations"][0]["em"] = json!(1440);
        assert_eq!(parse_policy_snapshot(&session), Err(Error::InvalidResponse));
    }

    #[test]
    fn session_usage_action_uses_android_wire_shape_and_stable_slot_order() {
        let a = SessionDurationSlot {
            start_minute: 10,
            end_minute: 100,
            max_session_duration_ms: 60_000,
            session_pause_duration_ms: 30_000,
        };
        let b = SessionDurationSlot {
            start_minute: 0,
            end_minute: 1439,
            max_session_duration_ms: 90_000,
            session_pause_duration_ms: 40_000,
        };
        let encoded =
            encode_add_used_time_v2_with_sessions("ABC123", 20, 1_000, 10, 50_000, &[a, b])
                .unwrap();
        assert_eq!(
            encoded,
            encode_add_used_time_v2_with_sessions("ABC123", 20, 1_000, 10, 50_000, &[b, a])
                .unwrap()
        );
        let value: Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(
            value,
            json!({"type":"ADD_USED_TIME_V2", "d":20, "t":50_000, "i":[{"categoryId":"ABC123", "tta":1_000, "etts":10, "sdl":[[0,1439,90_000,40_000],[10,100,60_000,30_000]]}]})
        );
        assert_eq!(
            encode_add_used_time_v2_with_sessions("ABC123", 20, 1_000, 10, 0, &[]),
            encode_add_used_time_v2("ABC123", 20, 1_000, 10)
        );
        assert_eq!(
            encode_add_used_time_v2_with_sessions("ABC123", 20, 1_000, 10, 50_000, &[a, a]),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            encode_add_used_time_v2_with_sessions("ABC123", 20, 1_000, 10, 0, &[a]),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            encode_add_used_time_v2_with_sessions("ABC123", 20, 1_000, 10, 500, &[a]),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            encode_add_used_time_v2_with_sessions(
                "ABC123",
                20,
                1_000,
                10,
                50_000,
                &[SessionDurationSlot {
                    end_minute: 1440,
                    ..a
                }]
            ),
            Err(Error::InvalidInput)
        );
    }

    #[test]
    fn desktop_sync_capability_is_required_and_versioned() {
        for capability in [
            json!(null),
            json!({}),
            json!({"version": 0}),
            json!({"version": 2}),
            json!({"version": "1"}),
            json!({"version": 1, "future": true}),
        ] {
            let mut snapshot = full_snapshot();
            if capability.is_null() {
                snapshot.as_object_mut().unwrap().remove("desktopSync");
            } else {
                snapshot["desktopSync"] = capability;
            }
            assert_eq!(
                parse_policy_snapshot(&snapshot).unwrap().health,
                PolicyHealth::UnsupportedPolicy
            );
        }
    }

    #[test]
    fn own_device_key_observation_requires_one_well_formed_record() {
        let devices = json!({"version": 1, "data": [
            {"deviceId":"other1"}, {"deviceId":"dev123"}
        ]});
        assert_eq!(
            parse_own_device_public_key(Some(&devices), "dev123"),
            Some(None)
        );
        let server_version = json!({"version":"aB09", "data":[{"deviceId":"dev123"}]});
        assert_eq!(
            parse_own_device_public_key(Some(&server_version), "dev123"),
            Some(None)
        );
        let key = [7u8; 32];
        let present =
            json!({"version":1,"data": [{"deviceId":"dev123", "pk": BASE64.encode(key)}]});
        assert_eq!(
            parse_own_device_public_key(Some(&present), "dev123"),
            Some(Some(key))
        );
        for invalid in [
            json!({"version":1,"data": []}),
            json!({"version":1,"data": [{"deviceId":"dev123"}, {"deviceId":"dev123"}]}),
            json!({"version":1,"data": [{"deviceId":"dev123", "pk":"not base64!"}]}),
            json!({"version":1,"data": [{"deviceId":"dev123", "pk": BASE64.encode([1u8; 31])}]}),
            json!({"version":1,"data": [{"deviceId":"dev123", "pk": null}]}),
            json!({"version":-1,"data": [{"deviceId":"dev123"}]}),
            json!({"version":"bad!","data": [{"deviceId":"dev123"}]}),
            json!({"version":MAX_SAFE_INTEGER + 1,"data": [{"deviceId":"dev123"}]}),
            json!({"data": [{"deviceId":"dev123"}]}),
        ] {
            assert_eq!(parse_own_device_public_key(Some(&invalid), "dev123"), None);
        }
        assert_eq!(parse_own_device_public_key(None, "dev123"), None);
    }

    #[derive(Default)]
    struct TestStorage;
    impl EnrollmentStorage for TestStorage {
        fn load(&self) -> Result<Option<RestoredEnrollment>, EnrollmentStorageError> {
            Ok(None)
        }
        fn save(
            &self,
            _: &EnrollmentMetadata,
            token: &str,
        ) -> Result<EnrollmentCredential, EnrollmentStorageError> {
            Ok(EnrollmentCredential::new(
                token.to_owned(),
                EnrollmentSecrets::generate(),
            ))
        }
    }

    struct Type3Transport {
        sender: EnrollmentSecrets,
        request: RefCell<Value>,
        include_sender_key: bool,
        lose_first_reply: std::cell::Cell<bool>,
        pulls: RefCell<Vec<u64>>,
        actions: RefCell<Vec<Vec<u8>>>,
    }

    impl Type3Transport {
        fn new(
            sender: EnrollmentSecrets,
            request: Value,
            include_sender_key: bool,
            lose_first_reply: bool,
        ) -> Self {
            Self {
                sender,
                request: RefCell::new(request),
                include_sender_key,
                lose_first_reply: std::cell::Cell::new(lose_first_reply),
                pulls: RefCell::new(Vec::new()),
                actions: RefCell::new(Vec::new()),
            }
        }
    }

    impl Transport for Type3Transport {
        fn post(&self, _: Url, body: Value) -> Result<HttpResponse, Error> {
            if body.get("actions").is_some() {
                let encoded = body["actions"][0]["encodedAction"]
                    .as_str()
                    .ok_or(Error::InvalidResponse)?;
                self.actions.borrow_mut().push(encoded.as_bytes().to_vec());
                if self.lose_first_reply.replace(false) {
                    return Err(Error::Transport);
                }
                let checkpoint = &body["desktopCheckpoint"];
                return Ok(HttpResponse { status: 200, body: serde_json::to_vec(&json!({
                    "shouldDoFullSync": false,
                    "desktopReceipt": {"id":checkpoint["id"], "payloadSha256":checkpoint["payloadSha256"], "acceptedThrough":checkpoint["id"].as_str().unwrap().parse::<u64>().unwrap()}
                })).unwrap() });
            }
            if body.get("deviceAuthToken").is_none() {
                return Ok(HttpResponse { status: 200, body: serde_json::to_vec(&json!({
                    "deviceAuthToken":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "ownDeviceId":"abcdef", "data":{"fullVersion":0,"apiLevel":9}
                })).unwrap() });
            }
            let cursor = body
                .pointer("/status/kri")
                .and_then(Value::as_u64)
                .ok_or(Error::InvalidResponse)?;
            let legacy = body.pointer("/status/clientLevel") == Some(&json!(4));
            if legacy {
                assert!(body.pointer("/status/desktopSync").is_none());
            }
            self.pulls.borrow_mut().push(cursor);
            let mut snapshot = full_snapshot();
            let own = body.get("deviceAuthToken").map(|_| "abcdef").unwrap();
            snapshot["devices"] = json!({"version":1,"data":[
                {"deviceId":own,"pk":self.request.borrow().get("ownKey").cloned().unwrap_or(Value::Null)},
                if self.include_sender_key { json!({"deviceId":"par123","pk":BASE64.encode(self.sender.signing_public_key())}) }
                else { json!({"deviceId":"par123"}) }
            ]});
            let request = &self.request.borrow()["request"];
            let android_request = matches!(request["type"].as_i64(), Some(1 | 2));
            snapshot["krq"] =
                if legacy == android_request && cursor < request["srvSeq"].as_u64().unwrap_or(0) {
                    json!([request])
                } else {
                    json!([])
                };
            Ok(HttpResponse {
                status: 200,
                body: serde_json::to_vec(&snapshot).unwrap(),
            })
        }
    }

    fn signed_type3_request(
        sender: &EnrollmentSecrets,
        server_sequence: u64,
        sender_sequence: i64,
    ) -> Value {
        signed_type3_request_fields(
            sender,
            server_sequence,
            sender_sequence,
            Some("abcdef"),
            None,
            3,
        )
    }

    fn signed_type3_request_fields(
        sender: &EnrollmentSecrets,
        server_sequence: u64,
        sender_sequence: i64,
        device_id: Option<&str>,
        category_id: Option<&str>,
        data_type: i32,
    ) -> Value {
        let ephemeral = KeyPair::generate();
        let temp = ephemeral.public_key();
        let signed = KeyRequestSignedData {
            device_sequence_number: sender_sequence,
            device_id,
            category_id,
            data_type,
            temp_key: &temp,
        }
        .serialize()
        .unwrap();
        let mut value = json!({"srvSeq":server_sequence,"senId":"par123","senSeq":sender_sequence,"type":data_type,"tempKey":BASE64.encode(temp),"signature":BASE64.encode(sender.sign(&signed))});
        if let Some(device_id) = device_id {
            value["deviceId"] = json!(device_id);
        }
        if let Some(category_id) = category_id {
            value["categoryId"] = json!(category_id);
        }
        value
    }

    #[test]
    fn inventory_replies_commit_cursor_before_transmit_and_retry_identical_actions() {
        for kind in [1, 2, 3] {
            let sender = EnrollmentSecrets::generate();
            let request = signed_type3_request_fields(&sender, 7, 4, Some("abcdef"), None, kind);
            let transport =
                Type3Transport::new(sender, json!({"ownKey":null,"request":request}), true, true);
            let mut connection = Connection::new(TestStorage);
            connection
                .register(&transport, "http://localhost:8080", "code", "name", "model")
                .unwrap();
            transport.request.borrow_mut()["ownKey"] = json!(BASE64.encode(
                connection
                    .enrollment
                    .as_ref()
                    .unwrap()
                    ._secrets
                    .signing_public_key()
            ));
            let binding = connection.policy_enrollment_binding().unwrap().to_owned();
            let mut store = Store::new(
                SqliteConnection::open_in_memory().unwrap(),
                Limits {
                    max_pending: 8,
                    max_payload_bytes: 1024,
                },
            )
            .unwrap();
            if kind != 3 {
                let upload = RetryTransport::default();
                connection.desktop_sync_v1 = true;
                let secrets = &connection.enrollment.as_ref().unwrap()._secrets;
                assert_ne!(
                    *android_inventory_key(secrets, 1),
                    *android_inventory_key(secrets, 2)
                );
                connection.own_device_public_key = Some(Some(secrets.signing_public_key()));
                let apps = vec![("windows.app.x612e657865".into(), "a.exe".into())];
                assert_eq!(
                    connection.push_windows_inventory(&upload, &mut store, apps.clone()),
                    Err(Error::Transport)
                );
                connection
                    .push_windows_inventory(&upload, &mut store, apps)
                    .unwrap();
            }
            assert!(connection.sync_with_store(&transport, &mut store).is_ok());
            assert_eq!(store.key_request_cursor(&binding).unwrap(), 7);
            let first = store.pending_desktop_actions(&binding).unwrap();
            assert_eq!(first.len(), 1);
            assert_eq!(
                serde_json::from_slice::<Value>(&first[0].payload).unwrap()["type"],
                "REPLY_TO_KEY_REQUEST"
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&first[0].payload).unwrap()["rsn"],
                7
            );
            assert_eq!(
                store
                    .key_request_sender_high_water(&binding, "par123")
                    .unwrap(),
                Some(4)
            );
            connection.sync_with_store(&transport, &mut store).unwrap();
            assert_eq!(
                &*transport.actions.borrow()[0],
                &*transport.actions.borrow()[1]
            );
            assert_eq!(
                *transport.pulls.borrow(),
                if kind == 3 {
                    vec![0, 7]
                } else {
                    vec![0, 0, 7, 7]
                }
            );
            assert!(store.pending_desktop_actions(&binding).unwrap().is_empty());
        }
    }

    #[test]
    fn reply_outbox_failure_does_not_discard_successful_policy_pull_and_retries_later() {
        let sender = EnrollmentSecrets::generate();
        let request = signed_type3_request(&sender, 11, 6);
        let transport =
            Type3Transport::new(sender, json!({"ownKey":null,"request":request}), true, true);
        let mut connection = Connection::new(TestStorage);
        connection
            .register(&transport, "http://localhost:8080", "code", "name", "model")
            .unwrap();
        transport.request.borrow_mut()["ownKey"] = json!(BASE64.encode(
            connection
                .enrollment
                .as_ref()
                .unwrap()
                ._secrets
                .signing_public_key()
        ));
        let binding = connection.policy_enrollment_binding().unwrap().to_owned();
        let mut store = Store::new(
            SqliteConnection::open_in_memory().unwrap(),
            Limits {
                max_pending: 1,
                max_payload_bytes: 1024,
            },
        )
        .unwrap();
        store
            .queue_desktop_action(&binding, b"occupied slot")
            .unwrap();

        let snapshot = connection.sync_with_store(&transport, &mut store).unwrap();
        assert_eq!(snapshot.full_version, 1);
        let health = match snapshot.health {
            PolicyHealth::Inactive => timelimit_store::PolicyHealth::Inactive,
            PolicyHealth::Ready => timelimit_store::PolicyHealth::Ready,
            PolicyHealth::UnsupportedPolicy => timelimit_store::PolicyHealth::UnsupportedPolicy,
        };
        store
            .save_policy_snapshot(&timelimit_store::PolicySnapshot {
                enrollment_binding: binding.clone(),
                full_version: snapshot.full_version,
                api_level: snapshot.api_level,
                received_at_unix_seconds: 1,
                health,
                policy: snapshot.policy,
            })
            .unwrap();
        assert_eq!(store.policy_snapshot().unwrap().unwrap().full_version, 1);
        assert_eq!(store.key_request_cursor(&binding).unwrap(), 0);
        assert_eq!(
            store.pending_desktop_actions(&binding).unwrap()[0].payload,
            b"occupied slot"
        );
        let retried = connection.sync_with_store(&transport, &mut store).unwrap();
        assert_eq!(retried.full_version, 1);
        assert_eq!(store.key_request_cursor(&binding).unwrap(), 11);
        let actions = transport.actions.borrow();
        assert_eq!(actions.len(), 3);
        assert_eq!(actions[0], actions[1]);
        assert!(
            serde_json::from_slice::<Value>(&actions[2]).unwrap()["type"] == "REPLY_TO_KEY_REQUEST"
        );
        assert!(store.pending_desktop_actions(&binding).unwrap().is_empty());
    }

    #[test]
    fn unknown_type3_sender_key_does_not_advance_cursor_or_queue_reply() {
        let sender = EnrollmentSecrets::generate();
        let request = signed_type3_request(&sender, 3, 1);
        let transport = Type3Transport::new(
            sender,
            json!({"ownKey":null,"request":request}),
            false,
            false,
        );
        let mut connection = Connection::new(TestStorage);
        connection
            .register(&transport, "http://localhost:8080", "code", "name", "model")
            .unwrap();
        transport.request.borrow_mut()["ownKey"] = json!(BASE64.encode(
            connection
                .enrollment
                .as_ref()
                .unwrap()
                ._secrets
                .signing_public_key()
        ));
        let binding = connection.policy_enrollment_binding().unwrap().to_owned();
        let mut store = Store::new(
            SqliteConnection::open_in_memory().unwrap(),
            Limits {
                max_pending: 8,
                max_payload_bytes: 1024,
            },
        )
        .unwrap();
        connection.sync_with_store(&transport, &mut store).unwrap();
        assert_eq!(store.key_request_cursor(&binding).unwrap(), 0);
        assert!(store.pending_desktop_actions(&binding).unwrap().is_empty());
        assert!(transport.actions.borrow().is_empty());
    }

    #[test]
    fn authenticated_wrong_target_and_invalid_signature_advance_without_replies() {
        let sender = EnrollmentSecrets::generate();
        let mut request =
            signed_type3_request_fields(&sender, 5, 9, Some("other1"), Some("CAT123"), 3);
        let transport = Type3Transport::new(
            sender,
            json!({"ownKey":null,"request":request}),
            true,
            false,
        );
        let mut connection = Connection::new(TestStorage);
        connection
            .register(&transport, "http://localhost:8080", "code", "name", "model")
            .unwrap();
        transport.request.borrow_mut()["ownKey"] = json!(BASE64.encode(
            connection
                .enrollment
                .as_ref()
                .unwrap()
                ._secrets
                .signing_public_key()
        ));
        let binding = connection.policy_enrollment_binding().unwrap().to_owned();
        let mut store = Store::new(
            SqliteConnection::open_in_memory().unwrap(),
            Limits {
                max_pending: 8,
                max_payload_bytes: 1024,
            },
        )
        .unwrap();
        connection.sync_with_store(&transport, &mut store).unwrap();
        assert_eq!(store.key_request_cursor(&binding).unwrap(), 5);
        assert_eq!(
            store
                .key_request_sender_high_water(&binding, "par123")
                .unwrap(),
            Some(9)
        );
        assert!(store.pending_desktop_actions(&binding).unwrap().is_empty());

        request["srvSeq"] = json!(6);
        request["senSeq"] = json!(10);
        let mut signature = BASE64
            .decode(request["signature"].as_str().unwrap())
            .unwrap();
        signature[0] ^= 1;
        request["signature"] = json!(BASE64.encode(signature));
        transport.request.borrow_mut()["request"] = request;
        connection.sync_with_store(&transport, &mut store).unwrap();
        assert_eq!(store.key_request_cursor(&binding).unwrap(), 6);
        assert_eq!(
            store
                .key_request_sender_high_water(&binding, "par123")
                .unwrap(),
            Some(9)
        );
        assert!(store.pending_desktop_actions(&binding).unwrap().is_empty());
    }

    #[derive(Default)]
    struct RetryTransport {
        requests: RefCell<Vec<Value>>,
    }

    struct KeyLifecycleTransport {
        own_key: RefCell<Option<String>>,
        actions: RefCell<Vec<Value>>,
        lose_first_action_reply: std::cell::Cell<bool>,
        fail_next_pull: std::cell::Cell<bool>,
    }

    impl Default for KeyLifecycleTransport {
        fn default() -> Self {
            Self {
                own_key: RefCell::new(None),
                actions: RefCell::new(Vec::new()),
                lose_first_action_reply: std::cell::Cell::new(true),
                fail_next_pull: std::cell::Cell::new(false),
            }
        }
    }

    impl Transport for KeyLifecycleTransport {
        fn post(&self, _: Url, body: Value) -> Result<HttpResponse, Error> {
            if body.get("actions").is_some() {
                self.actions.borrow_mut().push(body.clone());
                if self.lose_first_action_reply.replace(false) {
                    return Err(Error::Transport);
                }
                let checkpoint = &body["desktopCheckpoint"];
                return Ok(HttpResponse {
                    status: 200,
                    body: serde_json::to_vec(&json!({
                        "shouldDoFullSync": false,
                        "desktopReceipt": {
                            "id": checkpoint["id"],
                            "payloadSha256": checkpoint["payloadSha256"],
                            "acceptedThrough": checkpoint["id"].as_str().unwrap().parse::<u64>().unwrap()
                        }
                    }))
                    .unwrap(),
                });
            }
            if body.get("deviceAuthToken").is_none() {
                return Ok(HttpResponse {
                    status: 200,
                    body: serde_json::to_vec(&json!({
                        "deviceAuthToken":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "ownDeviceId":"abcdef", "data":{"fullVersion":0,"apiLevel":9}
                    }))
                    .unwrap(),
                });
            }
            if self.fail_next_pull.replace(false) {
                return Err(Error::Transport);
            }
            let mut snapshot = full_snapshot();
            snapshot["devices"] = json!({
                "version": 1,
                "data": [{"deviceId":"abcdef", "pk": self.own_key.borrow().clone()}]
            });
            if self.own_key.borrow().is_none() {
                snapshot["devices"]["data"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("pk");
            }
            Ok(HttpResponse {
                status: 200,
                body: serde_json::to_vec(&snapshot).unwrap(),
            })
        }
    }

    struct ClockSyncTransport {
        samples: RefCell<Vec<Option<u64>>>,
    }

    impl Transport for ClockSyncTransport {
        fn post(&self, _: Url, body: Value) -> Result<HttpResponse, Error> {
            if body.get("actions").is_none() {
                if body.get("deviceAuthToken").is_none() {
                    return Ok(HttpResponse {
                        status: 200,
                        body: serde_json::to_vec(&json!({
                            "deviceAuthToken":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                            "ownDeviceId":"abcdef", "data":{"fullVersion":0,"apiLevel":9}
                        }))
                        .unwrap(),
                    });
                }
                let mut snapshot = full_snapshot();
                snapshot["categoryBase"][0]["childId"] = json!("childx");
                snapshot["categoryBase"][0]["categoryId"] = json!("catxxx");
                snapshot["categoryApp"][0]["categoryId"] = json!("catxxx");
                snapshot["rules"][0]["categoryId"] = json!("catxxx");
                snapshot["usedTimes"][0]["categoryId"] = json!("catxxx");
                let sample = self.samples.borrow_mut().remove(0);
                let mut descriptor = json!({
                    "version":2, "deviceId":"abcdef", "childId":"childx",
                    "categoryBase":snapshot["categoryBase"], "assignments":[],
                    "rules":snapshot["rules"], "usedTimes":snapshot["usedTimes"],
                    "timeZone":"Europe/Berlin", "serverTimeMs":sample.unwrap_or(10_000)
                });
                if sample.is_none() {
                    descriptor.as_object_mut().unwrap().remove("timeZone");
                    descriptor.as_object_mut().unwrap().remove("serverTimeMs");
                    descriptor["version"] = json!(1);
                }
                snapshot["desktopPolicy"] = descriptor;
                return Ok(HttpResponse {
                    status: 200,
                    body: serde_json::to_vec(&snapshot).unwrap(),
                });
            }
            Err(Error::Transport)
        }
    }

    fn registered_clock_connection(transport: &ClockSyncTransport) -> Connection<TestStorage> {
        let mut connection = Connection::new(TestStorage);
        connection
            .register(transport, "http://localhost:8080", "code", "name", "model")
            .unwrap();
        connection
    }

    #[test]
    fn clock_aware_sync_anchors_v2_and_clears_failed_rtt_or_replay_verification() {
        let transport = ClockSyncTransport {
            samples: RefCell::new(vec![Some(10_100), Some(10_100), Some(20_100), Some(20_100)]),
        };
        let mut connection = registered_clock_connection(&transport);
        let mut times = [100, 200, 250].into_iter();
        connection
            .sync_with_monotonic_clock(&transport, || times.next().unwrap())
            .unwrap();
        assert_eq!(
            connection.trusted_clock().unwrap().unix_ms_bounds(300),
            Ok((10_200, 10_300))
        );

        let mut times = [1_000, 6_001, 6_001].into_iter();
        connection
            .sync_with_monotonic_clock(&transport, || times.next().unwrap())
            .unwrap();
        assert!(connection.trusted_clock().is_none());

        let mut times = [7_000, 7_100, 7_100].into_iter();
        connection
            .sync_with_monotonic_clock(&transport, || times.next().unwrap())
            .unwrap();
        let mut times = [8_000, 8_100, 8_100].into_iter();
        connection
            .sync_with_monotonic_clock(&transport, || times.next().unwrap())
            .unwrap();
        assert!(connection.trusted_clock().is_none());
    }

    #[test]
    fn legacy_sync_does_not_claim_a_clock_and_v1_fallback_can_retain_anchor() {
        let transport = ClockSyncTransport {
            samples: RefCell::new(vec![Some(10_100), None, Some(10_200)]),
        };
        let mut connection = registered_clock_connection(&transport);
        let mut times = [100, 200, 250].into_iter();
        connection
            .sync_with_monotonic_clock(&transport, || times.next().unwrap())
            .unwrap();
        assert!(connection.trusted_clock().is_some());
        let mut times = [300, 400, 450].into_iter();
        connection
            .sync_with_monotonic_clock(&transport, || times.next().unwrap())
            .unwrap();
        assert!(connection.trusted_clock().is_some());
        connection.sync(&transport).unwrap();
        assert!(connection.trusted_clock().is_none());
    }

    #[test]
    fn reloading_a_changed_or_missing_enrollment_clears_the_clock_anchor() {
        let transport = ClockSyncTransport {
            samples: RefCell::new(vec![Some(10_100)]),
        };
        let mut connection = registered_clock_connection(&transport);
        let mut times = [100, 200, 250].into_iter();
        connection
            .sync_with_monotonic_clock(&transport, || times.next().unwrap())
            .unwrap();
        assert!(connection.trusted_clock().is_some());
        connection.reload_enrollment();
        assert!(connection.trusted_clock().is_none());
    }
    impl Transport for RetryTransport {
        fn post(&self, _: Url, body: Value) -> Result<HttpResponse, Error> {
            if body.get("actions").is_none() {
                return Ok(HttpResponse { status: 200, body: serde_json::to_vec(&json!({
                    "deviceAuthToken":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "ownDeviceId":"abcdef",
                    "data":{"fullVersion":0,"apiLevel":9}
                })).unwrap() });
            }
            let mut requests = self.requests.borrow_mut();
            requests.push(body.clone());
            if requests.len() == 1 {
                return Err(Error::Transport);
            }
            let checkpoint = &body["desktopCheckpoint"];
            Ok(HttpResponse { status: 200, body: serde_json::to_vec(&json!({
                "shouldDoFullSync": false,
                "desktopReceipt": {"id": checkpoint["id"], "payloadSha256": checkpoint["payloadSha256"], "acceptedThrough": checkpoint["id"].as_str().unwrap().parse::<u64>().unwrap()}
            })).unwrap() })
        }
    }

    #[test]
    fn windows_base_requires_verified_key_and_retries_only_ciphertext() {
        let transport = RetryTransport::default();
        let mut connection = Connection::new(TestStorage);
        connection
            .register(&transport, "http://localhost:8080", "code", "name", "model")
            .unwrap();
        connection.desktop_sync_v1 = true;
        let mut store = Store::new(
            SqliteConnection::open_in_memory().unwrap(),
            Limits {
                max_pending: 8,
                max_payload_bytes: 800 * 1024,
            },
        )
        .unwrap();
        let apps = vec![(
            "windows.app.x6e6f74657061642e657865".to_string(),
            "notepad.exe".to_string(),
        )];
        assert_eq!(
            connection.push_windows_inventory(&transport, &mut store, apps.clone()),
            Err(Error::DesktopSyncUnavailable)
        );
        let secrets = &connection.enrollment.as_ref().unwrap()._secrets;
        let key = android_inventory_key(secrets, 1);
        connection.own_device_public_key = Some(Some(secrets.signing_public_key()));
        assert_eq!(
            connection.push_windows_inventory(&transport, &mut store, apps.clone()),
            Err(Error::Transport)
        );
        for _ in 0..2 {
            connection
                .push_windows_inventory(&transport, &mut store, apps.clone())
                .unwrap();
        }
        let requests = transport.requests.borrow();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0], requests[1]);
        let wire = requests[0]["actions"][0]["encodedAction"].as_str().unwrap();
        assert!(!wire.contains("notepad") && !wire.contains("windows.app"));
        let action: Value = serde_json::from_str(wire).unwrap();
        assert_eq!(action["type"], "UPDATE_INSTALLED_APPS");
        assert!(action["d"].as_str().is_some_and(|s| !s.is_empty()));
        let encrypted = BASE64.decode(action["b"].as_str().unwrap()).unwrap();
        let decoded = timelimit_inventory::android_snapshot::decrypt(&*key, &encrypted).unwrap();
        assert_eq!(decoded.apps[0].package_name, apps[0].0);
        assert_eq!(decoded.apps[0].title, apps[0].1);
    }

    #[test]
    fn inventory_lost_response_retries_exact_action_then_acks_without_reallocating() {
        let transport = RetryTransport::default();
        let mut connection = Connection::new(TestStorage);
        connection
            .register(&transport, "http://localhost:8080", "code", "name", "model")
            .unwrap();
        let enrollment_binding = connection.policy_enrollment_binding().unwrap().to_owned();
        connection.desktop_sync_v1 = true;
        let mut store = Store::new(
            SqliteConnection::open_in_memory().unwrap(),
            Limits {
                max_pending: 8,
                max_payload_bytes: 800 * 1024,
            },
        )
        .unwrap();
        let encryptor = Encryptor::new(&[7; 16], 0).unwrap();
        let local_digest = connection
            .desktop_inventory_snapshot_digest(b"canonical snapshot")
            .unwrap();
        assert_eq!(
            local_digest,
            connection
                .desktop_inventory_snapshot_digest(b"canonical snapshot")
                .unwrap()
        );
        assert_ne!(local_digest, checkpoint_hash(b"canonical snapshot"));
        let observed = vec![
            ObservedDesktopApp {
                canonical_id: "mac:com.example.Editor".into(),
                display_name: "Editor".into(),
            },
            ObservedDesktopApp {
                canonical_id: "mac:com.example.Browser".into(),
                display_name: "Browser".into(),
            },
        ];
        let newer = vec![
            observed[0].clone(),
            observed[1].clone(),
            ObservedDesktopApp {
                canonical_id: "mac:com.example.Notes".into(),
                display_name: "Notes".into(),
            },
        ];
        assert_eq!(
            connection.push_desktop_inventory_snapshot(
                &transport,
                &mut store,
                &encryptor,
                observed.clone()
            ),
            Err(Error::Transport)
        );
        let pending = store.pending_desktop_actions(&enrollment_binding).unwrap();
        assert_eq!(pending.len(), 2);
        assert_eq!(
            timelimit_inventory::Header::read(
                &BASE64
                    .decode(
                        serde_json::from_slice::<Value>(&pending[1].payload).unwrap()["data"]
                            .as_str()
                            .unwrap()
                    )
                    .unwrap()
            )
            .unwrap()
            .counter,
            0
        );
        let ciphertext = BASE64
            .decode(
                serde_json::from_slice::<Value>(&pending[1].payload).unwrap()["data"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let plaintext = timelimit_inventory::decrypt(&[7; 16], &ciphertext).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&plaintext).unwrap()["apps"],
            json!([
                {"id": "mac:com.example.editor", "displayName": "Editor"},
                {"id": "mac:com.example.browser", "displayName": "Browser"}
            ])
        );
        connection
            .push_desktop_inventory_snapshot(&transport, &mut store, &encryptor, newer.clone())
            .unwrap();
        assert!(store
            .pending_desktop_actions(&enrollment_binding)
            .unwrap()
            .is_empty());
        let requests = transport.requests.borrow();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0]["actions"], requests[1]["actions"]);
        assert_eq!(
            requests[0]["desktopCheckpoint"],
            requests[1]["desktopCheckpoint"]
        );
        drop(requests);
        connection
            .push_desktop_inventory_snapshot(&transport, &mut store, &encryptor, newer.clone())
            .unwrap();
        assert_eq!(transport.requests.borrow().len(), 3);
        assert!(store
            .pending_desktop_actions(&enrollment_binding)
            .unwrap()
            .is_empty());
        connection
            .push_desktop_inventory_snapshot(&transport, &mut store, &encryptor, newer)
            .unwrap();
        assert_eq!(transport.requests.borrow().len(), 3);
    }

    #[test]
    fn macos_identity_normalization_is_shared_by_observer_and_inventory() {
        assert_eq!(
            canonical_macos_bundle_id("com.example.Editor").as_deref(),
            Some("com.example.editor")
        );
        assert_eq!(
            canonical_macos_inventory_id("mac:com.example.Editor").as_deref(),
            Some("mac:com.example.editor")
        );
        assert_eq!(
            canonical_macos_inventory_id("com.example.Editor").as_deref(),
            Some("mac:com.example.editor")
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231_vector() {
        assert_eq!(
            hex_bytes(&hmac_sha256(&[0x0b; 20], &[b"Hi There"])),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn supplied_daily_usage_delta_is_bounded_and_outbox_retries_after_reopen() {
        assert_eq!(
            encode_add_used_time_v2("ABC123", 20_000, 3_600_000, 120_000).unwrap(),
            br#"{"d":20000,"i":[{"categoryId":"ABC123","etts":120000,"tta":3600000}],"type":"ADD_USED_TIME_V2"}"#
        );
        for invalid in [
            ("ABC12", 1, 1, 0),
            ("ABC12!", 1, 1, 0),
            ("ABC123", 2_147_483_648, 1, 0),
            ("ABC123", 1, 2_147_483_648, 0),
            ("ABC123", 1, 1, 2_147_483_648),
        ] {
            assert_eq!(
                encode_add_used_time_v2(invalid.0, invalid.1, invalid.2, invalid.3),
                Err(Error::InvalidInput)
            );
        }

        let transport = RetryTransport::default();
        let mut connection = Connection::new(TestStorage);
        connection
            .register(&transport, "http://localhost:8080", "code", "name", "model")
            .unwrap();
        let binding = connection.policy_enrollment_binding().unwrap().to_owned();
        let path = std::env::temp_dir().join(format!(
            "timelimit-daily-usage-{}.sqlite",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        {
            let mut store = Store::new(
                SqliteConnection::open(&path).unwrap(),
                Limits {
                    max_pending: 64,
                    max_payload_bytes: 800 * 1024,
                },
            )
            .unwrap();
            assert_eq!(
                {
                    save_usage_grant(&mut store, &binding, 120_000);
                    connection.queue_supplied_daily_usage_delta(
                        &mut store,
                        "ABC123",
                        20_000,
                        "observed-interval-1",
                        3_600_000,
                        120_000,
                    )
                },
                Ok(0)
            );
            assert_eq!(
                connection.transmit_desktop_outbox(&transport, &mut store),
                Err(Error::Transport)
            );
            assert_eq!(store.pending_desktop_actions(&binding).unwrap().len(), 1);
            assert_eq!(store.status().unwrap().total_ms, 0);
            assert_eq!(
                store
                    .local_usage_overlay(&binding, "ABC123", 20_000)
                    .unwrap(),
                timelimit_store::UsageOverlay {
                    used_ms: 3_600_000,
                    extra_ms: 120_000
                }
            );
        }
        {
            let mut reopened = Store::new(
                SqliteConnection::open(&path).unwrap(),
                Limits {
                    max_pending: 64,
                    max_payload_bytes: 800 * 1024,
                },
            )
            .unwrap();
            connection
                .transmit_desktop_outbox(&transport, &mut reopened)
                .unwrap();
            assert!(reopened
                .pending_desktop_actions(&binding)
                .unwrap()
                .is_empty());
            assert_eq!(reopened.status().unwrap().total_ms, 0);
            assert_eq!(
                reopened
                    .local_usage_overlay(&binding, "ABC123", 20_000)
                    .unwrap(),
                timelimit_store::UsageOverlay {
                    used_ms: 3_600_000,
                    extra_ms: 120_000
                }
            );
        }
        std::fs::remove_file(path).unwrap();
        let requests = transport.requests.borrow();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0], requests[1]);
        assert_eq!(requests[0]["actions"].as_array().unwrap().len(), 1);
        assert_eq!(requests[0]["actions"][0]["sequenceNumber"], 0);
        assert_eq!(requests[0]["actions"][0]["integrity"], "");
        assert_eq!(requests[0]["actions"][0]["userId"], "");
        assert_eq!(requests[0]["actions"][0]["type"], "appLogic");
        assert_eq!(
            requests[0]["actions"][0]["encodedAction"],
            std::str::from_utf8(
                &encode_add_used_time_v2("ABC123", 20_000, 3_600_000, 120_000).unwrap()
            )
            .unwrap()
        );
    }

    #[test]
    fn supplied_usage_coexists_with_pending_actions_and_duplicate_is_distinct() {
        let transport = RetryTransport::default();
        let mut connection = Connection::new(TestStorage);
        connection
            .register(&transport, "http://localhost:8080", "code", "name", "model")
            .unwrap();
        let binding = connection.policy_enrollment_binding().unwrap().to_owned();
        let mut store = Store::new(
            SqliteConnection::open_in_memory().unwrap(),
            Limits {
                max_pending: 8,
                max_payload_bytes: 800 * 1024,
            },
        )
        .unwrap();
        store.queue_desktop_action(&binding, b"inventory").unwrap();
        save_usage_grant(&mut store, &binding, 20);
        assert_eq!(
            connection.queue_supplied_daily_usage_delta(
                &mut store,
                "ABC123",
                20_000,
                "interval-1",
                500,
                10
            ),
            Ok(1)
        );
        assert_eq!(store.pending_desktop_actions(&binding).unwrap().len(), 2);
        assert_eq!(
            store
                .local_usage_overlay(&binding, "ABC123", 20_000)
                .unwrap()
                .used_ms,
            500
        );
        assert_eq!(
            connection.queue_supplied_daily_usage_delta(
                &mut store,
                "ABC123",
                20_000,
                "interval-1",
                501,
                10
            ),
            Err(Error::DuplicateUsageDelta)
        );
        assert_eq!(
            store
                .local_usage_overlay(&binding, "ABC123", 20_000)
                .unwrap()
                .used_ms,
            500
        );
        assert_eq!(
            connection.queue_supplied_daily_usage_delta(
                &mut store,
                "ABC123",
                20_000,
                "interval-2",
                500,
                10
            ),
            Ok(2)
        );
        assert_eq!(
            store
                .local_usage_overlay(&binding, "ABC123", 20_000)
                .unwrap()
                .used_ms,
            1_000
        );
        assert_eq!(store.pending_desktop_actions(&binding).unwrap().len(), 3);
    }

    #[test]
    fn desktop_outbox_batches_fifty_oldest_actions_with_stable_retry_boundary() {
        let transport = RetryTransport::default();
        let mut connection = Connection::new(TestStorage);
        connection
            .register(&transport, "http://localhost:8080", "code", "name", "model")
            .unwrap();
        let binding = connection.policy_enrollment_binding().unwrap().to_owned();
        let mut store = Store::new(
            SqliteConnection::open_in_memory().unwrap(),
            Limits {
                max_pending: 64,
                max_payload_bytes: 800 * 1024,
            },
        )
        .unwrap();
        for _ in 0..51 {
            store.queue_desktop_action(&binding, b"x").unwrap();
        }

        assert_eq!(
            connection.transmit_desktop_outbox(&transport, &mut store),
            Err(Error::Transport)
        );
        connection
            .transmit_desktop_outbox(&transport, &mut store)
            .unwrap();
        assert_eq!(store.pending_desktop_actions(&binding).unwrap().len(), 1);
        connection
            .transmit_desktop_outbox(&transport, &mut store)
            .unwrap();
        assert!(store.pending_desktop_actions(&binding).unwrap().is_empty());

        let requests = transport.requests.borrow();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0], requests[1]);
        assert_eq!(requests[0]["actions"].as_array().unwrap().len(), 50);
        assert_eq!(requests[0]["desktopCheckpoint"]["id"], "49");
        assert_eq!(requests[2]["actions"].as_array().unwrap().len(), 1);
        assert_eq!(requests[2]["actions"][0]["sequenceNumber"], 50);
    }

    #[test]
    fn desktop_partial_batch_survives_append_and_reopen_until_receipt() {
        let transport = RetryTransport::default();
        let mut connection = Connection::new(TestStorage);
        connection
            .register(&transport, "http://localhost:8080", "code", "name", "model")
            .unwrap();
        let binding = connection.policy_enrollment_binding().unwrap().to_owned();
        let path = std::env::temp_dir().join(format!(
            "timelimit-batch-retry-{}-{}.sqlite",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        {
            let mut store = Store::new(
                SqliteConnection::open(&path).unwrap(),
                Limits {
                    max_pending: 8,
                    max_payload_bytes: 800 * 1024,
                },
            )
            .unwrap();
            store.queue_desktop_action(&binding, b"A").unwrap();
            assert_eq!(
                connection.transmit_desktop_outbox(&transport, &mut store),
                Err(Error::Transport)
            );
            store.queue_desktop_action(&binding, b"B").unwrap();
        }
        {
            let mut store = Store::new(
                SqliteConnection::open(&path).unwrap(),
                Limits {
                    max_pending: 8,
                    max_payload_bytes: 800 * 1024,
                },
            )
            .unwrap();
            connection
                .transmit_desktop_outbox(&transport, &mut store)
                .unwrap();
            assert_eq!(store.pending_desktop_actions(&binding).unwrap().len(), 1);
            connection
                .transmit_desktop_outbox(&transport, &mut store)
                .unwrap();
            assert!(store.pending_desktop_actions(&binding).unwrap().is_empty());
        }
        let requests = transport.requests.borrow();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0], requests[1]);
        assert_eq!(requests[0]["actions"].as_array().unwrap().len(), 1);
        assert_eq!(requests[0]["actions"][0]["encodedAction"], "A");
        assert_eq!(requests[2]["actions"][0]["encodedAction"], "B");
        assert_ne!(
            requests[0]["desktopCheckpoint"],
            requests[2]["desktopCheckpoint"]
        );
        drop(requests);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn public_key_publication_retries_immutable_action_then_requires_later_matching_pull() {
        let transport = KeyLifecycleTransport::default();
        let mut connection = Connection::new(TestStorage);
        connection
            .register(&transport, "http://localhost:8080", "code", "name", "model")
            .unwrap();
        let binding = connection.policy_enrollment_binding().unwrap().to_owned();
        let expected = connection
            .enrollment
            .as_ref()
            .unwrap()
            ._secrets
            .signing_public_key();
        let mut store = Store::new(
            SqliteConnection::open_in_memory().unwrap(),
            Limits {
                max_pending: 8,
                max_payload_bytes: 800 * 1024,
            },
        )
        .unwrap();

        connection.sync(&transport).unwrap();
        assert_eq!(
            connection.publish_device_public_key(&transport, &mut store),
            Err(Error::Transport)
        );
        transport.fail_next_pull.set(true);
        assert_eq!(connection.sync(&transport), Err(Error::Transport));
        assert_eq!(
            connection.publish_device_public_key(&transport, &mut store),
            Err(Error::DesktopSyncUnavailable)
        );
        let pending = store.pending_desktop_actions(&binding).unwrap();
        assert_eq!(pending.len(), 1);
        let action = serde_json::from_slice::<Value>(&pending[0].payload).unwrap();
        assert_eq!(action["type"], "UPLOAD_DEVICE_PUBLIC_KEY");
        assert_eq!(
            BASE64.decode(action["key"].as_str().unwrap()).unwrap(),
            expected
        );

        connection.sync(&transport).unwrap();
        assert!(!connection
            .publish_device_public_key(&transport, &mut store)
            .unwrap());
        assert!(store.pending_desktop_actions(&binding).unwrap().is_empty());
        let actions = transport.actions.borrow();
        assert_eq!(actions.len(), 2);
        assert_eq!(actions[0]["actions"], actions[1]["actions"]);
        assert_eq!(
            actions[0]["desktopCheckpoint"],
            actions[1]["desktopCheckpoint"]
        );
        drop(actions);

        connection.sync(&transport).unwrap();
        assert!(!connection
            .publish_device_public_key(&transport, &mut store)
            .unwrap());
        assert_eq!(transport.actions.borrow().len(), 2);

        *transport.own_key.borrow_mut() = Some(BASE64.encode(expected));
        connection.sync(&transport).unwrap();
        assert!(connection
            .publish_device_public_key(&transport, &mut store)
            .unwrap());
        assert_eq!(transport.actions.borrow().len(), 2);
    }

    #[test]
    fn existing_matching_key_is_not_uploaded_and_conflicting_key_fails_closed() {
        let transport = KeyLifecycleTransport::default();
        let mut connection = Connection::new(TestStorage);
        connection
            .register(&transport, "http://localhost:8080", "code", "name", "model")
            .unwrap();
        let expected = connection
            .enrollment
            .as_ref()
            .unwrap()
            ._secrets
            .signing_public_key();
        let mut store = Store::new(
            SqliteConnection::open_in_memory().unwrap(),
            Limits {
                max_pending: 8,
                max_payload_bytes: 800 * 1024,
            },
        )
        .unwrap();
        *transport.own_key.borrow_mut() = Some(BASE64.encode(expected));
        connection.sync(&transport).unwrap();
        assert!(connection
            .publish_device_public_key(&transport, &mut store)
            .unwrap());
        assert!(transport.actions.borrow().is_empty());

        *transport.own_key.borrow_mut() = Some(BASE64.encode([9u8; 32]));
        connection.sync(&transport).unwrap();
        assert_eq!(
            connection.publish_device_public_key(&transport, &mut store),
            Err(Error::InvalidResponse)
        );
        assert!(transport.actions.borrow().is_empty());
    }

    #[test]
    fn lost_capability_reply_is_flushed_before_inventory_is_queued() {
        let transport = RetryTransport::default();
        let mut connection = Connection::new(TestStorage);
        connection
            .register(&transport, "http://localhost:8080", "code", "name", "model")
            .unwrap();
        let enrollment_binding = connection.policy_enrollment_binding().unwrap().to_owned();
        connection.desktop_sync_v1 = true;
        let mut store = Store::new(
            SqliteConnection::open_in_memory().unwrap(),
            Limits {
                max_pending: 8,
                max_payload_bytes: 800 * 1024,
            },
        )
        .unwrap();
        assert_eq!(
            connection.register_desktop_capability(&transport, &mut store),
            Err(Error::Transport)
        );
        connection
            .push_desktop_inventory_snapshot(
                &transport,
                &mut store,
                &Encryptor::new(&[7; 16], 0).unwrap(),
                vec![ObservedDesktopApp {
                    canonical_id: "mac:com.example.Editor".into(),
                    display_name: "Editor".into(),
                }],
            )
            .unwrap();
        assert!(store
            .pending_desktop_actions(&enrollment_binding)
            .unwrap()
            .is_empty());
        let requests = transport.requests.borrow();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0]["actions"], requests[1]["actions"]);
        assert_eq!(requests[2]["actions"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn mismatched_or_duplicate_category_records_are_unsupported() {
        let mut mismatched = full_snapshot();
        mismatched["rules"][0]["categoryId"] = json!("other");
        assert_eq!(
            parse_policy_snapshot(&mismatched).unwrap().health,
            PolicyHealth::UnsupportedPolicy
        );
        let mut duplicate = full_snapshot();
        let repeated = duplicate["categoryBase"][0].clone();
        duplicate["categoryBase"]
            .as_array_mut()
            .unwrap()
            .push(repeated);
        assert_eq!(
            parse_policy_snapshot(&duplicate).unwrap().health,
            PolicyHealth::UnsupportedPolicy
        );
        for field in ["categoryApp", "rules", "usedTimes"] {
            let mut duplicate = full_snapshot();
            let repeated = duplicate[field][0].clone();
            duplicate[field].as_array_mut().unwrap().push(repeated);
            assert_eq!(
                parse_policy_snapshot(&duplicate).unwrap().health,
                PolicyHealth::UnsupportedPolicy,
                "duplicate {field}"
            );
        }
    }
}
