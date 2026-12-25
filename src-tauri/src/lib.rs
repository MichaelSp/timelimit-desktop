#[cfg(target_os = "macos")]
mod background;
mod enrollment;
#[cfg(any(target_os = "macos", target_os = "windows"))]
mod monotonic;
#[cfg(target_os = "macos")]
mod process_instance;
#[cfg(target_os = "macos")]
mod session_eligibility;
#[cfg(target_os = "windows")]
#[path = "background/policy_activation.rs"]
mod windows_policy_activation;
#[cfg(target_os = "macos")]
use background::{
    get_category_dashboard, get_connection_status, get_foreground_app, get_status, register_device,
    sync_server_status,
};

/// CLI service operations are dispatched before constructing any Tauri UI.
pub fn background_command() -> Option<Result<(), &'static str>> {
    #[cfg(target_os = "macos")]
    {
        background::command()
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

use rusqlite::Connection;
use serde::Serialize;
#[cfg(target_os = "macos")]
use std::{
    process::{Command, Stdio},
    time::Instant,
};
use std::{
    sync::{Arc, Mutex},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tauri::{
    image::Image,
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
    Manager, State, WindowEvent,
};
use timelimit_policy::{remaining_time_label, Status};
use timelimit_protocol::{
    Connection as ServerConnection, ConnectionStatus, EnrollmentStorage, EnrollmentStorageError,
    HttpTransport,
};
use timelimit_store::{Limits, PolicyHealth, PolicySnapshot, Store};

struct ServerState {
    connection: Arc<Mutex<ServerConnection<Box<dyn EnrollmentStorage>>>>,
    store: Arc<Mutex<Option<Store>>>,
}

#[cfg(not(target_os = "macos"))]
struct RuntimeOwner {
    // The open transaction is the cross-process lease; dropping it releases it.
    _connection: Mutex<Connection>,
}

#[cfg(not(target_os = "macos"))]
fn acquire_runtime_owner(directory: &std::path::Path) -> std::io::Result<RuntimeOwner> {
    std::fs::create_dir_all(directory)?;
    let connection =
        Connection::open(directory.join("runtime-owner.sqlite3")).map_err(std::io::Error::other)?;
    connection
        .busy_timeout(Duration::ZERO)
        .map_err(std::io::Error::other)?;
    connection
        .execute_batch("BEGIN EXCLUSIVE")
        .map_err(std::io::Error::other)?;
    Ok(RuntimeOwner {
        _connection: Mutex::new(connection),
    })
}

#[cfg(target_os = "macos")]
const OBSERVER_POLL_INTERVAL: Duration = Duration::from_secs(1);
const BACKGROUND_SYNC_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ForegroundAppObservation {
    state: &'static str,
}

/// Native-only observer record. App identity and PID must never cross the
/// Tauri command boundary; a future inventory uploader consumes it directly.
#[allow(dead_code)] // Retained for native-only inventory wiring; never serialized.
struct NativeForegroundAppObservation {
    state: &'static str,
    bundle_id: Option<String>,
    display_name: Option<String>,
    pid: Option<u32>,
    observed_at_monotonic_ms: Option<u64>,
    /// Internal gate only. Never exposed through local status or IPC.
    session_eligible: bool,
    #[cfg(target_os = "macos")]
    target: Option<process_instance::ForegroundTarget>,
}

impl NativeForegroundAppObservation {
    #[cfg(target_os = "macos")]
    fn observed_from_target(
        target: process_instance::ForegroundTarget,
        session_eligible: bool,
    ) -> Self {
        Self {
            state: "observed",
            bundle_id: timelimit_protocol::canonical_macos_bundle_id(target.bundle_id()),
            display_name: Some(target.display_name().to_owned()),
            pid: Some(target.pid()),
            observed_at_monotonic_ms: None,
            session_eligible,
            target: Some(target),
        }
    }

    #[cfg(test)]
    fn observed(bundle_id: Option<String>, display_name: String, pid: u32) -> Self {
        Self {
            state: "observed",
            bundle_id: bundle_id
                .and_then(|value| timelimit_protocol::canonical_macos_bundle_id(&value)),
            display_name: Some(display_name),
            pid: Some(pid),
            observed_at_monotonic_ms: None,
            session_eligible: true,
            #[cfg(target_os = "macos")]
            target: None,
        }
    }

    fn unavailable() -> Self {
        Self {
            state: "unavailable",
            bundle_id: None,
            display_name: None,
            pid: None,
            observed_at_monotonic_ms: None,
            session_eligible: false,
            #[cfg(target_os = "macos")]
            target: None,
        }
    }
}

impl From<&NativeForegroundAppObservation> for ForegroundAppObservation {
    fn from(value: &NativeForegroundAppObservation) -> Self {
        Self { state: value.state }
    }
}

#[cfg(target_os = "macos")]
fn observe_foreground_app(
    session: &session_eligibility::SessionNotifications,
) -> Result<NativeForegroundAppObservation, ()> {
    let target = process_instance::ForegroundTarget::capture()?;
    let mut observation = NativeForegroundAppObservation::observed_from_target(
        target,
        session_eligibility::foreground(session).is_eligible(),
    );
    observation.observed_at_monotonic_ms = Some(monotonic::unix_ms());
    Ok(observation)
}

fn observer_transition(
    result: Result<NativeForegroundAppObservation, ()>,
) -> NativeForegroundAppObservation {
    result.unwrap_or_else(|_| NativeForegroundAppObservation::unavailable())
}

#[cfg(any(test, not(target_os = "macos")))]
fn unsupported_platform_observation() -> NativeForegroundAppObservation {
    NativeForegroundAppObservation {
        state: "unsupported_platform",
        bundle_id: None,
        display_name: None,
        pid: None,
        observed_at_monotonic_ms: None,
        session_eligible: false,
        #[cfg(target_os = "macos")]
        target: None,
    }
}

#[cfg(not(target_os = "macos"))]
#[derive(Clone)]
struct ForegroundObserverState {
    current: Arc<Mutex<NativeForegroundAppObservation>>,
}

#[cfg(not(target_os = "macos"))]
impl ForegroundObserverState {
    fn new() -> Self {
        #[cfg(target_os = "macos")]
        let current = NativeForegroundAppObservation::unavailable();
        #[cfg(not(target_os = "macos"))]
        let current = unsupported_platform_observation();

        Self {
            current: Arc::new(Mutex::new(current)),
        }
    }

    fn coarse_status(&self) -> ForegroundAppObservation {
        self.current
            .lock()
            .map(|current| ForegroundAppObservation::from(&*current))
            .unwrap_or(ForegroundAppObservation {
                state: "unavailable",
            })
    }
}

#[cfg(not(target_os = "macos"))]
fn start_foreground_observer(_observer: &ForegroundObserverState) {}

#[tauri::command]
#[cfg(not(target_os = "macos"))]
fn get_foreground_app(state: State<'_, ForegroundObserverState>) -> ForegroundAppObservation {
    state.coarse_status()
}

struct UnavailableEnrollmentStorage;

impl EnrollmentStorage for UnavailableEnrollmentStorage {
    fn load(
        &self,
    ) -> Result<Option<timelimit_protocol::RestoredEnrollment>, EnrollmentStorageError> {
        Err(EnrollmentStorageError)
    }

    fn save(
        &self,
        _metadata: &timelimit_protocol::EnrollmentMetadata,
        _credential: &str,
    ) -> Result<timelimit_protocol::EnrollmentCredential, EnrollmentStorageError> {
        Err(EnrollmentStorageError)
    }
}

#[tauri::command]
#[cfg(not(target_os = "macos"))]
fn get_connection_status(state: State<'_, ServerState>) -> Result<ConnectionStatus, &'static str> {
    state
        .connection
        .try_lock()
        .map(|connection| connection.status())
        .map_err(|_| "Server operation in progress or unavailable.")
}

#[tauri::command]
#[cfg(target_os = "windows")]
fn get_category_dashboard(
    server: State<'_, ServerState>,
    store: State<'_, LocalStoreState>,
) -> Result<serde_json::Value, &'static str> {
    let connection = server
        .connection
        .try_lock()
        .map_err(|_| "Server operation in progress or unavailable.")?;
    let binding = connection
        .policy_enrollment_binding()
        .ok_or("Category dashboard unavailable.")?
        .to_owned();
    let clock = connection
        .trusted_clock()
        .cloned()
        .ok_or("Category dashboard unavailable.")?;
    let mut store_guard = store
        .store
        .lock()
        .map_err(|_| "Category dashboard unavailable.")?;
    let local_store = store_guard
        .as_mut()
        .ok_or("Category dashboard unavailable.")?;
    let mut snapshot = local_store
        .policy_snapshot()
        .map_err(|_| "Category dashboard unavailable.")?
        .ok_or("Category dashboard unavailable.")?;
    let usage_effects = local_store
        .local_usage_effects(&binding)
        .map_err(|_| "Category dashboard unavailable.")?;
    if !windows_policy_activation::apply_usage_effects(&mut snapshot, &usage_effects) {
        return Err("Category dashboard unavailable.");
    }
    let dashboard = windows_policy_activation::category_dashboard(
        &snapshot,
        &binding,
        &clock,
        monotonic::unix_ms(),
    )
    .ok_or("Category dashboard unavailable.")?;
    serde_json::to_value(dashboard).map_err(|_| "Category dashboard unavailable.")
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn get_category_dashboard() -> Result<serde_json::Value, &'static str> {
    Err("Category dashboard unavailable.")
}

#[tauri::command]
#[cfg(not(target_os = "macos"))]
async fn register_device(
    state: State<'_, ServerState>,
    server_url: String,
    register_token: String,
    device_name: String,
) -> Result<ConnectionStatus, &'static str> {
    let server = ServerState {
        connection: Arc::clone(&state.connection),
        store: Arc::clone(&state.store),
    };
    tauri::async_runtime::spawn_blocking(move || {
        register(&server, &server_url, &register_token, &device_name)
    })
    .await
    .map_err(|_| "Server operation unavailable.")?
}

#[cfg(not(target_os = "macos"))]
fn register(
    server: &ServerState,
    server_url: &str,
    register_token: &str,
    device_name: &str,
) -> Result<ConnectionStatus, &'static str> {
    register_with_policy_refresh(server, server_url, register_token, device_name)
        .map(|outcome| outcome.status)
}

struct PolicyRefreshOutcome {
    status: ConnectionStatus,
    pull_succeeded: bool,
    transient_network_failure: bool,
    capability_error: Option<timelimit_protocol::Error>,
}

fn policy_pull_usable(pull_succeeded: bool, trusted_clock_available: bool) -> bool {
    pull_succeeded && trusted_clock_available
}

fn register_with_policy_refresh(
    server: &ServerState,
    server_url: &str,
    register_token: &str,
    device_name: &str,
) -> Result<PolicyRefreshOutcome, &'static str> {
    let store = &server.store;
    let mut connection = server
        .connection
        .try_lock()
        .map_err(|_| "Server operation in progress or unavailable.")?;
    recover_connection(&mut connection, store)?;
    let transport = HttpTransport::new().map_err(|e| e.message())?;
    let model = format!("TimeLimit Desktop prototype ({})", std::env::consts::OS);
    connection
        .register(&transport, server_url, register_token, device_name, &model)
        .map_err(|e| e.message())?;
    // Keep the credential after a failed initial pull: the one-use add-device
    // code has already been consumed. The user can retry Sync status.
    let binding = connection
        .policy_enrollment_binding()
        .ok_or("Local policy storage unavailable.")?
        .to_owned();
    let sync_result = sync_with_durable_requests(&mut connection, &transport, &store);
    if matches!(sync_result, Err(timelimit_protocol::Error::DeviceRemoved)) {
        return Ok(PolicyRefreshOutcome {
            status: connection.status(),
            pull_succeeded: false,
            transient_network_failure: false,
            capability_error: Some(timelimit_protocol::Error::DeviceRemoved),
        });
    }
    let trusted_clock_available = connection.trusted_clock().is_some();
    let pull_succeeded = policy_pull_usable(sync_result.is_ok(), trusted_clock_available);
    match sync_result {
        Ok(snapshot) => persist_policy_snapshot(
            &store,
            &binding,
            snapshot,
            policy_received_at_unix_seconds(&connection)?,
        )?,
        Err(
            timelimit_protocol::Error::InvalidResponse
            | timelimit_protocol::Error::ResponseTooLarge,
        ) => invalidate_policy_snapshot(&store, &binding)?,
        Err(_) => {}
    }
    // This has no inventory/key material. It records the server-side
    // desktop capability required before a later encrypted upload.
    let capability_error = register_desktop_capability(&mut connection, &transport, &store).err();
    if capability_error == Some(timelimit_protocol::Error::DeviceRemoved) {
        if let Ok(mut guard) = store.lock() {
            if let Some(local_store) = guard.as_mut() {
                let _ = connection.resume_revocation(local_store);
            }
        }
        return Ok(PolicyRefreshOutcome {
            status: connection.status(),
            pull_succeeded: false,
            transient_network_failure: false,
            capability_error,
        });
    }
    if capability_error.is_some() {
        return Err("Desktop capability registration failed.");
    }
    Ok(PolicyRefreshOutcome {
        status: connection.status(),
        pull_succeeded,
        transient_network_failure: false,
        capability_error: None,
    })
}

#[tauri::command]
#[cfg(not(target_os = "macos"))]
async fn sync_server_status(
    state: State<'_, ServerState>,
) -> Result<ConnectionStatus, &'static str> {
    let server = ServerState {
        connection: Arc::clone(&state.connection),
        store: Arc::clone(&state.store),
    };
    tauri::async_runtime::spawn_blocking(move || sync(&server))
        .await
        .map_err(|_| "Server operation unavailable.")?
}

#[cfg(not(target_os = "macos"))]
fn sync(server: &ServerState) -> Result<ConnectionStatus, &'static str> {
    sync_with_policy_refresh(server).map(|outcome| outcome.status)
}

fn sync_with_policy_refresh(server: &ServerState) -> Result<PolicyRefreshOutcome, &'static str> {
    let store = &server.store;
    let mut connection = server
        .connection
        .try_lock()
        .map_err(|_| "Server operation in progress or unavailable.")?;
    recover_connection(&mut connection, store)?;
    let transport = HttpTransport::new().map_err(|e| e.message())?;
    let binding = connection
        .policy_enrollment_binding()
        .ok_or("Local policy storage unavailable.")?
        .to_owned();
    let sync_result = sync_with_durable_requests(&mut connection, &transport, &store);
    if matches!(sync_result, Err(timelimit_protocol::Error::DeviceRemoved)) {
        return Ok(PolicyRefreshOutcome {
            status: connection.status(),
            pull_succeeded: false,
            transient_network_failure: false,
            capability_error: Some(timelimit_protocol::Error::DeviceRemoved),
        });
    }
    let trusted_clock_available = connection.trusted_clock().is_some();
    let pull_succeeded = policy_pull_usable(sync_result.is_ok(), trusted_clock_available);
    let transient_network_failure =
        matches!(sync_result, Err(timelimit_protocol::Error::NetworkFailure));
    match sync_result {
        Ok(snapshot) => persist_policy_snapshot(
            &store,
            &binding,
            snapshot,
            policy_received_at_unix_seconds(&connection)?,
        )?,
        Err(
            timelimit_protocol::Error::InvalidResponse
            | timelimit_protocol::Error::ResponseTooLarge,
        ) => invalidate_policy_snapshot(&store, &binding)?,
        Err(_) => {}
    }
    let capability_error = register_desktop_capability(&mut connection, &transport, &store).err();
    if capability_error == Some(timelimit_protocol::Error::DeviceRemoved) {
        if let Ok(mut guard) = store.lock() {
            if let Some(local_store) = guard.as_mut() {
                let _ = connection.resume_revocation(local_store);
            }
        }
        return Ok(PolicyRefreshOutcome {
            status: connection.status(),
            pull_succeeded: false,
            transient_network_failure: false,
            capability_error,
        });
    }
    Ok(PolicyRefreshOutcome {
        status: connection.status(),
        pull_succeeded,
        transient_network_failure,
        capability_error,
    })
}

fn recover_connection(
    connection: &mut ServerConnection<Box<dyn EnrollmentStorage>>,
    store: &Arc<Mutex<Option<Store>>>,
) -> Result<(), &'static str> {
    let mut guard = store
        .lock()
        .map_err(|_| "Local policy storage unavailable.")?;
    let store = guard.as_mut().ok_or("Local policy storage unavailable.")?;
    connection
        .resume_revocation(store)
        .map_err(|_| "Local cleanup unavailable.")?;
    connection.reload_enrollment();
    Ok(())
}

fn sync_with_durable_requests(
    connection: &mut ServerConnection<Box<dyn EnrollmentStorage>>,
    transport: &HttpTransport,
    store: &Arc<Mutex<Option<Store>>>,
) -> Result<timelimit_protocol::PolicySnapshot, timelimit_protocol::Error> {
    let mut guard = store
        .lock()
        .map_err(|_| timelimit_protocol::Error::Transport)?;
    let store = guard.as_mut().ok_or(timelimit_protocol::Error::Transport)?;
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    {
        connection.sync_with_store_and_monotonic_clock(transport, store, monotonic::unix_ms)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        connection.sync_with_store(transport, store)
    }
}

fn register_desktop_capability(
    connection: &mut ServerConnection<Box<dyn EnrollmentStorage>>,
    transport: &HttpTransport,
    store: &Arc<Mutex<Option<Store>>>,
) -> Result<(), timelimit_protocol::Error> {
    let mut guard = store
        .lock()
        .map_err(|_| timelimit_protocol::Error::Transport)?;
    let store = guard.as_mut().ok_or(timelimit_protocol::Error::Transport)?;
    connection.register_desktop_capability(transport, store)?;
    // Publication is gated by the successful full pull observation held
    // privately by the protocol layer. This adds no webview status fields.
    if matches!(
        connection.publish_device_public_key(transport, store),
        Err(timelimit_protocol::Error::DeviceRemoved)
    ) {
        return Err(timelimit_protocol::Error::DeviceRemoved);
    }
    Ok(())
}

const STORE_LIMITS: Limits = Limits {
    max_pending: 1_024,
    max_payload_bytes: 800 * 1_024,
};

struct LocalStoreState {
    store: Arc<Mutex<Option<Store>>>,
}

impl LocalStoreState {
    fn new(store: Option<Store>) -> Self {
        Self {
            store: Arc::new(Mutex::new(store)),
        }
    }

    fn health(&self) -> StorageStatus {
        match self.store.lock() {
            Ok(store) if store.as_ref().is_some_and(|store| store.status().is_ok()) => {
                StorageStatus::Ready
            }
            _ => StorageStatus::Unavailable,
        }
    }
}

fn policy_received_at_unix_seconds(
    connection: &ServerConnection<Box<dyn EnrollmentStorage>>,
) -> Result<u64, &'static str> {
    #[cfg(target_os = "windows")]
    {
        let clock = connection
            .trusted_clock()
            .ok_or("Category dashboard unavailable.")?;
        let (now, _) = clock
            .unix_ms_bounds(monotonic::unix_ms())
            .map_err(|_| "Category dashboard unavailable.")?;
        return Ok(now / 1_000);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = connection;
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|duration| duration.as_secs())
            .ok_or("Local policy storage unavailable.")
    }
}

fn persist_policy_snapshot(
    store: &Arc<Mutex<Option<Store>>>,
    enrollment_binding: &str,
    snapshot: timelimit_protocol::PolicySnapshot,
    received_at_unix_seconds: u64,
) -> Result<(), &'static str> {
    let health = match snapshot.health {
        timelimit_protocol::PolicyHealth::Inactive => PolicyHealth::Inactive,
        timelimit_protocol::PolicyHealth::Ready => PolicyHealth::Ready,
        timelimit_protocol::PolicyHealth::UnsupportedPolicy => PolicyHealth::UnsupportedPolicy,
    };
    let mut guard = store
        .lock()
        .map_err(|_| "Local policy storage unavailable.")?;
    let reconcile_through = snapshot.reconcile_through;
    let usage_frontier = snapshot.captured_usage_frontier;
    let stored = PolicySnapshot {
        enrollment_binding: enrollment_binding.to_owned(),
        full_version: snapshot.full_version,
        api_level: snapshot.api_level,
        received_at_unix_seconds,
        health,
        policy: snapshot.policy,
    };
    let store = guard.as_mut().ok_or("Local policy storage unavailable.")?;
    if health != PolicyHealth::UnsupportedPolicy && usage_frontier.is_some() {
        store.save_policy_snapshot_after_pull(&stored, reconcile_through, usage_frontier)
    } else if let Some(through) =
        reconcile_through.filter(|_| health != PolicyHealth::UnsupportedPolicy)
    {
        store.save_policy_snapshot_after_receipt(&stored, through)
    } else {
        store.save_policy_snapshot(&stored)
    }
    .map_err(|_| "Local policy storage unavailable.")
}

fn invalidate_policy_snapshot(
    store: &Arc<Mutex<Option<Store>>>,
    enrollment_binding: &str,
) -> Result<(), &'static str> {
    store
        .lock()
        .map_err(|_| "Local policy storage unavailable.")?
        .as_mut()
        .ok_or("Local policy storage unavailable.")?
        .invalidate_policy_snapshot(enrollment_binding)
        .map_err(|_| "Local policy storage unavailable.")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StorageStatus {
    Ready,
    Unavailable,
}

impl StorageStatus {
    fn label(self) -> &'static str {
        match self {
            Self::Ready => "Ready — local and non-authoritative",
            Self::Unavailable => "Unavailable",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::Ready => {
                "Local storage is ready, but it is user-writable and non-authoritative. No monitoring or enforcement is active."
            }
            Self::Unavailable => {
                "Local storage is unavailable. No monitoring or enforcement is active."
            }
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LocalStatus {
    mode: &'static str,
    health: &'static str,
    storage_health: &'static str,
    policy_health: &'static str,
    remaining_time: String,
    active_category: Option<String>,
    policy_age_seconds: Option<u64>,
    status_message: &'static str,
}

#[tauri::command]
#[cfg(not(target_os = "macos"))]
fn get_status(store: State<'_, LocalStoreState>) -> LocalStatus {
    local_status(&store)
}

fn local_status(store: &LocalStoreState) -> LocalStatus {
    let status = Status::local_observe();
    let storage = store.health();
    let snapshot = store
        .store
        .lock()
        .ok()
        .and_then(|store| store.as_ref()?.policy_snapshot().ok().flatten());
    let (policy_health, policy_age_seconds) = match snapshot {
        Some(snapshot) => (
            snapshot.health.as_str(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|now| {
                    now.as_secs()
                        .saturating_sub(snapshot.received_at_unix_seconds)
                }),
        ),
        None => ("inactive", None),
    };
    LocalStatus {
        mode: status.enforcement_level().label(),
        health: status.health().label(),
        storage_health: storage.label(),
        policy_health,
        remaining_time: remaining_time_label(status.remaining_time()),
        active_category: status.active_category().map(str::to_owned),
        policy_age_seconds: policy_age_seconds.or(status.policy_age_seconds()),
        status_message: storage.message(),
    }
}

#[cfg(not(target_os = "macos"))]
fn initialize_local_store(app: &tauri::App) -> LocalStoreState {
    initialize_local_store_at(app.path().app_data_dir().ok().as_deref())
}

fn initialize_local_store_at(directory: Option<&std::path::Path>) -> LocalStoreState {
    let store = (|| {
        let directory = directory?;
        std::fs::create_dir_all(&directory).ok()?;
        let connection = Connection::open(directory.join("timelimit.sqlite3")).ok()?;
        Store::new(connection, STORE_LIMITS).ok()
    })();
    LocalStoreState::new(store)
}

#[cfg(not(target_os = "macos"))]
fn initialize_server_state(app: &tauri::App, store: Arc<Mutex<Option<Store>>>) -> ServerState {
    initialize_server_state_at(app.path().app_data_dir().ok().as_deref(), store)
}

fn initialize_server_state_at(
    directory: Option<&std::path::Path>,
    store: Arc<Mutex<Option<Store>>>,
) -> ServerState {
    let storage: Box<dyn EnrollmentStorage> = (|| {
        let directory = directory?;
        std::fs::create_dir_all(&directory).ok()?;
        let storage =
            enrollment::NativeEnrollmentStorage::open(&directory.join("enrollment.sqlite3"))
                .ok()?;
        if let Ok(mut guard) = store.lock() {
            if let Some(local_store) = guard.as_mut() {
                let _ = EnrollmentStorage::recover_revocation(&storage, local_store);
            }
        }
        Some(storage)
    })()
    .map(|storage| Box::new(storage) as Box<dyn EnrollmentStorage>)
    .unwrap_or_else(|| Box::new(UnavailableEnrollmentStorage));
    ServerState {
        connection: Arc::new(Mutex::new(ServerConnection::new(storage))),
        store,
    }
}

#[cfg(not(target_os = "macos"))]
fn start_background_sync(server: &ServerState) {
    let connection = Arc::clone(&server.connection);
    let store = Arc::clone(&server.store);
    let _ = thread::Builder::new()
        .name("server-sync".to_owned())
        .spawn(move || loop {
            if let (Ok(mut connection), Ok(transport)) =
                (connection.try_lock(), HttpTransport::new())
            {
                if recover_connection(&mut connection, &store).is_err() {
                    drop(connection);
                    thread::sleep(BACKGROUND_SYNC_INTERVAL);
                    continue;
                }
                if connection.status().registered {
                    if let Some(binding) = connection.policy_enrollment_binding().map(str::to_owned)
                    {
                        let sync_result =
                            sync_with_durable_requests(&mut connection, &transport, &store);
                        match sync_result {
                            Ok(snapshot) => {
                                if let Ok(received_at) =
                                    policy_received_at_unix_seconds(&connection)
                                {
                                    let _ = persist_policy_snapshot(
                                        &store,
                                        &binding,
                                        snapshot,
                                        received_at,
                                    );
                                } else {
                                    let _ = invalidate_policy_snapshot(&store, &binding);
                                }
                            }
                            Err(
                                timelimit_protocol::Error::InvalidResponse
                                | timelimit_protocol::Error::ResponseTooLarge,
                            ) => {
                                let _ = invalidate_policy_snapshot(&store, &binding);
                            }
                            Err(_) => {}
                        }
                    }
                    if connection.status().registered
                        && register_desktop_capability(&mut connection, &transport, &store)
                            == Err(timelimit_protocol::Error::DeviceRemoved)
                    {
                        let _ = recover_connection(&mut connection, &store);
                    }
                }
            }
            thread::sleep(BACKGROUND_SYNC_INTERVAL);
        });
}

// Small monochrome T; no file access or external icon assets needed.
fn tray_icon() -> Image<'static> {
    let mut rgba = vec![0; 16 * 16 * 4];
    for y in 2..14 {
        for x in 2..14 {
            if y < 5 || (6..10).contains(&x) {
                rgba[(y * 16 + x) * 4 + 3] = 255;
            }
        }
    }
    Image::new_owned(rgba, 16, 16)
}

pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_status,
            get_foreground_app,
            get_connection_status,
            get_category_dashboard,
            register_device,
            sync_server_status
        ])
        .setup(|app| {
            #[cfg(target_os = "macos")]
            background::setup(app)?;
            #[cfg(not(target_os = "macos"))]
            {
                let directory = app.path().app_data_dir()?;
                app.manage(acquire_runtime_owner(&directory)?);
                let observer = ForegroundObserverState::new();
                start_foreground_observer(&observer);
                app.manage(observer);
                let store = initialize_local_store(app);
                let policy_store = Arc::clone(&store.store);
                app.manage(store);
                let server = initialize_server_state(app, policy_store);
                start_background_sync(&server);
                app.manage(server);
            }
            let open = MenuItem::with_id(app, "open", "Open TimeLimit", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &quit])?;
            TrayIconBuilder::new()
                .icon(tray_icon())
                .icon_as_template(true)
                .tooltip("TimeLimit Desktop")
                .menu(&menu)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => {
                        if let Some(window) = app.get_webview_window("main") {
                            // Log platform errors; keep the tray usable for another attempt.
                            for result in [window.unminimize(), window.show(), window.set_focus()] {
                                if let Err(error) = result {
                                    eprintln!("Could not open TimeLimit window: {error}");
                                }
                            }
                        }
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                if let Err(error) = window.hide() {
                    eprintln!("Could not hide TimeLimit window: {error}");
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("failed to run TimeLimit Desktop");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    fn memory_store() -> Store {
        Store::new(Connection::open_in_memory().unwrap(), STORE_LIMITS).unwrap()
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn runtime_owner_excludes_a_second_instance_until_release() {
        let mut nonce = [0_u8; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let name = nonce
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let directory = std::env::temp_dir().join(format!("timelimit-owner-{name}"));
        let first = acquire_runtime_owner(&directory).unwrap();
        assert!(acquire_runtime_owner(&directory).is_err());
        drop(first);
        let next = acquire_runtime_owner(&directory).unwrap();
        drop(next);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn policy_pull_requires_trusted_clock_for_activation() {
        assert!(policy_pull_usable(true, true));
        assert!(!policy_pull_usable(true, false));
        assert!(!policy_pull_usable(false, true));
    }

    #[test]
    fn ready_storage_maps_to_non_authoritative_status() {
        let status = local_status(&LocalStoreState::new(Some(memory_store())));

        assert_eq!(status.storage_health, "Ready — local and non-authoritative");
        assert!(status.status_message.contains("user-writable"));
        assert!(status
            .status_message
            .contains("No monitoring or enforcement"));
        assert_eq!(status.remaining_time, "Unknown");
        assert_eq!(status.active_category, None);
        assert_eq!(status.policy_age_seconds, None);
    }

    #[test]
    fn unavailable_storage_maps_to_safe_degraded_status() {
        let status = local_status(&LocalStoreState::new(None));

        assert_eq!(status.storage_health, "Unavailable");
        assert_eq!(
            status.status_message,
            "Local storage is unavailable. No monitoring or enforcement is active."
        );
    }

    #[test]
    fn poisoned_storage_lock_maps_to_safe_degraded_status() {
        let store = LocalStoreState::new(Some(memory_store()));
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _guard = store.store.lock().unwrap();
            panic!("poison test lock");
        }));

        let status = local_status(&store);
        assert_eq!(status.storage_health, "Unavailable");
        assert_eq!(
            status.status_message,
            "Local storage is unavailable. No monitoring or enforcement is active."
        );
    }

    #[test]
    fn non_macos_observer_is_safely_unsupported() {
        let observation = unsupported_platform_observation();
        assert_eq!(observation.state, "unsupported_platform");
        assert_eq!(observation.bundle_id, None);
        assert_eq!(observation.display_name, None);
        assert_eq!(observation.pid, None);
    }

    #[test]
    fn failed_observation_clears_native_identity_and_is_unavailable() {
        let observation = observer_transition(Err(()));

        assert_eq!(observation.state, "unavailable");
        assert_eq!(observation.bundle_id, None);
        assert_eq!(observation.display_name, None);
        assert_eq!(observation.pid, None);
    }
}
