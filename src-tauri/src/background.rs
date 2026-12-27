//! Same-user macOS runtime. Only the lock holder opens storage or runs workers.
//! This is observation and sync, not enforcement or a same-user security boundary.
#[cfg(target_os = "macos")]
mod notifications;
mod policy_activation;

use super::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            net::{UnixListener, UnixStream},
            prelude::{FromRawFd, OsStrExt},
            process::CommandExt,
        },
    },
    path::{Path, PathBuf},
    sync::{mpsc, Arc, Mutex},
};

const IDENTIFIER: &str = "io.timelimit.desktop.observe";
const LABEL: &str = "io.timelimit.desktop.observe.background";
const UNAVAILABLE: &str = "Background service unavailable.";
const MAX_FRAME: usize = 4 * 1024 * 1024;
const IPC_TIMEOUT: Duration = Duration::from_secs(60);
const IPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const IPC_FRAME_TIMEOUT: Duration = Duration::from_secs(2);
const IPC_READ_SLICE: Duration = Duration::from_millis(100);
const SESSION_TICK_INTERVAL: Duration = Duration::from_millis(50);
const MAX_DEFERRED_INVENTORY_OBSERVATIONS: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq)]
struct InventoryBinding {
    identity: String,
    generation: u64,
}

#[derive(Default)]
struct InventoryCaptureBinding {
    current: Option<InventoryBinding>,
    generation: u64,
}

impl InventoryCaptureBinding {
    fn update(&mut self, identity: Option<String>) {
        if self.current.as_ref().map(|binding| &binding.identity) == identity.as_ref() {
            return;
        }
        self.generation = match self.generation.checked_add(1) {
            Some(generation) => generation,
            None => {
                self.current = None;
                return;
            }
        };
        self.current = identity.map(|identity| InventoryBinding {
            identity,
            generation: self.generation,
        });
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BoundInventoryObservation {
    binding: InventoryBinding,
    app: timelimit_protocol::ObservedDesktopApp,
}

#[derive(Default)]
struct InventoryObservationQueue {
    binding: Option<InventoryBinding>,
    last_seen: Option<timelimit_protocol::ObservedDesktopApp>,
    seen_ids: HashSet<String>,
    deferred: VecDeque<timelimit_protocol::ObservedDesktopApp>,
}

impl InventoryObservationQueue {
    fn set_binding(&mut self, binding: Option<InventoryBinding>) {
        if self.binding != binding {
            *self = Self {
                binding,
                ..Self::default()
            };
        }
    }

    fn observe(&mut self, observation: Option<timelimit_protocol::ObservedDesktopApp>) {
        if self.binding.is_none() {
            return;
        }
        let Some(observation) = observation else {
            self.last_seen = None;
            return;
        };
        if self
            .last_seen
            .as_ref()
            .is_some_and(|last| last.canonical_id == observation.canonical_id)
        {
            self.last_seen = Some(observation.clone());
            if let Some(pending) = self
                .deferred
                .iter_mut()
                .find(|pending| pending.canonical_id == observation.canonical_id)
            {
                pending.display_name = observation.display_name;
            }
            return;
        }
        if self.seen_ids.contains(&observation.canonical_id) {
            self.last_seen = Some(observation.clone());
            if let Some(pending) = self
                .deferred
                .iter_mut()
                .find(|pending| pending.canonical_id == observation.canonical_id)
            {
                pending.display_name = observation.display_name;
            }
            return;
        }
        if self.seen_ids.len() >= MAX_DEFERRED_INVENTORY_OBSERVATIONS {
            // The service supports at most 128 unique app identities. This
            // per-binding cap rejects later unseen identities.
            self.last_seen = Some(observation);
            return;
        }
        if self.deferred.len() >= MAX_DEFERRED_INVENTORY_OBSERVATIONS {
            // Keep last_seen unchanged so a still-foreground app retries once
            // deferred capacity opens; its ID is not yet recorded as seen.
            return;
        }
        self.seen_ids.insert(observation.canonical_id.clone());
        self.last_seen = Some(observation.clone());
        self.deferred.push_back(observation);
    }

    fn flush(&mut self, sender: &mpsc::SyncSender<BoundInventoryObservation>) {
        let Some(binding) = self.binding.as_ref() else {
            return;
        };
        while let Some(observation) = self.deferred.front().cloned() {
            if sender
                .try_send(BoundInventoryObservation {
                    binding: binding.clone(),
                    app: observation,
                })
                .is_err()
            {
                break;
            }
            self.deferred.pop_front();
        }
    }
}

fn remaining_session_tick_delay(elapsed: Duration) -> Duration {
    SESSION_TICK_INTERVAL.saturating_sub(elapsed)
}

fn hex_epoch(epoch: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut value = String::with_capacity(epoch.len() * 2);
    for byte in epoch {
        value.push(HEX[(byte >> 4) as usize] as char);
        value.push(HEX[(byte & 0x0f) as usize] as char);
    }
    value
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "command", deny_unknown_fields)]
enum Request {
    Status {},
    Foreground {},
    Connection {},
    CategoryDashboard {},
    Register {
        server_url: String,
        register_token: String,
        device_name: String,
    },
    Sync {},
    Shutdown {},
}

pub(super) struct Client {
    directory: PathBuf,
}

#[derive(Clone, Copy)]
struct CoarseObservation {
    state: &'static str,
}

#[derive(Clone)]
struct ObserverMailbox(Arc<Mutex<CoarseObservation>>);

impl ObserverMailbox {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(CoarseObservation {
            state: "unavailable",
        })))
    }

    fn publish(&self, observation: &NativeForegroundAppObservation) {
        let observation = CoarseObservation {
            state: observation.state,
        };
        if let Ok(mut current) = self.0.lock() {
            *current = observation;
        }
    }

    fn status(&self) -> ForegroundAppObservation {
        self.0
            .lock()
            .map(|value| ForegroundAppObservation { state: value.state })
            .unwrap_or(ForegroundAppObservation {
                state: "unavailable",
            })
    }
}

#[derive(Clone)]
struct PolicyInputs {
    binding: String,
    device_id: String,
    snapshot: timelimit_store::PolicySnapshot,
    enforcement_fingerprints: HashMap<String, [u8; 32]>,
    clock: Option<timelimit_protocol::clock::TrustedClock>,
}

struct UsageCommit {
    binding: String,
    category_id: String,
    day_epoch: u64,
    interval_id: String,
    used_ms: u64,
    extra_ms: u64,
    reply: mpsc::SyncSender<UsageCommitResult>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UsageCommitResult {
    Committed,
    Retry,
    Abandon,
}

struct PendingUsageCommit {
    binding: String,
    category_id: String,
    day_epoch: u64,
    interval_id: String,
    used_ms: u64,
    extra_ms: u64,
    reply: Option<mpsc::Receiver<UsageCommitResult>>,
}

enum ActivationInputs {
    Inactive,
    Ready(Arc<PolicyInputs>),
}

struct PolicyMailbox {
    generation: u64,
    inputs: ActivationInputs,
}

#[derive(Clone)]
struct PolicyMailboxHandle(Arc<Mutex<PolicyMailbox>>);

impl PolicyMailboxHandle {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(PolicyMailbox {
            generation: 0,
            inputs: ActivationInputs::Inactive,
        })))
    }

    fn invalidate(&self) {
        if let Ok(mut mailbox) = self.0.lock() {
            mailbox.generation = mailbox.generation.wrapping_add(1);
            mailbox.inputs = ActivationInputs::Inactive;
        }
    }

    fn publish(&self, inputs: Option<PolicyInputs>) {
        let inputs = inputs
            .map(|inputs| ActivationInputs::Ready(Arc::new(inputs)))
            .unwrap_or(ActivationInputs::Inactive);
        if let Ok(mut mailbox) = self.0.lock() {
            mailbox.generation = mailbox.generation.wrapping_add(1);
            mailbox.inputs = inputs;
        }
    }

    fn snapshot(&self) -> (u64, Option<Arc<PolicyInputs>>) {
        self.0
            .lock()
            .map(|mailbox| {
                let inputs = match &mailbox.inputs {
                    ActivationInputs::Inactive => None,
                    ActivationInputs::Ready(inputs) => Some(Arc::clone(inputs)),
                };
                (mailbox.generation, inputs)
            })
            .unwrap_or((u64::MAX, None))
    }

    fn restore_if_current_binding(&self, inputs: Option<Arc<PolicyInputs>>, binding: Option<&str>) {
        let Some(inputs) = inputs.filter(|inputs| Some(inputs.binding.as_str()) == binding) else {
            self.publish(None);
            return;
        };
        self.publish(Some((*inputs).clone()));
    }

    fn is_current_generation(&self, generation: u64) -> bool {
        self.0
            .lock()
            .is_ok_and(|mailbox| mailbox.generation == generation)
    }
}

fn data_directory() -> Result<PathBuf, &'static str> {
    // Matches Tauri 2's app_data_dir exactly; credential service remains unchanged.
    dirs::data_dir()
        .map(|path| path.join(IDENTIFIER))
        .ok_or(UNAVAILABLE)
}

fn private_directory(directory: &Path) -> io::Result<PathBuf> {
    fs::create_dir_all(directory)?;
    let runtime = directory.join("runtime");
    match fs::DirBuilder::new().mode(0o700).create(&runtime) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error),
    }
    let metadata = fs::symlink_metadata(&runtime)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    Ok(runtime)
}

fn owner_lock(runtime: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(runtime.join("owner.lock"))?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    // SAFETY: a live file descriptor and valid flock flags. The File retains
    // the kernel lock for the complete runtime lifetime, including crashes.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

fn authenticate(stream: &UnixStream) -> io::Result<()> {
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: writable uid/gid pointers and a live Unix socket descriptor.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0
        || uid != unsafe { libc::geteuid() }
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    stream.set_read_timeout(Some(IPC_TIMEOUT))?;
    stream.set_write_timeout(Some(IPC_TIMEOUT))
}

fn write_frame(stream: &mut impl Write, value: &impl Serialize) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)
}

#[cfg(test)]
fn read_frame<T: serde::de::DeserializeOwned>(stream: &mut impl Read) -> io::Result<T> {
    let mut size = [0; 4];
    stream.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size) as usize;
    if size == 0 || size > MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes).map_err(io::Error::other)
}

fn read_exact_until(
    stream: &mut UnixStream,
    mut bytes: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !bytes.is_empty() {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "IPC frame deadline exceeded",
            ));
        }
        match stream.read(bytes) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(read) => {
                bytes = &mut bytes[read..];
                if Instant::now() >= deadline && !bytes.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "IPC frame deadline exceeded",
                    ));
                }
            }
            Err(error) if matches!(error.kind(), io::ErrorKind::Interrupted) => (),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) && Instant::now() < deadline =>
            {
                ()
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "IPC frame deadline exceeded",
                ));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn read_frame_until<T: serde::de::DeserializeOwned>(
    stream: &mut UnixStream,
    deadline: Instant,
) -> io::Result<T> {
    let mut size = [0; 4];
    read_exact_until(stream, &mut size, deadline)?;
    let size = u32::from_be_bytes(size) as usize;
    if size == 0 || size > MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; size];
    read_exact_until(stream, &mut bytes, deadline)?;
    serde_json::from_slice(&bytes).map_err(io::Error::other)
}

fn connect(path: &Path) -> io::Result<UnixStream> {
    let path = path.as_os_str().as_bytes();
    if path.is_empty()
        || path.len()
            >= unsafe { std::mem::zeroed::<libc::sockaddr_un>() }
                .sun_path
                .len()
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: socket parameters are constants; the descriptor is closed on every error path.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is live and the flags only affect this new socket.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0 {
        let error = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(error);
    }
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (target, source) in address.sun_path.iter_mut().zip(path) {
        *target = *source as libc::c_char;
    }
    let length =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + path.len() + 1) as libc::socklen_t;
    // SAFETY: address is initialized and length covers its populated prefix.
    let result =
        unsafe { libc::connect(fd, (&address as *const libc::sockaddr_un).cast(), length) };
    if result != 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINPROGRESS) {
        let error = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(error);
    }
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: poll references one valid descriptor and a bounded millisecond timeout.
    if unsafe { libc::poll(&mut poll, 1, IPC_CONNECT_TIMEOUT.as_millis() as i32) } != 1 {
        unsafe { libc::close(fd) };
        return Err(io::ErrorKind::TimedOut.into());
    }
    let mut socket_error: libc::c_int = 0;
    let mut socket_error_size = std::mem::size_of_val(&socket_error) as libc::socklen_t;
    // SAFETY: pointers and length are valid for SO_ERROR retrieval.
    if unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            &mut socket_error as *mut libc::c_int as *mut libc::c_void,
            &mut socket_error_size,
        )
    } != 0
        || socket_error != 0
    {
        unsafe { libc::close(fd) };
        return Err(io::Error::from_raw_os_error(socket_error));
    }
    // SAFETY: fd is uniquely owned after successful connection.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    stream.set_nonblocking(false)?;
    Ok(stream)
}

fn call(directory: &Path, request: &Request) -> Result<Value, &'static str> {
    let runtime = private_directory(directory).map_err(|_| UNAVAILABLE)?;
    let mut stream = connect(&runtime.join("control.sock")).map_err(|_| UNAVAILABLE)?;
    authenticate(&stream).map_err(|_| UNAVAILABLE)?;
    write_frame(&mut stream, request).map_err(|_| UNAVAILABLE)?;
    let response: Result<Value, String> =
        read_frame_until(&mut stream, Instant::now() + IPC_TIMEOUT).map_err(|_| UNAVAILABLE)?;
    // Do not reflect arbitrary socket response text through the webview.
    response.map_err(|_| "Background operation failed.")
}

pub(super) fn setup(app: &tauri::App) -> Result<(), &'static str> {
    let directory = data_directory()?;
    if app.path().app_data_dir().map_err(|_| UNAVAILABLE)? != directory {
        return Err(UNAVAILABLE);
    }
    let executable = std::env::current_exe().map_err(|_| UNAVAILABLE)?;
    notifications::request_authorization();
    thread::spawn(move || {
        let child = Command::new(executable)
            .arg("--background-service")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn();
        if let Ok(mut child) = child {
            let _ = child.wait();
        }
    });
    // No database, credential handle, observer, or sync worker exists in GUI.
    // Commands fail closed while the service is starting or unavailable.
    app.manage(Client { directory });
    Ok(())
}

async fn invoke(client: State<'_, Client>, request: Request) -> Result<Value, &'static str> {
    let directory = client.directory.clone();
    tauri::async_runtime::spawn_blocking(move || call(&directory, &request))
        .await
        .map_err(|_| UNAVAILABLE)?
}

#[tauri::command]
pub(super) async fn get_status(client: State<'_, Client>) -> Result<Value, &'static str> {
    invoke(client, Request::Status {}).await
}
#[tauri::command]
pub(super) async fn get_foreground_app(client: State<'_, Client>) -> Result<Value, &'static str> {
    invoke(client, Request::Foreground {}).await
}
#[tauri::command]
pub(super) async fn get_connection_status(
    client: State<'_, Client>,
) -> Result<Value, &'static str> {
    invoke(client, Request::Connection {}).await
}
#[tauri::command]
pub(super) async fn get_category_dashboard(
    client: State<'_, Client>,
) -> Result<Value, &'static str> {
    invoke(client, Request::CategoryDashboard {}).await
}
#[tauri::command]
pub(super) async fn register_device(
    client: State<'_, Client>,
    server_url: String,
    register_token: String,
    device_name: String,
) -> Result<Value, &'static str> {
    invoke(
        client,
        Request::Register {
            server_url,
            register_token,
            device_name,
        },
    )
    .await
}
#[tauri::command]
pub(super) async fn sync_server_status(client: State<'_, Client>) -> Result<Value, &'static str> {
    invoke(client, Request::Sync {}).await
}

fn reload(server: &ServerState, store: &LocalStoreState) -> Result<(), &'static str> {
    let mut connection = server.connection.lock().map_err(|_| UNAVAILABLE)?;
    let mut guard = store.store.lock().map_err(|_| UNAVAILABLE)?;
    let local_store = guard.as_mut().ok_or(UNAVAILABLE)?;
    connection
        .resume_revocation(local_store)
        .map_err(|_| UNAVAILABLE)?;
    connection.reload_enrollment();
    Ok(())
}

#[derive(Default)]
struct PolicyRefreshGate {
    binding: Option<String>,
    successful_policy_refresh: bool,
}

impl PolicyRefreshGate {
    fn observe_binding(&mut self, binding: Option<String>) {
        if binding != self.binding {
            self.successful_policy_refresh = false;
            self.binding = binding;
        }
    }

    fn record_pull(&mut self, server: &ServerState, pull_succeeded: bool) {
        self.record_pull_for_binding(
            runtime_policy_binding(server).ok().flatten(),
            pull_succeeded,
        );
    }

    fn record_pull_for_binding(&mut self, binding: Option<String>, pull_succeeded: bool) {
        self.binding = binding;
        self.successful_policy_refresh = pull_succeeded && self.binding.is_some();
    }

    fn fail(&mut self) {
        self.successful_policy_refresh = false;
    }

    fn record_attempt(
        &mut self,
        binding: Option<String>,
        pull_succeeded: bool,
        transient_network_failure: bool,
    ) {
        let same_binding = binding == self.binding;
        self.binding = binding;
        if pull_succeeded {
            self.successful_policy_refresh = self.binding.is_some();
        } else if !transient_network_failure || !same_binding || self.binding.is_none() {
            self.successful_policy_refresh = false;
        }
    }
}

fn runtime_policy_binding(server: &ServerState) -> Result<Option<String>, ()> {
    let connection = server.connection.lock().map_err(|_| ())?;
    Ok(connection.policy_enrollment_binding().map(str::to_owned))
}

fn apply_policy_refresh_result(
    gate: &mut PolicyRefreshGate,
    policy: &PolicyMailboxHandle,
    binding: Option<String>,
    pull_succeeded: bool,
    transient_network_failure: bool,
    fatal_capability_failure: bool,
    retained_inputs: Option<Arc<PolicyInputs>>,
) -> bool {
    gate.record_attempt(
        binding.clone(),
        pull_succeeded && !fatal_capability_failure,
        transient_network_failure && !fatal_capability_failure,
    );
    if !pull_succeeded && transient_network_failure && !fatal_capability_failure {
        policy.restore_if_current_binding(retained_inputs, binding.as_deref());
        return true;
    }
    false
}

fn publish_after_usage_commit(
    gate: &mut PolicyRefreshGate,
    policy: &PolicyMailboxHandle,
    inputs: Option<PolicyInputs>,
) {
    if let Some(inputs) = inputs {
        policy.publish(Some(inputs));
    } else {
        gate.fail();
        policy.publish(None);
    }
}

fn fatal_capability_failure(error: Option<timelimit_protocol::Error>) -> bool {
    error.is_some_and(|error| error != timelimit_protocol::Error::NetworkFailure)
}

fn finish_read_only_request(
    policy: &PolicyMailboxHandle,
    previous_binding: Option<String>,
    current_binding: Option<&str>,
) {
    if previous_binding.as_deref() != current_binding {
        policy.invalidate();
    }
}

fn response(
    request: Request,
    server: &ServerState,
    store: &LocalStoreState,
    observer: &ObserverMailbox,
    policy: &PolicyMailboxHandle,
    refresh_gate: &mut PolicyRefreshGate,
    inventory_refresh_succeeded: &mut bool,
) -> Result<Value, &'static str> {
    *inventory_refresh_succeeded = false;
    let read_only = matches!(
        &request,
        Request::Status {}
            | Request::Foreground {}
            | Request::Connection {}
            | Request::CategoryDashboard {}
    );
    let previous_binding = refresh_gate.binding.clone();
    let retained_inputs =
        if matches!(&request, Request::Sync {}) && refresh_gate.successful_policy_refresh {
            policy.snapshot().1
        } else {
            None
        };
    if !read_only {
        policy.invalidate();
    }
    if matches!(&request, Request::Register { .. }) {
        refresh_gate.fail();
    }
    if reload(server, store).is_err() {
        refresh_gate.fail();
        policy.invalidate();
        return Err(UNAVAILABLE);
    }
    match runtime_policy_binding(server) {
        Ok(binding) => refresh_gate.observe_binding(binding),
        Err(()) => {
            refresh_gate.fail();
            policy.invalidate();
            return Err(UNAVAILABLE);
        }
    }
    *inventory_refresh_succeeded = !matches!(&request, Request::Sync {} | Request::Register { .. });
    if matches!(&request, Request::Register { .. })
        && server
            .connection
            .lock()
            .map_err(|_| UNAVAILABLE)?
            .status()
            .credential_storage
            == timelimit_protocol::CredentialStorageStatus::Unavailable
    {
        return Err("Protected credential storage is unavailable.");
    }
    match request {
        Request::Status {} => serde_json::to_value(local_status(store)),
        Request::Foreground {} => serde_json::to_value(observer.status()),
        Request::Connection {} => {
            serde_json::to_value(server.connection.lock().map_err(|_| UNAVAILABLE)?.status())
        }
        Request::CategoryDashboard {} => {
            let inputs = policy.snapshot().1.ok_or(UNAVAILABLE)?;
            if refresh_gate.binding.as_deref() != Some(inputs.binding.as_str()) {
                return Err(UNAVAILABLE);
            }
            let dashboard = policy_activation::category_dashboard(
                &inputs.snapshot,
                &inputs.binding,
                inputs.clock.as_ref().ok_or(UNAVAILABLE)?,
                monotonic::unix_ms(),
            )
            .ok_or(UNAVAILABLE)?;
            serde_json::to_value(dashboard)
        }
        Request::Register {
            server_url,
            register_token,
            device_name,
        } => {
            refresh_gate.fail();
            let outcome =
                register_with_policy_refresh(server, &server_url, &register_token, &device_name)?;
            refresh_gate.record_pull(server, outcome.pull_succeeded);
            *inventory_refresh_succeeded = outcome.pull_succeeded;
            serde_json::to_value(outcome.status)
        }
        Request::Sync {} => {
            let outcome = match sync_with_policy_refresh(server) {
                Ok(outcome) => outcome,
                Err(error) => {
                    refresh_gate.fail();
                    return Err(error);
                }
            };
            *inventory_refresh_succeeded =
                outcome.pull_succeeded && !fatal_capability_failure(outcome.capability_error);
            let binding = runtime_policy_binding(server).ok().flatten();
            let retained = apply_policy_refresh_result(
                refresh_gate,
                policy,
                binding,
                outcome.pull_succeeded,
                outcome.transient_network_failure,
                fatal_capability_failure(outcome.capability_error),
                retained_inputs.clone(),
            );
            if retained {
                return serde_json::to_value(outcome.status).map_err(|_| UNAVAILABLE);
            }
            serde_json::to_value(outcome.status)
        }
        Request::Shutdown {} => {
            refresh_gate.fail();
            Ok(Value::Null)
        }
    }
    .map_err(|_| UNAVAILABLE)
    .and_then(|value| {
        if read_only {
            finish_read_only_request(policy, previous_binding, refresh_gate.binding.as_deref());
            return Ok(value);
        }
        if refresh_gate.successful_policy_refresh {
            policy.publish(capture_policy_inputs(server, store, false));
        } else {
            policy.publish(None);
        }
        Ok(value)
    })
}

fn capture_policy_inputs(
    server: &ServerState,
    store: &LocalStoreState,
    allow_transient_network_error: bool,
) -> Option<PolicyInputs> {
    let (binding, device_id, clock, last_error) = {
        let connection = server.connection.lock().ok()?;
        let status = connection.status();
        (
            connection.policy_enrollment_binding()?.to_owned(),
            status.own_device_id?,
            connection.trusted_clock().cloned(),
            status.last_error,
        )
    };
    if last_error.is_some()
        && !(allow_transient_network_error
            && last_error == Some(timelimit_protocol::Error::NetworkFailure.message()))
    {
        return None;
    }
    let store_guard = store.store.lock().ok()?;
    let local_store = store_guard.as_ref()?;
    let mut snapshot = local_store.policy_snapshot().ok()??;
    let enforcement_fingerprints = clock
        .as_ref()
        .map(|clock| policy_activation::enforcement_fingerprints(&snapshot, clock.time_zone()))
        .unwrap_or_default();
    let usage_effects = local_store.local_usage_effects(&binding).ok()?;
    if !policy_activation::apply_usage_effects(&mut snapshot, &usage_effects) {
        return None;
    }
    (snapshot.enrollment_binding == binding).then_some(PolicyInputs {
        binding,
        device_id,
        snapshot,
        enforcement_fingerprints,
        clock,
    })
}

#[cfg(test)]
fn evaluate_main_tick(
    policy: &PolicyMailboxHandle,
    observation: &NativeForegroundAppObservation,
    now_monotonic_ms: u64,
) -> Option<policy_activation::EvaluatedPolicy> {
    let (generation, inputs) = policy.snapshot();
    let evaluated = inputs.as_ref().and_then(|inputs| {
        policy_activation::evaluate_live(
            Some(&inputs.snapshot),
            Some(&inputs.binding),
            Some(&inputs.device_id),
            Some(observation),
            now_monotonic_ms,
            inputs.clock.as_ref(),
        )
    });
    policy
        .is_current_generation(generation)
        .then_some(evaluated)
        .flatten()
}

fn service() -> Result<(), &'static str> {
    // Register before sampling startup session state. Both callbacks and
    // foreground capture stay on this AppKit thread/run loop.
    let session_notifications = session_eligibility::SessionNotifications::register();
    let directory = data_directory()?;
    let runtime = private_directory(&directory).map_err(|_| UNAVAILABLE)?;
    let _owner = match owner_lock(&runtime) {
        Ok(owner) => owner,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
        Err(_) => return Err(UNAVAILABLE),
    };
    let observer = ObserverMailbox::new();
    let policy = PolicyMailboxHandle::new();
    let (usage_sender, usage_receiver) = mpsc::sync_channel(1);
    let (inventory_sender, inventory_receiver) = mpsc::sync_channel(8);
    let inventory_binding = Arc::new(Mutex::new(InventoryCaptureBinding::default()));
    let worker_inventory_binding = Arc::clone(&inventory_binding);
    let worker_observer = observer.clone();
    let worker_policy = policy.clone();
    let worker_directory = directory.clone();
    let worker_runtime = runtime.clone();
    let mut process_epoch = [0_u8; 16];
    getrandom::getrandom(&mut process_epoch).map_err(|_| UNAVAILABLE)?;
    let worker = thread::Builder::new()
        .name("background-io".to_owned())
        .spawn(move || {
            worker_service(
                &worker_directory,
                &worker_runtime,
                worker_observer,
                worker_policy,
                usage_receiver,
                inventory_receiver,
                worker_inventory_binding,
            )
        })
        .map_err(|_| UNAVAILABLE)?;
    let mut current_observation = NativeForegroundAppObservation::unavailable();
    let mut active_evaluation = None;
    let notifications = notifications::NotificationClient::new();
    let mut warning_machine = policy_activation::ExhaustionWarningMachine::default();
    let mut warning_coordinator = policy_activation::WarningDeliveryCoordinator::default();
    let mut grant_tracker = policy_activation::GrantGenerationTracker::default();
    let mut pending_warning: Option<(
        policy_activation::ExhaustionEpisodeKey,
        mpsc::Receiver<bool>,
        Instant,
    )> = None;
    let mut warning_retry_after = Instant::now();
    let mut segmenter = policy_activation::UsageSegmenter::new(monotonic::unix_ms());
    let mut interval_sequence = 0_u64;
    let mut interval_ids_exhausted = false;
    let mut pending_usage: Option<PendingUsageCommit> = None;
    let mut inventory_observations = InventoryObservationQueue::default();
    let mut next_observation = Instant::now();
    while !worker.is_finished() {
        let tick_started = Instant::now();
        if let Ok(binding) = inventory_binding.lock() {
            inventory_observations.set_binding(binding.current.clone());
            inventory_observations.flush(&inventory_sender);
        }
        session_notifications.run_loop_turn();
        if Instant::now() >= next_observation {
            // Hold the generation lock across capture so a registration cannot
            // relabel an observation taken before the binding transition.
            let binding = inventory_binding.lock().ok();
            inventory_observations
                .set_binding(binding.as_ref().and_then(|binding| binding.current.clone()));
            // AppKit capture and the retained target stay on this main thread.
            current_observation =
                observer_transition(observe_foreground_app(&session_notifications));
            observer.publish(&current_observation);
            let observed = current_observation
                .bundle_id
                .as_ref()
                .zip(current_observation.display_name.as_ref())
                .map(
                    |(bundle_id, display_name)| timelimit_protocol::ObservedDesktopApp {
                        canonical_id: bundle_id.clone(),
                        display_name: display_name.clone(),
                    },
                );
            inventory_observations.observe(observed);
            inventory_observations.flush(&inventory_sender);
            next_observation = Instant::now() + OBSERVER_POLL_INTERVAL;
        }
        if current_observation.state == "observed" {
            current_observation.session_eligible = session_notifications.eligible_now();
        }
        let now_ms = monotonic::unix_ms();
        let (generation, inputs) = policy.snapshot();
        active_evaluation = inputs.as_ref().and_then(|inputs| {
            policy_activation::evaluate_live(
                Some(&inputs.snapshot),
                Some(&inputs.binding),
                Some(&inputs.device_id),
                Some(&current_observation),
                now_ms,
                inputs.clock.as_ref(),
            )
        });
        let target_valid = current_observation
            .target
            .as_ref()
            .is_some_and(|target| target.revalidate().is_ok());
        let remaining_ms = active_evaluation.as_ref().and_then(|evaluation| {
            evaluation.remaining.as_ref().map(|_| {
                evaluation
                    .normal_remaining_ms
                    .saturating_add(evaluation.extra_remaining_ms)
            })
        });
        let grant_key = if policy.is_current_generation(generation) && target_valid {
            active_evaluation
                .as_ref()
                .zip(inputs.as_ref())
                .and_then(|(evaluation, inputs)| {
                    Some(policy_activation::GrantGenerationKey {
                        enforcement_fingerprint: *inputs
                            .enforcement_fingerprints
                            .get(&evaluation.category_id)?,
                        binding: inputs.binding.clone(),
                        category_id: evaluation.category_id.clone(),
                        day_epoch: evaluation.day_epoch,
                    })
                })
        } else {
            None
        };
        let grant_generation = grant_tracker.observe(grant_key.clone(), remaining_ms);
        let warning_episode =
            grant_key
                .zip(grant_generation)
                .and_then(|(grant_key, grant_generation)| {
                    Some(policy_activation::ExhaustionEpisodeKey {
                        enforcement_fingerprint: grant_key.enforcement_fingerprint,
                        grant_generation,
                        binding: grant_key.binding,
                        category_id: grant_key.category_id,
                        day_epoch: grant_key.day_epoch,
                        bundle_id: current_observation.bundle_id.clone()?,
                        instance_token: current_observation.target.as_ref()?.instance_token(),
                    })
                });
        if warning_coordinator.reconcile(warning_episode.as_ref()) {
            warning_machine.reset();
            pending_warning = None;
            warning_retry_after = Instant::now();
        }
        if let Some((pending_key, receiver, deadline)) = pending_warning.take() {
            match receiver.try_recv() {
                Ok(scheduled) if warning_coordinator.complete(&pending_key) => {
                    if scheduled {
                        warning_machine.warning_schedule_accepted();
                    } else {
                        warning_machine.warning_schedule_failed();
                        warning_retry_after = Instant::now() + Duration::from_secs(30);
                    }
                }
                Ok(_) => (),
                Err(mpsc::TryRecvError::Disconnected)
                    if warning_coordinator.complete(&pending_key) =>
                {
                    warning_machine.warning_schedule_failed();
                    warning_retry_after = Instant::now() + Duration::from_secs(30);
                }
                Err(mpsc::TryRecvError::Empty)
                    if Instant::now() >= deadline && warning_coordinator.complete(&pending_key) =>
                {
                    warning_machine.warning_schedule_failed();
                    warning_retry_after = Instant::now() + Duration::from_secs(30);
                }
                Err(mpsc::TryRecvError::Empty) if Instant::now() < deadline => {
                    pending_warning = Some((pending_key, receiver, deadline));
                }
                Err(mpsc::TryRecvError::Disconnected) | Err(mpsc::TryRecvError::Empty) => (),
            }
        }
        let warning_transition = warning_machine.observe(
            warning_episode.clone(),
            active_evaluation.is_some() && current_observation.session_eligible,
            remaining_ms,
        );
        if warning_transition == policy_activation::ExhaustionTransition::Warn {
            if pending_warning.is_none() {
                if Instant::now() >= warning_retry_after {
                    if let (Some(client), Some(episode)) =
                        (notifications.as_ref(), warning_episode.clone())
                    {
                        if warning_coordinator.begin(&episode) {
                            let exhausted = remaining_ms == Some(0);
                            pending_warning = Some((
                                episode,
                                client.schedule_warning(exhausted),
                                Instant::now() + notifications::COMPLETION_TIMEOUT,
                            ));
                        } else {
                            warning_machine.warning_schedule_failed();
                            warning_retry_after = Instant::now() + Duration::from_secs(30);
                        }
                    } else {
                        warning_machine.warning_schedule_failed();
                        warning_retry_after = Instant::now() + Duration::from_secs(30);
                    }
                } else {
                    warning_machine.warning_schedule_failed();
                }
            }
        }
        let key = if policy.is_current_generation(generation) && target_valid {
            active_evaluation
                .as_ref()
                .filter(|evaluation| evaluation.counts_usage())
                .zip(inputs.as_ref())
                .and_then(|(evaluation, inputs)| {
                    Some(policy_activation::UsageKey {
                        generation,
                        binding: inputs.binding.clone(),
                        device_id: inputs.device_id.clone(),
                        category_id: evaluation.category_id.clone(),
                        day_epoch: evaluation.day_epoch,
                        bundle_id: current_observation.bundle_id.clone()?,
                        pid: current_observation.pid?,
                        normal_remaining_ms: evaluation.normal_remaining_ms,
                        extra_remaining_ms: evaluation.extra_remaining_ms,
                    })
                })
        } else {
            None
        };

        if let Some(pending) = pending_usage.as_mut() {
            if let Some(reply) = pending.reply.take() {
                match reply.try_recv() {
                    Ok(UsageCommitResult::Committed | UsageCommitResult::Abandon) => {
                        pending_usage = None
                    }
                    Ok(UsageCommitResult::Retry) | Err(mpsc::TryRecvError::Disconnected) => (),
                    Err(mpsc::TryRecvError::Empty) => pending.reply = Some(reply),
                }
            }
            if let Some(pending) = pending_usage.as_mut() {
                if pending.reply.is_none() {
                    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
                    let request = UsageCommit {
                        binding: pending.binding.clone(),
                        category_id: pending.category_id.clone(),
                        day_epoch: pending.day_epoch,
                        interval_id: pending.interval_id.clone(),
                        used_ms: pending.used_ms,
                        extra_ms: pending.extra_ms,
                        reply: reply_tx,
                    };
                    if usage_sender.try_send(request).is_ok() {
                        pending.reply = Some(reply_rx);
                    }
                }
                segmenter.reset(now_ms);
            }
        }
        if pending_usage.is_none() && !interval_ids_exhausted {
            if let Some((key, used_ms, extra_ms)) = segmenter.observe(key, now_ms) {
                if let Some(sequence) = interval_sequence.checked_add(1) {
                    interval_sequence = sequence;
                    let interval_id = format!("{}-{}", hex_epoch(&process_epoch), sequence);
                    pending_usage = Some(PendingUsageCommit {
                        binding: key.binding,
                        category_id: key.category_id,
                        day_epoch: key.day_epoch,
                        interval_id,
                        used_ms,
                        extra_ms,
                        reply: None,
                    });
                } else {
                    interval_ids_exhausted = true;
                    segmenter.reset(now_ms);
                }
            }
        } else {
            segmenter.reset(now_ms);
        }
        thread::sleep(remaining_session_tick_delay(tick_started.elapsed()));
    }
    drop(active_evaluation.take());
    let worker_result = match worker.join() {
        Ok(result) => result,
        Err(_) => Err(UNAVAILABLE),
    };
    policy.invalidate();
    observer.publish(&NativeForegroundAppObservation::unavailable());
    let socket = runtime.join("control.sock");
    match fs::remove_file(&socket) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(_) => return Err(UNAVAILABLE),
    }
    worker_result
}

fn worker_service(
    directory: &Path,
    runtime: &Path,
    observer: ObserverMailbox,
    policy: PolicyMailboxHandle,
    usage_receiver: mpsc::Receiver<UsageCommit>,
    inventory_receiver: mpsc::Receiver<BoundInventoryObservation>,
    inventory_binding: Arc<Mutex<InventoryCaptureBinding>>,
) -> Result<(), &'static str> {
    let socket = runtime.join("control.sock");
    match fs::remove_file(&socket) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(_) => return Err(UNAVAILABLE),
    }
    let listener = UnixListener::bind(&socket).map_err(|_| UNAVAILABLE)?;
    listener.set_nonblocking(true).map_err(|_| UNAVAILABLE)?;
    let store = initialize_local_store_at(Some(directory));
    let server = initialize_server_state_at(Some(directory), Arc::clone(&store.store));
    let observed_apps = super::enrollment::observed_app_storage();
    let mut pending_inventory_observations = VecDeque::new();
    let mut refresh_gate = PolicyRefreshGate::default();
    let mut inventory_ready = false;
    if let Ok(binding) = runtime_policy_binding(&server) {
        inventory_ready = true;
        refresh_gate.observe_binding(binding.clone());
        if let Ok(mut capture) = inventory_binding.lock() {
            capture.update(binding);
        }
    }
    let mut next_sync = Instant::now();
    // The sole I/O owner completes requests and sync inline, preserving the
    // durable outbox's ordering even when IPC waits behind network work.
    loop {
        let current = match runtime_policy_binding(&server) {
            Ok(binding) if inventory_ready => {
                if let Ok(mut capture) = inventory_binding.lock() {
                    capture.update(binding);
                    capture.current.clone()
                } else {
                    None
                }
            }
            _ => {
                inventory_ready = false;
                if let Ok(mut capture) = inventory_binding.lock() {
                    capture.update(None);
                }
                None
            }
        };
        collect_inventory_observations(
            &inventory_receiver,
            &mut pending_inventory_observations,
            current.as_ref(),
        );
        if let Some(observation) = pending_inventory_observations.front().cloned() {
            // Protected storage can change independently of the worker. Recheck
            // it immediately before persistence rather than trusting a cached
            // enrollment until the next periodic sync.
            let refreshed = reload(&server, &store)
                .ok()
                .and_then(|()| runtime_policy_binding(&server).ok())
                .flatten();
            let still_current = if let Ok(mut capture) = inventory_binding.lock() {
                capture.update(refreshed);
                capture.current.as_ref() == Some(&observation.binding)
            } else {
                false
            };
            if !still_current {
                pending_inventory_observations.clear();
            } else {
                let binding = &observation.binding.identity;
                match super::enrollment::record_observed_app(
                    observed_apps.as_ref(),
                    binding,
                    observation.app,
                ) {
                    Ok(apps) => {
                        pending_inventory_observations.pop_front();
                        push_observed_inventory(&server, &store, &policy, binding, &apps);
                    }
                    Err(super::enrollment::RecordObservedAppError::InvalidOrOverLimit) => {
                        pending_inventory_observations.pop_front();
                    }
                    Err(super::enrollment::RecordObservedAppError::Storage) => (),
                }
            }
        }
        if let Ok(commit) = usage_receiver.try_recv() {
            let committed = (|| {
                let mut connection = server.connection.lock().ok()?;
                if connection.policy_enrollment_binding() != Some(commit.binding.as_str()) {
                    return Some(UsageCommitResult::Abandon);
                }
                let mut store_guard = store.store.lock().ok()?;
                let local_store = store_guard.as_mut()?;
                match connection.queue_supplied_daily_usage_delta(
                    local_store,
                    &commit.category_id,
                    commit.day_epoch,
                    &commit.interval_id,
                    commit.used_ms,
                    commit.extra_ms,
                ) {
                    Ok(_) | Err(timelimit_protocol::Error::DuplicateUsageDelta) => {
                        Some(UsageCommitResult::Committed)
                    }
                    Err(_) => Some(UsageCommitResult::Retry),
                }
            })()
            .unwrap_or(UsageCommitResult::Retry);
            if committed == UsageCommitResult::Committed && refresh_gate.successful_policy_refresh {
                publish_after_usage_commit(
                    &mut refresh_gate,
                    &policy,
                    capture_policy_inputs(&server, &store, true),
                );
            }
            let _ = commit.reply.try_send(committed);
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                if authenticate(&stream).is_ok() {
                    let _ = stream.set_read_timeout(Some(IPC_READ_SLICE));
                    if let Ok(request) =
                        read_frame_until::<Request>(&mut stream, Instant::now() + IPC_FRAME_TIMEOUT)
                    {
                        let shutdown = matches!(request, Request::Shutdown {});
                        if matches!(request, Request::Register { .. }) {
                            if let Ok(mut capture) = inventory_binding.lock() {
                                capture.update(None);
                            }
                        }
                        let mut inventory_refresh_succeeded = false;
                        let result = response(
                            request,
                            &server,
                            &store,
                            &observer,
                            &policy,
                            &mut refresh_gate,
                            &mut inventory_refresh_succeeded,
                        );
                        inventory_ready =
                            result.is_ok() && inventory_refresh_succeeded && !shutdown;
                        if shutdown {
                            refresh_gate.fail();
                            policy.invalidate();
                        }
                        if let Ok(mut capture) = inventory_binding.lock() {
                            capture.update(if inventory_ready {
                                runtime_policy_binding(&server).ok().flatten()
                            } else {
                                None
                            });
                        }
                        let _ = write_frame(&mut stream, &result);
                        if shutdown {
                            break;
                        }
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
            Err(_) => return Err(UNAVAILABLE),
        }
        if Instant::now() >= next_sync {
            let retained_inputs = if refresh_gate.successful_policy_refresh {
                policy.snapshot().1
            } else {
                None
            };
            let mut retained_after_network_failure = false;
            let mut inventory_refresh_succeeded = false;
            let mut inventory_binding_refreshed = false;
            policy.invalidate();
            if reload(&server, &store).is_ok() {
                if let Ok(binding) = runtime_policy_binding(&server) {
                    inventory_binding_refreshed = true;
                    refresh_gate.observe_binding(binding.clone());
                    if inventory_ready {
                        if let Ok(mut capture) = inventory_binding.lock() {
                            capture.update(binding);
                        }
                    }
                } else {
                    refresh_gate.fail();
                    if let Ok(mut capture) = inventory_binding.lock() {
                        capture.update(None);
                    }
                }
                match sync_with_policy_refresh(&server) {
                    Ok(outcome) => {
                        inventory_refresh_succeeded = inventory_binding_refreshed
                            && outcome.pull_succeeded
                            && !fatal_capability_failure(outcome.capability_error);
                        let binding = runtime_policy_binding(&server).ok().flatten();
                        retained_after_network_failure = apply_policy_refresh_result(
                            &mut refresh_gate,
                            &policy,
                            binding,
                            outcome.pull_succeeded,
                            outcome.transient_network_failure,
                            fatal_capability_failure(outcome.capability_error),
                            retained_inputs.clone(),
                        );
                    }
                    Err(_) => refresh_gate.fail(),
                }
            } else {
                refresh_gate.fail();
            }
            inventory_ready = inventory_refresh_succeeded;
            if let Ok(mut capture) = inventory_binding.lock() {
                capture.update(if inventory_ready {
                    runtime_policy_binding(&server).ok().flatten()
                } else {
                    None
                });
            }
            if !retained_after_network_failure {
                policy.publish(if refresh_gate.successful_policy_refresh {
                    capture_policy_inputs(&server, &store, false)
                } else {
                    None
                });
            }
            next_sync = Instant::now() + BACKGROUND_SYNC_INTERVAL;
            if inventory_ready {
                if let Some(binding) = runtime_policy_binding(&server).ok().flatten() {
                    if let Ok(apps) = observed_apps.load(&binding) {
                        push_observed_inventory(&server, &store, &policy, &binding, &apps);
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

fn collect_inventory_observations(
    receiver: &mpsc::Receiver<BoundInventoryObservation>,
    pending: &mut VecDeque<BoundInventoryObservation>,
    current: Option<&InventoryBinding>,
) {
    pending.retain(|observation| Some(&observation.binding) == current);
    while pending.len() < timelimit_protocol::MAX_DESKTOP_INVENTORY_APPS {
        let Ok(observation) = receiver.try_recv() else {
            break;
        };
        if Some(&observation.binding) == current
            && !pending
                .iter()
                .any(|entry| entry.app.canonical_id == observation.app.canonical_id)
        {
            pending.push_back(observation);
        }
    }
}

fn push_observed_inventory(
    server: &ServerState,
    store: &LocalStoreState,
    policy: &PolicyMailboxHandle,
    binding: &str,
    apps: &[timelimit_protocol::ObservedDesktopApp],
) {
    if apps.is_empty() || runtime_policy_binding(server).ok().flatten().as_deref() != Some(binding)
    {
        return;
    }
    let (Ok(mut connection), Ok(mut store_guard)) = (server.connection.lock(), store.store.lock())
    else {
        return;
    };
    let (Some(local_store), Ok(encryptor)) = (
        store_guard.as_mut(),
        connection.desktop_inventory_encryptor(),
    ) else {
        return;
    };
    let Ok(transport) = HttpTransport::new() else {
        return;
    };
    // A push can discover removal. Suspend policy until its outcome is known.
    let retained = policy.snapshot().1;
    policy.invalidate();
    let result = connection.push_desktop_inventory_snapshot(
        &transport,
        local_store,
        &encryptor,
        apps.to_vec(),
    );
    if result == Err(timelimit_protocol::Error::DeviceRemoved) {
        let _ = connection.resume_revocation(local_store);
    } else {
        policy.restore_if_current_binding(retained, connection.policy_enrollment_binding());
    }
}

fn installed_executable(path: &Path, home: &Path) -> Result<PathBuf, &'static str> {
    let path = path
        .canonicalize()
        .map_err(|_| "Install the app in Applications first.")?;
    let macos = path.parent().ok_or(UNAVAILABLE)?;
    let contents = macos.parent().ok_or(UNAVAILABLE)?;
    let bundle = contents.parent().ok_or(UNAVAILABLE)?;
    let applications = bundle.parent().ok_or(UNAVAILABLE)?;
    if macos.file_name() != Some(std::ffi::OsStr::new("MacOS"))
        || contents.file_name() != Some(std::ffi::OsStr::new("Contents"))
        || bundle.extension() != Some(std::ffi::OsStr::new("app"))
        || (applications != Path::new("/Applications") && applications != home.join("Applications"))
        || !path.is_file()
    {
        return Err("Install the app in Applications first.");
    }
    let info = plist::Value::from_file(contents.join("Info.plist")).map_err(|_| UNAVAILABLE)?;
    if info
        .as_dictionary()
        .and_then(|v| v.get("CFBundleIdentifier"))
        .and_then(plist::Value::as_string)
        != Some(IDENTIFIER)
    {
        return Err("Installed app identifier does not match.");
    }
    Ok(path)
}

fn launch_agent(executable: &Path) -> Result<plist::Value, &'static str> {
    if !executable.is_absolute() {
        return Err("LaunchAgent requires an absolute executable path.");
    }
    let executable = executable
        .to_str()
        .filter(|p| !p.chars().any(char::is_control))
        .ok_or(UNAVAILABLE)?;
    let mut plist = plist::Dictionary::new();
    plist.insert("Label".into(), LABEL.into());
    plist.insert(
        "ProgramArguments".into(),
        plist::Value::Array(vec![executable.into(), "--background-service".into()]),
    );
    plist.insert("RunAtLoad".into(), true.into());
    plist.insert("KeepAlive".into(), true.into());
    plist.insert("LimitLoadToSessionType".into(), "Aqua".into());
    plist.insert("ThrottleInterval".into(), 10.into());
    Ok(plist::Value::Dictionary(plist))
}

fn launchctl(args: &[&std::ffi::OsStr]) -> Result<(), &'static str> {
    let status = Command::new("/bin/launchctl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| "Could not run launchctl.")?;
    if status.success() {
        Ok(())
    } else {
        Err("launchctl operation failed.")
    }
}

fn launchctl_is_loaded(domain: &str) -> Result<bool, &'static str> {
    let target = format!("{domain}/{LABEL}");
    match Command::new("/bin/launchctl")
        .args(["print", &target])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(status) => Ok(status.success()),
        Err(_) => Err("Could not run launchctl."),
    }
}

fn registration(install: bool) -> Result<(), &'static str> {
    let home = dirs::home_dir().ok_or(UNAVAILABLE)?;
    let executable =
        installed_executable(&std::env::current_exe().map_err(|_| UNAVAILABLE)?, &home)?;
    let expected = launch_agent(&executable)?;
    let agents = home.join("Library/LaunchAgents");
    let path = agents.join(format!("{LABEL}.plist"));
    let domain = format!("gui/{}", unsafe { libc::geteuid() });
    if install {
        fs::create_dir_all(&agents).map_err(|_| UNAVAILABLE)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|_| "LaunchAgent already exists or cannot be created.")?;
        let written = expected
            .to_writer_xml(&mut file)
            .map_err(|_| UNAVAILABLE)
            .and_then(|_| file.sync_all().map_err(|_| UNAVAILABLE));
        if written.is_err() {
            let _ = fs::remove_file(&path);
            return written;
        }
        // Stop a manually started owner before handing its lifecycle to launchd.
        let _ = call(&data_directory()?, &Request::Shutdown {});
        let result = launchctl(&["bootstrap".as_ref(), domain.as_ref(), path.as_os_str()]);
        if result.is_err() {
            let _ = fs::remove_file(&path);
        }
        result
    } else {
        let metadata = fs::symlink_metadata(&path).map_err(|_| "LaunchAgent is not installed.")?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || plist::Value::from_file(&path).map_err(|_| UNAVAILABLE)? != expected
        {
            return Err("LaunchAgent differs from the installed app; removal refused.");
        }
        // An already-unloaded agent is safe to remove. A loaded agent must
        // boot out successfully before its validated plist is removed.
        if launchctl_is_loaded(&domain)? {
            launchctl(&["bootout".as_ref(), domain.as_ref(), path.as_os_str()])?;
        }
        fs::remove_file(path).map_err(|_| "Could not remove LaunchAgent.")
    }
}

pub(super) fn command() -> Option<Result<(), &'static str>> {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let first = arguments.first()?.to_str()?;
    if !matches!(
        first,
        "--background-service" | "--install-background-service" | "--remove-background-service"
    ) {
        return None;
    }
    Some(if arguments.len() != 1 {
        Err("Service commands accept no additional arguments.")
    } else {
        match first {
            "--background-service" => service(),
            "--install-background-service" => registration(true),
            _ => registration(false),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::mpsc;

    fn test_binding(identity: &str, generation: u64) -> InventoryBinding {
        InventoryBinding {
            identity: identity.into(),
            generation,
        }
    }

    fn bound_app(identity: &str, generation: u64, id: &str) -> BoundInventoryObservation {
        BoundInventoryObservation {
            binding: test_binding(identity, generation),
            app: observed_app(id),
        }
    }

    fn observed_app(id: &str) -> timelimit_protocol::ObservedDesktopApp {
        timelimit_protocol::ObservedDesktopApp {
            canonical_id: id.into(),
            display_name: id.into(),
        }
    }

    #[test]
    fn deferred_inventory_keeps_b_when_channel_is_full_before_foreground_returns_to_a() {
        let (sender, receiver) = mpsc::sync_channel(1);
        sender
            .try_send(bound_app("a", 1, "com.example.filler"))
            .unwrap();
        let mut queue = InventoryObservationQueue::default();
        queue.set_binding(Some(test_binding("a", 1)));

        queue.observe(Some(observed_app("com.example.b")));
        queue.flush(&sender);
        assert_eq!(queue.deferred.len(), 1);
        queue.observe(Some(observed_app("com.example.a")));
        assert_eq!(queue.deferred.len(), 2);

        assert_eq!(
            receiver.try_recv().unwrap(),
            bound_app("a", 1, "com.example.filler")
        );
        queue.flush(&sender);
        assert_eq!(
            receiver.try_recv().unwrap().app,
            observed_app("com.example.b")
        );
        queue.flush(&sender);
        assert_eq!(
            receiver.try_recv().unwrap().app,
            observed_app("com.example.a")
        );
        assert!(queue.deferred.is_empty());
    }

    #[test]
    fn per_binding_unique_app_cap_survives_flush_and_rejects_only_new_ids_after_128() {
        let mut queue = InventoryObservationQueue::default();
        queue.set_binding(Some(test_binding("a", 1)));
        for index in 0..MAX_DEFERRED_INVENTORY_OBSERVATIONS {
            queue.observe(Some(observed_app(&format!("com.example.app{index}"))));
        }
        assert_eq!(queue.deferred.len(), MAX_DEFERRED_INVENTORY_OBSERVATIONS);
        assert_eq!(queue.seen_ids.len(), MAX_DEFERRED_INVENTORY_OBSERVATIONS);

        let (sender, receiver) = mpsc::sync_channel(8);
        queue.flush(&sender);
        assert_eq!(
            queue.deferred.len(),
            MAX_DEFERRED_INVENTORY_OBSERVATIONS - 8
        );
        assert_eq!(queue.seen_ids.len(), MAX_DEFERRED_INVENTORY_OBSERVATIONS);
        for index in 0..8 {
            assert_eq!(
                receiver.try_recv().unwrap().app,
                observed_app(&format!("com.example.app{index}"))
            );
        }

        queue.observe(Some(observed_app("com.example.app0")));
        assert_eq!(
            queue.deferred.len(),
            MAX_DEFERRED_INVENTORY_OBSERVATIONS - 8
        );
        assert_eq!(queue.seen_ids.len(), MAX_DEFERRED_INVENTORY_OBSERVATIONS);

        let outside_bound = observed_app("com.example.app128");
        queue.observe(Some(outside_bound.clone()));
        assert_eq!(
            queue.deferred.len(),
            MAX_DEFERRED_INVENTORY_OBSERVATIONS - 8
        );
        assert_eq!(queue.seen_ids.len(), MAX_DEFERRED_INVENTORY_OBSERVATIONS);
        assert_eq!(queue.last_seen.as_ref(), Some(&outside_bound));
    }

    #[test]
    fn repeated_bundle_ids_do_not_consume_deferred_slots() {
        let mut queue = InventoryObservationQueue::default();
        queue.set_binding(Some(test_binding("a", 1)));
        queue.observe(Some(observed_app("com.example.a")));
        queue.observe(Some(observed_app("com.example.b")));
        queue.observe(Some(observed_app("com.example.a")));
        queue.observe(Some(observed_app("com.example.b")));

        assert_eq!(queue.deferred.len(), 2);
        assert_eq!(queue.seen_ids.len(), 2);
        assert_eq!(
            queue
                .deferred
                .iter()
                .map(|app| app.canonical_id.as_str())
                .collect::<Vec<_>>(),
            vec!["com.example.a", "com.example.b"]
        );
    }

    #[test]
    fn inventory_discards_unbound_and_old_generation_across_channel_and_pending() {
        let (sender, receiver) = mpsc::sync_channel(8);
        let mut capture = InventoryCaptureBinding::default();
        let mut queue = InventoryObservationQueue::default();
        let mut pending = VecDeque::new();

        queue.observe(Some(observed_app("pre-enrollment")));
        queue.flush(&sender);
        assert!(receiver.try_recv().is_err());

        capture.update(Some("a".into()));
        queue.set_binding(capture.current.clone());
        queue.observe(Some(observed_app("a-pending")));
        queue.flush(&sender);
        collect_inventory_observations(&receiver, &mut pending, capture.current.as_ref());
        queue.observe(Some(observed_app("a-channel")));
        queue.flush(&sender);
        queue.observe(Some(observed_app("a-deferred")));

        capture.update(None);
        capture.update(Some("b".into()));
        queue.set_binding(capture.current.clone());
        queue.observe(Some(observed_app("b")));
        queue.flush(&sender);
        collect_inventory_observations(&receiver, &mut pending, capture.current.as_ref());
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].app, observed_app("b"));

        sender
            .try_send(bound_app(
                "b",
                capture.current.as_ref().unwrap().generation,
                "late",
            ))
            .unwrap();
        capture.update(None);
        collect_inventory_observations(&receiver, &mut pending, capture.current.as_ref());
        assert!(pending.is_empty());
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn inventory_same_binding_retains_queue_and_new_generation_resets_dedup_and_cap() {
        let mut capture = InventoryCaptureBinding::default();
        capture.update(Some("a".into()));
        let mut queue = InventoryObservationQueue::default();
        queue.set_binding(capture.current.clone());
        for index in 0..MAX_DEFERRED_INVENTORY_OBSERVATIONS {
            queue.observe(Some(observed_app(&format!("app{index}"))));
        }
        capture.update(Some("a".into()));
        queue.set_binding(capture.current.clone());
        assert_eq!(queue.deferred.len(), MAX_DEFERRED_INVENTORY_OBSERVATIONS);
        queue.observe(Some(observed_app("overflow")));
        assert_eq!(queue.seen_ids.len(), MAX_DEFERRED_INVENTORY_OBSERVATIONS);

        capture.update(None);
        capture.update(Some("a".into()));
        queue.set_binding(capture.current.clone());
        queue.observe(Some(observed_app("app0")));
        queue.observe(Some(observed_app("overflow")));
        assert_eq!(queue.deferred.len(), 2);
        assert_eq!(queue.seen_ids.len(), 2);
    }

    #[test]
    fn session_tick_waits_out_remaining_cadence_without_overrun() {
        assert_eq!(
            remaining_session_tick_delay(Duration::ZERO),
            Duration::from_millis(50)
        );
        assert_eq!(
            remaining_session_tick_delay(Duration::from_millis(20)),
            Duration::from_millis(30)
        );
        assert_eq!(
            remaining_session_tick_delay(Duration::from_millis(50)),
            Duration::ZERO
        );
        assert_eq!(
            remaining_session_tick_delay(Duration::from_millis(80)),
            Duration::ZERO
        );
    }

    fn empty_policy_inputs() -> PolicyInputs {
        PolicyInputs {
            binding: "a".repeat(64),
            device_id: "dev001".into(),
            snapshot: timelimit_store::PolicySnapshot {
                enrollment_binding: "a".repeat(64),
                full_version: 1,
                api_level: 1,
                received_at_unix_seconds: 1,
                health: timelimit_store::PolicyHealth::Inactive,
                policy: timelimit_store::CachedPolicy { categories: vec![] },
            },
            enforcement_fingerprints: HashMap::new(),
            clock: None,
        }
    }

    fn open_policy_gate(gate: &mut PolicyRefreshGate, policy: &PolicyMailboxHandle) {
        gate.observe_binding(Some("a".repeat(64)));
        gate.record_attempt(Some("a".repeat(64)), true, false);
        policy.publish(Some(empty_policy_inputs()));
    }

    #[test]
    fn ipc_sync_retains_only_same_enrollment_policy_after_network_failure() {
        let policy = PolicyMailboxHandle::new();
        let mut gate = PolicyRefreshGate::default();
        let binding = Some("a".repeat(64));

        // Before the first valid pull, an outage has nothing to retain.
        let retained = apply_policy_refresh_result(
            &mut gate,
            &policy,
            binding.clone(),
            false,
            true,
            false,
            None,
        );
        assert!(retained);
        assert!(!gate.successful_policy_refresh);
        assert!(policy.snapshot().1.is_none());

        open_policy_gate(&mut gate, &policy);
        let original = policy.snapshot().1.unwrap();
        policy.invalidate();
        let retained = apply_policy_refresh_result(
            &mut gate,
            &policy,
            binding.clone(),
            false,
            true,
            false,
            Some(original.clone()),
        );
        assert!(retained);
        assert!(gate.successful_policy_refresh);
        let restored = policy.snapshot().1.unwrap();
        assert_eq!(original.binding, restored.binding);
        assert_eq!(original.device_id, restored.device_id);
        assert_eq!(original.snapshot, restored.snapshot);
        assert_eq!(original.clock, restored.clock);

        // Status/capability success cannot reopen after a fatal policy result.
        policy.invalidate();
        apply_policy_refresh_result(
            &mut gate,
            &policy,
            binding.clone(),
            false,
            false,
            false,
            None,
        );
        assert!(!gate.successful_policy_refresh);
        gate.observe_binding(binding);
        assert!(!gate.successful_policy_refresh);
        assert!(policy.snapshot().1.is_none());
    }

    #[test]
    fn periodic_refresh_retains_on_network_failure_and_closes_on_binding_change() {
        let policy = PolicyMailboxHandle::new();
        let mut gate = PolicyRefreshGate::default();
        open_policy_gate(&mut gate, &policy);
        let original = policy.snapshot().1.unwrap();
        policy.invalidate();
        let retained = apply_policy_refresh_result(
            &mut gate,
            &policy,
            Some("a".repeat(64)),
            false,
            true,
            false,
            Some(original.clone()),
        );
        assert!(retained);
        assert!(gate.successful_policy_refresh);
        let restored = policy.snapshot().1.unwrap();
        assert_eq!(original.binding, restored.binding);
        assert_eq!(original.device_id, restored.device_id);
        assert_eq!(original.snapshot, restored.snapshot);
        assert_eq!(original.clock, restored.clock);

        policy.invalidate();
        apply_policy_refresh_result(
            &mut gate,
            &policy,
            Some("b".repeat(64)),
            false,
            true,
            false,
            Some(original),
        );
        assert!(!gate.successful_policy_refresh);
        assert!(policy.snapshot().1.is_none());
    }

    #[test]
    fn read_only_status_request_does_not_clear_retained_policy() {
        let policy = PolicyMailboxHandle::new();
        let mut gate = PolicyRefreshGate::default();
        open_policy_gate(&mut gate, &policy);
        let (generation, original) = policy.snapshot();
        let binding = gate.binding.clone();

        finish_read_only_request(&policy, binding.clone(), binding.as_deref());

        let (after_generation, after) = policy.snapshot();
        assert_eq!(generation, after_generation);
        assert!(Arc::ptr_eq(&original.unwrap(), &after.unwrap()));
    }

    #[test]
    fn transient_network_failure_then_usage_commit_keeps_policy_open() {
        let policy = PolicyMailboxHandle::new();
        let mut gate = PolicyRefreshGate::default();
        open_policy_gate(&mut gate, &policy);
        let original = policy.snapshot().1.unwrap();
        policy.invalidate();

        let retained = apply_policy_refresh_result(
            &mut gate,
            &policy,
            Some("a".repeat(64)),
            false,
            true,
            false,
            Some(original.clone()),
        );
        assert!(retained && gate.successful_policy_refresh);

        publish_after_usage_commit(&mut gate, &policy, Some((*original).clone()));
        assert!(gate.successful_policy_refresh);
        let refreshed = policy.snapshot().1.unwrap();
        assert_eq!(original.binding, refreshed.binding);
        assert_eq!(original.snapshot, refreshed.snapshot);
    }

    #[test]
    fn transient_pull_with_capability_storage_failure_closes_retained_policy() {
        let policy = PolicyMailboxHandle::new();
        let mut gate = PolicyRefreshGate::default();
        open_policy_gate(&mut gate, &policy);
        let original = policy.snapshot().1.unwrap();
        policy.invalidate();

        let retained = apply_policy_refresh_result(
            &mut gate,
            &policy,
            Some("a".repeat(64)),
            false,
            true,
            fatal_capability_failure(Some(timelimit_protocol::Error::Transport)),
            Some(original),
        );
        assert!(!retained);
        assert!(!gate.successful_policy_refresh);
        assert!(policy.snapshot().1.is_none());
    }

    #[test]
    fn failed_usage_input_refresh_closes_gate() {
        let policy = PolicyMailboxHandle::new();
        let mut gate = PolicyRefreshGate::default();
        open_policy_gate(&mut gate, &policy);

        publish_after_usage_commit(&mut gate, &policy, None);

        assert!(!gate.successful_policy_refresh);
        assert!(policy.snapshot().1.is_none());
    }

    #[test]
    fn main_sampling_and_evaluation_continue_during_blocked_worker_operation() {
        let policy = PolicyMailboxHandle::new();
        let observer = ObserverMailbox::new();
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        started_rx.recv().unwrap();

        let mut observation = NativeForegroundAppObservation::observed(
            Some("com.example.private".into()),
            "Private App".into(),
            314,
        );
        for timestamp in 1..=20 {
            observation.observed_at_monotonic_ms = Some(timestamp);
            observer.publish(&observation);
            assert!(evaluate_main_tick(&policy, &observation, timestamp).is_none());
        }
        assert_eq!(observer.status().state, "observed");
        assert_eq!(
            serde_json::to_value(observer.status()).unwrap(),
            serde_json::json!({"state":"observed"})
        );
        release_tx.send(()).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn policy_mailbox_invalidation_success_and_error_are_fail_closed() {
        let policy = PolicyMailboxHandle::new();
        assert_eq!(policy.snapshot().0, 0);
        assert!(policy.snapshot().1.is_none());

        policy.publish(Some(empty_policy_inputs()));
        let (generation, ready) = policy.snapshot();
        assert_eq!(generation, 1);
        assert!(ready.is_some());

        policy.invalidate();
        let (generation, invalidated) = policy.snapshot();
        assert_eq!(generation, 2);
        assert!(invalidated.is_none());

        // Failed reload/sync paths publish None, leaving inputs inactive.
        policy.publish(None);
        let (generation, failed) = policy.snapshot();
        assert_eq!(generation, 3);
        assert!(failed.is_none());
    }

    #[test]
    fn failed_pull_cannot_be_reactivated_by_capability_or_status_success() {
        let binding = Some("enrollment-a".to_owned());
        let mut gate = PolicyRefreshGate::default();
        gate.observe_binding(binding.clone());
        gate.record_pull_for_binding(binding.clone(), true);
        assert!(gate.successful_policy_refresh);

        // A failed pull invalidates the authorization even if the subsequent
        // desktop capability push succeeds and clears protocol last_error.
        gate.record_pull_for_binding(binding.clone(), false);
        assert!(!gate.successful_policy_refresh);

        // Reload/status/foreground requests with the same enrollment preserve
        // the inactive gate; only a later successful policy pull can reopen it.
        gate.observe_binding(binding.clone());
        assert!(!gate.successful_policy_refresh);
        gate.record_pull_for_binding(binding.clone(), true);
        assert!(gate.successful_policy_refresh);
    }

    #[test]
    fn capability_delivery_failure_does_not_change_a_valid_policy_pull() {
        let mut gate = PolicyRefreshGate::default();
        let binding = Some("enrollment-a".to_owned());
        gate.observe_binding(binding.clone());

        // Capability delivery is best effort; policy freshness belongs to the
        // successful full policy pull and is independent of that action.
        gate.record_attempt(binding, true, false);
        assert!(gate.successful_policy_refresh);
    }

    #[test]
    fn frame_is_bounded_and_registration_has_no_device_credential_field() {
        assert!(
            read_frame::<Request>(&mut Cursor::new(((MAX_FRAME + 1) as u32).to_be_bytes()))
                .is_err()
        );
        let mut frame = Vec::new();
        write_frame(
            &mut frame,
            &Request::Register {
                server_url: "https://example.invalid".into(),
                register_token: "one-use-code".into(),
                device_name: "Desktop".into(),
            },
        )
        .unwrap();
        assert!(matches!(
            read_frame::<Request>(&mut Cursor::new(frame)).unwrap(),
            Request::Register { .. }
        ));
        assert!(serde_json::from_value::<Request>(
            serde_json::json!({"command":"Sync","token":"secret"})
        )
        .is_err());
    }

    #[test]
    fn unix_peers_are_authenticated_and_frames_round_trip() {
        let (mut left, mut right) = UnixStream::pair().unwrap();
        authenticate(&left).unwrap();
        authenticate(&right).unwrap();
        write_frame(&mut left, &Request::Connection {}).unwrap();
        assert!(matches!(
            read_frame::<Request>(&mut right).unwrap(),
            Request::Connection {}
        ));
        write_frame(&mut left, &Request::CategoryDashboard {}).unwrap();
        assert!(matches!(
            read_frame::<Request>(&mut right).unwrap(),
            Request::CategoryDashboard {}
        ));
    }

    #[test]
    fn slow_frame_cannot_hold_the_service_loop_past_its_deadline() {
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        reader
            .set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();
        let writer = thread::spawn(move || {
            // A syntactically valid, 8-byte JSON frame. Every byte arrives
            // before the per-read timeout but the complete frame misses the
            // total deadline.
            for byte in [0, 0, 0, 8, b'{', b'"', b'x', b'"', b':', b'1', b'}', b' '] {
                if writer.write_all(&[byte]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(1));
            }
        });
        let result =
            read_frame_until::<Request>(&mut reader, Instant::now() + Duration::from_millis(8));
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::TimedOut));
        writer.join().unwrap();
    }

    #[test]
    fn launch_agent_has_only_fixed_service_arguments() {
        let executable =
            Path::new("/Applications/TimeLimit & Desktop.app/Contents/MacOS/timelimit-desktop");
        let value = launch_agent(executable).unwrap();
        let mut bytes = Vec::new();
        value.to_writer_xml(&mut bytes).unwrap();
        assert_eq!(
            plist::Value::from_reader(Cursor::new(bytes)).unwrap(),
            value
        );
        let map = value.as_dictionary().unwrap();
        assert_eq!(
            map["ProgramArguments"].as_array().unwrap(),
            &vec![
                plist::Value::String(executable.to_str().unwrap().into()),
                "--background-service".into()
            ]
        );
        assert!(!map.contains_key("EnvironmentVariables"));
        assert!(launch_agent(Path::new("relative/executable")).is_err());
        assert!(
            installed_executable(Path::new("/usr/bin/true"), Path::new("/Users/example")).is_err()
        );
    }

    #[test]
    fn runtime_has_one_owner_and_recovers_after_owner_exit() {
        let directory = std::env::temp_dir().join(format!(
            "timelimit-runtime-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let runtime = private_directory(&directory).unwrap();
        let first = owner_lock(&runtime).unwrap();
        assert_eq!(
            owner_lock(&runtime).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(first);
        drop(owner_lock(&runtime).unwrap());
        fs::remove_file(runtime.join("owner.lock")).unwrap();
        fs::remove_dir(runtime).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn owner_lock_is_retained_until_blocked_worker_is_joined() {
        let directory = std::env::temp_dir().join(format!(
            "timelimit-runtime-join-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let runtime = private_directory(&directory).unwrap();
        let owner = owner_lock(&runtime).unwrap();
        let (release_tx, release_rx) = mpsc::channel();
        let (started_tx, started_rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        });
        started_rx.recv().unwrap();
        assert_eq!(
            owner_lock(&runtime).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        release_tx.send(()).unwrap();
        worker.join().unwrap();
        assert_eq!(
            owner_lock(&runtime).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(owner);
        drop(owner_lock(&runtime).unwrap());
        fs::remove_file(runtime.join("owner.lock")).unwrap();
        fs::remove_dir(runtime).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn runtime_rejects_shared_permissions_and_symlink_lock() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let directory = std::env::temp_dir().join(format!(
            "timelimit-runtime-permissions-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let runtime = private_directory(&directory).unwrap();
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            private_directory(&directory).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
        symlink("unrelated-file", runtime.join("owner.lock")).unwrap();
        assert!(owner_lock(&runtime).is_err());
        assert!(!runtime.join("unrelated-file").exists());
        fs::remove_file(runtime.join("owner.lock")).unwrap();
        fs::remove_dir(runtime).unwrap();
        fs::remove_dir(directory).unwrap();
    }
}
