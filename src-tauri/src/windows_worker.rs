//! Per-user background worker. The GUI never opens storage or starts the runtime.
#[cfg(test)]
#[path = "windows_worker/tests.rs"]
mod ipc_tests;
use super::*;
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};

const UNAVAILABLE: &str = "Background service unavailable.";
const MAX_FRAME: usize = 1024 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_millis(250);
const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
#[derive(Serialize, Deserialize)]
#[serde(tag = "command")]
enum Request {
    Status,
    Foreground,
    Connection,
    CategoryDashboard,
    Register {
        server_url: String,
        register_token: String,
        device_name: String,
    },
    Sync,
}
#[derive(Serialize, Deserialize)]
struct Endpoint {
    port: u16,
    secret: [u8; 32],
}
#[cfg(feature = "tray")]
pub(super) struct Client {
    directory: PathBuf,
    recovery: Arc<Mutex<()>>,
}
fn proof(secret: &[u8; 32], nonce: &[u8; 32], label: &[u8]) -> hmac::Tag {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let mut context = hmac::Context::with_key(&key);
    context.update(label);
    context.update(nonce);
    context.sign()
}

fn verify(
    secret: &[u8; 32],
    nonce: &[u8; 32],
    label: &[u8],
    answer: &[u8],
) -> Result<(), &'static str> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    hmac::verify(&key, &[label, &nonce[..]].concat(), answer).map_err(|_| UNAVAILABLE)
}

fn read_until(
    stream: &mut TcpStream,
    mut buffer: &mut [u8],
    deadline: Instant,
) -> Result<(), &'static str> {
    while !buffer.is_empty() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(UNAVAILABLE)?;
        if remaining.is_zero() {
            return Err(UNAVAILABLE);
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|_| UNAVAILABLE)?;
        let n = stream.read(buffer).map_err(|_| UNAVAILABLE)?;
        if n == 0 {
            return Err(UNAVAILABLE);
        }
        buffer = &mut buffer[n..];
    }
    Ok(())
}
fn read_frame<T: for<'a> Deserialize<'a>>(
    stream: &mut TcpStream,
    deadline: Instant,
) -> Result<T, &'static str> {
    let mut size = [0; 4];
    read_until(stream, &mut size, deadline)?;
    let size = u32::from_be_bytes(size) as usize;
    if size > MAX_FRAME {
        return Err(UNAVAILABLE);
    }
    let mut data = vec![0; size];
    read_until(stream, &mut data, deadline)?;
    serde_json::from_slice(&data).map_err(|_| UNAVAILABLE)
}
fn write_frame<T: Serialize>(stream: &mut TcpStream, value: &T) -> Result<(), &'static str> {
    let data = serde_json::to_vec(value).map_err(|_| UNAVAILABLE)?;
    if data.len() > MAX_FRAME {
        return Err(UNAVAILABLE);
    }
    stream
        .write_all(&(data.len() as u32).to_be_bytes())
        .and_then(|_| stream.write_all(&data))
        .map_err(|_| UNAVAILABLE)
}
fn call(directory: &Path, request: &Request, timeout: Duration) -> Result<Value, &'static str> {
    let deadline = Instant::now() + timeout;
    let mut data = Vec::new();
    std::fs::File::open(directory.join("worker-endpoint.json"))
        .map_err(|_| UNAVAILABLE)?
        .take(1025)
        .read_to_end(&mut data)
        .map_err(|_| UNAVAILABLE)?;
    if data.len() > 1024 {
        return Err(UNAVAILABLE);
    }
    let endpoint: Endpoint = serde_json::from_slice(&data).map_err(|_| UNAVAILABLE)?;
    let mut stream = TcpStream::connect_timeout(&([127, 0, 0, 1], endpoint.port).into(), timeout)
        .map_err(|_| UNAVAILABLE)?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|_| UNAVAILABLE)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|_| UNAVAILABLE)?;
    let mut nonce = [0; 32];
    getrandom::getrandom(&mut nonce).map_err(|_| UNAVAILABLE)?;
    stream.write_all(&nonce).map_err(|_| UNAVAILABLE)?;
    let mut answer = [0u8; 32];
    read_until(&mut stream, &mut answer, deadline)?;
    verify(&endpoint.secret, &nonce, b"server", &answer)?;
    let mut challenge = [0; 32];
    read_until(&mut stream, &mut challenge, deadline)?;
    stream
        .write_all(proof(&endpoint.secret, &challenge, b"client").as_ref())
        .map_err(|_| UNAVAILABLE)?;
    write_frame(&mut stream, request)?;
    let result: Result<Value, String> = read_frame(&mut stream, deadline)?;
    result.map_err(|message| {
        use timelimit_protocol::Error;
        // Only surface known static messages, never arbitrary peer text.
        for error in [Error::HttpStatus, Error::CredentialStorage, Error::InvalidResponse,
            Error::NetworkFailure, Error::Transport, Error::AlreadyRegistered, Error::NotRegistered,
            Error::DesktopSyncUnavailable, Error::InvalidInput, Error::InvalidUrl,
            Error::ResponseTooLarge, Error::DuplicateUsageDelta] {
            if message == error.message() { return error.message(); }
        }
        for reason in [
            "Server operation in progress or unavailable.",
            "Local policy storage unavailable.",
            "Category dashboard unavailable.",
            "Desktop capability registration failed.",
            "Policy was synchronized, but desktop capability registration failed.",
            super::POLICY_NOT_USABLE,
        ] {
            if message == reason { return reason; }
        }
        match request {
        Request::Connection if message == UNAVAILABLE => "Server operation in progress or unavailable.",
        Request::Register { .. } => "Registration could not be confirmed. Check Android for an existing device before retrying.",
        _ => "Background operation failed.",
        }
    })
}
fn serve(
    mut stream: TcpStream,
    secret: &[u8; 32],
    server: &ServerState,
    store: &LocalStoreState,
    observer: &ForegroundObserverState,
) -> Result<(), &'static str> {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|_| UNAVAILABLE)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(60)))
        .map_err(|_| UNAVAILABLE)?;
    let mut nonce = [0; 32];
    stream.read_exact(&mut nonce).map_err(|_| UNAVAILABLE)?;
    stream
        .write_all(proof(secret, &nonce, b"server").as_ref())
        .map_err(|_| UNAVAILABLE)?;
    let mut challenge = [0; 32];
    getrandom::getrandom(&mut challenge).map_err(|_| UNAVAILABLE)?;
    stream.write_all(&challenge).map_err(|_| UNAVAILABLE)?;
    let mut answer = [0; 32];
    stream.read_exact(&mut answer).map_err(|_| UNAVAILABLE)?;
    verify(secret, &challenge, b"client", &answer)?;
    let request: Request = read_frame(&mut stream, Instant::now() + Duration::from_secs(2))?;
    let result: Result<Value, String> = (|| -> Result<Value, &'static str> {
        Ok(match request {
            Request::Status => {
                serde_json::to_value(local_status(store)).map_err(|_| UNAVAILABLE)?
            }
            Request::Foreground => {
                serde_json::to_value(observer.coarse_status()).map_err(|_| UNAVAILABLE)?
            }
            Request::Connection => serde_json::to_value(
                server
                    .connection
                    .try_lock()
                    .map_err(|_| UNAVAILABLE)?
                    .status(),
            )
            .map_err(|_| UNAVAILABLE)?,
            Request::CategoryDashboard => category_dashboard(server, store)?,
            Request::Register {
                server_url,
                register_token,
                device_name,
            } => serde_json::to_value(register(
                server,
                &server_url,
                &register_token,
                &device_name,
            )?)
            .map_err(|_| UNAVAILABLE)?,
            Request::Sync => serde_json::to_value(sync(server)?).map_err(|_| UNAVAILABLE)?,
        })
    })()
    .map_err(str::to_owned);
    write_frame(&mut stream, &result)
}
fn run(directory: PathBuf, supervised: bool) -> Result<(), &'static str> {
    std::fs::create_dir_all(&directory).map_err(|_| UNAVAILABLE)?;
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join("worker.lock"))
        .map_err(|_| UNAVAILABLE)?;
    loop {
        match lock.try_lock() {
            Ok(()) => break,
            // A scheduled instance waits for a standalone owner to exit, so
            // Task Scheduler will supervise the next owner after a crash.
            Err(std::fs::TryLockError::WouldBlock) if supervised => {
                thread::sleep(Duration::from_secs(1))
            }
            Err(std::fs::TryLockError::WouldBlock) => return Ok(()),
            Err(_) => return Err(UNAVAILABLE),
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|_| UNAVAILABLE)?;
    let mut secret = [0; 32];
    getrandom::getrandom(&mut secret).map_err(|_| UNAVAILABLE)?;
    let endpoint = Endpoint {
        port: listener.local_addr().map_err(|_| UNAVAILABLE)?.port(),
        secret,
    };
    let endpoint_path = directory.join("worker-endpoint.json");
    std::fs::write(
        &endpoint_path,
        serde_json::to_vec(&endpoint).map_err(|_| UNAVAILABLE)?,
    )
    .map_err(|_| UNAVAILABLE)?;
    let store = initialize_local_store_at(Some(&directory));
    let server = initialize_server_state_at(Some(&directory), Arc::clone(&store.store));
    let observer = ForegroundObserverState::new();
    start_foreground_observer(&observer, &server);
    start_background_sync(&server);
    for incoming in listener.incoming() {
        if let Ok(stream) = incoming {
            let _ = serve(stream, &secret, &server, &store, &observer);
        }
    }
    Ok(())
}
pub(super) fn command() -> Option<Result<(), &'static str>> {
    let mut args = std::env::args_os();
    args.next();
    let first = args.next()?;
    if first == "--windows-test-client" {
        return Some(test_client_command(args.collect()));
    }
    let supervised = match first.to_str()? {
        "--windows-background-worker" => false,
        "--windows-supervised-worker" => true,
        _ => return None,
    };
    Some(match (args.next(), args.next()) {
        (Some(path), None) if expected_directory().as_deref() == Some(Path::new(&path)) => {
            run(PathBuf::from(path), supervised)
        }
        _ => Err(UNAVAILABLE),
    })
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TestRegistration {
    server_url: String,
    register_token: String,
    device_name: String,
}

fn test_request(operation: &str, input: &[u8]) -> Result<Request, &'static str> {
    match operation {
        "status" => Ok(Request::Connection),
        "sync" => Ok(Request::Sync),
        "dashboard" => Ok(Request::CategoryDashboard),
        "register" => {
            let registration: TestRegistration =
                serde_json::from_slice(input).map_err(|_| UNAVAILABLE)?;
            Ok(Request::Register {
                server_url: registration.server_url,
                register_token: registration.register_token,
                device_name: registration.device_name,
            })
        }
        _ => Err(UNAVAILABLE),
    }
}

// Explicit allowlists prevent credentials, server identifiers, and arbitrary
// server text from being printed by the test client.
fn test_redact(operation: &str, value: &Value) -> Value {
    if operation == "dashboard" {
        let categories: Vec<Value> = value.get("categories").and_then(Value::as_array).map(|items| items.iter().map(|item| serde_json::json!({
            "usedMillis": item.get("used_millis").or_else(|| item.get("usedMillis")).and_then(Value::as_u64),
            "remainingMillis": item.get("remaining_millis").or_else(|| item.get("remainingMillis")).and_then(Value::as_u64)
        })).collect()).unwrap_or_default();
        serde_json::json!({ "categories": categories })
    } else {
        serde_json::json!({
            "registered": value.get("registered").and_then(Value::as_bool),
            "apiLevel": value.get("apiLevel").and_then(Value::as_u64),
            "lastSyncUnixSeconds": value.get("lastSyncUnixSeconds").and_then(Value::as_u64),
            "credentialStorage": value.get("credentialStorage").and_then(Value::as_str).filter(|s| *s == "ready" || *s == "unavailable")
        })
    }
}

fn test_client_command(args: Vec<std::ffi::OsString>) -> Result<(), &'static str> {
    let result = (|| -> Result<Value, &'static str> {
        if args.len() != 1 {
            return Err(UNAVAILABLE);
        }
        let operation = args[0].to_str().ok_or(UNAVAILABLE)?;
        let mut input = zeroize::Zeroizing::new(Vec::new());
        if operation == "register" {
            std::io::stdin()
                .take(65_537)
                .read_to_end(&mut input)
                .map_err(|_| UNAVAILABLE)?;
            if input.len() > 65_536 {
                return Err(UNAVAILABLE);
            }
        }
        let request = test_request(operation, &input)?;
        let directory = expected_directory().ok_or(UNAVAILABLE)?;
        let result = call(&directory, &request, Duration::from_secs(60))?;
        Ok(test_redact(operation, &result))
    })();
    let output = match &result {
        Ok(value) => serde_json::json!({ "ok": true, "result": value }),
        Err(reason) => serde_json::json!({ "ok": false, "error": reason }),
    };
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer(&mut stdout, &output).map_err(|_| UNAVAILABLE)?;
    stdout
        .write_all(b"\n")
        .and_then(|_| stdout.flush())
        .map_err(|_| UNAVAILABLE)?;
    result.map(|_| ())
}

#[test]
#[ignore = "Requires an enrolled Windows account and live server"]
fn live_windows_policy_pull() {
    let dir = expected_directory().unwrap();
    let storage = enrollment::NativeEnrollmentStorage::open(&dir.join("enrollment.sqlite3"))
        .ok()
        .expect("Windows enrollment storage unavailable");
    let mut connection = ServerConnection::new(storage);
    let snapshot = connection
        .sync_with_monotonic_clock(&HttpTransport::new().unwrap(), monotonic::unix_ms)
        .unwrap();
    assert!(snapshot.desktop_sync_v1, "Missing desktopSync v1");
    assert!(snapshot.clock_sample.is_some(), "Missing usable desktopPolicy v2 clock sample");
    assert!(connection.trusted_clock().is_some(), "Untrusted server time");
    assert_eq!(snapshot.health, timelimit_protocol::PolicyHealth::Ready);
}

fn expected_directory() -> Option<PathBuf> {
    Some(dirs::data_dir()?.join("io.timelimit.desktop.observe"))
}
fn launch_standalone(directory: &Path) -> Result<(), &'static str> {
    let executable = std::env::current_exe().map_err(|_| UNAVAILABLE)?;
    Command::new(executable)
        .arg("--windows-background-worker")
        .arg(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| UNAVAILABLE)?;
    Ok(())
}

// The fixed script discovers only this account's task. No user-controlled text
// is interpolated into the command line. 2 means absent; errors never fall
// back to an unsupervised process when a task may already be installed.
fn start_scheduled_task() -> Result<bool, &'static str> {
    const SCRIPT: &str = r#"$ErrorActionPreference='Stop'; $sid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value; $name='TimeLimit Desktop Worker '+$sid; $tasks=@(Get-ScheduledTask -TaskPath '\' | Where-Object { $_.TaskName -eq $name }); if ($tasks.Count -eq 0) { exit 2 }; if ($tasks[0].State -ne 'Running') { Start-ScheduledTask -TaskPath '\' -TaskName $name }; exit 0"#;
    let powershell = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .ok_or(UNAVAILABLE)?
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    let mut child = Command::new(powershell)
        .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| UNAVAILABLE)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().map_err(|_| UNAVAILABLE)? {
            return match status.code() {
                Some(0) => Ok(true),
                Some(2) => Ok(false),
                _ => Err(UNAVAILABLE),
            };
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(UNAVAILABLE);
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn choose_launch<S, F>(scheduled: S, standalone: F) -> Result<(), &'static str>
where
    S: FnOnce() -> Result<bool, &'static str>,
    F: FnOnce() -> Result<(), &'static str>,
{
    if scheduled()? {
        Ok(())
    } else {
        standalone()
    }
}

fn launch(directory: &Path) -> Result<(), &'static str> {
    choose_launch(start_scheduled_task, || launch_standalone(directory))
}
fn await_ready(directory: &Path) -> Result<(), &'static str> {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(UNAVAILABLE)?;
        if remaining.is_zero() {
            return Err(UNAVAILABLE);
        }
        if call(
            directory,
            &Request::Foreground,
            remaining.min(PROBE_TIMEOUT),
        )
        .is_ok()
        {
            return Ok(());
        }
        thread::sleep(
            Duration::from_millis(100).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
}

fn read_only(request: &Request) -> bool {
    matches!(
        request,
        Request::Status | Request::Foreground | Request::Connection | Request::CategoryDashboard
    )
}

// Only transport failures trigger recovery. Never replay a mutating request,
// whose response may have been lost after the worker completed the operation.
fn call_with_recovery<F, R>(
    request: &Request,
    mut call_request: F,
    recover: R,
) -> Result<Value, &'static str>
where
    F: FnMut() -> Result<Value, &'static str>,
    R: FnOnce() -> Result<(), &'static str>,
{
    match call_request() {
        Err(UNAVAILABLE) if read_only(request) => {
            recover()?;
            call_request()
        }
        result => result,
    }
}

#[cfg(feature = "tray")]
pub(super) fn setup(app: &tauri::App) -> Result<(), &'static str> {
    let directory = app.path().app_data_dir().map_err(|_| UNAVAILABLE)?;
    if expected_directory().as_deref() != Some(directory.as_path()) {
        return Err(UNAVAILABLE);
    }
    // Keep the GUI available if the worker cannot start; a later read retries.
    if launch(&directory).is_ok() {
        let _ = await_ready(&directory);
    }
    app.manage(Client {
        directory,
        recovery: Arc::new(Mutex::new(())),
    });
    Ok(())
}
#[cfg(feature = "tray")]
async fn invoke(client: State<'_, Client>, request: Request) -> Result<Value, &'static str> {
    let directory = client.directory.clone();
    let recovery = Arc::clone(&client.recovery);
    tauri::async_runtime::spawn_blocking(move || {
        let timeout = if read_only(&request) {
            Duration::from_secs(2)
        } else {
            Duration::from_secs(60)
        };
        call_with_recovery(
            &request,
            || call(&directory, &request, timeout),
            || {
                let _guard = recovery.try_lock().map_err(|_| UNAVAILABLE)?;
                // Another caller may have already restored the worker.
                if call(&directory, &Request::Foreground, PROBE_TIMEOUT).is_err() {
                    launch(&directory)?;
                    await_ready(&directory)?;
                }
                Ok(())
            },
        )
    })
    .await
    .map_err(|_| UNAVAILABLE)?
}
#[cfg(feature = "tray")]
#[tauri::command]
pub(super) async fn get_status(c: State<'_, Client>) -> Result<Value, &'static str> {
    invoke(c, Request::Status).await
}
#[cfg(feature = "tray")]
#[tauri::command]
pub(super) async fn get_foreground_app(c: State<'_, Client>) -> Result<Value, &'static str> {
    invoke(c, Request::Foreground).await
}
#[cfg(feature = "tray")]
#[tauri::command]
pub(super) async fn get_connection_status(c: State<'_, Client>) -> Result<Value, &'static str> {
    invoke(c, Request::Connection).await
}
#[cfg(feature = "tray")]
#[tauri::command]
pub(super) async fn get_category_dashboard(c: State<'_, Client>) -> Result<Value, &'static str> {
    invoke(c, Request::CategoryDashboard).await
}
#[cfg(feature = "tray")]
#[tauri::command]
pub(super) async fn register_device(
    c: State<'_, Client>,
    server_url: String,
    register_token: String,
    device_name: String,
) -> Result<Value, &'static str> {
    invoke(
        c,
        Request::Register {
            server_url,
            register_token,
            device_name,
        },
    )
    .await
}
#[cfg(feature = "tray")]
#[tauri::command]
pub(super) async fn sync_server_status(c: State<'_, Client>) -> Result<Value, &'static str> {
    invoke(c, Request::Sync).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_cli_registration_is_bounded_to_json_and_results_are_redacted() {
        let input = br#"{"serverUrl":"https://private.example","registerToken":"secret-token","deviceName":"private-device"}"#;
        assert!(matches!(
            test_request("register", input),
            Ok(Request::Register { .. })
        ));
        assert!(test_request(
            "register",
            br#"{"serverUrl":"x","registerToken":"y","deviceName":"z","extra":1}"#
        )
        .is_err());
        let connection = serde_json::json!({"registered":true,"serverUrl":"https://private.example","ownDeviceId":"private-device","lastError":"secret-token","apiLevel":42,"credentialStorage":"ready"});
        let output = test_redact("register", &connection).to_string();
        assert!(output.contains("registered"));
        for secret in ["private.example", "private-device", "secret-token"] {
            assert!(!output.contains(secret));
        }
        let dashboard = serde_json::json!({"categories":[{"id":"private-id","name":"private-name","used_millis":123,"remaining_millis":456}]});
        let output = test_redact("dashboard", &dashboard).to_string();
        assert!(!output.contains("private"));
        assert!(output.contains("123"));
    }
    #[test]
    fn scheduled_start_is_preferred_and_errors_do_not_start_an_unsupervised_owner() {
        use std::cell::Cell;
        let fallback_calls = Cell::new(0);
        assert_eq!(
            choose_launch(
                || Ok(true),
                || {
                    fallback_calls.set(fallback_calls.get() + 1);
                    Ok(())
                }
            ),
            Ok(())
        );
        assert_eq!(fallback_calls.get(), 0);
        assert_eq!(
            choose_launch(
                || Ok(false),
                || {
                    fallback_calls.set(fallback_calls.get() + 1);
                    Ok(())
                }
            ),
            Ok(())
        );
        assert_eq!(fallback_calls.get(), 1);
        assert_eq!(
            choose_launch(
                || Err(UNAVAILABLE),
                || {
                    fallback_calls.set(fallback_calls.get() + 1);
                    Ok(())
                }
            ),
            Err(UNAVAILABLE)
        );
        assert_eq!(fallback_calls.get(), 1);
    }
    #[test]
    fn authenticated_round_trip_returns_only_coarse_observation() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = Endpoint {
            port: listener.local_addr().unwrap().port(),
            secret: [3; 32],
        };
        let directory =
            std::env::temp_dir().join(format!("tl-ipc-{}-{}", std::process::id(), endpoint.port));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("worker-endpoint.json");
        std::fs::write(&path, serde_json::to_vec(&endpoint).unwrap()).unwrap();
        let worker = thread::spawn(move || {
            let store = LocalStoreState::new(None);
            let server = initialize_server_state_at(None, Arc::clone(&store.store));
            let observer = ForegroundObserverState::new();
            *observer.current.lock().unwrap() = NativeForegroundAppObservation::unavailable();
            serve(
                listener.accept().unwrap().0,
                &endpoint.secret,
                &server,
                &store,
                &observer,
            )
        });
        let result = call(&directory, &Request::Foreground, Duration::from_secs(2));
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
        assert_eq!(result.unwrap(), serde_json::json!({"state":"unavailable"}));
        worker.join().unwrap().unwrap();
    }

    #[test]
    fn authentication_is_bound_to_role_nonce_and_secret() {
        let tag = proof(&[1; 32], &[2; 32], b"server");
        assert!(verify(&[1; 32], &[2; 32], b"server", tag.as_ref()).is_ok());
        assert!(verify(&[1; 32], &[2; 32], b"client", tag.as_ref()).is_err());
        assert!(verify(&[1; 32], &[3; 32], b"server", tag.as_ref()).is_err());
        assert!(verify(&[0; 32], &[2; 32], b"server", tag.as_ref()).is_err());
    }
    #[test]
    fn recovery_only_replays_read_only_transport_failures() {
        use std::cell::Cell;
        let attempts = Cell::new(0);
        let recoveries = Cell::new(0);
        let result = call_with_recovery(
            &Request::Status,
            || {
                attempts.set(attempts.get() + 1);
                if attempts.get() == 1 {
                    Err(UNAVAILABLE)
                } else {
                    Ok(Value::Null)
                }
            },
            || {
                recoveries.set(recoveries.get() + 1);
                Ok(())
            },
        );
        assert_eq!(result.unwrap(), Value::Null);
        assert_eq!((attempts.get(), recoveries.get()), (2, 1));
        for request in [
            Request::Sync,
            Request::Register {
                server_url: String::new(),
                register_token: String::new(),
                device_name: String::new(),
            },
        ] {
            attempts.set(0);
            let result = call_with_recovery(
                &request,
                || {
                    attempts.set(attempts.get() + 1);
                    Err(UNAVAILABLE)
                },
                || panic!("must not recover a mutating request"),
            );
            assert_eq!(result, Err(UNAVAILABLE));
            assert_eq!(attempts.get(), 1);
        }
        attempts.set(0);
        let result = call_with_recovery(
            &Request::Status,
            || {
                attempts.set(attempts.get() + 1);
                Err("Background operation failed.")
            },
            || panic!("must not recover an application error"),
        );
        assert_eq!(result, Err("Background operation failed."));
        assert_eq!(attempts.get(), 1);
    }

    #[test]
    fn readiness_probe_times_out_against_stalled_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = Endpoint {
            port: listener.local_addr().unwrap().port(),
            secret: [7; 32],
        };
        let directory =
            std::env::temp_dir().join(format!("tl-stall-{}-{}", std::process::id(), endpoint.port));
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(
            directory.join("worker-endpoint.json"),
            serde_json::to_vec(&endpoint).unwrap(),
        )
        .unwrap();
        let worker = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(600));
        });
        let start = Instant::now();
        assert!(call(&directory, &Request::Foreground, Duration::from_millis(100)).is_err());
        assert!(start.elapsed() < Duration::from_millis(500));
        worker.join().unwrap();
        std::fs::remove_file(directory.join("worker-endpoint.json")).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }
}
