use serde_json::{json, Value};
use std::{
    cell::RefCell,
    collections::VecDeque,
    io::{Read, Write},
    net::TcpListener,
    thread,
    time::Duration,
};
use timelimit_keyexchange::EnrollmentSecrets;
use timelimit_protocol::{
    credential_id, validate_server_url, Connection, CredentialStorageStatus, EnrollmentCredential,
    EnrollmentMetadata, EnrollmentStorage, EnrollmentStorageError, Error, HttpResponse,
    HttpTransport, RestoredEnrollment, Transport, MAX_RESPONSE_BYTES,
};
use url::Url;

const TOKEN: &str = "0123456789abcdefghijklmnopqrstuv";

#[test]
fn typed_policy_for_a_different_device_is_rejected() {
    let transport = Fake::default();
    transport.json(200, registration());
    transport.json(
        200,
        json!({
            "fullVersion": 0, "apiLevel": 9, "desktopSync": {"version":1},
            "desktopPolicy": {"version":1, "deviceId":"OTHER1", "childId":"CHD123",
                "categoryBase":[], "assignments":[], "rules":[], "usedTimes":[]}
        }),
    );
    let mut connection = connection();
    enroll(&mut connection, &transport).unwrap();
    assert_eq!(connection.sync(&transport), Err(Error::InvalidResponse));
    assert!(connection.status().registered);
    assert!(connection.status().last_sync_unix_seconds.is_none());
}

fn registration() -> Value {
    json!({"deviceAuthToken": TOKEN, "ownDeviceId": "dev123", "data": {"apiLevel": 9, "fullVersion": 0}})
}

#[derive(Default)]
struct Fake {
    requests: RefCell<Vec<(Url, Value)>>,
    replies: RefCell<VecDeque<Result<HttpResponse, Error>>>,
}

impl Fake {
    fn json(&self, status: u16, body: Value) {
        self.replies.borrow_mut().push_back(Ok(HttpResponse {
            status,
            body: serde_json::to_vec(&body).unwrap(),
        }));
    }
}

impl Transport for Fake {
    fn post(&self, url: Url, body: Value) -> Result<HttpResponse, Error> {
        self.requests.borrow_mut().push((url, body));
        self.replies
            .borrow_mut()
            .pop_front()
            .expect("unexpected request")
    }
}

#[derive(Default)]
struct MemoryEnrollment {
    restored: Option<(EnrollmentMetadata, String)>,
    save_error: bool,
    secrets: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>>,
}

fn enrollment_key(metadata: &EnrollmentMetadata) -> String {
    format!(
        "{}\0{}\0{}",
        metadata.server_url, metadata.own_device_id, metadata.credential_id
    )
}

impl EnrollmentStorage for MemoryEnrollment {
    fn load(&self) -> Result<Option<RestoredEnrollment>, EnrollmentStorageError> {
        self.restored
            .as_ref()
            .map(|(metadata, credential)| {
                let mut secrets = self.secrets.lock().unwrap();
                let encoded = secrets
                    .entry(enrollment_key(metadata))
                    .or_insert_with(|| EnrollmentSecrets::generate().encode().to_vec());
                Ok(RestoredEnrollment {
                    metadata: metadata.clone(),
                    credential: EnrollmentCredential::new(
                        credential.clone(),
                        EnrollmentSecrets::decode(encoded).map_err(|_| EnrollmentStorageError)?,
                    ),
                })
            })
            .transpose()
    }

    fn save(
        &self,
        metadata: &EnrollmentMetadata,
        credential: &str,
    ) -> Result<EnrollmentCredential, EnrollmentStorageError> {
        if self.save_error {
            Err(EnrollmentStorageError)
        } else {
            let secrets = EnrollmentSecrets::generate();
            self.secrets
                .lock()
                .unwrap()
                .insert(enrollment_key(metadata), secrets.encode().to_vec());
            Ok(EnrollmentCredential::new(credential.to_owned(), secrets))
        }
    }
}

fn connection() -> Connection<MemoryEnrollment> {
    Connection::new(MemoryEnrollment::default())
}

#[derive(Clone, Default)]
struct SharedEnrollment(std::sync::Arc<std::sync::Mutex<(MemoryEnrollment, bool)>>);

impl EnrollmentStorage for SharedEnrollment {
    fn load(&self) -> Result<Option<RestoredEnrollment>, EnrollmentStorageError> {
        let state = self.0.lock().unwrap();
        if state.1 {
            Err(EnrollmentStorageError)
        } else {
            state.0.load()
        }
    }

    fn save(
        &self,
        metadata: &EnrollmentMetadata,
        credential: &str,
    ) -> Result<EnrollmentCredential, EnrollmentStorageError> {
        let mut state = self.0.lock().unwrap();
        state.0.restored = Some((metadata.clone(), credential.to_owned()));
        state.0.save(metadata, credential)
    }
}

#[test]
fn reload_restores_post_start_enrollment_and_drops_inaccessible_credentials() {
    let storage = SharedEnrollment::default();
    let mut service = Connection::new(storage.clone());
    assert!(!service.status().registered);
    let transport = Fake::default();
    transport.json(200, registration());
    service
        .register(
            &transport,
            "https://example.test",
            "parent-code",
            "Desktop",
            "Test",
        )
        .unwrap();
    transport.json(200, json!({"fullVersion": 0, "apiLevel": 9}));
    service.sync(&transport).unwrap();
    let last_sync = service.status().last_sync_unix_seconds;
    service.reload_enrollment();
    assert!(service.status().registered);
    assert_eq!(service.status().last_sync_unix_seconds, last_sync);

    storage.0.lock().unwrap().1 = true;
    service.reload_enrollment();
    assert!(!service.status().registered);
    assert_eq!(
        service.status().credential_storage,
        CredentialStorageStatus::Unavailable
    );
    assert_eq!(service.sync(&transport).unwrap_err(), Error::NotRegistered);
    assert_eq!(transport.requests.borrow().len(), 2);

    storage.0.lock().unwrap().1 = false;
    service.reload_enrollment();
    assert!(service.status().registered);
    assert_eq!(
        service.status().credential_storage,
        CredentialStorageStatus::Ready
    );
    assert!(Connection::new(storage.clone()).status().registered);
    storage.0.lock().unwrap().0.restored = None;
    service.reload_enrollment();
    assert!(!service.status().registered);
}

#[test]
fn reload_recognizes_enrollment_written_after_connection_start() {
    let storage = SharedEnrollment::default();
    let mut service = Connection::new(storage.clone());
    let transport = Fake::default();
    transport.json(200, registration());
    Connection::new(storage)
        .register(
            &transport,
            "https://example.test",
            "parent-code",
            "Desktop",
            "Test",
        )
        .unwrap();
    assert!(!service.status().registered);
    service.reload_enrollment();
    assert!(service.status().registered);
}

fn enroll(
    connection: &mut Connection<MemoryEnrollment>,
    transport: &impl Transport,
) -> Result<(), Error> {
    connection.register(
        transport,
        "https://example.test/prefix",
        "parent-code",
        "Desktop",
        "Test model",
    )
}

#[test]
fn exact_legacy_requests_and_safe_frontend_status() {
    let transport = Fake::default();
    transport.json(200, registration());
    transport.json(
        200,
        json!({"fullVersion": 0, "apiLevel": 9, "users": {"version": "ABCD", "data": []}}),
    );
    let mut connection = connection();
    enroll(&mut connection, &transport).unwrap();
    assert_eq!(connection.status().last_sync_unix_seconds, None);
    connection.sync(&transport).unwrap();
    let requests = transport.requests.borrow();
    assert_eq!(
        requests[0].0.as_str(),
        "https://example.test/prefix/child/add-device"
    );
    assert_eq!(
        requests[0].1,
        json!({"registerToken": "parent-code", "childDevice": {"model": "Test model"}, "deviceName": "Desktop"})
    );
    assert_eq!(
        requests[1].0.as_str(),
        "https://example.test/prefix/sync/pull-status"
    );
    assert_eq!(
        requests[1].1,
        json!({"deviceAuthToken": TOKEN, "status": {"devices": "", "apps": {}, "categories": {}, "users": "", "kri": 0, "desktopSync": {"version": 1}, "desktopPolicy": {"version": 2}}})
    );
    let status = connection.status();
    assert!(status.registered);
    assert!(status.last_sync_unix_seconds.is_some());
    assert!(status.limitation.contains("OS credential store"));
    assert!(status
        .limitation
        .contains("Foreground app identities and display names may be observed"));
    assert!(status
        .limitation
        .contains("uploaded as encrypted inventory"));
    assert!(status
        .limitation
        .contains("Production usage accounting and policy-triggered enforcement are not active"));
    let serialized = serde_json::to_string(&status).unwrap();
    assert!(!serialized.contains(TOKEN));
    assert!(!serialized.contains("deviceAuthToken"));
    assert!(!serialized.contains("parent-code"));
    assert_eq!(
        enroll(&mut connection, &transport),
        Err(Error::AlreadyRegistered)
    );
}

#[test]
fn old_server_bad_request_falls_back_once_to_v1_policy_request() {
    let transport = Fake::default();
    transport.json(200, registration());
    transport.json(400, json!({"error": "unsupported request"}));
    transport.json(
        200,
        json!({"fullVersion": 0, "apiLevel": 9, "desktopSync": {"version": 1}}),
    );
    let mut connection = connection();
    enroll(&mut connection, &transport).unwrap();
    connection.sync(&transport).unwrap();
    let requests = transport.requests.borrow();
    assert_eq!(requests.len(), 3);
    assert_eq!(
        requests[1].1["status"]["desktopPolicy"],
        json!({"version": 2})
    );
    assert!(requests[2].1["status"].get("desktopPolicy").is_none());
}

#[test]
fn transient_sync_failure_does_not_fall_back_to_v1() {
    let transport = Fake::default();
    transport.json(200, registration());
    transport
        .replies
        .borrow_mut()
        .push_back(Err(Error::NetworkFailure));
    let mut connection = connection();
    enroll(&mut connection, &transport).unwrap();
    assert_eq!(connection.sync(&transport), Err(Error::NetworkFailure));
    assert_eq!(transport.requests.borrow().len(), 2);
}

#[test]
fn v2_trusted_clock_sample_is_typed_and_memory_only() {
    let transport = Fake::default();
    transport.json(200, registration());
    transport.json(
        200,
        json!({
            "fullVersion": 0, "apiLevel": 9, "desktopSync": {"version": 1},
            "desktopPolicy": {"version": 2, "deviceId": "dev123", "childId": "CHD123",
                "timeZone": "Europe/Berlin", "serverTimeMs": 1_800_000_000_000_u64,
                "categoryBase": [], "assignments": [], "rules": [], "usedTimes": []}
        }),
    );
    let mut connection = connection();
    enroll(&mut connection, &transport).unwrap();
    let snapshot = connection.sync(&transport).unwrap();
    assert_eq!(snapshot.clock_sample.unwrap().time_zone, "Europe/Berlin");
    assert!(!serde_json::to_string(&connection.status())
        .unwrap()
        .contains("serverTimeMs"));
}

#[test]
fn invalid_v2_clock_sample_rejects_the_response() {
    let transport = Fake::default();
    transport.json(200, registration());
    transport.json(
        200,
        json!({
            "fullVersion": 0, "apiLevel": 9, "desktopSync": {"version": 1},
            "desktopPolicy": {"version": 2, "deviceId": "dev123", "childId": "CHD123",
                "timeZone": "../etc/localtime", "serverTimeMs": 1_800_000_000_000_u64,
                "categoryBase": [], "assignments": [], "rules": [], "usedTimes": []}
        }),
    );
    let mut connection = connection();
    enroll(&mut connection, &transport).unwrap();
    assert_eq!(connection.sync(&transport), Err(Error::InvalidResponse));
}

#[test]
fn startup_restores_only_a_complete_valid_credential_pair() {
    let restored = Connection::new(MemoryEnrollment {
        restored: Some((
            EnrollmentMetadata {
                server_url: "https://example.test/prefix/".to_owned(),
                own_device_id: "dev123".to_owned(),
                credential_id: credential_id(TOKEN),
            },
            TOKEN.to_owned(),
        )),
        save_error: false,
        secrets: Default::default(),
    });
    let status = restored.status();
    assert!(status.registered);
    assert_eq!(status.credential_storage, CredentialStorageStatus::Ready);
    assert!(!serde_json::to_string(&status).unwrap().contains(TOKEN));

    let incomplete = Connection::new(MemoryEnrollment {
        restored: Some((
            EnrollmentMetadata {
                server_url: "https://example.test/".to_owned(),
                own_device_id: "dev123".to_owned(),
                credential_id: credential_id(TOKEN),
            },
            String::new(),
        )),
        save_error: false,
        secrets: Default::default(),
    });
    assert!(!incomplete.status().registered);
    assert_eq!(
        incomplete.status().credential_storage,
        CredentialStorageStatus::Unavailable
    );
    assert_eq!(
        incomplete.status().last_error,
        Some(Error::CredentialStorage.message())
    );
}

#[test]
fn credential_storage_failure_never_claims_registration() {
    let transport = Fake::default();
    transport.json(200, registration());
    let mut connection = Connection::new(MemoryEnrollment {
        restored: None,
        save_error: true,
        secrets: Default::default(),
    });

    assert_eq!(
        enroll(&mut connection, &transport),
        Err(Error::CredentialStorage)
    );
    let status = connection.status();
    assert!(!status.registered);
    assert_eq!(
        status.credential_storage,
        CredentialStorageStatus::Unavailable
    );
    assert_eq!(status.last_error, Some(Error::CredentialStorage.message()));
    assert!(!serde_json::to_string(&status).unwrap().contains(TOKEN));
}

#[test]
fn unsafe_registration_api_level_does_not_retain_inaccessible_enrollment() {
    for level in [9_007_199_254_740_992u64, u64::MAX] {
        let transport = Fake::default();
        let mut invalid = registration();
        invalid["data"]["apiLevel"] = json!(level);
        transport.json(200, invalid);
        let mut connection = connection();
        assert_eq!(
            enroll(&mut connection, &transport),
            Err(Error::InvalidResponse)
        );
        assert!(!connection.status().registered);
        assert_eq!(connection.status().api_level, None);

        let mut valid = registration();
        valid["data"]["apiLevel"] = json!(9_007_199_254_740_991u64);
        transport.json(200, valid);
        enroll(&mut connection, &transport).unwrap();
        assert_eq!(connection.status().api_level, Some(9_007_199_254_740_991));
    }
}

#[test]
fn unsafe_initial_sync_api_level_keeps_frontend_status_valid_and_allows_retry() {
    for level in [9_007_199_254_740_992u64, u64::MAX] {
        let transport = Fake::default();
        transport.json(200, registration());
        transport.json(200, json!({"apiLevel": level, "fullVersion": 0}));
        let mut connection = connection();
        enroll(&mut connection, &transport).unwrap();
        assert_eq!(connection.sync(&transport), Err(Error::InvalidResponse));
        let status = connection.status();
        assert!(status.registered);
        assert_eq!(status.api_level, Some(9));
        assert_eq!(status.last_sync_unix_seconds, None);
        assert_eq!(status.last_error, Some(Error::InvalidResponse.message()));
        let frontend: Value = serde_json::to_value(&status).unwrap();
        assert_eq!(frontend["apiLevel"], 9);
        assert_eq!(frontend["registered"], true);

        transport.json(200, json!({"apiLevel": 10, "fullVersion": 0}));
        connection.sync(&transport).unwrap();
        assert_eq!(connection.status().api_level, Some(10));
        assert!(connection.status().last_sync_unix_seconds.is_some());
        assert!(connection.status().last_error.is_none());

        let previous = connection.status().last_sync_unix_seconds;
        transport.json(200, json!({"apiLevel": level, "fullVersion": 0}));
        assert_eq!(connection.sync(&transport), Err(Error::InvalidResponse));
        assert_eq!(connection.status().api_level, Some(10));
        assert_eq!(connection.status().last_sync_unix_seconds, previous);
    }
}

#[test]
fn validates_urls_before_any_network_request() {
    for valid in [
        "https://example.test",
        "https://example.test/prefix/",
        "http://localhost:8080",
        "http://127.0.0.1:3000",
        "http://[::1]:8000",
    ] {
        assert!(validate_server_url(valid).is_ok(), "{valid}");
    }
    for invalid in [
        "",
        "example.test",
        "https:example.test",
        "ftp://example.test",
        "http://example.test",
        "http://192.168.1.2",
        "http://localhost.evil.test",
        "https://user:pass@example.test",
        "https://example.test?key=x",
        "https://example.test/#x",
        "https://example.test/child/add-device",
        "https://example.test/sync/pull-status/",
        "https://example.test /",
        "https://example.test\\evil",
    ] {
        let transport = Fake::default();
        let result = connection().register(&transport, invalid, "code", "name", "model");
        assert_eq!(result, Err(Error::InvalidUrl), "{invalid}");
        assert!(transport.requests.borrow().is_empty());
    }
}

#[test]
fn rejects_invalid_input_without_network() {
    let transport = Fake::default();
    for code in ["", "  ", "bad\ncode", &"x".repeat(257)] {
        assert_eq!(
            connection().register(&transport, "https://example.test", code, "name", "model"),
            Err(Error::InvalidInput)
        );
    }
    assert!(transport.requests.borrow().is_empty());
}

#[test]
fn rejects_invalid_enrollment_responses_without_retaining_credentials() {
    for body in [
        json!(null),
        json!({}),
        json!({"ok": true}),
        json!({"deviceAuthToken": TOKEN, "ownDeviceId": "dev123", "data": {}}),
        json!({"deviceAuthToken": "", "ownDeviceId": "dev123", "data": {"apiLevel": 9, "fullVersion": 0}}),
        json!({"deviceAuthToken": TOKEN, "ownDeviceId": TOKEN, "data": {"apiLevel": 9, "fullVersion": 0}}),
    ] {
        let transport = Fake::default();
        transport.json(200, body);
        let mut connection = connection();
        assert_eq!(
            enroll(&mut connection, &transport),
            Err(Error::InvalidResponse)
        );
        assert!(!connection.status().registered);
    }
}

#[test]
fn failed_sync_preserves_registration_and_last_success_without_leaking_error_body() {
    let transport = Fake::default();
    transport.json(200, registration());
    transport.json(200, json!({"apiLevel": 9, "fullVersion": 0}));
    transport.json(401, json!({"error": TOKEN}));
    transport.json(200, json!({"isDeviceRemoved": false}));
    let mut connection = connection();
    enroll(&mut connection, &transport).unwrap();
    connection.sync(&transport).unwrap();
    let previous = connection.status().last_sync_unix_seconds;
    assert_eq!(connection.sync(&transport), Err(Error::HttpStatus));
    assert_eq!(connection.status().last_sync_unix_seconds, previous);
    assert!(connection.status().registered);
    assert!(connection.status().last_error.is_some());
    assert!(!serde_json::to_string(&connection.status())
        .unwrap()
        .contains(TOKEN));
    transport.json(200, json!({"apiLevel": 9, "fullVersion": 0}));
    connection.sync(&transport).unwrap();
    assert!(connection.status().last_error.is_none());
}

#[test]
fn removal_confirmation_is_strict_and_uses_the_enrolled_token() {
    let replies = vec![
        Ok(HttpResponse {
            status: 200,
            body: br#"{"isDeviceRemoved":false}"#.to_vec(),
        }),
        Ok(HttpResponse {
            status: 200,
            body: br#"{"isDeviceRemoved":"true"}"#.to_vec(),
        }),
        Ok(HttpResponse {
            status: 200,
            body: br#"{"isDeviceRemoved":true,"isDeviceRemoved":false}"#.to_vec(),
        }),
        Ok(HttpResponse {
            status: 200,
            body: br#"{"isDeviceRemoved":true,"extra":1}"#.to_vec(),
        }),
        Ok(HttpResponse {
            status: 200,
            body: vec![b' '; MAX_RESPONSE_BYTES + 1],
        }),
        Ok(HttpResponse {
            status: 401,
            body: br#"{"isDeviceRemoved":true}"#.to_vec(),
        }),
        Err(Error::NetworkFailure),
    ];
    for reply in replies {
        let transport = Fake::default();
        transport.json(200, registration());
        transport.json(401, json!({}));
        transport.replies.borrow_mut().push_back(reply);
        let mut connection = connection();
        enroll(&mut connection, &transport).unwrap();
        assert_eq!(connection.sync(&transport), Err(Error::HttpStatus));
        assert!(connection.status().registered);
        let requests = transport.requests.borrow();
        assert_eq!(
            requests[2].0.as_str(),
            "https://example.test/prefix/sync/is-device-removed"
        );
        assert_eq!(requests[2].1, json!({"deviceAuthToken": TOKEN}));
    }

    let transport = Fake::default();
    transport.json(200, registration());
    transport.json(401, json!({}));
    transport.json(200, json!({"isDeviceRemoved": true}));
    let mut connection = connection();
    enroll(&mut connection, &transport).unwrap();
    assert_eq!(connection.sync(&transport), Err(Error::DeviceRemoved));
    assert!(!connection.status().registered);
    assert_eq!(
        connection.status().credential_storage,
        CredentialStorageStatus::Unavailable
    );
    connection.reload_enrollment();
    assert!(!connection.status().registered);
    assert_eq!(
        connection.register(&transport, "https://example.test", "code", "name", "model"),
        Err(Error::CredentialStorage)
    );
}

#[test]
fn confirmed_removal_retries_cleanup_before_reenrollment_and_restart() {
    #[derive(Default)]
    struct State {
        enrollment: MemoryEnrollment,
        pending: Option<String>,
        fail_cleanup: bool,
    }
    #[derive(Clone, Default)]
    struct Journal(std::sync::Arc<std::sync::Mutex<State>>);
    impl EnrollmentStorage for Journal {
        fn load(&self) -> Result<Option<RestoredEnrollment>, EnrollmentStorageError> {
            let state = self.0.lock().unwrap();
            if state.pending.is_some() {
                return Err(EnrollmentStorageError);
            }
            state.enrollment.load()
        }
        fn save(
            &self,
            metadata: &EnrollmentMetadata,
            credential: &str,
        ) -> Result<EnrollmentCredential, EnrollmentStorageError> {
            let mut state = self.0.lock().unwrap();
            if state.pending.is_some() {
                return Err(EnrollmentStorageError);
            }
            let result = state.enrollment.save(metadata, credential)?;
            state.enrollment.restored = Some((metadata.clone(), credential.to_owned()));
            Ok(result)
        }
        fn begin_revocation(&self, binding: &str) -> Result<(), EnrollmentStorageError> {
            self.0.lock().unwrap().pending = Some(binding.to_owned());
            Ok(())
        }
        fn finish_revocation(
            &self,
            store: &mut timelimit_store::Store,
        ) -> Result<(), EnrollmentStorageError> {
            let mut state = self.0.lock().unwrap();
            if std::mem::take(&mut state.fail_cleanup) {
                return Err(EnrollmentStorageError);
            }
            let binding = state.pending.as_ref().ok_or(EnrollmentStorageError)?;
            store
                .purge_enrollment(binding)
                .map_err(|_| EnrollmentStorageError)?;
            state.enrollment.restored = None;
            state.pending = None;
            Ok(())
        }
    }

    let storage = Journal::default();
    let transport = Fake::default();
    transport.json(200, registration());
    transport.json(401, json!({}));
    transport.json(200, json!({"isDeviceRemoved": true}));
    let mut connection = Connection::new(storage.clone());
    connection
        .register(&transport, "https://example.test", "code", "name", "model")
        .unwrap();
    let binding = connection.policy_enrollment_binding().unwrap().to_owned();
    let mut store = timelimit_store::Store::new(
        rusqlite::Connection::open_in_memory().unwrap(),
        timelimit_store::Limits {
            max_pending: 8,
            max_payload_bytes: 4096,
        },
    )
    .unwrap();
    store
        .queue_desktop_action(&binding, br#"{"type":"pending"}"#)
        .unwrap();
    storage.0.lock().unwrap().fail_cleanup = true;
    assert_eq!(
        connection.sync_with_store(&transport, &mut store),
        Err(Error::DeviceRemoved)
    );
    assert!(!connection.status().registered);
    assert!(!store.pending_desktop_actions(&binding).unwrap().is_empty());
    assert_eq!(
        connection.register(&transport, "https://example.test", "code", "name", "model"),
        Err(Error::CredentialStorage)
    );
    assert_eq!(
        Connection::new(storage.clone()).status().credential_storage,
        CredentialStorageStatus::Unavailable
    );
    connection.resume_revocation(&mut store).unwrap();
    assert!(store.pending_desktop_actions(&binding).unwrap().is_empty());
    assert!(!Connection::new(storage).status().registered);
}

#[test]
fn rejects_http_errors_oversized_malformed_and_missing_status_fields() {
    for (reply, expected) in [
        (
            Ok(HttpResponse {
                status: 302,
                body: b"{}".to_vec(),
            }),
            Error::HttpStatus,
        ),
        (
            Ok(HttpResponse {
                status: 500,
                body: b"{}".to_vec(),
            }),
            Error::HttpStatus,
        ),
        (
            Ok(HttpResponse {
                status: 200,
                body: vec![b' '; MAX_RESPONSE_BYTES + 1],
            }),
            Error::ResponseTooLarge,
        ),
        (
            Ok(HttpResponse {
                status: 200,
                body: b"not JSON".to_vec(),
            }),
            Error::InvalidResponse,
        ),
        (
            Ok(HttpResponse {
                status: 200,
                body: b"{}".to_vec(),
            }),
            Error::InvalidResponse,
        ),
        (
            Ok(HttpResponse {
                status: 200,
                body: b"{\"apiLevel\":\"9\",\"fullVersion\":0}".to_vec(),
            }),
            Error::InvalidResponse,
        ),
        (Err(Error::Transport), Error::Transport),
    ] {
        let transport = Fake::default();
        transport.json(200, registration());
        transport.replies.borrow_mut().push_back(reply);
        let mut connection = connection();
        enroll(&mut connection, &transport).unwrap();
        assert_eq!(connection.sync(&transport), Err(expected));
        assert_eq!(connection.status().last_sync_unix_seconds, None);
    }
}

#[test]
fn actual_http_transport_falls_back_after_bad_request_on_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        for (path, status, phrase, response) in [
            ("/child/add-device", 200, "OK", registration()),
            (
                "/sync/pull-status",
                400,
                "Bad Request",
                json!({"error":"unsupported request"}),
            ),
            (
                "/sync/pull-status",
                200,
                "OK",
                json!({"apiLevel":9,"fullVersion":0}),
            ),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            let headers = String::from_utf8(request).unwrap();
            assert!(headers.starts_with(&format!("POST {path} HTTP/1.1\r\n")));
            let length: usize = headers
                .lines()
                .find_map(|line| {
                    line.to_lowercase()
                        .strip_prefix("content-length: ")
                        .map(str::to_owned)
                })
                .unwrap()
                .parse()
                .unwrap();
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            let body: Value = serde_json::from_slice(&body).unwrap();
            if path == "/sync/pull-status" {
                assert_eq!(body["deviceAuthToken"], TOKEN);
                if status == 400 {
                    assert_eq!(body["status"]["desktopPolicy"], json!({"version": 2}));
                } else {
                    assert!(body["status"].get("desktopPolicy").is_none());
                }
            }
            let body = response.to_string();
            write!(stream, "HTTP/1.1 {status} {phrase}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
        }
    });
    let transport = HttpTransport::new().unwrap();
    let mut connection = connection();
    connection
        .register(&transport, &base, "code", "name", "model")
        .unwrap();
    connection.sync(&transport).unwrap();
    assert!(connection.status().last_sync_unix_seconds.is_some());
    server.join().unwrap();
}

#[test]
fn actual_transport_preserves_redirect_status_and_rejects_oversized_response() {
    for (reply, expected) in [
        ("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/credential-sink\r\nContent-Length: 0\r\n\r\n".to_owned(), Ok(302)),
        (format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", MAX_RESPONSE_BYTES + 1), Err(Error::ResponseTooLarge)),
        (format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{}", " ".repeat(MAX_RESPONSE_BYTES + 1)), Err(Error::ResponseTooLarge)),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            let headers = String::from_utf8(request).unwrap();
            let length: usize = headers.lines().find_map(|line| line.to_lowercase().strip_prefix("content-length: ").map(str::to_owned)).unwrap().parse().unwrap();
            stream.read_exact(&mut vec![0; length]).unwrap();
            // Client can close as soon as the byte limit is reached.
            let _ = stream.write_all(reply.as_bytes());
        });
        let result = HttpTransport::new().unwrap().post(url, json!({}));
        match expected {
            Ok(status) => assert_eq!(result.unwrap().status, status),
            Err(error) => assert_eq!(result.err(), Some(error)),
        }
        server.join().unwrap();
    }
}
