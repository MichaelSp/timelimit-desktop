use keyring::Entry;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::sync::Mutex;
use timelimit_protocol::ObservedDesktopApp;
use timelimit_protocol::{
    EnrollmentCredential, EnrollmentMetadata, EnrollmentStorage, EnrollmentStorageError,
    RestoredEnrollment,
};
use zeroize::Zeroizing;

const KEYRING_SERVICE: &str = "io.timelimit.desktop";
const INVENTORY_KEYRING_SERVICE: &str = "io.timelimit.desktop.inventory";

pub(crate) trait ObservedAppStorage: Send + Sync {
    fn load(
        &self,
        enrollment_binding: &str,
    ) -> Result<Vec<ObservedDesktopApp>, EnrollmentStorageError>;
    fn save(
        &self,
        enrollment_binding: &str,
        apps: &[ObservedDesktopApp],
    ) -> Result<(), EnrollmentStorageError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecordObservedAppError {
    Storage,
    InvalidOrOverLimit,
}

struct KeyringObservedAppStorage;

impl KeyringObservedAppStorage {
    fn entry(binding: &str) -> Result<Entry, EnrollmentStorageError> {
        if binding.len() != 64 || !binding.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(EnrollmentStorageError);
        }
        Entry::new(INVENTORY_KEYRING_SERVICE, binding).map_err(|_| EnrollmentStorageError)
    }
}

impl ObservedAppStorage for KeyringObservedAppStorage {
    fn load(&self, binding: &str) -> Result<Vec<ObservedDesktopApp>, EnrollmentStorageError> {
        match Self::entry(binding)?.get_secret() {
            Ok(value) => {
                if value.len() > timelimit_protocol::MAX_DESKTOP_INVENTORY_BYTES {
                    return Err(EnrollmentStorageError);
                }
                let apps: Vec<ObservedDesktopApp> =
                    serde_json::from_slice(&value).map_err(|_| EnrollmentStorageError)?;
                if apps.is_empty()
                    || apps.len() > timelimit_protocol::MAX_DESKTOP_INVENTORY_APPS
                    || apps.iter().any(|app| !app.valid())
                    || apps.iter().any(|app| {
                        timelimit_protocol::canonical_macos_inventory_id(&app.canonical_id)
                            .as_deref()
                            != Some(app.canonical_id.as_str())
                    })
                    || apps.iter().enumerate().any(|(index, app)| {
                        apps[..index]
                            .iter()
                            .any(|previous| previous.canonical_id == app.canonical_id)
                    })
                    || serde_json::to_vec(&apps)
                        .map_err(|_| EnrollmentStorageError)?
                        .len()
                        > timelimit_protocol::MAX_DESKTOP_INVENTORY_BYTES
                {
                    return Err(EnrollmentStorageError);
                }
                Ok(apps)
            }
            Err(keyring::Error::NoEntry) => Ok(Vec::new()),
            Err(_) => Err(EnrollmentStorageError),
        }
    }

    fn save(
        &self,
        binding: &str,
        apps: &[ObservedDesktopApp],
    ) -> Result<(), EnrollmentStorageError> {
        if apps.is_empty()
            || apps.len() > timelimit_protocol::MAX_DESKTOP_INVENTORY_APPS
            || apps.iter().any(|app| !app.valid())
        {
            return Err(EnrollmentStorageError);
        }
        let encoded = serde_json::to_vec(apps).map_err(|_| EnrollmentStorageError)?;
        if encoded.len() > timelimit_protocol::MAX_DESKTOP_INVENTORY_BYTES {
            return Err(EnrollmentStorageError);
        }
        let entry = Self::entry(binding)?;
        entry
            .set_secret(&encoded)
            .map_err(|_| EnrollmentStorageError)?;
        if entry.get_secret().map_err(|_| EnrollmentStorageError)? != encoded {
            return Err(EnrollmentStorageError);
        }
        Ok(())
    }
}

pub(crate) fn observed_app_storage() -> Box<dyn ObservedAppStorage> {
    Box::new(KeyringObservedAppStorage)
}

pub(crate) fn record_observed_app(
    storage: &dyn ObservedAppStorage,
    binding: &str,
    observation: ObservedDesktopApp,
) -> Result<Vec<ObservedDesktopApp>, RecordObservedAppError> {
    if binding.len() != 64 || !binding.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(RecordObservedAppError::InvalidOrOverLimit);
    }
    let canonical_id = timelimit_protocol::canonical_macos_inventory_id(&observation.canonical_id)
        .ok_or(RecordObservedAppError::InvalidOrOverLimit)?;
    let observation = ObservedDesktopApp {
        canonical_id,
        display_name: observation.display_name,
    };
    if !observation.valid() {
        return Err(RecordObservedAppError::InvalidOrOverLimit);
    }
    let mut apps = storage
        .load(binding)
        .map_err(|_| RecordObservedAppError::Storage)?;
    if let Some(existing) = apps
        .iter_mut()
        .find(|app| app.canonical_id == observation.canonical_id)
    {
        existing.display_name = observation.display_name;
    } else {
        if apps.len() >= timelimit_protocol::MAX_DESKTOP_INVENTORY_APPS {
            return Err(RecordObservedAppError::InvalidOrOverLimit);
        }
        apps.push(observation);
        apps.sort_by(|left, right| left.canonical_id.cmp(&right.canonical_id));
    }
    if serde_json::to_vec(&apps)
        .map_err(|_| RecordObservedAppError::Storage)?
        .len()
        > timelimit_protocol::MAX_DESKTOP_INVENTORY_BYTES
    {
        return Err(RecordObservedAppError::InvalidOrOverLimit);
    }
    storage
        .save(binding, &apps)
        .map_err(|_| RecordObservedAppError::Storage)?;
    Ok(apps)
}

#[cfg(test)]
mod observed_app_tests {
    use super::*;
    use std::collections::HashMap;
    use std::process::Command;
    use std::sync::Arc;

    #[derive(Default)]
    struct MemoryStorage {
        entries: Arc<Mutex<HashMap<String, Vec<ObservedDesktopApp>>>>,
        fail_save: bool,
    }

    impl ObservedAppStorage for MemoryStorage {
        fn load(&self, binding: &str) -> Result<Vec<ObservedDesktopApp>, EnrollmentStorageError> {
            Ok(self
                .entries
                .lock()
                .unwrap()
                .get(binding)
                .cloned()
                .unwrap_or_default())
        }

        fn save(
            &self,
            binding: &str,
            apps: &[ObservedDesktopApp],
        ) -> Result<(), EnrollmentStorageError> {
            if self.fail_save {
                return Err(EnrollmentStorageError);
            }
            self.entries
                .lock()
                .unwrap()
                .insert(binding.to_owned(), apps.to_vec());
            Ok(())
        }
    }

    fn observation(id: &str) -> ObservedDesktopApp {
        ObservedDesktopApp {
            canonical_id: id.into(),
            display_name: id.into(),
        }
    }

    #[test]
    fn observed_apps_accumulate_restore_and_stay_enrollment_bound() {
        let storage = MemoryStorage::default();
        let first =
            record_observed_app(&storage, &"a".repeat(64), observation("com.example.one")).unwrap();
        assert_eq!(first.len(), 1);
        let second =
            record_observed_app(&storage, &"a".repeat(64), observation("com.example.two")).unwrap();
        assert_eq!(second.len(), 2);
        let reopened = MemoryStorage {
            entries: Arc::clone(&storage.entries),
            ..MemoryStorage::default()
        };
        assert_eq!(reopened.load(&"a".repeat(64)).unwrap(), second);
        assert!(storage.load(&"b".repeat(64)).unwrap().is_empty());
        assert_eq!(
            record_observed_app(&storage, &"a".repeat(64), observation("com.example.one"))
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn observed_apps_reject_bounds_and_failed_persistence() {
        let storage = MemoryStorage {
            fail_save: true,
            ..MemoryStorage::default()
        };
        assert!(
            record_observed_app(&storage, &"a".repeat(64), observation("com.example.one")).is_err()
        );
        assert!(record_observed_app(
            &MemoryStorage::default(),
            &"x".repeat(64),
            observation("com.example.one")
        )
        .is_err());
        let too_many = MemoryStorage::default();
        for index in 0..timelimit_protocol::MAX_DESKTOP_INVENTORY_APPS {
            record_observed_app(
                &too_many,
                &"a".repeat(64),
                observation(&format!("app.example.{index}")),
            )
            .unwrap();
        }
        assert!(
            record_observed_app(&too_many, &"a".repeat(64), observation("app.example.extra"))
                .is_err()
        );

        let persisted = MemoryStorage::default();
        record_observed_app(&persisted, &"a".repeat(64), observation("com.example.kept")).unwrap();
        let failing_reopen = MemoryStorage {
            entries: Arc::clone(&persisted.entries),
            fail_save: true,
        };
        assert!(record_observed_app(
            &failing_reopen,
            &"a".repeat(64),
            observation("com.example.lost")
        )
        .is_err());
        assert_eq!(
            persisted.load(&"a".repeat(64)).unwrap(),
            vec![ObservedDesktopApp {
                canonical_id: "mac:com.example.kept".into(),
                display_name: "com.example.kept".into(),
            }]
        );
    }

    #[test]
    #[ignore = "writes and removes a uniquely scoped synthetic item in the user's macOS Keychain"]
    fn native_keychain_observed_apps_restore_across_processes() {
        const PHASE: &str = "TIMELIMIT_KEYCHAIN_SMOKE_PHASE";
        const BINDING: &str = "TIMELIMIT_KEYCHAIN_SMOKE_BINDING";
        if let Ok(phase) = std::env::var(PHASE) {
            let binding = std::env::var(BINDING).expect("smoke binding");
            let storage = KeyringObservedAppStorage;
            match phase.as_str() {
                "write" => storage
                    .save(
                        &binding,
                        &[ObservedDesktopApp {
                            canonical_id: "mac:com.example.keychain-smoke".into(),
                            display_name: "Synthetic Keychain smoke item".into(),
                        }],
                    )
                    .unwrap(),
                "read-and-clean" => {
                    assert_eq!(
                        storage.load(&binding).unwrap(),
                        vec![ObservedDesktopApp {
                            canonical_id: "mac:com.example.keychain-smoke".into(),
                            display_name: "Synthetic Keychain smoke item".into(),
                        }]
                    );
                    KeyringObservedAppStorage::entry(&binding)
                        .unwrap()
                        .delete_credential()
                        .unwrap();
                }
                _ => panic!("unknown Keychain smoke phase"),
            }
            return;
        }

        let mut nonce = [0_u8; 32];
        getrandom::getrandom(&mut nonce).expect("OS randomness");
        let binding = nonce
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let entry = KeyringObservedAppStorage::entry(&binding).unwrap();
        assert!(matches!(entry.get_secret(), Err(keyring::Error::NoEntry)));
        let executable = std::env::current_exe().expect("test executable");
        for phase in ["write", "read-and-clean"] {
            let result = Command::new(&executable)
                .args([
                    "--exact",
                    "enrollment::observed_app_tests::native_keychain_observed_apps_restore_across_processes",
                    "--ignored",
                    "--nocapture",
                ])
                .env(PHASE, phase)
                .env(BINDING, &binding)
                .status()
                .unwrap();
            assert!(result.success(), "native Keychain phase failed: {phase}");
        }
        assert!(matches!(entry.get_secret(), Err(keyring::Error::NoEntry)));
    }
}

trait CredentialBackend: Send {
    fn delete(&self, metadata: &EnrollmentMetadata) -> Result<(), EnrollmentStorageError>;
    fn read(
        &self,
        metadata: &EnrollmentMetadata,
    ) -> Result<Option<EnrollmentCredential>, EnrollmentStorageError>;
    fn write(
        &self,
        metadata: &EnrollmentMetadata,
        credential: &str,
        allow_create: bool,
    ) -> Result<EnrollmentCredential, EnrollmentStorageError>;
}

trait MetadataBackend: Send {
    fn load(&self) -> Result<Option<EnrollmentMetadata>, EnrollmentStorageError>;
    fn save(&self, metadata: &EnrollmentMetadata) -> Result<(), EnrollmentStorageError>;
    fn pending(&self) -> Result<Option<RevocationJournal>, EnrollmentStorageError> {
        Ok(None)
    }
    fn begin(&self, _binding: &str) -> Result<(), EnrollmentStorageError> {
        Err(EnrollmentStorageError)
    }
    fn mark_cleaned(&self, _binding: &str) -> Result<(), EnrollmentStorageError> {
        Err(EnrollmentStorageError)
    }
    fn finish(&self, _binding: &str) -> Result<(), EnrollmentStorageError> {
        Err(EnrollmentStorageError)
    }
}

struct RevocationJournal {
    metadata: EnrollmentMetadata,
    binding: String,
}

trait InventoryCleanup {
    fn delete(&self, binding: &str) -> Result<(), EnrollmentStorageError>;
}

impl InventoryCleanup for KeyringObservedAppStorage {
    fn delete(&self, binding: &str) -> Result<(), EnrollmentStorageError> {
        match Self::entry(binding)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err(EnrollmentStorageError),
        }
    }
}

/// Coordinates non-secret metadata with a native credential backend. The
/// keyring secret is written first; a failed metadata transaction leaves an
/// orphan keyring item rather than risking destruction of prior enrollment.
struct PersistentEnrollmentStorage<C, M> {
    credentials: C,
    metadata: M,
}

impl<C: CredentialBackend, M: MetadataBackend> PersistentEnrollmentStorage<C, M> {
    fn recover_revocation(
        &self,
        inventory: &dyn InventoryCleanup,
        mut purge: impl FnMut(&str) -> Result<(), EnrollmentStorageError>,
    ) -> Result<bool, EnrollmentStorageError> {
        let Some(binding) = self.cleanup_revocation(inventory)? else {
            return Ok(false);
        };
        purge(&binding)?;
        self.metadata.finish(&binding)?;
        Ok(true)
    }

    fn cleanup_revocation(
        &self,
        inventory: &dyn InventoryCleanup,
    ) -> Result<Option<String>, EnrollmentStorageError> {
        let Some(journal) = self.metadata.pending()? else {
            return Ok(None);
        };
        self.credentials.delete(&journal.metadata)?;
        inventory.delete(&journal.binding)?;
        self.metadata.mark_cleaned(&journal.binding)?;
        Ok(Some(journal.binding))
    }
}

fn policy_binding(metadata: &EnrollmentMetadata) -> String {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(metadata.server_url.as_bytes());
    digest.update([0]);
    digest.update(metadata.own_device_id.as_bytes());
    digest.update([0]);
    digest.update(metadata.credential_id.as_bytes());
    format!("{:x}", digest.finalize())
}

impl<C: CredentialBackend, M: MetadataBackend> EnrollmentStorage
    for PersistentEnrollmentStorage<C, M>
{
    fn load(&self) -> Result<Option<RestoredEnrollment>, EnrollmentStorageError> {
        if self.metadata.pending()?.is_some() {
            return Err(EnrollmentStorageError);
        }
        let Some(metadata) = self.metadata.load()? else {
            return Ok(None);
        };
        let credential = self
            .credentials
            .read(&metadata)?
            .ok_or(EnrollmentStorageError)?;
        Ok(Some(RestoredEnrollment {
            metadata,
            credential,
        }))
    }

    fn save(
        &self,
        metadata: &EnrollmentMetadata,
        credential: &str,
    ) -> Result<EnrollmentCredential, EnrollmentStorageError> {
        if self.metadata.pending()?.is_some() {
            return Err(EnrollmentStorageError);
        }
        let previous = self.metadata.load()?;
        let allow_create = previous.as_ref() != Some(metadata);
        let credential = self.credentials.write(metadata, credential, allow_create)?;
        self.metadata.save(metadata)?;
        Ok(credential)
    }
}

struct KeyringBackend;

impl KeyringBackend {
    fn entry(metadata: &EnrollmentMetadata) -> Result<Entry, EnrollmentStorageError> {
        // The account binds the credential to the exact canonical server URL
        // and device ID. A tampered metadata URL therefore cannot retrieve a
        // credential for the original server.
        Entry::new(
            KEYRING_SERVICE,
            &format!(
                "{}:{}:{}",
                metadata.credential_id, metadata.own_device_id, metadata.server_url
            ),
        )
        .map_err(|_| EnrollmentStorageError)
    }
}

impl CredentialBackend for KeyringBackend {
    fn delete(&self, metadata: &EnrollmentMetadata) -> Result<(), EnrollmentStorageError> {
        match Self::entry(metadata)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err(EnrollmentStorageError),
        }
    }

    fn read(
        &self,
        metadata: &EnrollmentMetadata,
    ) -> Result<Option<EnrollmentCredential>, EnrollmentStorageError> {
        match Self::entry(metadata)?.get_secret() {
            Ok(envelope) => decode_envelope(metadata, &Zeroizing::new(envelope)).map(Some),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(EnrollmentStorageError),
        }
    }

    fn write(
        &self,
        metadata: &EnrollmentMetadata,
        credential: &str,
        allow_create: bool,
    ) -> Result<EnrollmentCredential, EnrollmentStorageError> {
        let entry = Self::entry(metadata)?;
        match entry.get_secret() {
            Ok(existing) => {
                let existing = Zeroizing::new(existing);
                let restored = decode_envelope(metadata, &existing)?;
                if !restored.matches_token(credential) {
                    return Err(EnrollmentStorageError);
                }
                Ok(restored)
            }
            Err(keyring::Error::NoEntry) => {
                if !allow_create {
                    return Err(EnrollmentStorageError);
                }
                let secrets = timelimit_keyexchange::EnrollmentSecrets::generate();
                let value = EnrollmentCredential::new(credential.to_owned(), secrets);
                let envelope = encode_envelope(metadata, credential, value.secrets())?;
                entry
                    .set_secret(&envelope)
                    .map_err(|_| EnrollmentStorageError)?;
                let persisted =
                    Zeroizing::new(entry.get_secret().map_err(|_| EnrollmentStorageError)?);
                if persisted.as_slice() != envelope.as_slice() {
                    return Err(EnrollmentStorageError);
                }
                decode_envelope(metadata, &persisted)
            }
            Err(_) => Err(EnrollmentStorageError),
        }
    }
}

struct SqliteMetadataBackend(Mutex<Connection>);

impl SqliteMetadataBackend {
    fn open(path: &std::path::Path) -> Result<Self, EnrollmentStorageError> {
        let connection = Connection::open(path).map_err(|_| EnrollmentStorageError)?;
        connection
            .execute_batch(
                "PRAGMA synchronous = FULL;
                CREATE TABLE IF NOT EXISTS enrollment_metadata (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    server_url TEXT NOT NULL,
                    own_device_id TEXT NOT NULL,
                    credential_id TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS enrollment_revocation (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    server_url TEXT NOT NULL,
                    own_device_id TEXT NOT NULL,
                    credential_id TEXT NOT NULL,
                    binding TEXT NOT NULL,
                    cleaned INTEGER NOT NULL DEFAULT 0
                );",
            )
            .map_err(|_| EnrollmentStorageError)?;
        let has_credential_id = connection
            .prepare("PRAGMA table_info(enrollment_metadata)")
            .map_err(|_| EnrollmentStorageError)?
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|_| EnrollmentStorageError)?
            .try_fold(false, |found, name| {
                name.map(|name| found || name == "credential_id")
            })
            .map_err(|_| EnrollmentStorageError)?;
        if !has_credential_id {
            // Older metadata cannot safely identify a keyring item, so it is
            // deliberately made unrestorable until the device is re-enrolled.
            connection
                .execute(
                    "ALTER TABLE enrollment_metadata ADD COLUMN credential_id TEXT NOT NULL DEFAULT ''",
                    [],
                )
                .map_err(|_| EnrollmentStorageError)?;
        }
        Ok(Self(Mutex::new(connection)))
    }
}

impl MetadataBackend for SqliteMetadataBackend {
    fn pending(&self) -> Result<Option<RevocationJournal>, EnrollmentStorageError> {
        let connection = self.0.lock().map_err(|_| EnrollmentStorageError)?;
        let journal: Option<RevocationJournal> = connection.query_row(
            "SELECT server_url, own_device_id, credential_id, binding FROM enrollment_revocation WHERE id = 1",
            [],
            |row| Ok(RevocationJournal {
                metadata: EnrollmentMetadata {
                    server_url: row.get(0)?,
                    own_device_id: row.get(1)?,
                    credential_id: row.get(2)?,
                },
                binding: row.get(3)?,
            }),
        ).optional().map_err(|_| EnrollmentStorageError)?;
        if journal
            .as_ref()
            .is_some_and(|journal| policy_binding(&journal.metadata) != journal.binding)
        {
            return Err(EnrollmentStorageError);
        }
        Ok(journal)
    }

    fn begin(&self, binding: &str) -> Result<(), EnrollmentStorageError> {
        let mut connection = self.0.lock().map_err(|_| EnrollmentStorageError)?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| EnrollmentStorageError)?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT binding FROM enrollment_revocation WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| EnrollmentStorageError)?;
        if let Some(existing) = existing {
            return if existing == binding {
                Ok(())
            } else {
                Err(EnrollmentStorageError)
            };
        }
        let metadata: EnrollmentMetadata = tx.query_row(
            "SELECT server_url, own_device_id, credential_id FROM enrollment_metadata WHERE id = 1",
            [],
            |row| Ok(EnrollmentMetadata {
                server_url: row.get(0)?,
                own_device_id: row.get(1)?,
                credential_id: row.get(2)?,
            }),
        ).map_err(|_| EnrollmentStorageError)?;
        if policy_binding(&metadata) != binding {
            return Err(EnrollmentStorageError);
        }
        tx.execute(
            "INSERT INTO enrollment_revocation (id, server_url, own_device_id, credential_id, binding) VALUES (1, ?1, ?2, ?3, ?4)",
            params![metadata.server_url, metadata.own_device_id, metadata.credential_id, binding],
        ).map_err(|_| EnrollmentStorageError)?;
        tx.execute("DELETE FROM enrollment_metadata WHERE id = 1", [])
            .map_err(|_| EnrollmentStorageError)?;
        tx.commit().map_err(|_| EnrollmentStorageError)
    }

    fn mark_cleaned(&self, binding: &str) -> Result<(), EnrollmentStorageError> {
        let connection = self.0.lock().map_err(|_| EnrollmentStorageError)?;
        let updated = connection
            .execute(
                "UPDATE enrollment_revocation SET cleaned = 1 WHERE id = 1 AND binding = ?1",
                [binding],
            )
            .map_err(|_| EnrollmentStorageError)?;
        if updated != 1 {
            return Err(EnrollmentStorageError);
        }
        Ok(())
    }

    fn finish(&self, binding: &str) -> Result<(), EnrollmentStorageError> {
        let connection = self.0.lock().map_err(|_| EnrollmentStorageError)?;
        let deleted = connection
            .execute(
                "DELETE FROM enrollment_revocation WHERE id = 1 AND binding = ?1 AND cleaned = 1",
                [binding],
            )
            .map_err(|_| EnrollmentStorageError)?;
        if deleted != 1 {
            return Err(EnrollmentStorageError);
        }
        Ok(())
    }

    fn load(&self) -> Result<Option<EnrollmentMetadata>, EnrollmentStorageError> {
        let connection = self.0.lock().map_err(|_| EnrollmentStorageError)?;
        connection
            .query_row(
                "SELECT server_url, own_device_id, credential_id FROM enrollment_metadata WHERE id = 1",
                [],
                |row| {
                    Ok(EnrollmentMetadata {
                        server_url: row.get(0)?,
                        own_device_id: row.get(1)?,
                        credential_id: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(|_| EnrollmentStorageError)
    }

    fn save(&self, metadata: &EnrollmentMetadata) -> Result<(), EnrollmentStorageError> {
        let mut connection = self.0.lock().map_err(|_| EnrollmentStorageError)?;
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| EnrollmentStorageError)?;
        let pending: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM enrollment_revocation)",
                [],
                |row| row.get(0),
            )
            .map_err(|_| EnrollmentStorageError)?;
        if pending {
            return Err(EnrollmentStorageError);
        }
        transaction
            .execute(
                "INSERT INTO enrollment_metadata (id, server_url, own_device_id, credential_id)
                 VALUES (1, ?1, ?2, ?3)
                 ON CONFLICT(id) DO UPDATE SET
                    server_url = excluded.server_url,
                    own_device_id = excluded.own_device_id,
                    credential_id = excluded.credential_id",
                params![
                    metadata.server_url,
                    metadata.own_device_id,
                    metadata.credential_id
                ],
            )
            .map_err(|_| EnrollmentStorageError)?;
        transaction.commit().map_err(|_| EnrollmentStorageError)
    }
}

pub struct NativeEnrollmentStorage {
    storage: PersistentEnrollmentStorage<KeyringBackend, SqliteMetadataBackend>,
    operation: Mutex<()>,
}

impl NativeEnrollmentStorage {
    pub fn begin_revocation(&self, binding: &str) -> Result<(), EnrollmentStorageError> {
        let _guard = self.operation.lock().map_err(|_| EnrollmentStorageError)?;
        self.storage.metadata.begin(binding)
    }

    pub fn open(path: &std::path::Path) -> Result<Self, EnrollmentStorageError> {
        Ok(Self {
            storage: PersistentEnrollmentStorage {
                credentials: KeyringBackend,
                metadata: SqliteMetadataBackend::open(path)?,
            },
            operation: Mutex::new(()),
        })
    }
}

impl EnrollmentStorage for NativeEnrollmentStorage {
    fn begin_revocation(&self, binding: &str) -> Result<(), EnrollmentStorageError> {
        NativeEnrollmentStorage::begin_revocation(self, binding)
    }

    fn finish_revocation(
        &self,
        store: &mut timelimit_store::Store,
    ) -> Result<(), EnrollmentStorageError> {
        let _guard = self.operation.lock().map_err(|_| EnrollmentStorageError)?;
        if !self
            .storage
            .recover_revocation(&KeyringObservedAppStorage, |binding| {
                store
                    .purge_enrollment(binding)
                    .map_err(|_| EnrollmentStorageError)
            })?
        {
            return Err(EnrollmentStorageError);
        }
        Ok(())
    }

    fn recover_revocation(
        &self,
        store: &mut timelimit_store::Store,
    ) -> Result<(), EnrollmentStorageError> {
        let _guard = self.operation.lock().map_err(|_| EnrollmentStorageError)?;
        self.storage
            .recover_revocation(&KeyringObservedAppStorage, |binding| {
                store
                    .purge_enrollment(binding)
                    .map_err(|_| EnrollmentStorageError)
            })?;
        Ok(())
    }

    fn load(&self) -> Result<Option<RestoredEnrollment>, EnrollmentStorageError> {
        let _guard = self.operation.lock().map_err(|_| EnrollmentStorageError)?;
        self.storage.load()
    }

    fn save(
        &self,
        metadata: &EnrollmentMetadata,
        credential: &str,
    ) -> Result<EnrollmentCredential, EnrollmentStorageError> {
        let _guard = self.operation.lock().map_err(|_| EnrollmentStorageError)?;
        self.storage.save(metadata, credential)
    }
}

const ENVELOPE_MAGIC: &[u8; 8] = b"TLENR001";
const ENVELOPE_LEN: usize = 8 + 32 + 32 + 48;

fn binding_hash(metadata: &EnrollmentMetadata) -> Result<[u8; 32], EnrollmentStorageError> {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"TimeLimit desktop enrollment credential binding v1\0");
    for value in [
        &metadata.server_url,
        &metadata.own_device_id,
        &metadata.credential_id,
    ] {
        let length = u32::try_from(value.len()).map_err(|_| EnrollmentStorageError)?;
        hash.update(length.to_be_bytes());
        hash.update(value.as_bytes());
    }
    Ok(hash.finalize().into())
}

fn encode_envelope(
    metadata: &EnrollmentMetadata,
    token: &str,
    secrets: &timelimit_keyexchange::EnrollmentSecrets,
) -> Result<Zeroizing<Vec<u8>>, EnrollmentStorageError> {
    if token.len() != 32 || !token.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return Err(EnrollmentStorageError);
    }
    let mut output = Zeroizing::new(Vec::with_capacity(ENVELOPE_LEN));
    output.extend_from_slice(ENVELOPE_MAGIC);
    output.extend_from_slice(token.as_bytes());
    output.extend_from_slice(&binding_hash(metadata)?);
    output.extend_from_slice(&secrets.encode()[..]);
    Ok(output)
}

fn decode_envelope(
    metadata: &EnrollmentMetadata,
    envelope: &[u8],
) -> Result<EnrollmentCredential, EnrollmentStorageError> {
    use sha2::{Digest, Sha256};
    if envelope.len() != ENVELOPE_LEN || &envelope[..8] != ENVELOPE_MAGIC {
        return Err(EnrollmentStorageError);
    }
    let token_bytes = &envelope[8..40];
    let token = std::str::from_utf8(token_bytes).map_err(|_| EnrollmentStorageError)?;
    if !token.bytes().all(|byte| byte.is_ascii_alphanumeric())
        || format!("{:x}", Sha256::digest(token_bytes)) != metadata.credential_id
        || envelope[40..72] != binding_hash(metadata)?
    {
        return Err(EnrollmentStorageError);
    }
    let secrets = timelimit_keyexchange::EnrollmentSecrets::decode(&envelope[72..])
        .map_err(|_| EnrollmentStorageError)?;
    Ok(EnrollmentCredential::new(token.to_owned(), secrets))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, collections::HashMap};

    const TOKEN: &str = "0123456789abcdefghijklmnopqrstuv";

    fn metadata() -> EnrollmentMetadata {
        use sha2::Digest;
        EnrollmentMetadata {
            server_url: "https://example.test/".to_owned(),
            own_device_id: "dev123".to_owned(),
            credential_id: format!("{:x}", sha2::Sha256::digest(TOKEN.as_bytes())),
        }
    }

    fn fake_account(metadata: &EnrollmentMetadata) -> String {
        format!(
            "{}:{}:{}",
            metadata.server_url, metadata.own_device_id, metadata.credential_id
        )
    }

    #[derive(Default)]
    struct FakeCredentials {
        values: RefCell<HashMap<String, Zeroizing<Vec<u8>>>>,
        write_error: bool,
        delete_error: std::cell::Cell<bool>,
    }

    impl CredentialBackend for FakeCredentials {
        fn delete(&self, metadata: &EnrollmentMetadata) -> Result<(), EnrollmentStorageError> {
            if self.delete_error.get() {
                return Err(EnrollmentStorageError);
            }
            self.values.borrow_mut().remove(&fake_account(metadata));
            Ok(())
        }

        fn read(
            &self,
            metadata: &EnrollmentMetadata,
        ) -> Result<Option<EnrollmentCredential>, EnrollmentStorageError> {
            Ok(self
                .values
                .borrow()
                .get(&fake_account(metadata))
                .map(|value| decode_envelope(metadata, value))
                .transpose()?)
        }

        fn write(
            &self,
            metadata: &EnrollmentMetadata,
            credential: &str,
            allow_create: bool,
        ) -> Result<EnrollmentCredential, EnrollmentStorageError> {
            if self.write_error {
                return Err(EnrollmentStorageError);
            }
            let account = fake_account(metadata);
            if let Some(existing) = self.values.borrow().get(&account) {
                let restored = decode_envelope(metadata, existing)?;
                return if restored.matches_token(credential) {
                    Ok(restored)
                } else {
                    Err(EnrollmentStorageError)
                };
            }
            if !allow_create {
                return Err(EnrollmentStorageError);
            }
            let value = EnrollmentCredential::new(
                credential.to_owned(),
                timelimit_keyexchange::EnrollmentSecrets::generate(),
            );
            let envelope = encode_envelope(metadata, credential, value.secrets())?;
            self.values.borrow_mut().insert(account, envelope);
            Ok(value)
        }
    }

    #[derive(Default)]
    struct FailingMetadata;

    impl MetadataBackend for FailingMetadata {
        fn load(&self) -> Result<Option<EnrollmentMetadata>, EnrollmentStorageError> {
            Ok(None)
        }

        fn save(&self, _metadata: &EnrollmentMetadata) -> Result<(), EnrollmentStorageError> {
            Err(EnrollmentStorageError)
        }
    }

    #[derive(Default)]
    struct MemoryMetadata {
        value: RefCell<Option<EnrollmentMetadata>>,
        save_error: bool,
    }

    impl MetadataBackend for MemoryMetadata {
        fn load(&self) -> Result<Option<EnrollmentMetadata>, EnrollmentStorageError> {
            Ok(self.value.borrow().clone())
        }

        fn save(&self, metadata: &EnrollmentMetadata) -> Result<(), EnrollmentStorageError> {
            if self.save_error {
                return Err(EnrollmentStorageError);
            }
            *self.value.borrow_mut() = Some(metadata.clone());
            Ok(())
        }
    }

    #[derive(Default)]
    struct FakeInventory {
        bindings: RefCell<std::collections::HashSet<String>>,
        delete_error: std::cell::Cell<bool>,
    }

    impl InventoryCleanup for FakeInventory {
        fn delete(&self, binding: &str) -> Result<(), EnrollmentStorageError> {
            if self.delete_error.get() {
                return Err(EnrollmentStorageError);
            }
            self.bindings.borrow_mut().remove(binding);
            Ok(())
        }
    }

    #[test]
    fn revocation_retries_failures_and_preserves_other_bindings() {
        let storage = PersistentEnrollmentStorage {
            credentials: FakeCredentials::default(),
            metadata: SqliteMetadataBackend::open(std::path::Path::new(":memory:")).unwrap(),
        };
        let inventory = FakeInventory::default();
        let revoked = metadata();
        let binding = policy_binding(&revoked);
        let mut other = revoked.clone();
        other.server_url = "https://other.example.test/".into();
        let other_binding = policy_binding(&other);
        storage.save(&revoked, TOKEN).unwrap();
        storage.credentials.write(&other, TOKEN, true).unwrap();
        inventory
            .bindings
            .borrow_mut()
            .extend([binding.clone(), other_binding.clone()]);

        // A failed journal transaction must not delete either enrollment item.
        storage.metadata.0.lock().unwrap().execute_batch(
            "CREATE TRIGGER fail_insert BEFORE INSERT ON enrollment_revocation BEGIN SELECT RAISE(FAIL, 'fail'); END;"
        ).unwrap();
        assert!(storage.metadata.begin(&binding).is_err());
        assert!(storage.metadata.pending().unwrap().is_none());
        assert!(storage.load().unwrap().is_some());
        storage
            .metadata
            .0
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_insert")
            .unwrap();
        storage.metadata.0.lock().unwrap().execute_batch(
            "CREATE TRIGGER fail_begin BEFORE DELETE ON enrollment_metadata BEGIN SELECT RAISE(FAIL, 'fail'); END;"
        ).unwrap();
        assert!(storage.metadata.begin(&binding).is_err());
        assert!(storage.metadata.pending().unwrap().is_none());
        assert!(storage.load().unwrap().is_some());
        storage
            .metadata
            .0
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_begin")
            .unwrap();
        assert!(storage.metadata.begin(&other_binding).is_err());
        storage.metadata.begin(&binding).unwrap();
        storage.metadata.begin(&binding).unwrap();
        assert!(storage.load().is_err());
        assert!(storage.save(&other, TOKEN).is_err());
        assert!(storage.metadata.finish(&binding).is_err());

        storage.credentials.delete_error.set(true);
        assert!(storage.cleanup_revocation(&inventory).is_err());
        assert!(storage.credentials.read(&revoked).unwrap().is_some());
        storage.credentials.delete_error.set(false);
        inventory.delete_error.set(true);
        assert!(storage.cleanup_revocation(&inventory).is_err());
        assert!(storage.credentials.read(&revoked).unwrap().is_none());
        assert!(inventory.bindings.borrow().contains(&binding));
        inventory.delete_error.set(false);

        storage.metadata.0.lock().unwrap().execute_batch(
            "CREATE TRIGGER fail_mark BEFORE UPDATE ON enrollment_revocation BEGIN SELECT RAISE(FAIL, 'fail'); END;"
        ).unwrap();
        assert!(storage.cleanup_revocation(&inventory).is_err());
        assert!(storage.metadata.finish(&binding).is_err());
        storage
            .metadata
            .0
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_mark")
            .unwrap();

        assert!(storage
            .recover_revocation(&inventory, |_| Err(EnrollmentStorageError))
            .is_err());
        assert!(storage.metadata.pending().unwrap().is_some());
        assert!(storage.save(&other, TOKEN).is_err());
        storage.metadata.0.lock().unwrap().execute_batch(
            "CREATE TRIGGER fail_finish BEFORE DELETE ON enrollment_revocation BEGIN SELECT RAISE(FAIL, 'fail'); END;"
        ).unwrap();
        assert!(storage.recover_revocation(&inventory, |_| Ok(())).is_err());
        assert!(storage.metadata.pending().unwrap().is_some());
        storage
            .metadata
            .0
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_finish")
            .unwrap();
        assert!(storage
            .recover_revocation(&inventory, |actual| {
                assert_eq!(actual, binding);
                Ok(())
            })
            .unwrap());
        assert!(!storage.recover_revocation(&inventory, |_| Ok(())).unwrap());
        assert!(storage.load().unwrap().is_none());
        assert!(storage.credentials.read(&other).unwrap().is_some());
        assert!(inventory.bindings.borrow().contains(&other_binding));
        assert!(!inventory.bindings.borrow().contains(&binding));
        storage.save(&other, TOKEN).unwrap();
    }

    #[test]
    fn revocation_journal_survives_reopen_before_cleanup_and_external_purge() {
        let mut nonce = [0u8; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!(
            "timelimit-enrollment-revocation-{}-{:02x?}.sqlite",
            std::process::id(),
            nonce
        ));
        let binding = policy_binding(&metadata());
        let credentials = FakeCredentials::default();
        let inventory = FakeInventory::default();
        let storage = PersistentEnrollmentStorage {
            credentials,
            metadata: SqliteMetadataBackend::open(&path).unwrap(),
        };
        storage.save(&metadata(), TOKEN).unwrap();
        inventory.bindings.borrow_mut().insert(binding.clone());
        storage.metadata.begin(&binding).unwrap();
        let PersistentEnrollmentStorage {
            credentials,
            metadata: db,
        } = storage;
        drop(db);
        let storage = PersistentEnrollmentStorage {
            credentials,
            metadata: SqliteMetadataBackend::open(&path).unwrap(),
        };
        assert_eq!(
            storage.metadata.pending().unwrap().unwrap().binding,
            binding
        );
        assert!(storage.save(&metadata(), TOKEN).is_err());
        storage.credentials.delete_error.set(true);
        assert!(storage.recover_revocation(&inventory, |_| Ok(())).is_err());
        let PersistentEnrollmentStorage {
            credentials,
            metadata: db,
        } = storage;
        drop(db);
        credentials.delete_error.set(false);
        let storage = PersistentEnrollmentStorage {
            credentials,
            metadata: SqliteMetadataBackend::open(&path).unwrap(),
        };
        assert!(storage.load().is_err());
        inventory.delete_error.set(true);
        assert!(storage.recover_revocation(&inventory, |_| Ok(())).is_err());
        let PersistentEnrollmentStorage {
            credentials,
            metadata: db,
        } = storage;
        drop(db);
        inventory.delete_error.set(false);
        let storage = PersistentEnrollmentStorage {
            credentials,
            metadata: SqliteMetadataBackend::open(&path).unwrap(),
        };
        assert!(storage
            .recover_revocation(&inventory, |_| Err(EnrollmentStorageError))
            .is_err());
        let PersistentEnrollmentStorage {
            credentials,
            metadata: db,
        } = storage;
        drop(db);
        let reopened = PersistentEnrollmentStorage {
            credentials,
            metadata: SqliteMetadataBackend::open(&path).unwrap(),
        };
        assert!(reopened.save(&metadata(), TOKEN).is_err());
        reopened.metadata.0.lock().unwrap().execute_batch(
            "CREATE TRIGGER fail_finish BEFORE DELETE ON enrollment_revocation BEGIN SELECT RAISE(FAIL, 'fail'); END;"
        ).unwrap();
        assert!(reopened.recover_revocation(&inventory, |_| Ok(())).is_err());
        let PersistentEnrollmentStorage {
            credentials,
            metadata: db,
        } = reopened;
        drop(db);
        let reopened = PersistentEnrollmentStorage {
            credentials,
            metadata: SqliteMetadataBackend::open(&path).unwrap(),
        };
        assert!(reopened.load().is_err());
        reopened
            .metadata
            .0
            .lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_finish")
            .unwrap();
        assert!(reopened
            .recover_revocation(&inventory, |actual| {
                assert_eq!(actual, binding);
                Ok(())
            })
            .unwrap());
        assert!(reopened.metadata.pending().unwrap().is_none());
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn metadata_failure_leaves_an_orphan_without_destructive_cleanup() {
        let storage = PersistentEnrollmentStorage {
            credentials: FakeCredentials::default(),
            metadata: FailingMetadata,
        };

        assert!(storage.save(&metadata(), TOKEN).is_err());
        assert_eq!(storage.credentials.values.borrow().len(), 1);
    }

    #[test]
    fn retry_after_metadata_failure_reuses_the_orphaned_keys() {
        struct RetryMetadata {
            value: RefCell<Option<EnrollmentMetadata>>,
            fail_next: RefCell<bool>,
        }
        impl MetadataBackend for RetryMetadata {
            fn load(&self) -> Result<Option<EnrollmentMetadata>, EnrollmentStorageError> {
                Ok(self.value.borrow().clone())
            }
            fn save(&self, value: &EnrollmentMetadata) -> Result<(), EnrollmentStorageError> {
                if std::mem::replace(&mut *self.fail_next.borrow_mut(), false) {
                    return Err(EnrollmentStorageError);
                }
                *self.value.borrow_mut() = Some(value.clone());
                Ok(())
            }
        }

        let storage = PersistentEnrollmentStorage {
            credentials: FakeCredentials::default(),
            metadata: RetryMetadata {
                value: RefCell::new(None),
                fail_next: RefCell::new(true),
            },
        };
        assert!(storage.save(&metadata(), TOKEN).is_err());
        let first = storage.credentials.read(&metadata()).unwrap().unwrap();
        let second = storage.save(&metadata(), TOKEN).unwrap();
        assert_eq!(
            first.secrets().signing_public_key(),
            second.secrets().signing_public_key()
        );
        assert_eq!(
            &*first.secrets().inventory_key(),
            &*second.secrets().inventory_key()
        );
    }

    #[test]
    fn metadata_failure_preserves_old_enrollment_and_retry_reuses_replacement_keys() {
        struct FailOnceMetadata {
            value: RefCell<Option<EnrollmentMetadata>>,
            fail_next: RefCell<bool>,
        }
        impl MetadataBackend for FailOnceMetadata {
            fn load(&self) -> Result<Option<EnrollmentMetadata>, EnrollmentStorageError> {
                Ok(self.value.borrow().clone())
            }
            fn save(&self, value: &EnrollmentMetadata) -> Result<(), EnrollmentStorageError> {
                if std::mem::replace(&mut *self.fail_next.borrow_mut(), false) {
                    return Err(EnrollmentStorageError);
                }
                *self.value.borrow_mut() = Some(value.clone());
                Ok(())
            }
        }

        let old_metadata = metadata();
        let mut replacement = old_metadata.clone();
        replacement.server_url = "https://other.example.test/".to_owned();
        let credentials = FakeCredentials::default();
        credentials.write(&old_metadata, TOKEN, true).unwrap();
        let storage = PersistentEnrollmentStorage {
            credentials,
            metadata: FailOnceMetadata {
                value: RefCell::new(Some(old_metadata.clone())),
                fail_next: RefCell::new(true),
            },
        };

        assert!(storage.save(&replacement, TOKEN).is_err());
        assert_eq!(storage.metadata.load().unwrap(), Some(old_metadata));
        assert!(storage.load().unwrap().is_some());

        let orphan = storage.credentials.read(&replacement).unwrap().unwrap();
        let retried = storage.save(&replacement, TOKEN).unwrap();
        assert_eq!(
            orphan.secrets().signing_public_key(),
            retried.secrets().signing_public_key()
        );
        assert_eq!(
            &*orphan.secrets().inventory_key(),
            &*retried.secrets().inventory_key()
        );
        assert_eq!(storage.metadata.load().unwrap(), Some(replacement));
    }

    #[test]
    fn metadata_without_a_credential_is_inconsistent_storage() {
        let storage = PersistentEnrollmentStorage {
            credentials: FakeCredentials::default(),
            metadata: MemoryMetadata {
                value: RefCell::new(Some(metadata())),
                save_error: false,
            },
        };

        assert!(matches!(storage.load(), Err(EnrollmentStorageError)));
    }

    #[test]
    fn credential_write_failure_leaves_metadata_empty() {
        let storage = PersistentEnrollmentStorage {
            credentials: FakeCredentials {
                write_error: true,
                ..FakeCredentials::default()
            },
            metadata: MemoryMetadata::default(),
        };

        assert!(storage.save(&metadata(), TOKEN).is_err());
        assert!(storage.metadata.load().unwrap().is_none());
    }

    #[test]
    fn successful_save_restores_the_durable_pair() {
        let storage = PersistentEnrollmentStorage {
            credentials: FakeCredentials::default(),
            metadata: MemoryMetadata::default(),
        };

        let saved = storage.save(&metadata(), TOKEN).unwrap();
        let saved_public = saved.secrets().signing_public_key();
        let saved_inventory_key = saved.secrets().inventory_key();
        let restored = storage.load().unwrap().unwrap();
        assert_eq!(
            restored.credential.secrets().signing_public_key(),
            saved_public
        );
        assert_eq!(
            &*restored.credential.secrets().inventory_key(),
            &*saved_inventory_key
        );
    }

    #[test]
    fn new_token_binding_generates_new_keys() {
        use sha2::Digest;
        let storage = PersistentEnrollmentStorage {
            credentials: FakeCredentials::default(),
            metadata: MemoryMetadata::default(),
        };
        let original = storage.save(&metadata(), TOKEN).unwrap();
        let new_token = "fedcba9876543210zyxwvutsrqponmlk";
        let new_metadata = EnrollmentMetadata {
            credential_id: format!("{:x}", sha2::Sha256::digest(new_token.as_bytes())),
            ..metadata()
        };
        let replacement = storage.save(&new_metadata, new_token).unwrap();
        assert_ne!(
            original.secrets().signing_public_key(),
            replacement.secrets().signing_public_key()
        );
        assert_ne!(
            &*original.secrets().inventory_key(),
            &*replacement.secrets().inventory_key()
        );
    }

    #[test]
    fn existing_metadata_with_missing_keyring_item_fails_closed() {
        let storage = PersistentEnrollmentStorage {
            credentials: FakeCredentials::default(),
            metadata: MemoryMetadata {
                value: RefCell::new(Some(metadata())),
                ..MemoryMetadata::default()
            },
        };
        assert!(storage.save(&metadata(), TOKEN).is_err());
        assert!(storage.credentials.values.borrow().is_empty());
    }

    #[test]
    fn envelope_rejects_old_truncated_trailing_and_rebound_data() {
        let metadata = metadata();
        let secrets = timelimit_keyexchange::EnrollmentSecrets::generate();
        let envelope = encode_envelope(&metadata, TOKEN, &secrets).unwrap();
        assert!(decode_envelope(&metadata, &envelope).is_ok());
        for malformed in [&envelope[..envelope.len() - 1], &envelope[..]] {
            if malformed.len() == ENVELOPE_LEN {
                let mut trailing = malformed.to_vec();
                trailing.push(0);
                assert!(decode_envelope(&metadata, &trailing).is_err());
            } else {
                assert!(decode_envelope(&metadata, malformed).is_err());
            }
        }
        assert!(decode_envelope(&metadata, b"old-token-only").is_err());
        let mut rebound = metadata.clone();
        rebound.server_url.push_str("other");
        assert!(decode_envelope(&rebound, &envelope).is_err());
    }
}
