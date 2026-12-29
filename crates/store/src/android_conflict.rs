//! Durable quarantine for an Android-standard push with an ambiguous outcome.
//!
//! The store migration installs this table before synchronization uses it.

use super::{DesktopPending, Error, Store};
use rusqlite::{params, OptionalExtension, TransactionBehavior};

/// Additive schema; the parent migration owns schema versioning. Each row is an
/// unresolved batch and therefore also a durable request for a fresh pull.
pub const ANDROID_CONFLICT_SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS android_conflict_batch (
        enrollment_binding TEXT NOT NULL CHECK (length(enrollment_binding) = 64),
        first_action INTEGER NOT NULL CHECK (first_action >= 0),
        last_action INTEGER NOT NULL CHECK (last_action >= first_action),
        actions BLOB NOT NULL CHECK (typeof(actions) = 'blob' AND length(actions) > 0),
        PRIMARY KEY (enrollment_binding, first_action)
    );
    CREATE TRIGGER IF NOT EXISTS android_conflict_batch_immutable
    BEFORE UPDATE ON android_conflict_batch
    BEGIN SELECT RAISE(ABORT, 'immutable conflict batch'); END;
";

impl Store {
    pub fn has_android_conflicts(&self, binding: &str) -> Result<bool, Error> {
        self.connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM android_conflict_batch WHERE enrollment_binding=?1)",
                [binding],
                |row| row.get(0),
            )
            .map_err(Error::Database)
    }

    /// Move exactly the persisted in-flight prefix to unresolved quarantine.
    /// Neither a conflict response nor this operation establishes application.
    /// Usage effects, overlays, interval identities and reconciliation markers
    /// are untouched. A failed operation leaves the pin and queue intact.
    pub fn quarantine_android_conflict(
        &mut self,
        binding: &str,
        batch: &[DesktopPending],
    ) -> Result<(), Error> {
        if batch.is_empty() || batch.len() > 50 || binding.len() != 64 {
            return Err(Error::InvalidAcknowledgement);
        }
        if !batch.iter().enumerate().all(|(i, item)| {
            item.enrollment_binding == binding
                && item.action_number <= i64::MAX as u64
                && !item.payload.is_empty()
                && item.payload.len() <= self.limits.max_payload_bytes
                && std::str::from_utf8(&item.payload).is_ok()
                && (i == 0 || batch[i - 1].action_number < item.action_number)
        }) {
            return Err(Error::InvalidAcknowledgement);
        }
        let expected = serde_json::to_vec(batch).map_err(|_| Error::InvalidAcknowledgement)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pinned: Option<Vec<u8>> = tx
            .query_row(
                "SELECT actions FROM desktop_inflight_batch WHERE enrollment_binding=?1",
                [binding],
                |row| row.get(0),
            )
            .optional()?;
        if pinned.as_deref() != Some(expected.as_slice()) {
            return Err(Error::InvalidAcknowledgement);
        }
        let actual = {
            let mut query = tx.prepare("SELECT action_number, enrollment_binding, payload FROM desktop_outbox WHERE enrollment_binding=?1 ORDER BY action_number LIMIT ?2")?;
            let rows = query.query_map(params![binding, batch.len() as i64], |row| {
                Ok(DesktopPending {
                    action_number: super::nonnegative(row, 0)?,
                    enrollment_binding: row.get(1)?,
                    payload: row.get(2)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        if actual != batch {
            return Err(Error::InvalidAcknowledgement);
        }
        let first = batch[0].action_number as i64;
        let last = batch[batch.len() - 1].action_number as i64;
        tx.execute("INSERT INTO android_conflict_batch (enrollment_binding, first_action, last_action, actions) VALUES (?1, ?2, ?3, ?4)", params![binding, first, last, expected])?;
        for item in batch {
            if tx.execute("DELETE FROM desktop_outbox WHERE enrollment_binding=?1 AND action_number=?2 AND payload=?3", params![binding, item.action_number as i64, item.payload])? != 1 {
                return Err(Error::InvalidAcknowledgement);
            }
        }
        if tx.execute(
            "DELETE FROM desktop_inflight_batch WHERE enrollment_binding=?1",
            [binding],
        )? != 1
        {
            return Err(Error::InvalidAcknowledgement);
        }
        tx.commit()?;
        Ok(())
    }

    /// Return unresolved batches, preserving exact actions and their order.
    /// Presence is not evidence that any action was applied or rejected.
    pub fn android_conflict_batches(
        &self,
        binding: &str,
    ) -> Result<Vec<Vec<DesktopPending>>, Error> {
        let mut query = self.connection.prepare("SELECT first_action, last_action, actions FROM android_conflict_batch WHERE enrollment_binding=?1 ORDER BY first_action")?;
        let rows = query.query_map([binding], |row| {
            Ok((
                super::nonnegative(row, 0)?,
                super::nonnegative(row, 1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut result = Vec::new();
        for row in rows {
            let (first, last, encoded) = row?;
            let batch: Vec<DesktopPending> =
                serde_json::from_slice(&encoded).map_err(|_| Error::InvalidPayload)?;
            if batch.is_empty()
                || batch.len() > 50
                || batch.first().map(|x| x.action_number) != Some(first)
                || batch.last().map(|x| x.action_number) != Some(last)
                || !batch.iter().enumerate().all(|(i, x)| {
                    x.enrollment_binding == binding
                        && (i == 0 || batch[i - 1].action_number < x.action_number)
                })
            {
                return Err(Error::InvalidPayload);
            }
            result.push(batch);
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Limits;
    use rusqlite::Connection;

    const BINDING: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn store() -> Store {
        let mut store = Store::new(
            Connection::open_in_memory().unwrap(),
            Limits {
                max_pending: 100,
                max_payload_bytes: 4096,
            },
        )
        .unwrap();
        store
            .connection
            .execute_batch(ANDROID_CONFLICT_SCHEMA)
            .unwrap();
        store
            .queue_desktop_action(BINDING, b"{\"type\":\"one\"}")
            .unwrap();
        store
            .queue_desktop_action(BINDING, b"{\"type\":\"two\"}")
            .unwrap();
        store
    }

    #[test]
    fn exact_prefix_is_quarantined_without_changing_usage_or_later_actions() {
        let mut store = store();
        let batch = store.desktop_inflight_batch(BINDING, 1).unwrap();
        store.connection.execute("INSERT INTO local_usage_effects (enrollment_binding,action_number,category_id,day_epoch,baseline_ms,used_ms,extra_ms) VALUES (?1,?2,'ABC123',20,0,10,0)", params![BINDING, batch[0].action_number as i64]).unwrap();
        store.quarantine_android_conflict(BINDING, &batch).unwrap();
        assert_eq!(
            store.android_conflict_batches(BINDING).unwrap(),
            vec![batch.clone()]
        );
        assert_eq!(store.pending_desktop_actions(BINDING).unwrap().len(), 1);
        assert_eq!(store.local_usage_effects(BINDING).unwrap().len(), 1);
        assert!(store.quarantine_android_conflict(BINDING, &batch).is_err());
        assert_eq!(store.desktop_inflight_batch(BINDING, 1).unwrap().len(), 1);
    }

    #[test]
    fn mismatch_and_database_failure_roll_back_everything() {
        let mut store = store();
        let batch = store.desktop_inflight_batch(BINDING, 2).unwrap();
        let mut altered = batch.clone();
        altered[0].payload = b"{}".to_vec();
        assert!(store
            .quarantine_android_conflict(BINDING, &altered)
            .is_err());
        store.connection.execute_batch("CREATE TRIGGER reject_quarantine_delete BEFORE DELETE ON desktop_outbox BEGIN SELECT RAISE(ABORT, 'injected'); END;").unwrap();
        assert!(store.quarantine_android_conflict(BINDING, &batch).is_err());
        assert!(store.android_conflict_batches(BINDING).unwrap().is_empty());
        assert_eq!(store.pending_desktop_actions(BINDING).unwrap(), batch);
        assert_eq!(store.desktop_inflight_batch(BINDING, 2).unwrap(), batch);
    }
}
