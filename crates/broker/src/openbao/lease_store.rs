//! OpenBao KV v2 LeaseStore implementation.
use std::sync::Arc;

use sha2::{Digest, Sha256};

use super::client::{OpenBaoClient, OpenBaoClientError};
use crate::{
    audit::current_timestamp,
    source::{unix_now, BoxFuture, LeaseRecord, LeaseStore, StoreError, SupersedeClaim},
};

/// Read-modify-write attempts before a contended lease is reported as a store error.
const CAS_ATTEMPTS: usize = 8;

/// OpenBao KV v2 backed implementation of `LeaseStore`.
///
/// Stores active and historical leases under `leases/<lease_id>`
/// and locked runner states under `lockouts/<sha256(spiffe_id)>`.
#[derive(Clone)]
pub struct OpenBaoKvLeaseStore {
    client: Arc<OpenBaoClient>,
    mount: String,
}

impl OpenBaoKvLeaseStore {
    pub fn new(client: Arc<OpenBaoClient>, mount: impl Into<String>) -> Self {
        Self {
            client,
            mount: mount.into(),
        }
    }

    fn lockout_path(spiffe_id: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(spiffe_id.as_bytes());
        let hash = hasher.finalize();
        let hex: String = hash.iter().map(|b| format!("{:02x}", b)).collect();
        format!("lockouts/{}", hex)
    }

    fn lease_path(lease_id: &str) -> String {
        format!("leases/{}", lease_id)
    }

    /// Reads the lease, lets `edit` change it, and writes it back with KV v2 check-and-set,
    /// so replicas never overwrite each other. `edit` returns `Some(out)` to write or `None`
    /// to stop without writing; a lost race re-reads and re-runs `edit`.
    async fn cas_update<T>(
        &self,
        lease_id: &str,
        mut edit: impl FnMut(Option<&mut LeaseRecord>) -> Option<T>,
    ) -> Result<Option<T>, StoreError> {
        let path = Self::lease_path(lease_id);
        for _ in 0..CAS_ATTEMPTS {
            let read = self
                .client
                .kv_read_versioned(&self.mount, &path)
                .await
                .map_err(|e| StoreError::Storage(e.to_string()))?;
            let Some((val, version)) = read else {
                return Ok(edit(None));
            };
            let mut record: LeaseRecord = serde_json::from_value(val)
                .map_err(|e| StoreError::Storage(format!("deserialization error: {}", e)))?;
            let Some(out) = edit(Some(&mut record)) else {
                return Ok(None);
            };
            let val = serde_json::to_value(&record)
                .map_err(|e| StoreError::Storage(format!("serialization error: {}", e)))?;
            match self
                .client
                .kv_write_cas(&self.mount, &path, val, Some(version))
                .await
            {
                Ok(()) => return Ok(Some(out)),
                Err(OpenBaoClientError::CasConflict) => continue,
                Err(e) => return Err(StoreError::Storage(e.to_string())),
            }
        }
        Err(StoreError::Storage(format!(
            "lease {lease_id} still contended after {CAS_ATTEMPTS} check-and-set attempts"
        )))
    }
}

impl LeaseStore for OpenBaoKvLeaseStore {
    fn put<'a>(&'a self, lease: LeaseRecord) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let path = Self::lease_path(&lease.lease_id);
            let val = serde_json::to_value(&lease)
                .map_err(|e| StoreError::Storage(format!("serialization error: {}", e)))?;
            self.client
                .kv_write(&self.mount, &path, val)
                .await
                .map_err(|e| StoreError::Storage(e.to_string()))
        })
    }

    fn get<'a>(
        &'a self,
        lease_id: &'a str,
    ) -> BoxFuture<'a, Result<Option<LeaseRecord>, StoreError>> {
        Box::pin(async move {
            let path = Self::lease_path(lease_id);
            let opt_val = self
                .client
                .kv_read(&self.mount, &path)
                .await
                .map_err(|e| StoreError::Storage(e.to_string()))?;

            match opt_val {
                Some(val) => {
                    let record: LeaseRecord = serde_json::from_value(val).map_err(|e| {
                        StoreError::Storage(format!("deserialization error: {}", e))
                    })?;
                    Ok(Some(record))
                }
                None => Ok(None),
            }
        })
    }

    fn mark_revoked<'a>(&'a self, lease_id: &'a str) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            self.cas_update(lease_id, |record| {
                let record = record?;
                record.revoked = true;
                record.release_supersede_claim();
                Some(())
            })
            .await?;
            Ok(())
        })
    }

    fn claim_supersede<'a>(
        &'a self,
        lease_id: &'a str,
    ) -> BoxFuture<'a, Result<SupersedeClaim, StoreError>> {
        Box::pin(async move {
            enum Outcome {
                Claimed(Box<LeaseRecord>),
                Stamped,
            }
            let mut contended = false;
            let claimed = self
                .cas_update(lease_id, |record| {
                    contended = false;
                    let record = record?;
                    let now = unix_now();
                    if record.revoked {
                        return None;
                    }
                    if record.supersede_claim_unstamped() {
                        // Maybe an older pod's live claim: stamp it and hold it for one TTL.
                        record.superseding_since = Some(now);
                        return Some(Outcome::Stamped);
                    }
                    contended = record.supersede_claim_held(now);
                    if contended {
                        return None;
                    }
                    record.take_supersede_claim(now);
                    Some(Outcome::Claimed(Box::new(record.clone())))
                })
                .await?;
            Ok(match claimed {
                Some(Outcome::Claimed(record)) => SupersedeClaim::Claimed(*record),
                Some(Outcome::Stamped) => SupersedeClaim::Contended,
                None if contended => SupersedeClaim::Contended,
                None => SupersedeClaim::Gone,
            })
        })
    }

    fn abort_supersede<'a>(
        &'a self,
        lease_id: &'a str,
        claim: u64,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            self.cas_update(lease_id, |record| {
                let record = record?;
                if record.revoked || !record.release_supersede_claim_if(claim) {
                    return None;
                }
                Some(())
            })
            .await?;
            Ok(())
        })
    }

    fn mark_runner_locked<'a>(
        &'a self,
        spiffe_id: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let path = Self::lockout_path(spiffe_id);
            let body = serde_json::json!({
                "locked": true,
                "spiffe_id": spiffe_id,
                "locked_at": current_timestamp(),
            });
            self.client
                .kv_write(&self.mount, &path, body)
                .await
                .map_err(|e| StoreError::Storage(e.to_string()))
        })
    }

    fn is_runner_locked<'a>(
        &'a self,
        spiffe_id: &'a str,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            let path = Self::lockout_path(spiffe_id);
            let opt_val = self
                .client
                .kv_read(&self.mount, &path)
                .await
                .map_err(|e| StoreError::Storage(e.to_string()))?;
            Ok(opt_val.is_some())
        })
    }
}
