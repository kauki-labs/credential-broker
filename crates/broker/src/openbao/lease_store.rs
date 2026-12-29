//! OpenBao KV v2 LeaseStore implementation.
use std::sync::Arc;

use sha2::{Digest, Sha256};

use super::client::OpenBaoClient;
use crate::{
    audit::current_timestamp,
    source::{BoxFuture, LeaseRecord, LeaseStore, StoreError},
};

/// OpenBao KV v2 backed implementation of `LeaseStore`.
///
/// Stores active and historical leases under `leases/<lease_id>`
/// and locked runner states under `lockouts/<sha256(spiffe_id || 0x00 || profile)>`
/// (`lockouts/<sha256(spiffe_id)>` for the empty profile); see [`crate::source::lockout_subject`].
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
            if let Some(mut record) = self.get(lease_id).await? {
                record.revoked = true;
                self.put(record).await?;
            }
            Ok(())
        })
    }

    fn mark_runner_locked<'a>(
        &'a self,
        spiffe_id: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let path = Self::lockout_path(spiffe_id);
            // The subject is `spiffe_id || 0x00 || profile`; store the parts, not the NUL.
            let (id, profile) = match spiffe_id.split_once('\0') {
                Some((id, profile)) => (id, Some(profile)),
                None => (spiffe_id, None),
            };
            let body = serde_json::json!({
                "locked": true,
                "spiffe_id": id,
                "profile": profile,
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
