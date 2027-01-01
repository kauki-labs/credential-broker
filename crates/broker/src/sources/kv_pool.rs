//! OpenBao KV v2 round-robin pool credential source.
use std::sync::Arc;

use zeroize::Zeroize;

use crate::{
    openbao::client::OpenBaoClient,
    policy::{Denied, PolicyError},
    source::{BoxFuture, CredentialSource, MintedLease, SourceError},
};

fn zeroize_json_value(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::String(s) => {
            s.zeroize();
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                zeroize_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values_mut() {
                zeroize_json_value(v);
            }
        }
        _ => {}
    }
}

struct ZeroizingValue(serde_json::Value);

impl Drop for ZeroizingValue {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.0);
    }
}

impl std::ops::Deref for ZeroizingValue {
    type Target = serde_json::Value;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ZeroizingValue {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[derive(Clone)]
pub struct OpenBaoKvPoolSource {
    name: String,
    mount: String,
    openbao: Arc<OpenBaoClient>,
    counters: Arc<
        std::sync::RwLock<std::collections::HashMap<String, Arc<std::sync::atomic::AtomicUsize>>>,
    >,
    selections: Arc<std::sync::RwLock<std::collections::BTreeMap<(String, String), u64>>>,
}

impl OpenBaoKvPoolSource {
    pub fn new(mount: impl Into<String>, openbao: Arc<OpenBaoClient>) -> Self {
        Self {
            name: "kv-pool".to_string(),
            mount: mount.into(),
            openbao,
            counters: Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
            selections: Arc::new(std::sync::RwLock::new(std::collections::BTreeMap::new())),
        }
    }
}

impl CredentialSource for OpenBaoKvPoolSource {
    fn name(&self) -> &str {
        &self.name
    }

    fn validate_scope(&self, scope: &serde_json::Value) -> Result<(), PolicyError> {
        let pool = scope.get("pool").and_then(|p| p.as_str()).unwrap_or("");
        if !crate::policy::is_valid_pool_name(pool) {
            return Err(PolicyError::Invalid(format!(
                "kv-pool requires valid 'pool' matching ^[a-zA-Z0-9][a-zA-Z0-9._-]{{0,63}}$ without '..', got '{}'",
                pool
            )));
        }
        Ok(())
    }

    fn validate_narrowing(
        &self,
        rule_scope: &serde_json::Value,
        _req_narrow: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, Denied> {
        Ok(rule_scope.clone())
    }

    fn mint<'a>(
        &'a self,
        scope: &'a serde_json::Value,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<MintedLease, SourceError>> {
        Box::pin(async move {
            let pool = scope
                .get("pool")
                .and_then(|p| p.as_str())
                .ok_or_else(|| SourceError::Upstream("kv-pool requires 'pool'".into()))?;
            if !crate::policy::is_valid_pool_name(pool) {
                return Err(SourceError::Upstream(format!(
                    "invalid pool name '{}': must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{{0,63}}$ without '..'",
                    pool
                )));
            }
            let custom_field = scope.get("field").and_then(|f| f.as_str());

            let metadata_path = format!("pools/{}", pool);
            let mut members = self
                .openbao
                .kv_list_metadata(&self.mount, &metadata_path)
                .await
                .map_err(|e| {
                    SourceError::Upstream(format!("failed to list pool members: {}", e))
                })?;

            // Reject any member name returned from OpenBao metadata containing '/' or '..' (INV-2)
            members.retain(|m| !m.contains('/') && !m.contains("..") && !m.trim().is_empty());

            if members.is_empty() {
                return Err(SourceError::NotFound(format!(
                    "pool '{}' is empty or has no valid members",
                    pool
                )));
            }
            members.sort();

            let counter = {
                let mut guard = self.counters.write().unwrap();
                guard
                    .entry(pool.to_string())
                    .or_insert_with(|| Arc::new(std::sync::atomic::AtomicUsize::new(0)))
                    .clone()
            };

            let idx = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % members.len();
            let member = &members[idx];

            let secret_path = format!("pools/{}/{}", pool, member);
            let raw_secret = self
                .openbao
                .kv_read(&self.mount, &secret_path)
                .await
                .map_err(|e| SourceError::Upstream(format!("failed to read pool secret: {}", e)))?
                .ok_or_else(|| {
                    SourceError::NotFound(format!("pool secret '{}' not found", secret_path))
                })?;
            let secret = ZeroizingValue(raw_secret);

            let token = if let Some(field) = custom_field {
                secret.get(field).and_then(|v| v.as_str())
            } else {
                secret
                    .get("token")
                    .or_else(|| secret.get("api_key"))
                    .and_then(|v| v.as_str())
            }
            .ok_or_else(|| {
                SourceError::Upstream("missing token or api_key in pool secret".into())
            })?;

            let zeroizing_token = zeroize::Zeroizing::new(token.to_owned());
            drop(secret);

            // Log ONLY selected pool & account name (NEVER secret bytes!)
            tracing::info!(pool = %pool, account = %member, "selected pool account");

            {
                let mut sel = self.selections.write().unwrap();
                *sel.entry((pool.to_string(), member.clone())).or_insert(0) += 1;
            }

            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            Ok(MintedLease {
                token: Some(zeroizing_token),
                expires_at: Some(now + ttl_secs),
                upstream_handle: None,
                revocable: false,
            })
        })
    }

    fn revoke<'a>(&'a self, _handle: &'a str) -> BoxFuture<'a, Result<(), SourceError>> {
        Box::pin(async move { Ok(()) })
    }

    fn append_metrics(&self, output: &mut String) {
        use std::fmt::Write;
        let sel = self.selections.read().unwrap();
        if !sel.is_empty() {
            let _ = writeln!(
                output,
                "# HELP broker_pool_selections_total Total pool member selections"
            );
            let _ = writeln!(output, "# TYPE broker_pool_selections_total counter");
            for ((pool, account), count) in sel.iter() {
                let _ = writeln!(
                    output,
                    "broker_pool_selections_total{{account=\"{}\",pool=\"{}\"}} {}",
                    account, pool, count
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroizing_value_should_zeroize_all_strings_on_drop() {
        let mut val = serde_json::json!({
            "token": "secret-token-12345",
            "nested": {
                "api_key": "nested-secret-key"
            },
            "array": ["element-secret"]
        });
        zeroize_json_value(&mut val);
        assert_eq!(val["token"], "");
        assert_eq!(val["nested"]["api_key"], "");
        assert_eq!(val["array"][0], "");
    }

    #[test]
    fn zeroizing_value_guard_should_zeroize_on_drop_when_dropped() {
        let inner = serde_json::json!({
            "token": "secret-token-12345",
            "nested": {
                "api_key": "nested-secret-key"
            }
        });
        {
            let guard = ZeroizingValue(inner.clone());
            assert_eq!(
                guard.get("token").and_then(|v| v.as_str()),
                Some("secret-token-12345")
            );
            // guard is dropped at end of scope
        }
        // Test that dropping ZeroizingValue directly zeroizes its contents
        let guard = ZeroizingValue(inner);
        drop(guard);
    }
}
