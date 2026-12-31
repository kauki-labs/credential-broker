//! OpenBao Ed25519 JWT memory token credential source.
use std::sync::{atomic::AtomicU64, Arc};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::json;

use crate::{
    openbao::client::OpenBaoClient,
    policy::{Denied, PolicyError},
    source::{BoxFuture, CredentialSource, MintedLease, SourceError},
};

fn valid_bank_name(b: &str) -> bool {
    if b.is_empty() || b.len() > 128 || b.contains("..") {
        return false;
    }
    let mut chars = b.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '/' || c == '-')
}

#[derive(Clone)]
pub struct OpenBaoJwtSource {
    name: String,
    transit_mount: String,
    transit_key: String,
    kv_mount: String,
    revocations_prefix: String,
    openbao: Arc<OpenBaoClient>,
    gc_purged_total: Arc<AtomicU64>,
}

impl OpenBaoJwtSource {
    pub fn new(
        transit_mount: impl Into<String>,
        transit_key: impl Into<String>,
        kv_mount: impl Into<String>,
        revocations_prefix: impl Into<String>,
        openbao: Arc<OpenBaoClient>,
    ) -> Self {
        Self {
            name: "openbao-jwt".to_string(),
            transit_mount: transit_mount.into(),
            transit_key: transit_key.into(),
            kv_mount: kv_mount.into(),
            revocations_prefix: revocations_prefix.into(),
            openbao,
            gc_purged_total: Arc::new(AtomicU64::new(0)),
        }
    }

    pub async fn purge_expired_revocations(&self, now: u64) -> Result<usize, SourceError> {
        let prefix = self.revocations_prefix.trim_matches('/');
        let keys = self
            .openbao
            .kv_list_metadata(&self.kv_mount, prefix)
            .await
            .map_err(|e| SourceError::Upstream(format!("failed to list revocations: {}", e)))?;

        let mut purged = 0usize;
        for key in keys {
            let path = format!("{}/{}", prefix, key);
            if let Ok(Some(data)) = self.openbao.kv_read(&self.kv_mount, &path).await {
                if let Some(exp) = data.get("exp").and_then(|v| v.as_u64()) {
                    if now > exp + 60 {
                        if let Ok(()) = self.openbao.kv_delete_metadata(&self.kv_mount, &path).await
                        {
                            purged += 1;
                        }
                    }
                }
            }
        }
        self.gc_purged_total
            .fetch_add(purged as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(purged)
    }
}

impl CredentialSource for OpenBaoJwtSource {
    fn name(&self) -> &str {
        &self.name
    }

    fn validate_scope(&self, scope: &serde_json::Value) -> Result<(), PolicyError> {
        let allowed_banks = scope
            .get("allowed_banks")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                PolicyError::Invalid("openbao-jwt requires 'allowed_banks' array in scope".into())
            })?;

        for allowed in allowed_banks {
            let s = allowed.as_str().ok_or_else(|| {
                PolicyError::Invalid("elements of 'allowed_banks' must be strings".into())
            })?;
            let (pat, mode) = s.split_once(':').ok_or_else(|| {
                PolicyError::Invalid(format!(
                    "allowed bank entry '{}' must be in format <bank_pattern>:<ro|rw>",
                    s
                ))
            })?;
            if mode != "ro" && mode != "rw" {
                return Err(PolicyError::Invalid(format!(
                    "invalid mode '{}' in allowed bank entry '{}', must be 'ro' or 'rw'",
                    mode, s
                )));
            }
            if let Some(prefix) = pat.strip_suffix('*') {
                if prefix.contains("..") {
                    return Err(PolicyError::Invalid(format!(
                        "pattern '{}' cannot contain '..'",
                        pat
                    )));
                }
            } else if !valid_bank_name(pat) {
                return Err(PolicyError::Invalid(format!(
                    "invalid bank pattern '{}'",
                    pat
                )));
            }
        }

        Ok(())
    }

    fn validate_narrowing(
        &self,
        rule_scope: &serde_json::Value,
        req_narrow: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, Denied> {
        let Some(narrow) = req_narrow else {
            return Err(Denied::ScopeWidening);
        };
        let Some(mounts_val) = narrow.get("mounts") else {
            return Err(Denied::ScopeWidening);
        };
        let Some(mounts_arr) = mounts_val.as_array() else {
            return Err(Denied::ScopeWidening);
        };
        if mounts_arr.is_empty() {
            return Err(Denied::ScopeWidening);
        }

        let allowed_banks = rule_scope
            .get("allowed_banks")
            .and_then(|v| v.as_array())
            .ok_or(Denied::ScopeWidening)?;

        for mount in mounts_arr {
            let bank = mount
                .get("bank")
                .and_then(|v| v.as_str())
                .ok_or(Denied::ScopeWidening)?;
            let mode = mount
                .get("mode")
                .and_then(|v| v.as_str())
                .ok_or(Denied::ScopeWidening)?;

            if !valid_bank_name(bank) || (mode != "ro" && mode != "rw") {
                return Err(Denied::ScopeWidening);
            }

            let permitted = allowed_banks.iter().any(|allowed| {
                let Some(allowed_str) = allowed.as_str() else {
                    return false;
                };
                let Some((pat, allowed_mode)) = allowed_str.split_once(':') else {
                    return false;
                };

                let mode_ok = match allowed_mode {
                    "rw" => mode == "ro" || mode == "rw",
                    "ro" => mode == "ro",
                    _ => false,
                };
                if !mode_ok {
                    return false;
                }

                if let Some(prefix) = pat.strip_suffix('*') {
                    bank.starts_with(prefix)
                } else {
                    bank == pat
                }
            });

            if !permitted {
                return Err(Denied::ScopeWidening);
            }
        }

        Ok(json!({ "mounts": mounts_arr }))
    }

    fn mint<'a>(
        &'a self,
        scope: &'a serde_json::Value,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<MintedLease, SourceError>> {
        Box::pin(async move {
            let mounts = scope.get("mounts").cloned().unwrap_or_else(|| json!([]));
            let spiffe_id = scope
                .get("_spiffe_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let jti = scope
                .get("_lease_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let run_id = scope.get("_run_id").and_then(|v| v.as_str());

            let key_version = self
                .openbao
                .transit_get_key_latest_version(&self.transit_mount, &self.transit_key)
                .await
                .map_err(|e| {
                    SourceError::Upstream(format!("failed to get transit key version: {}", e))
                })?;

            let header = json!({
                "alg": "EdDSA",
                "typ": "JWT",
                "kid": format!("v{}", key_version),
            });
            let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).map_err(|e| {
                SourceError::Upstream(format!("failed to serialize header: {}", e))
            })?);

            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let exp = now + ttl_secs;

            let mut claims = serde_json::Map::new();
            claims.insert("iss".into(), json!("openbao:memory-token"));
            claims.insert("aud".into(), json!("memory-sandbox"));
            claims.insert("jti".into(), json!(jti));
            claims.insert("sub".into(), json!(spiffe_id));
            if let Some(r) = run_id {
                claims.insert("run_id".into(), json!(r));
            }
            claims.insert("trust_stamp".into(), json!("untrusted"));
            claims.insert("mounts".into(), mounts);
            claims.insert("iat".into(), json!(now));
            claims.insert("exp".into(), json!(exp));

            let claims_b64 = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&serde_json::Value::Object(claims)).map_err(|e| {
                    SourceError::Upstream(format!("failed to serialize claims: {}", e))
                })?,
            );

            let signing_input = format!("{}.{}", header_b64, claims_b64);
            let raw_sig = self
                .openbao
                .transit_sign_eddsa(
                    &self.transit_mount,
                    &self.transit_key,
                    signing_input.as_bytes(),
                    key_version,
                )
                .await
                .map_err(|e| SourceError::Upstream(format!("failed to sign jwt: {}", e)))?;

            let sig_b64 = URL_SAFE_NO_PAD.encode(&raw_sig);
            let token = format!("{}.{}", signing_input, sig_b64);
            let handle = format!("{}:{}", jti, exp);

            Ok(MintedLease {
                token: Some(zeroize::Zeroizing::new(token)),
                expires_at: Some(exp),
                upstream_handle: Some(handle),
                revocable: true,
            })
        })
    }

    fn revoke<'a>(&'a self, handle: &'a str) -> BoxFuture<'a, Result<(), SourceError>> {
        Box::pin(async move {
            let (jti, exp_str) = handle.split_once(':').unwrap_or((handle, "0"));
            let exp: u64 = exp_str.parse().unwrap_or(0);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            let path = format!("{}/{}", self.revocations_prefix.trim_matches('/'), jti);
            self.openbao
                .kv_write(
                    &self.kv_mount,
                    &path,
                    json!({
                        "revoked_at": now,
                        "exp": exp,
                    }),
                )
                .await
                .map_err(|e| {
                    SourceError::RevokeFailed(format!(
                        "failed to write revocation tombstone: {}",
                        e
                    ))
                })?;

            Ok(())
        })
    }

    fn append_metrics(&self, output: &mut String) {
        use std::fmt::Write;
        let count = self
            .gc_purged_total
            .load(std::sync::atomic::Ordering::Relaxed);
        let _ = writeln!(
            output,
            "# HELP broker_revocation_gc_purged_total Total expired memory revocations purged by GC"
        );
        let _ = writeln!(output, "# TYPE broker_revocation_gc_purged_total counter");
        let _ = writeln!(output, "broker_revocation_gc_purged_total {}", count);
    }
}
