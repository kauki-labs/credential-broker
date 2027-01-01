//! Kaneo API key credential source.
//!
//! Kaneo (better-auth `apiKey` plugin) cannot create a permission-scoped key over HTTP:
//! `permissions` is a server-only property and an API key cannot create keys, only a session can.
//! So the narrowing is the Kaneo role of a dedicated service user, not the key. The source reads
//! that user's email and password from OpenBao KV on demand, signs in (the `set-auth-token`
//! response header carries the bearer session), creates a key, and signs out again. Revoke signs
//! in, deletes the key by id, then lists the user's keys to prove it is gone.
//!
//! The scope carries `project` and `issue` but the source does not enforce them in the Kaneo
//! call: the key cannot name them. The sandy proxy route rule checks them.
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde_json::json;
use zeroize::Zeroizing;

use super::github::sanitize_error;
use crate::{
    openbao::client::OpenBaoClient,
    policy::{Denied, PolicyError},
    source::{BoxFuture, CredentialSource, MintedLease, SourceError},
};

/// Kaneo rejects key expiry below one day, so `expiresIn` is only a backstop. The lease's own
/// `expires_at` stays now+ttl and the broker's revoke is the real bound.
const KANEO_MIN_EXPIRES_IN_SECS: u64 = 86_400;

const SCOPE_KEYS: [&str; 3] = ["project", "issue", "name"];

/// Service-user credentials read from KV; zeroized on drop.
struct ServiceUser {
    email: Zeroizing<String>,
    password: Zeroizing<String>,
}

/// CredentialSource minting short-lived Kaneo API keys for a dedicated service user.
#[derive(Clone)]
pub struct KaneoLeaseSource {
    name: String,
    kv_mount: String,
    kv_path: String,
    api_base: String,
    openbao: Arc<OpenBaoClient>,
    http_client: reqwest::Client,
}

impl KaneoLeaseSource {
    pub fn new(
        kv_mount: impl Into<String>,
        kv_path: impl Into<String>,
        api_base: impl Into<String>,
        openbao: Arc<OpenBaoClient>,
    ) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("reqwest client build");

        Self {
            name: "kaneo".to_string(),
            kv_mount: kv_mount.into(),
            kv_path: kv_path.into(),
            api_base: api_base.into().trim_end_matches('/').to_string(),
            openbao,
            http_client,
        }
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    async fn service_user(&self) -> Result<ServiceUser, SourceError> {
        let data = self
            .openbao
            .kv_read(&self.kv_mount, &self.kv_path)
            .await
            .map_err(|e| {
                SourceError::Upstream(format!("failed to read kaneo service user: {}", e))
            })?
            .ok_or_else(|| {
                SourceError::NotFound(format!("kv path '{}' not found", self.kv_path))
            })?;

        let field = |name: &str| {
            data.get(name)
                .and_then(|v| v.as_str())
                .map(|v| Zeroizing::new(v.to_string()))
                .ok_or_else(|| {
                    SourceError::NotFound(format!(
                        "field '{}' not found in kv at '{}'",
                        name, self.kv_path
                    ))
                })
        };
        Ok(ServiceUser {
            email: field("email")?,
            password: field("password")?,
        })
    }

    /// Signs in and returns the bearer session token from the `set-auth-token` header.
    async fn sign_in(&self, user: &ServiceUser) -> Result<Zeroizing<String>, SourceError> {
        let resp = self
            .http_client
            .post(format!("{}/api/auth/sign-in/email", self.api_base))
            .header("User-Agent", "credential-broker")
            .json(&json!({"email": user.email.as_str(), "password": user.password.as_str()}))
            .send()
            .await
            .map_err(|e| SourceError::Upstream(format!("kaneo sign-in request failed: {}", e)))?;

        let status = resp.status();
        let token = resp
            .headers()
            .get("set-auth-token")
            .and_then(|v| v.to_str().ok())
            .map(|v| Zeroizing::new(v.to_string()));
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(SourceError::Upstream(format!(
                "kaneo sign-in returned status {}: {}",
                status,
                sanitize_error(&text, &[user.password.as_str(), user.email.as_str()])
            )));
        }
        token
            .filter(|t| !t.is_empty())
            .ok_or_else(|| SourceError::Upstream("kaneo sign-in returned no set-auth-token".into()))
    }

    /// Best effort: a failed sign-out only leaves a short-lived session behind.
    async fn sign_out(&self, session: &str) {
        let _ = self
            .http_client
            .post(format!("{}/api/auth/sign-out", self.api_base))
            .header("Authorization", format!("Bearer {}", session))
            .header("User-Agent", "credential-broker")
            .json(&json!({}))
            .send()
            .await;
    }

    async fn create_key(
        &self,
        user: &ServiceUser,
        session: &str,
        name: &str,
        ttl_secs: u64,
    ) -> Result<(String, String), SourceError> {
        let resp = self
            .http_client
            .post(format!("{}/api/auth/api-key/create", self.api_base))
            .header("Authorization", format!("Bearer {}", session))
            .header("User-Agent", "credential-broker")
            .json(&json!({
                "name": name,
                "expiresIn": ttl_secs.max(KANEO_MIN_EXPIRES_IN_SECS),
            }))
            .send()
            .await
            .map_err(|e| {
                SourceError::Upstream(format!("kaneo create key request failed: {}", e))
            })?;

        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(SourceError::Upstream(format!(
                "kaneo create key returned status {}: {}",
                status,
                sanitize_error(&text, &[user.password.as_str(), session])
            )));
        }
        let body: serde_json::Value = resp.json().await.map_err(|e| {
            SourceError::Upstream(format!("failed to parse kaneo create response: {}", e))
        })?;
        let field = |k: &str| {
            body.get(k)
                .and_then(|v| v.as_str())
                .filter(|v| !v.is_empty())
                .map(str::to_string)
        };
        match (field("id"), field("key")) {
            (Some(id), Some(key)) => Ok((id, key)),
            (id, _) => {
                // A key exists upstream that nobody holds: delete it before failing.
                if let Some(id) = id {
                    let _ = self.delete_key(session, &id).await;
                }
                Err(SourceError::Upstream(
                    "missing 'id' or 'key' in kaneo response".into(),
                ))
            }
        }
    }

    async fn delete_key(
        &self,
        session: &str,
        key_id: &str,
    ) -> Result<reqwest::Response, reqwest::Error> {
        self.http_client
            .post(format!("{}/api/auth/api-key/delete", self.api_base))
            .header("Authorization", format!("Bearer {}", session))
            .header("User-Agent", "credential-broker")
            .json(&json!({"keyId": key_id}))
            .send()
            .await
    }

    async fn delete_and_probe(
        &self,
        user: &ServiceUser,
        session: &str,
        key_id: &str,
    ) -> Result<(), SourceError> {
        let secrets = [user.password.as_str(), session, key_id];
        let resp = self.delete_key(session, key_id).await.map_err(|e| {
            SourceError::RevokeFailed(format!("kaneo delete request failed: {}", e))
        })?;
        let status = resp.status();
        if !status.is_success() && status != reqwest::StatusCode::NOT_FOUND {
            let text = resp.text().await.unwrap_or_default();
            return Err(SourceError::RevokeFailed(format!(
                "kaneo delete returned status {}: {}",
                status,
                sanitize_error(&text, &secrets)
            )));
        }

        // The key string is gone by now, so the probe is an authenticated list of the user's keys.
        let resp = self
            .http_client
            .get(format!("{}/api/auth/api-key/list", self.api_base))
            .header("Authorization", format!("Bearer {}", session))
            .header("User-Agent", "credential-broker")
            .send()
            .await
            .map_err(|e| SourceError::Upstream(format!("kaneo probe request failed: {}", e)))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(SourceError::Upstream(format!(
                "kaneo probe unexpected status {}: {}",
                status,
                sanitize_error(&text, &secrets)
            )));
        }
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| SourceError::Upstream(format!("failed to parse kaneo key list: {}", e)))?;
        if listed_key_ids(&body)?.iter().any(|id| id == key_id) {
            return Err(SourceError::Upstream(
                "revoke probe failed: key still present".into(),
            ));
        }
        Ok(())
    }
}

/// Key ids from `api-key/list`, which better-auth returns as an array or wrapped in an object.
/// Fails closed when an item has no string `id` or `total` says the page is partial, so the
/// probe never reports a key gone that it could not see.
fn listed_key_ids(body: &serde_json::Value) -> Result<Vec<String>, SourceError> {
    let list = body.as_array().or_else(|| {
        ["apiKeys", "keys", "data"]
            .iter()
            .find_map(|k| body.get(k).and_then(|v| v.as_array()))
    });
    let list =
        list.ok_or_else(|| SourceError::Upstream("unrecognized kaneo key list response".into()))?;
    if body
        .get("total")
        .and_then(|t| t.as_u64())
        .is_some_and(|t| t > list.len() as u64)
    {
        return Err(SourceError::Upstream(
            "kaneo key list is partial (total exceeds items returned)".into(),
        ));
    }
    list.iter()
        .map(|k| {
            k.get("id")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .ok_or_else(|| SourceError::Upstream("kaneo key list item has no id".into()))
        })
        .collect()
}

fn pin_value(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<String>, PolicyError> {
    match obj.get(key) {
        None => Ok(None),
        Some(serde_json::Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
        Some(_) => Err(PolicyError::Invalid(format!(
            "kaneo '{}' must be a non-empty string",
            key
        ))),
    }
}

impl CredentialSource for KaneoLeaseSource {
    fn name(&self) -> &str {
        &self.name
    }

    fn validate_scope(&self, scope: &serde_json::Value) -> Result<(), PolicyError> {
        let obj = scope
            .as_object()
            .ok_or_else(|| PolicyError::Invalid("kaneo scope must be a JSON object".into()))?;

        for key in obj.keys() {
            if !SCOPE_KEYS.contains(&key.as_str()) {
                return Err(PolicyError::Invalid(format!(
                    "unrecognized key '{}' in kaneo scope (allowed: 'project', 'issue', 'name')",
                    key
                )));
            }
        }
        pin_value(obj, "project")?;
        pin_value(obj, "issue")?;
        if obj
            .get("name")
            .is_some_and(|v| v.as_str().is_none_or(str::is_empty))
        {
            return Err(PolicyError::Invalid(
                "kaneo 'name' must be a non-empty string".into(),
            ));
        }
        Ok(())
    }

    fn validate_narrowing(
        &self,
        rule_scope: &serde_json::Value,
        req_narrow: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, Denied> {
        let Some(narrow) = req_narrow else {
            return Ok(rule_scope.clone());
        };
        let narrow_obj = narrow.as_object().ok_or(Denied::ScopeWidening)?;
        if narrow_obj.keys().any(|k| !SCOPE_KEYS.contains(&k.as_str())) {
            return Err(Denied::ScopeWidening);
        }

        let mut merged = rule_scope.clone();
        let merged_obj = merged.as_object_mut().ok_or(Denied::ScopeWidening)?;
        for key in ["project", "issue"] {
            let Some(req) = narrow_obj.get(key) else {
                continue;
            };
            let req = req
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or(Denied::ScopeWidening)?;
            if merged_obj
                .get(key)
                .is_some_and(|pinned| pinned.as_str() != Some(req))
            {
                return Err(Denied::ScopeWidening);
            }
            merged_obj.insert(key.into(), json!(req));
        }
        if let Some(name) = narrow_obj.get("name") {
            let name = name
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or(Denied::ScopeWidening)?;
            merged_obj.insert("name".into(), json!(name));
        }
        Ok(merged)
    }

    fn mint<'a>(
        &'a self,
        scope: &'a serde_json::Value,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<MintedLease, SourceError>> {
        Box::pin(async move {
            let user = self.service_user().await?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let ttl = if ttl_secs > 0 { ttl_secs } else { 3600 };
            let expires_at = now
                .checked_add(ttl)
                .ok_or_else(|| SourceError::Upstream("ttl too large".into()))?;
            let name = scope
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("credential-broker-lease");

            let session = self.sign_in(&user).await?;
            let created = self.create_key(&user, &session, name, ttl).await;
            self.sign_out(&session).await;
            let (id, key) = created?;

            Ok(MintedLease {
                token: Some(Zeroizing::new(key)),
                expires_at: Some(expires_at),
                upstream_handle: Some(id),
                revocable: true,
            })
        })
    }

    fn revoke<'a>(&'a self, handle: &'a str) -> BoxFuture<'a, Result<(), SourceError>> {
        Box::pin(async move {
            let user = self.service_user().await?;
            let session = self.sign_in(&user).await.map_err(|e| match e {
                SourceError::Upstream(m) => SourceError::RevokeFailed(m),
                other => other,
            })?;
            let result = self.delete_and_probe(&user, &session, handle).await;
            self.sign_out(&session).await;
            result
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> KaneoLeaseSource {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = OpenBaoClient::new("http://127.0.0.1:1", "t");
        KaneoLeaseSource::new(
            "secret",
            "kaneo/service-user",
            "http://x/",
            Arc::new(client),
        )
    }

    #[test]
    fn scope_validation() {
        let s = source();
        assert!(s.validate_scope(&json!({})).is_ok());
        assert!(s
            .validate_scope(&json!({"project": "p", "issue": "i", "name": "n"}))
            .is_ok());
        assert!(s.validate_scope(&json!({"project": ""})).is_err());
        assert!(s.validate_scope(&json!({"issue": 1})).is_err());
        assert!(s.validate_scope(&json!({"name": 1})).is_err());
        assert!(s.validate_scope(&json!({"name": ""})).is_err());
        assert!(s.validate_scope(&json!({"other": "x"})).is_err());
        assert!(s.validate_scope(&json!("str")).is_err());
    }

    #[test]
    fn narrowing_keeps_or_tightens() {
        let s = source();
        let rule = json!({"project": "p"});
        assert_eq!(s.validate_narrowing(&rule, None).unwrap(), rule);
        assert_eq!(
            s.validate_narrowing(&rule, Some(&json!({"issue": "i", "name": "n"})))
                .unwrap(),
            json!({"project": "p", "issue": "i", "name": "n"})
        );
        assert_eq!(
            s.validate_narrowing(&rule, Some(&json!({"project": "p"})))
                .unwrap(),
            rule
        );
        for bad in [
            json!({"project": "q"}),
            json!({"issue": ""}),
            json!({"issue": 3}),
            json!({"name": 3}),
            json!({"name": ""}),
            json!({"extra": 1}),
            json!("str"),
        ] {
            assert!(
                matches!(
                    s.validate_narrowing(&rule, Some(&bad)),
                    Err(Denied::ScopeWidening)
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn key_list_shapes() {
        let ids = |v| listed_key_ids(&v).unwrap();
        assert_eq!(ids(json!([{"id": "a"}, {"id": "b"}])), vec!["a", "b"]);
        assert_eq!(
            ids(json!({"apiKeys": [{"id": "a"}], "total": 1})),
            vec!["a"]
        );
        assert!(listed_key_ids(&json!({"oops": 1})).is_err());
        assert!(listed_key_ids(&json!([{"id": "a"}, {"keyId": "b"}])).is_err());
        assert!(listed_key_ids(&json!({"apiKeys": [{"id": "a"}], "total": 2})).is_err());
        assert!(listed_key_ids(&json!({"apiKeys": [{"id": "a"}], "total": 1})).is_ok());
    }
}
