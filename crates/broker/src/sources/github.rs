//! OpenBao Transit GitHub App credential source.
//!
//! Issues short-lived installation access tokens signed via OpenBao Transit RS256,
//! constrained to the `external` GitHub App permissions ceiling:
//! - metadata: read
//! - contents: read | write
//! - pull_requests: read | write
//! - issues: read | write
use std::{
    collections::HashSet,
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::json;

use crate::{
    openbao::client::OpenBaoClient,
    policy::{Denied, PolicyError},
    source::{BoxFuture, CredentialSource, MintedLease, SourceError},
};

pub fn sanitize_error(message: &str, secrets: &[&str]) -> String {
    let mut sanitized = message.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            sanitized = sanitized.replace(secret, "[REDACTED]");
        }
    }
    sanitized
}

fn parse_repos(val: &serde_json::Value) -> Option<Vec<String>> {
    let arr = val.get("repos").or_else(|| val.get("repositories"))?;
    let list = arr.as_array()?;
    let mut repos = Vec::new();
    for item in list {
        let s = item.as_str()?;
        repos.push(s.to_string());
    }
    Some(repos)
}

fn is_valid_repo_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && name != "."
        && name != ".."
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
}

/// Bounded exponential backoff schedule for the GitHub post-revoke verification probe.
///
/// GitHub's `DELETE /installation/token` revocation can take a few seconds to propagate across
/// edge API nodes. Retrying only on `2xx` avoids false runner lockouts while still failing closed
/// if the token remains active past the attempt budget or the overall wall-time deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevokeProbeBackoff {
    /// Total probe attempts (the first attempt runs immediately without sleeping).
    pub max_attempts: NonZeroUsize,
    /// Delay before the second attempt; each subsequent retry doubles via `saturating_mul(2)`.
    pub initial_delay: Duration,
    /// Overall wall-time deadline covering all probe HTTP requests and backoff sleeps combined.
    pub max_duration: Duration,
}

impl RevokeProbeBackoff {
    /// Default attempt budget: 6 probes across 250 + 500 + 1000 + 2000 + 4000 = 7.75s total sleep.
    ///
    /// Sits inside the 5-10s GitHub edge propagation window (#43) while leaving round-trip
    /// headroom inside the 10s overall probe deadline and the 15s graceful drain budget.
    pub const DEFAULT_MAX_ATTEMPTS: usize = 6;

    /// Default initial retry delay before the second probe attempt, in milliseconds.
    pub const DEFAULT_INITIAL_DELAY_MS: u64 = 250;

    /// Default overall wall-time deadline for the entire probe loop, in milliseconds (10s).
    pub const DEFAULT_MAX_DURATION_MS: u64 = 10_000;

    /// Maximum overall probe deadline allowed by CLI validation (10s).
    ///
    /// Combined with the 5s `DELETE /installation/token` timeout, worst-case `revoke()` stays
    /// within the broker's default 15s graceful shutdown drain budget.
    pub const MAX_ALLOWED_DURATION: Duration = Duration::from_secs(10);

    /// Returns the total sleep duration across all retries if every probe attempt returns 2xx.
    pub fn total_sleep(&self) -> Duration {
        let mut total = Duration::ZERO;
        let mut delay = self.initial_delay;
        for _ in 1..self.max_attempts.get() {
            total = total.saturating_add(delay);
            delay = delay.saturating_mul(2);
        }
        total
    }
}

impl Default for RevokeProbeBackoff {
    fn default() -> Self {
        Self {
            max_attempts: NonZeroUsize::new(Self::DEFAULT_MAX_ATTEMPTS)
                .expect("DEFAULT_MAX_ATTEMPTS is non-zero"),
            initial_delay: Duration::from_millis(Self::DEFAULT_INITIAL_DELAY_MS),
            max_duration: Duration::from_millis(Self::DEFAULT_MAX_DURATION_MS),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeOutcome {
    Revoked,
    StillValid { status: u16 },
}

fn attempt_noun(attempts: usize) -> &'static str {
    if attempts == 1 {
        "attempt"
    } else {
        "attempts"
    }
}

/// Runs the post-revoke verification probe loop bounded by both `max_attempts` and a single
/// overall `max_duration` wall-time deadline across all probe calls and sleeps.
async fn run_revoke_probe<F, Fut>(
    backoff: RevokeProbeBackoff,
    mut probe_once: F,
) -> Result<(), SourceError>
where
    F: FnMut(usize) -> Fut,
    Fut: std::future::Future<Output = Result<ProbeOutcome, SourceError>>,
{
    let max_attempts = backoff.max_attempts.get();
    let deadline = tokio::time::Instant::now() + backoff.max_duration;
    let mut delay = backoff.initial_delay;
    let mut attempts_done: usize = 0;

    for attempt in 1..=max_attempts {
        let outcome = match tokio::time::timeout_at(deadline, probe_once(attempt)).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                return Err(SourceError::Upstream(format!(
                    "revoke probe timed out after {} {} ({:?} deadline)",
                    attempt,
                    attempt_noun(attempt),
                    backoff.max_duration
                )));
            }
        };
        attempts_done = attempt;

        match outcome {
            ProbeOutcome::Revoked => {
                if attempt > 1 {
                    tracing::info!(
                        attempts = attempt,
                        "github revoke probe confirmed 401 after propagation retry"
                    );
                }
                return Ok(());
            }
            ProbeOutcome::StillValid { status } => {
                if attempt < max_attempts {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() || delay >= remaining {
                        return Err(SourceError::Upstream(format!(
                            "revoke probe failed after {} {}: token still valid ({:?} deadline exceeded)",
                            attempts_done,
                            attempt_noun(attempts_done),
                            backoff.max_duration
                        )));
                    }
                    tracing::debug!(
                        attempt,
                        max_attempts,
                        status,
                        delay_ms = delay.as_millis() as u64,
                        "github revoke probe returned 2xx; retrying after propagation delay"
                    );
                    tokio::time::sleep(delay).await;
                    delay = delay.saturating_mul(2);
                }
            }
        }
    }

    Err(SourceError::Upstream(format!(
        "revoke probe failed after {} {}: token still valid",
        attempts_done,
        attempt_noun(attempts_done)
    )))
}

/// CredentialSource backing GitHub installation access tokens using an RSA key in OpenBao Transit.
#[derive(Clone)]
pub struct OpenBaoTransitGithub {
    name: String,
    app_id: String,
    installation_id: String,
    transit_mount: String,
    transit_key: String,
    api_base: String,
    openbao: Arc<OpenBaoClient>,
    http_client: reqwest::Client,
    revoke_probe_backoff: RevokeProbeBackoff,
}

impl OpenBaoTransitGithub {
    pub fn new(
        app_id: impl Into<String>,
        installation_id: impl Into<String>,
        transit_mount: impl Into<String>,
        transit_key: impl Into<String>,
        api_base: impl Into<String>,
        openbao: Arc<OpenBaoClient>,
    ) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .expect("reqwest client build");

        Self {
            name: "github".to_string(),
            app_id: app_id.into(),
            installation_id: installation_id.into(),
            transit_mount: transit_mount.into(),
            transit_key: transit_key.into(),
            api_base: api_base.into().trim_end_matches('/').to_string(),
            openbao,
            http_client,
            revoke_probe_backoff: RevokeProbeBackoff::default(),
        }
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Overrides the exponential backoff schedule used for the post-revoke 401 probe.
    pub fn with_revoke_probe_backoff(mut self, backoff: RevokeProbeBackoff) -> Self {
        self.revoke_probe_backoff = backoff;
        self
    }
}

impl CredentialSource for OpenBaoTransitGithub {
    fn name(&self) -> &str {
        &self.name
    }

    fn validate_scope(&self, scope: &serde_json::Value) -> Result<(), PolicyError> {
        let obj = scope
            .as_object()
            .ok_or_else(|| PolicyError::Invalid("github scope must be a JSON object".into()))?;

        // 1. Repositories list: must be non-empty and valid repo names
        let repos = parse_repos(scope).ok_or_else(|| {
            PolicyError::Invalid("github scope must specify a 'repos' array".into())
        })?;

        if repos.is_empty() {
            return Err(PolicyError::Invalid(
                "github scope 'repos' array must not be empty".into(),
            ));
        }

        for repo in &repos {
            if !is_valid_repo_name(repo) {
                return Err(PolicyError::Invalid(format!(
                    "invalid repository name '{}' in github scope",
                    repo
                )));
            }
        }

        // 2. Ceilings check: permissions must stay within external App ceiling:
        // metadata: read, contents: read|write, pull_requests: read|write, issues: read|write
        if let Some(perms) = obj.get("permissions") {
            let p_obj = perms.as_object().ok_or_else(|| {
                PolicyError::Invalid("permissions field must be an object".into())
            })?;
            for (key, val) in p_obj {
                let val_str = val.as_str().ok_or_else(|| {
                    PolicyError::Invalid(format!("permission value for '{}' must be a string", key))
                })?;
                match key.as_str() {
                    "metadata" => {
                        if val_str != "read" {
                            return Err(PolicyError::Invalid(
                                "metadata permission ceiling is 'read'".into(),
                            ));
                        }
                    }
                    "contents" | "pull_requests" | "issues" => {
                        if val_str != "read" && val_str != "write" {
                            return Err(PolicyError::Invalid(format!(
                                "permission for '{}' must be 'read' or 'write'",
                                key
                            )));
                        }
                    }
                    other => {
                        return Err(PolicyError::Invalid(format!(
                            "permission '{}' is outside external App ceiling",
                            other
                        )));
                    }
                }
            }
        }

        // Check for any unauthorized top-level keys
        for key in obj.keys() {
            if key != "repos" && key != "repositories" && key != "write" && key != "permissions" {
                return Err(PolicyError::Invalid(format!(
                    "unrecognized key '{}' in github scope",
                    key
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
            return Ok(rule_scope.clone());
        };

        let narrow_obj = narrow.as_object().ok_or(Denied::ScopeWidening)?;

        // Reject unrecognized top-level keys in scope_narrow (only repos, repositories, write, permissions allowed)
        for key in narrow_obj.keys() {
            if key != "repos" && key != "repositories" && key != "write" && key != "permissions" {
                return Err(Denied::ScopeWidening);
            }
        }

        let rule_repos = parse_repos(rule_scope).unwrap_or_default();
        let rule_repo_set: HashSet<String> = rule_repos.iter().cloned().collect();

        // Repositories (or alias repos):
        // If omitted/null in scope_narrow => inherit rule's repos.
        // If present and empty ([]) => return Err(Denied::ScopeWidening).
        // If present and non-empty => every entry must be a valid repo name in rule's repos, else Err(Denied::ScopeWidening).
        let repos_val = narrow_obj
            .get("repositories")
            .or_else(|| narrow_obj.get("repos"));
        let narrowed_repos = match repos_val {
            None | Some(serde_json::Value::Null) => rule_repos.clone(),
            Some(val) => {
                let arr = val.as_array().ok_or(Denied::ScopeWidening)?;
                if arr.is_empty() {
                    return Err(Denied::ScopeWidening);
                }
                let mut list = Vec::new();
                for item in arr {
                    let r = item.as_str().ok_or(Denied::ScopeWidening)?;
                    if !rule_repo_set.contains(r) {
                        return Err(Denied::ScopeWidening);
                    }
                    list.push(r.to_string());
                }
                list
            }
        };

        // Compute rule's effective per-key ceiling:
        // External App ceiling: metadata -> read only; contents, pull_requests, issues -> read or write.
        // If rule defines permissions, use those (with metadata: read); else derive from rule's write bool.
        let mut rule_ceiling: std::collections::BTreeMap<&str, &str> =
            std::collections::BTreeMap::new();
        rule_ceiling.insert("metadata", "read");

        let rule_perms_opt = rule_scope.get("permissions").and_then(|p| p.as_object());
        let rule_write_bool = rule_scope
            .get("write")
            .and_then(|w| w.as_bool())
            .unwrap_or(false);

        if let Some(rule_perms) = rule_perms_opt {
            for &k in &["contents", "pull_requests", "issues"] {
                if let Some(v) = rule_perms.get(k).and_then(|v| v.as_str()) {
                    rule_ceiling.insert(k, v);
                } else {
                    rule_ceiling.insert(k, "read");
                }
            }
        } else {
            let level = if rule_write_bool { "write" } else { "read" };
            rule_ceiling.insert("contents", level);
            rule_ceiling.insert("pull_requests", level);
            rule_ceiling.insert("issues", level);
        }

        let rule_is_read_only = rule_ceiling.values().all(|&v| v == "read");

        // If scope_narrow specifies write: true when rule is read-only => Err(Denied::ScopeWidening).
        if let Some(req_write) = narrow_obj.get("write") {
            let req_w = req_write.as_bool().ok_or(Denied::ScopeWidening)?;
            if req_w && rule_is_read_only {
                return Err(Denied::ScopeWidening);
            }
        }

        // If scope_narrow specifies permissions, every requested permission must be <= rule's effective ceiling.
        let (effective_permissions_map, has_narrowed_permissions) = if let Some(perms_val) =
            narrow_obj.get("permissions")
        {
            if perms_val.is_null() {
                (None, false)
            } else {
                let perms_obj = perms_val.as_object().ok_or(Denied::ScopeWidening)?;
                let mut map = serde_json::Map::new();
                for (k, v) in perms_obj {
                    let v_str = v.as_str().ok_or(Denied::ScopeWidening)?;
                    match k.as_str() {
                        "metadata" => {
                            if v_str != "read" {
                                return Err(Denied::ScopeWidening);
                            }
                        }
                        "contents" | "pull_requests" | "issues" => {
                            if v_str != "read" && v_str != "write" {
                                return Err(Denied::ScopeWidening);
                            }
                            let ceiling = rule_ceiling.get(k.as_str()).copied().unwrap_or("read");
                            if ceiling == "read" && v_str == "write" {
                                return Err(Denied::ScopeWidening);
                            }
                        }
                        _ => return Err(Denied::ScopeWidening),
                    }
                    map.insert(k.clone(), json!(v_str));
                }
                map.insert("metadata".to_string(), json!("read"));
                (Some(map), true)
            }
        } else {
            (None, false)
        };

        let mut result = serde_json::Map::new();
        result.insert("repos".to_string(), json!(narrowed_repos));

        if has_narrowed_permissions {
            let map = effective_permissions_map.unwrap();
            let has_write = map.values().any(|v| v == "write");
            result.insert("write".to_string(), json!(has_write));
            result.insert("permissions".to_string(), serde_json::Value::Object(map));
        } else {
            let narrowed_write =
                if let Some(req_write) = narrow_obj.get("write").and_then(|w| w.as_bool()) {
                    req_write
                } else {
                    rule_write_bool
                };
            result.insert("write".to_string(), json!(narrowed_write));
            if let Some(rule_perms) = rule_perms_opt {
                let mut map = rule_perms.clone();
                map.insert("metadata".to_string(), json!("read"));
                if !narrowed_write {
                    for (k, v) in map.iter_mut() {
                        if k != "metadata" {
                            *v = json!("read");
                        }
                    }
                }
                result.insert("permissions".to_string(), serde_json::Value::Object(map));
            }
        }

        Ok(serde_json::Value::Object(result))
    }

    fn mint<'a>(
        &'a self,
        scope: &'a serde_json::Value,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<MintedLease, SourceError>> {
        Box::pin(async move {
            let repos = parse_repos(scope)
                .ok_or_else(|| SourceError::Upstream("missing repos in validated scope".into()))?;

            let permissions_map: serde_json::Map<String, serde_json::Value> =
                if let Some(perms) = scope.get("permissions").and_then(|p| p.as_object()) {
                    let mut map = perms.clone();
                    map.insert("metadata".to_string(), json!("read"));
                    map
                } else {
                    let write = scope
                        .get("write")
                        .and_then(|w| w.as_bool())
                        .unwrap_or(false);
                    let level = if write { "write" } else { "read" };
                    let mut map = serde_json::Map::new();
                    map.insert("metadata".to_string(), json!("read"));
                    map.insert("contents".to_string(), json!(level));
                    map.insert("pull_requests".to_string(), json!(level));
                    map.insert("issues".to_string(), json!(level));
                    map
                };

            // 1. Construct RS256 App JWT
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let iat = now.saturating_sub(60);
            let exp = now + 540; // 9 minutes

            let header = json!({
                "alg": "RS256",
                "typ": "JWT"
            });
            let payload = json!({
                "iat": iat,
                "exp": exp,
                "iss": self.app_id
            });

            let header_b64 = URL_SAFE_NO_PAD.encode(header.to_string());
            let payload_b64 = URL_SAFE_NO_PAD.encode(payload.to_string());
            let signing_input = format!("{}.{}", header_b64, payload_b64);

            let jwt_sig_b64 = self
                .openbao
                .transit_sign_rs256_b64url(
                    &self.transit_mount,
                    &self.transit_key,
                    signing_input.as_bytes(),
                )
                .await
                .map_err(|e| SourceError::Upstream(format!("transit sign failed: {}", e)))?;

            let jwt = format!("{}.{}", signing_input, jwt_sig_b64);

            // 2. Call GitHub Access Tokens endpoint
            let url = format!(
                "{}/app/installations/{}/access_tokens",
                self.api_base, self.installation_id
            );

            let body = json!({
                "repositories": repos,
                "permissions": permissions_map,
            });

            let resp = self
                .http_client
                .post(&url)
                .header("Authorization", format!("Bearer {}", jwt))
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .header("User-Agent", "credential-broker")
                .json(&body)
                .send()
                .await
                .map_err(|e| SourceError::Upstream(format!("github request failed: {}", e)))?;

            let status = resp.status();
            if !status.is_success() {
                let err_text = resp.text().await.unwrap_or_default();
                let sanitized = sanitize_error(&err_text, &[&jwt]);
                return Err(SourceError::Upstream(format!(
                    "github access_tokens returned status {}: {}",
                    status, sanitized
                )));
            }

            let resp_json: serde_json::Value = resp.json().await.map_err(|e| {
                SourceError::Upstream(format!("failed to parse github json: {}", e))
            })?;

            let token = resp_json
                .get("token")
                .and_then(|t| t.as_str())
                .ok_or_else(|| SourceError::Upstream("missing 'token' in github response".into()))?
                .to_string();

            // Calculate expiration time (capped by requested ttl or GitHub default 1 hour)
            let expires_at = if ttl_secs > 0 {
                Some(now + ttl_secs)
            } else {
                Some(now + 3600)
            };

            Ok(MintedLease {
                token: Some(zeroize::Zeroizing::new(token.clone())),
                expires_at,
                upstream_handle: Some(token),
                revocable: true,
            })
        })
    }

    fn revoke<'a>(&'a self, handle: &'a str) -> BoxFuture<'a, Result<(), SourceError>> {
        Box::pin(async move {
            let token = handle;

            // Step 1: DELETE /installation/token (5s per-request timeout so DELETE + <=10s probe
            // loop stays within the default 15s graceful shutdown drain budget).
            let delete_url = format!("{}/installation/token", self.api_base);
            let resp = self
                .http_client
                .delete(&delete_url)
                .timeout(Duration::from_secs(5))
                .header("Authorization", format!("Bearer {}", token))
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .header("User-Agent", "credential-broker")
                .send()
                .await
                .map_err(|e| {
                    SourceError::RevokeFailed(format!("DELETE /installation/token failed: {}", e))
                })?;

            let status = resp.status();
            // Accept 204 No Content or 401 Unauthorized (already revoked/expired)
            if status != reqwest::StatusCode::NO_CONTENT
                && status != reqwest::StatusCode::UNAUTHORIZED
            {
                let err_text = resp.text().await.unwrap_or_default();
                let sanitized = sanitize_error(&err_text, &[token]);
                return Err(SourceError::RevokeFailed(format!(
                    "DELETE /installation/token returned status {}: {}",
                    status, sanitized
                )));
            }
            // Drain body so reqwest can return the TLS connection to the pool for the probe.
            let _ = resp.bytes().await;

            // Step 2: Verification Probe GET /installation/repositories with short exponential backoff
            // on 2xx and a single wall-time deadline across all attempts and sleeps.
            let probe_url = format!("{}/installation/repositories", self.api_base);
            run_revoke_probe(self.revoke_probe_backoff, |attempt| {
                let probe_url = &probe_url;
                async move {
                    let probe_resp = self
                        .http_client
                        .get(probe_url)
                        .header("Authorization", format!("Bearer {}", token))
                        .header("Accept", "application/vnd.github+json")
                        .header("X-GitHub-Api-Version", "2022-11-28")
                        .header("User-Agent", "credential-broker")
                        .send()
                        .await
                        .map_err(|e| {
                            SourceError::Upstream(format!(
                                "revoke probe request failed on attempt {}: {}",
                                attempt, e
                            ))
                        })?;

                    match probe_resp.status() {
                        reqwest::StatusCode::UNAUTHORIZED => {
                            let _ = probe_resp.bytes().await;
                            Ok(ProbeOutcome::Revoked)
                        }
                        probe_status if probe_status.is_success() => {
                            let _ = probe_resp.bytes().await;
                            Ok(ProbeOutcome::StillValid {
                                status: probe_status.as_u16(),
                            })
                        }
                        probe_status => {
                            let err_text = probe_resp.text().await.unwrap_or_default();
                            let sanitized = sanitize_error(&err_text, &[token]);
                            Err(SourceError::Upstream(format!(
                                "revoke probe unexpected status {} on attempt {}: {}",
                                probe_status, attempt, sanitized
                            )))
                        }
                    }
                }
            })
            .await
        })
    }
}

#[cfg(test)]
mod revoke_probe_clock_tests {
    use std::collections::VecDeque;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn revoke_probe_should_follow_exact_default_backoff_under_paused_clock() {
        let mut outcomes = VecDeque::from([
            Ok(ProbeOutcome::StillValid { status: 200 }),
            Ok(ProbeOutcome::StillValid { status: 200 }),
            Ok(ProbeOutcome::Revoked),
        ]);
        let mut calls = 0usize;
        let started = tokio::time::Instant::now();

        let res = run_revoke_probe(RevokeProbeBackoff::default(), |_attempt| {
            calls += 1;
            let next = outcomes
                .pop_front()
                .unwrap_or(Ok(ProbeOutcome::StillValid { status: 200 }));
            async move { next }
        })
        .await;

        assert!(res.is_ok(), "expected Ok(()), got {:?}", res);
        assert_eq!(calls, 3);
        // 250ms + 500ms = 750ms exact virtual time under paused clock.
        assert_eq!(started.elapsed(), Duration::from_millis(750));
    }

    #[tokio::test(start_paused = true)]
    async fn revoke_probe_should_exhaust_default_schedule_without_trailing_sleep_under_paused_clock(
    ) {
        let mut calls = 0usize;
        let started = tokio::time::Instant::now();

        let res = run_revoke_probe(RevokeProbeBackoff::default(), |_attempt| {
            calls += 1;
            async { Ok(ProbeOutcome::StillValid { status: 200 }) }
        })
        .await;

        match res {
            Err(SourceError::Upstream(msg)) => {
                assert_eq!(
                    msg,
                    "revoke probe failed after 6 attempts: token still valid"
                );
            }
            other => panic!("expected exhaustion error, got {:?}", other),
        }
        assert_eq!(calls, 6);
        // 250 + 500 + 1000 + 2000 + 4000 = 7750ms exact virtual time; no trailing 8000ms sleep.
        assert_eq!(started.elapsed(), Duration::from_millis(7_750));
    }

    #[tokio::test(start_paused = true)]
    async fn revoke_probe_should_abort_at_exact_wall_time_deadline_under_paused_clock() {
        let mut calls = 0usize;
        let started = tokio::time::Instant::now();

        let res = run_revoke_probe(RevokeProbeBackoff::default(), |_attempt| {
            calls += 1;
            async {
                tokio::time::sleep(Duration::from_secs(6)).await;
                Ok(ProbeOutcome::StillValid { status: 200 })
            }
        })
        .await;

        match res {
            Err(SourceError::Upstream(msg)) => {
                assert!(
                    msg.contains("2 attempts") && msg.contains("10s deadline"),
                    "unexpected timeout error: {msg}"
                );
            }
            other => panic!("expected deadline timeout error, got {:?}", other),
        }
        // Attempt 1 takes 6s + 250ms backoff = 6.25s; attempt 2 is cut off at 10s deadline.
        assert_eq!(calls, 2);
        assert_eq!(started.elapsed(), Duration::from_secs(10));
    }

    #[tokio::test(start_paused = true)]
    async fn revoke_probe_should_not_sleep_past_deadline_when_remaining_budget_is_too_short() {
        let mut calls = 0usize;
        let started = tokio::time::Instant::now();

        let res = run_revoke_probe(RevokeProbeBackoff::default(), |_attempt| {
            calls += 1;
            async {
                tokio::time::sleep(Duration::from_millis(9_900)).await;
                Ok(ProbeOutcome::StillValid { status: 200 })
            }
        })
        .await;

        match res {
            Err(SourceError::Upstream(msg)) => {
                assert!(
                    msg.contains("1 attempt") && msg.contains("10s deadline exceeded"),
                    "unexpected deadline exceeded error: {msg}"
                );
            }
            other => panic!("expected deadline exceeded error, got {:?}", other),
        }
        assert_eq!(calls, 1);
        assert_eq!(started.elapsed(), Duration::from_millis(9_900));
    }
}
