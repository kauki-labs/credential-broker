//! Command-line argument definitions and validation.
use std::path::PathBuf;

use clap::Parser;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "credential-broker",
    about = "SPIFFE mTLS Credential Broker for Mode B runner credentials"
)]
pub struct Args {
    /// Bind address and port for the mTLS lease server
    #[arg(long, env = "CRED_BROKER_LISTEN", default_value = "127.0.0.1:8443")]
    pub listen: String,

    /// Path to the JSON policy file
    #[arg(long, env = "CRED_BROKER_POLICY")]
    pub policy: PathBuf,

    /// Path to server TLS certificate PEM
    #[arg(long, env = "CRED_BROKER_TLS_CERT")]
    pub tls_cert: PathBuf,

    /// Path to server TLS private key PEM
    #[arg(long, env = "CRED_BROKER_TLS_KEY")]
    pub tls_key: PathBuf,

    /// Path to client CA certificate PEM (trust root for runner certificates)
    #[arg(long, env = "CRED_BROKER_CLIENT_CA")]
    pub client_ca: PathBuf,

    /// Path to append-only JSONL audit log
    #[arg(long, env = "CRED_BROKER_AUDIT_LOG")]
    pub audit_log: PathBuf,

    /// OpenBao server base URL (e.g. http://127.0.0.1:8200)
    #[arg(long, env = "BAO_ADDR")]
    pub openbao_addr: Option<String>,

    /// Path to 0600 file holding OpenBao token
    #[arg(long, env = "BAO_TOKEN_FILE")]
    pub openbao_token_file: Option<PathBuf>,

    /// Path to projected Kubernetes ServiceAccount JWT file
    #[arg(long, env = "BAO_K8S_JWT_FILE")]
    pub openbao_k8s_jwt_file: Option<PathBuf>,

    /// OpenBao Kubernetes auth role
    #[arg(long, env = "BAO_K8S_ROLE")]
    pub openbao_k8s_role: Option<String>,

    /// OpenBao Kubernetes auth mount path
    #[arg(long, env = "BAO_K8S_MOUNT", default_value = "kubernetes")]
    pub openbao_k8s_mount: String,

    /// Optional CA certificate PEM file for OpenBao
    #[arg(long, env = "BAO_CACERT")]
    pub openbao_ca_cert: Option<PathBuf>,

    /// Optional DNS resolve host override for OpenBao
    #[arg(long, env = "BAO_RESOLVE_HOST")]
    pub openbao_resolve_host: Option<String>,

    /// Mount path for OpenBao Transit engine
    #[arg(long, env = "OPENBAO_TRANSIT_MOUNT", default_value = "transit")]
    pub openbao_transit_mount: String,

    /// Transit key name for memory tokens
    #[arg(long, env = "MEMORY_TOKEN_KEY", default_value = "memory-token")]
    pub memory_token_key: String,

    /// KV prefix for memory revocations
    #[arg(
        long,
        env = "MEMORY_REVOCATIONS_PREFIX",
        default_value = "revocations/memory"
    )]
    pub memory_revocations_prefix: String,

    /// Mount path for OpenBao KV v2 engine
    #[arg(long, env = "BAO_KV_MOUNT", default_value = "secret")]
    pub openbao_kv_mount: String,

    /// GitHub App ID (or client ID)
    #[arg(long, env = "GH_APP_ID")]
    pub github_app_id: Option<String>,

    /// GitHub App Installation ID
    #[arg(long, env = "GH_APP_INSTALLATION_ID")]
    pub github_installation_id: Option<String>,

    /// Transit key name for GitHub App RSA private key
    #[arg(long, env = "GH_TRANSIT_KEY", default_value = "github-app-key")]
    pub github_transit_key: String,

    /// GitHub API base URL (overridable for testing)
    #[arg(long, env = "GH_API_BASE", default_value = "https://api.github.com")]
    pub github_api_base: String,

    /// Total attempts for the GitHub post-revoke 401 verification probe (1..=20)
    #[arg(
        long,
        env = "GH_REVOKE_PROBE_ATTEMPTS",
        default_value_t = crate::sources::RevokeProbeBackoff::DEFAULT_MAX_ATTEMPTS
    )]
    pub github_revoke_probe_attempts: usize,

    /// Initial backoff delay in milliseconds before retrying a 2xx GitHub revoke probe (0..=15000)
    #[arg(
        long,
        env = "GH_REVOKE_PROBE_INITIAL_DELAY_MS",
        default_value_t = crate::sources::RevokeProbeBackoff::DEFAULT_INITIAL_DELAY_MS
    )]
    pub github_revoke_probe_initial_delay_ms: u64,

    /// Overall wall-time deadline in milliseconds for the GitHub revoke probe loop (1..=15000)
    #[arg(
        long,
        env = "GH_REVOKE_PROBE_MAX_DURATION_MS",
        default_value_t = crate::sources::RevokeProbeBackoff::DEFAULT_MAX_DURATION_MS
    )]
    pub github_revoke_probe_max_duration_ms: u64,

    /// OpenRouter API base URL (overridable for testing)
    #[arg(
        long,
        env = "OPENROUTER_API_BASE",
        default_value = "https://openrouter.ai"
    )]
    pub openrouter_api_base: String,

    /// KV path storing OpenRouter management key
    #[arg(
        long,
        env = "OPENROUTER_KV_PATH",
        default_value = "openrouter/management"
    )]
    pub openrouter_kv_path: String,

    /// KV field holding OpenRouter management key
    #[arg(long, env = "OPENROUTER_KV_FIELD", default_value = "key")]
    pub openrouter_kv_field: String,

    /// Kaneo API base URL (overridable for testing)
    #[cfg(feature = "kaneo")]
    #[arg(
        long,
        env = "KANEO_API_BASE",
        default_value = "https://kaneo.apps.int.kauki.xyz"
    )]
    pub kaneo_api_base: String,

    /// KV path storing the Kaneo service user (fields `email` and `password`)
    #[cfg(feature = "kaneo")]
    #[arg(long, env = "KANEO_KV_PATH", default_value = "kaneo/service-user")]
    pub kaneo_kv_path: String,

    /// Required SPIFFE URI SAN prefix
    #[arg(
        long,
        env = "SPIFFE_PREFIX",
        default_value = "spiffe://kauki.xyz/runner/"
    )]
    pub spiffe_prefix: String,

    /// Seconds between checks of the policy file for changed content; 0 disables the check
    /// (SIGHUP still reloads)
    #[arg(long, env = "CRED_BROKER_POLICY_POLL_SECS", default_value_t = 5)]
    pub policy_poll_secs: u64,

    /// Seconds between checks of the TLS cert, key and client CA files; 0 disables the check
    /// (SIGHUP still reloads). Reuses the policy poll interval when unset.
    #[arg(long, env = "CRED_BROKER_TLS_POLL_SECS")]
    pub tls_poll_secs: Option<u64>,

    /// After SIGTERM, keep accepting this many seconds so the endpoint is removed from load
    /// balancers before the listener closes
    #[arg(long, env = "CRED_BROKER_SHUTDOWN_DELAY_SECS", default_value_t = 5)]
    pub shutdown_delay_secs: u64,

    /// Then wait up to this many seconds for open requests to finish
    #[arg(long, env = "CRED_BROKER_DRAIN_SECS", default_value_t = 15)]
    pub drain_secs: u64,

    /// Then wait up to this many seconds for a mint already past the policy check to reach the
    /// lease store (the three waits must stay below terminationGracePeriodSeconds)
    #[arg(long, env = "CRED_BROKER_CRITICAL_WAIT_SECS", default_value_t = 5)]
    pub critical_wait_secs: u64,

    /// Close a keep-alive connection idle this many seconds
    #[arg(long, env = "CRED_BROKER_IDLE_TIMEOUT_SECS", default_value_t = 60)]
    pub idle_timeout_secs: u64,

    /// Close a connection after its current request once it is this many seconds old; bounds how
    /// long a client outlives a client CA rotation
    #[arg(long, env = "CRED_BROKER_MAX_CONN_AGE_SECS", default_value_t = 600)]
    pub max_conn_age_secs: u64,
}

impl Args {
    pub fn validate(&self) -> Result<(), String> {
        if self.openbao_token_file.is_some() && self.openbao_k8s_jwt_file.is_some() {
            return Err(
                "cannot specify both --openbao-token-file and --openbao-k8s-jwt-file".into(),
            );
        }
        if self.openbao_k8s_jwt_file.is_some() && self.openbao_k8s_role.is_none() {
            return Err(
                "--openbao-k8s-role is required when --openbao-k8s-jwt-file is specified".into(),
            );
        }
        let Some(max_attempts) = std::num::NonZeroUsize::new(self.github_revoke_probe_attempts)
            .filter(|n| n.get() <= 20)
        else {
            return Err("--github-revoke-probe-attempts must be between 1 and 20".into());
        };
        let max_allowed_ms =
            crate::sources::RevokeProbeBackoff::MAX_ALLOWED_DURATION.as_millis() as u64;
        if !(1..=max_allowed_ms).contains(&self.github_revoke_probe_max_duration_ms) {
            return Err(format!(
                "--github-revoke-probe-max-duration-ms must be between 1 and {max_allowed_ms}"
            ));
        }
        if self.github_revoke_probe_initial_delay_ms > self.github_revoke_probe_max_duration_ms {
            return Err(
                "--github-revoke-probe-initial-delay-ms must not exceed --github-revoke-probe-max-duration-ms"
                    .into(),
            );
        }
        let backoff = crate::sources::RevokeProbeBackoff {
            max_attempts,
            initial_delay: std::time::Duration::from_millis(
                self.github_revoke_probe_initial_delay_ms,
            ),
            max_duration: std::time::Duration::from_millis(
                self.github_revoke_probe_max_duration_ms,
            ),
        };
        if backoff.total_sleep() > backoff.max_duration {
            return Err(format!(
                "github revoke probe total backoff ({:?}) exceeds max duration ({:?})",
                backoff.total_sleep(),
                backoff.max_duration
            ));
        }
        Ok(())
    }
}
