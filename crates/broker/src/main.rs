//! Credential broker CLI binary.
use std::{fs, path::PathBuf, sync::Arc};

use clap::Parser;
use credential_broker::{
    audit::FileAuditSink,
    openbao::{OpenBaoClient, OpenBaoKvLeaseStore},
    policy::Policy,
    server::{serve_with_prefix, TlsMaterial},
    source::{InMemoryLeaseStore, LeaseStore, SourceRegistry},
    sources::{OpenBaoKvSource, OpenBaoTransitGithub, OpenRouterLeaseSource},
};
use tokio::net::TcpListener;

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

    /// Mount path for OpenBao Transit engine
    #[arg(long, env = "BAO_TRANSIT_MOUNT", default_value = "transit")]
    pub openbao_transit_mount: String,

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

    /// Required SPIFFE URI SAN prefix
    #[arg(
        long,
        env = "SPIFFE_PREFIX",
        default_value = "spiffe://kauki.xyz/runner/"
    )]
    pub spiffe_prefix: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let args = Args::parse();

    let server_cert_pem = fs::read_to_string(&args.tls_cert).map_err(|e| {
        format!(
            "failed to read server cert from {}: {}",
            args.tls_cert.display(),
            e
        )
    })?;
    let server_key_pem = fs::read_to_string(&args.tls_key).map_err(|e| {
        format!(
            "failed to read server key from {}: {}",
            args.tls_key.display(),
            e
        )
    })?;
    let client_ca_pem = fs::read_to_string(&args.client_ca).map_err(|e| {
        format!(
            "failed to read client ca from {}: {}",
            args.client_ca.display(),
            e
        )
    })?;

    let tls = TlsMaterial {
        server_cert_pem,
        server_key_pem,
        client_ca_pem,
    };

    let policy_raw = fs::read_to_string(&args.policy).map_err(|e| {
        format!(
            "failed to read policy from {}: {}",
            args.policy.display(),
            e
        )
    })?;
    let policy = Policy::parse(&policy_raw).map_err(|e| format!("policy rejected: {}", e))?;

    let audit = Arc::new(FileAuditSink::open(&args.audit_log)?);

    let (store, sources): (Arc<dyn LeaseStore>, SourceRegistry) =
        match (&args.openbao_addr, &args.openbao_token_file) {
            (Some(addr), Some(token_file)) => {
                let client = Arc::new(OpenBaoClient::from_token_file(addr, token_file)?);
                let store = Arc::new(OpenBaoKvLeaseStore::new(
                    client.clone(),
                    &args.openbao_kv_mount,
                ));
                let mut reg = SourceRegistry::new();

                if let (Some(app_id), Some(inst_id)) =
                    (&args.github_app_id, &args.github_installation_id)
                {
                    reg.register(Arc::new(OpenBaoTransitGithub::new(
                        app_id,
                        inst_id,
                        &args.openbao_transit_mount,
                        &args.github_transit_key,
                        &args.github_api_base,
                        client.clone(),
                    )));
                }

                reg.register(Arc::new(OpenBaoKvSource::new(
                    &args.openbao_kv_mount,
                    client.clone(),
                )));

                reg.register(Arc::new(OpenRouterLeaseSource::new(
                    &args.openbao_kv_mount,
                    &args.openrouter_kv_path,
                    &args.openrouter_kv_field,
                    &args.openrouter_api_base,
                    client.clone(),
                )));

                (store, reg)
            }
            _ => {
                let store = Arc::new(InMemoryLeaseStore::new());
                let reg = SourceRegistry::new();
                (store, reg)
            }
        };

    sources
        .validate_policy(&policy)
        .map_err(|e| format!("startup policy validation failed: {}", e))?;

    let listener = TcpListener::bind(&args.listen).await?;
    tracing::info!(listen = %args.listen, "credential-broker listening");

    serve_with_prefix(
        listener,
        &tls,
        policy,
        sources,
        store,
        audit,
        &args.spiffe_prefix,
    )
    .await?;

    Ok(())
}
