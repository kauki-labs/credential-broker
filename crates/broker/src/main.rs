//! Credential broker CLI binary.
use std::{fs, sync::Arc, time::Duration};

use clap::Parser;
use credential_broker::{
    audit::FileAuditSink,
    cli::Args,
    openbao::{OpenBaoClientBuilder, OpenBaoKvLeaseStore},
    policy::Policy,
    reload::{spawn_reloader, spawn_tls_reloader, AcceptorHandle, PolicyHandle, TlsPaths},
    server::{serve_until, ServeLimits, TlsMaterial},
    source::{InMemoryLeaseStore, LeaseStore, SourceRegistry},
    sources::{
        OpenBaoJwtSource, OpenBaoKvPoolSource, OpenBaoKvSource, OpenBaoTransitGithub,
        OpenRouterLeaseSource, PassThroughSource, RevokeProbeBackoff,
    },
};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(std::io::stderr)
        .init();
    let args = Args::parse();
    args.validate()?;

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

    let (store, sources): (Arc<dyn LeaseStore>, SourceRegistry) = match &args.openbao_addr {
        Some(addr) => {
            let mut builder = OpenBaoClientBuilder::new(addr);
            if let Some(ca_path) = &args.openbao_ca_cert {
                let pem = fs::read(ca_path).map_err(|e| {
                    format!("failed to read CA cert from {}: {}", ca_path.display(), e)
                })?;
                builder = builder.with_ca_cert_pem(pem);
            }
            if let Some(resolve_host) = &args.openbao_resolve_host {
                builder = builder.with_resolve_host(resolve_host);
            }

            if let Some(token_file) = &args.openbao_token_file {
                builder = builder.with_auth(credential_broker::openbao::OpenBaoAuth::TokenFile(
                    token_file.clone(),
                ));
            } else if let Some(jwt_file) = &args.openbao_k8s_jwt_file {
                let role = args
                    .openbao_k8s_role
                    .as_deref()
                    .ok_or("openbao_k8s_role is required when openbao_k8s_jwt_file is set")?;
                builder = builder.with_auth(credential_broker::openbao::OpenBaoAuth::Kubernetes {
                    jwt_file: jwt_file.clone(),
                    role: role.to_string(),
                    mount: args.openbao_k8s_mount.clone(),
                });
            }

            let client = Arc::new(builder.build().await?);
            let store = Arc::new(OpenBaoKvLeaseStore::new(
                client.clone(),
                &args.openbao_kv_mount,
            ));
            let mut reg = SourceRegistry::new();

            if let (Some(app_id), Some(inst_id)) =
                (&args.github_app_id, &args.github_installation_id)
            {
                let revoke_probe_backoff = RevokeProbeBackoff {
                    max_attempts: std::num::NonZeroUsize::new(args.github_revoke_probe_attempts)
                        .ok_or("github_revoke_probe_attempts must be at least 1")?,
                    initial_delay: Duration::from_millis(args.github_revoke_probe_initial_delay_ms),
                    max_duration: Duration::from_millis(args.github_revoke_probe_max_duration_ms),
                };
                reg.register(Arc::new(
                    OpenBaoTransitGithub::new(
                        app_id,
                        inst_id,
                        &args.openbao_transit_mount,
                        &args.github_transit_key,
                        &args.github_api_base,
                        client.clone(),
                    )
                    .with_revoke_probe_backoff(revoke_probe_backoff),
                ));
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

            #[cfg(feature = "kaneo")]
            reg.register(Arc::new(credential_broker::sources::KaneoLeaseSource::new(
                &args.openbao_kv_mount,
                &args.kaneo_kv_path,
                &args.kaneo_api_base,
                client.clone(),
            )));

            reg.register(Arc::new(PassThroughSource::new()));
            reg.register(Arc::new(OpenBaoKvPoolSource::new(
                &args.openbao_kv_mount,
                client.clone(),
            )));

            let transit_mount = std::env::var("OPENBAO_TRANSIT_MOUNT")
                .or_else(|_| std::env::var("BAO_TRANSIT_MOUNT"))
                .unwrap_or_else(|_| args.openbao_transit_mount.clone());
            let jwt_source = Arc::new(OpenBaoJwtSource::new(
                &transit_mount,
                &args.memory_token_key,
                &args.openbao_kv_mount,
                &args.memory_revocations_prefix,
                client.clone(),
            ));
            reg.register(jwt_source.clone());

            let gc_jwt = jwt_source.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
                loop {
                    interval.tick().await;
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    if let Err(e) = gc_jwt.purge_expired_revocations(now).await {
                        tracing::warn!(%e, "background memory revocation GC failed");
                    }
                }
            });

            (store, reg)
        }
        None => {
            let store = Arc::new(InMemoryLeaseStore::new());
            let mut reg = SourceRegistry::new();
            reg.register(Arc::new(PassThroughSource::new()));
            (store, reg)
        }
    };

    sources
        .validate_policy(&policy)
        .map_err(|e| format!("startup policy validation failed: {}", e))?;

    let listener = TcpListener::bind(&args.listen).await?;
    tracing::info!(listen = %args.listen, "credential-broker listening");

    let policy = PolicyHandle::new(policy);
    let poll = |secs: u64| (secs > 0).then(|| Duration::from_secs(secs));
    let _policy_reloader = spawn_reloader(
        args.policy.clone(),
        policy.clone(),
        sources.clone(),
        poll(args.policy_poll_secs),
    )?;
    let acceptor = AcceptorHandle::from_material(&tls)?;
    let _tls_reloader = spawn_tls_reloader(
        TlsPaths {
            cert: args.tls_cert.clone(),
            key: args.tls_key.clone(),
            client_ca: args.client_ca.clone(),
        },
        acceptor.clone(),
        poll(args.tls_poll_secs.unwrap_or(args.policy_poll_secs)),
    )?;

    // SIGTERM: keep serving for the delay (endpoint removal propagates), then drain and exit.
    // Handler installed now: as PID 1 a process without one ignores SIGTERM.
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let delay = Duration::from_secs(args.shutdown_delay_secs);
    let shutdown = async move {
        sigterm.recv().await;
        tracing::info!("SIGTERM received; draining");
        tokio::time::sleep(delay).await;
    };

    serve_until(
        listener,
        acceptor,
        policy,
        sources,
        store,
        audit,
        &args.spiffe_prefix,
        shutdown,
        ServeLimits {
            drain: Duration::from_secs(args.drain_secs),
            critical_wait: Duration::from_secs(args.critical_wait_secs),
            idle_timeout: Duration::from_secs(args.idle_timeout_secs),
            max_conn_age: Duration::from_secs(args.max_conn_age_secs),
            ..ServeLimits::default()
        },
    )
    .await?;

    Ok(())
}
