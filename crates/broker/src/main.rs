//! Credential broker CLI binary.
use std::{fs, sync::Arc, time::Duration};

use clap::Parser;
use credential_broker::{
    audit::FileAuditSink,
    cli::Args,
    openbao::{OpenBaoClientBuilder, OpenBaoKvLeaseStore},
    policy::Policy,
    reload::{spawn_reloader, PolicyHandle},
    server::{serve_with_handle, TlsMaterial},
    source::{InMemoryLeaseStore, LeaseStore, SourceRegistry},
    sources::{OpenBaoKvSource, OpenBaoTransitGithub, OpenRouterLeaseSource},
};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = rustls::crypto::ring::default_provider().install_default();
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

            #[cfg(feature = "kaneo")]
            reg.register(Arc::new(credential_broker::sources::KaneoLeaseSource::new(
                &args.openbao_kv_mount,
                &args.kaneo_kv_path,
                &args.kaneo_api_base,
                client.clone(),
            )));

            (store, reg)
        }
        None => {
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

    let policy = PolicyHandle::new(policy);
    let poll = (args.policy_poll_secs > 0).then(|| Duration::from_secs(args.policy_poll_secs));
    let _reloader = spawn_reloader(args.policy.clone(), policy.clone(), sources.clone(), poll)?;

    serve_with_handle(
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
