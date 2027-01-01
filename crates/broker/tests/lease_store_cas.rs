//! KV v2 check-and-set against a real `bao server -dev`: the atomicity supersede relies on
//! across broker replicas (each replica is a separate client on the same store).
mod common;

use std::sync::Arc;

use common::openbao_server::OpenBaoServer;
use credential_broker::{
    openbao::{OpenBaoClient, OpenBaoClientError, OpenBaoKvLeaseStore},
    source::{LeaseRecord, LeaseStore, SupersedeClaim},
};
use serde_json::json;

/// reqwest is built without a crypto provider, so install one before the server's health probe.
async fn start_bao() -> OpenBaoServer {
    let _ = rustls::crypto::ring::default_provider().install_default();
    OpenBaoServer::start().await
}

fn client(bao: &OpenBaoServer) -> Arc<OpenBaoClient> {
    Arc::new(OpenBaoClient::new(&bao.address, &bao.root_token))
}

fn record(lease_id: &str) -> LeaseRecord {
    LeaseRecord {
        lease_id: lease_id.into(),
        spiffe_id: "spiffe://kauki.xyz/runner/pilot".into(),
        target: "api.github.com".into(),
        source: "s".into(),
        upstream_handle: Some("handle".into()),
        expires_at: Some(4_000_000_000),
        revocable: true,
        revoked: false,
        profile: Some("dev".into()),
        run_id: None,
        superseding: false,
        superseding_since: None,
    }
}

#[tokio::test]
async fn test_positive_kv_read_versioned_and_cas_write_advance_the_version() {
    let bao = start_bao().await;
    let c = client(&bao);
    assert!(c.kv_read_versioned("secret", "k").await.unwrap().is_none());

    c.kv_write_cas("secret", "k", json!({"a": 1}), Some(0))
        .await
        .expect("create-only write");
    let (data, v1) = c.kv_read_versioned("secret", "k").await.unwrap().unwrap();
    assert_eq!((data, v1), (json!({"a": 1}), 1));

    c.kv_write_cas("secret", "k", json!({"a": 2}), Some(1))
        .await
        .expect("write at the read version");
    let (_, v2) = c.kv_read_versioned("secret", "k").await.unwrap().unwrap();
    assert_eq!(v2, 2);
}

#[tokio::test]
async fn test_adversarial_cas_write_with_stale_version_is_a_conflict_and_changes_nothing() {
    let bao = start_bao().await;
    let c = client(&bao);
    c.kv_write("secret", "k", json!({"a": 1})).await.unwrap();
    c.kv_write("secret", "k", json!({"a": 2})).await.unwrap();

    let stale = c
        .kv_write_cas("secret", "k", json!({"a": 9}), Some(1))
        .await;
    assert!(
        matches!(stale, Err(OpenBaoClientError::CasConflict)),
        "{stale:?}"
    );
    let exists = c
        .kv_write_cas("secret", "k", json!({"a": 9}), Some(0))
        .await;
    assert!(
        matches!(exists, Err(OpenBaoClientError::CasConflict)),
        "{exists:?}"
    );
    assert_eq!(
        c.kv_read("secret", "k").await.unwrap(),
        Some(json!({"a": 2}))
    );
}

/// 50 supersedes from 50 independent clients (stand-ins for replicas): one claim wins.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_adversarial_fifty_concurrent_claims_on_the_kv_store_have_one_winner() {
    let bao = start_bao().await;
    let setup = OpenBaoKvLeaseStore::new(client(&bao), "secret");
    setup.put(record("lease-1")).await.unwrap();

    let mut tasks = Vec::new();
    for _ in 0..50 {
        let store = OpenBaoKvLeaseStore::new(client(&bao), "secret");
        tasks.push(tokio::spawn(async move {
            store.claim_supersede("lease-1").await.unwrap()
        }));
    }
    let mut claimed = 0;
    for task in tasks {
        match task.await.unwrap() {
            SupersedeClaim::Claimed(_) => claimed += 1,
            SupersedeClaim::Contended => {}
            SupersedeClaim::Gone => panic!("live lease reported gone"),
        }
    }
    assert_eq!(claimed, 1);
}

#[tokio::test]
async fn test_adversarial_claim_abort_revoke_lifecycle_on_the_kv_store() {
    let bao = start_bao().await;
    let store = OpenBaoKvLeaseStore::new(client(&bao), "secret");
    assert_eq!(
        store.claim_supersede("missing").await.unwrap(),
        SupersedeClaim::Gone
    );
    store.put(record("lease-1")).await.unwrap();

    let SupersedeClaim::Claimed(held) = store.claim_supersede("lease-1").await.unwrap() else {
        panic!("first claim must win");
    };
    assert_eq!(
        store.claim_supersede("lease-1").await.unwrap(),
        SupersedeClaim::Contended
    );
    store
        .abort_supersede("lease-1", held.superseding_since.unwrap())
        .await
        .unwrap();
    assert!(matches!(
        store.claim_supersede("lease-1").await.unwrap(),
        SupersedeClaim::Claimed(_)
    ));

    store.mark_revoked("lease-1").await.unwrap();
    let after = store.get("lease-1").await.unwrap().unwrap();
    assert!(after.revoked && !after.superseding);
    assert_eq!(
        store.claim_supersede("lease-1").await.unwrap(),
        SupersedeClaim::Gone
    );
    // Aborting a revoked lease must not resurrect it.
    store.abort_supersede("lease-1", 0).await.unwrap();
    assert!(store.get("lease-1").await.unwrap().unwrap().revoked);
}
