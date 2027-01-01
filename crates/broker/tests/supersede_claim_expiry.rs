//! A supersede claim that nobody releases (the claimer died between the claim and the release)
//! expires, so the lease can be superseded again. Run against the in-memory store and the
//! OpenBao KV store, which both implement `claim_supersede`.
mod common;

use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use common::openbao_server::OpenBaoServer;
use credential_broker::{
    openbao::{OpenBaoClient, OpenBaoKvLeaseStore},
    source::{InMemoryLeaseStore, LeaseRecord, LeaseStore, SupersedeClaim},
};

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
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

/// A lease whose supersede claim was taken `age_secs` ago and never released.
fn abandoned(lease_id: &str, age_secs: u64) -> LeaseRecord {
    LeaseRecord {
        superseding: true,
        superseding_since: Some(now() - age_secs),
        ..record(lease_id)
    }
}

async fn claim_is_stamped_and_fresh_claim_blocks(store: &dyn LeaseStore) {
    store.put(record("a")).await.unwrap();
    let SupersedeClaim::Claimed(claimed) = store.claim_supersede("a").await.unwrap() else {
        panic!("first claim must win");
    };
    let since = claimed.superseding_since.expect("claim is stamped");
    assert!(
        now().abs_diff(since) <= 2,
        "stamp is the claim time: {since}"
    );
    assert_eq!(
        store.get("a").await.unwrap().unwrap().superseding_since,
        Some(since)
    );
    assert_eq!(
        store.claim_supersede("a").await.unwrap(),
        SupersedeClaim::Contended,
        "a fresh claim must still block a second supersede"
    );
}

async fn expired_claim_can_be_taken_over(store: &dyn LeaseStore) {
    store.put(abandoned("b", 3_600)).await.unwrap();
    let SupersedeClaim::Claimed(claimed) = store.claim_supersede("b").await.unwrap() else {
        panic!("an hour-old claim must be claimable");
    };
    assert!(
        now().abs_diff(claimed.superseding_since.expect("restamped")) <= 2,
        "takeover restamps the claim"
    );
    assert_eq!(
        store.claim_supersede("b").await.unwrap(),
        SupersedeClaim::Contended,
        "the takeover is itself a live claim"
    );
}

async fn claim_just_inside_the_window_still_blocks(store: &dyn LeaseStore) {
    store.put(abandoned("c", 30)).await.unwrap();
    assert_eq!(
        store.claim_supersede("c").await.unwrap(),
        SupersedeClaim::Contended,
        "a 30 s old claim may belong to a mint still running"
    );
}

/// A claim with no stamp may be an older pod's live claim (rolling update), so it is stamped and
/// kept for one TTL instead of being taken over at once.
async fn unstamped_claim_is_stamped_then_expires(store: &dyn LeaseStore) {
    store
        .put(LeaseRecord {
            superseding: true,
            ..record("d")
        })
        .await
        .unwrap();
    assert_eq!(
        store.claim_supersede("d").await.unwrap(),
        SupersedeClaim::Contended,
        "an unstamped claim may be live"
    );
    let stamped = store.get("d").await.unwrap().unwrap();
    assert!(
        now().abs_diff(
            stamped
                .superseding_since
                .expect("observed claim is stamped")
        ) <= 2,
        "stamp-on-observe"
    );
    // A stuck legacy claim clears once that stamp is a TTL old.
    store.put(abandoned("d", 3_600)).await.unwrap();
    assert!(matches!(
        store.claim_supersede("d").await.unwrap(),
        SupersedeClaim::Claimed(_)
    ));
}

/// A slow claimer whose claim was taken over must not clear the taker's claim when it aborts.
async fn late_abort_keeps_the_takers_claim(store: &dyn LeaseStore) {
    // A claimed an hour ago and stalled.
    let a_stamp = now() - 3_600;
    store.put(abandoned("h", 3_600)).await.unwrap();
    // B takes the expired claim over.
    let SupersedeClaim::Claimed(b) = store.claim_supersede("h").await.unwrap() else {
        panic!("takeover");
    };
    // A wakes up and aborts with its own stamp.
    store.abort_supersede("h", a_stamp).await.unwrap();
    assert_eq!(
        store.claim_supersede("h").await.unwrap(),
        SupersedeClaim::Contended,
        "A's late abort cleared B's live claim"
    );
    // B's own abort still works.
    store
        .abort_supersede("h", b.superseding_since.unwrap())
        .await
        .unwrap();
    assert!(matches!(
        store.claim_supersede("h").await.unwrap(),
        SupersedeClaim::Claimed(_)
    ));
}

/// A replica with a fast clock must not lock a lease for the length of its error.
async fn far_future_stamp_counts_as_abandoned(store: &dyn LeaseStore) {
    store
        .put(LeaseRecord {
            superseding: true,
            superseding_since: Some(now() + 365 * 24 * 3_600),
            ..record("i")
        })
        .await
        .unwrap();
    assert!(matches!(
        store.claim_supersede("i").await.unwrap(),
        SupersedeClaim::Claimed(_)
    ));
}

async fn releasing_clears_the_stamp(store: &dyn LeaseStore) {
    store.put(record("e")).await.unwrap();
    let SupersedeClaim::Claimed(held) = store.claim_supersede("e").await.unwrap() else {
        panic!("claim");
    };
    store
        .abort_supersede("e", held.superseding_since.unwrap())
        .await
        .unwrap();
    assert_eq!(
        store.get("e").await.unwrap().unwrap().superseding_since,
        None
    );

    store.claim_supersede("e").await.unwrap();
    store.mark_revoked("e").await.unwrap();
    let revoked = store.get("e").await.unwrap().unwrap();
    assert!(revoked.revoked && !revoked.superseding);
    assert_eq!(revoked.superseding_since, None);
}

async fn expired_claim_on_a_revoked_lease_stays_gone(store: &dyn LeaseStore) {
    store
        .put(LeaseRecord {
            revoked: true,
            ..abandoned("f", 3_600)
        })
        .await
        .unwrap();
    assert_eq!(
        store.claim_supersede("f").await.unwrap(),
        SupersedeClaim::Gone
    );
}

macro_rules! for_each_check {
    ($store:expr) => {{
        let store: &dyn LeaseStore = $store;
        claim_is_stamped_and_fresh_claim_blocks(store).await;
        expired_claim_can_be_taken_over(store).await;
        claim_just_inside_the_window_still_blocks(store).await;
        unstamped_claim_is_stamped_then_expires(store).await;
        late_abort_keeps_the_takers_claim(store).await;
        far_future_stamp_counts_as_abandoned(store).await;
        releasing_clears_the_stamp(store).await;
        expired_claim_on_a_revoked_lease_stays_gone(store).await;
    }};
}

#[tokio::test]
async fn in_memory_store_should_expire_abandoned_supersede_claims() {
    for_each_check!(&InMemoryLeaseStore::new());
}

#[tokio::test]
async fn kv_store_should_expire_abandoned_supersede_claims() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let bao = OpenBaoServer::start().await;
    let client = Arc::new(OpenBaoClient::new(&bao.address, &bao.root_token));
    for_each_check!(&OpenBaoKvLeaseStore::new(client, "secret"));
}

/// Records written before the field existed still load.
#[test]
fn record_without_the_stamp_should_deserialize() {
    let json = serde_json::to_value(record("g")).expect("json");
    let mut obj = json.as_object().expect("object").clone();
    obj.remove("superseding_since");
    obj.remove("superseding");
    let loaded: LeaseRecord = serde_json::from_value(obj.into()).expect("legacy record");
    assert_eq!(loaded.superseding_since, None);
}

/// The age at which a claim stops blocking is pinned, not just "somewhere reasonable".
#[test]
fn claim_should_block_for_exactly_the_ttl() {
    use credential_broker::source::SUPERSEDE_CLAIM_TTL_SECS as TTL;
    let t = 1_000_000;
    let claimed = |age: u64| LeaseRecord {
        superseding: true,
        superseding_since: Some(t - age),
        ..record("j")
    };
    assert_eq!(TTL, 120);
    assert!(claimed(TTL - 1).supersede_claim_held(t));
    assert!(!claimed(TTL).supersede_claim_held(t));
    assert!(
        !record("j").supersede_claim_held(t),
        "no claim, nothing held"
    );
}

/// Fifty replicas race for one abandoned claim on the real KV store: exactly one takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kv_takeover_of_an_expired_claim_has_one_winner() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let bao = OpenBaoServer::start().await;
    let client = Arc::new(OpenBaoClient::new(&bao.address, &bao.root_token));
    let seed = OpenBaoKvLeaseStore::new(Arc::clone(&client), "secret");
    seed.put(abandoned("k", 3_600)).await.unwrap();
    let mut tasks = Vec::new();
    for _ in 0..50 {
        let store = OpenBaoKvLeaseStore::new(Arc::clone(&client), "secret");
        tasks.push(tokio::spawn(
            async move { store.claim_supersede("k").await },
        ));
    }
    let mut claimed = 0;
    for task in tasks {
        match task.await.unwrap().expect("store error") {
            SupersedeClaim::Claimed(_) => claimed += 1,
            SupersedeClaim::Contended => {}
            SupersedeClaim::Gone => panic!("live lease reported gone"),
        }
    }
    assert_eq!(claimed, 1);
}
