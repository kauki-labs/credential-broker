//! Regression: `bao server -dev` also binds its API port + 1 (the cluster listener). Servers
//! started side by side must not collide there, or one of them never becomes healthy.
#[allow(dead_code)] // the shared helper has fields this test does not read
mod common;

use std::sync::{Arc, Barrier};

use common::openbao_server::OpenBaoServer;

/// Starts `n` servers at the same instant, each from its own thread and runtime, as cargo's
/// parallel test threads do.
fn start_together(n: usize) -> Vec<OpenBaoServer> {
    let barrier = Arc::new(Barrier::new(n));
    let threads: Vec<_> = (0..n)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime");
                barrier.wait();
                rt.block_on(OpenBaoServer::start())
            })
        })
        .collect();
    threads
        .into_iter()
        .map(|t| t.join().expect("a dev server failed to start"))
        .collect()
}

#[test]
fn dev_servers_started_together_should_all_become_healthy() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    for round in 0..3 {
        let servers = start_together(16);
        let mut ports: Vec<u16> = servers.iter().map(|s| s.port).collect();
        ports.sort_unstable();
        for pair in ports.windows(2) {
            assert!(
                pair[1] - pair[0] >= 2,
                "round {round}: API port {} sits on the cluster port of {}",
                pair[1],
                pair[0]
            );
        }
    }
}
