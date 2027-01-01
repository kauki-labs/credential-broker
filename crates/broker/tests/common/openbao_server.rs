use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;
use tempfile::TempDir;
use tokio::time::Instant;

/// Next candidate API port. `bao server -dev` also binds API port + 1 (the cluster listener), so
/// each server reserves a pair, and one counter hands pairs out without overlap to every test
/// thread of this process. Starts low in the ephemeral range, away from the OS's own picks.
static NEXT_PORT: AtomicU16 = AtomicU16::new(0);

/// Returns an API port whose port and port + 1 are both free right now, never reused by this process.
fn reserve_port_pair() -> u16 {
    if NEXT_PORT.load(Ordering::SeqCst) == 0 {
        // Random even start in 20000..=40000 from a port the OS just picked.
        let seed = TcpListener::bind("127.0.0.1:0")
            .expect("bind")
            .local_addr()
            .expect("addr")
            .port();
        let start = 20_000 + (seed % 10_000) * 2;
        let _ = NEXT_PORT.compare_exchange(0, start, Ordering::SeqCst, Ordering::SeqCst);
    }
    loop {
        let port = NEXT_PORT.fetch_add(2, Ordering::SeqCst);
        assert!(port < 60_000, "ran out of dev server ports");
        if TcpListener::bind(("127.0.0.1", port)).is_ok()
            && TcpListener::bind(("127.0.0.1", port + 1)).is_ok()
        {
            return port;
        }
    }
}

/// RAII Drop guard for an OpenBao dev server instance.
/// Ensures the process is terminated and temporary directory cleaned up on exit/panic.
pub struct OpenBaoServer {
    child: Option<Child>,
    #[allow(dead_code)]
    pub port: u16,
    pub address: String,
    pub root_token: String,
    _temp_dir: TempDir,
}

impl OpenBaoServer {
    /// Starts a throwaway `bao server -dev` bound to `127.0.0.1:<ephemeral-port>`.
    pub async fn start() -> Self {
        let port = reserve_port_pair();

        let temp_dir = tempfile::Builder::new()
            .prefix("openbao-test-")
            .tempdir()
            .expect("failed to create temp dir");

        let address = format!("http://127.0.0.1:{}", port);
        let root_token = "root".to_string();

        let child = Command::new("bao")
            .arg("server")
            .arg("-dev")
            .arg(format!("-dev-root-token-id={}", root_token))
            .arg("-dev-no-store-token")
            .arg(format!("-dev-listen-address=127.0.0.1:{}", port))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed to spawn 'bao' binary; ensure bao is available in PATH or devShell");

        let mut server = Self {
            child: Some(child),
            port,
            address,
            root_token,
            _temp_dir: temp_dir,
        };

        // Wait for health check using async reqwest
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(500))
            .build()
            .unwrap();

        let start = Instant::now();
        let timeout = Duration::from_secs(20);
        let health_url = format!("{}/v1/sys/health", server.address);

        let mut ready = false;
        while start.elapsed() < timeout {
            if let Ok(resp) = client.get(&health_url).send().await {
                if resp.status().is_success() {
                    ready = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        if !ready {
            let exited = server
                .child
                .as_mut()
                .and_then(|c| c.try_wait().ok().flatten());
            server.stop();
            panic!(
                "OpenBao dev server at port {} failed to become healthy within 20s (process exit: {:?})",
                port, exited
            );
        }

        server
    }

    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for OpenBaoServer {
    fn drop(&mut self) {
        self.stop();
    }
}
