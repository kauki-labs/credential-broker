use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::TempDir;
use tokio::time::Instant;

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
        let listener = TcpListener::bind("127.0.0.1:0").expect("failed to bind ephemeral port");
        let port = listener.local_addr().expect("local_addr").port();
        drop(listener);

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
        let timeout = Duration::from_secs(10);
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
            server.stop();
            panic!(
                "OpenBao dev server at port {} failed to become healthy within 10s",
                port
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
