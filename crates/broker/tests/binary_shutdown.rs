//! The shipped binary: SIGTERM keeps serving for the shutdown delay, then closes the listener,
//! drains and exits 0. Library tests cover `serve_until`; this covers the wiring in `main.rs`
//! (signal handler, delay, drain limits) that nothing else runs.
use std::{
    io::Read,
    net::{SocketAddr, TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};

const POLICY: &str = r#"{"rules":[{"spiffe_id":"spiffe://kauki.xyz/runner/pilot","target":"example.test","source":"pass-through","scope":{},"max_ttl_secs":60}]}"#;

/// Files and a running binary; the child is killed on drop so a failed assertion leaks nothing.
struct Broker {
    child: Child,
    addr: SocketAddr,
    _dir: tempfile::TempDir,
}

impl Broker {
    fn start(shutdown_delay_secs: u64, drain_secs: u64) -> Self {
        let dir = tempfile::tempdir().expect("tmp");
        let ca_key = KeyPair::generate().expect("ca key");
        let mut ca = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca.distinguished_name = DistinguishedName::new();
        ca.distinguished_name.push(DnType::CommonName, "test-ca");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_cert = ca.self_signed(&ca_key).expect("ca");

        let mut server = CertificateParams::new(Vec::<String>::new()).expect("server params");
        server.distinguished_name = DistinguishedName::new();
        server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        server
            .subject_alt_names
            .push(SanType::DnsName("localhost".try_into().expect("dns")));
        let server_key = KeyPair::generate().expect("server key");
        let server_cert = server
            .signed_by(&server_key, &ca_cert, &ca_key)
            .expect("server cert");

        let p = |name: &str| dir.path().join(name);
        std::fs::write(p("tls.crt"), server_cert.pem()).expect("cert");
        std::fs::write(p("tls.key"), server_key.serialize_pem()).expect("key");
        std::fs::write(p("ca.crt"), ca_cert.pem()).expect("ca");
        std::fs::write(p("policy.json"), POLICY).expect("policy");

        let port = {
            let l = TcpListener::bind("127.0.0.1:0").expect("port");
            l.local_addr().expect("addr").port()
        };
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
        let child = Command::new(env!("CARGO_BIN_EXE_credential-broker"))
            .args(["--listen", &addr.to_string()])
            .arg("--policy")
            .arg(p("policy.json"))
            .arg("--tls-cert")
            .arg(p("tls.crt"))
            .arg("--tls-key")
            .arg(p("tls.key"))
            .arg("--client-ca")
            .arg(p("ca.crt"))
            .arg("--audit-log")
            .arg(p("audit.jsonl"))
            .args(["--shutdown-delay-secs", &shutdown_delay_secs.to_string()])
            .args(["--drain-secs", &drain_secs.to_string()])
            .args(["--policy-poll-secs", "0"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn broker");
        let mut broker = Self {
            child,
            addr,
            _dir: dir,
        };
        broker.wait_listening();
        broker
    }

    fn wait_listening(&mut self) {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(20) {
            if let Ok(Some(status)) = self.child.try_wait() {
                panic!("broker exited early: {status}; stderr: {}", self.stderr());
            }
            if TcpStream::connect_timeout(&self.addr, Duration::from_millis(200)).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("broker never listened on {}", self.addr);
    }

    fn sigterm(&self) {
        // SAFETY: kill(2) on our own child with SIGTERM.
        let rc = unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
        assert_eq!(rc, 0, "kill(SIGTERM) failed");
    }

    fn stderr(&mut self) -> String {
        let mut text = String::new();
        if let Some(mut err) = self.child.stderr.take() {
            let _ = err.read_to_string(&mut text);
        }
        text
    }

    /// Waits up to `limit` for exit; returns the status and how long it took.
    fn wait_exit(&mut self, limit: Duration) -> (std::process::ExitStatus, Duration) {
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                return (status, start.elapsed());
            }
            assert!(
                start.elapsed() < limit,
                "broker still running after {limit:?}"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn sigterm_should_keep_serving_for_the_delay_then_drain_and_exit_zero() {
    let mut broker = Broker::start(2, 2);
    let sent = Instant::now();
    broker.sigterm();

    // Inside the delay window the listener must still accept (endpoint removal is propagating).
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        TcpStream::connect_timeout(&broker.addr, Duration::from_millis(500)).is_ok(),
        "listener closed during the shutdown delay"
    );

    let (status, _) = broker.wait_exit(Duration::from_secs(10));
    let total = sent.elapsed();
    assert!(status.success(), "unclean exit: {status}");
    assert!(
        total >= Duration::from_millis(1_800),
        "exited before the shutdown delay: {total:?}"
    );
    assert!(total < Duration::from_secs(8), "slow exit: {total:?}");

    let stderr = broker.stderr();
    assert!(
        stderr.contains("SIGTERM received"),
        "no drain log: {stderr}"
    );
    assert!(
        TcpStream::connect_timeout(&broker.addr, Duration::from_millis(500)).is_err(),
        "listener still open after exit"
    );
}

#[test]
fn startup_should_log_that_it_is_listening() {
    let mut broker = Broker::start(0, 1);
    broker.sigterm();
    broker.wait_exit(Duration::from_secs(10));
    let stderr = broker.stderr();
    assert!(
        stderr.contains("credential-broker listening"),
        "the log subscriber is not installed or the listen line is gone: {stderr}"
    );
}
