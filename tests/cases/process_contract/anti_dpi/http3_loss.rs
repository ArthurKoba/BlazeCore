use std::{collections::HashMap, io::ErrorKind, net::SocketAddr, path::Path, time::Duration};

use serde_json::{Value, json};
use tokio::{net::UdpSocket, process::Command, sync::Notify};
use tokio_util::sync::CancellationToken;

use super::{PROTECTED, Process, Reply, origin, serve_probe};

const MAX_INITIAL_SIGNATURES: usize = 32;

#[derive(Debug)]
struct RelayStats {
    dropped_initials: usize,
    forwarded_repeats: usize,
    origin_replied: bool,
}

#[derive(Default)]
struct InitialLoss {
    client: Option<SocketAddr>,
    origin_replied: bool,
    seen: HashMap<Vec<u8>, usize>,
    drop_count: usize,
    forwarded: usize,
}

impl InitialLoss {
    fn stats(self) -> RelayStats {
        RelayStats {
            dropped_initials: self.seen.len(),
            forwarded_repeats: self.forwarded,
            origin_replied: self.origin_replied,
        }
    }

    fn admit_initial(&mut self, packet: &[u8]) -> bool {
        // Header protection leaves the QUIC v1 long-header type and version visible.
        if !matches!(packet, [first, 0, 0, 0, 1, ..] if first & 0xf0 == 0xc0 && packet.len() >= 1200)
        {
            return false;
        }
        if let Some(arrivals) = self.seen.get_mut(packet) {
            let recovered = *arrivals == self.drop_count;
            *arrivals += 1;
            self.forwarded += usize::from(recovered);
            return recovered;
        }
        assert!(self.seen.len() < MAX_INITIAL_SIGNATURES);
        self.seen.insert(packet.to_vec(), 1);
        false
    }

    fn destination(
        &mut self,
        packet: &[u8],
        source: SocketAddr,
        origin: SocketAddr,
    ) -> Option<SocketAddr> {
        if source == origin {
            self.origin_replied = true;
            return self.client;
        }
        assert_eq!(*self.client.get_or_insert(source), source);
        (self.origin_replied || self.admit_initial(packet)).then_some(origin)
    }
}

async fn relay(
    socket: UdpSocket,
    origin: SocketAddr,
    done: &CancellationToken,
    drop_count: usize,
) -> RelayStats {
    let mut state = InitialLoss {
        drop_count,
        ..InitialLoss::default()
    };
    let mut buffer = [0; 2048];
    loop {
        let received = tokio::select! {
            biased;
            _ = done.cancelled() => return state.stats(),
            _received = socket.recv_from(&mut buffer) => _received,
        };
        let (length, source) = match received {
            Ok(datagram) => datagram,
            // Windows can surface ICMP from a closed UDP destination on the next read.
            Err(error)
                if error.kind() == ErrorKind::ConnectionReset
                    && (state.origin_replied || done.is_cancelled()) =>
            {
                continue;
            }
            Err(error) => panic!("HTTP/3 loss relay receive failed ({error})"),
        };
        let packet = &buffer[..length];
        if let Some(destination) = state.destination(packet, source, origin) {
            socket.send_to(packet, destination).await.unwrap();
        }
    }
}

fn stand(listeners: [SocketAddr; 2], relays: [SocketAddr; 2], repeat: Value) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {"repeat": repeat}}},
        {
            "address": listeners[0],
            "protocol": {"type": "socks"},
            "rules": [{"conditions": {"network": "udp"}, "override_address": relays[0]}],
        },
        {
            "address": listeners[1],
            "protocol": {"type": "socks"},
            "rules": [{
                "conditions": {"network": "udp"},
                "override_address": relays[1],
                "anti_dpi": "repeat",
            }],
        },
    ])
}

async fn run_probe(
    listeners: [SocketAddr; 2],
    ca: &Path,
    origin: &quinn::Endpoint,
    [baseline, strategy]: [UdpSocket; 2],
    drop_count: usize,
) -> (Value, RelayStats, RelayStats) {
    let origin_addr = origin.local_addr().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_blazecore"));
    command
        .args([
            "probe-anti-dpi",
            "--http3",
            "--get",
            &format!(
                "https://{PROTECTED}:{}/test?phase=http3",
                origin_addr.port()
            ),
            &listeners[0].to_string(),
            &listeners[1].to_string(),
        ])
        .arg(ca)
        .kill_on_drop(true);
    let done = CancellationToken::new();
    let probe_done = Notify::new();
    let server = async {
        tokio::select! {
            _ = done.cancelled() => {},
            _ = serve_probe(origin, Reply::Get(Some(b"data")), &probe_done) => {},
        }
    };
    let (output, (), baseline, strategy) = tokio::time::timeout(Duration::from_secs(13), async {
        tokio::join!(
            async {
                let output = command.output().await;
                done.cancel();
                probe_done.notify_one();
                output.unwrap()
            },
            server,
            relay(baseline, origin_addr, &done, drop_count),
            relay(strategy, origin_addr, &done, drop_count),
        )
    })
    .await
    .expect("HTTP/3 loss comparison did not finish");
    assert!(
        output.status.success(),
        "HTTP/3 probe failed: {output:?}; baseline {baseline:?}; strategy {strategy:?}"
    );
    let report = serde_json::from_slice(&output.stdout).unwrap();
    (report, baseline, strategy)
}

#[tokio::test]
async fn anti_dpi_probe_http3_repeat_recovers_get_after_initial_loss() {
    check_http3_initial_loss(json!({"strategy": "quic_initial_repeat"}), 1).await;
}

#[tokio::test]
async fn anti_dpi_probe_http3_repeat_recovers_get_after_two_initial_losses() {
    check_http3_initial_loss(
        json!({"strategy": "quic_initial_repeat", "repeat_copies": 2}),
        2,
    )
    .await;
}

async fn check_http3_initial_loss(repeat: Value, drop_count: usize) {
    let (origin, ca) = origin();
    let sockets = [
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ];
    let reservations = [
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
    ];
    let listeners = reservations
        .each_ref()
        .map(|socket| socket.local_addr().unwrap());
    let relays = sockets
        .each_ref()
        .map(|socket| socket.local_addr().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("stand.yaml");
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&config, stand(listeners, relays, repeat).to_string()).unwrap();
    std::fs::write(&ca_path, ca).unwrap();
    drop(reservations);
    let mut proxy = Process::start(&config, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;

    let (report, baseline, strategy) =
        run_probe(listeners, &ca_path, &origin, sockets, drop_count).await;
    assert_loss_comparison(&report, &baseline, &strategy);
}

fn assert_loss_comparison(report: &Value, baseline: &RelayStats, strategy: &RelayStats) {
    assert_eq!(report["transport"], "http3");
    assert!(report["baseline"]["status"].is_null(), "{report}");
    assert_eq!(
        report["baseline"]["failed_phase"], "quic_handshake",
        "{report}"
    );
    assert!(report["baseline"]["error"].is_string(), "{report}");
    assert!(baseline.dropped_initials >= 1, "{baseline:?}");
    assert_eq!(baseline.forwarded_repeats, 0, "{baseline:?}");
    assert!(!baseline.origin_replied, "{baseline:?}");
    assert_eq!(report["strategy"]["status"], 200, "{report}");
    assert_eq!(report["strategy"]["body_bytes"], 4, "{report}");
    assert!(report["strategy"]["error"].is_null(), "{report}");
    assert!(strategy.dropped_initials >= 1, "{strategy:?}");
    assert!(strategy.forwarded_repeats >= 1, "{strategy:?}");
    assert!(strategy.origin_replied, "{strategy:?}");
}
