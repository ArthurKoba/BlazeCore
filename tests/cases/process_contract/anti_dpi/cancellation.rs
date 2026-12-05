use std::{
    io::ErrorKind,
    net::{Ipv4Addr, SocketAddr},
    process::Stdio,
    time::Duration,
};

use blazecore_test_support::socks5::{Socks5UdpAssociation, SocksDestination};
use blazecore_test_support::test_servers::start_udp_echo_server_with_suffix;
use serde_json::{Value, json};
use tokio::{net::UdpSocket, process::Command, time::timeout};

use super::{PROTECTED, Process};

const STEP_TIMEOUT: Duration = Duration::from_secs(3);

fn stand(listeners: [SocketAddr; 2], silent: SocketAddr, echo: SocketAddr) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {"repeat": {"strategy": "quic_initial_repeat"}}}},
        {
            "address": listeners[0],
            "protocol": {"type": "socks"},
            "rules": [
                {
                    "conditions": {"domain": [PROTECTED]},
                    "override_address": silent,
                    "anti_dpi": "repeat",
                },
                {"conditions": {"network": "udp"}, "override_address": echo},
            ],
        },
        {
            "address": listeners[1],
            "protocol": {"type": "socks"},
            "rules": [{"conditions": {"any_destination": true}, "action": "block"}],
        },
    ])
}

pub(super) async fn observe_initial_repeat(silent: &UdpSocket) -> SocketAddr {
    let mut first = [0; 2048];
    let mut second = [0; 2048];
    let (length, peer) = silent.recv_from(&mut first).await.unwrap();
    assert!(matches!(
        &first[..length],
        [header, 0, 0, 0, 1, ..] if header & 0xf0 == 0xc0 && length >= 1200
    ));
    let (repeat_length, repeat_peer) = silent.recv_from(&mut second).await.unwrap();
    assert_eq!(repeat_peer, peer);
    assert_eq!(&second[..repeat_length], &first[..length]);
    peer
}

async fn cancel_during_quic_handshake(
    listeners: [SocketAddr; 2],
    silent: &UdpSocket,
) -> SocketAddr {
    let target = format!(
        "https://{PROTECTED}:{}/cancel",
        silent.local_addr().unwrap().port()
    );
    let mut probe = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args([
            "probe-anti-dpi",
            "--http3",
            "--get",
            &target,
            &listeners[0].to_string(),
            &listeners[1].to_string(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let peer = timeout(STEP_TIMEOUT, observe_initial_repeat(silent))
        .await
        .expect("the repeating SOCKS route did not send a QUIC Initial");
    // Direct egress owns the wildcard bind. The origin only observes its loopback source address.
    let bind_address = SocketAddr::from((Ipv4Addr::UNSPECIFIED, peer.port()));
    let error = UdpSocket::bind(bind_address)
        .await
        .expect_err("the active outbound socket should still own its local address");
    assert_eq!(error.kind(), ErrorKind::AddrInUse);
    assert!(
        probe.try_wait().unwrap().is_none(),
        "the probe already exited"
    );
    timeout(STEP_TIMEOUT, probe.kill())
        .await
        .expect("the probe did not exit after cancellation")
        .unwrap();
    bind_address
}

pub(super) async fn bind_after_release(address: SocketAddr) -> UdpSocket {
    timeout(STEP_TIMEOUT, async {
        loop {
            match UdpSocket::bind(address).await {
                Ok(socket) => return socket,
                Err(error) if error.kind() == ErrorKind::AddrInUse => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(error) => panic!("checking the cancelled outbound socket ({error})"),
            }
        }
    })
    .await
    .expect("the cancelled SOCKS association did not release its outbound socket")
}

async fn confirm_healthy_association(listener: SocketAddr, echo: SocketAddr) {
    let association = timeout(
        STEP_TIMEOUT,
        Socks5UdpAssociation::connect("127.0.0.1", listener.port()),
    )
    .await
    .expect("could not open a new SOCKS UDP association")
    .unwrap();
    let reply = association
        .send_to_with_timeout(SocksDestination::Ip(echo), b"still alive", STEP_TIMEOUT)
        .await
        .unwrap();
    assert_eq!(reply, b"still alive/echo");
}

#[tokio::test]
async fn anti_dpi_cancelling_http3_probe_releases_socks_outbound_socket() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"/echo")
        .await
        .unwrap();
    let reservations = [
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
        std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
    ];
    let listeners = reservations
        .each_ref()
        .map(|socket| socket.local_addr().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("stand.yaml");
    let config = stand(listeners, silent.local_addr().unwrap(), echo.local_addr());
    std::fs::write(&path, config.to_string()).unwrap();
    drop(reservations);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;

    let bind_address = cancel_during_quic_handshake(listeners, &silent).await;
    let _released = bind_after_release(bind_address).await;
    confirm_healthy_association(listeners[0], echo.local_addr()).await;
}
