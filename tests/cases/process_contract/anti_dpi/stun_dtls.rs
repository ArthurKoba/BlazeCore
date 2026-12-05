use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UdpSocket;
use tokio::process::{Child, ChildStdout, Command};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::super::quic_relay::bridge_socks_observed;
use super::{
    Process, Socks5UdpAssociation, SocksDestination, binding_exchange, binding_packet,
    encode_udp_datagram, replace_config,
};

#[path = "srtp_fixture.rs"]
mod srtp_fixture;

use srtp_fixture::{Role, protect, unprotect};

const LOOPBACK: &str = "127.0.0.1";
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(20);
const SRTP_OPTIONS: &[&str] = &[
    "-use_srtp",
    "SRTP_AEAD_AES_128_GCM",
    "-keymatexport",
    "EXTRACTOR-dtls_srtp",
    "-keymatexportlen",
    "56",
];

fn openssl_command(executable: &Path) -> Command {
    let mut command = Command::new(executable);
    command
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    command
}

fn start_server(executable: &Path, listen: SocketAddr, cert: &Path, key: &Path) -> Child {
    assert!(listen.ip().is_loopback() && listen.port() != 0);
    openssl_command(executable)
        .args([
            "s_server", "-dtls1_2", "-ign_eof", "-naccept", "1", "-mtu", "1200", "-accept",
        ])
        .arg(listen.to_string())
        .args(SRTP_OPTIONS)
        .arg("-cert")
        .arg(cert)
        .arg("-key")
        .arg(key)
        .spawn()
        .expect("start the owned OpenSSL DTLS server")
}

fn start_client(executable: &Path, bind: SocketAddr, relay: SocketAddr, ca: &Path) -> Child {
    for address in [bind, relay] {
        assert!(address.ip().is_loopback() && address.port() != 0);
    }
    openssl_command(executable)
        .args(["s_client", "-dtls1_2", "-ign_eof", "-mtu", "1200", "-bind"])
        .arg(bind.to_string())
        .arg("-connect")
        .arg(relay.to_string())
        .args(SRTP_OPTIONS)
        .args([
            "-servername",
            "localhost",
            "-verify_hostname",
            "localhost",
            "-verify_return_error",
            "-no-CApath",
            "-no-CAstore",
            "-CAfile",
        ])
        .arg(ca)
        .spawn()
        .expect("start the owned, certificate-verifying OpenSSL DTLS client")
}

async fn relay_dtls(
    origin: &UdpSocket,
    backend: &UdpSocket,
    stun_peer: SocketAddr,
    done: &CancellationToken,
) {
    assert!(origin.local_addr().unwrap().ip().is_loopback());
    assert!(backend.peer_addr().unwrap().ip().is_loopback());
    assert!(stun_peer.ip().is_loopback());
    let mut incoming = [0; 4096];
    let mut reply = [0; 4096];
    let mut server_replied = false;
    loop {
        tokio::select! {
            biased;
            _ = done.cancelled() => return,
            _received = origin.recv_from(&mut incoming) => {
                let (length, peer) = _received.unwrap();
                assert_eq!(peer, stun_peer, "STUN and DTLS use the same native Direct socket");
                send_to_dtls_backend(backend, &incoming[..length], server_replied).await;
            }
            _received = backend.recv(&mut reply) => {
                if let Some(length) = startup_udp_result(_received, server_replied) {
                    server_replied = true;
                    assert_eq!(origin.send_to(&reply[..length], stun_peer).await.unwrap(), length);
                }
            }
        }
    }
}

async fn send_to_dtls_backend(backend: &UdpSocket, packet: &[u8], server_replied: bool) {
    assert!(matches!(packet, [20..=24, 0xfe, 0xff | 0xfd, ..]));
    if let Some(sent) = startup_udp_result(backend.send(packet).await, server_replied) {
        assert_eq!(sent, packet.len());
    }
}

fn startup_udp_result(result: io::Result<usize>, server_replied: bool) -> Option<usize> {
    // The OpenSSL process may bind after the client's first DTLS flight.
    // The client retransmits within the outer deadline.
    match result {
        Err(ref error)
            if !server_replied
                && matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
                ) =>
        {
            None
        }
        result => Some(result.expect("exchange DTLS with the owned server")),
    }
}

const MAX_OPENSSL_LINE: u64 = 4096;
const MAX_OPENSSL_LINES: usize = 256;

async fn read_openssl_line(output: &mut BufReader<ChildStdout>, line: &mut Vec<u8>) {
    line.fill(0);
    line.clear();
    let read = output
        .take(MAX_OPENSSL_LINE)
        .read_until(b'\n', line)
        .await
        .expect("read owned OpenSSL stdout");
    assert!(
        read > 0 && line.ends_with(b"\n"),
        "invalid OpenSSL output line"
    );
}

fn decode_export(hex: &[u8]) -> Option<[u8; 56]> {
    if hex.len() != 112 {
        return None;
    }
    let mut output = [0; 56];
    for (byte, digits) in output.iter_mut().zip(hex.as_chunks::<2>().0) {
        let high = char::from(digits[0]).to_digit(16)? as u8;
        let low = char::from(digits[1]).to_digit(16)? as u8;
        *byte = (high << 4) | low;
    }
    Some(output)
}

async fn read_export(output: &mut BufReader<ChildStdout>, verify_client: bool) -> [u8; 56] {
    let mut line = Vec::new();
    let mut profile = false;
    let mut dtls = false;
    let mut verified = false;
    for _ in 0..MAX_OPENSSL_LINES {
        read_openssl_line(output, &mut line).await;
        let display = line.trim_ascii();
        profile |= display == b"SRTP Extension negotiated, profile=SRTP_AEAD_AES_128_GCM";
        dtls |= display.starts_with(b"Protocol") && display.ends_with(b": DTLSv1.2");
        verified |= display == b"Verify return code: 0 (ok)";
        if let Some(hex) = display.strip_prefix(b"Keying material: ") {
            let export = decode_export(hex);
            line.fill(0);
            assert!(profile, "AES-128-GCM SRTP profile was not confirmed");
            assert!(
                !verify_client || (dtls && verified),
                "DTLS certificate verification missing"
            );
            return export.expect("missing or malformed OpenSSL DTLS-SRTP exporter");
        }
    }
    panic!("OpenSSL did not produce the DTLS-SRTP exporter");
}

async fn read_app_line(output: &mut BufReader<ChildStdout>, expected: &[u8]) {
    let mut line = Vec::new();
    for _ in 0..MAX_OPENSSL_LINES {
        read_openssl_line(output, &mut line).await;
        if line.starts_with(b"owned-dtls-") {
            assert!(line == expected, "DTLS application bytes changed");
            return;
        }
    }
    panic!("missing DTLS application data");
}

async fn roundtrip(
    client: &mut Child,
    server: &mut Child,
    done: &CancellationToken,
) -> ([u8; 56], [u8; 56]) {
    const REQUEST: &[u8] = b"owned-dtls-request\n";
    const RESPONSE: &[u8] = b"owned-dtls-response\n";
    let mut client_output = BufReader::new(client.stdout.take().unwrap());
    let mut server_output = BufReader::new(server.stdout.take().unwrap());
    let (client_export, server_export) = tokio::join!(
        read_export(&mut client_output, true),
        read_export(&mut server_output, false),
    );
    assert!(
        client_export == server_export,
        "independent DTLS-SRTP exporters disagree"
    );
    let input = client.stdin.as_mut().unwrap();
    input.write_all(REQUEST).await.unwrap();
    input.flush().await.unwrap();
    read_app_line(&mut server_output, REQUEST).await;
    let input = server.stdin.as_mut().unwrap();
    input.write_all(RESPONSE).await.unwrap();
    input.flush().await.unwrap();
    read_app_line(&mut client_output, RESPONSE).await;
    done.cancel();
    (client_export, server_export)
}

async fn receive_media(socket: &UdpSocket, sender: SocketAddr, prefix: &[u8]) -> Vec<u8> {
    let mut buffer = [0; 4096];
    loop {
        let (length, source) = socket.recv_from(&mut buffer).await.unwrap();
        assert_eq!(source, sender, "SRTP must use the existing UDP tuple");
        let packet = buffer[..length]
            .strip_prefix(prefix)
            .expect("exact UDP target in the SOCKS response");
        if !matches!(packet, [20..=24, 0xfe, 0xff | 0xfd, ..]) {
            return packet.to_vec();
        }
        // A final DTLS record accepted before stopping the bridge may still be queued.
    }
}

async fn exchange_srtp(
    origin: &UdpSocket,
    association: &Socks5UdpAssociation,
    peer: SocketAddr,
    client_export: &[u8; 56],
    server_export: &[u8; 56],
) {
    const CLIENT_HEADER: [u8; 12] = [0x80, 96, 0, 1, 0, 0, 0, 5, 0x11, 0x22, 0x33, 0x44];
    const SERVER_HEADER: [u8; 12] = [0x80, 97, 0, 2, 0, 0, 0, 9, 0x55, 0x66, 0x77, 0x88];
    const CLIENT_MEDIA: &[u8] = b"client test media";
    const SERVER_MEDIA: &[u8] = b"server test media";

    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    let header = encode_udp_datagram(&target, &[]).unwrap();
    let protected = protect(client_export, Role::Client, CLIENT_HEADER, CLIENT_MEDIA);
    let request = encode_udp_datagram(&target, &protected).unwrap();
    let sent = association
        .socket()
        .send_to(&request, association.relay_addr())
        .await
        .unwrap();
    assert_eq!(sent, request.len());
    let received = receive_media(origin, peer, &[]).await;
    assert!(
        received == protected,
        "SOCKS egress changed the client SRTP datagram"
    );
    let plaintext = unprotect(server_export, Role::Client, &received)
        .expect("server authenticates the client SRTP datagram");
    assert!(
        plaintext.0 == CLIENT_HEADER && plaintext.1 == CLIENT_MEDIA,
        "server recovered different client media"
    );

    let protected = protect(server_export, Role::Server, SERVER_HEADER, SERVER_MEDIA);
    assert_eq!(
        origin.send_to(&protected, peer).await.unwrap(),
        protected.len()
    );
    let received = receive_media(association.socket(), association.relay_addr(), &header).await;
    assert!(
        received == protected,
        "SOCKS ingress changed the server SRTP datagram"
    );
    let plaintext = unprotect(client_export, Role::Server, &received)
        .expect("client authenticates the server SRTP datagram");
    assert!(
        plaintext.0 == SERVER_HEADER && plaintext.1 == SERVER_MEDIA,
        "client recovered different server media"
    );
}

async fn assert_unclassified_dtls_is_blocked(
    origin: &UdpSocket,
    proxy: SocketAddr,
    admitted_peer: SocketAddr,
    first_dtls: &[u8],
) {
    let fresh = Socks5UdpAssociation::connect(LOOPBACK, proxy.port())
        .await
        .unwrap();
    let target = SocksDestination::Ip(origin.local_addr().unwrap());
    let packet = encode_udp_datagram(&target, first_dtls).unwrap();
    assert_eq!(
        fresh
            .socket()
            .send_to(&packet, fresh.relay_addr())
            .await
            .unwrap(),
        packet.len(),
    );
    let mut pending = [0; 4096];
    assert!(
        timeout(Duration::from_millis(300), async {
            loop {
                let (_, sender) = origin.recv_from(&mut pending).await.unwrap();
                assert_eq!(
                    sender, admitted_peer,
                    "fresh association bypassed the catch-all rule"
                );
            }
        })
        .await
        .is_err()
    );
}

#[tokio::test]
#[ignore = "requires an explicit absolute BLAZECORE_TEST_OPENSSL path to OpenSSL 3"]
async fn anti_dpi_stun_binding_keeps_one_flow_for_verified_dtls_srtp() {
    let executable = PathBuf::from(
        std::env::var_os("BLAZECORE_TEST_OPENSSL").expect("set BLAZECORE_TEST_OPENSSL"),
    );
    assert!(executable.is_absolute() && executable.is_file());

    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

    let reservation = std::net::TcpListener::bind((LOOPBACK, 0)).unwrap();
    let proxy = reservation.local_addr().unwrap();
    let config = json!([
        {"global_settings": {"anti_dpi_profiles": {
            "binding": {"strategy": "stun_binding_repeat", "repeat_copies": 2}
        }}},
        {"client_group": "stun-direct", "client_chain": "direct",
         "anti_dpi": {"udp": {"stun": "binding", "unmatched": "reject"}}},
        {"address": proxy, "protocol": {"type": "socks"}, "sniff": false, "rules": [
            {"conditions": {"protocol": "stun"}, "client_chain": "stun-direct"},
            {"conditions": {"any_destination": true}, "action": "block"}
        ]}
    ]);
    let config_path = dir.path().join("config.yaml");
    replace_config(&config_path, &config);
    drop(reservation);
    let mut core = Process::start(&config_path, &["--no-reload"]);
    core.wait_for("Servers ready").await;

    timeout(EXCHANGE_TIMEOUT, async {
        let origin = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
        let backend = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
        let client_bridge = UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
        let server_reservation = std::net::UdpSocket::bind((LOOPBACK, 0)).unwrap();
        let client_reservation = std::net::UdpSocket::bind((LOOPBACK, 0)).unwrap();
        let server_addr = server_reservation.local_addr().unwrap();
        let client_addr = client_reservation.local_addr().unwrap();
        drop(server_reservation);
        let mut server = start_server(&executable, server_addr, &cert_path, &key_path);
        backend.connect(server_addr).await.unwrap();

        let association = Socks5UdpAssociation::connect(LOOPBACK, proxy.port())
            .await
            .unwrap();
        let binding = binding_packet(0x0001, b"binding-dtls");
        let stun_peer = binding_exchange(&origin, &association, &binding, 3).await;
        drop(client_reservation);
        let mut client = start_client(
            &executable,
            client_addr,
            client_bridge.local_addr().unwrap(),
            &cert_path,
        );

        let done = CancellationToken::new();
        let mut first_dtls = None;
        let (_, _, (client_export, server_export)) = tokio::join!(
            bridge_socks_observed(
                &client_bridge,
                client_addr,
                &association,
                origin.local_addr().unwrap(),
                &done,
                |packet| {
                    first_dtls.get_or_insert_with(|| packet.to_vec());
                },
            ),
            relay_dtls(&origin, &backend, stun_peer, &done),
            roundtrip(&mut client, &mut server, &done),
        );
        client.kill().await.unwrap();
        server.kill().await.unwrap();
        exchange_srtp(
            &origin,
            &association,
            stun_peer,
            &client_export,
            &server_export,
        )
        .await;
        assert_unclassified_dtls_is_blocked(&origin, proxy, stun_peer, &first_dtls.unwrap()).await;
    })
    .await
    .expect("STUN, certificate-verified DTLS and SRTP on one SOCKS association");
}
