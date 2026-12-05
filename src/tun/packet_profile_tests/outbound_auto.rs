use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};

use serde_json::json;
use tokio::{net::UdpSocket, sync::Notify, time::timeout};

use crate::ip_stack::{
    packet::PacketBuffer,
    udp_packet::{build_udp_packet, parse_udp_packet},
};

use super::{PacketRelay, STEP_TIMEOUT, udp::quinn_initial};

const REPLY: &[u8] = b"packet-flow reply";

fn http3_origin() -> (quinn::Endpoint, String) {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], key.into())
    .unwrap();
    tls.alpn_protocols.push(b"h3".to_vec());
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let endpoint = quinn::Endpoint::server(server, (Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    (endpoint, cert.cert.pem())
}

async fn serve_probe(origin: &quinn::Endpoint, done: &Notify) {
    let connection = origin.accept().await.unwrap().await.unwrap();
    let mut driver = h3::server::Connection::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    let request = driver.accept().await.unwrap().unwrap();
    let (request, mut stream) = request.resolve_request().await.unwrap();
    assert_eq!(request.method(), http::Method::GET);
    assert_eq!(request.uri().path(), "/probe");
    stream.send_response(http::Response::new(())).await.unwrap();
    stream
        .send_data(bytes::Bytes::from_static(b"verified"))
        .await
        .unwrap();
    stream.finish().await.unwrap();
    done.notified().await;
}

async fn check_selected_initial(gateway: &UdpSocket, origin: SocketAddr, initial: &[u8]) {
    let mut buffer = [0; 4096];
    let (length, probe) = gateway.recv_from(&mut buffer).await.unwrap();
    assert_ne!(
        &buffer[..length],
        initial,
        "the caller must wait for real probe evidence"
    );
    gateway.send_to(&buffer[..length], origin).await.unwrap();

    let caller = loop {
        let (length, sender) = gateway.recv_from(&mut buffer).await.unwrap();
        let next = match sender {
            sender if sender == origin => probe,
            sender if sender == probe => origin,
            _ => {
                assert_eq!(&buffer[..length], initial);
                break sender;
            }
        };
        gateway.send_to(&buffer[..length], next).await.unwrap();
    };
    loop {
        let (length, sender) = gateway.recv_from(&mut buffer).await.unwrap();
        if sender == caller {
            assert_eq!(
                &buffer[..length],
                initial,
                "the selected profile must repeat the PacketIo Initial"
            );
            gateway.send_to(REPLY, caller).await.unwrap();
            break;
        }
        assert!(sender == origin || sender == probe);
    }
}

#[tokio::test]
async fn packet_flow_uses_the_same_automatic_quic_profile_after_verified_http3() {
    let (origin, ca) = http3_origin();
    let gateway = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let destination = gateway.local_addr().unwrap();
    let source = "192.0.2.2:41001".parse().unwrap();
    let mut relay = PacketRelay::start_with_entries(
        json!({"repeat": {"strategy": "quic_initial_repeat"}}),
        json!([{
            "conditions": {"network": "udp"},
            "anti_dpi_auto": {
                "target": format!("https://{destination}/probe"),
                "transport": "http3",
                "profiles": ["repeat"],
                "ca_pem": "probe-ca",
            },
        }, "block-all"]),
        false,
        [json!({"pem": "probe-ca", "data": ca})],
    )
    .await;
    let initial = quinn_initial().await;
    let done = Notify::new();
    relay.send(&build_udp_packet(&initial, source, destination).unwrap());
    let result = timeout(STEP_TIMEOUT, async {
        tokio::join!(
            serve_probe(&origin, &done),
            check_selected_initial(&gateway, origin.local_addr().unwrap(), &initial),
            async {
                let wire = relay.recv().await;
                let (payload, sender, target) =
                    parse_udp_packet(PacketBuffer::copy_from_slice(&wire)).unwrap();
                assert_eq!((sender, target), (destination, source));
                assert_eq!(&payload[..], REPLY);
                done.notify_one();
            },
        );
    })
    .await;
    relay.stop().await;
    result.expect("the verified automatic QUIC route did not relay the PacketIo response");
}
