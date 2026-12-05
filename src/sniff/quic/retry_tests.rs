use super::{Initial, Inspection, RepeatInitial, RepeatProgress, RetryOriginal, Version};
use std::sync::Arc;
use std::time::{Duration, Instant};

const ORIGINAL_DESTINATION: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
const RETRY_SOURCE: [u8; 8] = [0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5];

// Protected Retry packets from RFC 9001 Appendix A.4 and RFC 9369 Appendix A.4.
const V1_RETRY: &str = "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba";
const V2_RETRY: &str = "cf6b3343cf0008f067a5502a4262b5746f6b656ec8646ce8bfe33952d955543665dcc7b6";

fn decode_hex(vector: &str) -> Vec<u8> {
    assert!(vector.len().is_multiple_of(2));
    let (pairs, _) = vector.as_bytes().as_chunks::<2>();
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn retry_integrity_matches_published_v1_and_v2_vectors() {
    for (version, vector) in [(Version::V1, V1_RETRY), (Version::V2, V2_RETRY)] {
        let packet = decode_hex(vector);
        let original = RetryOriginal {
            destination_id: ORIGINAL_DESTINATION.into(),
            source_id: Box::default(),
            version,
        };

        let hint = original
            .follow_hint(&packet)
            .expect("RFC Retry was rejected");
        assert_eq!(hint.destination_id.as_ref(), RETRY_SOURCE.as_slice());
        assert_eq!(hint.token.as_ref(), b"token");

        let mut corrupted = packet.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        let mut observed = None;
        assert!(original.observe_retry(&corrupted, &mut observed));
        assert!(observed.is_none());

        for unsupported in [0_u32, 0xdead_beef] {
            let mut unknown_version = packet.clone();
            unknown_version[1..5].copy_from_slice(&unsupported.to_be_bytes());
            assert!(!original.observe_retry(&unknown_version, &mut observed));
            assert!(observed.is_none());
        }

        assert!(original.observe_retry(&packet, &mut observed));
        assert!(observed.is_some());

        let mut wrong_destination = ORIGINAL_DESTINATION;
        wrong_destination[0] ^= 1;
        let wrong_original = RetryOriginal {
            destination_id: wrong_destination.into(),
            ..original
        };
        assert!(wrong_original.follow_hint(&packet).is_none());
    }
}

#[test]
fn published_v2_client_initial_contains_sni_and_is_eligible_for_repeat() {
    let packet = blazecore_test_support::quic::rfc9369_v2_client_initial();
    assert_eq!(packet.len(), 1200);
    let initial = Initial::parse(&packet).expect("RFC Client Initial was rejected");
    assert!(matches!(initial.version, Version::V2));
    let Inspection::Complete(Some(hostname)) = initial.inspect() else {
        panic!("expected a complete ClientHello with an SNI hostname");
    };
    assert_eq!(hostname, "example.com");
    assert!(matches!(
        RepeatInitial::start(&packet),
        Some(RepeatProgress::Complete { repeat: true })
    ));

    let cold = RetryOriginal::from_cold_initial(&packet).expect("expected an original Initial");
    let retry = decode_hex(V2_RETRY);
    assert!(cold.follow_hint(&retry).is_some());
}

pub(super) fn stale_token_retry_exchange() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    const HOST: &str = "quic.test";
    const STALE_TOKEN: &[u8] = b"stale cached address token";
    let cert = rcgen::generate_simple_self_signed(vec![HOST.into()]).unwrap();
    let certificate = cert.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let server =
        quinn::ServerConfig::with_single_cert(vec![certificate.clone()], key.into()).unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519);
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .initial_mtu(1200)
        .min_mtu(1200)
        .mtu_discovery_config(None);
    let tokens = Arc::new(quinn_proto::TokenMemoryCache::new(1, 1));
    quinn_proto::TokenStore::insert(&*tokens, HOST, bytes::Bytes::from_static(STALE_TOKEN));
    config
        .version(1)
        .transport_config(Arc::new(transport))
        .token_store(tokens);

    let mut endpoint_config = quinn::EndpointConfig::default();
    endpoint_config.grease_quic_bit(false);
    let endpoint_config = Arc::new(endpoint_config);
    let mut client = quinn_proto::Endpoint::new(Arc::clone(&endpoint_config), None, false, None);
    let mut server =
        quinn_proto::Endpoint::new(endpoint_config, Some(Arc::new(server)), false, None);
    let origin = "127.0.0.1:4433".parse().unwrap();
    let sender = "127.0.0.1:4434".parse().unwrap();
    let now = Instant::now();
    let (_, mut connection) = client.connect(now, config, origin, HOST).unwrap();
    let cold = fixture_transmit(&mut connection, now);
    assert_eq!(Initial::parse(&cold).unwrap().token, STALE_TOKEN);

    let mut retry = Vec::new();
    let Some(quinn_proto::DatagramEvent::NewConnection(incoming)) =
        server.handle(now, sender, None, None, cold.as_slice().into(), &mut retry)
    else {
        panic!("the protected Initial must reach the server");
    };
    assert!(!incoming.remote_address_validated());
    assert_eq!(
        server.retry(incoming, &mut retry).unwrap().size,
        retry.len()
    );
    let next = now + Duration::from_millis(5);
    let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, event)) = client.handle(
        next,
        origin,
        None,
        None,
        retry.as_slice().into(),
        &mut Vec::new(),
    ) else {
        panic!("the Retry must reach the client connection");
    };
    connection.handle_event(event);
    let after = fixture_transmit(&mut connection, next);
    assert_eq!(
        Initial::parse(&after).unwrap().token,
        super::RetryPacket::parse(&retry).unwrap().token
    );
    (cold, retry, after)
}

fn fixture_transmit(connection: &mut quinn_proto::Connection, now: Instant) -> Vec<u8> {
    let mut bytes = Vec::new();
    let sent = connection.poll_transmit(now, 1, &mut bytes).unwrap();
    assert!(sent.segment_size.is_none());
    assert_eq!(sent.size, bytes.len());
    bytes
}
