use std::sync::Arc;

use crate::config::TlsFingerprint;
use rustls::{ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig};

#[test]
fn firefox_alias_selects_a_pinned_version() {
    for name in ["firefox", "firefox-148", "hellofirefox_148"] {
        assert_eq!(
            serde_yaml::from_str::<TlsFingerprint>(name).unwrap(),
            TlsFingerprint::parse("firefox-148").unwrap()
        );
    }
    assert_eq!(
        serde_yaml::from_str::<TlsFingerprint>("HelloFirefox_120").unwrap(),
        TlsFingerprint::parse("firefox-120").unwrap()
    );
    assert!(serde_yaml::from_str::<TlsFingerprint>("firefox-161").is_err());
}

#[test]
fn firefox_fingerprint_orders_the_hello_and_negotiates_the_second_share() {
    for (profile, order) in [
        (
            "firefox-120",
            vec![
                0, 23, 65281, 10, 11, 35, 16, 5, 34, 51, 43, 13, 45, 28, 65037,
            ],
        ),
        (
            "firefox-148",
            vec![
                0, 23, 65281, 10, 11, 16, 5, 34, 18, 51, 43, 13, 28, 27, 65037,
            ],
        ),
    ] {
        let (mut client, mut server) = verified_tls_pair(TlsFingerprint::parse(profile).unwrap());
        let mut hello = Vec::new();
        client.write_tls(&mut hello).unwrap();
        let (suites, extensions) = hello_shape(&hello);
        assert_eq!(&suites[..3], &[0x1301, 0x1303, 0x1302]);
        assert_eq!(extensions, order);

        server.read_tls(&mut hello.as_slice()).unwrap();
        server.process_new_packets().unwrap();
        finish_tls(&mut client, &mut server);
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::secp256r1
        );
    }
}

fn verified_tls_pair(profile: TlsFingerprint) -> (ClientConnection, rustls::ServerConnection) {
    let cert = rcgen::generate_simple_self_signed(vec!["cover.test".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut client = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    profile.apply(&mut client);

    let mut crypto = rustls::crypto::aws_lc_rs::default_provider();
    crypto.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1];
    let server = ServerConfig::builder_with_provider(Arc::new(crypto))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    (
        ClientConnection::new(Arc::new(client), "cover.test".try_into().unwrap()).unwrap(),
        rustls::ServerConnection::new(Arc::new(server)).unwrap(),
    )
}

fn finish_tls(client: &mut ClientConnection, server: &mut rustls::ServerConnection) {
    for _ in 0..8 {
        let mut wire = Vec::new();
        server.write_tls(&mut wire).unwrap();
        client.read_tls(&mut wire.as_slice()).unwrap();
        client.process_new_packets().unwrap();
        wire.clear();
        client.write_tls(&mut wire).unwrap();
        server.read_tls(&mut wire.as_slice()).unwrap();
        server.process_new_packets().unwrap();
        if !client.is_handshaking() && !server.is_handshaking() {
            return;
        }
    }
    panic!("TLS handshake did not complete");
}

fn hello_shape(wire: &[u8]) -> (Vec<u16>, Vec<u16>) {
    fn u16_at(bytes: &[u8], offset: usize) -> u16 {
        u16::from_be_bytes(bytes[offset..offset + 2].try_into().unwrap())
    }

    let mut cursor = 44 + usize::from(wire[43]);
    let end = cursor + 2 + usize::from(u16_at(wire, cursor));
    let suites = (cursor + 2..end)
        .step_by(2)
        .map(|i| u16_at(wire, i))
        .collect();
    cursor = end + 1 + usize::from(wire[end]);
    let end = cursor + 2 + usize::from(u16_at(wire, cursor));
    cursor += 2;
    let mut extensions = Vec::new();
    while cursor < end {
        extensions.push(u16_at(wire, cursor));
        cursor += 4 + usize::from(u16_at(wire, cursor + 2));
    }
    assert_eq!(cursor, end);
    (suites, extensions)
}
