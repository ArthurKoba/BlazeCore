use super::*;

fn version_information(chosen: u32, available: &[u32]) -> Vec<u8> {
    let length = 4 * (available.len() + 1);
    let mut params = vec![0x11, u8::try_from(length).unwrap()];
    params.extend(chosen.to_be_bytes());
    for version in available {
        params.extend(version.to_be_bytes());
    }
    params
}

// Let real rustls sessions authenticate the parameters in the TLS transcript.
fn read_server_parameters(params: Vec<u8>) -> Result<Option<TransportParameters>, TransportError> {
    use crate::crypto::Session;

    let provider = configured_provider();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
        )
        .unwrap();
    let version = Version::V2;
    let mut client = TlsSession {
        version,
        got_handshake_data: false,
        next_secrets: None,
        inner: Connection::Client(
            rustls::quic::ClientConnection::new(
                Arc::new(client),
                version,
                "localhost".try_into().unwrap(),
                to_vec(&TransportParameters::default(), version),
            )
            .unwrap(),
        ),
        suite: initial_suite_from_provider(&provider).unwrap(),
    };
    let mut server =
        rustls::quic::ServerConnection::new(Arc::new(server), version, params).unwrap();
    let mut flight = Vec::new();
    client.write_handshake(&mut flight);
    server.read_hs(&flight).unwrap();
    // Rustls reports a key transition between the Initial and Handshake flights.
    for _ in 0..3 {
        flight.clear();
        server.write_hs(&mut flight);
        if !flight.is_empty() {
            client.read_handshake(&flight)?;
        }
        if !client.is_handshaking() {
            return client.transport_parameters();
        }
    }
    panic!("the authenticated v2 TLS handshake did not finish");
}

#[test]
fn server_version_information_is_required_and_validated_after_tls_authentication() {
    let version = crate::QUIC_VERSION_2;
    assert!(
        read_server_parameters(version_information(version, &[]))
            .unwrap()
            .is_some()
    );
    assert!(
        read_server_parameters(version_information(version, &[1]))
            .unwrap()
            .is_some()
    );

    let valid = version_information(version, &[version]);
    let cases = [
        Vec::new(),
        vec![0x11, 3, 0, 0, 1],
        vec![0x11, 5, 0, 0, 0, 1, 0],
        version_information(0, &[version]),
        version_information(version, &[version, 0]),
        [valid.as_slice(), valid.as_slice()].concat(),
    ];
    for malformed in cases {
        assert_eq!(
            read_server_parameters(malformed).unwrap_err().code,
            TransportErrorCode::TRANSPORT_PARAMETER_ERROR
        );
    }
    assert_eq!(
        read_server_parameters(version_information(1, &[1]))
            .unwrap_err()
            .code,
        TransportErrorCode::VERSION_NEGOTIATION_ERROR
    );
}

#[test]
fn server_requires_the_client_to_advertise_its_chosen_version() {
    let version = crate::QUIC_VERSION_2;
    assert!(
        validate_v2_version_information(&version_information(version, &[version]), Side::Server)
            .is_ok()
    );
    assert_eq!(
        validate_v2_version_information(&version_information(version, &[1]), Side::Server)
            .unwrap_err()
            .code,
        TransportErrorCode::TRANSPORT_PARAMETER_ERROR
    );
}
