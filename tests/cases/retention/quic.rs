use super::{CLEANUP, Snapshot, restored, sample};
use crate::quic_endpoint::QuicEndpoint;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::oneshot;
use tokio::time::timeout;

pub(super) async fn exercise(
    baseline: &Snapshot,
    resources: &Arc<crate::resources::ResourceScope>,
) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let server_config = quinn::ServerConfig::with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let client_config = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    for cycle in 0..8 {
        exercise_cycle(cycle, &server_config, &client_config, baseline, resources).await;
    }
}

async fn exercise_cycle(
    cycle: usize,
    server_config: &quinn::ServerConfig,
    client_config: &quinn::ClientConfig,
    baseline: &Snapshot,
    resources: &Arc<crate::resources::ResourceScope>,
) {
    let (server, released) = QuicEndpoint::listen(
        quinn::EndpointConfig::default(),
        server_config.clone(),
        std::net::UdpSocket::bind("0.0.0.0:0").unwrap(),
        1024,
        resources.clone(),
    )
    .unwrap();
    let bound = server.local_addr().unwrap();
    let address = ([127, 0, 0, 1], bound.port()).into();
    let mut client = QuicEndpoint::new(
        None,
        std::net::UdpSocket::bind("0.0.0.0:0").unwrap(),
        1024,
        resources.clone(),
    )
    .unwrap();
    for _ in 0..4 {
        // Missing client config rejects after acquiring the memory permit.
        assert!(client.connect(address, "localhost").is_err());
        assert_eq!(sample(resources).quic_bytes, baseline.quic_bytes);
    }
    client.set_default_client_config(client_config.clone());
    let (client_conn, server_conn) = connect_pair(&client, &server, address).await;
    let mut stream = client_conn.open_bi().await.unwrap();
    let payload = format!("quic-retention-{cycle}\0exact-bytes");
    let peer = exchange_echo(&server_conn, &mut stream, &payload).await;
    let live = sample(resources);
    assert_eq!(live.quic_bytes, baseline.quic_bytes + 2048);
    assert!(live.tasks > baseline.tasks);
    println!("cycle={cycle} state=quic_live {live:?}");

    retire_server(server, server_conn, peer, released, baseline, resources).await;
    drop(std::net::UdpSocket::bind(bound).unwrap());
    client.close(0u32.into(), b"done");
    drop((client_conn, stream, client));
    restored("quic_owner_destroyed", baseline, resources).await;
}

async fn connect_pair(
    client: &QuicEndpoint,
    server: &QuicEndpoint,
    address: SocketAddr,
) -> (quinn::Connection, quinn::Connection) {
    timeout(CLEANUP, async {
        tokio::join!(
            async { client.connect(address, "localhost").unwrap().await.unwrap() },
            async {
                let incoming = server.accept().await.unwrap();
                let connecting = incoming.accept().unwrap();
                connecting.await.unwrap()
            },
        )
    })
    .await
    .unwrap()
}

type Streams = (quinn::SendStream, quinn::RecvStream);

async fn exchange_echo(
    server_conn: &quinn::Connection,
    (send, recv): &mut Streams,
    payload: &str,
) -> Streams {
    timeout(CLEANUP, async {
        send.write_all(payload.as_bytes()).await.unwrap();
        let (mut peer_send, mut peer_recv) = server_conn.accept_bi().await.unwrap();
        let mut bytes = vec![0; payload.len()];
        peer_recv.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, payload.as_bytes());
        peer_send.write_all(&bytes).await.unwrap();
        recv.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, payload.as_bytes());
        (peer_send, peer_recv)
    })
    .await
    .unwrap()
}

async fn retire_server(
    server: QuicEndpoint,
    server_conn: quinn::Connection,
    (mut peer_send, mut peer_recv): Streams,
    mut released: oneshot::Receiver<()>,
    baseline: &Snapshot,
    resources: &Arc<crate::resources::ResourceScope>,
) {
    drop(server);
    timeout(CLEANUP, server_conn.closed()).await.unwrap();
    assert!(peer_send.write_all(b"closed").await.is_err());
    assert!(peer_recv.read(&mut [0]).await.is_err());
    assert_eq!(
        sample(resources).quic_bytes,
        baseline.quic_bytes + 2048,
        "application handles still own their reservation"
    );
    assert_eq!(
        released.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    );
    drop((server_conn, peer_send, peer_recv));
    assert!(timeout(CLEANUP, released).await.unwrap().is_err());
    assert_eq!(sample(resources).quic_bytes, baseline.quic_bytes + 1024);
}
