use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::task::AbortOnDropHandle;

use crate::{
    config::{compile_for_runtime, load_config_str},
    prepend_stream::PrependStream,
    resolver::NativeResolver,
    resources::ResourceScope,
    thread_util::WorkerCount,
    xhttp::browser::Dialer,
};

type Client = tokio_rustls::client::TlsStream<TcpStream>;
type Server = tokio_rustls::server::TlsStream<PrependStream<TcpStream>>;

const PRIMARY_RECORD: u16 = 4;
const FALLBACK_RECORD: u16 = 8;

const SUCCESS: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";
const EXHAUSTED: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\nConnection: close\r\n\r\nNO";

fn tls() -> (TlsConnector, TlsAcceptor, String) {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let der = cert.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let client = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key.into())
        .unwrap();
    (
        Arc::new(client).into(),
        Arc::new(server).into(),
        cert.cert.pem(),
    )
}

struct Fixture {
    address: SocketAddr,
    origin: TcpListener,
    connector: TlsConnector,
    acceptor: TlsAcceptor,
    resources: Arc<ResourceScope>,
    _listeners: Vec<AbortOnDropHandle<()>>,
}

impl Fixture {
    async fn start() -> Self {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = reservation.local_addr().unwrap();
        let target = origin.local_addr().unwrap();
        let resources = crate::resources::test_support::new_scope(Default::default());
        resources.network_revision().monitor_started();
        let (connector, acceptor, ca) = tls();
        let source = json!([
            {"pem": "probe-ca", "data": ca},
            {"global_settings": {"anti_dpi_profiles": {
                "primary": {"strategy": "tls_record_split", "record_split_offsets": [PRIMARY_RECORD]},
                "rescue": {"strategy": "tls_record_split", "record_split_offsets": [FALLBACK_RECORD]},
            }}},
            {
                "address": address,
                "protocol": {"type": "socks"},
                "rules": [{
                    "conditions": {"network": "tcp"},
                    "anti_dpi_auto": {
                        "target": format!("https://{target}/probe"),
                        "profiles": ["primary"],
                        "fallback_profile": "rescue",
                        "ca_pem": "probe-ca",
                    },
                }],
            },
        ]);
        let config = compile_for_runtime(
            load_config_str(&source.to_string()).unwrap(),
            None,
            true,
            WorkerCount::STANDALONE,
            Dialer::Native,
        )
        .await
        .unwrap()
        .configs
        .into_iter()
        .next()
        .unwrap();
        drop(reservation);
        let listeners =
            super::super::start_servers(config, Arc::new(NativeResolver::new()), &resources)
                .await
                .unwrap();
        let _listeners = listeners.into_iter().map(AbortOnDropHandle::new).collect();
        Self {
            address,
            origin,
            connector,
            acceptor,
            resources,
            _listeners,
        }
    }

    async fn open_client(&self) -> io::Result<Client> {
        let mut socket = TcpStream::connect(self.address).await?;
        socket.write_all(&[5, 1, 0]).await?;
        let mut greeting = [0; 2];
        socket.read_exact(&mut greeting).await?;
        assert_eq!(greeting, [5, 0]);
        let [port_high, port_low] = self.origin.local_addr()?.port().to_be_bytes();
        socket
            .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, port_high, port_low])
            .await?;
        let mut reply = [0; 10];
        socket.read_exact(&mut reply).await?;
        if reply[1] != 0 {
            return Err(io::Error::other(format!("SOCKS CONNECT denied: {reply:?}")));
        }
        self.connector
            .connect("127.0.0.1".try_into().unwrap(), socket)
            .await
    }

    async fn accept_probe(&self) -> Server {
        let mut stream = BufReader::new(self.accept_tls(PRIMARY_RECORD).await);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        assert_eq!(line, "GET /probe HTTP/1.1\r\n");
        loop {
            line.clear();
            assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                return stream.into_inner();
            }
        }
    }

    async fn accept_tls(&self, expected_record: u16) -> Server {
        let (mut socket, _) = self.origin.accept().await.unwrap();
        let mut header = [0; 5];
        socket.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..2], &[22, 3]);
        assert_eq!(u16::from_be_bytes([header[3], header[4]]), expected_record);
        self.acceptor
            .accept(PrependStream::new(socket, Some(Box::new(header))))
            .await
            .unwrap()
    }

    async fn app_since_probe(&self, response: Option<&[u8]>, app_record: u16) -> (Client, Server) {
        let (client, mut server) = tokio::join!(self.open_client(), async {
            if let Some(response) = response {
                let mut probe = self.accept_probe().await;
                probe.write_all(response).await.unwrap();
                probe.shutdown().await.unwrap();
            }
            self.accept_tls(app_record).await
        });
        let mut client = client.unwrap();
        exchange(&mut client, &mut server, b"caller data").await;
        (client, server)
    }

    async fn reject_stale_probe(&self) {
        let (attempt, ()) = tokio::join!(self.open_client(), async {
            let mut probe = self.accept_probe().await;
            self.resources.network_revision().advance();
            // The late result can race probe cancellation and must never authorize the flow.
            let _ = probe.write_all(SUCCESS).await;
            let _ = probe.shutdown().await;
        });
        assert!(
            attempt.is_err(),
            "a superseded probe authorized caller traffic"
        );
    }
}

async fn exchange(client: &mut Client, server: &mut Server, data: &[u8]) {
    let mut received = vec![0; data.len()];
    client.write_all(data).await.unwrap();
    server.read_exact(&mut received).await.unwrap();
    assert_eq!(received, data);
    server.write_all(data).await.unwrap();
    client.read_exact(&mut received).await.unwrap();
    assert_eq!(received, data);
}

#[tokio::test]
async fn outbound_auto_network_epoch_invalidates_same_address_evidence_and_keeps_existing_flow() {
    timeout(Duration::from_secs(10), async {
        let fixture = Fixture::start().await;
        let (mut client, mut server) = fixture.app_since_probe(Some(SUCCESS), PRIMARY_RECORD).await;
        drop(fixture.app_since_probe(None, PRIMARY_RECORD).await);

        fixture.resources.network_revision().advance();
        fixture.reject_stale_probe().await;
        drop(
            fixture
                .app_since_probe(Some(EXHAUSTED), FALLBACK_RECORD)
                .await,
        );
        drop(fixture.app_since_probe(None, FALLBACK_RECORD).await);

        fixture.resources.network_revision().advance();
        drop(fixture.app_since_probe(Some(SUCCESS), PRIMARY_RECORD).await);
        exchange(&mut client, &mut server, b"same flow after network change").await;
    })
    .await
    .expect("network revision flow did not finish");
}
