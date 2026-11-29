use std::{
    io,
    net::{SocketAddr, TcpListener, UdpSocket},
    path::PathBuf,
    time::Duration,
};

use blazecore_test_support::{
    process::ProcessGuard,
    test_fixture::{generate_reality_keypair, start_blazecore_server},
    xray,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const UUID: &str = "550e8400-e29b-41d4-a716-446655440000";
const XHTTP_PATH: &str = "/tunnel%2Freserved?test=a%2Bb";
pub const POST_BYTES: usize = 32 * 1024;
pub type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peer {
    BlazeCore,
    #[cfg(feature = "optional-peer-tests")]
    Xray,
}

pub struct Case<'a> {
    pub peer: Peer,
    pub blazecore_client: bool,
    pub protocol: &'a str,
    pub version: &'a str,
    pub mode: &'a str,
}

#[cfg(feature = "optional-peer-tests")]
impl Case<'_> {
    fn alpn(&self) -> &str {
        match self.version {
            "h1" | "plain" => "http/1.1",
            "h3" => "h3",
            _ => "h2",
        }
    }
}

pub fn port() -> u16 {
    PortReservation::new().unwrap().port()
}

struct PortReservation {
    tcp: TcpListener,
    _udp: UdpSocket,
}

impl PortReservation {
    fn new() -> io::Result<Self> {
        static USED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<u16>>> =
            std::sync::LazyLock::new(Default::default);
        for _ in 0..128 {
            let tcp = TcpListener::bind("0.0.0.0:0")?;
            let port = tcp.local_addr()?.port();
            let udp = match UdpSocket::bind(("0.0.0.0", port)) {
                Ok(udp) => udp,
                Err(error) if udp_port_unavailable(&error) => continue,
                Err(error) => return Err(error),
            };
            if USED.lock().unwrap().insert(port) {
                return Ok(Self { tcp, _udp: udp });
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "could not reserve a shared TCP and UDP port after 128 attempts",
        ))
    }

    fn port(&self) -> u16 {
        self.tcp.local_addr().unwrap().port()
    }
}

fn udp_port_unavailable(error: &io::Error) -> bool {
    // Windows can assign a TCP port that falls in a UDP-only excluded range.
    #[cfg(windows)]
    if error.raw_os_error() == Some(windows_sys::Win32::Networking::WinSock::WSAEACCES) {
        return true;
    }
    error.kind() == io::ErrorKind::AddrInUse
}

async fn wait_blazecore_ready(process: &mut ProcessGuard, port: u16) -> io::Result<()> {
    let address = ([127, 0, 0, 1], port).into();
    let readiness = xray::wait_socks(address);
    tokio::pin!(readiness);
    let mut poll = tokio::time::interval(Duration::from_millis(20));
    loop {
        tokio::select! {
            _ = poll.tick() => {
                if let Some(status) = process.try_wait()? {
                    return Err(io::Error::other(format!(
                        "BlazeCore PID {} exited before SOCKS readiness at {address}: {status}",
                        process.id()
                    )));
                }
            }
            _result = &mut readiness => {
                return _result.map_err(|error| io::Error::new(
                    error.kind(), format!("BlazeCore SOCKS readiness at {address}: {error}")
                ));
            }
        }
    }
}

pub struct Fixture {
    pub post_bytes: usize,
    pub post_interval_ms: u64,
    pub latency_ms: u64,
    pub server_request_limit: Option<usize>,
    pub server_packet_timeout_secs: Option<u64>,
    pub h2_window_bytes: Option<usize>,
    pub matching_headers: Option<Value>,
    pub metadata: serde_json::Map<String, Value>,
    pub quic_params: Option<Value>,
    #[cfg(feature = "optional-peer-tests")]
    pub xray_quic_params: Option<Value>,
    pub pressure: bool,
    cert: PathBuf,
    key: PathBuf,
    #[cfg(feature = "optional-peer-tests")]
    pin: String,
    private_key: String,
    public_key: String,
    destination: u16,
    pub(super) destination_ready: u16,
    _destination: (ProcessGuard, tempfile::NamedTempFile),
    _files: tempfile::TempDir,
}

pub struct Pair {
    pub socks: SocketAddr,
    _blazecore: Option<(ProcessGuard, tempfile::NamedTempFile)>,
    _xray: Option<xray::Peer>,
    _reference: Option<xray::Peer>,
    _relay: Option<LatencyRelay>,
}

#[cfg(feature = "optional-peer-tests")]
impl Pair {
    pub fn pids(&self) -> Vec<u32> {
        self._blazecore
            .iter()
            .map(|process| process.0.id())
            .chain(self._xray.iter().map(xray::Peer::id))
            .chain(self._reference.iter().map(xray::Peer::id))
            .collect()
    }
}

struct LatencyRelay(tokio::task::JoinHandle<()>);

impl Drop for LatencyRelay {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl LatencyRelay {
    async fn start(remote: u16, latency_ms: u64) -> io::Result<(u16, Option<Self>)> {
        if latency_ms == 0 {
            return Ok((remote, None));
        }
        let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await?;
        let port = listener.local_addr()?.port();
        let delay = std::time::Duration::from_micros(latency_ms * 500);
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let accepted = tokio::select! {
                    _accepted = listener.accept() => _accepted,
                    _ = connections.join_next(), if !connections.is_empty() => continue,
                };
                let Ok((incoming, _)) = accepted else { break };
                connections.spawn(async move {
                    let outgoing =
                        tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, remote))
                            .await?;
                    let (read_client, write_client) = incoming.into_split();
                    let (read_server, write_server) = outgoing.into_split();
                    tokio::try_join!(
                        delayed_copy(read_client, write_server, delay),
                        delayed_copy(read_server, write_client, delay),
                    )?;
                    Ok::<_, io::Error>(())
                });
            }
        });
        Ok((port, Some(Self(task))))
    }
}

async fn delayed_copy(
    mut read: tokio::net::tcp::OwnedReadHalf,
    mut write: tokio::net::tcp::OwnedWriteHalf,
    delay: std::time::Duration,
) -> io::Result<()> {
    let (send, mut receive) = tokio::sync::mpsc::channel::<(tokio::time::Instant, Vec<u8>)>(512);
    tokio::try_join!(
        async {
            loop {
                let mut data = vec![0; 16384];
                let size = read.read(&mut data).await?;
                if size == 0 {
                    break;
                }
                data.truncate(size);
                send.send((tokio::time::Instant::now() + delay, data))
                    .await
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
            }
            drop(send);
            Ok::<_, io::Error>(())
        },
        async {
            while let Some((ready, data)) = receive.recv().await {
                tokio::time::sleep_until(ready).await;
                write.write_all(&data).await?;
            }
            write.shutdown().await
        }
    )?;
    Ok(())
}

impl Fixture {
    #[cfg(feature = "optional-peer-tests")]
    pub(super) fn download_tls_acceptor(&self) -> Result<tokio_rustls::TlsAcceptor> {
        Ok(tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(
            self.download_tls_config(b"h2")?,
        )))
    }

    #[cfg(feature = "optional-peer-tests")]
    pub(super) fn download_quic_endpoint(&self) -> Result<quinn::Endpoint> {
        let crypto =
            quinn::crypto::rustls::QuicServerConfig::try_from(self.download_tls_config(b"h3")?)?;
        let server = quinn::ServerConfig::with_crypto(std::sync::Arc::new(crypto));
        Ok(quinn::Endpoint::server(server, "127.0.0.1:0".parse()?)?)
    }

    #[cfg(feature = "optional-peer-tests")]
    fn download_tls_config(&self, alpn: &[u8]) -> Result<rustls::ServerConfig> {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let cert = CertificateDer::from_pem_file(&self.cert)?;
        let key = PrivateKeyDer::from_pem_file(&self.key)?;
        let mut config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)?;
        config.alpn_protocols = vec![alpn.to_vec()];
        Ok(config)
    }

    pub async fn new() -> Result<Self> {
        // REALITY's combined-flight mimicry needs an encrypted flight over 512 bytes.
        let names: Vec<String> = std::iter::once("localhost".into())
            .chain((0..40).map(|i| format!("fixture-{i}.local.test")))
            .collect();
        let certificate = rcgen::generate_simple_self_signed(names)?;
        #[cfg(feature = "optional-peer-tests")]
        let pin = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, certificate.cert.der())
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let files = tempfile::tempdir()?;
        let cert = files.path().join("cert.pem");
        let key = files.path().join("key.pem");
        std::fs::write(&cert, certificate.cert.pem())?;
        std::fs::write(&key, certificate.signing_key.serialize_pem())?;
        let (private_key, public_key) = generate_reality_keypair();
        let destination_reservation = PortReservation::new()?;
        let readiness_reservation = PortReservation::new()?;
        let destination = destination_reservation.port();
        let destination_ready = readiness_reservation.port();
        let config = serde_yaml::to_string(&json!([
            {"address":format!("0.0.0.0:{destination}"),"protocol":{"type":"tls","default_target":{
                "cert":cert,"key":key,"key_exchange_groups":["X25519MLKEM768"],
                "alpn_protocols":["h2","http/1.1"],"protocol":{"type":"http"}
            }}},
            {"address":format!("0.0.0.0:{destination_ready}"),"protocol":{"type":"socks"}}
        ]))?;
        // Keep ports reserved through config construction; callers may bind new
        // destinations as soon as this constructor returns.
        drop((destination_reservation, readiness_reservation));
        let mut server = start_blazecore_server(&config)?;
        wait_blazecore_ready(&mut server.0, destination_ready).await?;
        Ok(Self {
            post_bytes: POST_BYTES,
            post_interval_ms: 1,
            latency_ms: 0,
            server_request_limit: None,
            server_packet_timeout_secs: None,
            h2_window_bytes: None,
            matching_headers: None,
            metadata: serde_json::Map::new(),
            quic_params: None,
            #[cfg(feature = "optional-peer-tests")]
            xray_quic_params: None,
            pressure: false,
            cert,
            key,
            #[cfg(feature = "optional-peer-tests")]
            pin,
            private_key,
            public_key,
            destination,
            destination_ready,
            _destination: server,
            _files: files,
        })
    }

    pub fn blazecore_endpoint(
        &self,
        client: bool,
        remote: u16,
        version: &str,
        mut xhttp: Value,
    ) -> Value {
        if self.pressure {
            xhttp["limits"] = json!({
                "max_buffered_bytes":1024 * 1024,
                "max_session_buffered_bytes":256 * 1024,
            });
        }
        if !client && let Some(limit) = self.server_request_limit {
            xhttp["limits"]["max_requests_per_session"] = json!(limit);
        }
        if !client && let Some(timeout) = self.server_packet_timeout_secs {
            xhttp["limits"]["packet_timeout_secs"] = json!(timeout);
        }
        if !client && let Some(headers) = &self.matching_headers {
            xhttp["matching_headers"] = headers.clone();
        }
        if let Some(window) = self.h2_window_bytes {
            xhttp["limits"]["h2_stream_window_bytes"] = json!(window);
            xhttp["limits"]["h2_connection_window_bytes"] = json!(window);
        }
        let host = if client { "127.0.0.1" } else { "0.0.0.0" };
        let mut endpoint = json!({"address":format!("{host}:{remote}"),"protocol":xhttp});
        if version == "reality" {
            endpoint["protocol"] = if client {
                json!({"type":"reality","public_key":self.public_key,"short_id":"0123456789abcdef",
                    "sni_hostname":"localhost","protocol":xhttp})
            } else {
                json!({"type":"tls","reality_targets":{"localhost":{
                    "private_key":self.private_key,"short_ids":["0123456789abcdef"],
                    "dest":format!("localhost:{}",self.destination),"protocol":xhttp
                }}})
            };
        } else if version == "h3" {
            endpoint["transport"] = json!("quic");
            endpoint["quic_settings"] = if client {
                json!({"verify":false,"sni_hostname":"localhost"})
            } else {
                json!({"cert":self.cert,"key":self.key})
            };
        } else if !matches!(version, "plain" | "h2c") {
            endpoint["protocol"] = if client {
                json!({"type":"tls","verify":false,"sni_hostname":"localhost","protocol":xhttp})
            } else {
                json!({"type":"tls","default_target":{"cert":self.cert,"key":self.key,"protocol":xhttp}})
            };
        }
        endpoint
    }

    pub async fn start(
        &self,
        peer: Peer,
        blazecore_client: bool,
        protocol: &str,
        version: &str,
        mode: &str,
    ) -> Result<Pair> {
        self.start_with_client_patch(
            Case {
                peer,
                blazecore_client,
                protocol,
                version,
                mode,
            },
            |_| {},
        )
        .await
    }

    fn blazecore_config(
        &self,
        case: &Case<'_>,
        remote: u16,
        socks_port: u16,
        readiness: u16,
    ) -> Value {
        let Case {
            peer,
            blazecore_client,
            protocol,
            version,
            mode,
        } = *case;
        let xhttp_version = match version {
            "plain" => "h1",
            "h2c" => "h2",
            "reality" => "auto",
            v => v,
        };
        let inner = if protocol == "vless" {
            json!({"type":"vless","user_id":UUID,"udp_enabled":true})
        } else {
            json!({"type":"trojan","password":"xhttp-test-password"})
        };
        let mut xhttp = json!({"type":"xhttp","path":XHTTP_PATH,"host":"front.test:8443",
            "http_version":xhttp_version,"mode":mode,"sc_max_each_post_bytes":self.post_bytes,
            "protocol":inner});
        xhttp.as_object_mut().unwrap().extend(self.metadata.clone());
        if let Some(params) = &self.quic_params {
            xhttp["quic_params"] = params.clone();
        }
        let mut blazecore_endpoint =
            self.blazecore_endpoint(blazecore_client, remote, version, xhttp.clone());
        // Pacing is a client-only setting.
        if blazecore_client {
            blazecore_xhttp(&mut blazecore_endpoint)["sc_min_posts_interval_ms"] =
                json!(self.post_interval_ms);
        }
        let mut blazecore_config = if blazecore_client {
            json!([{"address":format!("0.0.0.0:{socks_port}"),"protocol":{"type":"socks","udp_enabled":true},
                "rules":[{"masks":"0.0.0.0/0","client_chain":blazecore_endpoint}]}])
        } else {
            json!([blazecore_endpoint,{"address":format!("0.0.0.0:{readiness}"),"protocol":{"type":"socks"}}])
        };
        if peer == Peer::BlazeCore {
            assert!(blazecore_client);
            blazecore_config
                .as_array_mut()
                .unwrap()
                .insert(0, self.blazecore_endpoint(false, remote, version, xhttp));
        }
        blazecore_config
    }

    #[cfg(feature = "optional-peer-tests")]
    fn xray_config(&self, case: &Case<'_>, remote: u16, socks_port: u16) -> Value {
        let Case {
            blazecore_client,
            protocol,
            version,
            mode,
            ..
        } = *case;
        let alpn = case.alpn();
        let mut stream = json!({
            "network":"xhttp",
            "xhttpSettings":{
                "path":XHTTP_PATH,
                "host":if blazecore_client {"front.test"} else {"front.test:8443"},
                "mode":mode,
                "extra":{"scMaxEachPostBytes":self.post_bytes,"scMinPostsIntervalMs":self.post_interval_ms}
            },
            "security":"tls",
            "tlsSettings":{
                "serverName":"localhost",
                "alpn":[alpn],
                "certificates":[{"certificateFile":self.cert,"keyFile":self.key}]
            }
        });
        stream["xhttpSettings"]["extra"]
            .as_object_mut()
            .unwrap()
            .extend(self.metadata.clone());
        if let Some(params) = self.xray_quic_params.as_ref().or(self.quic_params.as_ref()) {
            stream["finalmask"] = json!({"quicParams": params});
        }
        if !blazecore_client {
            stream["tlsSettings"]["pinnedPeerCertSha256"] = json!(self.pin);
        }
        if matches!(version, "plain" | "h2c" | "reality") {
            stream.as_object_mut().unwrap().remove("tlsSettings");
            stream["security"] = json!(if version == "reality" {
                "reality"
            } else {
                "none"
            });
        }
        if version == "reality" {
            stream["realitySettings"] = if blazecore_client {
                json!({"target":format!("127.0.0.1:{}",self.destination),"serverNames":["localhost"],
                    "privateKey":self.private_key,"shortIds":["0123456789abcdef"]})
            } else {
                json!({"serverName":"localhost","password":self.public_key,
                    "shortId":"0123456789abcdef","fingerprint":"chrome"})
            };
        }
        if blazecore_client {
            let settings = if protocol == "vless" {
                json!({"clients":[{"id":UUID}],"decryption":"none"})
            } else {
                json!({"clients":[{"password":"xhttp-test-password"}]})
            };
            json!({"log":{"loglevel":"warning"},"inbounds":[{"listen":"0.0.0.0","port":remote,
                "protocol":protocol,"settings":settings,"streamSettings":stream}],
                "outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1"]}]}}]})
        } else {
            let settings = if protocol == "vless" {
                json!({"vnext":[{"address":"127.0.0.1","port":remote,"users":[{"id":UUID,"encryption":"none"}]}]})
            } else {
                json!({"servers":[{"address":"127.0.0.1","port":remote,"password":"xhttp-test-password"}]})
            };
            json!({"log":{"loglevel":"warning"},"inbounds":[{"listen":"0.0.0.0","port":socks_port,
                "protocol":"socks","settings":{"auth":"noauth","udp":true}}],
                "outbounds":[{"protocol":protocol,"settings":settings,"streamSettings":stream}]})
        }
    }

    pub async fn start_with_client_patch(
        &self,
        case: Case<'_>,
        patch: impl FnOnce(&mut Value),
    ) -> Result<Pair> {
        let Case {
            peer,
            blazecore_client,
            version,
            mode,
            ..
        } = case;
        xray::wait_socks(([127, 0, 0, 1], self.destination_ready).into()).await?;
        let remote_reservation = PortReservation::new()?;
        let remote = remote_reservation.port();
        let mut remote_reservation = Some(remote_reservation);
        assert!(
            version != "h3" || self.latency_ms == 0,
            "latency relay is TCP-only"
        );
        assert!(
            peer != Peer::BlazeCore || self.latency_ms == 0,
            "latency qualification requires a separate peer process"
        );
        let (client_remote, relay) = LatencyRelay::start(remote, self.latency_ms).await?;
        let socks_reservation = PortReservation::new()?;
        let socks_port = socks_reservation.port();
        let mut socks_reservation = Some(socks_reservation);
        let readiness_reservation = PortReservation::new()?;
        let readiness = readiness_reservation.port();
        let socks = ([127, 0, 0, 1], socks_port).into();
        let (blazecore_config, peer_config) = self.client_patched_configs(
            &case,
            remote,
            client_remote,
            socks_port,
            readiness,
            patch,
        )?;
        if !blazecore_client || peer == Peer::BlazeCore {
            drop(remote_reservation.take());
        }
        if blazecore_client {
            drop(socks_reservation.take());
        }
        drop(readiness_reservation);
        let mut blazecore = start_blazecore_server(&blazecore_config)?;
        wait_blazecore_ready(
            &mut blazecore.0,
            if blazecore_client {
                socks_port
            } else {
                readiness
            },
        )
        .await?;
        let pair = Pair {
            socks,
            _blazecore: Some(blazecore),
            _xray: None,
            _reference: None,
            _relay: relay,
        };
        drop((remote_reservation, socks_reservation));
        #[cfg(feature = "optional-peer-tests")]
        let pair = match peer {
            Peer::BlazeCore => pair,
            Peer::Xray => {
                let mut xray = xray::start(peer_config).await?;
                // Xray's SOCKS readiness listener can accept before its XHTTP listener starts.
                if blazecore_client && version != "h3" {
                    xray.wait_tcp_listener(([127, 0, 0, 1], remote).into())
                        .await?;
                }
                Pair {
                    _xray: Some(xray),
                    ..pair
                }
            }
        };
        #[cfg(not(feature = "optional-peer-tests"))]
        drop(peer_config);
        xray::wait_socks(socks)
            .await
            .map_err(|error| io::Error::other(format!("{peer:?} {version} {mode}: {error}")))?;
        Ok(pair)
    }

    fn client_patched_configs(
        &self,
        case: &Case<'_>,
        remote: u16,
        client_remote: u16,
        socks_port: u16,
        readiness: u16,
        patch: impl FnOnce(&mut Value),
    ) -> Result<(String, Value)> {
        let Case {
            peer,
            blazecore_client,
            version,
            mode,
            ..
        } = *case;
        let mut blazecore_config = self.blazecore_config(
            case,
            if blazecore_client {
                client_remote
            } else {
                remote
            },
            socks_port,
            readiness,
        );
        let mut peer_config = match peer {
            Peer::BlazeCore => Value::Null,
            #[cfg(feature = "optional-peer-tests")]
            Peer::Xray => self.xray_config(
                case,
                if blazecore_client {
                    remote
                } else {
                    client_remote
                },
                socks_port,
            ),
        };
        if blazecore_client {
            let index = usize::from(peer == Peer::BlazeCore);
            patch(&mut blazecore_config[index]["rules"][0]["client_chain"]);
        } else {
            patch(&mut peer_config);
        }
        if version == "h3" && mode == "stream-one" {
            blazecore_config.as_array_mut().unwrap().insert(
                0,
                json!({"global_settings":{"max_streams_per_connection":1}}),
            );
        }
        Ok((serde_yaml::to_string(&blazecore_config)?, peer_config))
    }

    #[cfg(feature = "optional-peer-tests")]
    pub async fn start_xray_reference(&self) -> Result<Pair> {
        let remote_reservation = PortReservation::new()?;
        let remote = remote_reservation.port();
        let socks_reservation = PortReservation::new()?;
        let socks_port = socks_reservation.port();
        let (client_remote, relay) = LatencyRelay::start(remote, self.latency_ms).await?;
        let mut case = Case {
            peer: Peer::Xray,
            blazecore_client: true,
            protocol: "vless",
            version: "h2",
            mode: "packet-up",
        };
        let server_config = self.xray_config(&case, remote, socks_port);
        drop(remote_reservation);
        let mut server = xray::start(server_config).await?;
        server
            .wait_tcp_listener(([127, 0, 0, 1], remote).into())
            .await?;
        case.blazecore_client = false;
        let client_config = self.xray_config(&case, client_remote, socks_port);
        drop(socks_reservation);
        let client = xray::start(client_config).await?;
        let socks = ([127, 0, 0, 1], socks_port).into();
        xray::wait_socks(socks).await?;
        Ok(Pair {
            socks,
            _blazecore: None,
            _xray: Some(client),
            _reference: Some(server),
            _relay: relay,
        })
    }
}

pub fn blazecore_xhttp(endpoint: &mut Value) -> &mut Value {
    let protocol = &mut endpoint["protocol"];
    if protocol["type"] == "xhttp" {
        protocol
    } else {
        &mut protocol["protocol"]
    }
}

#[cfg(test)]
mod startup_tests {
    use super::*;

    #[test]
    fn reservation_holds_both_transports_until_handoff() -> Result {
        let reserved = PortReservation::new()?;
        let address = ("0.0.0.0", reserved.port());
        assert_eq!(
            TcpListener::bind(address).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        assert_eq!(
            UdpSocket::bind(address).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        drop(reserved);
        let _tcp = TcpListener::bind(address)?;
        let _udp = UdpSocket::bind(address)?;
        Ok(())
    }

    #[tokio::test]
    async fn constructor_returns_with_destination_listeners_ready() -> Result {
        let fixture = Fixture::new().await?;
        let _destination =
            tokio::net::TcpStream::connect(("127.0.0.1", fixture.destination)).await?;
        let mut readiness =
            tokio::net::TcpStream::connect(("127.0.0.1", fixture.destination_ready)).await?;
        readiness.write_all(&[5, 1, 0]).await?;
        let mut response = [0; 2];
        tokio::time::timeout(Duration::from_secs(2), readiness.read_exact(&mut response)).await??;
        assert_eq!(response, [5, 0]);
        Ok(())
    }

    #[tokio::test]
    async fn occupied_port_reports_child_exit_before_readiness_timeout() -> Result {
        let candidate = PortReservation::new()?;
        let port = candidate.port();
        drop(candidate);
        // Deterministically take the released port before the child can bind it.
        let _occupied = TcpListener::bind(("0.0.0.0", port))?;
        let config = serde_yaml::to_string(&json!([
            {"address":format!("0.0.0.0:{port}"),"protocol":{"type":"socks"}}
        ]))?;
        let (mut process, _config) = start_blazecore_server(&config)?;
        let error = tokio::time::timeout(
            Duration::from_secs(2),
            wait_blazecore_ready(&mut process, port),
        )
        .await?
        .unwrap_err();
        assert!(
            error.to_string().contains("exited before SOCKS readiness"),
            "{error}"
        );
        assert!(
            error.to_string().contains(&format!("127.0.0.1:{port}")),
            "{error}"
        );
        assert!(!process.try_wait()?.unwrap().success());
        Ok(())
    }
}
