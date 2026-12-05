use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::StreamExt;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio_tungstenite::tungstenite::{
    Error as WebSocketError, Message, error::ProtocolError, protocol::WebSocketConfig,
};
use url::Url;

use super::traffic::TrafficCounter;
use super::{
    AttemptTimeout, DISCORD_GATEWAY_TRANSPORT, FailureReason, SocksTraffic, invalid,
    open_socks_tcp, probe_tls_config, run_attempt, validate_listeners, validate_loopback,
};
use crate::address::{NetLocation, parse_address};
use crate::crypto::{CryptoTlsStream, TlsConnection, TlsReadMode};

const HELLO_SIZE_LIMIT: usize = 4096;

/// Inputs for one Discord Gateway Hello comparison through two local SOCKS5 listeners.
pub struct DiscordGatewayProbeRequest<'a> {
    /// A WSS URL without credentials or a fragment.
    pub target: &'a str,
    pub baseline: SocketAddr,
    pub strategy: SocketAddr,
    /// Trusted PEM certificates, or default trust when absent.
    pub ca_pem: Option<&'a [u8]>,
}

/// Inputs for one Discord Gateway Hello probe through a local SOCKS5 listener.
pub struct SingleDiscordGatewayProbeRequest<'a> {
    /// A WSS URL without credentials or a fragment.
    pub target: &'a str,
    pub socks: SocketAddr,
    /// Trusted PEM certificates, or default trust when absent.
    pub ca_pem: Option<&'a [u8]>,
}

/// Phase in progress when a Gateway Hello attempt failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscordGatewayPhase {
    SocksConnect,
    SocksHandshake,
    TlsHandshake,
    WebsocketHandshake,
    GatewayHello,
}

/// Receipt of a valid Gateway Hello and the local SOCKS5 socket traffic.
#[derive(Debug, Serialize)]
pub struct DiscordGatewaySample {
    pub reachable: bool,
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heartbeat_interval_ms: Option<u64>,
    pub elapsed_ms: u64,
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_phase: Option<DiscordGatewayPhase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<FailureReason>,
    pub socks_traffic: SocksTraffic,
}

/// Gateway Hello results in the order of the supplied SOCKS5 listeners.
#[derive(Debug, Serialize)]
pub struct DiscordGatewayReport {
    pub transport: &'static str,
    pub baseline: DiscordGatewaySample,
    pub strategy: DiscordGatewaySample,
}

/// Gateway Hello result through one explicitly selected SOCKS5 listener.
#[derive(Debug, Serialize)]
pub struct SingleDiscordGatewayReport {
    pub transport: &'static str,
    pub sample: DiscordGatewaySample,
}

/// Compare one trusted WSS Gateway Hello attempt per route, baseline first.
pub async fn compare_discord_gateway(
    request: DiscordGatewayProbeRequest<'_>,
) -> io::Result<DiscordGatewayReport> {
    compare_discord_gateway_with_timeout(request, AttemptTimeout::DEFAULT.duration()).await
}

/// Compare Gateway Hello with independent per-attempt timeouts from 1 ms to 30 s.
///
/// Run inside a Tokio runtime with I/O and time enabled. Dropping the future
/// closes the active attempt and skips the remaining route.
pub async fn compare_discord_gateway_with_timeout(
    request: DiscordGatewayProbeRequest<'_>,
    timeout: Duration,
) -> io::Result<DiscordGatewayReport> {
    let timeout = AttemptTimeout::new(timeout)?;
    request.validate()?.compare(request.ca_pem, timeout).await
}

/// Probe one trusted WSS Gateway Hello through a local SOCKS5 listener.
pub async fn probe_discord_gateway(
    request: SingleDiscordGatewayProbeRequest<'_>,
) -> io::Result<SingleDiscordGatewayReport> {
    probe_discord_gateway_with_timeout(request, AttemptTimeout::DEFAULT.duration()).await
}

/// Probe one Gateway Hello with a timeout from 1 ms to 30 s.
///
/// Run inside a Tokio runtime with I/O and time enabled. Dropping the future
/// closes the probe socket.
pub async fn probe_discord_gateway_with_timeout(
    request: SingleDiscordGatewayProbeRequest<'_>,
    timeout: Duration,
) -> io::Result<SingleDiscordGatewayReport> {
    let timeout = AttemptTimeout::new(timeout)?;
    request.validate()?.probe(request.ca_pem, timeout).await
}

struct GatewayTarget {
    uri: http::Uri,
    destination: NetLocation,
    server_name: ServerName<'static>,
}

impl GatewayTarget {
    fn validate(target: &str) -> io::Result<Self> {
        let url = Url::parse(target).map_err(|_| invalid("invalid Discord Gateway WSS URL"))?;
        if url.scheme() != "wss"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.port() == Some(0)
        {
            return Err(invalid(
                "expected a WSS URL without credentials or a fragment and with a nonzero port",
            ));
        }
        let host = url
            .host_str()
            .ok_or_else(|| invalid("Discord Gateway WSS URL requires a host"))?
            .trim_matches(['[', ']']);
        let uri = url
            .as_str()
            .parse()
            .map_err(|_| invalid("invalid Discord Gateway WSS URI"))?;
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|_| invalid("invalid Discord Gateway TLS server name"))?;
        let destination = NetLocation::new(parse_address(host)?, url.port().unwrap_or(443));
        Ok(Self {
            uri,
            destination,
            server_name,
        })
    }
}

pub(crate) struct ValidatedDiscordGateway {
    target: GatewayTarget,
    baseline: SocketAddr,
    strategy: SocketAddr,
}

pub(crate) struct ValidatedSingleDiscordGateway {
    target: GatewayTarget,
    socks: SocketAddr,
}

impl DiscordGatewayProbeRequest<'_> {
    pub(crate) fn validate(&self) -> io::Result<ValidatedDiscordGateway> {
        let target = GatewayTarget::validate(self.target)?;
        validate_listeners(self.baseline, self.strategy)?;
        Ok(ValidatedDiscordGateway {
            target,
            baseline: self.baseline,
            strategy: self.strategy,
        })
    }
}

impl SingleDiscordGatewayProbeRequest<'_> {
    pub(crate) fn validate(&self) -> io::Result<ValidatedSingleDiscordGateway> {
        let target = GatewayTarget::validate(self.target)?;
        validate_loopback(self.socks)?;
        Ok(ValidatedSingleDiscordGateway {
            target,
            socks: self.socks,
        })
    }
}

impl ValidatedDiscordGateway {
    pub(crate) async fn compare(
        self,
        ca_pem: Option<&[u8]>,
        timeout: AttemptTimeout,
    ) -> io::Result<DiscordGatewayReport> {
        let tls = gateway_tls_config(ca_pem)?;
        Ok(DiscordGatewayReport {
            transport: DISCORD_GATEWAY_TRANSPORT,
            baseline: attempt(self.baseline, &self.target, &tls, timeout).await,
            strategy: attempt(self.strategy, &self.target, &tls, timeout).await,
        })
    }
}

impl ValidatedSingleDiscordGateway {
    pub(crate) async fn probe(
        self,
        ca_pem: Option<&[u8]>,
        timeout: AttemptTimeout,
    ) -> io::Result<SingleDiscordGatewayReport> {
        let tls = gateway_tls_config(ca_pem)?;
        Ok(SingleDiscordGatewayReport {
            transport: DISCORD_GATEWAY_TRANSPORT,
            sample: attempt(self.socks, &self.target, &tls, timeout).await,
        })
    }
}

fn gateway_tls_config(ca_pem: Option<&[u8]>) -> io::Result<Arc<rustls::ClientConfig>> {
    let mut tls = probe_tls_config(ca_pem)?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(tls))
}

struct GatewayProgress {
    phase: DiscordGatewayPhase,
    status: Option<u16>,
    traffic: TrafficCounter,
}

async fn attempt(
    socks: SocketAddr,
    target: &GatewayTarget,
    tls: &Arc<rustls::ClientConfig>,
    timeout: AttemptTimeout,
) -> DiscordGatewaySample {
    let start = Instant::now();
    let mut progress = GatewayProgress {
        phase: DiscordGatewayPhase::SocksConnect,
        status: None,
        traffic: TrafficCounter::new(),
    };
    let outcome = run_attempt(exchange(socks, target, tls, &mut progress), timeout).await;
    let (interval, failure) = match outcome {
        Ok(interval) => (Some(interval.get()), None),
        Err(failure) => (None, Some(failure)),
    };
    DiscordGatewaySample {
        reachable: interval.is_some(),
        status: progress.status,
        heartbeat_interval_ms: interval,
        elapsed_ms: start.elapsed().as_millis() as u64,
        error: failure.as_ref().map(|failure| failure.error.to_string()),
        failed_phase: failure.as_ref().map(|_| progress.phase),
        failure_reason: failure.map(|failure| failure.reason),
        socks_traffic: progress.traffic.seal(),
    }
}

async fn exchange(
    socks: SocketAddr,
    target: &GatewayTarget,
    config: &Arc<rustls::ClientConfig>,
    progress: &mut GatewayProgress,
) -> io::Result<NonZeroU64> {
    let setup = open_socks_tcp(socks, &target.destination, &progress.traffic, || {
        progress.phase = DiscordGatewayPhase::SocksHandshake;
    })
    .await?;
    progress.phase = DiscordGatewayPhase::TlsHandshake;
    let connection = rustls::ClientConnection::new(config.clone(), target.server_name.clone())
        .map_err(io::Error::other)?;
    let tls = CryptoTlsStream::handshake(
        setup.client_stream,
        TlsConnection::new(connection),
        TlsReadMode::Stream,
        setup.early_data.as_deref().unwrap_or_default(),
    )
    .await?;
    if tls
        .alpn_protocol()
        .is_some_and(|protocol| protocol != b"http/1.1")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected TLS ALPN for WebSocket",
        ));
    }
    progress.phase = DiscordGatewayPhase::WebsocketHandshake;
    let limits = WebSocketConfig::default()
        .read_buffer_size(HELLO_SIZE_LIMIT)
        .write_buffer_size(HELLO_SIZE_LIMIT)
        .max_write_buffer_size(2 * HELLO_SIZE_LIMIT)
        .max_frame_size(Some(HELLO_SIZE_LIMIT))
        .max_message_size(Some(HELLO_SIZE_LIMIT));
    let (mut socket, response) =
        tokio_tungstenite::client_async_with_config(target.uri.clone(), tls, Some(limits))
            .await
            .map_err(|error| {
                if let WebSocketError::Http(response) = &error {
                    progress.status = Some(response.status().as_u16());
                }
                websocket_error(error, "Discord Gateway WebSocket upgrade failed")
            })?;
    if response.version() != http::Version::HTTP_11
        || response
            .headers()
            .contains_key(http::header::SEC_WEBSOCKET_EXTENSIONS)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Discord Gateway WebSocket upgrade",
        ));
    }

    progress.status = Some(response.status().as_u16());
    progress.phase = DiscordGatewayPhase::GatewayHello;
    receive_hello(&mut socket).await
}

async fn receive_hello(
    socket: &mut (impl futures::Stream<Item = Result<Message, WebSocketError>> + Unpin),
) -> io::Result<NonZeroU64> {
    while let Some(message) = socket.next().await {
        match message
            .map_err(|error| websocket_error(error, "Discord Gateway WebSocket read failed"))?
        {
            Message::Text(payload) => return hello_interval(payload.as_str()),
            Message::Ping(_) | Message::Pong(_) => tokio::task::yield_now().await,
            Message::Close(_) => break,
            _ => return Err(invalid_hello()),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "Discord Gateway closed before Hello",
    ))
}

#[derive(Deserialize)]
struct Hello {
    op: u8,
    d: HelloData,
}

#[derive(Deserialize)]
struct HelloData {
    heartbeat_interval: NonZeroU64,
}

fn hello_interval(payload: &str) -> io::Result<NonZeroU64> {
    let hello: Hello = serde_json::from_str(payload).map_err(|_| invalid_hello())?;
    if hello.op != 10 {
        return Err(invalid_hello());
    }
    Ok(hello.d.heartbeat_interval)
}

fn invalid_hello() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid Discord Gateway Hello")
}

fn websocket_error(error: WebSocketError, description: &'static str) -> io::Error {
    let kind = match error {
        WebSocketError::Io(error) => error.kind(),
        WebSocketError::ConnectionClosed
        | WebSocketError::AlreadyClosed
        | WebSocketError::Protocol(ProtocolError::ResetWithoutClosingHandshake) => {
            io::ErrorKind::UnexpectedEof
        }
        _ => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, description)
}
