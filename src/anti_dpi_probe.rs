//! One-shot comparison through two explicitly selected SOCKS5 listeners.
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use serde::Serialize;
use url::Url;

use crate::address::{NetLocation, parse_address};
use crate::control::probes::{
    BODY_SAMPLE_LIMIT, BodyPrefixMismatch, BodySampling, HttpSample, HttpSampleEvent, HttpVersion,
    RangeMismatch, request_http_sample,
};
use crate::socks_handler::{SocksRejection, SocksTcpClientHandler};
use crate::tcp::tcp_handler::{TcpClientHandler, TcpClientSetupResult};

mod discord_discovery;
mod discord_gateway;
mod http3;
pub(crate) use http3::sample_quic_socket;
mod socks_udp;
mod traffic;

pub use crate::control::probes::HttpByteRange;
pub use traffic::SocksTraffic;
use traffic::{MeasuredTcp, TrafficCounter};

pub use discord_discovery::{
    DiscordDiscoveryPhase, DiscordDiscoveryProbeRequest, DiscordDiscoveryReport,
    DiscordDiscoverySample, SingleDiscordDiscoveryProbeRequest, SingleDiscordDiscoveryReport,
    compare_discord_discovery, compare_discord_discovery_with_timeout, probe_discord_discovery,
    probe_discord_discovery_with_timeout,
};
pub use discord_gateway::{
    DiscordGatewayPhase, DiscordGatewayProbeRequest, DiscordGatewayReport, DiscordGatewaySample,
    SingleDiscordGatewayProbeRequest, SingleDiscordGatewayReport, compare_discord_gateway,
    compare_discord_gateway_with_timeout, probe_discord_gateway,
    probe_discord_gateway_with_timeout,
};

pub(crate) const DISCORD_DISCOVERY_TRANSPORT: &str = "discord_discovery";
pub(crate) const DISCORD_GATEWAY_TRANSPORT: &str = "discord_gateway";

#[derive(Clone, Copy, Debug)]
pub(crate) struct AttemptTimeout(Duration);

impl AttemptTimeout {
    pub(crate) const DEFAULT: Self = Self(Duration::from_secs(5));

    pub(crate) fn new(timeout: Duration) -> io::Result<Self> {
        if (Duration::from_millis(1)..=Duration::from_secs(30)).contains(&timeout) {
            Ok(Self(timeout))
        } else {
            Err(invalid(
                "probe attempt timeout must be between 1 ms and 30 s",
            ))
        }
    }

    fn duration(self) -> Duration {
        self.0
    }
}

/// The application transport used for both probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Https,
    Http2,
    Http3,
}

impl Transport {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http2 => "http2",
            Self::Http3 => "http3",
        }
    }
}

/// The probe phase in progress when an attempt failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    SocksConnect,
    SocksHandshake,
    TlsHandshake,
    QuicHandshake,
    HttpHeaders,
    HttpBody,
}

/// Stable category for an attempt that returned an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureReason {
    /// The probe's per-attempt timer expired.
    Deadline,
    ConnectionClosed,
    ConnectionRefused,
    SocksRejected,
    BodyPrefixMismatch,
    RangeMismatch,
    Failed,
}

impl FailureReason {
    fn for_io(error: &io::Error) -> Self {
        if let Some(source) = error.get_ref() {
            if source.is::<SocksRejection>() {
                return Self::SocksRejected;
            }
            if source.is::<BodyPrefixMismatch>() {
                return Self::BodyPrefixMismatch;
            }
            if source.is::<RangeMismatch>() {
                return Self::RangeMismatch;
            }
        }
        match error.kind() {
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe => Self::ConnectionClosed,
            io::ErrorKind::ConnectionRefused => Self::ConnectionRefused,
            _ => Self::Failed,
        }
    }
}

#[derive(Debug)]
struct AttemptFailure {
    reason: FailureReason,
    error: io::Error,
}

async fn run_attempt<T>(
    future: impl Future<Output = io::Result<T>>,
    timeout: AttemptTimeout,
) -> Result<T, AttemptFailure> {
    match tokio::time::timeout(timeout.duration(), future).await {
        Ok(result) => result.map_err(|error| AttemptFailure {
            reason: FailureReason::for_io(&error),
            error,
        }),
        Err(_) => Err(AttemptFailure {
            reason: FailureReason::Deadline,
            error: io::ErrorKind::TimedOut.into(),
        }),
    }
}

struct ProbeProgress {
    phase: Phase,
    status: Option<u16>,
    traffic: TrafficCounter,
}

/// The outcome of one route's attempt.
#[derive(Debug, Serialize)]
pub struct Sample {
    pub status: Option<u16>,
    pub elapsed_ms: u64,
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_phase: Option<Phase>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<FailureReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_bytes: Option<usize>,
    pub socks_traffic: SocksTraffic,
}

impl Sample {
    /// Returns true for a successful 2xx attempt and a nonempty sample when a body was requested.
    pub fn reachable(&self) -> bool {
        self.error.is_none()
            && self
                .status
                .is_some_and(|status| (200..300).contains(&status))
            && self.body_bytes != Some(0)
    }
}

/// Results in the order the caller supplied the two SOCKS5 listeners.
#[derive(Debug, Serialize)]
pub struct Report {
    pub transport: Transport,
    pub baseline: Sample,
    pub strategy: Sample,
}

/// Outcome of a probe through one explicitly selected SOCKS5 listener.
#[derive(Debug, Serialize)]
pub struct SingleProbeReport {
    pub transport: Transport,
    pub sample: Sample,
}

/// Inputs for one explicitly requested comparison.
pub struct ProbeRequest<'a> {
    /// An HTTPS URL without credentials or a fragment.
    pub target: &'a str,
    /// The baseline SOCKS5 listener on loopback.
    pub baseline: SocketAddr,
    /// A different SOCKS5 listener on loopback.
    pub strategy: SocketAddr,
    /// Use the same transport for both routes.
    pub transport: Transport,
    /// Use GET and sample its response body. Use HEAD when false.
    pub get_body: bool,
    /// Trusted PEM certificates. When absent, the built-in trust configuration is used.
    pub ca_pem: Option<&'a [u8]>,
}

/// Inputs for one HTTP probe through one local SOCKS5 listener.
pub struct SingleProbeRequest<'a> {
    /// An HTTPS URL without credentials or a fragment.
    pub target: &'a str,
    /// The SOCKS5 listener on loopback.
    pub socks: SocketAddr,
    pub transport: Transport,
    /// Use GET and sample its response body. Use HEAD when false.
    pub get_body: bool,
    /// Trusted PEM certificates. When absent, the built-in trust configuration is used.
    pub ca_pem: Option<&'a [u8]>,
}

/// Options for a manual HTTPS or HTTP/3 probe.
#[derive(Clone, Copy)]
pub struct HttpProbeOptions<'a> {
    /// Independent timeout per attempt, from 1 millisecond to 30 seconds.
    pub timeout: Duration,
    /// Exact initial response body bytes to verify for GET, from 1 to 4096 bytes.
    pub expected_body_prefix: Option<&'a [u8]>,
}

impl Default for HttpProbeOptions<'_> {
    fn default() -> Self {
        Self {
            timeout: AttemptTimeout::DEFAULT.duration(),
            expected_body_prefix: None,
        }
    }
}

pub(crate) fn http_body_sampling(
    get_body: bool,
    expected_body_prefix: Option<&[u8]>,
    range: Option<HttpByteRange>,
) -> io::Result<BodySampling<'_>> {
    if let Some(range) = range {
        if !get_body {
            return Err(invalid("an HTTP byte range requires GET"));
        }
        if expected_body_prefix
            .is_some_and(|prefix| !(1..=range.byte_count()).contains(&prefix.len()))
        {
            return Err(invalid(
                "expected HTTP body prefix must fit within the requested range",
            ));
        }
        return Ok(BodySampling::Range {
            range,
            prefix: expected_body_prefix,
        });
    }
    match (get_body, expected_body_prefix) {
        (false, None) => Ok(BodySampling::Head),
        (true, None) => Ok(BodySampling::FirstChunk),
        (false, Some(_)) => Err(invalid("an expected HTTP body prefix requires GET")),
        (true, Some(prefix)) if (1..=BODY_SAMPLE_LIMIT).contains(&prefix.len()) => {
            Ok(BodySampling::Prefix(prefix))
        }
        (true, Some(_)) => Err(invalid("expected HTTP body prefix must be 1 to 4096 bytes")),
    }
}

pub(crate) struct ValidatedProbe {
    http: ValidatedHttpRequest,
    baseline: SocketAddr,
    strategy: SocketAddr,
}

pub(crate) struct ValidatedSingleProbe {
    http: ValidatedHttpRequest,
    socks: SocketAddr,
}

struct ValidatedHttpRequest {
    url: Url,
    target: NetLocation,
    transport: Transport,
}

impl ProbeRequest<'_> {
    pub(crate) fn validate(&self) -> io::Result<ValidatedProbe> {
        let url = parse_url(self.target)?;
        validate_listeners(self.baseline, self.strategy)?;
        Ok(ValidatedProbe {
            http: ValidatedHttpRequest::new(url, self.transport)?,
            baseline: self.baseline,
            strategy: self.strategy,
        })
    }
}

impl SingleProbeRequest<'_> {
    pub(crate) fn validate(&self) -> io::Result<ValidatedSingleProbe> {
        let url = parse_url(self.target)?;
        validate_loopback(self.socks)?;
        Ok(ValidatedSingleProbe {
            http: ValidatedHttpRequest::new(url, self.transport)?,
            socks: self.socks,
        })
    }
}

impl ValidatedHttpRequest {
    fn new(url: Url, transport: Transport) -> io::Result<Self> {
        let host = url
            .host_str()
            .expect("validated probe URL")
            .trim_matches(['[', ']']);
        rustls::pki_types::ServerName::try_from(host)
            .map_err(|_| invalid("invalid HTTPS server name"))?;
        let target = NetLocation::new(parse_address(host)?, url.port_or_known_default().unwrap());
        Ok(Self {
            url,
            target,
            transport,
        })
    }
}

/// Compare two local SOCKS5 routes for one target, baseline first.
///
/// Run inside a Tokio runtime with I/O and time enabled. Each attempt has five
/// seconds and reports its own outcome, even if the other attempt fails.
/// Invalid input or trust configuration is returned before connecting.
/// Drop the future to cancel the active attempt and skip any remaining one.
pub async fn compare(request: ProbeRequest<'_>) -> io::Result<Report> {
    compare_with_options(request, HttpProbeOptions::default()).await
}

/// Compare two local SOCKS5 routes with an independent timeout per attempt.
///
/// The timeout must be between 1 millisecond and 30 seconds, inclusive. The
/// baseline runs first. Dropping the future cancels the comparison.
pub async fn compare_with_timeout(
    request: ProbeRequest<'_>,
    timeout: Duration,
) -> io::Result<Report> {
    compare_with_options(
        request,
        HttpProbeOptions {
            timeout,
            ..HttpProbeOptions::default()
        },
    )
    .await
}

/// Compare two local SOCKS5 routes with an optional exact GET body prefix.
///
/// The baseline runs first. Invalid options are rejected before connecting.
pub async fn compare_with_options(
    request: ProbeRequest<'_>,
    options: HttpProbeOptions<'_>,
) -> io::Result<Report> {
    compare_http(request, options, None).await
}

/// Compare two local SOCKS5 routes using an exact inclusive HTTP GET byte range.
pub async fn compare_with_range(
    request: ProbeRequest<'_>,
    options: HttpProbeOptions<'_>,
    range: HttpByteRange,
) -> io::Result<Report> {
    compare_http(request, options, Some(range)).await
}

async fn compare_http(
    request: ProbeRequest<'_>,
    options: HttpProbeOptions<'_>,
    range: Option<HttpByteRange>,
) -> io::Result<Report> {
    let timeout = AttemptTimeout::new(options.timeout)?;
    let sampling = http_body_sampling(request.get_body, options.expected_body_prefix, range)?;
    request
        .validate()?
        .compare(request.ca_pem, timeout, sampling)
        .await
}

/// Probe one local SOCKS5 route with a five-second timeout.
///
/// Run inside a Tokio runtime with I/O and time enabled. Dropping the future
/// cancels the attempt.
pub async fn probe(request: SingleProbeRequest<'_>) -> io::Result<SingleProbeReport> {
    probe_with_options(request, HttpProbeOptions::default()).await
}

/// Probe one local SOCKS5 route with a timeout from 1 millisecond to 30 seconds.
pub async fn probe_with_timeout(
    request: SingleProbeRequest<'_>,
    timeout: Duration,
) -> io::Result<SingleProbeReport> {
    probe_with_options(
        request,
        HttpProbeOptions {
            timeout,
            ..HttpProbeOptions::default()
        },
    )
    .await
}

/// Probe one local SOCKS5 route with an optional exact GET body prefix.
pub async fn probe_with_options(
    request: SingleProbeRequest<'_>,
    options: HttpProbeOptions<'_>,
) -> io::Result<SingleProbeReport> {
    probe_http(request, options, None).await
}

/// Probe one local SOCKS5 route using an exact inclusive HTTP GET byte range.
pub async fn probe_with_range(
    request: SingleProbeRequest<'_>,
    options: HttpProbeOptions<'_>,
    range: HttpByteRange,
) -> io::Result<SingleProbeReport> {
    probe_http(request, options, Some(range)).await
}

async fn probe_http(
    request: SingleProbeRequest<'_>,
    options: HttpProbeOptions<'_>,
    range: Option<HttpByteRange>,
) -> io::Result<SingleProbeReport> {
    let timeout = AttemptTimeout::new(options.timeout)?;
    let sampling = http_body_sampling(request.get_body, options.expected_body_prefix, range)?;
    request
        .validate()?
        .probe(request.ca_pem, timeout, sampling)
        .await
}

impl ValidatedProbe {
    pub(crate) async fn compare(
        self,
        ca_pem: Option<&[u8]>,
        timeout: AttemptTimeout,
        sampling: BodySampling<'_>,
    ) -> io::Result<Report> {
        let config = probe_tls_config(ca_pem)?;
        Ok(Report {
            transport: self.http.transport,
            baseline: attempt(&self.http, self.baseline, &config, timeout, sampling).await,
            strategy: attempt(&self.http, self.strategy, &config, timeout, sampling).await,
        })
    }
}

impl ValidatedSingleProbe {
    pub(crate) async fn probe(
        self,
        ca_pem: Option<&[u8]>,
        timeout: AttemptTimeout,
        sampling: BodySampling<'_>,
    ) -> io::Result<SingleProbeReport> {
        let config = probe_tls_config(ca_pem)?;
        Ok(SingleProbeReport {
            transport: self.http.transport,
            sample: attempt(&self.http, self.socks, &config, timeout, sampling).await,
        })
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub(crate) fn parse_url(value: &str) -> io::Result<Url> {
    let url = Url::parse(value).map_err(|_| invalid("invalid HTTPS URL"))?;
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid(
            "expected an HTTPS URL without credentials or a fragment",
        ));
    }
    if url.port() == Some(0) {
        return Err(invalid("expected a nonzero HTTPS port"));
    }
    Ok(url)
}

fn validate_listeners(baseline: SocketAddr, strategy: SocketAddr) -> io::Result<()> {
    validate_loopback(baseline)?;
    validate_loopback(strategy)?;
    if (baseline.ip(), baseline.port()) == (strategy.ip(), strategy.port()) {
        return Err(invalid("expected two different SOCKS listeners"));
    }
    Ok(())
}

fn validate_loopback(address: SocketAddr) -> io::Result<()> {
    if address.ip().is_loopback() && address.port() != 0 {
        Ok(())
    } else {
        Err(invalid(
            "expected a literal loopback SOCKS address and nonzero port",
        ))
    }
}

fn tls_config(ca_pem: Option<&[u8]>) -> io::Result<rustls::ClientConfig> {
    let time = Arc::new(rustls::time_provider::DefaultTimeProvider);
    let Some(certs) = ca_pem else {
        return Ok(crate::rustls_config_util::create_dns_client_config_at(time));
    };
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(certs) {
        roots
            .add(cert.map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    }
    if roots.is_empty() {
        return Err(invalid("CA PEM contains no certificates"));
    }
    Ok(rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(io::Error::other)?
    .with_root_certificates(roots)
    .with_no_client_auth())
}

pub(crate) fn probe_tls_config(ca_pem: Option<&[u8]>) -> io::Result<rustls::ClientConfig> {
    let mut config = tls_config(ca_pem)?;
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

async fn attempt(
    request: &ValidatedHttpRequest,
    address: SocketAddr,
    tls: &rustls::ClientConfig,
    timeout: AttemptTimeout,
    sampling: BodySampling<'_>,
) -> Sample {
    let start = Instant::now();
    let mut progress = ProbeProgress {
        phase: Phase::SocksConnect,
        status: None,
        traffic: TrafficCounter::new(),
    };
    let attempt = async {
        let ValidatedHttpRequest {
            url,
            target,
            transport,
        } = request;
        match transport {
            Transport::Https | Transport::Http2 => {
                let version = if *transport == Transport::Http2 {
                    HttpVersion::Http2
                } else {
                    HttpVersion::Http1
                };
                https_sample(address, target, url, version, tls, sampling, &mut progress).await
            }
            Transport::Http3 => {
                http3::sample(address, target, url, tls, sampling, &mut progress).await
            }
        }
    };
    let outcome = run_attempt(attempt, timeout).await;
    let socks_traffic = progress.traffic.seal();
    let elapsed_ms = start.elapsed().as_millis() as u64;
    match outcome {
        Ok(sample) => Sample {
            status: Some(sample.status),
            elapsed_ms,
            error: None,
            failed_phase: None,
            failure_reason: None,
            body_bytes: sample.body_bytes,
            socks_traffic,
        },
        Err(failure) => Sample {
            status: progress.status,
            elapsed_ms,
            error: Some(failure.error.to_string()),
            failed_phase: Some(progress.phase),
            failure_reason: Some(failure.reason),
            body_bytes: None,
            socks_traffic,
        },
    }
}

async fn https_sample(
    address: SocketAddr,
    target: &NetLocation,
    url: &Url,
    version: HttpVersion,
    tls: &rustls::ClientConfig,
    sampling: BodySampling<'_>,
    progress: &mut ProbeProgress,
) -> io::Result<HttpSample> {
    let setup = open_socks_tcp(address, target, &progress.traffic, || {
        progress.phase = Phase::SocksHandshake;
    })
    .await?;
    request_http_sample(
        setup,
        url,
        version,
        sampling,
        || tls.clone(),
        |event| match event {
            HttpSampleEvent::TlsHandshake => progress.phase = Phase::TlsHandshake,
            HttpSampleEvent::Request => progress.phase = Phase::HttpHeaders,
            HttpSampleEvent::Response(status) => progress.status = Some(status),
            HttpSampleEvent::Body => progress.phase = Phase::HttpBody,
        },
    )
    .await
}

async fn open_socks_tcp(
    address: SocketAddr,
    target: &NetLocation,
    traffic: &TrafficCounter,
    connected: impl FnOnce(),
) -> io::Result<TcpClientSetupResult> {
    let stream = MeasuredTcp::connect(address, traffic).await?;
    connected();
    SocksTcpClientHandler::new(None)?
        .setup_client_tcp_stream(Box::new(stream), target.clone().into())
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn manual_probe_failure_reasons_distinguish_deadline_and_io_errors() {
        let timeout = AttemptTimeout::new(Duration::from_millis(1)).unwrap();
        let elapsed = run_attempt(std::future::pending::<io::Result<()>>(), timeout)
            .await
            .unwrap_err();
        assert_eq!(elapsed.reason, FailureReason::Deadline);
        assert_eq!(elapsed.error.kind(), io::ErrorKind::TimedOut);

        for (kind, expected) in [
            (io::ErrorKind::TimedOut, FailureReason::Failed),
            (io::ErrorKind::InvalidInput, FailureReason::Failed),
            (
                io::ErrorKind::ConnectionRefused,
                FailureReason::ConnectionRefused,
            ),
            (
                io::ErrorKind::UnexpectedEof,
                FailureReason::ConnectionClosed,
            ),
            (
                io::ErrorKind::ConnectionAborted,
                FailureReason::ConnectionClosed,
            ),
            (
                io::ErrorKind::ConnectionReset,
                FailureReason::ConnectionClosed,
            ),
            (io::ErrorKind::BrokenPipe, FailureReason::ConnectionClosed),
        ] {
            let result = std::future::ready(Err::<(), _>(kind.into()));
            let failed = run_attempt(result, timeout).await.unwrap_err();
            assert_eq!(failed.reason, expected, "{kind:?}");
            assert_eq!(failed.error.kind(), kind);
        }
    }
}
