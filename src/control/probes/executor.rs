//! HTTP/TLS probe executor, concrete route acquisition and guarded DNS.
use std::io;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::task::Poll;
use std::time::Instant;

use blazecore_application::probe::{Failure, FailureScope, ProbeExecutor};
use blazecore_domain::probe::{Observation, StatusPolicy};
use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;

use super::{Generation, ProbePolicyDenied, ProbeQuery, local_failure};
use crate::address::NetLocation;
use crate::async_stream::AsyncStream;
use crate::resolver::Resolver;
use crate::tcp::tcp_handler::TcpClientSetupResult;

pub(crate) const BODY_SAMPLE_LIMIT: usize = 4096;

/// One inclusive byte range for a manual HTTP GET probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpByteRange {
    start: u64,
    end: u64,
}

impl HttpByteRange {
    /// Validate an inclusive range containing between 1 and 4096 bytes.
    pub fn new(start: u64, end: u64) -> io::Result<Self> {
        if end
            .checked_sub(start)
            .is_some_and(|span| span < BODY_SAMPLE_LIMIT as u64)
        {
            Ok(Self { start, end })
        } else {
            Err(invalid_range())
        }
    }

    pub fn byte_count(self) -> usize {
        (self.end - self.start) as usize + 1
    }

    fn matches_content_range(self, value: &str) -> Option<()> {
        let (unit, range_and_total) = value.split_once(' ')?;
        let (bounds, total) = range_and_total.split_once('/')?;
        if !unit.eq_ignore_ascii_case("bytes") || bounds.parse::<Self>().ok()? != self {
            return None;
        }
        (total == "*" || parse_decimal(total).is_some_and(|total| total > self.end)).then_some(())
    }
}

impl FromStr for HttpByteRange {
    type Err = io::Error;

    fn from_str(value: &str) -> io::Result<Self> {
        let (start, end) = value.split_once('-').ok_or_else(invalid_range)?;
        Self::new(
            parse_decimal(start).ok_or_else(invalid_range)?,
            parse_decimal(end).ok_or_else(invalid_range)?,
        )
    }
}

fn parse_decimal(value: &str) -> Option<u64> {
    if value.bytes().all(|byte| byte.is_ascii_digit()) {
        value.parse().ok()
    } else {
        None
    }
}

fn invalid_range() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected an inclusive start-end HTTP byte range of 1 to 4096 bytes",
    )
}

#[derive(Clone, Copy)]
pub(crate) enum BodySampling<'a> {
    Head,
    FirstChunk,
    Prefix(&'a [u8]),
    Range {
        range: HttpByteRange,
        prefix: Option<&'a [u8]>,
    },
}

impl<'a> BodySampling<'a> {
    pub(crate) fn method(self) -> http::Method {
        match self {
            Self::Head => http::Method::HEAD,
            Self::FirstChunk | Self::Prefix(_) | Self::Range { .. } => http::Method::GET,
        }
    }

    pub(crate) fn request_headers(self, request: http::request::Builder) -> http::request::Builder {
        match self {
            Self::Range { range, .. } => request.header(
                http::header::RANGE,
                format!("bytes={}-{}", range.start, range.end),
            ),
            _ => request,
        }
    }

    pub(crate) fn validate_response(
        self,
        status: http::StatusCode,
        headers: &http::HeaderMap,
    ) -> io::Result<()> {
        let Self::Range { range, .. } = self else {
            return Ok(());
        };
        if status != http::StatusCode::PARTIAL_CONTENT {
            return Err(RangeMismatch::error(
                "HTTP range response requires status 206",
            ));
        }
        let fields = headers.get_all(http::header::CONTENT_RANGE);
        let mut values = fields.iter();
        let valid = values
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| range.matches_content_range(value))
            .is_some();
        let multipart = headers
            .get_all(http::header::CONTENT_TYPE)
            .iter()
            .any(|value| {
                value.to_str().is_ok_and(|value| {
                    let media_type = value.split(';').next().unwrap_or_default();
                    media_type
                        .trim()
                        .eq_ignore_ascii_case("multipart/byteranges")
                })
            });
        if !valid || values.next().is_some() || multipart {
            return Err(RangeMismatch::error(
                "HTTP Content-Range did not match the requested range",
            ));
        }
        if !matches_range_content_length(headers, range.byte_count()) {
            return Err(RangeMismatch::error(
                "HTTP Content-Length did not match the requested range",
            ));
        }
        Ok(())
    }

    pub(crate) fn sampler(self) -> Option<BodySampler<'a>> {
        let (remaining_prefix, range_length) = match self {
            Self::Head => return None,
            Self::FirstChunk => (None, None),
            Self::Prefix(prefix) => (Some(prefix), None),
            Self::Range { range, prefix } => (prefix, Some(range.byte_count())),
        };
        Some(BodySampler {
            remaining_prefix,
            verified: 0,
            range_length,
            received: 0,
        })
    }
}

fn matches_range_content_length(headers: &http::HeaderMap, byte_count: usize) -> bool {
    headers
        .get_all(http::header::CONTENT_LENGTH)
        .iter()
        .all(|value| {
            value.to_str().is_ok_and(|value| {
                value
                    .split(',')
                    .all(|length| parse_decimal(length.trim_ascii()) == Some(byte_count as u64))
            })
        })
}

pub(crate) struct BodySampler<'a> {
    remaining_prefix: Option<&'a [u8]>,
    verified: usize,
    range_length: Option<usize>,
    received: usize,
}

impl BodySampler<'_> {
    pub(crate) fn observe(&mut self, mut data: impl Buf) -> io::Result<Option<usize>> {
        if let Some(length) = self.range_length {
            if data.remaining() > length - self.received {
                return Err(range_length_mismatch());
            }
            self.received += data.remaining();
        }
        let Some(mut prefix) = self.remaining_prefix else {
            let count = data.remaining().min(BODY_SAMPLE_LIMIT);
            return Ok((self.range_length.is_none() && count != 0).then_some(count));
        };
        while !prefix.is_empty() && data.has_remaining() {
            let chunk = data.chunk();
            let count = prefix.len().min(chunk.len());
            if prefix[..count] != chunk[..count] {
                return Err(BodyPrefixMismatch::error());
            }
            self.verified += count;
            prefix = &prefix[count..];
            data.advance(count);
        }
        self.remaining_prefix = Some(prefix);
        Ok((self.range_length.is_none() && prefix.is_empty()).then_some(self.verified))
    }

    pub(crate) fn finish(self) -> io::Result<usize> {
        if self
            .range_length
            .is_some_and(|length| self.received != length)
        {
            return Err(range_length_mismatch());
        }
        if self
            .remaining_prefix
            .is_some_and(|prefix| !prefix.is_empty())
        {
            Err(BodyPrefixMismatch::error())
        } else {
            Ok(self.range_length.unwrap_or(self.verified))
        }
    }
}

#[derive(Debug)]
pub(crate) struct RangeMismatch(&'static str);

impl RangeMismatch {
    fn error(description: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, Self(description))
    }
}

impl std::fmt::Display for RangeMismatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for RangeMismatch {}

fn range_length_mismatch() -> io::Error {
    RangeMismatch::error("HTTP response body length did not match the requested range")
}

#[derive(Debug)]
pub(crate) struct BodyPrefixMismatch;

impl BodyPrefixMismatch {
    fn error() -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, Self)
    }
}

impl std::fmt::Display for BodyPrefixMismatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("HTTP response body did not match the expected prefix")
    }
}

impl std::error::Error for BodyPrefixMismatch {}

pub(crate) struct HttpSample {
    pub status: u16,
    pub body_bytes: Option<usize>,
}

pub(crate) enum HttpSampleEvent {
    TlsHandshake,
    Request,
    Response(u16),
    Body,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpVersion {
    Http1,
    Http2,
}

pub(super) struct HttpProbe<'a> {
    pub(super) generation: &'a Generation,
    pub(super) name: &'a str,
    pub(super) query: &'a ProbeQuery,
}

impl ProbeExecutor for HttpProbe<'_> {
    type Error = io::Error;

    async fn execute(&self) -> Result<Observation, Failure<io::Error>> {
        crate::control::url_test::BACKGROUND
            .scope((), super::request(self.generation, self.name, self.query))
            .await
            .map(|(delay, satisfied)| Observation { delay, satisfied })
            .map_err(|error| Failure {
                scope: if local_failure(&error) {
                    FailureScope::Local
                } else {
                    FailureScope::Remote
                },
                error,
            })
    }
}

pub(super) async fn request_with_tls_config(
    generation: &Generation,
    name: &str,
    query: &ProbeQuery,
    tls_config: impl FnOnce() -> rustls::ClientConfig,
) -> io::Result<(u16, bool)> {
    let resolver = ProbeResolver::for_query(
        generation.probes.resolver.clone(),
        &generation.probes.forbidden,
        query,
    )?;
    let chain = generation.probes.connector(&generation.catalog, name)?;
    let started = Instant::now();
    let target = resolver.target.clone();
    let resolver: Arc<dyn Resolver> = Arc::new(resolver);
    let setup = chain.connect_tcp(target.into(), &resolver).await?;
    let response = request_http_sample(
        setup,
        &query.url,
        HttpVersion::Http1,
        BodySampling::Head,
        tls_config,
        |_| {},
    )
    .await?;
    let satisfied = StatusPolicy::new(&query.expected).accepts(response.status);
    Ok((
        started.elapsed().as_millis().clamp(1, u16::MAX as u128) as u16,
        satisfied,
    ))
}

pub(crate) async fn request_http_sample(
    setup: TcpClientSetupResult,
    url: &url::Url,
    version: HttpVersion,
    sampling: BodySampling<'_>,
    tls_config: impl FnOnce() -> rustls::ClientConfig,
    mut observe: impl FnMut(HttpSampleEvent),
) -> io::Result<HttpSample> {
    if setup
        .early_data
        .as_ref()
        .is_some_and(|bytes| !bytes.is_empty())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsolicited probe data",
        ));
    }
    let stream: Box<dyn AsyncStream> = if url.scheme() == "https" {
        observe(HttpSampleEvent::TlsHandshake);
        let host = url
            .host_str()
            .expect("probe URL is validated")
            .trim_start_matches('[')
            .trim_end_matches(']');
        let server =
            rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
        let mut config = tls_config();
        if version == HttpVersion::Http2 {
            config.alpn_protocols = vec![b"h2".to_vec()];
        }
        let connection =
            rustls::ClientConnection::new(Arc::new(config), server).map_err(io::Error::other)?;
        let stream = crate::crypto::CryptoTlsStream::handshake(
            setup.client_stream,
            crate::crypto::TlsConnection::new(connection),
            crate::crypto::TlsReadMode::Stream,
            &[],
        )
        .await?;
        if version == HttpVersion::Http2 && stream.alpn_protocol() != Some(b"h2") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS peer did not negotiate HTTP/2 (h2)",
            ));
        }
        Box::new(stream)
    } else {
        setup.client_stream
    };
    request_handshaken_http_sample(stream, url, version, sampling, observe).await
}

pub(crate) async fn request_handshaken_http_sample(
    stream: Box<dyn AsyncStream>,
    url: &url::Url,
    version: HttpVersion,
    sampling: BodySampling<'_>,
    mut observe: impl FnMut(HttpSampleEvent),
) -> io::Result<HttpSample> {
    observe(HttpSampleEvent::Request);
    if version == HttpVersion::Http2 {
        return request_http2_sample(stream, url, sampling, observe).await;
    }

    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(http1_io_error)?;
    let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
    let authority = &url[url::Position::BeforeHost..url::Position::AfterPort];
    let request = hyper::Request::builder()
        .method(sampling.method())
        .uri(if path.is_empty() { "/" } else { path })
        .header("Host", authority)
        .header("Connection", "close");
    let request = sampling
        .request_headers(request)
        .body(Empty::<Bytes>::new())
        .map_err(io::Error::other)?;
    let response = async {
        let mut response = sender.send_request(request).await.map_err(http1_io_error)?;
        let status = response.status().as_u16();
        observe(HttpSampleEvent::Response(status));
        sampling.validate_response(response.status(), response.headers())?;
        let body_bytes = if let Some(sampler) = sampling.sampler() {
            observe(HttpSampleEvent::Body);
            Some(sample_body(response.body_mut(), sampler).await?)
        } else {
            None
        };
        Ok(HttpSample { status, body_bytes })
    };
    tokio::pin!(response);
    // Poll the transport inline so cancellation also drops the body and connection.
    tokio::select! {
        biased;
        _response = &mut response => _response,
        _ = connection => response.await,
    }
}

fn http1_io_error(error: hyper::Error) -> io::Error {
    use std::error::Error;

    let mut cause: Option<&(dyn Error + 'static)> = Some(&error);
    while let Some(source) = cause {
        if source
            .downcast_ref::<hyper::Error>()
            .is_some_and(hyper::Error::is_incomplete_message)
        {
            return io::Error::new(io::ErrorKind::UnexpectedEof, error);
        }
        if let Some(io_error) = source.downcast_ref::<io::Error>()
            && matches!(
                io_error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
            )
        {
            return io::Error::new(io_error.kind(), error);
        }
        cause = source.source();
    }
    io::Error::other(error)
}

async fn request_http2_sample(
    stream: Box<dyn AsyncStream>,
    url: &url::Url,
    sampling: BodySampling<'_>,
    mut observe: impl FnMut(HttpSampleEvent),
) -> io::Result<HttpSample> {
    let (sender, connection) = h2::client::Builder::new()
        .enable_push(false)
        .handshake::<_, Bytes>(stream)
        .await
        .map_err(http2_io_error)?;
    let request = http::Request::builder()
        .method(sampling.method())
        .version(http::Version::HTTP_2)
        .uri(url.as_str());
    let request = sampling
        .request_headers(request)
        .body(())
        .map_err(io::Error::other)?;
    let response = async {
        let mut sender = sender.ready().await.map_err(http2_io_error)?;
        let (response, _) = sender.send_request(request, true).map_err(http2_io_error)?;
        let response = response.await.map_err(http2_io_error)?;
        let status = response.status().as_u16();
        observe(HttpSampleEvent::Response(status));
        sampling.validate_response(response.status(), response.headers())?;
        let body_bytes = if let Some(sampler) = sampling.sampler() {
            observe(HttpSampleEvent::Body);
            Some(sample_http2_body(response.into_body(), sampler).await?)
        } else {
            None
        };
        Ok(HttpSample { status, body_bytes })
    };
    tokio::pin!(response);
    tokio::select! {
        biased;
        _result = &mut response => _result,
        _driver = connection => {
            // The final driver poll can deliver a response before closing.
            if let Poll::Ready(result) = futures::poll!(&mut response) {
                return result;
            }
            _driver.map_err(http2_io_error)?;
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "HTTP/2 connection closed before the response completed",
            ))
        },
    }
}

fn http2_io_error(error: h2::Error) -> io::Error {
    if error.is_io() {
        return error.into_io().expect("HTTP/2 error contains an I/O cause");
    }
    io::Error::other(error)
}

async fn sample_http2_body(
    mut body: h2::RecvStream,
    mut sampler: BodySampler<'_>,
) -> io::Result<usize> {
    while let Some(data) = body.data().await {
        let data = data.map_err(http2_io_error)?;
        body.flow_control()
            .release_capacity(data.len())
            .map_err(http2_io_error)?;
        if let Some(count) = sampler.observe(data)? {
            return Ok(count);
        }
    }
    sampler.finish()
}

async fn sample_body(
    body: &mut hyper::body::Incoming,
    mut sampler: BodySampler<'_>,
) -> io::Result<usize> {
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(http1_io_error)?;
        if let Ok(data) = frame.into_data()
            && let Some(count) = sampler.observe(data)?
        {
            return Ok(count);
        }
    }
    sampler.finish()
}

#[derive(Debug, Clone)]
pub(super) struct ProbeResolver {
    pub(super) inner: Arc<dyn Resolver>,
    pub(super) target: NetLocation,
    pub(super) forbidden_ranges: Vec<ipnetwork::IpNetwork>,
    pub(super) denied: fn(IpAddr) -> bool,
}

impl ProbeResolver {
    fn for_query(
        inner: Arc<dyn Resolver>,
        forbidden_ranges: &[ipnetwork::IpNetwork],
        query: &ProbeQuery,
    ) -> io::Result<Self> {
        let host = query
            .url
            .host_str()
            .unwrap()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let target = NetLocation::new(
            crate::address::parse_address(host)?,
            query.url.port_or_known_default().unwrap(),
        );
        let resolver = Self {
            inner,
            target,
            forbidden_ranges: forbidden_ranges.to_vec(),
            denied: forbidden,
        };
        if let Some(address) = resolver.target.to_socket_addr_nonblocking() {
            resolver.check(&[address])?;
        }
        Ok(resolver)
    }

    fn check(&self, addresses: &[std::net::SocketAddr]) -> io::Result<()> {
        if addresses.is_empty()
            || addresses.iter().any(|address| {
                (self.denied)(address.ip())
                    || self
                        .forbidden_ranges
                        .iter()
                        .any(|range| range.contains(address.ip().to_canonical()))
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                ProbePolicyDenied,
            ));
        }
        Ok(())
    }
}

impl Resolver for ProbeResolver {
    fn resolve_location(&self, location: &NetLocation) -> crate::resolver::ResolveFuture {
        let resolve = self.inner.resolve_location(location);
        if location != &self.target {
            return resolve;
        }
        let policy = self.clone();
        Box::pin(async move {
            let addresses = resolve.await?;
            policy.check(&addresses)?;
            Ok(addresses)
        })
    }
}

pub(super) fn forbidden(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || matches!(ip.octets(), [198, 18 | 19, _, _])
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unicast_link_local()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_range_checks_exact_headers_and_bounds() {
        let range = HttpByteRange::new(u64::MAX - 4095, u64::MAX).unwrap();
        assert_eq!(range.byte_count(), 4096);
        assert!(HttpByteRange::new(0, u64::MAX).is_err());
        assert!(HttpByteRange::new(10, 9).is_err());
        let sampling = BodySampling::Range {
            range,
            prefix: None,
        };
        let mut headers = http::HeaderMap::new();
        let header = "bytes 18446744073709547520-18446744073709551615/*";
        headers.insert(
            http::header::CONTENT_RANGE,
            http::HeaderValue::from_static(header),
        );
        assert!(
            sampling
                .validate_response(http::StatusCode::PARTIAL_CONTENT, &headers)
                .is_ok()
        );
        for (length, expected) in [("4096", true), ("4096, 4096", true), ("4095", false)] {
            headers.insert(
                http::header::CONTENT_LENGTH,
                http::HeaderValue::from_static(length),
            );
            assert_eq!(
                sampling
                    .validate_response(http::StatusCode::PARTIAL_CONTENT, &headers)
                    .is_ok(),
                expected,
                "unexpected result for Content-Length {length}"
            );
        }
        headers.remove(http::header::CONTENT_LENGTH);
        assert!(
            sampling
                .validate_response(http::StatusCode::OK, &headers)
                .is_err()
        );
        headers.append(
            http::header::CONTENT_RANGE,
            http::HeaderValue::from_static(header),
        );
        assert!(
            sampling
                .validate_response(http::StatusCode::PARTIAL_CONTENT, &headers)
                .is_err()
        );
    }

    #[test]
    fn http_range_samples_exact_body_through_end_of_stream() {
        let sampling = BodySampling::Range {
            range: HttpByteRange::new(2, 5).unwrap(),
            prefix: Some(b"ab"),
        };
        let mut sampler = sampling.sampler().unwrap();
        assert_eq!(sampler.observe(&b"a"[..]).unwrap(), None);
        assert_eq!(sampler.observe(&b"bcd"[..]).unwrap(), None);
        assert_eq!(sampler.finish().unwrap(), 4);

        let mut sampler = sampling.sampler().unwrap();
        assert_eq!(sampler.observe(&b"abc"[..]).unwrap(), None);
        assert!(
            sampler
                .finish()
                .unwrap_err()
                .get_ref()
                .unwrap()
                .is::<RangeMismatch>()
        );

        let mut sampler = sampling.sampler().unwrap();
        assert_eq!(sampler.observe(&b"abcd"[..]).unwrap(), None);
        assert!(
            sampler
                .observe(&b"e"[..])
                .unwrap_err()
                .get_ref()
                .unwrap()
                .is::<RangeMismatch>()
        );

        let mut sampler = sampling.sampler().unwrap();
        assert!(
            sampler
                .observe(&b"ac"[..])
                .unwrap_err()
                .get_ref()
                .unwrap()
                .is::<BodyPrefixMismatch>()
        );
    }

    #[test]
    fn body_prefix_sampler_handles_frames_and_segmented_buffers() {
        let mut sampler = BodySampling::Prefix(b"prefix").sampler().unwrap();
        assert_eq!(sampler.observe(&b""[..]).unwrap(), None);
        assert_eq!(sampler.observe(&b"pr"[..]).unwrap(), None);
        let segments = (&b"ef"[..]).chain(&b"ix remainder"[..]);
        assert_eq!(sampler.observe(segments).unwrap(), Some(6));

        let mut sampler = BodySampling::Prefix(b"prefix").sampler().unwrap();
        assert_eq!(sampler.observe(&b"pre"[..]).unwrap(), None);
        let error = sampler.finish().unwrap_err();
        assert!(error.get_ref().unwrap().is::<BodyPrefixMismatch>());
    }
}
