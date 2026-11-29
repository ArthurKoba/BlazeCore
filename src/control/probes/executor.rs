//! HTTP/TLS probe executor, concrete route acquisition and guarded DNS.
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use blazecore_application::probe::{Failure, FailureScope, ProbeExecutor};
use blazecore_domain::probe::{Observation, StatusPolicy};
use bytes::Bytes;
use http_body_util::Empty;

use super::{Generation, ProbePolicyDenied, ProbeQuery, local_failure};
use crate::address::NetLocation;
use crate::resolver::Resolver;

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
    let host = query
        .url
        .host_str()
        .unwrap()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let target = resolver.target.clone();
    let resolver: Arc<dyn Resolver> = Arc::new(resolver);
    let setup = chain.connect_tcp(target.into(), &resolver).await?;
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
    let stream: Box<dyn crate::async_stream::AsyncStream> = if query.url.scheme() == "https" {
        let server =
            rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
        let connection = rustls::ClientConnection::new(Arc::new(tls_config()), server)
            .map_err(io::Error::other)?;
        Box::new(
            crate::crypto::CryptoTlsStream::handshake(
                setup.client_stream,
                crate::crypto::TlsConnection::new(connection),
                crate::crypto::TlsReadMode::Stream,
                &[],
            )
            .await?,
        )
    } else {
        setup.client_stream
    };
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
    let path = &query.url[url::Position::BeforePath..url::Position::AfterQuery];
    let authority = &query.url[url::Position::BeforeHost..url::Position::AfterPort];
    let request = hyper::Request::builder()
        .method("HEAD")
        .uri(if path.is_empty() { "/" } else { path })
        .header("Host", authority)
        .header("Connection", "close")
        .body(Empty::<Bytes>::new())
        .map_err(io::Error::other)?;
    // Poll the transport inline so cancellation drops it before releasing admission.
    let response = sender.send_request(request);
    tokio::pin!(response);
    let response = tokio::select! {
        biased;
        _response = &mut response => _response,
        _ = connection => response.await,
    }
    .map_err(io::Error::other)?;
    let status = response.status().as_u16();
    let satisfied = StatusPolicy::new(&query.expected).accepts(status);
    Ok((
        started.elapsed().as_millis().clamp(1, u16::MAX as u128) as u16,
        satisfied,
    ))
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
