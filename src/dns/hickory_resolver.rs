//! Resolver implementation using hickory-dns.
//!
//! Uses ProxyRuntimeProvider for all connections, which handles both direct
//! and proxied connections through ClientChainGroup.

use std::fmt::Debug;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::Resolver;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};

use super::runtime::RuntimeDns;
use crate::address::NetLocation;
use crate::client_proxy_chain::ClientChainGroup;
use crate::dns::parsed::IpStrategy;
use crate::dns::proxy_runtime::ProxyRuntimeProvider;
use crate::resolver::Resolver as BlazeCoreResolver;
#[cfg(test)]
use crate::resources::ResourceScope;
use crate::resources::{NetworkCheckpoint, NetworkRevision};

/// Tuning options for hickory-backed resolvers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HickoryResolverOptions {
    pub quic_memory_bytes: usize,
    pub quic_socket_buffer: usize,
    pub ip_strategy: IpStrategy,
    /// Per-request timeout passed to hickory's ResolverOpts.timeout.
    /// None means use hickory's default.
    pub request_timeout: Option<Duration>,
    /// Timeout for establishing TCP/TLS connections to DNS upstreams.
    pub connect_timeout: Duration,
    /// Number of retry attempts for failed queries.
    pub attempts: usize,
}

impl Default for HickoryResolverOptions {
    fn default() -> Self {
        Self::with_limits(crate::config::GlobalLimits::default())
    }
}

impl HickoryResolverOptions {
    pub fn with_limits(limits: crate::config::GlobalLimits) -> Self {
        Self {
            quic_memory_bytes: limits.quic_dns_memory_bytes,
            quic_socket_buffer: limits.quic_socket_buffer,
            ip_strategy: IpStrategy::default(),
            request_timeout: Some(Duration::from_secs(5)),
            connect_timeout: Duration::from_secs(5),
            attempts: 2,
        }
    }
}

/// Resolver implementation using hickory-dns.
/// Uses ProxyRuntimeProvider for all connections (both direct and proxied).
pub struct HickoryResolver {
    plan: ResolverPlan,
    network: NetworkRevision,
    transports: parking_lot::Mutex<(NetworkCheckpoint, Arc<DnsTransports>)>,
    description: String,
}

struct ResolverPlan {
    servers: Vec<NameServerConfig>,
    options: HickoryResolverOptions,
    provider: ProxyRuntimeProvider,
    tls: rustls::ClientConfig,
}

struct DnsTransports {
    inner: Resolver<ProxyRuntimeProvider>,
    exchange: super::exchange::RawDnsExchange,
}

impl ResolverPlan {
    fn build(&self) -> std::io::Result<DnsTransports> {
        let config = ResolverConfig::from_parts(None, vec![], self.servers.clone());
        let mut builder = Resolver::builder_with_config(config, self.provider.clone());
        let resolver_opts = builder.options_mut();
        resolver_opts.ip_strategy = self.options.ip_strategy.to_hickory();
        if let Some(timeout) = self.options.request_timeout {
            resolver_opts.timeout = timeout;
        }
        resolver_opts.attempts = self.options.attempts;
        let exchange = super::exchange::RawDnsExchange::with_tls(
            self.servers.clone(),
            self.provider.clone(),
            resolver_opts.clone(),
            self.tls.clone(),
        );
        let inner = builder
            .with_tls_config(self.tls.clone())
            .build()
            .map_err(|error| std::io::Error::other(format!("failed to build resolver: {error}")))?;
        Ok(DnsTransports { inner, exchange })
    }
}

impl Debug for HickoryResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HickoryResolver")
            .field("description", &self.description)
            .finish()
    }
}

impl HickoryResolver {
    /// Create a TCP DNS resolver.
    #[cfg(test)]
    pub fn tcp(
        addr: SocketAddr,
        chain_group: Arc<ClientChainGroup>,
        bootstrap: Arc<dyn BlazeCoreResolver>,
        options: HickoryResolverOptions,
        resources: &Arc<ResourceScope>,
    ) -> std::io::Result<Self> {
        let mut conn_config = ConnectionConfig::tcp();
        conn_config.port = addr.port();
        Self::build(
            addr.ip(),
            conn_config,
            chain_group,
            bootstrap,
            options,
            format!("tcp://{}", addr),
            resources,
        )
    }

    /// Create a DNS-over-TLS resolver.
    #[cfg(test)]
    pub fn tls(
        addr: SocketAddr,
        server_name: Arc<str>,
        chain_group: Arc<ClientChainGroup>,
        bootstrap: Arc<dyn BlazeCoreResolver>,
        options: HickoryResolverOptions,
        resources: &Arc<ResourceScope>,
    ) -> std::io::Result<Self> {
        let mut conn_config = ConnectionConfig::tls(server_name.clone());
        conn_config.port = addr.port();
        Self::build(
            addr.ip(),
            conn_config,
            chain_group,
            bootstrap,
            options,
            format!("tls://{}#{}", addr, server_name),
            resources,
        )
    }

    /// Create a resolver with multiple nameservers in a single hickory pool.
    /// Hickory's NameServerPool handles ordering and parallelism internally,
    /// avoiding the sequential fallback behavior of CompositeResolver.
    #[cfg(test)]
    pub fn build_pooled(
        servers: Vec<(std::net::IpAddr, ConnectionConfig)>,
        chain_group: Arc<ClientChainGroup>,
        bootstrap: Arc<dyn BlazeCoreResolver>,
        options: HickoryResolverOptions,
        description: String,
        resources: &Arc<ResourceScope>,
    ) -> std::io::Result<Self> {
        Self::build_pooled_at(
            servers,
            chain_group,
            bootstrap,
            options,
            description,
            &RuntimeDns::standalone(resources),
        )
    }

    pub(super) fn build_pooled_at(
        servers: Vec<(std::net::IpAddr, ConnectionConfig)>,
        chain_group: Arc<ClientChainGroup>,
        bootstrap: Arc<dyn BlazeCoreResolver>,
        options: HickoryResolverOptions,
        description: String,
        runtime: &RuntimeDns,
    ) -> std::io::Result<Self> {
        let ns_configs: Vec<NameServerConfig> = servers
            .into_iter()
            .map(|(ip, conn_config)| NameServerConfig::new(ip, true, vec![conn_config]))
            .collect();

        Self::build_with_ns_configs(
            ns_configs,
            chain_group,
            bootstrap,
            options,
            description,
            runtime,
        )
    }

    #[cfg(test)]
    fn build(
        ip: std::net::IpAddr,
        conn_config: ConnectionConfig,
        chain_group: Arc<ClientChainGroup>,
        bootstrap: Arc<dyn BlazeCoreResolver>,
        options: HickoryResolverOptions,
        description: String,
        resources: &Arc<ResourceScope>,
    ) -> std::io::Result<Self> {
        Self::build_single_at(
            (ip, conn_config),
            chain_group,
            bootstrap,
            options,
            description,
            &RuntimeDns::standalone(resources),
        )
    }

    pub(super) fn build_single_at(
        (ip, conn_config): (std::net::IpAddr, ConnectionConfig),
        chain_group: Arc<ClientChainGroup>,
        bootstrap: Arc<dyn BlazeCoreResolver>,
        options: HickoryResolverOptions,
        description: String,
        runtime: &RuntimeDns,
    ) -> std::io::Result<Self> {
        let ns_config = NameServerConfig::new(ip, true, vec![conn_config]);
        Self::build_with_ns_configs(
            vec![ns_config],
            chain_group,
            bootstrap,
            options,
            description,
            runtime,
        )
    }

    pub(super) fn build_with_ns_configs(
        ns_configs: Vec<NameServerConfig>,
        chain_group: Arc<ClientChainGroup>,
        bootstrap: Arc<dyn BlazeCoreResolver>,
        options: HickoryResolverOptions,
        description: String,
        runtime: &RuntimeDns,
    ) -> std::io::Result<Self> {
        if chain_group.may_connect_directly() {
            for server in &ns_configs {
                runtime.egress.check_dns_endpoint(server.ip)?;
            }
        }
        let provider = ProxyRuntimeProvider::with_egress(
            chain_group,
            bootstrap,
            options.connect_timeout,
            &runtime.resources,
            &runtime.egress,
        )
        .with_quic_memory(options.quic_memory_bytes)
        .with_quic_socket_buffer(options.quic_socket_buffer);

        let plan = ResolverPlan {
            servers: ns_configs,
            options,
            provider,
            tls: crate::rustls_config_util::create_dns_client_config_at(
                runtime.clock.time_provider(),
            ),
        };
        let network = runtime.resources.network_revision().clone();
        let checkpoint = network.checkpoint();
        let transports = Arc::new(plan.build()?);
        Ok(Self {
            plan,
            network,
            transports: parking_lot::Mutex::new((checkpoint, transports)),
            description,
        })
    }

    fn current_transports(&self) -> std::io::Result<Arc<DnsTransports>> {
        let mut current = self.transports.lock();
        let checkpoint = self.network.checkpoint();
        if current.0 != checkpoint {
            *current = (checkpoint, Arc::new(self.plan.build()?));
        }
        Ok(current.1.clone())
    }
}

impl BlazeCoreResolver for HickoryResolver {
    fn exchange(&self, request: Vec<u8>) -> crate::resolver::DnsExchangeFuture {
        let current = self.current_transports();
        Box::pin(async move { current?.exchange.exchange(request).await })
    }

    fn exchange_with_deadline(
        &self,
        request: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> crate::resolver::DnsExchangeFuture {
        let current = self.current_transports();
        Box::pin(async move {
            current?
                .exchange
                .exchange_with_deadline(request, deadline)
                .await
        })
    }

    fn resolve_location(
        &self,
        location: &NetLocation,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>>
    {
        // Fast path: if already an IP address, return immediately without DNS lookup
        if let Some(socket_addr) = location.to_socket_addr_nonblocking() {
            return Box::pin(std::future::ready(Ok(vec![socket_addr])));
        }

        let name = location.address().to_string();
        let port = location.port();
        let description = self.description.clone();
        let current = self.current_transports();

        Box::pin(async move {
            let started = std::time::Instant::now();

            let response = current?.inner.lookup_ip(&name).await.map_err(|e| {
                let elapsed = started.elapsed();
                log::warn!(
                    "DNS lookup failed via {}: {}:{} in {:?}: {}",
                    description,
                    name,
                    port,
                    elapsed,
                    e
                );
                super::exchange::net_error(e)
            })?;

            let addrs: Vec<SocketAddr> = response
                .iter()
                .filter(|ip| !ip.is_unspecified())
                .map(|ip| SocketAddr::new(ip, port))
                .collect();

            if addrs.is_empty() {
                return Err(std::io::Error::other(format!(
                    "DNS lookup returned no addresses for {name}"
                )));
            }

            let elapsed = started.elapsed();
            if elapsed > Duration::from_millis(500) {
                log::info!(
                    "slow DNS lookup via {}: {}:{} -> {:?} in {:?}",
                    description,
                    name,
                    port,
                    addrs,
                    elapsed
                );
            } else {
                log::debug!(
                    "DNS lookup via {}: {}:{} -> {:?} in {:?}",
                    description,
                    name,
                    port,
                    addrs,
                    elapsed
                );
            }
            Ok(addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn network_change_replaces_dns_transport_and_cache_once() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let bootstrap = Arc::new(crate::resolver::NativeResolver::new());
        let chain = Arc::new(crate::tcp::chain_builder::build_direct_chain_group(
            bootstrap.clone(),
            &resources,
        ));
        let resolver = HickoryResolver::tcp(
            "127.0.0.1:53".parse().unwrap(),
            chain,
            bootstrap,
            HickoryResolverOptions::default(),
            &resources,
        )
        .unwrap();
        let initial = resolver.current_transports().unwrap();
        assert!(Arc::ptr_eq(
            &initial,
            &resolver.current_transports().unwrap()
        ));

        resources.network_revision().monitor_started();
        resources.network_revision().advance();
        let refreshed = resolver.current_transports().unwrap();
        assert!(!Arc::ptr_eq(&initial, &refreshed));
        assert!(Arc::ptr_eq(
            &refreshed,
            &resolver.current_transports().unwrap()
        ));
    }

    async fn dot_response_after_unsolicited_burst(raw: bool) {
        let resources = crate::resources::test_support::new_scope(Default::default());
        use hickory_resolver::proto::{
            op::{Message, Query},
            rr::{Name, RData, Record, RecordType, rdata::A},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for unsolicited in [0, 99, 100] {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.cert.der().clone()).unwrap();
            let mut tls = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.cert.der().clone()],
                    rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der())
                        .into(),
                )
                .unwrap();
            tls.alpn_protocols = vec![b"dot".to_vec()];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
            let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
            let address = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
            let bootstrap: Arc<dyn BlazeCoreResolver> =
                Arc::new(crate::resolver::NativeResolver::new());
            let chain = Arc::new(crate::tcp::chain_builder::build_direct_chain_group(
                bootstrap.clone(),
                &resources,
            ));
            let resolver = crate::rustls_config_util::with_test_roots(roots, || {
                HickoryResolver::tls(
                    address,
                    "localhost".into(),
                    chain,
                    bootstrap,
                    HickoryResolverOptions {
                        ip_strategy: IpStrategy::Ipv4Only,
                        request_timeout: Some(Duration::from_secs(1)),
                        connect_timeout: Duration::from_secs(1),
                        attempts: 0,
                        ..Default::default()
                    },
                    &resources,
                )
                .unwrap()
            });
            assert_eq!(
                resolver
                    .current_transports()
                    .unwrap()
                    .inner
                    .options()
                    .max_active_requests,
                32
            );
            let (stop, stopped) = tokio::sync::oneshot::channel();
            let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut stream = acceptor.accept(tcp).await.unwrap();
                let length = stream.read_u16().await.unwrap();
                let mut bytes = vec![0; length as usize];
                stream.read_exact(&mut bytes).await.unwrap();
                let mut answer = Message::from_vec(&bytes).unwrap().into_response();
                answer.add_answer(Record::from_rdata(
                    answer.queries[0].name.clone(),
                    60,
                    RData::A(A::new(192, 0, 2, 42)),
                ));
                let mut unrelated = answer.clone();
                unrelated.metadata.id ^= 1;
                let unrelated = unrelated.to_vec().unwrap();
                let answer = answer.to_vec().unwrap();
                let mut batch = Vec::new();
                for _ in 0..unsolicited {
                    batch.extend_from_slice(&(unrelated.len() as u16).to_be_bytes());
                    batch.extend_from_slice(&unrelated);
                }
                batch.extend_from_slice(&(answer.len() as u16).to_be_bytes());
                batch.extend_from_slice(&answer);
                // One TLS write leaves the real answer buffered without another network wakeup.
                stream.write_all(&batch).await.unwrap();
                stream.flush().await.unwrap();
                let _ = stopped.await;
            }));
            let result = if raw {
                let mut request = Message::query();
                request.add_query(Query::query(
                    Name::from_ascii("burst.test.").unwrap(),
                    RecordType::A,
                ));
                resolver
                    .exchange(request.to_vec().unwrap())
                    .await
                    .map(|bytes| {
                        let answer = Message::from_vec(&bytes).unwrap();
                        assert_eq!(answer.answers[0].data, RData::A(A::new(192, 0, 2, 42)));
                    })
            } else {
                resolver
                    .resolve_location(&NetLocation::from_str("burst.test.:443", None).unwrap())
                    .await
                    .map(|addresses| {
                        assert_eq!(addresses, ["192.0.2.42:443".parse::<SocketAddr>().unwrap()]);
                    })
            };
            result.unwrap_or_else(|error| panic!("raw={raw}, unsolicited={unsolicited}: {error}"));
            stop.send(()).unwrap();
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn dot_hostname_lookup_drains_unsolicited_burst() {
        tokio::time::timeout(
            Duration::from_secs(10),
            dot_response_after_unsolicited_burst(false),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn dot_raw_exchange_drains_unsolicited_burst() {
        tokio::time::timeout(
            Duration::from_secs(10),
            dot_response_after_unsolicited_burst(true),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn hostname_lookup_refreshes_only_transport_failures() {
        use crate::resolver::{RefreshPolicy, RefreshingResolver, ResolverFactory};
        use hickory_resolver::proto::{
            op::{Message, ResponseCode},
            rr::{RData, Record, rdata},
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        #[derive(Clone, Copy)]
        enum Failure {
            Timeout,
            NoConnections,
            NxDomain,
        }

        let location = NetLocation::from_str("recovery.example.:443", None).unwrap();
        let expected_addresses: [SocketAddr; 1] = ["198.51.100.7:443".parse().unwrap()];

        for failure in [Failure::Timeout, Failure::NoConnections, Failure::NxDomain] {
            let resources = crate::resources::test_support::new_scope(Default::default());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
                // Keeps the unanswered connection open so the lookup fails by timeout, not EOF.
                let _unanswered_connection = if matches!(failure, Failure::Timeout) {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let length = stream.read_u16().await.unwrap();
                    let mut bytes = vec![0; length as usize];
                    stream.read_exact(&mut bytes).await.unwrap();
                    Some(stream)
                } else {
                    None
                };
                let (mut stream, _) = listener.accept().await.unwrap();
                let length = stream.read_u16().await.unwrap();
                let mut bytes = vec![0; length as usize];
                stream.read_exact(&mut bytes).await.unwrap();
                let mut reply = Message::from_vec(&bytes).unwrap().into_response();
                if matches!(failure, Failure::NxDomain) {
                    reply.metadata.response_code = ResponseCode::NXDomain;
                } else {
                    reply.add_answer(Record::from_rdata(
                        reply.queries[0].name.clone(),
                        60,
                        RData::A(rdata::A("198.51.100.7".parse().unwrap())),
                    ));
                }
                let bytes = reply.to_vec().unwrap();
                stream.write_u16(bytes.len() as u16).await.unwrap();
                stream.write_all(&bytes).await.unwrap();
            }));
            let builds = Arc::new(AtomicUsize::new(0));
            let factory_builds = builds.clone();
            let factory: ResolverFactory = Arc::new(move || {
                let generation = factory_builds.fetch_add(1, Ordering::Relaxed);
                let resources = resources.clone();
                Box::pin(async move {
                    let bootstrap: Arc<dyn BlazeCoreResolver> =
                        Arc::new(crate::resolver::NativeResolver::new());
                    let chain = Arc::new(crate::tcp::chain_builder::build_direct_chain_group(
                        bootstrap.clone(),
                        &resources,
                    ));
                    let options = HickoryResolverOptions {
                        ip_strategy: IpStrategy::Ipv4Only,
                        request_timeout: Some(Duration::from_millis(250)),
                        attempts: 0,
                        ..Default::default()
                    };
                    let resolver = if matches!(failure, Failure::NoConnections) && generation == 0 {
                        HickoryResolver::build_pooled(
                            vec![],
                            chain,
                            bootstrap,
                            options,
                            "empty test pool".into(),
                            &resources,
                        )?
                    } else {
                        HickoryResolver::tcp(address, chain, bootstrap, options, &resources)?
                    };
                    Ok(Arc::new(resolver) as Arc<dyn BlazeCoreResolver>)
                })
            });
            let resolver = RefreshingResolver::new(
                factory,
                RefreshPolicy {
                    max_idle: Duration::from_secs(3600),
                    retry_once_after_refresh: true,
                },
                "hostname refresh regression".into(),
            )
            .await
            .unwrap();
            let result =
                tokio::time::timeout(Duration::from_secs(3), resolver.resolve_location(&location))
                    .await
                    .unwrap();
            match failure {
                Failure::NxDomain => {
                    let error = result.unwrap_err();
                    assert_eq!(error.kind(), std::io::ErrorKind::Other);
                    assert!(
                        error
                            .get_ref()
                            .unwrap()
                            .is::<hickory_resolver::net::NetError>()
                    );
                    assert_eq!(builds.load(Ordering::Relaxed), 1);
                }
                Failure::Timeout | Failure::NoConnections => {
                    assert_eq!(result.unwrap(), expected_addresses);
                    assert_eq!(builds.load(Ordering::Relaxed), 2);
                    assert_eq!(
                        resolver.resolve_location(&location).await.unwrap(),
                        expected_addresses
                    );
                    assert_eq!(builds.load(Ordering::Relaxed), 2);
                }
            }
            server.await.unwrap();
        }
    }

    #[test]
    fn test_hickory_resolver_options_default() {
        let opts = HickoryResolverOptions::default();
        assert_eq!(opts.ip_strategy, IpStrategy::default());
        assert_eq!(opts.request_timeout, Some(Duration::from_secs(5)));
        assert_eq!(opts.connect_timeout, Duration::from_secs(5));
        assert_eq!(opts.attempts, 2);
    }

    #[test]
    fn test_hickory_resolver_options_zero_timeout() {
        let opts = HickoryResolverOptions {
            request_timeout: None,
            ..Default::default()
        };
        assert!(opts.request_timeout.is_none());
    }

    #[test]
    fn test_hickory_resolver_options_custom() {
        let opts = HickoryResolverOptions {
            ip_strategy: IpStrategy::Ipv4Only,
            request_timeout: Some(Duration::from_secs(3)),
            connect_timeout: Duration::from_secs(1),
            attempts: 1,
            ..Default::default()
        };
        assert_eq!(opts.ip_strategy, IpStrategy::Ipv4Only);
        assert_eq!(opts.request_timeout, Some(Duration::from_secs(3)));
        assert_eq!(opts.connect_timeout, Duration::from_secs(1));
        assert_eq!(opts.attempts, 1);
    }
}
