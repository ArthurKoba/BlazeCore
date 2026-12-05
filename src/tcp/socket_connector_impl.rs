//! SocketConnectorImpl - Implementation of SocketConnector trait.
//!
//! Handles TCP and QUIC transports with bind_interface support.
//! Created from the socket-related fields of any ResolvedClientConfig.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::{NonZeroU8, NonZeroU16, NonZeroU32};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll, Waker, ready};

use async_trait::async_trait;
use blazecore_domain::endpoint::{DirectIpFamily, Ipv4OptionPadding, TcpUserTimeout};
use futures::stream::{FuturesUnordered, StreamExt};
use log::{debug, error};
use quinn::Runtime;
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

use crate::address::{NetLocation, ResolvedLocation};
use crate::async_stream::AsyncStream;
use crate::config::{
    ClientQuicConfig, GlobalLimits, ResolvedClientConfig, ResolvedClientProxyConfig, Transport,
    quic_client::Obfuscation,
};
use crate::quic_endpoint::QuicEndpoint;
use crate::quic_stream::QuicStream;
use crate::resolver::{Resolver, resolve_addresses};
use crate::resources::ResourceScope;
#[cfg(test)]
use crate::rustls_config_util::try_create_client_config;
use crate::rustls_config_util::{ClientTlsSettings, try_create_client_config_at};
use crate::socket_util::{EgressSockets, set_tcp_keepalive};
use crate::thread_util::WorkerCount;
use crate::xhttp::{connector as xhttp_connector, quic_profile};

use super::chain_builder::ClientTransportFactory;
use super::socket_connector::SocketConnector;

#[cfg(any(target_os = "linux", windows))]
#[cfg_attr(windows, path = "socket_connector_impl/udp_copy_windows.rs")]
mod udp_copy;
mod udp_ipv4_options;

const MAX_QUIC_ENDPOINTS: usize = 32;
const TCP_FALLBACK_DELAY: std::time::Duration = std::time::Duration::from_millis(250);
const TCP_ATTEMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const NATIVE_QUIC_ATTEMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const MAX_TCP_ATTEMPTS: usize = 2;

fn quic_client_transport(
    protocol: &ResolvedClientProxyConfig,
    is_xhttp: bool,
    is_native: bool,
    obfuscated: bool,
    chrome_initial: bool,
    limits: GlobalLimits,
) -> (quinn::TransportConfig, usize) {
    let mut transport = quinn::TransportConfig::default();
    let memory_bytes =
        crate::resources::configure_quic_transport_with_limits(&mut transport, limits);
    let max_uni_streams = if matches!(protocol, ResolvedClientProxyConfig::Tuic(_)) {
        limits.max_streams_per_connection.unwrap_or(1024).min(1024) as u32
    } else if is_xhttp || is_native {
        16
    } else {
        0
    };
    transport
        .max_concurrent_bidi_streams(0_u32.into())
        .max_concurrent_uni_streams(max_uni_streams.into())
        .keep_alive_interval(
            xhttp_connector::keep_alive(protocol)
                .unwrap_or(Some(std::time::Duration::from_secs(15))),
        )
        .max_idle_timeout(Some(
            std::time::Duration::from_secs(if is_xhttp { 300 } else { 30 })
                .try_into()
                .unwrap(),
        ));
    if is_xhttp {
        transport
            .datagram_receive_buffer_size(None)
            .datagram_send_buffer_size(0);
    }
    if obfuscated {
        let mut mtu = quinn::MtuDiscoveryConfig::default();
        mtu.upper_bound(1452 - crate::quic_client::salamander::OVERHEAD);
        transport.mtu_discovery_config(Some(mtu));
    }
    if let Some(params) = xhttp_connector::quic_params(protocol) {
        params.apply(&mut transport, limits);
        let limit = limits.max_streams_per_connection.unwrap_or(1024).min(1024) as u32;
        transport.max_concurrent_bidi_streams(params.stream_limit(0, limit).into());
    } else if is_xhttp {
        crate::config::xhttp::XhttpQuicParams::default().configure_congestion(&mut transport);
    }
    if chrome_initial {
        quic_profile::configure_transport(&mut transport, limits);
    }
    (transport, memory_bytes)
}

fn interleave_tcp_addresses(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let Some(first) = addresses.first() else {
        return addresses;
    };
    let prefer_ipv6 = first.is_ipv6();
    let (preferred, alternate): (Vec<_>, Vec<_>) = addresses
        .into_iter()
        .partition(|address| address.is_ipv6() == prefer_ipv6);
    let mut alternate = alternate.into_iter();
    let mut ordered = Vec::with_capacity(preferred.len() + alternate.len());
    for address in preferred {
        ordered.push(address);
        if let Some(address) = alternate.next() {
            ordered.push(address);
        }
    }
    ordered.extend(alternate);
    ordered
}

fn canonicalize_mapped_tcp_candidates(addresses: &mut [SocketAddr]) {
    // Normalize before scheduling so the actual IPv4 dials remain in the
    // IPv4 candidate order. Native IPv6 retains its flow and scope metadata.
    for address in addresses {
        if let SocketAddr::V6(mapped) = *address
            && let Some(ipv4) = mapped.ip().to_ipv4_mapped()
        {
            *address = SocketAddr::new(ipv4.into(), mapped.port());
        }
    }
}

pub(crate) async fn connect_tcp_candidates<T, F>(
    addresses: Vec<SocketAddr>,
    connect: impl FnMut(SocketAddr) -> std::io::Result<F>,
) -> std::io::Result<T>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    connect_tcp_candidates_bounded(addresses, None, connect).await
}

pub(crate) async fn connect_tcp_candidates_bounded<T, F>(
    addresses: Vec<SocketAddr>,
    extra_attempts: Option<&tokio::sync::Semaphore>,
    mut connect: impl FnMut(SocketAddr) -> std::io::Result<F>,
) -> std::io::Result<T>
where
    F: std::future::Future<Output = std::io::Result<T>>,
{
    if addresses.len() == 1 {
        return connect(addresses[0])?.await;
    }

    let mut candidates = interleave_tcp_addresses(addresses).into_iter().enumerate();
    let mut fork_permit = None;
    let mut attempts = FuturesUnordered::new();
    let mut next_launch = tokio::time::Instant::now();
    let mut last_error: Option<(usize, std::io::Error)> = None;

    while candidates.len() != 0 || !attempts.is_empty() {
        let has_active = !attempts.is_empty();
        tokio::select! {
            biased;
            Some((_index, _address, _result)) = attempts.next(), if has_active => {
                let (index, address, result) = (_index, _address, _result);
                match result {
                    Ok(stream) => {
                        drop(attempts);
                        return Ok(stream);
                    }
                    Err(error) => {
                        // Either completed branch ends the two-attempt fork, freeing its permit.
                        fork_permit.take();
                        debug!("TCP connect to {address} failed: {error}");
                        if last_error.as_ref().is_none_or(|(previous, _)| index > *previous) {
                            last_error = Some((index, error));
                        }
                        next_launch = tokio::time::Instant::now();
                    }
                }
            }
            _permit = async {
                tokio::time::sleep_until(next_launch).await;
                if has_active
                    && let Some(budget) = extra_attempts
                {
                    return budget.acquire().await.map(Some).map_err(std::io::Error::other);
                }
                Ok(None)
            },
                if candidates.len() != 0 && attempts.len() < MAX_TCP_ATTEMPTS =>
            {
                fork_permit = _permit?;
                let (index, address) = candidates.next().unwrap();
                // Socket creation, binding and protection still fail closed.
                let attempt = connect(address)?;
                attempts.push(async move {
                    let result = tokio::time::timeout(TCP_ATTEMPT_TIMEOUT, attempt)
                        .await
                        .unwrap_or_else(|_| Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut, format!("TCP connect to {address} timed out"),
                        )));
                    (index, address, result)
                });
                next_launch = tokio::time::Instant::now() + TCP_FALLBACK_DELAY;
            }
        }
    }
    Err(last_error
        .map(|(_, error)| error)
        .unwrap_or_else(|| std::io::Error::other("no resolved addresses succeeded")))
}

#[derive(Debug)]
enum TransportConfig {
    Tcp(TcpSocketOptions),
    Quic {
        sni_hostname: Option<String>,
        endpoints: QuicEndpoints,
        native: bool,
    },
}

#[derive(Debug)]
struct TcpSocketOptions {
    no_delay: bool,
    max_segment_size: Option<NonZeroU16>,
    receive_window_clamp: Option<NonZeroU16>,
    hop_limit: Option<NonZeroU8>,
    user_timeout: Option<TcpUserTimeout>,
    notsent_lowat: Option<NonZeroU32>,
}

#[derive(Debug, Clone, Copy)]
struct QuicBuffers {
    memory_bytes: usize,
    socket_buffer: usize,
}

#[derive(Debug)]
enum QuicEndpoints {
    Shared {
        egress: EgressSockets,
        endpoints: Vec<Arc<QuicEndpoint>>,
        next_index: AtomicU8,
    },
    Hopping(Box<HoppingEndpoint>),
    ChromeInitial(Box<ChromeInitialEndpoint>),
}

fn shared_quic_endpoint_count(workers: WorkerCount, native: bool) -> usize {
    if native {
        1
    } else {
        workers.get().min(MAX_QUIC_ENDPOINTS)
    }
}

impl QuicEndpoints {
    fn shared(
        target: &NetLocation,
        bind_interface: Option<&str>,
        count: usize,
        obfs: Option<&Obfuscation>,
        config: quinn::ClientConfig,
        buffers: QuicBuffers,
        factory: &ClientTransportFactory<'_>,
    ) -> std::io::Result<Self> {
        let QuicBuffers {
            memory_bytes,
            socket_buffer,
        } = buffers;
        let mut endpoints = Vec::with_capacity(count);
        for _ in 0..count {
            let bind_interface = bind_interface.map(str::to_owned);
            let udp_socket = if target.address().hostname().is_some() {
                factory.egress().hostname_udp(bind_interface)?
            } else {
                factory
                    .egress()
                    .udp(target.address().is_ipv6(), bind_interface)?
            };
            let socket = wrap_quic_socket(udp_socket.into_std()?, socket_buffer, obfs)?;
            let mut endpoint = QuicEndpoint::with_abstract_socket(
                None,
                socket,
                memory_bytes,
                None,
                factory.resources().clone(),
            )?;
            endpoint.set_default_client_config(config.clone());
            endpoints.push(Arc::new(endpoint));
        }
        Ok(Self::Shared {
            egress: factory.egress().clone(),
            endpoints,
            next_index: AtomicU8::new(0),
        })
    }

    fn open(
        &self,
        address: SocketAddr,
        bind_interface: Option<String>,
    ) -> std::io::Result<Arc<QuicEndpoint>> {
        match self {
            Self::Shared {
                egress,
                endpoints,
                next_index,
            } => {
                egress.check_outbound_address(address.ip())?;
                let index = next_index.fetch_add(1, Ordering::Relaxed) as usize % endpoints.len();
                Ok(endpoints[index].clone())
            }
            Self::Hopping(hopping) => hopping.open(address, bind_interface),
            Self::ChromeInitial(dedicated) => dedicated.open(address, bind_interface),
        }
    }
}

#[derive(Debug)]
struct ChromeInitialEndpoint {
    egress: EgressSockets,
    config: quinn::ClientConfig,
    memory_bytes: usize,
    socket_buffer: usize,
    resources: Arc<ResourceScope>,
}

impl ChromeInitialEndpoint {
    fn open(
        &self,
        address: SocketAddr,
        bind_interface: Option<String>,
    ) -> std::io::Result<Arc<QuicEndpoint>> {
        // A zero-length source CID needs a fresh local address for each connection.
        let socket = self.egress.udp_for(address, bind_interface)?.into_std()?;
        let socket = wrap_quic_socket(socket, self.socket_buffer, None)?;
        let mut endpoint = QuicEndpoint::with_endpoint_config(
            quic_profile::endpoint_config(),
            None,
            socket,
            self.memory_bytes,
            None,
            self.resources.clone(),
        )?;
        endpoint.set_default_client_config(self.config.clone());
        Ok(Arc::new(endpoint))
    }
}

#[derive(Debug)]
struct HoppingEndpoint {
    egress: EgressSockets,
    settings: crate::config::quic_client::HoppingConfig,
    obfs: Option<Obfuscation>,
    config: quinn::ClientConfig,
    memory_bytes: usize,
    socket_buffer: usize,
    resources: Arc<ResourceScope>,
}

impl HoppingEndpoint {
    fn open(
        &self,
        address: SocketAddr,
        bind_interface: Option<String>,
    ) -> std::io::Result<Arc<QuicEndpoint>> {
        let obfs = self.obfs.clone();
        let socket_buffer = self.socket_buffer;
        let egress = self.egress.clone();
        let factory = Arc::new(move || {
            let socket = egress
                .udp_for(address, bind_interface.clone())?
                .into_std()?;
            wrap_quic_socket(socket, socket_buffer, obfs.as_ref())
        });
        let socket = crate::quic_client::hop::HoppingSocket::new(factory, address, &self.settings)?;
        let mut endpoint = QuicEndpoint::with_abstract_socket(
            None,
            socket,
            self.memory_bytes,
            None,
            self.resources.clone(),
        )?;
        endpoint.set_default_client_config(self.config.clone());
        Ok(Arc::new(endpoint))
    }
}

fn wrap_quic_socket(
    socket: std::net::UdpSocket,
    buffer_size: usize,
    obfs: Option<&Obfuscation>,
) -> std::io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
    crate::socket_util::set_udp_socket_buffers(socket2::SockRef::from(&socket), buffer_size);
    let socket = quinn::TokioRuntime.wrap_udp_socket(socket)?;
    Ok(match obfs {
        Some(obfs) => {
            crate::quic_client::salamander::Salamander::wrap(socket, obfs.password().clone())
        }
        None => socket,
    })
}

/// Implementation of SocketConnector for TCP and QUIC transports.
///
/// Created from the socket-related fields of any ResolvedClientConfig:
/// - `bind_interface`
/// - `transport`
/// - `tcp_settings`
/// - `quic_settings`
#[derive(Debug)]
pub struct SocketConnectorImpl {
    egress: EgressSockets,
    bind_interface: Option<String>,
    transport: TransportConfig,
    direct_udp_options: DirectUdpOptions,
    direct_ip_family: Option<DirectIpFamily>,
}

impl SocketConnectorImpl {
    /// Create a SocketConnector from a ResolvedClientConfig's socket-related fields.
    ///
    /// # Arguments
    /// * `config` - The client config (socket fields are extracted)
    /// * `target_address` - The address this connector will connect to (used for QUIC SNI default).
    ///   Pass None for direct protocol (QUIC is not supported for direct).
    ///
    /// # Returns
    /// Returns any socket or QUIC endpoint initialization error.
    #[cfg(test)]
    pub fn from_config(
        config: &ResolvedClientConfig,
        target_address: Option<&NetLocation>,
        resources: &Arc<ResourceScope>,
    ) -> std::io::Result<Self> {
        Self::from_config_with_limits(
            config,
            target_address,
            resources.limits(),
            &ClientTransportFactory::new(
                resources,
                WorkerCount::STANDALONE,
                &Arc::default(),
                &EgressSockets::Standalone,
            ),
        )
    }

    pub fn from_config_with_limits(
        config: &ResolvedClientConfig,
        target_address: Option<&NetLocation>,
        limits: crate::config::GlobalLimits,
        factory: &ClientTransportFactory<'_>,
    ) -> std::io::Result<Self> {
        config.validate_quic_key_exchange(true)?;
        let bind_interface = config.bind_interface.clone().into_option();

        let default_sni_hostname =
            target_address.and_then(|addr| addr.address().hostname().map(ToString::to_string));

        // Direct protocol only supports TCP (no proxy server to connect via QUIC)
        let effective_transport = if config.protocol.is_direct() {
            &Transport::Tcp
        } else {
            &config.transport
        };

        let transport = match *effective_transport {
            Transport::Tcp | Transport::Udp => {
                let no_delay = config
                    .tcp_settings
                    .as_ref()
                    .map(|tc| tc.no_delay)
                    .unwrap_or(true);
                TransportConfig::Tcp(TcpSocketOptions {
                    no_delay,
                    max_segment_size: config.protocol.max_segment_size(),
                    receive_window_clamp: config.protocol.receive_window_clamp(),
                    hop_limit: config.protocol.tcp_hop_limit(),
                    user_timeout: config.protocol.tcp_user_timeout_ms(),
                    notsent_lowat: config.protocol.tcp_notsent_lowat_bytes(),
                })
            }
            Transport::Quic => {
                // QUIC requires a target address for endpoint creation
                let target_address = target_address.ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "QUIC transport requires a target address",
                    )
                })?;

                let ClientQuicConfig {
                    key_exchange_groups,
                    verify,
                    server_fingerprints,
                    alpn_protocols,
                    sni_hostname,
                    key,
                    cert,
                } = config.quic_settings.clone().unwrap_or_default();

                let sni_hostname = if sni_hostname.is_unspecified() {
                    if let Some(ref hostname) = default_sni_hostname {
                        debug!(
                            "Using default sni hostname for QUIC client connection: {}",
                            hostname
                        );
                    }
                    default_sni_hostname.clone()
                } else {
                    sni_hostname.into_option()
                };

                let tls13_suite =
                    match rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256 {
                        rustls::SupportedCipherSuite::Tls13(t) => t,
                        _ => {
                            panic!("Could not retrieve Tls13CipherSuite");
                        }
                    };

                let key_and_cert_bytes = key.zip(cert).map(|(key, cert)| {
                    let cert_bytes = cert.as_bytes().to_vec();
                    let key_bytes = key.as_bytes().to_vec();
                    (key_bytes, cert_bytes)
                });

                let is_xhttp = xhttp_connector::contains(&config.protocol);
                let is_native = config.protocol.is_native_quic();
                let chrome_initial = is_xhttp
                    && xhttp_connector::quic_params(&config.protocol)
                        .is_none_or(|params| params.chrome_initial_profile());
                let (obfs, hopping) = match &config.protocol {
                    crate::config::ResolvedClientProxyConfig::Hysteria2(settings) => {
                        (settings.obfs.clone(), settings.hopping.clone())
                    }
                    _ => (None, None),
                };
                let alpn_protocols = if (is_xhttp || is_native) && alpn_protocols.is_unspecified() {
                    vec!["h3".to_owned()]
                } else {
                    alpn_protocols.into_vec()
                };
                let mut rustls_client_config = try_create_client_config_at(
                    ClientTlsSettings {
                        verify_webpki: verify,
                        server_fingerprints: server_fingerprints.into_vec(),
                        alpn_protocols,
                        enable_sni: sni_hostname.is_some(),
                        client_key_and_cert: key_and_cert_bytes,
                        tls13_only: false,
                        key_exchange_groups: &key_exchange_groups,
                    },
                    factory.clock().time_provider(),
                )?;
                if chrome_initial && key_exchange_groups.is_default() {
                    quic_profile::configure_tls(&mut rustls_client_config);
                }

                let quic_client_config = quinn::crypto::rustls::QuicClientConfig::with_initial(
                    Arc::new(rustls_client_config),
                    tls13_suite.quic_suite().unwrap(),
                )
                .map_err(std::io::Error::other)?;

                let mut quinn_client_config =
                    quinn::ClientConfig::new(Arc::new(quic_client_config));

                let (transport_config, memory_bytes) = quic_client_transport(
                    &config.protocol,
                    is_xhttp,
                    is_native,
                    obfs.is_some(),
                    chrome_initial,
                    limits,
                );

                quinn_client_config.transport_config(Arc::new(transport_config));

                let socket_buffer = limits.quic_socket_buffer;
                let endpoints = if chrome_initial {
                    quic_profile::configure_client(&mut quinn_client_config);
                    QuicEndpoints::ChromeInitial(Box::new(ChromeInitialEndpoint {
                        config: quinn_client_config,
                        memory_bytes,
                        socket_buffer,
                        resources: factory.resources().clone(),
                        egress: factory.egress().clone(),
                    }))
                } else if let Some(settings) = hopping {
                    QuicEndpoints::Hopping(Box::new(HoppingEndpoint {
                        settings,
                        obfs,
                        config: quinn_client_config,
                        memory_bytes,
                        socket_buffer,
                        resources: factory.resources().clone(),
                        egress: factory.egress().clone(),
                    }))
                } else {
                    QuicEndpoints::shared(
                        target_address,
                        bind_interface.as_deref(),
                        shared_quic_endpoint_count(factory.workers(), is_native),
                        obfs.as_ref(),
                        quinn_client_config,
                        QuicBuffers {
                            memory_bytes,
                            socket_buffer,
                        },
                        factory,
                    )?
                };
                TransportConfig::Quic {
                    sni_hostname,
                    endpoints,
                    native: is_native,
                }
            }
        };

        Ok(Self {
            egress: factory.egress().clone(),
            bind_interface,
            transport,
            direct_udp_options: DirectUdpOptions {
                fragmentation: UdpFragmentation::from_config(&config.protocol),
                hop_limit: config.protocol.udp_hop_limit(),
                hop_limit_datagrams: config.protocol.udp_hop_limit_datagrams(),
                ipv4_option_padding: config.protocol.udp_ipv4_option_padding_bytes(),
            },
            direct_ip_family: config.protocol.direct_ip_family(),
        })
    }

    /// Create a simple TCP SocketConnector for direct connections.
    ///
    /// Used when only TCP is needed (no QUIC).
    #[cfg(test)]
    pub fn new_tcp(bind_interface: Option<String>, no_delay: bool) -> Self {
        Self {
            egress: EgressSockets::Standalone,
            bind_interface,
            transport: TransportConfig::Tcp(TcpSocketOptions {
                no_delay,
                max_segment_size: None,
                receive_window_clamp: None,
                hop_limit: None,
                user_timeout: None,
                notsent_lowat: None,
            }),
            direct_udp_options: DirectUdpOptions::default(),
            direct_ip_family: None,
        }
    }
    async fn connect_native_tcp(
        &self,
        resolver: &Arc<dyn Resolver>,
        address: &ResolvedLocation,
        options: &TcpSocketOptions,
    ) -> io::Result<tokio::net::TcpStream> {
        let mut target_addrs = self
            .egress
            .resolve_tcp_candidates(resolver, address, self.direct_ip_family)
            .await?;
        if self.direct_ip_family == Some(DirectIpFamily::Ipv4Only) || options.hop_limit.is_some() {
            canonicalize_mapped_tcp_candidates(&mut target_addrs);
        }
        let stream = connect_tcp_candidates(target_addrs, |address| {
            let socket = self.egress.tcp_for(self.bind_interface.clone(), address)?;
            set_tcp_max_segment_size(&socket, options.max_segment_size)?;
            set_tcp_receive_window_clamp(&socket, options.receive_window_clamp)?;
            set_tcp_user_timeout(&socket, options.user_timeout)?;
            set_tcp_notsent_lowat(&socket, options.notsent_lowat)?;
            if let Some(hop_limit) = options.hop_limit {
                set_unicast_hop_limit(
                    (&socket).into(),
                    address.is_ipv6(),
                    u32::from(hop_limit.get()),
                )?;
            }
            Ok(socket.connect(address))
        })
        .await?;
        if let Err(e) = set_tcp_keepalive(
            &stream,
            std::time::Duration::from_secs(120),
            std::time::Duration::from_secs(30),
        ) {
            error!("Failed to set TCP keepalive: {e}");
        }
        if options.no_delay
            && let Err(e) = stream.set_nodelay(true)
        {
            error!("Failed to set TCP no-delay: {e}");
        }
        Ok(stream)
    }

    async fn connect_quic_candidates<T>(
        &self,
        resolver: &Arc<dyn Resolver>,
        address: &ResolvedLocation,
        open: impl AsyncFn(super::carrier_dialer::QuicCarrier) -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        let TransportConfig::Quic {
            endpoints,
            sni_hostname,
            native,
        } = &self.transport
        else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "not a QUIC socket connector",
            ));
        };
        let mut addresses = match address.resolved_addr() {
            Some(address) => vec![address],
            None => resolve_addresses(resolver, address.location()).await?,
        };
        if address.address().hostname().is_some() {
            addresses.sort_by_key(SocketAddr::is_ipv6);
        }
        let verification_name = address.address().to_string();
        let domain = sni_hostname.as_deref().unwrap_or(&verification_name);
        let mut last_error = std::io::Error::other("no resolved addresses succeeded");
        for address in addresses {
            let endpoint = match endpoints.open(address, self.bind_interface.clone()) {
                Ok(endpoint) => endpoint,
                Err(error) => {
                    debug!("QUIC socket creation for {address} failed: {error}");
                    last_error = error;
                    continue;
                }
            };
            let result = match endpoint.connect(address, domain) {
                Ok(connecting) if *native => {
                    tokio::time::timeout(NATIVE_QUIC_ATTEMPT_TIMEOUT, connecting)
                        .await
                        .map_err(std::io::Error::from)
                        .and_then(|result| result.map_err(std::io::Error::other))
                }
                Ok(connecting) => connecting.await.map_err(std::io::Error::other),
                Err(error) => Err(std::io::Error::other(error)),
            };
            let result = match result {
                Ok(connection) => {
                    open(super::carrier_dialer::QuicCarrier {
                        connection,
                        _endpoint: endpoint,
                    })
                    .await
                }
                Err(error) => Err(error),
            };
            match result {
                Ok(result) => return Ok(result),
                Err(error) => {
                    debug!("QUIC connection to {address} failed: {error}");
                    last_error = error;
                }
            }
        }
        Err(last_error)
    }
}

#[async_trait]
impl SocketConnector for SocketConnectorImpl {
    fn direct_ip_family(&self) -> Option<DirectIpFamily> {
        self.direct_ip_family
    }

    async fn connect_quic(
        &self,
        resolver: &Arc<dyn Resolver>,
        address: &ResolvedLocation,
    ) -> std::io::Result<super::carrier_dialer::QuicCarrier> {
        self.connect_quic_candidates(resolver, address, async |carrier| Ok(carrier))
            .await
    }

    async fn connect(
        &self,
        resolver: &Arc<dyn Resolver>,
        address: &ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncStream>> {
        match &self.transport {
            TransportConfig::Tcp(options) => {
                let stream = self.connect_native_tcp(resolver, address, options).await?;
                Ok(Box::new(stream))
            }
            TransportConfig::Quic { .. } => {
                self.connect_quic_candidates(resolver, address, async |carrier| {
                    let (send, recv) = carrier
                        .connection
                        .open_bi()
                        .await
                        .map_err(std::io::Error::other)?;
                    Ok(Box::new(QuicStream::from(send, recv)) as Box<dyn AsyncStream>)
                })
                .await
            }
        }
    }

    async fn connect_udp_bidirectional(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn crate::async_stream::AsyncMessageStream>> {
        let socket = self
            .open_direct_udp(resolver, target, DirectUdpMode::Unrestricted)
            .await?;
        Ok(Box::new(socket))
    }

    async fn connect_udp_peer_only(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
        deferred: bool,
    ) -> std::io::Result<Box<dyn crate::async_stream::AsyncMessageStream>> {
        let mode = if deferred {
            DirectUdpMode::DeferredPeerOnly
        } else {
            DirectUdpMode::PeerOnly
        };
        Ok(Box::new(
            self.open_direct_udp(resolver, target, mode).await?,
        ))
    }

    fn bind_interface(&self) -> Option<&str> {
        self.bind_interface.as_deref()
    }
}

#[derive(Clone, Copy)]
enum DirectUdpMode {
    Unrestricted,
    PeerOnly,
    DeferredPeerOnly,
}

impl SocketConnectorImpl {
    async fn open_direct_udp(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
        mode: DirectUdpMode,
    ) -> std::io::Result<UnconnectedUdpSocket> {
        debug!(
            "[SocketConnector] connect_udp_bidirectional called, target: {}",
            target.location()
        );

        let remote_addr = self
            .egress
            .resolve_direct_udp_peer(
                resolver,
                target.location(),
                target.resolved_addr(),
                self.direct_ip_family,
            )
            .await?;
        self.direct_udp_options.check_peer(remote_addr)?;
        let bind_interface = self.bind_interface.clone();
        let socket = if matches!(mode, DirectUdpMode::DeferredPeerOnly) {
            UdpSocketState::Deferred {
                egress: self.egress.clone(),
                bind_interface,
                options: self.direct_udp_options,
                reader: None,
            }
        } else {
            open_direct_udp_socket(
                &self.egress,
                remote_addr,
                bind_interface,
                self.direct_udp_options,
            )?
        };
        // Plain Direct permits replies from a different source, including for bound interfaces.
        // Profiled Direct checks each received datagram against the resolved target.
        Ok(UnconnectedUdpSocket {
            socket,
            destination: remote_addr,
            peer_only: !matches!(mode, DirectUdpMode::Unrestricted),
        })
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct DirectUdpOptions {
    fragmentation: UdpFragmentation,
    hop_limit: Option<NonZeroU8>,
    hop_limit_datagrams: Option<NonZeroU16>,
    ipv4_option_padding: Option<Ipv4OptionPadding>,
}

#[derive(Clone, Copy, Debug, Default)]
enum UdpFragmentation {
    #[default]
    System,
    Prohibit,
    AllowIpv4,
}

impl UdpFragmentation {
    fn from_config(protocol: &ResolvedClientProxyConfig) -> Self {
        if protocol.udp_allow_ipv4_fragmentation() {
            Self::AllowIpv4
        } else if protocol.udp_dont_fragment() {
            Self::Prohibit
        } else {
            Self::System
        }
    }
}

impl DirectUdpOptions {
    fn check_peer(self, peer: SocketAddr) -> io::Result<()> {
        let ip = peer.ip().to_canonical();
        if self.ipv4_option_padding.is_some() && !ip.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "udp_ipv4_option_padding_bytes requires an IPv4 peer",
            ));
        }
        if self.hop_limit.is_some() && (ip.is_multicast() || ip == Ipv4Addr::BROADCAST) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "udp_hop_limit requires a unicast destination",
            ));
        }
        Ok(())
    }

    fn apply(self, socket: &UdpSocket, peer: SocketAddr) -> io::Result<Option<LimitedUdpHop>> {
        // A mapped destination uses IPv4 even on the dual-stack socket.
        let ipv6 = peer.ip().to_canonical().is_ipv6();
        match self.fragmentation {
            UdpFragmentation::System => (),
            UdpFragmentation::Prohibit => set_udp_path_mtu_discovery(socket, ipv6, false)?,
            UdpFragmentation::AllowIpv4 if ipv6 => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "udp_allow_ipv4_fragmentation requires an IPv4 peer",
                ));
            }
            UdpFragmentation::AllowIpv4 => set_udp_path_mtu_discovery(socket, false, true)?,
        }
        if let Some(padding) = self.ipv4_option_padding {
            udp_ipv4_options::set(socket, padding)?;
        }
        let Some(hop_limit) = self.hop_limit else {
            return Ok(None);
        };
        let limited = self
            .hop_limit_datagrams
            .map(|count| LimitedUdpHop::new(socket, ipv6, count))
            .transpose()?;
        set_unicast_hop_limit(socket.into(), ipv6, u32::from(hop_limit.get()))?;
        Ok(limited)
    }
}

struct LimitedUdpHop {
    original: u32,
    remaining: u16,
}

impl LimitedUdpHop {
    fn new(socket: &UdpSocket, ipv6: bool, count: NonZeroU16) -> io::Result<Self> {
        let socket = socket2::SockRef::from(socket);
        let original = if ipv6 {
            socket.unicast_hops_v6()?
        } else {
            socket.ttl_v4()?
        };
        Ok(Self {
            original,
            remaining: count.get(),
        })
    }

    fn restore_if_exhausted(
        state: &mut Option<Self>,
        socket: &UdpSocket,
        peer: SocketAddr,
    ) -> io::Result<()> {
        if let Some(limit) = state.as_ref().filter(|limit| limit.remaining == 0) {
            set_unicast_hop_limit(
                socket.into(),
                peer.ip().to_canonical().is_ipv6(),
                limit.original,
            )?;
            *state = None;
        }
        Ok(())
    }

    fn accepted(state: &mut Option<Self>) {
        if let Some(limit) = state {
            limit.remaining -= 1;
        }
    }
}

fn set_unicast_hop_limit(socket: socket2::SockRef<'_>, ipv6: bool, hops: u32) -> io::Result<()> {
    if ipv6 {
        socket.set_unicast_hops_v6(hops)
    } else {
        socket.set_ttl_v4(hops)
    }
}

fn open_direct_udp_socket(
    egress: &EgressSockets,
    peer: SocketAddr,
    bind_interface: Option<String>,
    options: DirectUdpOptions,
) -> io::Result<UdpSocketState> {
    let socket = egress.udp_for(peer, bind_interface)?;
    let hop = options.apply(&socket, peer)?;
    Ok(UdpSocketState::Open { socket, hop })
}

#[cfg(target_os = "linux")]
fn set_udp_path_mtu_discovery(socket: &UdpSocket, ipv6: bool, allow: bool) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let (level, option) = if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER)
    } else {
        (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)
    };
    let value = if allow {
        libc::IP_PMTUDISC_DONT
    } else {
        libc::IP_PMTUDISC_DO
    };
    // The socket and initialized integer are valid until setsockopt returns.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            std::ptr::from_ref(&value).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn set_udp_path_mtu_discovery(socket: &UdpSocket, ipv6: bool, allow: bool) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        IP_MTU_DISCOVER, IP_PMTUDISC_DO, IP_PMTUDISC_DONT, IPPROTO_IP, IPPROTO_IPV6,
        IPV6_MTU_DISCOVER, SOCKET, SOCKET_ERROR, WSAGetLastError, setsockopt,
    };

    let (level, option) = if ipv6 {
        (IPPROTO_IPV6, IPV6_MTU_DISCOVER)
    } else {
        (IPPROTO_IP, IP_MTU_DISCOVER)
    };
    let value = if allow {
        IP_PMTUDISC_DONT
    } else {
        IP_PMTUDISC_DO
    } as u32;
    // The socket and initialized DWORD are valid until setsockopt returns.
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            level,
            option,
            std::ptr::from_ref(&value).cast(),
            std::mem::size_of_val(&value) as i32,
        )
    };
    if result == SOCKET_ERROR {
        // Read this call's Winsock error before making another socket call.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

#[cfg(not(any(windows, target_os = "linux")))]
fn set_udp_path_mtu_discovery(_socket: &UdpSocket, _ipv6: bool, allow: bool) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        if allow {
            "udp_allow_ipv4_fragmentation requires Windows or Linux"
        } else {
            "udp_dont_fragment requires Windows or Linux"
        },
    ))
}

fn set_tcp_max_segment_size(
    socket: &tokio::net::TcpSocket,
    max_segment_size: Option<NonZeroU16>,
) -> std::io::Result<()> {
    let Some(max_segment_size) = max_segment_size else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    {
        socket2::SockRef::from(socket).set_tcp_mss(u32::from(max_segment_size.get()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, max_segment_size);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "max_segment_size requires Linux",
        ))
    }
}

fn set_tcp_receive_window_clamp(
    socket: &tokio::net::TcpSocket,
    receive_window_clamp: Option<NonZeroU16>,
) -> std::io::Result<()> {
    let Some(receive_window_clamp) = receive_window_clamp else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        let value = libc::c_int::from(receive_window_clamp.get());
        // The socket stays borrowed and `value` remains valid throughout setsockopt.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_WINDOW_CLAMP,
                std::ptr::from_ref(&value).cast(),
                std::mem::size_of_val(&value) as libc::socklen_t,
            )
        };
        if result == -1 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, receive_window_clamp);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "receive_window_clamp requires Linux",
        ))
    }
}

fn set_tcp_user_timeout(
    socket: &tokio::net::TcpSocket,
    timeout: Option<TcpUserTimeout>,
) -> io::Result<()> {
    let Some(timeout) = timeout else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    {
        let duration = std::time::Duration::from_millis(u64::from(timeout.as_millis()));
        socket2::SockRef::from(socket).set_tcp_user_timeout(Some(duration))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, timeout);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "tcp_user_timeout_ms requires Linux",
        ))
    }
}

fn set_tcp_notsent_lowat(
    socket: &tokio::net::TcpSocket,
    lowat: Option<NonZeroU32>,
) -> io::Result<()> {
    let Some(lowat) = lowat else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    {
        socket2::SockRef::from(socket).set_tcp_notsent_lowat(lowat.get())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, lowat);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "tcp_notsent_lowat_bytes requires Linux",
        ))
    }
}

enum UdpSocketState {
    Deferred {
        egress: EgressSockets,
        bind_interface: Option<String>,
        options: DirectUdpOptions,
        reader: Option<Waker>,
    },
    Open {
        socket: UdpSocket,
        hop: Option<LimitedUdpHop>,
    },
    Closed,
}

#[cfg(any(target_os = "linux", windows))]
enum UdpCopyOutcome {
    Accepted,
    #[cfg(windows)]
    SocketUnusable {
        accepted: bool,
        error: io::Error,
    },
}

/// A UDP socket wrapper with a fixed destination and optional source filtering.
struct UnconnectedUdpSocket {
    socket: UdpSocketState,
    destination: SocketAddr,
    peer_only: bool,
}

impl UnconnectedUdpSocket {
    fn open_for_write(&mut self) -> io::Result<(&UdpSocket, &mut Option<LimitedUdpHop>)> {
        if let UdpSocketState::Deferred {
            egress,
            bind_interface,
            options,
            reader,
        } = &mut self.socket
        {
            let result =
                open_direct_udp_socket(egress, self.destination, bind_interface.take(), *options);
            let reader = reader.take();
            let result = match result {
                Ok(open) => {
                    self.socket = open;
                    Ok(())
                }
                Err(error) => {
                    self.socket = UdpSocketState::Closed;
                    Err(error)
                }
            };
            if let Some(reader) = reader {
                reader.wake();
            }
            result?;
        }
        match &mut self.socket {
            UdpSocketState::Open { socket, hop } => Ok((socket, hop)),
            _ => Err(std::io::ErrorKind::BrokenPipe.into()),
        }
    }
}

fn same_udp_peer(source: SocketAddr, destination: SocketAddr) -> bool {
    let destination_ip = destination.ip().to_canonical();
    if source.port() != destination.port() || source.ip().to_canonical() != destination_ip {
        return false;
    }
    match (source, destination) {
        (SocketAddr::V6(source), SocketAddr::V6(destination)) if destination_ip.is_ipv6() => {
            let scoped = destination.ip().is_unicast_link_local() || destination.scope_id() != 0;
            !scoped || source.scope_id() == destination.scope_id()
        }
        _ => true,
    }
}

impl crate::async_stream::AsyncReadMessage for UnconnectedUdpSocket {
    fn read_message_eof_on_empty(&self) -> bool {
        false
    }
    fn poll_read_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let socket = match &mut this.socket {
            UdpSocketState::Open { socket, .. } => socket,
            UdpSocketState::Deferred { reader, .. } => {
                match reader {
                    Some(reader) => reader.clone_from(cx.waker()),
                    None => *reader = Some(cx.waker().clone()),
                }
                return Poll::Pending;
            }
            UdpSocketState::Closed => {
                return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
            }
        };
        let filled = buf.filled().len();
        for _ in 0..8 {
            let addr = ready!(socket.poll_recv_from(cx, buf))?;
            if !this.peer_only || same_udp_peer(addr, this.destination) {
                log::debug!(
                    "[UnconnectedUdp] Received {} bytes from {} (target: {})",
                    buf.filled().len(),
                    addr,
                    this.destination
                );
                return Poll::Ready(Ok(()));
            }
            buf.set_filled(filled);
        }
        // Yield before processing more unmatched replies.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl crate::async_stream::AsyncWriteMessage for UnconnectedUdpSocket {
    fn poll_write_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let destination = this.destination;
        let (socket, hop) = this.open_for_write()?;
        LimitedUdpHop::restore_if_exhausted(hop, socket, destination)?;
        ready!(socket.poll_send_to(cx, buf, destination))?;
        LimitedUdpHop::accepted(hop);
        Poll::Ready(Ok(()))
    }
}

impl crate::async_stream::AsyncFlushMessage for UnconnectedUdpSocket {
    fn poll_flush_message(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl crate::async_stream::AsyncShutdownMessage for UnconnectedUdpSocket {
    fn poll_shutdown_message(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if let UdpSocketState::Deferred { reader, .. } = &mut this.socket {
            let reader = reader.take();
            this.socket = UdpSocketState::Closed;
            if let Some(reader) = reader {
                reader.wake();
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl crate::async_stream::AsyncPing for UnconnectedUdpSocket {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl crate::async_stream::AsyncMessageStream for UnconnectedUdpSocket {
    #[cfg(any(target_os = "linux", windows))]
    fn poll_udp_copy_with_hop_limit(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
        hop_limit: NonZeroU8,
    ) -> Poll<io::Result<()>> {
        #[cfg(not(windows))]
        let _ = cx;
        let destination = self.destination;
        let ip = destination.ip().to_canonical();
        if ip.is_multicast() || ip == Ipv4Addr::BROADCAST {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "per-datagram hop limit is unsupported for multicast or limited broadcast",
            )));
        }
        let UdpSocketState::Open { socket, hop } = &mut self.socket else {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        };
        let result = socket.try_io(tokio::io::Interest::WRITABLE, || {
            LimitedUdpHop::restore_if_exhausted(hop, socket, destination)?;
            udp_copy::send(socket, destination, bytes, hop_limit)
        });
        match result {
            Ok(UdpCopyOutcome::Accepted) => {
                LimitedUdpHop::accepted(hop);
                Poll::Ready(Ok(()))
            }
            #[cfg(windows)]
            Ok(UdpCopyOutcome::SocketUnusable { accepted, error }) => {
                if accepted {
                    LimitedUdpHop::accepted(hop);
                }
                self.socket = UdpSocketState::Closed;
                cx.waker().wake_by_ref();
                if accepted {
                    log::debug!("UDP copy hop limit restoration failed after acceptance: {error}");
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Ready(Err(error))
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiled_udp_reply_identity_includes_port_address_and_native_scope() {
        use std::net::SocketAddrV6;

        let expected = "127.0.0.1:443".parse().unwrap();
        assert!(same_udp_peer(
            "[::ffff:127.0.0.1]:443".parse().unwrap(),
            expected
        ));
        assert!(!same_udp_peer("127.0.0.1:444".parse().unwrap(), expected));
        assert!(!same_udp_peer("127.0.0.2:443".parse().unwrap(), expected));

        let ip = "fe80::1".parse().unwrap();
        let expected = SocketAddrV6::new(ip, 443, 1, 7).into();
        assert!(same_udp_peer(
            SocketAddrV6::new(ip, 443, 2, 7).into(),
            expected
        ));
        assert!(!same_udp_peer(
            SocketAddrV6::new(ip, 443, 1, 8).into(),
            expected
        ));
    }
    use crate::option_util::NoneOrOne;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;
    use tokio::time::Instant;

    #[test]
    fn shared_quic_client_endpoint_count_preserves_native_and_platform_limits() {
        assert_eq!(
            shared_quic_endpoint_count(WorkerCount::STANDALONE, false),
            1
        );
        assert_eq!(shared_quic_endpoint_count(WorkerCount::new(2), false), 2);
        assert_eq!(shared_quic_endpoint_count(WorkerCount::new(40), false), 32);
        assert_eq!(shared_quic_endpoint_count(WorkerCount::new(40), true), 1);
    }

    #[derive(Debug)]
    struct FixedResolver(Vec<SocketAddr>);

    impl Resolver for FixedResolver {
        fn resolve_location(
            &self,
            _location: &NetLocation,
        ) -> Pin<Box<dyn std::future::Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>>
        {
            let addresses = self.0.clone();
            Box::pin(async move { Ok(addresses) })
        }
    }

    #[tokio::test]
    async fn direct_ip_family_filters_dns_candidates_and_preserves_explicit_pins() {
        let egress = EgressSockets::Standalone;
        let ipv6 = "[::1]:443".parse().unwrap();
        let mapped = "[::ffff:127.0.0.2]:443".parse().unwrap();
        let ipv4 = "127.0.0.1:443".parse().unwrap();
        let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(vec![ipv6, mapped, ipv4]));
        let hostname = NetLocation::from_str("family.test:443", None).unwrap();
        let target = ResolvedLocation::from(hostname.clone());
        let v4_only = Some(DirectIpFamily::Ipv4Only);
        assert_eq!(
            egress
                .resolve_tcp_candidates(&resolver, &target, v4_only)
                .await
                .unwrap(),
            [mapped, ipv4]
        );
        assert_eq!(
            egress
                .resolve_direct_udp_peer(&resolver, &hostname, None, v4_only)
                .await
                .unwrap(),
            mapped
        );
        assert_eq!(
            egress
                .resolve_direct_udp_peer(&resolver, &hostname, None, None)
                .await
                .unwrap(),
            ipv6
        );
        let pinned = ResolvedLocation::with_resolved(hostname.clone(), ipv6);
        assert_eq!(
            egress
                .resolve_tcp_candidates(&resolver, &pinned, v4_only)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput,
        );
        assert_eq!(
            egress
                .resolve_direct_udp_peer(&resolver, &hostname, Some(ipv6), v4_only)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput,
        );
        assert_eq!(
            egress
                .resolve_direct_udp_peer(&resolver, &hostname, Some(ipv4), v4_only)
                .await
                .unwrap(),
            ipv4
        );
    }

    #[tokio::test]
    async fn direct_ipv4_only_connects_tcp_to_an_ipv4_mapped_pin() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(origin) = listener.local_addr().unwrap() else {
            unreachable!("the fixture owns an IPv4 listener");
        };
        let mapped = SocketAddr::new(origin.ip().to_ipv6_mapped().into(), origin.port());
        let hostname = NetLocation::from_str("family.test:443", None).unwrap();
        let target = ResolvedLocation::with_resolved(hostname, mapped);
        let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(Vec::new()));
        let mut connector = SocketConnectorImpl::new_tcp(None, true);
        connector.direct_ip_family = Some(DirectIpFamily::Ipv4Only);
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let (mut client, (mut server, peer)) =
                tokio::try_join!(connector.connect(&resolver, &target), listener.accept()).unwrap();
            assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
            assert_eq!(target.resolved_addr(), Some(mapped));
            client.write_all(b"mapped").await.unwrap();
            let mut received = [0; 6];
            server.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"mapped");
        })
        .await
        .expect("IPv4-only Direct TCP did not accept the mapped pin");
    }

    #[test]
    fn direct_ipv4_only_preserves_tcp_candidate_order_with_mapped_addresses() {
        let first = "127.0.0.1:443".parse().unwrap();
        let second = "127.0.0.2:443".parse().unwrap();
        let mapped = "[::ffff:127.0.0.3]:443".parse().unwrap();
        let mut candidates = vec![first, second, mapped];
        canonicalize_mapped_tcp_candidates(&mut candidates);
        assert_eq!(
            interleave_tcp_addresses(candidates),
            [first, second, "127.0.0.3:443".parse().unwrap()],
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn managed_shared_quic_rejects_resolved_peer_before_endpoint_selection() {
        use crate::socket_policy::WindowsSocketPolicy;
        use std::{net::Ipv6Addr, num::NonZeroU32};

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let resources = crate::resources::test_support::new_scope(Default::default());
        let endpoint = Arc::new(QuicEndpoint::new(None, socket, 0, resources).unwrap());
        let egress = EgressSockets::ManagedWindows(Arc::new(
            WindowsSocketPolicy::new(
                [Some(NonZeroU32::MIN), None],
                [None, None],
                vec!["127.0.0.1/32".parse().unwrap()],
                vec!["192.0.2.53:53".parse().unwrap()],
            )
            .unwrap(),
        ));
        let connector = SocketConnectorImpl {
            egress: egress.clone(),
            bind_interface: None,
            direct_udp_options: DirectUdpOptions::default(),
            direct_ip_family: None,
            transport: TransportConfig::Quic {
                endpoints: QuicEndpoints::Shared {
                    egress,
                    endpoints: vec![endpoint.clone()],
                    next_index: AtomicU8::new(0),
                },
                sni_hostname: None,
                native: true,
            },
        };
        let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(vec![address]));
        let target = NetLocation::from_str("resolved-quic.test:443", None)
            .unwrap()
            .into();
        let Err(error) = connector.connect_quic(&resolver, &target).await else {
            panic!("the protected QUIC candidate was unexpectedly accepted");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "managed TUN subnet cannot be an outbound target"
        );

        let TransportConfig::Quic { endpoints, .. } = &connector.transport else {
            unreachable!();
        };
        let QuicEndpoints::Shared { next_index, .. } = endpoints else {
            unreachable!();
        };
        assert_eq!(next_index.load(Ordering::Relaxed), 0);
        let allowed = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), address.port());
        assert!(Arc::ptr_eq(
            &endpoints.open(allowed, None).unwrap(),
            &endpoint
        ));
        assert_eq!(next_index.load(Ordering::Relaxed), 1);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn managed_direct_udp_selects_unprotected_candidate_without_opening_a_socket() {
        use crate::socket_policy::LinuxSocketPolicy;

        #[derive(Debug)]
        struct NoDns;

        impl Resolver for NoDns {
            fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
                panic!("a pinned UDP peer must not be resolved again");
            }
        }

        let policy = LinuxSocketPolicy::new(
            "fixture-tun".to_owned(),
            1,
            1,
            vec!["::1/128".parse().unwrap()],
            Vec::new(),
        )
        .unwrap();
        let mut connector = SocketConnectorImpl::new_tcp(None, true);
        connector.egress = EgressSockets::ManagedLinux(policy);
        let denied = "[::1]:443".parse().unwrap();
        let allowed = "127.0.0.1:443".parse().unwrap();
        let target = NetLocation::from_str("final-peer.test:443", None).unwrap();
        let mixed: Arc<dyn Resolver> = Arc::new(FixedResolver(vec![denied, allowed]));
        let socket = connector
            .open_direct_udp(
                &mixed,
                target.clone().into(),
                DirectUdpMode::DeferredPeerOnly,
            )
            .await
            .unwrap();
        assert_eq!(socket.destination, allowed);
        assert!(socket.peer_only);
        assert!(matches!(socket.socket, UdpSocketState::Deferred { .. }));

        let all_denied: Arc<dyn Resolver> = Arc::new(FixedResolver(vec![denied]));
        let no_dns: Arc<dyn Resolver> = Arc::new(NoDns);
        for (resolver, target) in [
            (&all_denied, target.clone().into()),
            (&no_dns, ResolvedLocation::with_resolved(target, denied)),
        ] {
            let Err(error) = connector
                .open_direct_udp(resolver, target, DirectUdpMode::DeferredPeerOnly)
                .await
            else {
                panic!("a protected UDP peer was accepted");
            };
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert_eq!(
                error.to_string(),
                "managed TUN subnet cannot be an outbound target"
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn udp_path_mtu_mode(socket: &impl std::os::fd::AsRawFd, peer: SocketAddr) -> u32 {
        let (level, option) = if peer.ip().to_canonical().is_ipv6() {
            (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER)
        } else {
            (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)
        };
        let mut mode: libc::c_int = 0;
        let expected_len = std::mem::size_of_val(&mode) as libc::socklen_t;
        let mut len = expected_len;
        // The socket and initialized output storage live through getsockopt.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                level,
                option,
                std::ptr::from_mut(&mut mode).cast(),
                &mut len,
            )
        };
        assert_eq!(
            result,
            0,
            "read UDP MTU mode: {}",
            io::Error::last_os_error()
        );
        assert_eq!(len, expected_len);
        u32::try_from(mode).unwrap()
    }

    #[cfg(windows)]
    fn udp_path_mtu_mode(socket: &impl std::os::windows::io::AsRawSocket, peer: SocketAddr) -> u32 {
        use windows_sys::Win32::Networking::WinSock::{
            IP_MTU_DISCOVER, IPPROTO_IP, IPPROTO_IPV6, IPV6_MTU_DISCOVER, SOCKET, WSAGetLastError,
            getsockopt,
        };

        let (level, option) = if peer.ip().to_canonical().is_ipv6() {
            (IPPROTO_IPV6, IPV6_MTU_DISCOVER)
        } else {
            (IPPROTO_IP, IP_MTU_DISCOVER)
        };
        let mut mode = 0u32;
        let expected_len = std::mem::size_of_val(&mode) as i32;
        let mut len = expected_len;
        // The socket and initialized DWORD live through getsockopt.
        let result = unsafe {
            getsockopt(
                socket.as_raw_socket() as SOCKET,
                level,
                option,
                std::ptr::from_mut(&mut mode).cast(),
                &mut len,
            )
        };
        assert_eq!(
            result,
            0,
            "read UDP MTU mode: {}",
            io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
        );
        assert_eq!(len, expected_len);
        mode
    }

    #[cfg(any(target_os = "linux", windows))]
    async fn direct_udp_round_trip(origin: &UdpSocket, stream: &mut UnconnectedUdpSocket) {
        use crate::async_stream::{AsyncReadMessage, AsyncWriteMessage};
        use std::future::poll_fn;

        let request = [0x46; 32];
        let mut bytes = [0; 64];
        poll_fn(|cx| Pin::new(&mut *stream).poll_write_message(cx, &request))
            .await
            .unwrap();
        let UdpSocketState::Open { socket, .. } = &stream.socket else {
            panic!("a successful write must use one native UDP socket");
        };
        let local = socket.local_addr().unwrap();
        assert_eq!(local.is_ipv6(), stream.destination.is_ipv6());
        let (len, peer) = origin.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..len], request.as_slice());
        assert_eq!(
            peer,
            SocketAddr::new(origin.local_addr().unwrap().ip(), local.port())
        );
        origin.send_to(b"df reply", peer).await.unwrap();
        let mut reply = ReadBuf::new(&mut bytes);
        poll_fn(|cx| Pin::new(&mut *stream).poll_read_message(cx, &mut reply))
            .await
            .unwrap();
        assert_eq!(reply.filled(), b"df reply");
    }

    #[cfg(any(target_os = "linux", windows))]
    async fn assert_direct_udp_socket_options(
        origin: &UdpSocket,
        mut stream: UnconnectedUdpSocket,
        mode: DirectUdpMode,
        expected: (u32, u32),
    ) {
        assert_eq!(
            matches!(stream.socket, UdpSocketState::Deferred { .. }),
            matches!(mode, DirectUdpMode::DeferredPeerOnly),
        );
        if let UdpSocketState::Open { socket, .. } = &stream.socket {
            assert_eq!(
                udp_socket_options(socket.into(), stream.destination),
                expected
            );
        }
        direct_udp_round_trip(origin, &mut stream).await;
        let UdpSocketState::Open { socket, .. } = &stream.socket else {
            unreachable!("the first successful datagram opens the socket");
        };
        assert_eq!(
            udp_socket_options(socket.into(), stream.destination),
            expected
        );
    }

    #[cfg(any(target_os = "linux", windows))]
    fn udp_socket_options(socket: socket2::SockRef<'_>, peer: SocketAddr) -> (u32, u32) {
        (
            udp_path_mtu_mode(&*socket, peer),
            socket_hop_limit(&socket, peer.ip().to_canonical().is_ipv6()),
        )
    }

    #[cfg(any(target_os = "linux", windows))]
    fn socket_hop_limit(socket: &socket2::SockRef<'_>, ipv6: bool) -> u32 {
        if ipv6 {
            socket.unicast_hops_v6().unwrap()
        } else {
            socket.ttl_v4().unwrap()
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    async fn native_tcp_hop_limit(
        connector: &SocketConnectorImpl,
        listener: &tokio::net::TcpListener,
        resolver: &Arc<dyn Resolver>,
        target: &ResolvedLocation,
    ) -> u32 {
        let TransportConfig::Tcp(options) = &connector.transport else {
            unreachable!("the fixture configures Direct TCP");
        };
        let (socket, (_, peer)) = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            tokio::try_join!(
                connector.connect_native_tcp(resolver, target, options),
                listener.accept()
            )
        })
        .await
        .expect("native TCP hop limit connection timed out")
        .unwrap();
        let upstream = listener.local_addr().unwrap();
        assert_eq!(peer.ip(), upstream.ip());
        assert_eq!(socket.peer_addr().unwrap(), upstream);
        socket_hop_limit(&(&socket).into(), upstream.is_ipv6())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn direct_tcp_notsent_lowat_sets_native_value_before_connect() {
        let ordinary = tokio::net::TcpSocket::new_v4().unwrap();
        let ordinary_native = socket2::SockRef::from(&ordinary);
        let initial = ordinary_native.tcp_notsent_lowat().unwrap();
        set_tcp_notsent_lowat(&ordinary, None).unwrap();
        assert_eq!(ordinary_native.tcp_notsent_lowat().unwrap(), initial);

        let selected = tokio::net::TcpSocket::new_v4().unwrap();
        let selected_native = socket2::SockRef::from(&selected);
        let user_timeout = selected_native.tcp_user_timeout().unwrap();
        set_tcp_notsent_lowat(&selected, NonZeroU32::new(8192)).unwrap();
        assert_eq!(selected_native.tcp_notsent_lowat().unwrap(), 8192);
        assert_eq!(selected_native.tcp_user_timeout().unwrap(), user_timeout);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn direct_tcp_user_timeout_applies_to_outbound_socket_only() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let mut config = ResolvedClientConfig::default();
        let ordinary = SocketConnectorImpl::from_config(&config, None, &resources).unwrap();
        let ResolvedClientProxyConfig::Direct {
            tcp_user_timeout_ms,
            ..
        } = &mut config.protocol
        else {
            unreachable!("the fixture configures Direct");
        };
        *tcp_user_timeout_ms = Some(TcpUserTimeout::from_millis(2345).unwrap());
        let selected = SocketConnectorImpl::from_config(&config, None, &resources).unwrap();
        let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();
        let target = ResolvedLocation::from(NetLocation::from_ip_addr(peer.ip(), peer.port()));
        for (connector, expected) in [
            (ordinary, None),
            (selected, Some(Duration::from_millis(2345))),
        ] {
            let TransportConfig::Tcp(options) = &connector.transport else {
                unreachable!("the fixture configures Direct TCP");
            };
            let (outbound, (inbound, _)) = tokio::time::timeout(Duration::from_secs(3), async {
                tokio::try_join!(
                    connector.connect_native_tcp(&resolver, &target, options),
                    listener.accept(),
                )
            })
            .await
            .expect("native TCP user timeout connection timed out")
            .unwrap();
            assert_eq!(
                socket2::SockRef::from(&outbound)
                    .tcp_user_timeout()
                    .unwrap(),
                expected
            );
            assert_eq!(
                socket2::SockRef::from(&inbound).tcp_user_timeout().unwrap(),
                None
            );
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    #[tokio::test]
    async fn direct_tcp_hop_limit_applies_to_native_and_mapped_peers_without_affecting_udp() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(Vec::new()));
        for (host, mapped) in [("127.0.0.1", false), ("::1", false), ("127.0.0.1", true)] {
            let listener = tokio::net::TcpListener::bind((host, 0)).await.unwrap();
            let origin = listener.local_addr().unwrap();
            let location = NetLocation::from_ip_addr(origin.ip(), origin.port());
            let baseline = ResolvedLocation::from(location.clone());
            let ordinary = SocketConnectorImpl::new_tcp(None, true);
            let original_limit =
                native_tcp_hop_limit(&ordinary, &listener, &resolver, &baseline).await;
            let limit = if original_limit == 37 { 41 } else { 37 };
            let config = ResolvedClientConfig {
                protocol: ResolvedClientProxyConfig::Direct {
                    max_segment_size: None,
                    receive_window_clamp: None,
                    udp_dont_fragment: false,
                    udp_allow_ipv4_fragmentation: false,
                    udp_hop_limit: None,
                    udp_hop_limit_datagrams: None,
                    udp_ipv4_option_padding_bytes: None,
                    tcp_hop_limit: NonZeroU8::new(limit),
                    tcp_user_timeout_ms: None,
                    tcp_notsent_lowat_bytes: None,
                    ip_family: None,
                },
                ..ResolvedClientConfig::default()
            };
            let selected = SocketConnectorImpl::from_config(&config, None, &resources).unwrap();
            let peer = match (origin, mapped) {
                (SocketAddr::V4(address), true) => {
                    SocketAddr::new(address.ip().to_ipv6_mapped().into(), address.port())
                }
                _ => origin,
            };
            let target = ResolvedLocation::with_resolved(location, peer);
            assert_eq!(
                native_tcp_hop_limit(&selected, &listener, &resolver, &target).await,
                u32::from(limit),
            );
            let ordinary_udp = ordinary
                .open_direct_udp(&resolver, target.clone(), DirectUdpMode::Unrestricted)
                .await
                .unwrap();
            let selected_udp = selected
                .open_direct_udp(&resolver, target, DirectUdpMode::Unrestricted)
                .await
                .unwrap();
            let (
                UdpSocketState::Open {
                    socket: ordinary_udp,
                    ..
                },
                UdpSocketState::Open {
                    socket: selected_udp,
                    ..
                },
            ) = (ordinary_udp.socket, selected_udp.socket)
            else {
                unreachable!("ordinary UDP opens an eager socket");
            };
            assert_eq!(
                udp_socket_options((&ordinary_udp).into(), peer),
                udp_socket_options((&selected_udp).into(), peer),
            );
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    #[tokio::test]
    async fn direct_udp_options_apply_to_native_eager_and_deferred_sockets() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let mut config = ResolvedClientConfig::default();
        let ordinary = SocketConnectorImpl::from_config(&config, None, &resources).unwrap();
        config.protocol = ResolvedClientProxyConfig::Direct {
            max_segment_size: None,
            receive_window_clamp: None,
            udp_dont_fragment: true,
            udp_allow_ipv4_fragmentation: false,
            udp_hop_limit: NonZeroU8::new(37),
            udp_hop_limit_datagrams: None,
            udp_ipv4_option_padding_bytes: None,
            tcp_hop_limit: None,
            tcp_user_timeout_ms: None,
            tcp_notsent_lowat_bytes: None,
            ip_family: None,
        };
        let selected = SocketConnectorImpl::from_config(&config, None, &resources).unwrap();
        let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(Vec::new()));
        #[cfg(target_os = "linux")]
        let dont_fragment = libc::IP_PMTUDISC_DO as u32;
        #[cfg(windows)]
        let dont_fragment = windows_sys::Win32::Networking::WinSock::IP_PMTUDISC_DO as u32;

        for (origin_ip, mapped) in [("127.0.0.1", false), ("::1", false), ("127.0.0.1", true)] {
            let origin = UdpSocket::bind((origin_ip, 0)).await.unwrap();
            let destination = origin.local_addr().unwrap();
            let peer = match (destination, mapped) {
                (SocketAddr::V4(address), true) => {
                    SocketAddr::new(address.ip().to_ipv6_mapped().into(), address.port())
                }
                _ => destination,
            };
            let target = ResolvedLocation::with_resolved(
                NetLocation::from_ip_addr(destination.ip(), destination.port()),
                peer,
            );
            let baseline = socket2::Socket::new(
                socket2::Domain::for_address(peer),
                socket2::Type::DGRAM,
                None,
            )
            .unwrap();
            if peer.is_ipv6() {
                baseline.set_only_v6(false).unwrap();
            }
            let baseline = udp_socket_options((&baseline).into(), peer);
            tokio::time::timeout(Duration::from_secs(3), async {
                for (connector, mode, native_mode) in [
                    (&ordinary, DirectUdpMode::Unrestricted, baseline),
                    (&selected, DirectUdpMode::Unrestricted, (dont_fragment, 37)),
                    (
                        &selected,
                        DirectUdpMode::DeferredPeerOnly,
                        (dont_fragment, 37),
                    ),
                ] {
                    let stream = connector
                        .open_direct_udp(&resolver, target.clone(), mode)
                        .await
                        .unwrap();
                    assert_eq!(stream.destination, peer);
                    assert_direct_udp_socket_options(&origin, stream, mode, native_mode).await;
                }
            })
            .await
            .expect("native UDP socket-local options loopback exchange timed out");
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    #[tokio::test]
    async fn direct_udp_allows_native_ipv4_fragmentation_in_eager_and_deferred_modes() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let config = ResolvedClientConfig {
            protocol: ResolvedClientProxyConfig::Direct {
                max_segment_size: None,
                receive_window_clamp: None,
                udp_dont_fragment: false,
                udp_allow_ipv4_fragmentation: true,
                udp_hop_limit: NonZeroU8::new(37),
                udp_hop_limit_datagrams: None,
                udp_ipv4_option_padding_bytes: None,
                tcp_hop_limit: None,
                tcp_user_timeout_ms: None,
                tcp_notsent_lowat_bytes: None,
                ip_family: Some(DirectIpFamily::Ipv4Only),
            },
            ..Default::default()
        };
        let connector = SocketConnectorImpl::from_config(&config, None, &resources).unwrap();
        let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(Vec::new()));
        #[cfg(target_os = "linux")]
        let allow_fragmentation = libc::IP_PMTUDISC_DONT as u32;
        #[cfg(windows)]
        let allow_fragmentation = windows_sys::Win32::Networking::WinSock::IP_PMTUDISC_DONT as u32;
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(address) = origin.local_addr().unwrap() else {
            unreachable!("origin uses IPv4");
        };
        let location = NetLocation::from_ip_addr((*address.ip()).into(), address.port());
        let mapped = SocketAddr::new(address.ip().to_ipv6_mapped().into(), address.port());
        tokio::time::timeout(Duration::from_secs(3), async {
            for peer in [SocketAddr::V4(address), mapped] {
                let target = ResolvedLocation::with_resolved(location.clone(), peer);
                for mode in [DirectUdpMode::Unrestricted, DirectUdpMode::DeferredPeerOnly] {
                    let stream = connector
                        .open_direct_udp(&resolver, target.clone(), mode)
                        .await
                        .unwrap();
                    assert_eq!(stream.destination, peer);
                    assert_direct_udp_socket_options(
                        &origin,
                        stream,
                        mode,
                        (allow_fragmentation, 37),
                    )
                    .await;
                }
            }
        })
        .await
        .expect("native UDP socket-local options loopback exchange timed out");
    }

    #[cfg(any(target_os = "linux", windows))]
    #[tokio::test]
    async fn direct_udp_ipv4_option_padding_uses_existing_native_socket() {
        let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(Vec::new()));
        let mut connector = SocketConnectorImpl::new_tcp(None, true);
        connector.direct_udp_options.ipv4_option_padding = Ipv4OptionPadding::from_bytes(8);
        connector.direct_udp_options.fragmentation = UdpFragmentation::Prohibit;
        assert!(
            connector
                .direct_udp_options
                .check_peer("[::1]:53".parse().unwrap())
                .is_err()
        );
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(address) = origin.local_addr().unwrap() else {
            unreachable!("origin uses IPv4");
        };
        let location = NetLocation::from_ip_addr((*address.ip()).into(), address.port());
        let mapped = SocketAddr::new(address.ip().to_ipv6_mapped().into(), address.port());
        let cases = [
            (SocketAddr::V4(address), DirectUdpMode::Unrestricted),
            (mapped, DirectUdpMode::DeferredPeerOnly),
        ];
        #[cfg(target_os = "linux")]
        let dont_fragment = libc::IP_PMTUDISC_DO as u32;
        #[cfg(windows)]
        let dont_fragment = windows_sys::Win32::Networking::WinSock::IP_PMTUDISC_DO as u32;
        tokio::time::timeout(Duration::from_secs(3), async {
            for (peer, mode) in cases {
                let target = ResolvedLocation::with_resolved(location.clone(), peer);
                let mut stream = connector
                    .open_direct_udp(&resolver, target, mode)
                    .await
                    .unwrap();
                if let UdpSocketState::Open { socket, .. } = &stream.socket {
                    assert_eq!(udp_ipv4_options::readback(socket).unwrap(), [1; 8]);
                }
                direct_udp_round_trip(&origin, &mut stream).await;
                let UdpSocketState::Open { socket, .. } = &stream.socket else {
                    panic!("the first permitted write must open the native socket");
                };
                assert_eq!(udp_ipv4_options::readback(socket).unwrap(), [1; 8]);
                assert_eq!(udp_path_mtu_mode(socket, peer), dont_fragment);
            }
        })
        .await
        .expect("native IPv4 options loopback exchange timed out");
    }

    #[test]
    fn direct_udp_hop_limit_rejects_non_unicast_destinations() {
        let options = DirectUdpOptions {
            fragmentation: UdpFragmentation::System,
            hop_limit: NonZeroU8::new(37),
            hop_limit_datagrams: None,
            ipv4_option_padding: None,
        };
        for peer in [
            "224.0.0.1:53",
            "255.255.255.255:53",
            "[ff02::1]:53",
            "[::ffff:224.0.0.1]:53",
        ] {
            let peer = peer.parse().unwrap();
            DirectUdpOptions::default().check_peer(peer).unwrap();
            assert_eq!(
                options.check_peer(peer).unwrap_err().to_string(),
                "udp_hop_limit requires a unicast destination",
            );
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    fn direct_udp_hop_state(stream: &UnconnectedUdpSocket) -> (u32, Option<u16>) {
        let UdpSocketState::Open { socket, hop } = &stream.socket else {
            panic!("an attempted write must allocate the native socket");
        };
        (
            socket_hop_limit(
                &socket.into(),
                stream.destination.ip().to_canonical().is_ipv6(),
            ),
            hop.as_ref().map(|limit| limit.remaining),
        )
    }

    #[cfg(any(target_os = "linux", windows))]
    #[tokio::test]
    async fn direct_udp_hop_limit_restores_default_after_successful_datagrams() {
        use crate::async_stream::AsyncWriteMessage;
        use std::future::poll_fn;

        let resources = crate::resources::test_support::new_scope(Default::default());
        let mut config = ResolvedClientConfig::default();
        let ordinary = SocketConnectorImpl::from_config(&config, None, &resources).unwrap();
        let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(Vec::new()));
        let oversized = vec![0u8; 65536];
        for (ip, mode) in [
            ("127.0.0.1", DirectUdpMode::Unrestricted),
            ("::1", DirectUdpMode::DeferredPeerOnly),
        ] {
            let origin = UdpSocket::bind((ip, 0)).await.unwrap();
            let peer = origin.local_addr().unwrap();
            let target = ResolvedLocation::from(NetLocation::from_ip_addr(peer.ip(), peer.port()));
            let baseline = ordinary
                .open_direct_udp(&resolver, target.clone(), DirectUdpMode::Unrestricted)
                .await
                .unwrap();
            let (default_hops, _) = direct_udp_hop_state(&baseline);
            let configured = if default_hops == 37 { 41 } else { 37 };
            config.protocol = ResolvedClientProxyConfig::Direct {
                max_segment_size: None,
                receive_window_clamp: None,
                udp_dont_fragment: false,
                udp_allow_ipv4_fragmentation: false,
                udp_hop_limit: NonZeroU8::new(configured),
                udp_hop_limit_datagrams: NonZeroU16::new(1),
                udp_ipv4_option_padding_bytes: None,
                tcp_hop_limit: None,
                tcp_user_timeout_ms: None,
                tcp_notsent_lowat_bytes: None,
                ip_family: None,
            };
            let selected = SocketConnectorImpl::from_config(&config, None, &resources).unwrap();
            let mut stream = selected
                .open_direct_udp(&resolver, target, mode)
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(3), async {
                assert!(
                    poll_fn(|cx| Pin::new(&mut stream).poll_write_message(cx, &oversized))
                        .await
                        .is_err()
                );
                assert_eq!(
                    direct_udp_hop_state(&stream),
                    (u32::from(configured), Some(1))
                );
                direct_udp_round_trip(&origin, &mut stream).await;
                assert_eq!(
                    direct_udp_hop_state(&stream),
                    (u32::from(configured), Some(0))
                );
                direct_udp_round_trip(&origin, &mut stream).await;
                assert_eq!(direct_udp_hop_state(&stream), (default_hops, None));
            })
            .await
            .expect("native UDP socket-local options loopback exchange timed out");
        }
    }

    #[tokio::test]
    async fn strict_direct_udp_opens_native_socket_only_when_written() {
        use crate::async_stream::{
            AsyncFlushMessage, AsyncReadMessage, AsyncShutdownMessage, AsyncWriteMessage,
        };
        use std::{future::poll_fn, task::Wake};

        #[derive(Default)]
        struct ReadWake(AtomicUsize);
        impl Wake for ReadWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = origin.local_addr().unwrap();
        let target = NetLocation::from_ip_addr(address.ip(), address.port());
        let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(Vec::new()));
        let connector = SocketConnectorImpl::new_tcp(None, true);
        let mut stream = connector
            .open_direct_udp(
                &resolver,
                target.clone().into(),
                DirectUdpMode::DeferredPeerOnly,
            )
            .await
            .unwrap();
        let reader = Arc::new(ReadWake::default());
        let waker = Waker::from(reader.clone());
        let cx = &mut Context::from_waker(&waker);
        let mut bytes = [0; 32];
        let mut buffer = ReadBuf::new(&mut bytes);
        assert!(
            Pin::new(&mut stream)
                .poll_read_message(cx, &mut buffer)
                .is_pending()
        );
        assert!(matches!(
            Pin::new(&mut stream).poll_flush_message(cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(stream.socket, UdpSocketState::Deferred { .. }));
        assert_eq!(reader.0.load(Ordering::Relaxed), 0);

        #[cfg(any(target_os = "linux", windows))]
        {
            use crate::async_stream::AsyncMessageStream;

            assert!(matches!(
                Pin::new(&mut stream).poll_udp_copy_with_hop_limit(
                    cx,
                    b"copy",
                    NonZeroU8::new(37).unwrap(),
                ),
                Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::NotConnected
            ));
            assert!(matches!(stream.socket, UdpSocketState::Deferred { .. }));
            assert_eq!(reader.0.load(Ordering::Relaxed), 0);
        }

        tokio::time::timeout(Duration::from_secs(2), async {
            poll_fn(|cx| Pin::new(&mut stream).poll_write_message(cx, b"request"))
                .await
                .unwrap();
            let UdpSocketState::Open { socket, .. } = &stream.socket else {
                panic!("permitted write must open one native UDP socket");
            };
            let local = socket.local_addr().unwrap();
            let (len, peer) = origin.recv_from(&mut bytes).await.unwrap();
            assert_eq!(&bytes[..len], b"request");
            assert_eq!(peer, SocketAddr::new(address.ip(), local.port()));
            origin.send_to(b"reply", peer).await.unwrap();
            let mut reply = ReadBuf::new(&mut bytes);
            poll_fn(|cx| Pin::new(&mut stream).poll_read_message(cx, &mut reply))
                .await
                .unwrap();
            assert_eq!(reply.filled(), b"reply");
        })
        .await
        .unwrap();
        assert_eq!(reader.0.load(Ordering::Relaxed), 1);

        let mut unopened = connector
            .open_direct_udp(&resolver, target.into(), DirectUdpMode::DeferredPeerOnly)
            .await
            .unwrap();
        let mut buffer = ReadBuf::new(&mut bytes);
        assert!(
            Pin::new(&mut unopened)
                .poll_read_message(cx, &mut buffer)
                .is_pending()
        );
        assert!(matches!(
            Pin::new(&mut unopened).poll_shutdown_message(cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(unopened.socket, UdpSocketState::Closed));
        assert_eq!(reader.0.load(Ordering::Relaxed), 2);
        assert!(matches!(
            Pin::new(&mut unopened).poll_write_message(cx, b"closed"),
            Poll::Ready(Err(error)) if error.kind() == std::io::ErrorKind::BrokenPipe
        ));
    }

    #[tokio::test]
    async fn routed_ip_pins_first_answer_instead_of_dialing_an_unjudged_fallback() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        use crate::address::NetLocationMask;
        use crate::client_proxy_selector::{
            ClientProxySelector, ConnectAction, ConnectDecision, ConnectRule,
        };
        let refused = tokio::net::TcpSocket::new_v4().unwrap();
        refused.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let reachable = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let good = SocketAddr::from(([127, 0, 0, 1], reachable.local_addr().unwrap().port()));
        let resolver: Arc<dyn Resolver> =
            Arc::new(FixedResolver(vec![refused.local_addr().unwrap(), good]));
        let selector = ClientProxySelector::new(vec![ConnectRule::new(
            vec![NetLocationMask::from("127.0.0.0/8").unwrap()],
            ConnectAction::new_allow(
                None,
                super::super::chain_builder::build_direct_chain_group(resolver.clone(), &resources),
            ),
        )]);
        let location: ResolvedLocation = NetLocation::from_str("fallback.example:443", None)
            .unwrap()
            .into();
        let ConnectDecision::Allow {
            remote_location, ..
        } = selector.judge(location.clone(), &resolver).await.unwrap()
        else {
            panic!("expected allow")
        };
        assert_eq!(
            remote_location.resolved_addr(),
            Some(refused.local_addr().unwrap())
        );
        let connector = SocketConnectorImpl::new_tcp(None, true);
        assert!(
            connector
                .connect(&resolver, &remote_location)
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(20), reachable.accept())
                .await
                .is_err()
        );
        let stream = connector.connect(&resolver, &location).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), reachable.accept())
            .await
            .unwrap()
            .unwrap();
        drop(stream);
    }

    #[tokio::test]
    async fn quic_hostname_verification_survives_explicit_null_sni() {
        check_quic_verification(
            "localhost",
            "localhost",
            NoneOrOne::None,
            false,
            true,
            &[
                "{type: socks}",
                "{type: xhttp, http_version: h3, protocol: {type: socks}}",
            ],
        )
        .await;
    }

    const QUIC_PROTOCOLS: &[&str] = &[
        "{type: socks}",
        "{type: xhttp, http_version: h3, protocol: {type: socks}}",
        "{type: xhttp, http_version: h3, quic_params: {disableChromeParrot: true}, protocol: {type: socks}}",
        "{type: hysteria2, password: password}",
        "{type: tuic, uuid: 01234567-89ab-4def-8123-456789abcdef, password: password}",
    ];

    #[tokio::test]
    async fn quic_verifies_ip_certificates_without_sni() {
        for (host, ipv6) in [("127.0.0.1", false), ("::1", true)] {
            for sni in [NoneOrOne::Unspecified, NoneOrOne::None] {
                check_quic_verification(host, host, sni, ipv6, true, QUIC_PROTOCOLS).await;
            }
        }
    }

    #[tokio::test]
    async fn quic_verifies_hostnames_and_sni_overrides() {
        use NoneOrOne::{One, Unspecified};

        for (host, certificate_name, sni, ipv6, succeeds) in [
            ("localhost", "localhost", Unspecified, false, true),
            ("localhost", "localhost", NoneOrOne::None, true, true),
            ("127.0.0.1", "localhost", One("localhost"), false, true),
            ("::1", "localhost", One("localhost"), true, true),
            ("127.0.0.1", "localhost", Unspecified, false, false),
            ("::1", "localhost", NoneOrOne::None, true, false),
            ("127.0.0.1", "example.com", NoneOrOne::None, false, false),
            ("::1", "example.com", Unspecified, true, false),
            ("localhost", "localhost", One("wrong.example"), true, false),
        ] {
            check_quic_verification(host, certificate_name, sni, ipv6, succeeds, QUIC_PROTOCOLS)
                .await;
        }
    }

    async fn check_quic_verification(
        host: &str,
        certificate_name: &str,
        sni: NoneOrOne<&str>,
        ipv6: bool,
        succeeds: bool,
        protocols: &[&str],
    ) {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let certificate =
            rcgen::generate_simple_self_signed(vec![certificate_name.into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.cert.der().clone()).unwrap();
        let mut server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der())
                .into(),
        )
        .unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let server = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(
                quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap(),
            )),
            if ipv6 { "[::]:0" } else { "0.0.0.0:0" }.parse().unwrap(),
        )
        .unwrap();
        let port = server.local_addr().unwrap().port();
        let peer_address = format!("{}:{port}", if ipv6 { "[::1]" } else { "127.0.0.1" });
        let resolver: Arc<dyn Resolver> =
            Arc::new(FixedResolver(vec![peer_address.parse().unwrap()]));
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .unwrap();
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_owned()
        };
        let sni_yaml = match sni {
            NoneOrOne::Unspecified => String::new(),
            NoneOrOne::None => "sni_hostname: null, ".into(),
            NoneOrOne::One(name) => format!("sni_hostname: '{name}', "),
        };
        for protocol in protocols {
            let config: ResolvedClientConfig = crate::config::test_support::from_yaml(&format!(
                "address: '{host}:{port}'\ntransport: quic\nquic_settings: {{verify: true, {sni_yaml}alpn_protocols: [h3]}}\nprotocol: {protocol}\n"
            ))
            .unwrap();
            let expected_sni = match sni {
                NoneOrOne::Unspecified => config.address.address().hostname(),
                NoneOrOne::None => None,
                NoneOrOne::One(name) => Some(name),
            };
            let mut connector =
                SocketConnectorImpl::from_config(&config, Some(&config.address), &resources)
                    .unwrap();
            let TransportConfig::Quic {
                endpoints,
                sni_hostname,
                ..
            } = &mut connector.transport
            else {
                unreachable!()
            };
            assert_eq!(sni_hostname.as_deref(), expected_sni);
            install_test_quic_trust(endpoints, sni_hostname.is_some(), &verifier);
            tokio::time::timeout(Duration::from_secs(3), async {
                let target = ResolvedLocation::new(config.address.clone());
                let (client, peer) =
                    tokio::join!(connector.connect_quic(&resolver, &target), async {
                        server.accept().await.unwrap().await
                    },);
                if !succeeds {
                    let error = match client {
                        Err(error) => error,
                        Ok(_) => panic!("certificate name mismatch unexpectedly succeeded"),
                    };
                    assert!(error.to_string().contains("not valid for name"), "{error}");
                    assert!(peer.is_err());
                    return;
                }
                let client = client.unwrap();
                let peer = peer.unwrap();
                let handshake = peer
                    .handshake_data()
                    .unwrap()
                    .downcast::<quinn::crypto::rustls::HandshakeData>()
                    .unwrap();
                assert_eq!(handshake.server_name.as_deref(), expected_sni);
                client.connection.close(0u32.into(), b"done");
            })
            .await
            .unwrap();
        }
        server.close(0u32.into(), b"done");
    }

    fn install_test_quic_trust(
        endpoints: &mut QuicEndpoints,
        send_sni: bool,
        verifier: &Arc<rustls::client::WebPkiServerVerifier>,
    ) {
        let mut tls = try_create_client_config(
            true,
            vec![],
            vec!["h3".into()],
            send_sni,
            None,
            false,
            &Default::default(),
        )
        .unwrap();
        if matches!(endpoints, QuicEndpoints::ChromeInitial(_)) {
            quic_profile::configure_tls(&mut tls);
        }
        // Trust the local test certificate and keep hostname verification.
        tls.dangerous().set_certificate_verifier(verifier.clone());
        let mut config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
        ));
        match endpoints {
            QuicEndpoints::Shared { endpoints, .. } => {
                for endpoint in endpoints {
                    Arc::get_mut(endpoint)
                        .unwrap()
                        .set_default_client_config(config.clone());
                }
            }
            QuicEndpoints::ChromeInitial(endpoint) => {
                let mut transport = quinn::TransportConfig::default();
                quic_profile::configure_transport(&mut transport, GlobalLimits::default());
                config.transport_config(Arc::new(transport));
                quic_profile::configure_client(&mut config);
                endpoint.config = config;
            }
            QuicEndpoints::Hopping(_) => unreachable!("test fixture does not configure hopping"),
        }
    }

    #[tokio::test]
    async fn hostname_quic_prefers_ipv4_without_waiting_for_stalled_ipv6() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        use tokio::io::AsyncWriteExt;
        let Ok(blackhole) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        let stalled = blackhole.local_addr().unwrap();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let server_config = quinn::ServerConfig::with_single_cert(
            vec![certificate.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der())
                .into(),
        )
        .unwrap();
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let server =
                quinn::Endpoint::server(server_config.clone(), bind.parse().unwrap()).unwrap();
            let server_addr = server.local_addr().unwrap();
            let addresses = if server_addr.is_ipv4() {
                vec![stalled, server_addr]
            } else {
                vec![server_addr]
            };
            let resolver: Arc<dyn Resolver> = Arc::new(FixedResolver(addresses));
            let config: ResolvedClientConfig = crate::config::test_support::from_yaml("address: 'localhost:443'\ntransport: quic\nquic_settings: {verify: false}\nprotocol: {type: socks}\n").unwrap();
            let connector =
                SocketConnectorImpl::from_config(&config, Some(&config.address), &resources)
                    .unwrap();
            tokio::time::timeout(Duration::from_secs(3), async {
                let (client, received) = tokio::join!(
                    async {
                        let mut stream = connector
                            .connect(&resolver, &ResolvedLocation::new(config.address.clone()))
                            .await
                            .unwrap();
                        stream.write_all(b"ping").await.unwrap();
                        stream.flush().await.unwrap();
                        stream
                    },
                    async {
                        let connection = server.accept().await.unwrap().await.unwrap();
                        let (_send, mut recv) = connection.accept_bi().await.unwrap();
                        let mut data = [0; 4];
                        recv.read_exact(&mut data).await.unwrap();
                        assert_eq!(&data, b"ping");
                        connection
                    },
                );
                drop((client, received));
            })
            .await
            .unwrap();
            server.close(0u32.into(), b"done");
        }
    }

    fn addresses(count: u16) -> Vec<SocketAddr> {
        (1..=count)
            .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
            .collect()
    }

    #[derive(Default)]
    struct Attempts {
        active: AtomicUsize,
        peak: AtomicUsize,
        starts: parking_lot::Mutex<Vec<(SocketAddr, Instant)>>,
    }

    struct ActiveAttempt(Arc<Attempts>);

    impl Attempts {
        fn start(self: &Arc<Self>, address: SocketAddr) -> ActiveAttempt {
            let active = self.active.fetch_add(1, Ordering::Relaxed) + 1;
            self.peak.fetch_max(active, Ordering::Relaxed);
            self.starts.lock().push((address, Instant::now()));
            ActiveAttempt(self.clone())
        }
    }

    impl Drop for ActiveAttempt {
        fn drop(&mut self) {
            self.0.active.fetch_sub(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn address_interleaving_preserves_resolver_family_preference() {
        let v4 = addresses(3);
        let v6: Vec<SocketAddr> = ["[::1]:1", "[::1]:2"].map(|s| s.parse().unwrap()).to_vec();
        assert_eq!(
            interleave_tcp_addresses(vec![v4[0], v4[1], v6[0], v6[1], v4[2]]),
            vec![v4[0], v6[0], v4[1], v6[1], v4[2]]
        );
        assert_eq!(
            interleave_tcp_addresses(vec![v6[0], v6[1], v4[0], v4[1]]),
            vec![v6[0], v4[0], v6[1], v4[1]]
        );
        assert_eq!(interleave_tcp_addresses(v4.clone()), v4);
        assert!(interleave_tcp_addresses(vec![]).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn stagger_keeps_slow_viable_attempts_and_cancels_losers() {
        let attempts = Arc::new(Attempts::default());
        let start = Instant::now();
        let winner = connect_tcp_candidates(addresses(3), |address| {
            let guard = attempts.start(address);
            Ok(async move {
                let _guard = guard;
                if address.port() != 1 {
                    std::future::pending::<()>().await;
                }
                tokio::time::sleep(Duration::from_millis(750)).await;
                Ok(address)
            })
        })
        .await
        .unwrap();
        assert_eq!(winner.port(), 1);
        assert_eq!(start.elapsed(), Duration::from_millis(750));
        let starts = attempts.starts.lock();
        assert_eq!(starts.len(), 2);
        assert_eq!(starts[1].1 - starts[0].1, TCP_FALLBACK_DELAY);
        assert_eq!(attempts.peak.load(Ordering::Relaxed), 2);
        assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn attempt_timeout_reaches_later_candidates_without_exceeding_the_cap() {
        let attempts = Arc::new(Attempts::default());
        let start = Instant::now();
        let winner = connect_tcp_candidates(addresses(4), |address| {
            let guard = attempts.start(address);
            Ok(async move {
                let _guard = guard;
                if address.port() < 3 {
                    std::future::pending::<()>().await;
                }
                Ok(address)
            })
        })
        .await
        .unwrap();
        assert_eq!(winner.port(), 3);
        assert_eq!(start.elapsed(), TCP_ATTEMPT_TIMEOUT);
        assert_eq!(attempts.starts.lock().len(), 3);
        assert_eq!(attempts.peak.load(Ordering::Relaxed), MAX_TCP_ATTEMPTS);
        assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn failures_advance_immediately_and_singletons_keep_their_deadline() {
        let start = Instant::now();
        let error = connect_tcp_candidates(addresses(3), |address| {
            Ok(async move { Err::<(), _>(std::io::Error::other(address.to_string())) })
        })
        .await
        .unwrap_err();
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(error.to_string(), "127.0.0.1:3");
        connect_tcp_candidates(addresses(1), |_| {
            Ok(async {
                tokio::time::sleep(TCP_ATTEMPT_TIMEOUT * 2).await;
                Ok(())
            })
        })
        .await
        .unwrap();
        assert_eq!(start.elapsed(), TCP_ATTEMPT_TIMEOUT * 2);
    }

    #[tokio::test(start_paused = true)]
    async fn outer_cancellation_drops_every_pending_socket() {
        let attempts = Arc::new(Attempts::default());
        let mut connect = Box::pin(connect_tcp_candidates(addresses(4), |address| {
            let guard = attempts.start(address);
            Ok(async move {
                let _guard = guard;
                std::future::pending::<std::io::Result<()>>().await
            })
        }));
        assert!(futures::poll!(&mut connect).is_pending());
        tokio::time::advance(TCP_FALLBACK_DELAY).await;
        assert!(futures::poll!(&mut connect).is_pending());
        assert_eq!(attempts.active.load(Ordering::Relaxed), 2);
        drop(connect);
        assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn bounded_fallback_recycles_the_fork_when_the_primary_fails() {
        let budget = tokio::sync::Semaphore::new(1);
        let attempts = Arc::new(Attempts::default());
        let start = Instant::now();
        let winner = connect_tcp_candidates_bounded(addresses(3), Some(&budget), |address| {
            let guard = attempts.start(address);
            Ok(async move {
                let _guard = guard;
                match address.port() {
                    1 => {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        Err(std::io::ErrorKind::ConnectionRefused.into())
                    }
                    2 => std::future::pending().await,
                    _ => Ok(address),
                }
            })
        })
        .await
        .unwrap();
        assert_eq!(winner.port(), 3);
        assert_eq!(start.elapsed(), Duration::from_millis(300));
        assert_eq!(attempts.peak.load(Ordering::Relaxed), 2);
        assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
        assert_eq!(budget.available_permits(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn bounded_fallback_keeps_primary_progress_while_waiting_for_capacity() {
        let budget = tokio::sync::Semaphore::new(1);
        let held = budget.acquire().await.unwrap();
        let attempts = Arc::new(Attempts::default());
        let start = Instant::now();
        let winner = connect_tcp_candidates_bounded(addresses(2), Some(&budget), |address| {
            let guard = attempts.start(address);
            Ok(async move {
                let _guard = guard;
                if address.port() == 1 {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    return Err(std::io::ErrorKind::ConnectionRefused.into());
                }
                Ok(address)
            })
        })
        .await
        .unwrap();
        assert_eq!(winner.port(), 2);
        assert_eq!(start.elapsed(), Duration::from_millis(300));
        assert_eq!(attempts.peak.load(Ordering::Relaxed), 1);
        assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
        assert_eq!(budget.available_permits(), 0);
        drop(held);

        let mut connect = Box::pin(connect_tcp_candidates_bounded(
            addresses(2),
            Some(&budget),
            |address| {
                let guard = attempts.start(address);
                Ok(async move {
                    let _guard = guard;
                    std::future::pending::<std::io::Result<()>>().await
                })
            },
        ));
        let held = budget.acquire().await.unwrap();
        assert!(futures::poll!(&mut connect).is_pending());
        tokio::time::advance(TCP_FALLBACK_DELAY).await;
        assert!(futures::poll!(&mut connect).is_pending());
        assert_eq!(attempts.active.load(Ordering::Relaxed), 1);
        drop(connect);
        assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
        drop(held);
        assert_eq!(budget.available_permits(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn socket_creation_failure_does_not_bypass_protection_or_binding() {
        let attempts = Arc::new(Attempts::default());
        let error = connect_tcp_candidates(addresses(3), |address| {
            if address.port() == 2 {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            let guard = attempts.start(address);
            Ok(async move {
                let _guard = guard;
                std::future::pending::<std::io::Result<()>>().await
            })
        })
        .await
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(attempts.starts.lock().len(), 1);
        assert_eq!(attempts.active.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn pinned_tcp_target_bypasses_dns() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        #[derive(Debug)]
        struct NoDns;
        impl Resolver for NoDns {
            fn resolve_location(
                &self,
                _: &NetLocation,
            ) -> Pin<Box<dyn std::future::Future<Output = std::io::Result<Vec<SocketAddr>>> + Send>>
            {
                panic!("a policy-pinned target must not resolve again")
            }
        }
        let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let address = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
        let target = ResolvedLocation::with_resolved(
            NetLocation::from_str("unknown.invalid:443", None).unwrap(),
            address,
        );
        let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
        let mut stream = SocketConnectorImpl::new_tcp(None, true)
            .connect(&resolver, &target)
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        stream.write_all(b"pinned").await.unwrap();
        let mut data = [0; 6];
        peer.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"pinned");
    }

    #[test]
    fn test_new_tcp() {
        let connector = SocketConnectorImpl::new_tcp(Some("eth0".to_string()), true);
        assert!(matches!(
            connector.transport,
            TransportConfig::Tcp(TcpSocketOptions {
                no_delay: true,
                max_segment_size: None,
                receive_window_clamp: None,
                hop_limit: None,
                user_timeout: None,
                notsent_lowat: None,
            })
        ));
        assert_eq!(connector.bind_interface, Some("eth0".to_string()));
    }

    #[test]
    fn test_from_config_direct_protocol() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let config = ResolvedClientConfig::default(); // default is direct protocol
        let connector = SocketConnectorImpl::from_config(&config, None, &resources);
        assert!(connector.is_ok());
        assert!(matches!(
            connector.unwrap().transport,
            TransportConfig::Tcp(_)
        ));
    }
}
