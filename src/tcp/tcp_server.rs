use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::Duration;

use log::{debug, error};
#[cfg(test)]
use tokio::io::AsyncWriteExt;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::tcp_client_handler_factory::create_tcp_client_proxy_selector_for_workers;

use crate::async_stream::{AsyncMessageStream, AsyncStream};
use crate::config::{BindLocation, ResolvedConfig, ResolvedServerConfig, TcpConfig, Transport};
use crate::copy_bidirectional::copy_bidirectional;
use crate::copy_bidirectional_message::copy_bidirectional_message;
use crate::quic_server::start_quic_servers_for_workers;
use crate::resolver::Resolver;
use crate::routing::ingress::PeekMessageStream;
use crate::routing::ingress::fixed::{
    DeadlineProfile, EarlyAction, FixedError, FixedRequest, FixedSetup, FixedUdpStream,
    into_io_error,
};
use crate::socket_util::set_tcp_keepalive;
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::tcp::tcp_handler::{TcpServerHandler, TcpServerSetupResult};
#[cfg(test)]
use crate::thread_util::WorkerCount;
#[cfg(all(
    any(unix, windows),
    any(not(target_os = "linux"), feature = "flow-stack")
))]
use crate::tun::start_tun_server_for_workers;

async fn run_tcp_server(
    listener: Arc<tokio::net::TcpListener>,
    tcp_config: TcpConfig,
    resolver: Arc<dyn Resolver>,
    server_handler: Arc<dyn TcpServerHandler>,
    resources: Arc<crate::resources::ResourceScope>,
) -> std::io::Result<()> {
    let TcpConfig { no_delay } = tcp_config;

    let mut tasks = crate::listener_tasks::ListenerTasks::new(&resources);

    loop {
        let accepted = tokio::select! {
            _result = listener.accept() => _result,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        let (stream, addr) = match accepted {
            Ok(v) => v,
            Err(e) => {
                error!("Accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(permit) = resources.try_connection(Some(addr.ip())) else {
            continue;
        };

        if let Err(e) = set_tcp_keepalive(
            &stream,
            std::time::Duration::from_secs(300),
            std::time::Duration::from_secs(60),
        ) {
            error!("Failed to set TCP keepalive: {e}");
        }

        if no_delay && let Err(e) = stream.set_nodelay(true) {
            error!("Failed to set TCP nodelay: {e}");
        }

        let cloned_resolver = resolver.clone();
        let cloned_handler = server_handler.clone();
        tasks.spawn(async move {
            let _permit = permit;
            if let Err(e) = process_stream(
                stream,
                cloned_handler,
                cloned_resolver,
                _permit.resource_scope(),
            )
            .await
            {
                error!("{}:{} finished with error: {:?}", addr.ip(), addr.port(), e);
            } else {
                debug!("{}:{} finished successfully", addr.ip(), addr.port());
            }
        });
    }
}

#[cfg(target_family = "unix")]
async fn run_unix_server(
    listener: tokio::net::UnixListener,
    resolver: Arc<dyn Resolver>,
    server_handler: Arc<dyn TcpServerHandler>,
    resources: Arc<crate::resources::ResourceScope>,
) -> std::io::Result<()> {
    let mut tasks = crate::listener_tasks::ListenerTasks::new(&resources);

    loop {
        let accepted = tokio::select! {
            _result = listener.accept() => _result,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        let (stream, addr) = match accepted {
            Ok(v) => v,
            Err(e) => {
                error!("Accept failed: {e:?}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(permit) = resources.try_connection(None) else {
            continue;
        };

        let cloned_resolver = resolver.clone();
        let cloned_handler = server_handler.clone();
        tasks.spawn(async move {
            let _permit = permit;
            if let Err(e) = process_stream(
                stream,
                cloned_handler,
                cloned_resolver,
                _permit.resource_scope(),
            )
            .await
            {
                error!("{addr:?} finished with error: {e:?}");
            } else {
                debug!("{addr:?} finished successfully");
            }
        });
    }
}

async fn setup_server_stream<AS>(
    stream: AS,
    server_handler: Arc<dyn TcpServerHandler>,
) -> std::io::Result<TcpServerSetupResult>
where
    AS: AsyncStream + 'static,
{
    let server_stream = Box::new(stream);
    server_handler.setup_server_stream(server_stream).await
}

pub async fn process_stream<AS>(
    stream: AS,
    server_handler: Arc<dyn TcpServerHandler>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<()>
where
    AS: AsyncStream + 'static,
{
    let permit = resources
        .try_stream()
        .ok_or_else(crate::resources::exhausted)?;
    process_stream_with_permit(
        stream,
        server_handler,
        resolver,
        permit,
        Duration::from_secs(60),
        resources,
    )
    .await
}

pub(crate) async fn process_stream_with_permit<AS: AsyncStream + 'static>(
    stream: AS,
    server_handler: Arc<dyn TcpServerHandler>,
    resolver: Arc<dyn Resolver>,
    _permit: crate::resources::BudgetPermit,
    setup_timeout: Duration,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<()> {
    let source = stream.peer_addr();
    let setup_server_stream_future =
        timeout(setup_timeout, setup_server_stream(stream, server_handler));

    let setup_result = match setup_server_stream_future.await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            return Err(std::io::Error::new(
                e.kind(),
                format!("failed to setup server stream: {e}"),
            ));
        }
        Err(elapsed) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("server setup timed out: {elapsed}"),
            ));
        }
    };

    let (session, setup) = match setup_result {
        TcpServerSetupResult::Authorized(setup) => {
            let (session, setup) = *setup;
            (Some(session), setup)
        }
        setup => (None, setup),
    };
    // Keep a single relay state and borrow it from the authorization wrapper.
    let relay = std::pin::pin!(relay_setup(
        setup,
        resolver,
        resources,
        source,
        setup_timeout,
    ));
    match session {
        Some(session) => session.run(relay).await,
        None => relay.await,
    }
}

async fn relay_setup(
    setup_result: TcpServerSetupResult,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
    source: Option<std::net::SocketAddr>,
    setup_timeout: Duration,
) -> std::io::Result<()> {
    match setup_result {
        TcpServerSetupResult::TcpForward {
            remote_location,
            stream: server_stream,
            need_initial_flush,
            ingress,
            connection_success_response,
            connection_failure_response,
            initial_remote_data,
        } => {
            let service = ingress.bind(resolver.clone());
            let request = super::ingress::raw::Request {
                target: remote_location,
                source,
                prefix: initial_remote_data.map_or_else(Vec::new, |data| data.into_vec()),
                success: connection_success_response,
                failure: connection_failure_response,
                need_flush: need_initial_flush,
                timeout: setup_timeout,
            };
            let Some((mut server_stream, routed)) =
                super::ingress::raw::setup(&service, server_stream, request).await?
            else {
                return Ok(());
            };
            // The selected stream owns its route; release the catalog before the relay.
            drop(service);
            drop(resolver);
            let mut client_stream = routed.setup.unwrap().client_stream;
            let result =
                copy_bidirectional(&mut server_stream, &mut client_stream, false, false).await;
            crate::util::shutdown_stream_pair(&mut server_stream, &mut client_stream).await;
            result?;
            Ok(())
        }
        TcpServerSetupResult::FixedUdp {
            remote_location,
            stream,
            need_initial_flush,
            ingress,
        } => {
            let mut stream = PeekMessageStream::new(stream);
            let request = fixed_udp_request(remote_location, source, need_initial_flush);
            let setup = ingress.setup(&mut stream, &resolver, request).await;
            drop(resolver);
            relay_fixed_udp(stream, setup, need_initial_flush).await
        }
        TcpServerSetupResult::MultiDirectionalUdp {
            stream,
            need_initial_flush,
            ingress,
        } => {
            ingress
                .run(stream, resolver, need_initial_flush, resources)
                .await
        }
        TcpServerSetupResult::SessionBasedUdp {
            stream,
            need_initial_flush,
            ingress,
        } => {
            ingress
                .run(stream, resolver, need_initial_flush, resources)
                .await
        }
        TcpServerSetupResult::Session(session) => {
            drop(resolver);
            session.await;
            Ok(())
        }
        TcpServerSetupResult::Authorized(_) => {
            Err(std::io::Error::other("nested inbound authorization"))
        }
    }
}

fn fixed_udp_request(
    destination: crate::address::NetLocation,
    source: Option<std::net::SocketAddr>,
    need_initial_flush: bool,
) -> FixedRequest {
    FixedRequest {
        destination,
        source,
        early_action: if need_initial_flush {
            EarlyAction::Flush
        } else {
            EarlyAction::None
        },
        deadlines: DeadlineProfile::WholeSetup,
    }
}

async fn relay_fixed_udp(
    mut stream: FixedUdpStream,
    setup: Result<FixedSetup, FixedError>,
    need_initial_flush: bool,
) -> std::io::Result<()> {
    let setup = match setup.map_err(into_io_error) {
        Ok(setup) => setup,
        Err(error) => {
            crate::util::shutdown_message_stream(&mut stream).await;
            return Err(if crate::routing::ingress::is_policy_block(&error) {
                std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "Blocked bidirectional udp forward",
                )
            } else {
                error
            });
        }
    };
    run_udp_copy(
        stream,
        setup.outbound.stream,
        need_initial_flush && !setup.initial_flush_done,
        false,
    )
    .await
}

/// Unified function to run the appropriate UDP copy based on the setup result.
/// Copy messages bidirectionally between server and client message streams.
///
/// After the copy completes (whether successfully or with an error), both streams
/// are shut down to ensure proper cleanup and FIN frames are sent.
#[inline]
pub async fn run_udp_copy<S: AsyncMessageStream, C: AsyncMessageStream>(
    mut server_stream: S,
    mut client_stream: C,
    server_need_initial_flush: bool,
    client_need_initial_flush: bool,
) -> std::io::Result<()> {
    let server_flow = server_stream.flow().cloned();
    let client_flow = client_stream.flow().cloned();
    let copy_result = crate::control::tracked_stream::during_flows(
        server_flow.as_deref(),
        client_flow.as_deref(),
        copy_bidirectional_message(
            &mut server_stream,
            &mut client_stream,
            server_need_initial_flush,
            client_need_initial_flush,
        ),
    )
    .await;

    crate::control::tracked_stream::finish_shutdown(
        server_flow.as_deref(),
        client_flow.as_deref(),
        async {
            futures::join!(
                crate::util::shutdown_message_stream(&mut server_stream),
                crate::util::shutdown_message_stream(&mut client_stream),
            );
        },
    )
    .await;

    copy_result
}

#[cfg(test)]
pub async fn start_servers(
    config: ResolvedConfig,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let security = crate::tcp::tcp_server_handler_factory::ServerSecurity::new(Arc::default());
    let factory = ClientTransportFactory::new(
        resources,
        WorkerCount::STANDALONE,
        security.clock(),
        &crate::socket_util::EgressSockets::Standalone,
    );
    start_servers_with_listeners(
        config,
        resolver,
        &mut TcpListeners::default(),
        &factory,
        &security,
    )
    .await
}

/// Socket ownership is independent of handlers and routing generations.
#[derive(Default)]
pub(crate) struct TcpListeners {
    sockets: HashMap<SocketAddr, Arc<tokio::net::TcpListener>>,
    // Automatic ports participate in overlap checks without extending socket ownership.
    automatic_sockets: Vec<Weak<tokio::net::TcpListener>>,
    admission: Option<tokio_util::sync::CancellationToken>,
}

impl TcpListeners {
    #[cfg(test)]
    pub(crate) fn prepare(
        configs: &[ResolvedConfig],
        previous: &Self,
        retiring_http: &[SocketAddr],
    ) -> std::io::Result<Self> {
        Self::prepare_with_egress(
            configs,
            previous,
            retiring_http,
            &crate::socket_util::EgressSockets::Standalone,
        )
    }

    pub(crate) fn prepare_with_egress(
        configs: &[ResolvedConfig],
        previous: &Self,
        retiring_http: &[SocketAddr],
        egress: &crate::socket_util::EgressSockets,
    ) -> std::io::Result<Self> {
        let mut next = Self::default();
        next.defer_admission();
        let mut seen = std::collections::HashSet::new();
        for config in configs {
            let ResolvedConfig::Server(server) = config else {
                continue;
            };
            if server.transport != Transport::Tcp {
                continue;
            }
            let BindLocation::Address(addresses) = &server.bind_location else {
                continue;
            };
            for address in addresses.iter() {
                for address in address.to_socket_addrs_for(egress)? {
                    if address.port() == 0 {
                        continue;
                    }
                    if !seen.insert(address) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::AddrInUse,
                            format!("duplicate TCP listener at {address}"),
                        ));
                    }
                    if let Some(listener) = previous.sockets.get(&address) {
                        next.sockets.insert(address, listener.clone());
                        continue;
                    }
                    let automatic_addresses = previous
                        .automatic_sockets
                        .iter()
                        .filter_map(Weak::upgrade)
                        .filter_map(|listener| listener.local_addr().ok());
                    let overlaps_retiring_listener = previous
                        .sockets
                        .values()
                        .filter_map(|listener| listener.local_addr().ok())
                        .chain(automatic_addresses)
                        .chain(retiring_http.iter().copied())
                        .any(|bound| {
                            let bound_ip = bound.ip().to_canonical();
                            let requested_ip = address.ip().to_canonical();
                            bound.port() == address.port()
                                && (bound_ip == requested_ip
                                    || bound_ip.is_unspecified()
                                    || requested_ip.is_unspecified())
                        });
                    // SO_REUSEADDR may permit overlapping binds before the old socket retires.
                    if overlaps_retiring_listener {
                        continue;
                    }
                    next.bind_with_egress(address, egress)?;
                }
            }
        }
        Ok(next)
    }

    pub(crate) fn retain_shared(&mut self, next: &Self) {
        self.sockets.retain(|address, listener| {
            next.sockets
                .get(address)
                .is_some_and(|next| Arc::ptr_eq(listener, next))
        });
    }

    /// Gates subsequently started listeners without affecting already draining flows.
    pub(crate) fn defer_admission(&mut self) {
        self.admission = Some(tokio_util::sync::CancellationToken::new());
    }

    pub(crate) fn activate(&self) {
        if let Some(admission) = &self.admission {
            admission.cancel();
        }
    }

    #[cfg(test)]
    fn bind(&mut self, address: SocketAddr) -> std::io::Result<Arc<tokio::net::TcpListener>> {
        self.bind_with_egress(address, &crate::socket_util::EgressSockets::Standalone)
    }

    fn bind_with_egress(
        &mut self,
        address: SocketAddr,
        egress: &crate::socket_util::EgressSockets,
    ) -> std::io::Result<Arc<tokio::net::TcpListener>> {
        if let Some(listener) = self.sockets.get(&address) {
            return Ok(listener.clone());
        }
        let listener = Arc::new(egress.tcp_listener(address, 4096, None)?);
        if address.port() != 0 {
            self.sockets.insert(address, listener.clone());
        } else {
            self.automatic_sockets
                .retain(|listener| listener.strong_count() > 0);
            self.automatic_sockets.push(Arc::downgrade(&listener));
        }
        Ok(listener)
    }
}

pub(crate) async fn start_servers_with_listeners(
    config: ResolvedConfig,
    resolver: Arc<dyn Resolver>,
    listeners: &mut TcpListeners,
    factory: &ClientTransportFactory<'_>,
    security: &crate::tcp::tcp_server_handler_factory::ServerSecurity,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    match config {
        #[cfg(all(
            any(unix, windows),
            any(not(target_os = "linux"), feature = "flow-stack")
        ))]
        ResolvedConfig::TunServer(tun_config) => {
            let task = start_tun_server_for_workers(tun_config, resolver, factory).await?;
            Ok(vec![tokio::spawn(async move {
                if let Err(error) = task
                    .wait()
                    .await
                    .unwrap_or_else(|error| Err(std::io::Error::other(error)))
                {
                    error!("TUN server error: {error}");
                }
            })])
        }
        #[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
        ResolvedConfig::TunServer(tun) => {
            tun.stack.validate_compiled_support()?;
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "stack: raw_ip requires a prepared standalone Linux TUN",
            ))
        }
        #[cfg(not(any(unix, windows)))]
        ResolvedConfig::TunServer(_) => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "TUN server is not supported on this platform",
        )),
        ResolvedConfig::Server(server_config) => {
            start_tcp_or_quic_servers(server_config, resolver, listeners, factory, security).await
        }
    }
}

async fn start_tcp_or_quic_servers(
    config: ResolvedServerConfig,
    resolver: Arc<dyn Resolver>,
    listeners: &mut TcpListeners,
    factory: &ClientTransportFactory<'_>,
    security: &crate::tcp::tcp_server_handler_factory::ServerSecurity,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let bind_location = config.bind_location.to_string();
    let join_handles = match config.transport {
        Transport::Tcp => start_tcp_servers(config, resolver, listeners, factory, security).await?,
        Transport::Quic => {
            start_quic_servers_for_workers(config, resolver, factory, security).await?
        }
        Transport::Udp => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "UDP listener transport is not supported",
            ));
        }
    };

    if join_handles.is_empty() {
        return Err(std::io::Error::other(format!(
            "failed to start servers at {}",
            bind_location
        )));
    }

    Ok(join_handles)
}

async fn start_tcp_servers(
    config: ResolvedServerConfig,
    resolver: Arc<dyn Resolver>,
    sockets: &mut TcpListeners,
    factory: &ClientTransportFactory<'_>,
    security: &crate::tcp::tcp_server_handler_factory::ServerSecurity,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let ResolvedServerConfig {
        bind_location,
        tcp_settings,
        protocol,
        rules,
        sniff,
        ..
    } = config;

    println!("Starting {} TCP server at {}", protocol, bind_location);

    let rules = rules.into_vec();
    // We should always have a direct entry.
    assert!(!rules.is_empty());

    let tcp_config = tcp_settings.unwrap_or_else(TcpConfig::default);
    let resources = factory.resources();

    let client_proxy_selector = Arc::new(
        create_tcp_client_proxy_selector_for_workers(rules.clone(), resolver.clone(), factory)?
            .with_sniff(sniff),
    );

    let mut handles = vec![];

    match bind_location {
        BindLocation::Unspecified {} => {
            return Err(std::io::Error::other("TCP listener requires an address"));
        }
        BindLocation::Address(addresses) => {
            // Shares protocol state across ports without reusing an interface-specific UDP bind IP.
            let mut handlers: HashMap<IpAddr, Arc<dyn TcpServerHandler>> = HashMap::new();
            let mut services =
                super::tcp_server_handler_factory::HandlerServices::for_workers(factory, security);
            let mut listeners = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for address in addresses.into_vec() {
                for socket_addr in address.to_socket_addrs_for(factory.egress())? {
                    if socket_addr.port() != 0 && !seen.insert(socket_addr) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::AddrInUse,
                            format!("duplicate TCP listener at {socket_addr}"),
                        ));
                    }
                    let listener = sockets.bind_with_egress(socket_addr, factory.egress())?;
                    let tcp_handler = match handlers.entry(socket_addr.ip()) {
                        std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                        std::collections::hash_map::Entry::Vacant(entry) => entry.insert(
                            super::tcp_server_handler_factory::create_tcp_server_handler_shared(
                                protocol.clone(),
                                &client_proxy_selector,
                                &resolver,
                                Some(socket_addr.ip()),
                                &mut services,
                            )?
                            .into(),
                        ),
                    }
                    .clone();
                    listeners.push((listener, tcp_handler));
                }
            }
            for (listener, tcp_handler) in listeners {
                let tcp_config = tcp_config.clone();
                let resolver = resolver.clone();
                let admission = sockets.admission.clone();
                let resources = resources.clone();
                handles.push(tokio::spawn(async move {
                    // Uncommitted flows must not outlive rollback through graceful draining.
                    if let Some(admission) = admission {
                        admission.cancelled().await;
                    }
                    if let Err(error) =
                        run_tcp_server(listener, tcp_config, resolver, tcp_handler, resources).await
                    {
                        error!("TCP listener stopped: {error}");
                    }
                }));
            }
        }
        BindLocation::Path(path_buf) => {
            #[cfg(not(target_family = "unix"))]
            let _ = &path_buf;
            #[cfg(target_family = "unix")]
            {
                if tokio::fs::symlink_metadata(&path_buf).await.is_ok() {
                    println!(
                        "WARNING: replacing file at socket path {}",
                        path_buf.display()
                    );
                    tokio::fs::remove_file(&path_buf).await?;
                }
                let listener = crate::socket_util::new_unix_listener(path_buf, 4096)?;
                let mut services = super::tcp_server_handler_factory::HandlerServices::for_workers(
                    factory, security,
                )
                .with_unix_udp_control();
                let tcp_handler: Arc<dyn TcpServerHandler> =
                    super::tcp_server_handler_factory::create_tcp_server_handler_shared(
                        protocol,
                        &client_proxy_selector,
                        &resolver,
                        None,
                        &mut services,
                    )?
                    .into();
                let admission = sockets.admission.clone();
                let resources = resources.clone();
                let handle = tokio::spawn(async move {
                    if let Some(admission) = admission {
                        admission.cancelled().await;
                    }
                    if let Err(error) =
                        run_unix_server(listener, resolver, tcp_handler, resources).await
                    {
                        error!("Unix listener stopped: {error}");
                    }
                });
                handles.push(handle);
            }
            #[cfg(not(target_family = "unix"))]
            {
                return Err(std::io::Error::other(
                    "Unix sockets are not supported on this platform",
                ));
            }
        }
    }

    Ok(handles)
}

#[cfg(test)]
mod lifetime_tests;
