use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use log::{debug, error};
use tokio::task::JoinHandle;

use crate::client_proxy_selector::ClientProxySelector;
use crate::config::xhttp::{ResolvedXhttpServerConfig, XhttpQuicParams, XhttpVersion};
use crate::config::{
    BindLocation, ResolvedServerConfig, ResolvedServerProxyConfig, ServerQuicConfig,
};
use crate::listener_tasks::{ListenerTasks, QuicListener};
use crate::quic_stream::QuicStream;
use crate::resolver::Resolver;
use crate::resources::ResourceScope;
use crate::routing::udp_relay::routed_association_opener;
use crate::rustls_config_util::{ServerTlsIdentity, try_create_server_config_at};
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::tcp::ingress::IngressCapability;
use crate::tcp::tcp_client_handler_factory::create_tcp_client_proxy_selector_for_workers;
use crate::tcp::tcp_handler::TcpServerHandler;
use crate::tcp::tcp_server_handler_factory::{HandlerServices, create_tcp_server_handler_shared};
#[cfg(test)]
use crate::thread_util::WorkerCount;
use crate::xhttp::XhttpServer;

async fn start_quic_server(
    bind_address: SocketAddr,
    quic_server_config: Arc<dyn quinn::crypto::ServerConfig>,
    resolver: Arc<dyn Resolver>,
    server_handler: Arc<dyn TcpServerHandler>,
    num_endpoints: usize,
    factory: &ClientTransportFactory<'_>,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let resources = factory.resources();
    let mut join_handles = vec![];
    let mut server_config = quinn::ServerConfig::with_crypto(quic_server_config);
    let memory_bytes = crate::resources::configure_quic_with_limits(
        &mut server_config,
        100,
        0,
        resources.limits(),
    );
    for endpoint in crate::listener_tasks::QuicListener::bind_all_with_egress(
        bind_address,
        server_config,
        num_endpoints,
        memory_bytes,
        resources,
        factory.egress(),
    )? {
        let resolver = resolver.clone();
        let server_handler = server_handler.clone();
        let resources = Arc::clone(resources);
        let join_handle = tokio::spawn(async move {
            let mut tasks = crate::listener_tasks::ListenerTasks::immediate();
            loop {
                let conn = tokio::select! {
                    _conn = endpoint.accept() => _conn,
                    _ = tasks.join_next(), if !tasks.is_empty() => continue,
                };
                let Some(conn) = conn else { break };
                let Some(permit) = resources.try_connection(Some(conn.remote_address().ip()))
                else {
                    conn.refuse();
                    continue;
                };
                let conn = match conn.accept() {
                    Ok(conn) => conn,
                    Err(e) => {
                        debug!("QUIC accept failed: {e}");
                        continue;
                    }
                };
                let resolver = resolver.clone();
                let server_handler = server_handler.clone();
                let resources = Arc::clone(&resources);
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(e) =
                        process_connection(resolver, server_handler, conn, &resources).await
                    {
                        error!("Connection ended with error: {e}");
                    }
                });
            }
        });

        join_handles.push(join_handle);
    }

    Ok(join_handles)
}

async fn process_connection(
    resolver: Arc<dyn Resolver>,
    server_handler: Arc<dyn TcpServerHandler>,
    conn: quinn::Connecting,
    resources: &Arc<ResourceScope>,
) -> std::io::Result<()> {
    let connection = conn.await?;
    let mut tasks = tokio::task::JoinSet::new();

    loop {
        let accepted = tokio::select! {
            _result = connection.accept_bi() => _result,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        let stream = match accepted {
            Err(quinn::ConnectionError::ApplicationClosed { .. }) => {
                debug!("Connection closed");
                break;
            }
            Err(e) => {
                return Err(std::io::Error::other(format!("quic connection error: {e}")));
            }
            Ok(s) => s,
        };
        if resources
            .limits()
            .max_streams_per_connection
            .is_some_and(|limit| tasks.len() >= limit)
        {
            continue;
        }
        let cloned_resolver = resolver.clone();
        let cloned_handler = server_handler.clone();
        let peer = connection.remote_address();
        let resources = Arc::clone(resources);
        tasks.spawn(async move {
            if let Err(e) =
                process_streams(cloned_resolver, cloned_handler, stream, peer, &resources).await
            {
                error!("Failed to process streams: {e}");
            }
        });
    }

    Ok(())
}

async fn process_streams(
    resolver: Arc<dyn Resolver>,
    server_handler: Arc<dyn TcpServerHandler>,
    (send, recv): (quinn::SendStream, quinn::RecvStream),
    peer: std::net::SocketAddr,
    resources: &Arc<ResourceScope>,
) -> std::io::Result<()> {
    crate::tcp::tcp_server::process_stream(
        QuicStream::from(send, recv).with_peer(peer),
        server_handler,
        resolver,
        resources,
    )
    .await
}

#[cfg(test)]
pub async fn start_quic_servers(
    config: ResolvedServerConfig,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let security = crate::tcp::tcp_server_handler_factory::ServerSecurity::new(Arc::default());
    let factory = ClientTransportFactory::new(
        resources,
        WorkerCount::STANDALONE,
        security.clock(),
        &crate::socket_util::EgressSockets::Standalone,
    );
    start_quic_servers_for_workers(config, resolver, &factory, &security).await
}

pub(crate) async fn start_quic_servers_for_workers(
    config: ResolvedServerConfig,
    resolver: Arc<dyn Resolver>,
    factory: &ClientTransportFactory<'_>,
    security: &crate::tcp::tcp_server_handler_factory::ServerSecurity,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let ResolvedServerConfig {
        bind_location,
        quic_settings,
        protocol,
        rules,
        sniff,
        ..
    } = config;

    println!("Starting {} QUIC server at {}", protocol, bind_location);

    let rules = rules.into_vec();
    // A direct entry must always exist
    assert!(!rules.is_empty());

    let bind_addresses = quic_bind_addresses(bind_location, factory.egress())?;

    let ServerQuicConfig {
        certificate_source: _,
        certificate_binding,
        key_exchange_groups,
        cert,
        key,
        client_ca_certs,
        alpn_protocols,
        client_fingerprints,
        num_endpoints,
    } = quic_settings.unwrap();
    if let ResolvedServerProxyConfig::TuicV5 {
        zero_rtt_handshake, ..
    } = &protocol
    {
        key_exchange_groups.validate_zero_rtt(*zero_rtt_handshake)?;
    }

    // Certificates are already embedded as PEM data during config validation
    let cert_bytes = cert.as_bytes().to_vec();
    let key_bytes = key.as_bytes().to_vec();

    let mut processed_ca_certs = Vec::with_capacity(client_ca_certs.len());
    for cert in client_ca_certs.into_iter() {
        processed_ca_certs.push(cert.as_bytes().to_vec());
    }

    let alpn_protocols = if matches!(protocol, ResolvedServerProxyConfig::Xhttp(_))
        && alpn_protocols.is_unspecified()
    {
        vec!["h3".to_owned()]
    } else {
        alpn_protocols.into_vec()
    };
    let mut server_config = try_create_server_config_at(
        ServerTlsIdentity {
            cert_bytes: &cert_bytes,
            key_bytes: &key_bytes,
            source: certificate_binding.as_ref(),
        },
        processed_ca_certs,
        &alpn_protocols,
        &client_fingerprints.into_vec(),
        &key_exchange_groups,
        security.clock().time_provider(),
    )?;
    // QUIC manages early data separately; its TLS limit must be zero or u32::MAX.
    if !key_exchange_groups.requires_hybrid() {
        server_config.max_early_data_size = u32::MAX;
    }
    let server_config = Arc::new(server_config);

    let quic_server_config = crate::certificates::quic_config(server_config, certificate_binding)?;

    let client_proxy_selector = Arc::new(
        create_tcp_client_proxy_selector_for_workers(rules.clone(), resolver.clone(), factory)?
            .with_sniff(sniff),
    );

    let mut handles = vec![];

    match protocol {
        ResolvedServerProxyConfig::Xhttp(config) => {
            return start_xhttp_h3(
                *config,
                bind_addresses,
                num_endpoints,
                quic_server_config,
                &alpn_protocols,
                QuicServices {
                    selector: &client_proxy_selector,
                    resolver: &resolver,
                    factory,
                    security,
                },
            );
        }
        ResolvedServerProxyConfig::Hysteria2 {
            password,
            managed_users,
            udp_enabled,
        } => {
            let authentication = crate::hysteria2_server::Authentication::from_config(
                password.as_deref(),
                managed_users,
            )?;
            let open_udp = routed_association_opener(
                client_proxy_selector.clone(),
                resolver.clone(),
                factory.resources(),
            );
            let tcp_ingress = IngressCapability::from(client_proxy_selector).bind(resolver);

            for bind_address in bind_addresses.into_iter() {
                let result = crate::hysteria2_server::start_hysteria2_server(
                    bind_address,
                    quic_server_config.clone(),
                    crate::hysteria2_server::Hysteria2SessionConfig {
                        authentication,
                        udp_enabled,
                    },
                    tcp_ingress.clone(),
                    open_udp.clone(),
                    num_endpoints,
                    factory,
                )
                .await;
                collect_started_listeners(&mut handles, result).await?;
            }
        }
        ResolvedServerProxyConfig::TuicV5 {
            uuid,
            password,
            managed_users,
            zero_rtt_handshake,
        } => {
            let authentication = crate::tuic_server::TuicAuthentication::new(
                uuid,
                password,
                managed_users,
                zero_rtt_handshake,
            )?;
            let open_udp = routed_association_opener(
                client_proxy_selector.clone(),
                resolver.clone(),
                factory.resources(),
            );
            let tcp_ingress = IngressCapability::from(client_proxy_selector).bind(resolver);
            for bind_address in bind_addresses.into_iter() {
                let result = crate::tuic_server::start_tuic_server(
                    bind_address,
                    quic_server_config.clone(),
                    authentication.clone(),
                    tcp_ingress.clone(),
                    open_udp.clone(),
                    num_endpoints,
                    factory,
                )
                .await;
                collect_started_listeners(&mut handles, result).await?;
            }
        }
        tcp_protocol => {
            return start_generic_quic_listeners(
                tcp_protocol,
                bind_addresses,
                num_endpoints,
                quic_server_config,
                QuicServices {
                    selector: &client_proxy_selector,
                    resolver: &resolver,
                    factory,
                    security,
                },
            )
            .await;
        }
    }

    Ok(handles)
}

fn quic_bind_addresses(
    location: BindLocation,
    egress: &crate::socket_util::EgressSockets,
) -> std::io::Result<Vec<SocketAddr>> {
    match location {
        BindLocation::Unspecified {} => {
            Err(std::io::Error::other("QUIC listener requires an address"))
        }
        BindLocation::Address(addresses) => {
            let mut bind_addresses = Vec::new();
            for address in addresses.into_vec() {
                bind_addresses.extend(address.to_socket_addrs_for(egress)?);
            }
            Ok(bind_addresses)
        }
        BindLocation::Path(_) => Err(std::io::Error::other(
            "Cannot listen on path, QUIC does not have unix domain socket support",
        )),
    }
}

async fn start_generic_quic_listeners(
    protocol: ResolvedServerProxyConfig,
    bind_addresses: Vec<SocketAddr>,
    num_endpoints: usize,
    crypto: Arc<dyn quinn::crypto::ServerConfig>,
    services: QuicServices<'_>,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let QuicServices {
        selector,
        resolver,
        factory,
        security,
    } = services;
    // Construct every handler before spawning listeners so errors cannot detach tasks.
    // Share protocol state across ports and retain a handler per local IP.
    let mut handlers: HashMap<IpAddr, Arc<dyn TcpServerHandler>> = HashMap::new();
    let mut services = HandlerServices::for_workers(factory, security);
    for address in &bind_addresses {
        if let std::collections::hash_map::Entry::Vacant(entry) = handlers.entry(address.ip()) {
            entry.insert(
                create_tcp_server_handler_shared(
                    protocol.clone(),
                    selector,
                    resolver,
                    Some(address.ip()),
                    &mut services,
                )?
                .into(),
            );
        }
    }

    let mut handles = Vec::new();
    for address in bind_addresses {
        let result = start_quic_server(
            address,
            crypto.clone(),
            resolver.clone(),
            handlers[&address.ip()].clone(),
            num_endpoints,
            factory,
        )
        .await;
        collect_started_listeners(&mut handles, result).await?;
    }
    Ok(handles)
}

struct QuicServices<'a> {
    selector: &'a Arc<ClientProxySelector>,
    resolver: &'a Arc<dyn Resolver>,
    factory: &'a ClientTransportFactory<'a>,
    security: &'a crate::tcp::tcp_server_handler_factory::ServerSecurity,
}

fn start_xhttp_h3(
    config: ResolvedXhttpServerConfig,
    bind_addresses: Vec<SocketAddr>,
    num_endpoints: usize,
    crypto: Arc<dyn quinn::crypto::ServerConfig>,
    alpn_protocols: &[String],
    services: QuicServices<'_>,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    if !matches!(config.http_version, XhttpVersion::Auto | XhttpVersion::H3) {
        return Err(std::io::Error::other("QUIC XHTTP requires HTTP/3"));
    }
    if alpn_protocols != ["h3"] {
        return Err(std::io::Error::other("QUIC XHTTP ALPN must be h3"));
    }
    let max_requests = config
        .limits
        .request_limit_with(services.factory.resources().limits())
        .min(u32::MAX as usize) as u32;
    let quic_params = config.quic_params.clone();
    let service = Arc::new(XhttpServer::new(
        config,
        services.selector,
        services.resolver,
        None,
        services.factory,
        services.security,
        false,
    )?);
    let mut endpoints = Vec::new();
    for address in bind_addresses {
        let mut server = quinn::ServerConfig::with_crypto(crypto.clone());
        let memory_bytes = XhttpQuicParams::configure_server(
            quic_params.as_ref(),
            &mut server,
            max_requests,
            services.factory.resources().limits(),
        );
        endpoints.extend(QuicListener::bind_all_with_endpoint_config(
            address,
            server,
            num_endpoints,
            memory_bytes,
            |endpoint| {
                if let Some(params) = &quic_params {
                    params.configure_listener(endpoint);
                }
            },
            services.factory.resources(),
            services.factory.egress(),
        )?);
    }

    Ok(endpoints
        .into_iter()
        .map(|endpoint| {
            let service = service.clone();
            let resources = Arc::clone(services.factory.resources());
            tokio::spawn(async move { serve_xhttp_h3(endpoint, service, &resources).await })
        })
        .collect())
}

async fn serve_xhttp_h3(
    endpoint: QuicListener,
    service: Arc<XhttpServer>,
    resources: &Arc<ResourceScope>,
) {
    let mut tasks = ListenerTasks::immediate();
    loop {
        let incoming = tokio::select! {
            _incoming = endpoint.accept() => _incoming,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        let Some(incoming) = incoming else {
            break;
        };
        let Some(permit) = resources.try_connection(Some(incoming.remote_address().ip())) else {
            incoming.refuse();
            continue;
        };
        let service = service.clone();
        tasks.spawn(async move {
            let _permit = permit;
            if let Ok(connecting) = incoming.accept()
                && let Ok(connection) = connecting.await
                && let Err(error) = service.serve_h3(connection).await
            {
                log::debug!("XHTTP H3 carrier ended: {error}");
            }
        });
    }
}

async fn collect_started_listeners(
    handles: &mut Vec<JoinHandle<()>>,
    result: std::io::Result<Vec<JoinHandle<()>>>,
) -> std::io::Result<()> {
    match result {
        Ok(started) => {
            handles.extend(started);
            Ok(())
        }
        Err(error) => {
            for handle in handles.iter() {
                handle.abort();
            }
            for handle in handles.drain(..) {
                let _ = handle.await;
            }
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::NetLocation;
    use crate::config::{ResolvedRuleConfig, Transport};
    use crate::option_util::{NoneOrSome, OneOrSome};
    use crate::resolver::NativeResolver;
    use std::time::Duration;

    async fn assert_partial_startup_cleanup(protocol: ResolvedServerProxyConfig) {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let first = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let first_addr = first.local_addr().unwrap();
        let occupied = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let occupied_addr = occupied.local_addr().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut rule = ResolvedRuleConfig::default();
        rule.compile(&mut crate::rules::Compiler::default())
            .unwrap();
        let config = ResolvedServerConfig {
            name: None,
            sniff: false,
            bind_location: BindLocation::Address(OneOrSome::Some(
                [first_addr, occupied_addr]
                    .into_iter()
                    .map(|addr| NetLocation::from_ip_addr(addr.ip(), addr.port()).into())
                    .collect(),
            )),
            protocol,
            transport: Transport::Quic,
            tcp_settings: None,
            quic_settings: Some(ServerQuicConfig {
                certificate_source: None,
                certificate_binding: None,
                key_exchange_groups: Default::default(),
                cert: cert.cert.pem(),
                key: cert.signing_key.serialize_pem(),
                alpn_protocols: NoneOrSome::One("h3".into()),
                client_ca_certs: NoneOrSome::None,
                client_fingerprints: NoneOrSome::None,
                num_endpoints: 2,
            }),
            rules: NoneOrSome::One(rule),
            dns: None,
        };
        drop(first);
        let error = start_quic_servers(config, Arc::new(NativeResolver::new()), &resources)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Ok(socket) = std::net::UdpSocket::bind(first_addr) {
                    break socket;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("partial startup left the first QUIC address bound");
    }

    #[tokio::test]
    async fn partial_hysteria2_startup_releases_earlier_listeners() {
        assert_partial_startup_cleanup(ResolvedServerProxyConfig::Hysteria2 {
            password: Some("password".into()),
            managed_users: false,
            udp_enabled: true,
        })
        .await;
    }

    #[tokio::test]
    async fn partial_tuic_startup_releases_earlier_listeners() {
        assert_partial_startup_cleanup(ResolvedServerProxyConfig::TuicV5 {
            uuid: Some("550e8400-e29b-41d4-a716-446655440000".into()),
            password: Some("password".into()),
            managed_users: false,
            zero_rtt_handshake: false,
        })
        .await;
    }

    #[tokio::test]
    async fn partial_generic_quic_startup_releases_earlier_listeners() {
        assert_partial_startup_cleanup(ResolvedServerProxyConfig::Http {
            username: None,
            password: None,
        })
        .await;
    }
}
