//! Builder functions for creating ClientProxyChain from config.

use std::sync::Arc;

use crate::client_proxy_chain::{ClientChainGroup, ClientProxyChain, InitialHopEntry};
use crate::clock::RuntimeClock;
use crate::config::{GlobalLimits, ResolvedClientChain, ResolvedClientConfig, ResolvedClientHop};
use crate::option_util::{NoneOrSome, OneOrSome};
use crate::resolver::Resolver;
use crate::resources::ResourceScope;
use crate::rustls_config_util::ClientTls;
use crate::socket_util::EgressSockets;
use crate::tcp::proxy_connector_impl::create_proxy_connector_for_workers;
use crate::tcp::socket_connector::SocketConnector;
use crate::tcp::socket_connector_impl::SocketConnectorImpl;
use crate::thread_util::WorkerCount;

/// Builds socket-backed chains for one configured runtime.
pub(crate) struct ClientTransportFactory<'a> {
    resources: &'a Arc<ResourceScope>,
    workers: WorkerCount,
    client_tls: ClientTls<'a>,
    egress: &'a EgressSockets,
}

impl<'a> ClientTransportFactory<'a> {
    pub(crate) fn new(
        resources: &'a Arc<ResourceScope>,
        workers: WorkerCount,
        clock: &'a Arc<RuntimeClock>,
        egress: &'a EgressSockets,
    ) -> Self {
        Self::with_client_tls(resources, workers, ClientTls::new(clock, None), egress)
    }

    pub(crate) fn with_client_tls(
        resources: &'a Arc<ResourceScope>,
        workers: WorkerCount,
        client_tls: ClientTls<'a>,
        egress: &'a EgressSockets,
    ) -> Self {
        Self {
            resources,
            workers,
            client_tls,
            egress,
        }
    }

    pub(crate) fn resources(&self) -> &'a Arc<ResourceScope> {
        self.resources
    }

    pub(crate) fn workers(&self) -> WorkerCount {
        self.workers
    }

    pub(crate) fn clock(&self) -> &'a Arc<RuntimeClock> {
        self.client_tls.clock()
    }

    pub(crate) fn client_tls(&self) -> ClientTls<'a> {
        self.client_tls
    }

    pub(crate) fn egress(&self) -> &'a EgressSockets {
        self.egress
    }

    pub(crate) fn build_chain(
        &self,
        hops: OneOrSome<ResolvedClientHop>,
        resolver: Arc<dyn Resolver>,
        limits: GlobalLimits,
    ) -> std::io::Result<ClientProxyChain> {
        build_client_proxy_chain_with_limits(hops, resolver, limits, self)
    }

    pub(crate) fn build_group(
        &self,
        chains: NoneOrSome<ResolvedClientChain>,
        resolver: Arc<dyn Resolver>,
        limits: GlobalLimits,
    ) -> std::io::Result<ClientChainGroup> {
        build_client_chain_group_with_limits(chains, resolver, limits, self)
    }

    pub(crate) fn build_direct_group(&self, resolver: Arc<dyn Resolver>) -> ClientChainGroup {
        self.build_group(NoneOrSome::None, resolver, self.resources.limits())
            .expect("Failed to create direct client chain group")
    }
}

/// Build a ClientProxyChain from a client_chain configuration.
///
/// Creates InitialHopEntry (socket + optional proxy paired) from hop 0.
/// Creates ProxyConnectors for subsequent hops (1+).
/// `protocol: direct` at hop 0 creates InitialHopEntry::Direct.
#[cfg(test)]
pub fn build_client_proxy_chain(
    client_chain: crate::option_util::OneOrSome<ResolvedClientHop>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> ClientProxyChain {
    try_build_client_proxy_chain(client_chain, resolver, resources)
        .expect("Failed to create client chain")
}

#[cfg(test)]
pub fn try_build_client_proxy_chain(
    client_chain: crate::option_util::OneOrSome<ResolvedClientHop>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<ClientProxyChain> {
    let clock = Arc::default();
    ClientTransportFactory::new(
        resources,
        WorkerCount::STANDALONE,
        &clock,
        &EgressSockets::Standalone,
    )
    .build_chain(client_chain, resolver, resources.limits())
}

pub(crate) fn build_client_proxy_chain_with_limits(
    client_chain: crate::option_util::OneOrSome<ResolvedClientHop>,
    resolver: Arc<dyn Resolver>,
    limits: crate::config::GlobalLimits,
    factory: &ClientTransportFactory<'_>,
) -> std::io::Result<ClientProxyChain> {
    if client_chain
        .iter()
        .any(|hop| matches!(hop, ResolvedClientHop::Choice(_)))
    {
        return ClientProxyChain::composed(client_chain, resolver, limits, factory);
    }
    let hops: Vec<ResolvedClientConfig> = client_chain
        .into_vec()
        .into_iter()
        .map(|hop| match hop {
            ResolvedClientHop::Single(client) => client,
            ResolvedClientHop::Choice(_) => unreachable!("composition handled above"),
        })
        .collect();

    if hops.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Client chain must have at least one hop",
        ));
    }

    for (index, config) in hops.iter().enumerate() {
        validate_client(config, index == 0)?;
    }
    let layout = fixed_layout(&hops)?;
    let initial_hop = build_initial_hop(
        &hops[0],
        find_first_proxy_address(&hops),
        resolver.clone(),
        limits,
        factory,
    )?;

    let origins = hops.iter().map(|client| client.control.clone()).collect();
    let udp: Vec<_> = hops
        .iter()
        .map(|client| client.protocol.supports_udp())
        .collect();
    let mut subsequent_hops = Vec::new();
    for config in hops.into_iter().skip(1) {
        let proxy = create_proxy_connector_for_workers(config, resolver.clone(), factory)?
            .ok_or_else(|| std::io::Error::other("Missing proxy connector for subsequent hop"))?;
        subsequent_hops.push(proxy);
    }

    let graph = layout
        .finalize(&udp)
        .map_err(|_| std::io::Error::other("incomplete fixed route capabilities"))?;
    let capabilities = blazecore_domain::graph::PathCapabilities {
        hops: graph.root().num_hops(),
        udp: graph.root().supports_udp(),
        direct_only: graph.root().direct_only(),
    };
    Ok(ClientProxyChain::fixed_with_capabilities(
        initial_hop,
        subsequent_hops,
        origins,
        capabilities,
    ))
}

pub(crate) fn validate_client(config: &ResolvedClientConfig, first: bool) -> std::io::Result<()> {
    crate::sudoku_mask::validate_resolved_client(&config.protocol, &config.transport)?;
    config.validate_quic_key_exchange(first)?;
    crate::xhttp::connector::validate_browser_route(config, first)?;
    crate::quic_client::validate_resolved(config, first)
}

pub(crate) fn build_initial_hop(
    config: &ResolvedClientConfig,
    first_proxy_address: Option<&crate::address::NetLocation>,
    resolver: Arc<dyn Resolver>,
    limits: crate::config::GlobalLimits,
    factory: &ClientTransportFactory<'_>,
) -> std::io::Result<InitialHopEntry> {
    if let crate::config::ResolvedClientProxyConfig::Wireguard(reference) = &config.protocol {
        crate::config::wireguard::require_backend(reference.amnezia.is_some())?;
        let connector = reference.connector.clone().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "WireGuard endpoint registry has not been prepared",
            )
        })?;
        Ok(InitialHopEntry::Wireguard(connector))
    } else {
        let socket = SocketConnectorImpl::from_config_with_limits(
            config,
            first_proxy_address,
            limits,
            factory,
        )
        .map(|s| Arc::new(s) as Arc<dyn SocketConnector>)?;

        if config.protocol.is_direct() {
            Ok(InitialHopEntry::Direct(socket))
        } else {
            let proxy =
                create_proxy_connector_for_workers(config.clone(), resolver.clone(), factory)?
                    .ok_or_else(|| {
                        std::io::Error::other(
                            "Missing proxy connector for non-direct configuration",
                        )
                    })?;
            Ok(InitialHopEntry::Proxy { socket, proxy })
        }
    }
}

fn fixed_layout(hops: &[ResolvedClientConfig]) -> std::io::Result<blazecore_domain::graph::Layout> {
    use blazecore_domain::graph::{Layout, LeafKey, Node};
    let nodes = hops
        .iter()
        .enumerate()
        .map(|(index, config)| {
            Node::leaf(
                LeafKey(index),
                crate::config::composition::position_restrictions(config, true),
            )
        })
        .collect();
    Layout::new(Node::sequence(nodes)).map_err(|error| fixed_layout_error(error, hops))
}

fn fixed_layout_error(
    error: blazecore_domain::graph::GraphError,
    hops: &[ResolvedClientConfig],
) -> std::io::Error {
    use blazecore_domain::graph::GraphError;
    let GraphError::InitialOnly { leaf, offset } = error else {
        return crate::config::composition::invalid(
            "client composition exceeds 16384 nodes or 64 hops",
        );
    };
    position_error(&hops[leaf.0], offset)
}

pub(crate) fn position_error(config: &ResolvedClientConfig, offset: usize) -> std::io::Error {
    let message = if config.transport == crate::config::Transport::Quic
        && crate::xhttp::connector::contains(&config.protocol)
    {
        "XHTTP H3 is only supported at hop 0".to_owned()
    } else if crate::xhttp::connector::download_needs_native_socket(config) {
        "XHTTP download transport or socket overrides are only supported at hop 0".to_owned()
    } else if config.protocol.is_direct() {
        format!(
            "protocol: direct is only valid at hop 0. Found direct at hop {offset} with address {}",
            config.address
        )
    } else {
        "WireGuard is only supported at hop 0; configure peer_client_chain in the protocol for preceding proxies".to_owned()
    };
    crate::config::composition::invalid(message)
}

/// Find the first proxy address in the chain (for socket connector target).
fn find_first_proxy_address(hops: &[ResolvedClientConfig]) -> Option<&crate::address::NetLocation> {
    hops.iter()
        .find(|config| !config.protocol.is_direct())
        .map(|config| &config.address)
}

/// Build a "direct" ClientChainGroup (no proxy, just socket connection).
#[cfg(test)]
pub fn build_direct_chain_group(
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> ClientChainGroup {
    let clock = Arc::default();
    ClientTransportFactory::new(
        resources,
        WorkerCount::STANDALONE,
        &clock,
        &EgressSockets::Standalone,
    )
    .build_direct_group(resolver)
}

/// Build a ClientChainGroup from config chains.
#[cfg(test)]
pub fn build_client_chain_group(
    client_chains: crate::option_util::NoneOrSome<crate::config::ResolvedClientChain>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> ClientChainGroup {
    try_build_client_chain_group(client_chains, resolver, resources)
        .expect("Failed to create client chain group")
}

#[cfg(test)]
pub fn try_build_client_chain_group(
    client_chains: crate::option_util::NoneOrSome<crate::config::ResolvedClientChain>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<ClientChainGroup> {
    let clock = Arc::default();
    ClientTransportFactory::new(
        resources,
        WorkerCount::STANDALONE,
        &clock,
        &EgressSockets::Standalone,
    )
    .build_group(client_chains, resolver, resources.limits())
}

pub fn build_client_chain_group_with_limits(
    client_chains: crate::option_util::NoneOrSome<crate::config::ResolvedClientChain>,
    resolver: Arc<dyn Resolver>,
    limits: crate::config::GlobalLimits,
    factory: &ClientTransportFactory<'_>,
) -> std::io::Result<ClientChainGroup> {
    let chains: Vec<ClientProxyChain> = if client_chains.is_empty() {
        vec![build_client_proxy_chain_with_limits(
            crate::option_util::OneOrSome::One(ResolvedClientHop::Single(
                ResolvedClientConfig::default(),
            )),
            resolver,
            limits,
            factory,
        )?]
    } else {
        client_chains
            .into_vec()
            .into_iter()
            .map(|chain| {
                build_client_proxy_chain_with_limits(chain.hops, resolver.clone(), limits, factory)
            })
            .collect::<std::io::Result<_>>()?
    };

    Ok(ClientChainGroup::new(chains))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::NetLocation;
    use crate::config::{ResolvedClientChain, ResolvedClientProxyConfig};
    use crate::option_util::{NoneOrSome, OneOrSome};
    use crate::resolver::NativeResolver;
    use std::net::{IpAddr, Ipv4Addr};

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn socket_initialization_failure_is_returned() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let config: ResolvedClientConfig = crate::config::test_support::from_yaml("address: '127.0.0.1:443'\ntransport: quic\nbind_interface: blazecore-missing-interface\nprotocol: {type: socks}\n").unwrap();
        let result = try_build_client_proxy_chain(
            OneOrSome::One(ResolvedClientHop::Single(config)),
            mock_resolver(),
            &resources,
        );
        assert!(result.is_err());
    }

    fn pool(clients: Vec<ResolvedClientConfig>) -> ResolvedClientHop {
        crate::config::composition::pool_choice(
            clients
                .into_iter()
                .map(|client| ResolvedClientChain {
                    hops: OneOrSome::One(ResolvedClientHop::Single(client)),
                })
                .collect(),
        )
    }

    fn mock_resolver() -> Arc<dyn Resolver> {
        Arc::new(NativeResolver::new())
    }

    fn socks_config(port: u16) -> ResolvedClientConfig {
        ResolvedClientConfig {
            address: NetLocation::from_ip_addr(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), port),
            protocol: ResolvedClientProxyConfig::Socks {
                username: None,
                password: None,
            },
            ..Default::default()
        }
    }

    fn direct_config() -> ResolvedClientConfig {
        ResolvedClientConfig::default()
    }

    #[test]
    fn sudoku_mask_placement_is_checked_in_every_chain_hop_and_pool() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        use serde_json::json;
        let mask = json!({"type":"sudoku_mask","protocol":{"type":"socks"}});
        for (protocol, valid) in [
            (mask.clone(), true),
            (json!({"type":"tls","protocol":mask}), false),
        ] {
            let config: ResolvedClientConfig = crate::config::test_support::from_json(json!({
                "address":"localhost:1080","protocol":protocol
            }))
            .unwrap();
            for hop in [
                ResolvedClientHop::Single(config.clone()),
                pool(vec![socks_config(1081), config]),
            ] {
                for index in 0..=1 {
                    let mut hops = Vec::new();
                    if index == 1 {
                        hops.push(ResolvedClientHop::Single(direct_config()));
                    }
                    hops.push(hop.clone());
                    let result = try_build_client_proxy_chain(
                        OneOrSome::Some(hops),
                        mock_resolver(),
                        &resources,
                    );
                    assert_eq!(result.is_ok(), valid);
                    if let Err(error) = result {
                        assert!(
                            error.to_string().contains("outermost protocol layer"),
                            "{error}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn udp_capability_matches_wrappers_pools_and_runtime_handlers() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        for (protocol, expected) in [
            ("{type: direct}", true),
            ("{type: socks}", false),
            (
                "{type: xhttp, mode: stream-one, protocol: {type: socks}}",
                false,
            ),
            (
                "{type: xhttp, mode: stream-one, protocol: {type: vless, user_id: b85798ef-e9dc-46a4-9a87-8da4499d36d0}}",
                true,
            ),
            ("{type: trojan, password: test}", false),
            ("{type: trojan, password: test, h2mux: {}}", true),
            ("{type: anytls, password: test}", true),
            ("{type: anytls, password: test, udp_enabled: false}", false),
            (
                "{type: vless, user_id: b85798ef-e9dc-46a4-9a87-8da4499d36d0, udp_enabled: false, h2mux: {}}",
                true,
            ),
            (
                "{type: tls, vision: true, protocol: {type: vless, user_id: b85798ef-e9dc-46a4-9a87-8da4499d36d0, udp_enabled: false, h2mux: {}}}",
                false,
            ),
            (
                "{type: vless, user_id: b85798ef-e9dc-46a4-9a87-8da4499d36d0, udp_enabled: false}",
                false,
            ),
            (
                "{type: websocket, protocol: {type: vless, user_id: b85798ef-e9dc-46a4-9a87-8da4499d36d0}}",
                true,
            ),
        ] {
            let config: ResolvedClientConfig = crate::config::test_support::from_yaml(&format!(
                "{{address: 'unresolvable.invalid:443', protocol: {protocol}}}"
            ))
            .unwrap();
            let chain = ResolvedClientChain {
                hops: OneOrSome::One(ResolvedClientHop::Single(config.clone())),
            };
            assert_eq!(
                crate::config::composition::supports_udp(&chain.hops).unwrap(),
                expected
            );
            if !config.protocol.is_direct() {
                let proxy = crate::tcp::proxy_connector_impl::create_proxy_connector(
                    config.clone(),
                    mock_resolver(),
                    &resources,
                )
                .unwrap()
                .unwrap();
                assert_eq!(proxy.supports_udp(), expected, "{protocol}");
            }
            let runtime =
                try_build_client_proxy_chain(chain.hops.clone(), mock_resolver(), &resources)
                    .unwrap();
            assert_eq!(runtime.supports_udp(), expected);
            let pool = ResolvedClientChain {
                hops: OneOrSome::One(pool(vec![socks_config(1080), config])),
            };
            assert_eq!(
                crate::config::composition::supports_udp(&pool.hops).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn native_quic_udp_relay_modes_share_the_resolved_capability() {
        use serde_json::json;

        for protocol in [
            json!({"type":"hysteria2","password":"test"}),
            json!({"type":"tuic","uuid":"b85798ef-e9dc-46a4-9a87-8da4499d36d0","password":"test"}),
            json!({"type":"tuic","uuid":"b85798ef-e9dc-46a4-9a87-8da4499d36d0","password":"test","udp_relay_mode":"quic"}),
        ] {
            for expected in [false, true] {
                let mut protocol = protocol.clone();
                protocol["udp_enabled"] = json!(expected);
                let config: ResolvedClientConfig = crate::config::test_support::from_json(json!({
                    "address":"unresolvable.invalid:443", "transport":"quic", "protocol":protocol
                }))
                .unwrap();
                assert_eq!(config.protocol.supports_udp(), expected, "{protocol}");
                let hops = OneOrSome::One(ResolvedClientHop::Single(config));
                assert_eq!(
                    crate::config::composition::supports_udp(&hops).unwrap(),
                    expected
                );
            }
        }
    }

    #[test]
    fn quic_allowlists_fail_before_ignored_transport_construction() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        for groups in [None, Some("X25519MLKEM768"), Some("X25519")] {
            let field = groups
                .map(|g| format!("key_exchange_groups: [{g}]"))
                .unwrap_or_default();
            let direct: ResolvedClientConfig = crate::config::test_support::from_yaml(&format!(
                "protocol: {{type: direct}}\ntransport: quic\nquic_settings: {{{field}}}\n"
            ))
            .unwrap();
            assert_eq!(
                SocketConnectorImpl::from_config(&direct, None, &resources).is_err(),
                groups.is_some()
            );
            let direct_chain = OneOrSome::One(ResolvedClientHop::Single(direct));
            assert_eq!(
                try_build_client_proxy_chain(direct_chain, mock_resolver(), &resources).is_err(),
                groups.is_some()
            );

            let proxy: ResolvedClientConfig = crate::config::test_support::from_yaml(&format!(
                "address: '127.0.0.1:443'\nprotocol: {{type: socks}}\ntransport: quic\nquic_settings: {{{field}}}\n"
            )).unwrap();
            for hop in [
                ResolvedClientHop::Single(proxy.clone()),
                pool(vec![socks_config(1080), proxy]),
            ] {
                let chain = OneOrSome::Some(vec![ResolvedClientHop::Single(direct_config()), hop]);
                let result = try_build_client_proxy_chain(chain, mock_resolver(), &resources);
                assert_eq!(result.is_err(), groups.is_some());
                if let Err(error) = result {
                    assert!(error.to_string().contains("QUIC key_exchange_groups"));
                }
            }
        }
    }

    #[test]
    fn native_download_position_keeps_flat_and_composed_profiles_distinct() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let config: ResolvedClientConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "address": "127.0.0.1:443",
                "protocol": {
                    "type": "xhttp", "http_version": "h1", "mode": "packet-up",
                    "download_settings": {"address": "127.0.0.1:444", "tcp_settings": {}},
                    "protocol": {"type": "socks"}
                }
            }))
            .unwrap();
        assert!(crate::xhttp::connector::download_needs_native_socket(
            &config
        ));
        let flat = try_build_client_proxy_chain(
            OneOrSome::Some(vec![
                ResolvedClientHop::Single(direct_config()),
                ResolvedClientHop::Single(config.clone()),
            ]),
            mock_resolver(),
            &resources,
        )
        .unwrap_err();
        assert_eq!(flat.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            flat.to_string(),
            "XHTTP download transport or socket overrides are only supported at hop 0"
        );
        let composed = try_build_client_proxy_chain(
            OneOrSome::Some(vec![
                ResolvedClientHop::Single(direct_config()),
                pool(vec![config]),
            ]),
            mock_resolver(),
            &resources,
        );
        assert!(composed.is_ok(), "{composed:?}");
    }

    #[test]
    fn test_build_single_direct_hop() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let chain = build_client_proxy_chain(
            OneOrSome::One(ResolvedClientHop::Single(direct_config())),
            mock_resolver(),
            &resources,
        );

        // Direct creates 1 socket connector, 0 proxy connectors
        assert_eq!(chain.num_hops(), 1);
        assert!(chain.supports_udp());
    }

    #[test]
    fn flat_chain_preflight_validates_later_hops_before_creating_connectors() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let invalid_proxy = crate::config::test_support::from_yaml(
            "address: '127.0.0.1:443'\nprotocol: {type: vless, user_id: invalid}\n",
        )
        .unwrap();
        let invalid_transport = crate::config::test_support::from_yaml(
            "address: '127.0.0.1:443'\nprotocol: {type: socks}\ntransport: quic\nquic_settings: {key_exchange_groups: [X25519]}\n",
        )
        .unwrap();
        let error = try_build_client_proxy_chain(
            OneOrSome::Some(vec![
                ResolvedClientHop::Single(invalid_proxy),
                ResolvedClientHop::Single(invalid_transport),
            ]),
            mock_resolver(),
            &resources,
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "QUIC key_exchange_groups requires a non-direct client at chain hop 0 with transport: quic"
        );
    }

    #[test]
    fn test_build_single_proxy_hop() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let chain = build_client_proxy_chain(
            OneOrSome::One(ResolvedClientHop::Single(socks_config(1080))),
            mock_resolver(),
            &resources,
        );

        // Single proxy creates 1 socket connector, 1 proxy connector
        assert_eq!(chain.num_hops(), 1);
    }

    #[test]
    fn test_build_direct_then_proxy_chain() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let chain = build_client_proxy_chain(
            OneOrSome::Some(vec![
                ResolvedClientHop::Single(direct_config()),
                ResolvedClientHop::Single(socks_config(1080)),
            ]),
            mock_resolver(),
            &resources,
        );

        // direct (hop 0) -> socks (hop 1)
        // InitialHopEntry::Direct + 1 subsequent hop = 2 hops total
        assert_eq!(chain.num_hops(), 2);
    }

    #[test]
    fn test_build_two_proxy_hops() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let chain = build_client_proxy_chain(
            OneOrSome::Some(vec![
                ResolvedClientHop::Single(socks_config(1080)),
                ResolvedClientHop::Single(socks_config(1081)),
            ]),
            mock_resolver(),
            &resources,
        );

        // socks1 (hop 0) -> socks2 (hop 1)
        assert_eq!(chain.num_hops(), 2);
    }

    #[test]
    fn test_build_pool_at_hop0() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let chain = build_client_proxy_chain(
            OneOrSome::One(pool(vec![socks_config(1080), socks_config(1081)])),
            mock_resolver(),
            &resources,
        );

        // Pool of 2 proxies at hop 0
        assert_eq!(chain.num_hops(), 1);
    }

    #[test]
    fn test_build_empty_client_chains_creates_default() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let group = build_client_chain_group(NoneOrSome::None, mock_resolver(), &resources);
        // Default is a single direct chain
        assert!(group.supports_udp());
    }

    #[test]
    fn test_build_client_chain_group_with_chains() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let chains = NoneOrSome::Some(vec![
            ResolvedClientChain {
                hops: OneOrSome::One(ResolvedClientHop::Single(socks_config(1080))),
            },
            ResolvedClientChain {
                hops: OneOrSome::One(ResolvedClientHop::Single(direct_config())),
            },
        ]);
        let group = build_client_chain_group(chains, mock_resolver(), &resources);
        // 2 chains in group
        assert!(group.supports_udp()); // direct chain supports UDP
    }

    #[test]
    fn test_direct_at_hop1_returns_error() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let result = try_build_client_proxy_chain(
            OneOrSome::Some(vec![
                ResolvedClientHop::Single(socks_config(1080)),
                ResolvedClientHop::Single(direct_config()),
            ]),
            mock_resolver(),
            &resources,
        );
        assert_eq!(
            result.err().unwrap().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn test_direct_in_pool_at_hop1_returns_error() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let result = try_build_client_proxy_chain(
            OneOrSome::Some(vec![
                ResolvedClientHop::Single(socks_config(1080)),
                pool(vec![socks_config(1081), direct_config()]),
            ]),
            mock_resolver(),
            &resources,
        );
        assert_eq!(
            result.err().unwrap().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn test_empty_chain_returns_error() {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let result =
            try_build_client_proxy_chain(OneOrSome::Some(vec![]), mock_resolver(), &resources);
        assert_eq!(
            result.err().unwrap().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn test_find_first_proxy_address_direct_only() {
        let direct = direct_config();
        let hops = vec![direct];
        assert!(find_first_proxy_address(&hops).is_none());
    }

    #[test]
    fn test_find_first_proxy_address_proxy_at_hop0() {
        let proxy = socks_config(1080);
        let hops = vec![proxy];
        let addr = find_first_proxy_address(&hops);
        assert!(addr.is_some());
        assert_eq!(addr.unwrap().port(), 1080);
    }

    #[test]
    fn test_find_first_proxy_address_proxy_at_hop1() {
        let direct = direct_config();
        let proxy = socks_config(1080);
        let hops = vec![direct, proxy];
        let addr = find_first_proxy_address(&hops);
        assert!(addr.is_some());
        assert_eq!(addr.unwrap().port(), 1080);
    }
}
