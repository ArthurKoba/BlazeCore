#[cfg(feature = "amneziawg")]
mod amnezia;
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
mod backend;
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
mod detour;
#[cfg(all(
    any(feature = "flow-stack", not(target_os = "linux")),
    any(feature = "wireguard", feature = "amneziawg")
))]
mod flow;
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
mod io;
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
pub(crate) mod packet_provider;
#[cfg(all(test, feature = "wireguard", feature = "amneziawg"))]
mod packet_wire_tests;
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
mod peer;
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
mod peer_refresh;
#[cfg(all(test, feature = "wireguard"))]
#[path = "../../tests/cases/wireguard_support.rs"]
pub(crate) mod test_support;

use ipnetwork::IpNetwork;
use std::io as stdio;
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
use std::net::SocketAddr;
#[cfg(all(test, feature = "wireguard"))]
use std::sync::Arc;

#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
use crate::config::wireguard::{
    WireguardBackendPlan, WireguardDeviceConfig, WireguardKey, backend_rejection_reason,
};
use crate::{
    config::ValidatedConfigs, dns::DnsRegistry, tcp::chain_builder::ClientTransportFactory,
};
#[cfg(all(test, feature = "wireguard"))]
use crate::{socket_util::EgressSockets, thread_util::WorkerCount};

#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
fn canonical_socket_addr(mut address: SocketAddr) -> SocketAddr {
    address.set_ip(address.ip().to_canonical());
    address
}

// Applies to the AmneziaWG backend and the existing UDP detour carrier.
#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
pub(crate) const MAX_DATAGRAM: usize = 2048;

#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
#[derive(Clone, Debug)]
struct PeerSettings {
    public_key: WireguardKey,
    preshared_key: Option<WireguardKey>,
    allowed_ips: Vec<IpNetwork>,
    endpoint: Option<SocketAddr>,
    keepalive: Option<u16>,
}

#[derive(Default)]
pub(crate) struct Prepared {
    packet: Option<crate::packet_router::Prepared>,
    #[cfg(all(
        any(feature = "flow-stack", not(target_os = "linux")),
        any(feature = "wireguard", feature = "amneziawg")
    ))]
    endpoints: Vec<flow::PreparedEndpoint>,
}

impl Prepared {
    #[cfg(all(test, feature = "wireguard"))]
    pub async fn new(
        validated: &mut ValidatedConfigs,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> stdio::Result<Self> {
        Self::with_forbidden(validated, &[], resources).await
    }

    #[cfg(all(test, feature = "wireguard"))]
    pub async fn with_forbidden(
        validated: &mut ValidatedConfigs,
        inherited: &[IpNetwork],
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> stdio::Result<Self> {
        let clock = Arc::new(crate::clock::RuntimeClock::default());
        let transport = ClientTransportFactory::new(
            resources,
            WorkerCount::STANDALONE,
            &clock,
            &EgressSockets::Standalone,
        );
        Self::for_workers(validated, inherited, &transport).await
    }

    pub(crate) async fn for_workers(
        validated: &mut ValidatedConfigs,
        inherited: &[IpNetwork],
        transport: &ClientTransportFactory<'_>,
    ) -> stdio::Result<Self> {
        #[cfg(not(all(feature = "wireguard", feature = "amneziawg")))]
        require_enabled_backends(validated)?;
        let ranges: Result<Vec<IpNetwork>, _> = validated
            .dns_groups
            .iter()
            .filter_map(|group| group.fake_ip.as_ref())
            .flat_map(|options| options.ipv4_range.iter().chain(options.ipv6_range.iter()))
            .map(|range| range.parse())
            .collect();
        let mut ranges = ranges.map_err(stdio::Error::other)?;
        ranges.extend_from_slice(inherited);
        if !ranges.is_empty() {
            ranges.extend(
                crate::config::tun_endpoint_ips(&validated.configs)
                    .map(|ip| IpNetwork::from(ip.to_canonical())),
            );
            validated.validate_network_endpoints(&ranges)?;
        }
        #[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
        if validated
            .wireguard_endpoints
            .iter()
            .any(|device| device.traffic == crate::config::wireguard::WireguardTraffic::TcpUdp)
        {
            return Err(crate::config::wireguard::flow_stack_unavailable());
        }
        #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
        let resolver = crate::dns::wireguard_endpoint_resolver(validated, &ranges, transport)?;
        #[cfg(all(
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        ))]
        let mut prepared = Self::prepare_endpoints(validated, resolver.clone(), transport).await?;
        #[cfg(not(all(
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        )))]
        let mut prepared = Self::default();
        prepared.packet = crate::packet_router::Prepared::new(
            validated,
            &ranges,
            transport,
            #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
            resolver,
        )
        .await?;
        Ok(prepared)
    }

    pub async fn start(&self, dns: &mut DnsRegistry, running: &mut Running) -> stdio::Result<()> {
        #[cfg(all(
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        ))]
        self.start_endpoints(dns, running).await?;
        if let Some(packet) = &self.packet {
            running.packet = Some(packet.start().await?);
        }
        #[cfg(not(all(
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        )))]
        let _ = (dns, running);
        Ok(())
    }
}

#[cfg(any(feature = "wireguard", feature = "amneziawg"))]
fn report_backend_fallback(
    index: usize,
    config: &WireguardDeviceConfig,
    backend: WireguardBackendPlan,
) {
    if let Some(rejected) = backend.fallback_from {
        let role = if config.inbound.is_some() {
            "server"
        } else {
            "client"
        };
        log::info!(
            "Tunnel endpoint {} ({role}) planned {:?} during preparation because {:?} was unavailable ({})",
            index + 1,
            backend.provider,
            rejected.plane,
            backend_rejection_reason(rejected.reason),
        );
    }
}

#[cfg(not(all(feature = "wireguard", feature = "amneziawg")))]
fn require_enabled_backends(validated: &mut ValidatedConfigs) -> stdio::Result<()> {
    use crate::config::{
        ResolvedClientProxyConfig, ResolvedConfig, ResolvedServerProxyConfig,
        wireguard::resolve_backend,
    };
    use blazecore_domain::data_plane::Role;

    #[cfg(not(any(feature = "wireguard", feature = "amneziawg")))]
    for endpoint in &validated.wireguard_endpoints {
        endpoint.validate()?;
    }
    for config in &validated.configs {
        if let ResolvedConfig::Server(server) = config
            && let ResolvedServerProxyConfig::Wireguard(protocol) = &server.protocol
        {
            resolve_backend(
                protocol.backend,
                protocol.amnezia.is_some(),
                protocol.peer_client_chain.is_some(),
                Role::Server,
            )?;
        }
    }
    let mut require_client_backend = |client: &mut crate::config::ResolvedClientConfig| {
        if let ResolvedClientProxyConfig::Wireguard(protocol) = &client.protocol {
            resolve_backend(
                protocol.backend,
                protocol.amnezia.is_some(),
                protocol.peer_client_chain.is_some(),
                Role::Client,
            )?;
        }
        Ok(())
    };
    validated.visit_clients(&mut require_client_backend)?;
    if let Some(catalog) = &mut validated.catalog {
        for node in catalog.nodes.values_mut() {
            if let crate::control::catalog::CatalogNode::Leaf(client) = node {
                crate::config::resolved_visit::visit_client(client, &mut require_client_backend)?;
            }
        }
    }
    Ok(())
}

#[derive(Default)]
pub(crate) struct Running {
    packet: Option<crate::packet_router::Running>,
    #[cfg(all(
        any(feature = "flow-stack", not(target_os = "linux")),
        any(feature = "wireguard", feature = "amneziawg")
    ))]
    endpoints: Vec<flow::EndpointRuntime>,
}

impl Running {
    pub async fn stop(&mut self) {
        if let Some(packet) = &mut self.packet {
            packet.stop().await;
        }
        self.packet = None;
        #[cfg(all(
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        ))]
        self.stop_endpoints().await;
    }
}
