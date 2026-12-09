//! Shared endpoint preparation for flow and packet tunnel consumers.

use super::{PeerSettings, canonical_socket_addr, detour, io::Factory, peer_refresh::PeerRefresh};
use crate::{
    address::NetLocation,
    atomic::AtomicU64,
    client_proxy_chain::ClientProxyChain,
    config::{
        GlobalLimits,
        wireguard::{WireguardDeviceConfig, WireguardPeer},
    },
    resolver::{Resolver, resolve_addresses},
    tcp::chain_builder::ClientTransportFactory,
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::sync::oneshot;

#[derive(Clone)]
pub(super) struct PreparedPeer {
    pub(super) config: PeerSettings,
    pub(super) endpoints: Vec<SocketAddr>,
}

pub(super) fn build_outer_chain(
    config: &WireguardDeviceConfig,
    resolver: Arc<dyn Resolver>,
    limits: GlobalLimits,
    transport: &ClientTransportFactory<'_>,
) -> io::Result<Option<Arc<ClientProxyChain>>> {
    let Some(carrier) = &config.peer_client_chain else {
        return Ok(None);
    };
    let chain = transport.build_chain(carrier.hops.clone(), resolver, limits)?;
    if !chain.supports_udp() {
        return Err(crate::config::wireguard::invalid(format!(
            "WireGuard endpoint {} peer_client_chain does not support UDP",
            config.id,
        )));
    }
    Ok(Some(Arc::new(chain)))
}

pub(super) struct OuterUdp {
    pub(super) factory: Factory,
    pub(super) released: oneshot::Receiver<()>,
    pub(super) peers: Vec<PeerSettings>,
    pub(super) refresh: Option<PeerRefresh>,
}

pub(super) fn open_outer_udp(
    config: &WireguardDeviceConfig,
    peers: &[PreparedPeer],
    carrier: Option<Arc<ClientProxyChain>>,
    resolver: Arc<dyn Resolver>,
    transport: &ClientTransportFactory<'_>,
    drops: Arc<AtomicU64>,
) -> io::Result<OuterUdp> {
    let peer_settings =
        |local| -> io::Result<Vec<_>> { peers.iter().map(|peer| peer.for_socket(local)).collect() };
    if let Some(chain) = carrier {
        let peers = peer_settings(None)?;
        let targets = peers
            .iter()
            .map(|peer| {
                peer.endpoint.ok_or_else(|| {
                    crate::config::wireguard::invalid(
                        "WireGuard peer_client_chain requires an endpoint for every peer",
                    )
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        let (sender, receiver, released) = detour::start(
            config.id.clone(),
            chain,
            resolver,
            targets.into_iter(),
            drops,
            transport.resources().network_revision().clone(),
        );
        log::info!("WireGuard endpoint {} using peer_client_chain", config.id);
        Ok(OuterUdp {
            factory: Factory::detour(sender, receiver),
            released,
            peers,
            refresh: None,
        })
    } else {
        let (factory, released, local) = Factory::new(
            config.listen,
            config.bind_interface.clone(),
            drops,
            transport.egress(),
        )?;
        log::info!("WireGuard endpoint {} listening on {local}", config.id);
        let peers = peer_settings(Some(local))?;
        let refresh = if transport.egress().requires_protection() {
            PeerRefresh::new(
                config,
                &peers,
                local,
                resolver,
                transport.resources().network_revision().clone(),
            )
        } else {
            None
        };
        Ok(OuterUdp {
            factory,
            released,
            peers,
            refresh,
        })
    }
}

impl PreparedPeer {
    pub(super) async fn resolve(
        config: &WireguardDeviceConfig,
        peer: &WireguardPeer,
        resolver: &Arc<dyn Resolver>,
    ) -> io::Result<Self> {
        let allowed_ips = peer
            .allowed_ips
            .iter()
            .map(|prefix| prefix.parse().map_err(io::Error::other))
            .collect::<io::Result<_>>()?;
        let endpoints = if let Some(endpoint) = &peer.endpoint {
            let address = NetLocation::from_str(endpoint, None)?;
            let addresses = tokio::time::timeout(
                Duration::from_secs(10),
                resolve_addresses(resolver, &address),
            )
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "WireGuard endpoint DNS timed out")
            })??;
            let endpoints: Vec<_> = addresses
                .into_iter()
                .map(canonical_socket_addr)
                .filter(|address| config.can_reach_endpoint(*address))
                .collect();
            if endpoints.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "WireGuard peer has no compatible endpoint",
                ));
            }
            endpoints
        } else {
            Vec::new()
        };
        Ok(Self {
            config: PeerSettings {
                public_key: peer.public_key.clone(),
                preshared_key: peer.pre_shared_key.clone(),
                allowed_ips,
                endpoint: None,
                keepalive: (peer.persistent_keepalive != 0).then_some(peer.persistent_keepalive),
            },
            endpoints,
        })
    }

    #[cfg(any(target_os = "linux", windows))]
    pub(super) fn retain_transport_endpoints(
        &mut self,
        routes_to_bridge: impl Fn(std::net::IpAddr) -> io::Result<bool>,
    ) -> io::Result<()> {
        if self.endpoints.is_empty() {
            return Ok(());
        }
        let mut lookup_failure = None;
        self.endpoints
            .retain(|address| match routes_to_bridge(address.ip()) {
                Ok(routes_to_bridge) => !routes_to_bridge,
                Err(error) => {
                    lookup_failure.get_or_insert(error);
                    false
                }
            });
        if self.endpoints.is_empty() {
            return Err(lookup_failure.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "WireGuard peer has no transport endpoint with a route outside the packet bridge",
                )
            }));
        }
        Ok(())
    }

    pub(super) fn for_socket(&self, local: Option<SocketAddr>) -> io::Result<PeerSettings> {
        let mut peer = self.config.clone();
        if !self.endpoints.is_empty() {
            peer.endpoint = Some(
                self.endpoints
                    .iter()
                    .copied()
                    .find(|address| local.is_none_or(|local| local.is_ipv6() || address.is_ipv4()))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "WireGuard peer has no endpoint compatible with the bound socket",
                        )
                    })?,
            );
        }
        Ok(peer)
    }
}
