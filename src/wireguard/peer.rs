//! Shared endpoint preparation for flow and packet tunnel consumers.

use super::{PeerSettings, canonical_socket_addr};
use crate::{
    address::NetLocation,
    config::wireguard::{WireguardDeviceConfig, WireguardPeer},
    resolver::{Resolver, resolve_addresses},
};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};

pub(super) struct PreparedPeer {
    pub(super) config: PeerSettings,
    pub(super) endpoints: Vec<SocketAddr>,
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
