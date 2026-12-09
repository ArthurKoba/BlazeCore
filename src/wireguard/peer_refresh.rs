//! Re-resolve direct peers when an embedded VPN reports a network change.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use futures::{StreamExt, stream};
use tokio::time::{Instant, sleep_until};

use crate::{
    address::NetLocation,
    config::wireguard::WireguardDeviceConfig,
    resolver::{Resolver, resolve_addresses},
    resources::{NetworkCheckpoint, NetworkRevision},
};

use super::{PeerSettings, canonical_socket_addr};

const DNS_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_RETRY: Duration = Duration::from_secs(5);
const MAX_DNS_RETRY: Duration = Duration::from_secs(60);

pub(super) struct PeerEndpointUpdate {
    pub(super) key: [u8; 32],
    pub(super) endpoint: SocketAddr,
}

#[derive(Clone)]
struct HostnamePeer {
    key: [u8; 32],
    host: NetLocation,
    configured: SocketAddr,
}

pub(super) struct PeerRefresh {
    peers: Vec<HostnamePeer>,
    resolver: Arc<dyn Resolver>,
    network: NetworkRevision,
    at: NetworkCheckpoint,
    retry: Option<(Instant, Duration)>,
    local: SocketAddr,
}

impl PeerRefresh {
    pub(super) fn new(
        config: &WireguardDeviceConfig,
        peers: &[PeerSettings],
        local: SocketAddr,
        resolver: Arc<dyn Resolver>,
        network: NetworkRevision,
    ) -> Option<Self> {
        let peers: Vec<_> = config
            .peers
            .iter()
            .zip(peers)
            .filter_map(|(config, peer)| {
                let host = NetLocation::from_str(config.endpoint.as_deref()?, None).ok()?;
                host.address().hostname()?;
                Some(HostnamePeer {
                    key: config.public_key.0,
                    host,
                    configured: peer.endpoint?,
                })
            })
            .collect();
        if peers.is_empty() {
            return None;
        }
        let at = network.checkpoint();
        Some(Self {
            peers,
            resolver,
            network,
            at,
            retry: Some((Instant::now(), Duration::ZERO)),
            local,
        })
    }

    async fn wait(&self) {
        if let Some((retry, _)) = self.retry {
            tokio::select! {
                _ = self.network.changed_from(self.at) => {},
                _ = sleep_until(retry) => {},
            }
        } else {
            self.network.changed_from(self.at).await;
        }
    }

    async fn next(&mut self) -> Vec<PeerEndpointUpdate> {
        loop {
            self.wait().await;
            let at = self.network.checkpoint();
            let peers = self.peers.clone();
            let resolver = self.resolver.clone();
            let local = self.local;
            let queries = stream::iter(peers.into_iter().map(move |peer| {
                let resolver = resolver.clone();
                async move { resolve_endpoint(&peer, &resolver, local).await }
            }))
            .buffered(8)
            .collect::<Vec<_>>();
            let Ok(results) = self.network.while_current(at, queries).await else {
                continue;
            };
            self.retry = results.iter().any(Result::is_err).then(|| {
                let delay = if self.at == at {
                    self.retry.map_or(DNS_RETRY, |(_, previous)| {
                        (previous * 2).clamp(DNS_RETRY, MAX_DNS_RETRY)
                    })
                } else {
                    DNS_RETRY
                };
                (Instant::now() + delay, delay)
            });
            self.at = at;
            return self
                .peers
                .iter_mut()
                .zip(results)
                .filter_map(|(peer, result)| {
                    let endpoint = result.ok()?;
                    if endpoint == peer.configured {
                        return None;
                    }
                    peer.configured = endpoint;
                    Some(PeerEndpointUpdate {
                        key: peer.key,
                        endpoint,
                    })
                })
                .collect();
        }
    }
}

pub(super) fn next_updates(
    refresh: &mut Option<PeerRefresh>,
) -> futures::future::BoxFuture<'_, Vec<PeerEndpointUpdate>> {
    match refresh {
        Some(refresh) => Box::pin(refresh.next()),
        None => Box::pin(std::future::pending()),
    }
}

async fn resolve_endpoint(
    peer: &HostnamePeer,
    resolver: &Arc<dyn Resolver>,
    local: SocketAddr,
) -> io::Result<SocketAddr> {
    let addresses = tokio::time::timeout(DNS_TIMEOUT, resolve_addresses(resolver, &peer.host))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    let local_ip = local.ip().to_canonical();
    let mut compatible = addresses
        .into_iter()
        .map(canonical_socket_addr)
        .filter(|endpoint| {
            local_ip.is_ipv4() == endpoint.is_ipv4()
                || local_ip.is_ipv6() && local_ip.is_unspecified()
        });
    let first = compatible.next().ok_or(io::ErrorKind::AddrNotAvailable)?;
    if first == peer.configured || compatible.any(|address| address == peer.configured) {
        Ok(peer.configured)
    } else {
        Ok(first)
    }
}
