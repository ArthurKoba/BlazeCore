#[cfg(feature = "wireguard")]
mod gotatun_io;

use std::io;

#[cfg(all(
    feature = "wireguard",
    any(feature = "flow-stack", not(target_os = "linux"))
))]
use base64::{Engine, engine::general_purpose::STANDARD};
#[cfg(feature = "wireguard")]
use gotatun::{
    device::{Device, DeviceBuilder, Peer},
    x25519::{PublicKey, StaticSecret},
};
#[cfg(feature = "amneziawg")]
use tokio::task::JoinSet;

#[cfg(feature = "amneziawg")]
use super::amnezia;
#[cfg(not(all(feature = "wireguard", feature = "amneziawg")))]
use crate::config::wireguard::backend_unavailable;
use crate::config::wireguard::{WireguardDeviceConfig, WireguardProvider};

use super::{
    PeerSettings,
    io::{Factory, IpSink, IpSource},
    peer_refresh::PeerEndpointUpdate,
};

#[cfg(feature = "wireguard")]
fn gotatun_peer(settings: PeerSettings) -> Peer {
    let mut peer = Peer::new(PublicKey::from(settings.public_key.0));
    peer.allowed_ips = settings.allowed_ips;
    peer.endpoint = settings.endpoint;
    peer.preshared_key = settings.preshared_key.map(|key| key.0);
    peer.keepalive = settings.keepalive;
    peer
}

pub(super) enum Backend {
    #[cfg(feature = "wireguard")]
    Wireguard(Device<(Factory, IpSink, IpSource)>),
    #[cfg(feature = "amneziawg")]
    Amnezia(
        JoinSet<()>,
        tokio::sync::mpsc::Sender<Vec<PeerEndpointUpdate>>,
    ),
}

impl Backend {
    pub async fn start(
        provider: WireguardProvider,
        config: &WireguardDeviceConfig,
        peers: Vec<PeerSettings>,
        udp: Factory,
        sink: IpSink,
        source: IpSource,
    ) -> io::Result<Self> {
        let backend = match (provider, &config.amnezia) {
            #[cfg(feature = "amneziawg")]
            (WireguardProvider::AwgTun, Some(profile)) => {
                let device = amnezia::Device::new(
                    profile.provider_config(config.mtu)?,
                    config.private_key.0,
                    peers,
                )?;
                let (sender, receiver) = udp.into_pair();
                let (updates, incoming_updates) = tokio::sync::mpsc::channel(1);
                let mut tasks = JoinSet::new();
                let name = config.id.clone();
                tasks.spawn(async move {
                    if let Err(error) = device
                        .run(&name, sender, receiver, sink, source, incoming_updates)
                        .await
                    {
                        log::error!("AmneziaWG endpoint {name} failed: {error}");
                    }
                });
                Ok(Self::Amnezia(tasks, updates))
            }
            #[cfg(feature = "wireguard")]
            (WireguardProvider::GotaTun, None) => DeviceBuilder::new()
                .with_udp(udp)
                .with_private_key(StaticSecret::from(config.private_key.0))
                .with_peers(peers.into_iter().map(gotatun_peer))
                .with_ip_pair(sink, source)
                .build()
                .await
                .map(Self::Wireguard)
                .map_err(|error| {
                    io::Error::other(format!("WireGuard device startup failed: {error}"))
                }),
            (WireguardProvider::GotaTun, Some(_)) | (WireguardProvider::AwgTun, None) => Err(
                io::Error::other("prepared tunnel backend and protocol profile differ"),
            ),
            #[cfg(not(all(feature = "wireguard", feature = "amneziawg")))]
            _ => Err(backend_unavailable(provider == WireguardProvider::AwgTun)),
        }?;
        let (protocol, provider) = match provider {
            WireguardProvider::GotaTun => ("WireGuard", "GotaTun"),
            WireguardProvider::AwgTun => ("AmneziaWG 3.1", "awgtun"),
        };
        log::info!(
            "{protocol} backend {provider} started, plane=userspace, policy={:?}",
            config.backend,
        );
        Ok(backend)
    }

    pub(super) async fn update_endpoints(
        &mut self,
        updates: Vec<PeerEndpointUpdate>,
    ) -> io::Result<()> {
        if updates.is_empty() {
            return Ok(());
        }
        match self {
            #[cfg(feature = "wireguard")]
            Self::Wireguard(device) => {
                for update in updates {
                    let updated = device
                        .set_peer_endpoint(PublicKey::from(update.key), update.endpoint)
                        .await;
                    if !updated {
                        return Err(io::Error::other(
                            "WireGuard peer disappeared during endpoint refresh",
                        ));
                    }
                }
                Ok(())
            }
            #[cfg(feature = "amneziawg")]
            Self::Amnezia(_, sender) => {
                let permit = sender
                    .clone()
                    .reserve_owned()
                    .await
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                permit.send(updates);
                Ok(())
            }
        }
    }

    pub async fn wait(&mut self) {
        match self {
            #[cfg(feature = "wireguard")]
            Self::Wireguard(device) => device.wait().await,
            #[cfg(feature = "amneziawg")]
            Self::Amnezia(tasks, _) => {
                let _ = tasks.join_next().await;
            }
        }
    }

    #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
    pub async fn report(&self, name: &str) {
        #[cfg(feature = "wireguard")]
        match self {
            Self::Wireguard(device) => {
                for peer in device.peers().await {
                    log::info!(
                        "WireGuard endpoint {name} peer={} handshake_age={:?} rx_bytes={} tx_bytes={}",
                        STANDARD.encode(peer.peer.public_key.as_bytes()),
                        peer.stats.last_handshake,
                        peer.stats.rx_bytes,
                        peer.stats.tx_bytes,
                    );
                }
            }
            #[cfg(feature = "amneziawg")]
            Self::Amnezia(..) => {}
        }
        #[cfg(not(feature = "wireguard"))]
        let _ = name;
    }

    pub async fn stop(self) {
        match self {
            #[cfg(feature = "wireguard")]
            Self::Wireguard(device) => device.stop().await,
            #[cfg(feature = "amneziawg")]
            Self::Amnezia(mut tasks, _) => tasks.shutdown().await,
        }
    }
}
