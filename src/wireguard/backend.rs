use std::io;

use base64::{Engine, engine::general_purpose::STANDARD};
use gotatun::{
    device::{Device, DeviceBuilder, Peer},
    x25519::StaticSecret,
};
use tokio::task::JoinSet;

use crate::config::wireguard::WireguardDeviceConfig;

use super::{
    amnezia,
    io::{Factory, IpSink, IpSource},
};

pub(super) enum Backend {
    Wireguard(Device<(Factory, IpSink, IpSource)>),
    Amnezia(JoinSet<()>),
}

impl Backend {
    pub async fn start(
        config: &WireguardDeviceConfig,
        peers: Vec<Peer>,
        udp: Factory,
        sink: IpSink,
        source: IpSource,
    ) -> io::Result<Self> {
        if let Some(profile) = &config.amnezia {
            let device = amnezia::Device::new(
                profile.provider_config(config.mtu)?,
                config.private_key.0,
                peers,
            )?;
            let (sender, receiver) = udp.into_pair();
            let mut tasks = JoinSet::new();
            let name = config.id.clone();
            tasks.spawn(async move {
                if let Err(error) = device.run(&name, sender, receiver, sink, source).await {
                    log::error!("AmneziaWG endpoint {name} failed: {error}");
                }
            });
            return Ok(Self::Amnezia(tasks));
        }
        DeviceBuilder::new()
            .with_udp(udp)
            .with_private_key(StaticSecret::from(config.private_key.0))
            .with_peers(peers)
            .with_ip_pair(sink, source)
            .build()
            .await
            .map(Self::Wireguard)
            .map_err(|error| io::Error::other(format!("WireGuard device startup failed: {error}")))
    }

    pub async fn wait(&mut self) {
        match self {
            Self::Wireguard(device) => device.wait().await,
            Self::Amnezia(tasks) => {
                let _ = tasks.join_next().await;
            }
        }
    }

    pub async fn report(&self, name: &str) {
        if let Self::Wireguard(device) = self {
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
    }

    pub async fn stop(self) {
        match self {
            Self::Wireguard(device) => device.stop().await,
            Self::Amnezia(mut tasks) => tasks.shutdown().await,
        }
    }
}
