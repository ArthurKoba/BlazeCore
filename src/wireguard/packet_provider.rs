//! Provider ownership for the portable raw-IP packet plane.

use super::{
    backend::Backend,
    io::{Factory, IpSink, IpSource},
    peer::PreparedPeer,
};
use crate::{
    atomic::AtomicU64,
    config::wireguard::{WireguardBackendPlan, WireguardDeviceConfig},
    ip_stack::packet::PacketBuffer,
    resolver::Resolver,
    socket_util::EgressSockets,
};
use std::{io, sync::Arc};
use tokio::{
    sync::{Semaphore, mpsc},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

pub(crate) struct Prepared {
    config: WireguardDeviceConfig,
    backend: WireguardBackendPlan,
    peers: Vec<PreparedPeer>,
    egress: EgressSockets,
}

impl Prepared {
    pub(crate) async fn new(
        config: WireguardDeviceConfig,
        resolver: &Arc<dyn Resolver>,
        egress: EgressSockets,
    ) -> io::Result<Self> {
        let backend = config.prepare_raw_backend()?;
        if config.peer_client_chain.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "raw IP proxy carriers are not available",
            ));
        }
        let mut peers = Vec::new();
        for peer in &config.peers {
            peers.push(PreparedPeer::resolve(&config, peer, resolver).await?);
        }
        Ok(Self {
            config,
            backend,
            peers,
            egress,
        })
    }

    pub(crate) async fn start(
        &self,
        input: mpsc::Sender<PacketBuffer>,
        output: mpsc::Receiver<PacketBuffer>,
        drops: Arc<AtomicU64>,
        budget: Arc<Semaphore>,
        cancel: CancellationToken,
    ) -> io::Result<Running> {
        let (udp, released, local) = Factory::new(
            self.config.listen,
            self.config.bind_interface.clone(),
            drops.clone(),
            &self.egress,
        )?;
        let peers = self
            .peers
            .iter()
            .map(|peer| peer.for_socket(Some(local)))
            .collect::<io::Result<_>>()?;
        let mut device = Backend::start(
            self.backend.provider,
            &self.config,
            peers,
            udp,
            IpSink {
                sender: input,
                wake: None,
                mtu: self.config.mtu,
                drops,
                budget: Some(budget),
            },
            IpSource {
                receiver: output,
                #[cfg(feature = "wireguard")]
                mtu: self.config.mtu,
            },
        )
        .await?;
        let name = self.config.id.clone();
        let shutdown = cancel.clone();
        let task = tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {},
                _ = device.wait() => {
                    log::error!("raw IP tunnel endpoint {name} stopped unexpectedly");
                    shutdown.cancel();
                }
            }
            device.stop().await;
            let _ = released.await;
        });
        Ok(Running { task, cancel })
    }
}

pub(crate) struct Running {
    task: JoinHandle<()>,
    cancel: CancellationToken,
}
impl Running {
    pub(crate) async fn stop(mut self) {
        self.cancel.cancel();
        let _ = (&mut self.task).await;
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}
