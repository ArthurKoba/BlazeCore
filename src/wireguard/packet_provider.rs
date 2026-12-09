//! Provider ownership for the portable raw-IP packet plane.

use super::{
    backend::Backend,
    io::{IpSink, IpSource},
    peer::{OuterUdp, PreparedPeer, build_outer_chain, open_outer_udp},
    peer_refresh::next_updates,
};
use crate::{
    atomic::AtomicU64,
    clock::RuntimeClock,
    config::{
        GlobalLimits, ValidatedConfigs,
        wireguard::{WireguardBackendPlan, WireguardDeviceConfig},
    },
    ip_stack::packet::PacketBuffer,
    resolver::Resolver,
    resources::ResourceScope,
    socket_util::EgressSockets,
    tcp::chain_builder::ClientTransportFactory,
    thread_util::WorkerCount,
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
    resolver: Arc<dyn Resolver>,
    limits: GlobalLimits,
    resources: Arc<ResourceScope>,
    workers: WorkerCount,
    clock: Arc<RuntimeClock>,
    egress: EgressSockets,
    #[cfg(windows)]
    windows_bridge: Option<uuid::Uuid>,
}

impl Prepared {
    pub(crate) async fn new(
        config: WireguardDeviceConfig,
        resolver: Arc<dyn Resolver>,
        transport: &ClientTransportFactory<'_>,
        validated: &ValidatedConfigs,
    ) -> io::Result<Self> {
        let limits = validated.global_limits;
        let backend = config.prepare_raw_backend()?;
        build_outer_chain(&config, resolver.clone(), limits, transport)?;
        let mut peers = Vec::new();
        for peer in &config.peers {
            peers.push(PreparedPeer::resolve(&config, peer, &resolver).await?);
        }
        #[cfg(any(target_os = "linux", windows))]
        let uses_system_routes =
            config.peer_client_chain.is_none() && config.bind_interface.is_none();
        #[cfg(target_os = "linux")]
        if uses_system_routes && let Some(native) = &validated.linux_wireguard {
            for peer in &mut peers {
                peer.retain_transport_endpoints(|ip| {
                    if native.transport_routes_to_bridge(ip) {
                        return crate::socket_policy::local_address(ip, None).map(|local| !local);
                    }
                    Ok(false)
                })?;
            }
        }
        #[cfg(windows)]
        let windows_bridge = if uses_system_routes {
            validated
                .windows_wireguard
                .as_ref()
                .and_then(|native| {
                    let bridge = native.packet_bridge.as_ref()?;
                    native
                        .forwarding
                        .iter()
                        .any(|rule| {
                            rule.egress_guid == bridge.adapter_guid
                                && rule.destination.prefix() == 0
                        })
                        .then_some(bridge)
                })
                .map(|bridge| uuid::Uuid::parse_str(&bridge.adapter_guid))
                .transpose()
                .map_err(io::Error::other)?
        } else {
            None
        };
        Ok(Self {
            config,
            backend,
            peers,
            resolver,
            limits,
            resources: transport.resources().clone(),
            workers: transport.workers(),
            clock: transport.clock().clone(),
            egress: transport.egress().clone(),
            #[cfg(windows)]
            windows_bridge,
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
        let transport =
            ClientTransportFactory::new(&self.resources, self.workers, &self.clock, &self.egress);
        let carrier =
            build_outer_chain(&self.config, self.resolver.clone(), self.limits, &transport)?;
        #[cfg(windows)]
        let checked_peers = self.checked_windows_peers()?;
        #[cfg(windows)]
        let prepared_peers = checked_peers.as_ref();
        #[cfg(not(windows))]
        let prepared_peers = self.peers.as_slice();
        let OuterUdp {
            factory: udp,
            released,
            peers,
            mut refresh,
        } = open_outer_udp(
            &self.config,
            prepared_peers,
            carrier,
            self.resolver.clone(),
            &transport,
            drops.clone(),
        )?;
        #[cfg(windows)]
        let udp = {
            let mut udp = udp;
            if let Some(bridge) = self.windows_bridge {
                udp.guard_windows_bridge(bridge, self.resources.network_revision().clone());
            }
            udp
        };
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
            let stopping = shutdown.clone().cancelled_owned();
            tokio::pin!(stopping);
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stopping => break,
                    _ = device.wait() => {
                        log::error!("raw IP tunnel endpoint {name} stopped unexpectedly");
                        shutdown.cancel();
                        break;
                    }
                    _updates = next_updates(&mut refresh) => {
                        if let Err(error) = device.update_endpoints(_updates).await {
                            log::error!("raw IP tunnel endpoint {name} could not update peer addresses: {error}");
                            shutdown.cancel();
                            break;
                        }
                    }
                }
            }
            device.stop().await;
            let _ = released.await;
        });
        Ok(Running { task, cancel })
    }

    #[cfg(windows)]
    fn checked_windows_peers(&self) -> io::Result<std::borrow::Cow<'_, [PreparedPeer]>> {
        let Some(bridge) = self.windows_bridge else {
            return Ok(std::borrow::Cow::Borrowed(&self.peers));
        };
        let routes_to_bridge = crate::desktop::bridge_transport_route(bridge)?;
        let mut peers = self.peers.clone();
        for peer in &mut peers {
            peer.retain_transport_endpoints(&routes_to_bridge)?;
        }
        Ok(std::borrow::Cow::Owned(peers))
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
