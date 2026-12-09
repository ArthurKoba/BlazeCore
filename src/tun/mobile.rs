//! Platform handoff for the packet-driven mobile TUN.

use std::{io, sync::Arc};

#[cfg(any(target_os = "android", all(test, unix, feature = "ffi")))]
use std::os::fd::OwnedFd;

use tokio::sync::oneshot;

#[cfg(all(test, unix, feature = "ffi"))]
use crate::{clock::RuntimeClock, thread_util::WorkerCount};
use crate::{
    config::ResolvedTunConfig,
    ip_stack::{
        packet_io::PacketIo,
        wake::{Wake, WakeReceiver},
    },
    resolver::Resolver,
    tcp::chain_builder::ClientTransportFactory,
};

#[cfg(any(
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
use super::device::packet_flow::PacketFlowDevice;
#[cfg(any(target_os = "android", all(test, unix, feature = "ffi")))]
use super::device::unix::UnixPacketIo;
use super::{StackConfig, TcpStackDirect, proxy_selector_for_workers, relay_tun};

#[cfg(any(target_os = "android", all(test, unix, feature = "ffi")))]
pub(crate) async fn run_mobile_tun_fd(
    config: ResolvedTunConfig,
    fd: OwnedFd,
    shutdown: oneshot::Receiver<()>,
    resolver: Arc<dyn Resolver>,
    transport: &ClientTransportFactory<'_>,
) -> io::Result<()> {
    run_attached(
        config,
        shutdown,
        resolver,
        |mtu| {
            let device = UnixPacketIo::attach(fd, mtu, false, false)?;
            Ok((device, Wake::new()?))
        },
        transport,
    )
    .await
}

#[cfg(any(
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
pub(crate) async fn run_packet_flow_for_workers(
    config: ResolvedTunConfig,
    mut device: PacketFlowDevice,
    shutdown: oneshot::Receiver<()>,
    resolver: Arc<dyn Resolver>,
    transport: &ClientTransportFactory<'_>,
) -> io::Result<()> {
    run_attached(
        config,
        shutdown,
        resolver,
        |_| {
            let wake = device.take_wake();
            Ok((device, wake))
        },
        transport,
    )
    .await
}

#[cfg(all(test, unix, feature = "ffi"))]
pub(crate) async fn run_packet_flow(
    config: ResolvedTunConfig,
    device: PacketFlowDevice,
    shutdown: oneshot::Receiver<()>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> io::Result<()> {
    run_packet_flow_for_workers(
        config,
        device,
        shutdown,
        resolver,
        &ClientTransportFactory::new(
            resources,
            WorkerCount::STANDALONE,
            &Arc::new(RuntimeClock::default()),
            &crate::socket_util::EgressSockets::Standalone,
        ),
    )
    .await
}

async fn run_attached<D: PacketIo>(
    config: ResolvedTunConfig,
    shutdown: oneshot::Receiver<()>,
    resolver: Arc<dyn Resolver>,
    attach: impl FnOnce(u16) -> io::Result<(D, (Wake, WakeReceiver))>,
    transport: &ClientTransportFactory<'_>,
) -> io::Result<()> {
    if config.stack == crate::config::tun::TunStack::RawIp {
        let handle = config
            .packet_port
            .clone()
            .ok_or_else(|| io::Error::other("raw IP packet port is not prepared"))?;
        let (device, wake) = attach(config.mtu)?;
        return crate::packet_router::tun::run(device, handle, wake, shutdown, &mut None).await;
    }
    let selector = proxy_selector_for_workers(&config, resolver.clone(), transport)?;
    let resources = transport.resources();
    if config.stack == crate::config::tun::TunStack::Hybrid {
        let (device, wake) = attach(config.mtu)?;
        return super::hybrid::run(
            config,
            device,
            wake,
            shutdown,
            &mut None,
            super::hybrid::FlowClients {
                selector,
                resolver,
                resources,
                admission: None,
            },
        )
        .await;
    }
    let stack = StackConfig::from(&config);
    stack.resource_limits.validate()?;
    let (device, wake) = attach(stack.mtu)?;
    let worker = TcpStackDirect::with_device_and_wake(device, stack.clone(), None, wake)?;
    relay_tun(
        worker, stack, selector, resolver, shutdown, &mut None, resources,
    )
    .await
}
