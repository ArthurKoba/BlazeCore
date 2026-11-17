//! Windows TUN startup for a packet device.

use std::{future::ready, io, sync::Arc};

use tokio::task::JoinHandle;

use crate::{config::ResolvedTunConfig, ip_stack::packet_io::PacketIo, resolver::Resolver};

use super::{
    StackConfig, TcpStackDirect, WindowsDeviceConfig, WindowsPacketIo, proxy_selector, relay_tun,
    report_startup, spawn_tun_task,
};

pub(crate) async fn start_tun_server(
    config: ResolvedTunConfig,
    resolver: Arc<dyn Resolver>,
) -> io::Result<JoinHandle<io::Result<()>>> {
    if config.auto_route {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "managed TUN requires the process network session",
        ));
    }
    let device = WindowsDeviceConfig::new(&config)?;
    start_with_device(config, resolver, async move {
        tokio::task::spawn_blocking(move || WindowsPacketIo::open(device)).await?
    })
    .await
}

pub(crate) async fn start_windows_tun(
    config: ResolvedTunConfig,
    resolver: Arc<dyn Resolver>,
    device: impl PacketIo,
) -> io::Result<JoinHandle<io::Result<()>>> {
    WindowsDeviceConfig::new(&config)?;
    start_with_device(config, resolver, ready(Ok(device))).await
}

async fn start_with_device<D: PacketIo>(
    config: ResolvedTunConfig,
    resolver: Arc<dyn Resolver>,
    device: impl Future<Output = io::Result<D>> + Send + 'static,
) -> io::Result<JoinHandle<io::Result<()>>> {
    let selector = proxy_selector(&config, resolver.clone())?;
    let stack = StackConfig::from(&config);

    spawn_tun_task(move |shutdown, started| async move {
        let mut started = Some(started);
        let result = async {
            let tcp_stack = TcpStackDirect::with_device(device.await?, stack.clone(), None)?;
            relay_tun(tcp_stack, stack, selector, resolver, shutdown, &mut started).await
        }
        .await;
        report_startup(result, started)
    })
    .await
}
