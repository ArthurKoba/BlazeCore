//! Unix TUN descriptor ownership and startup.

#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::{
    os::fd::{BorrowedFd, FromRawFd, IntoRawFd, OwnedFd},
    sync::Arc,
};

use log::info;
use tokio::{
    sync::{Semaphore, oneshot},
    task::JoinHandle,
};

use crate::{
    client_proxy_selector::ClientProxySelector, config::ResolvedTunConfig, resolver::Resolver,
};

#[cfg(target_os = "linux")]
use super::offload;
use super::{
    RetainedDevice, StackConfig, TcpStackDirect, TunServerConfig, device, proxy_selector,
    relay_tun, report_startup, spawn_tun_task,
};

impl From<&TunServerConfig> for StackConfig {
    fn from(config: &TunServerConfig) -> Self {
        Self {
            mtu: config.mtu,
            tcp_enabled: config.tcp_enabled,
            udp_enabled: config.udp_enabled,
            icmp_enabled: config.icmp_enabled,
            resource_limits: config.resource_limits.clone(),
        }
    }
}

struct RetainedIngress {
    device: Arc<RetainedDevice>,
    tcp_admission: Option<Arc<Semaphore>>,
}

/// Run the TUN server with the given configuration.
///
/// This function:
/// 1. Creates/wraps a TUN device
/// 2. Sets up our smoltcp-based TCP/IP stack with direct fd access
/// 3. The stack thread reads packets directly from TUN using poll()
/// 4. Handles TCP connections through the proxy chain
/// 5. Handles UDP packets through tokio (forwarded from stack thread)
#[allow(dead_code)]
pub async fn run_tun_server(
    config: TunServerConfig,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    shutdown_rx: oneshot::Receiver<()>,
) -> std::io::Result<()> {
    run_tun_server_inner(
        config,
        proxy_selector,
        resolver,
        shutdown_rx,
        &mut None,
        None,
    )
    .await
}

async fn run_tun_server_inner(
    config: TunServerConfig,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    shutdown_rx: oneshot::Receiver<()>,
    ready: &mut Option<oneshot::Sender<std::io::Result<()>>>,
    retained: Option<RetainedIngress>,
) -> std::io::Result<()> {
    config.resource_limits.validate()?;
    let offload = config.offload_enabled()?;
    info!(
        "Starting TUN server (direct mode): mtu={}, tcp={}, udp={}, icmp={}",
        config.mtu, config.tcp_enabled, config.udp_enabled, config.icmp_enabled
    );

    let admission = retained
        .as_ref()
        .and_then(|ingress| ingress.tcp_admission.clone());
    let device = open_unix_packet_io(&config, retained, offload)?;
    let stack = StackConfig::from(&config);
    let worker = TcpStackDirect::with_device(device, stack.clone(), admission)?;
    relay_tun(worker, stack, proxy_selector, resolver, shutdown_rx, ready).await
}

fn open_unix_packet_io(
    config: &TunServerConfig,
    retained: Option<RetainedIngress>,
    offload: bool,
) -> std::io::Result<device::unix::UnixPacketIo> {
    let (fd, offload) = if let Some(ingress) = retained {
        (ingress.device.duplicate()?, ingress.device.offload)
    } else if let Some(fd) = config.raw_fd {
        info!("Using provided raw FD: {}", fd);
        // Raw descriptors must be validated before constructing an IO-safety wrapper.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = if config.close_fd_on_drop {
            unsafe { OwnedFd::from_raw_fd(fd) }
        } else {
            unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()?
        };
        (fd, false)
    } else {
        let create = |offload| -> std::io::Result<OwnedFd> {
            let device = config.create_device(offload)?;
            #[cfg(target_os = "linux")]
            if offload {
                offload::configure(device.as_raw_fd())?;
            }
            Ok(unsafe { OwnedFd::from_raw_fd(device.into_raw_fd()) })
        };
        match create(offload) {
            Ok(fd) => (fd, offload),
            Err(error) if offload && config.segmentation_offload.is_none() => {
                log::warn!("TUN transmit offload unavailable: {error}; using ordinary packets");
                (create(false)?, false)
            }
            Err(error) => return Err(error),
        }
    };

    let packet_information = config.packet_information
        || (config.raw_fd.is_none() && cfg!(any(target_os = "macos", target_os = "ios")));
    device::unix::UnixPacketIo::attach(fd, config.mtu, packet_information, offload)
}

/// Start TUN server based on the provided configuration.
pub async fn start_tun_server(
    config: ResolvedTunConfig,
    resolver: std::sync::Arc<dyn crate::resolver::Resolver>,
) -> std::io::Result<JoinHandle<std::io::Result<()>>> {
    start_tun_server_with_fd_ownership(config, resolver, true).await
}

pub(crate) async fn start_tun_server_with_fd_ownership(
    config: ResolvedTunConfig,
    resolver: std::sync::Arc<dyn crate::resolver::Resolver>,
    close_fd_on_drop: bool,
) -> std::io::Result<JoinHandle<std::io::Result<()>>> {
    start_tun(config, resolver, close_fd_on_drop, None).await
}

#[cfg(target_os = "linux")]
pub(crate) async fn start_tun_server_retained(
    config: ResolvedTunConfig,
    resolver: Arc<dyn Resolver>,
    retained: Arc<RetainedDevice>,
    tcp_admission: Option<Arc<Semaphore>>,
) -> std::io::Result<JoinHandle<std::io::Result<()>>> {
    start_tun(
        config,
        resolver,
        false,
        Some(RetainedIngress {
            device: retained,
            tcp_admission,
        }),
    )
    .await
}

async fn start_tun(
    config: ResolvedTunConfig,
    resolver: Arc<dyn Resolver>,
    close_fd_on_drop: bool,
    retained: Option<RetainedIngress>,
) -> std::io::Result<JoinHandle<std::io::Result<()>>> {
    spawn_tun_task(move |shutdown_rx, ready_tx| async move {
        let mut ready = Some(ready_tx);
        let result = run_tun_from_config_inner(
            config,
            shutdown_rx,
            close_fd_on_drop,
            resolver,
            &mut ready,
            retained,
        )
        .await;
        report_startup(result, ready)
    })
    .await
}

/// Run TUN server from config with external shutdown control.
#[allow(dead_code)]
pub async fn run_tun_from_config(
    config: ResolvedTunConfig,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
    close_fd_on_drop: bool,
    resolver: Arc<dyn Resolver>,
) -> std::io::Result<()> {
    run_tun_from_config_inner(
        config,
        shutdown_rx,
        close_fd_on_drop,
        resolver,
        &mut None,
        None,
    )
    .await
}

async fn run_tun_from_config_inner(
    config: ResolvedTunConfig,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
    close_fd_on_drop: bool,
    resolver: Arc<dyn Resolver>,
    ready: &mut Option<oneshot::Sender<std::io::Result<()>>>,
    retained: Option<RetainedIngress>,
) -> std::io::Result<()> {
    let client_proxy_selector = proxy_selector(&config, resolver.clone())?;
    if config.auto_route && retained.is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "managed TUN requires the process network session",
        ));
    }
    let mut tun_server_config = TunServerConfig::new()
        .mtu(config.mtu)
        .tcp_enabled(config.tcp_enabled)
        .udp_enabled(config.udp_enabled)
        .icmp_enabled(config.icmp_enabled)
        .close_fd_on_drop(close_fd_on_drop);
    tun_server_config.resource_limits = config.resource_limits;
    tun_server_config.segmentation_offload = config.segmentation_offload;

    if let Some(ref name) = config.device_name {
        tun_server_config = tun_server_config.tun_name(name.clone());
        println!("Starting TUN server on device {}", name);
    }
    if let Some(fd) = config.device_fd {
        tun_server_config = tun_server_config.raw_fd(fd);
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        {
            tun_server_config = tun_server_config.packet_information(true);
        }
        println!("Starting TUN server from device FD {}", fd);
    }
    if let Some(addr) = config.address {
        tun_server_config = tun_server_config.address(addr);
    }
    if let Some(mask) = config.netmask {
        tun_server_config = tun_server_config.netmask(mask);
    }
    if let Some(dest) = config.destination {
        tun_server_config = tun_server_config.destination(dest);
    }
    if let Some(packet_information) = config.packet_information {
        tun_server_config.packet_information = packet_information;
    }

    run_tun_server_inner(
        tun_server_config,
        client_proxy_selector,
        resolver,
        shutdown_rx,
        ready,
        retained,
    )
    .await
}
