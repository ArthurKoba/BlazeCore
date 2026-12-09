//! Unix TUN descriptor ownership and startup.

#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::{
    os::fd::{FromRawFd, IntoRawFd, OwnedFd},
    sync::Arc,
};

use log::info;
use tokio::{
    sync::{Semaphore, oneshot},
    task::JoinHandle,
};

use crate::socket_util::EgressSockets;
use crate::tcp::chain_builder::ClientTransportFactory;
use crate::thread_util::WorkerCount;
use crate::{
    client_proxy_selector::ClientProxySelector, clock::RuntimeClock, config::ResolvedTunConfig,
    resolver::Resolver,
};

#[cfg(target_os = "linux")]
use super::offload;
use super::{
    RetainedDevice, StackConfig, TcpStackDirect, TunClientFactory, TunServerConfig, device,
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
/// A numeric descriptor is duplicated. The caller retains the original.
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
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<()> {
    run_tun_server_inner(
        config,
        proxy_selector,
        resolver,
        shutdown_rx,
        TunStartup::direct(&mut None, None),
        resources,
    )
    .await
}

/// Run the TUN server with a transferred descriptor.
pub async fn run_tun_server_with_owned_fd(
    config: TunServerConfig,
    fd: OwnedFd,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    shutdown_rx: oneshot::Receiver<()>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<()> {
    run_tun_server_inner(
        config,
        proxy_selector,
        resolver,
        shutdown_rx,
        TunStartup::direct(&mut None, Some(fd)),
        resources,
    )
    .await
}

async fn run_tun_server_inner(
    config: TunServerConfig,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    shutdown_rx: oneshot::Receiver<()>,
    startup: TunStartup<'_>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<()> {
    let TunStartup {
        ready,
        retained,
        owned_fd,
    } = startup;
    config.resource_limits.validate()?;
    let offload = if owned_fd.is_some() {
        config.offload_for_attached()?
    } else {
        config.offload_enabled()?
    };
    info!(
        "Starting TUN server (direct mode): mtu={}, tcp={}, udp={}, icmp={}",
        config.mtu, config.tcp_enabled, config.udp_enabled, config.icmp_enabled
    );

    let admission = retained
        .as_ref()
        .and_then(|ingress| ingress.tcp_admission.clone());
    let device = open_unix_packet_io(&config, retained, owned_fd, offload)?;
    let stack = StackConfig::from(&config);
    let worker = TcpStackDirect::with_device(device, stack.clone(), admission)?;
    relay_tun(
        worker,
        stack,
        proxy_selector,
        resolver,
        shutdown_rx,
        ready,
        resources,
    )
    .await
}

fn open_unix_packet_io(
    config: &TunServerConfig,
    retained: Option<RetainedIngress>,
    owned_fd: Option<OwnedFd>,
    offload: bool,
) -> std::io::Result<device::unix::UnixPacketIo> {
    let has_configured_fd = config.raw_fd.is_some() || owned_fd.is_some();
    let (fd, offload) = if let Some(ingress) = retained {
        (ingress.device.duplicate()?, ingress.device.offload)
    } else if let Some(fd) = super::resolve_tun_fd(config.raw_fd, owned_fd)? {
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
        || (!has_configured_fd && cfg!(any(target_os = "macos", target_os = "ios")));
    device::unix::UnixPacketIo::attach(fd, config.mtu, packet_information, offload)
}

/// Start TUN server based on the provided configuration.
/// A numeric descriptor is duplicated. The caller retains the original.
pub async fn start_tun_server(
    config: ResolvedTunConfig,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<JoinHandle<std::io::Result<()>>> {
    start_standalone_tun(config, None, resolver, resources).await
}

/// Start the TUN server with a transferred descriptor.
pub async fn start_tun_server_with_owned_fd(
    config: ResolvedTunConfig,
    fd: OwnedFd,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<JoinHandle<std::io::Result<()>>> {
    start_standalone_tun(config, Some(fd), resolver, resources).await
}

async fn start_standalone_tun(
    config: ResolvedTunConfig,
    fd: Option<OwnedFd>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<JoinHandle<std::io::Result<()>>> {
    let clock = Arc::new(RuntimeClock::default());
    let transport = ClientTransportFactory::new(
        resources,
        WorkerCount::STANDALONE,
        &clock,
        &EgressSockets::Standalone,
    );
    let task = start_tun(
        config,
        fd,
        None,
        TunClientFactory::new(resolver, &transport),
        super::TunShutdown::RawHandle,
    )
    .await?;
    Ok(task.task.detach())
}

pub(crate) async fn start_tun_server_for_workers(
    config: ResolvedTunConfig,
    resolver: Arc<dyn Resolver>,
    transport: &ClientTransportFactory<'_>,
) -> std::io::Result<super::TunTask> {
    start_tun_server_with_fd(config, resolver, None, transport).await
}

pub(crate) async fn start_tun_server_with_fd(
    config: ResolvedTunConfig,
    resolver: Arc<dyn Resolver>,
    owned_fd: Option<OwnedFd>,
    transport: &ClientTransportFactory<'_>,
) -> std::io::Result<super::TunTask> {
    start_tun(
        config,
        owned_fd,
        None,
        TunClientFactory::new(resolver, transport),
        super::TunShutdown::Managed,
    )
    .await
}

#[cfg(target_os = "linux")]
pub(crate) async fn start_tun_server_retained(
    config: ResolvedTunConfig,
    retained: Arc<RetainedDevice>,
    tcp_admission: Option<Arc<Semaphore>>,
    clients: TunClientFactory<'_>,
) -> std::io::Result<super::TunTask> {
    start_tun(
        config,
        None,
        Some(RetainedIngress {
            device: retained,
            tcp_admission,
        }),
        clients,
        super::TunShutdown::Managed,
    )
    .await
}

async fn start_tun(
    config: ResolvedTunConfig,
    owned_fd: Option<OwnedFd>,
    retained: Option<RetainedIngress>,
    clients: TunClientFactory<'_>,
    mode: super::TunShutdown,
) -> std::io::Result<super::TunTask> {
    let TunClientFactory {
        resolver,
        transport,
    } = clients;
    let resources = Arc::clone(transport.resources());
    let workers = transport.workers();
    let clock = Arc::clone(transport.clock());
    let egress = transport.egress().clone();
    spawn_tun_task(mode, move |shutdown_rx, ready_tx| async move {
        let transport = ClientTransportFactory::new(&resources, workers, &clock, &egress);
        let mut ready = Some(ready_tx);
        let result = run_tun_from_config_inner(
            config,
            shutdown_rx,
            TunStartup {
                ready: &mut ready,
                retained,
                owned_fd,
            },
            TunClientFactory::new(resolver, &transport),
        )
        .await;
        report_startup(result, ready)
    })
    .await
}

/// Run TUN server from config with external shutdown control.
/// The legacy close flag is ignored for numeric descriptors because the caller owns the original.
#[allow(dead_code)]
pub async fn run_tun_from_config(
    config: ResolvedTunConfig,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
    _close_fd_on_drop: bool,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<()> {
    run_standalone_tun(config, None, shutdown_rx, resolver, resources).await
}

/// Run a resolved TUN configuration with a transferred descriptor.
pub async fn run_tun_from_config_with_owned_fd(
    config: ResolvedTunConfig,
    fd: OwnedFd,
    shutdown_rx: oneshot::Receiver<()>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<()> {
    run_standalone_tun(config, Some(fd), shutdown_rx, resolver, resources).await
}

async fn run_standalone_tun(
    config: ResolvedTunConfig,
    fd: Option<OwnedFd>,
    shutdown_rx: oneshot::Receiver<()>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<()> {
    let clock = Arc::new(RuntimeClock::default());
    let transport = ClientTransportFactory::new(
        resources,
        WorkerCount::STANDALONE,
        &clock,
        &EgressSockets::Standalone,
    );
    run_tun_from_config_for_workers(config, shutdown_rx, fd, resolver, &transport).await
}

/// Run a TUN with a resolver and an outbound socket protector.
///
/// The supplied resolver is responsible for its DNS I/O, including any DNS
/// socket protection. The core protects its own outbound sockets for the
/// lifetime of this future and revokes that scope on shutdown, failure, or
/// cancellation. The legacy close flag is ignored for numeric descriptors.
#[cfg(any(target_os = "android", target_os = "ios", feature = "ffi"))]
pub async fn run_tun_from_config_protected(
    config: ResolvedTunConfig,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
    _close_fd_on_drop: bool,
    resolver: Arc<dyn Resolver>,
    protector: Arc<dyn super::SocketProtector>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<()> {
    run_protected_tun(config, None, shutdown_rx, resolver, protector, resources).await
}

/// Run a protected TUN with a transferred descriptor.
#[cfg(any(target_os = "android", target_os = "ios", feature = "ffi"))]
pub async fn run_tun_from_config_protected_with_owned_fd(
    config: ResolvedTunConfig,
    fd: OwnedFd,
    shutdown_rx: oneshot::Receiver<()>,
    resolver: Arc<dyn Resolver>,
    protector: Arc<dyn super::SocketProtector>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<()> {
    run_protected_tun(
        config,
        Some(fd),
        shutdown_rx,
        resolver,
        protector,
        resources,
    )
    .await
}

#[cfg(any(target_os = "android", target_os = "ios", feature = "ffi"))]
async fn run_protected_tun(
    config: ResolvedTunConfig,
    fd: Option<OwnedFd>,
    shutdown_rx: oneshot::Receiver<()>,
    resolver: Arc<dyn Resolver>,
    protector: Arc<dyn super::SocketProtector>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<()> {
    struct Revoke<'a>(&'a EgressSockets);
    impl Drop for Revoke<'_> {
        fn drop(&mut self) {
            self.0.revoke();
        }
    }
    let egress = EgressSockets::required(protector);
    let _revoke = Revoke(&egress);
    let clock = Arc::new(RuntimeClock::default());
    let transport =
        ClientTransportFactory::new(resources, WorkerCount::STANDALONE, &clock, &egress);
    run_tun_from_config_for_workers(config, shutdown_rx, fd, resolver, &transport).await
}

pub(crate) async fn run_tun_from_config_for_workers(
    config: ResolvedTunConfig,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
    owned_fd: Option<OwnedFd>,
    resolver: Arc<dyn Resolver>,
    transport: &ClientTransportFactory<'_>,
) -> std::io::Result<()> {
    run_tun_from_config_inner(
        config,
        shutdown_rx,
        TunStartup::direct(&mut None, owned_fd),
        TunClientFactory::new(resolver, transport),
    )
    .await
}

struct TunStartup<'a> {
    ready: &'a mut Option<oneshot::Sender<std::io::Result<()>>>,
    retained: Option<RetainedIngress>,
    owned_fd: Option<OwnedFd>,
}

impl<'a> TunStartup<'a> {
    fn direct(
        ready: &'a mut Option<oneshot::Sender<std::io::Result<()>>>,
        owned_fd: Option<OwnedFd>,
    ) -> Self {
        Self {
            ready,
            retained: None,
            owned_fd,
        }
    }
}

async fn run_tun_from_config_inner(
    config: ResolvedTunConfig,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
    startup: TunStartup<'_>,
    clients: TunClientFactory<'_>,
) -> std::io::Result<()> {
    if config.auto_route && startup.retained.is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "managed TUN requires the process network session",
        ));
    }
    if config.stack == crate::config::tun::TunStack::RawIp {
        let handle = config
            .packet_port
            .clone()
            .ok_or_else(|| std::io::Error::other("raw IP packet port is not prepared"))?;
        let settings = unix_tun_settings(config.clone(), startup.owned_fd.is_some());
        let device = open_unix_packet_io(&settings, startup.retained, startup.owned_fd, false)?;
        #[cfg(target_os = "linux")]
        device.verify_packet_bridge(&config)?;
        return crate::packet_router::tun::run(
            device,
            handle,
            crate::ip_stack::wake::Wake::new()?,
            shutdown_rx,
            startup.ready,
        )
        .await;
    }
    let client_proxy_selector = clients.build(&config)?;
    if config.stack == crate::config::tun::TunStack::Hybrid {
        let settings = unix_tun_settings(config.clone(), startup.owned_fd.is_some());
        let admission = startup
            .retained
            .as_ref()
            .and_then(|ingress| ingress.tcp_admission.clone());
        let device = open_unix_packet_io(&settings, startup.retained, startup.owned_fd, false)?;
        return Box::pin(super::hybrid::run(
            config,
            device,
            crate::ip_stack::wake::Wake::new()?,
            shutdown_rx,
            startup.ready,
            super::hybrid::FlowClients {
                selector: client_proxy_selector,
                resolver: clients.resolver.clone(),
                resources: clients.resources(),
                admission,
            },
        ))
        .await;
    }
    let tun_server_config = unix_tun_settings(config, startup.owned_fd.is_some());
    let resources = clients.resources();
    run_tun_server_inner(
        tun_server_config,
        client_proxy_selector,
        clients.resolver,
        shutdown_rx,
        startup,
        resources,
    )
    .await
}

fn unix_tun_settings(config: ResolvedTunConfig, attached: bool) -> TunServerConfig {
    let config = config.settings;
    let mut tun_server_config = TunServerConfig::new()
        .mtu(config.mtu)
        .tcp_enabled(config.tcp_enabled)
        .udp_enabled(config.udp_enabled)
        .icmp_enabled(config.icmp_enabled);
    tun_server_config.resource_limits = config.resource_limits;
    tun_server_config.segmentation_offload = config.segmentation_offload;

    if let Some(ref name) = config.device_name {
        tun_server_config = tun_server_config.tun_name(name.clone());
        println!("Starting TUN server on device {}", name);
    }
    if (attached || config.device_fd.is_some()) && cfg!(any(target_os = "ios", target_os = "macos"))
    {
        tun_server_config = tun_server_config.packet_information(true);
    }
    if let Some(fd) = config.device_fd {
        tun_server_config = tun_server_config.raw_fd(fd);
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

    tun_server_config
}
