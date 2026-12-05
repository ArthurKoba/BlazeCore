use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use futures::TryStreamExt;
use rtnetlink::Handle;
use rtnetlink::packet_route::{
    address::{AddressAttribute, AddressFlags, AddressHeaderFlags},
    link::LinkFlags,
};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};

use crate::client_proxy_selector::ClientProxySelector;
#[cfg(test)]
use crate::clock::RuntimeClock;
use crate::config::ResolvedTunConfig;
use crate::resolver::Resolver;
use crate::tun::{TunClientFactory, TunTask};
#[cfg(test)]
use crate::{tcp::chain_builder::ClientTransportFactory, thread_util::WorkerCount};

use super::spec::Spec;

pub(crate) struct Ingress {
    egress: crate::socket_util::EgressSockets,
    device: Arc<crate::tun::RetainedDevice>,
    listeners: Vec<Arc<TcpListener>>,
}

impl Ingress {
    pub(super) async fn new(
        spec: &Spec,
        device: crate::tun::RetainedDevice,
        handle: &Handle,
        egress: &crate::socket_util::EgressSockets,
    ) -> io::Result<Self> {
        let mut listeners = Vec::new();
        if spec.redirect {
            let available = loopback_available(handle).await?;
            for ipv6 in super::routes::families(spec) {
                let address = SocketAddr::new(
                    if ipv6 {
                        IpAddr::V6(Ipv6Addr::LOCALHOST)
                    } else {
                        IpAddr::V4(Ipv4Addr::LOCALHOST)
                    },
                    0,
                );
                let listener = if !available[usize::from(ipv6)] {
                    Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "loopback address is not usable on an active loopback interface",
                    ))
                } else {
                    egress.tcp_listener(address, 1024, None)
                };
                match listener {
                    Ok(listener) => listeners.push(Arc::new(listener)),
                    Err(error) if error.kind() == io::ErrorKind::AddrNotAvailable => {
                        log::warn!(
                            "Managed TCP REDIRECT on {address} unavailable: {error}; IPv{} TCP remains captured through the TUN engine",
                            if ipv6 { 6 } else { 4 },
                        );
                    }
                    Err(error) => {
                        return Err(io::Error::new(
                            error.kind(),
                            format!(
                                "failed to bind managed TCP REDIRECT listener on {address}: {error}"
                            ),
                        ));
                    }
                }
            }
        }
        Ok(Self {
            egress: egress.clone(),
            device: Arc::new(device),
            listeners,
        })
    }

    pub(super) fn ports(&self) -> io::Result<[Option<u16>; 2]> {
        let mut ports = [None, None];
        for listener in &self.listeners {
            let address = listener.local_addr()?;
            ports[usize::from(address.is_ipv6())] = Some(address.port());
        }
        Ok(ports)
    }

    pub(super) async fn check_redirects(&self, handle: &Handle) -> io::Result<()> {
        if self.listeners.is_empty() {
            return Ok(());
        }
        let available = loopback_available(handle).await?;
        for (family, port) in self.ports()?.into_iter().enumerate() {
            if port.is_some() && !available[family] {
                return Err(io::Error::other(format!(
                    "IPv{} loopback is unavailable while TCP REDIRECT is configured; restart managed capture to use the TUN engine",
                    if family == 0 { 4 } else { 6 },
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn tcp_admission(config: &ResolvedTunConfig) -> Option<Arc<Semaphore>> {
        config
            .resource_limits
            .tcp_connection_limit()
            .map(|limit| Arc::new(Semaphore::new(limit.min(Semaphore::MAX_PERMITS))))
    }

    #[cfg(test)]
    pub(crate) async fn start(
        &self,
        config: &ResolvedTunConfig,
        resolver: Arc<dyn Resolver>,
        admission: Option<Arc<Semaphore>>,
        tasks: &mut Vec<TunTask>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> io::Result<()> {
        self.start_for_workers(
            config,
            admission,
            tasks,
            TunClientFactory::new(
                resolver,
                &ClientTransportFactory::new(
                    resources,
                    WorkerCount::STANDALONE,
                    &Arc::new(RuntimeClock::default()),
                    &self.egress,
                ),
            ),
        )
        .await
    }

    pub(crate) async fn start_for_workers(
        &self,
        config: &ResolvedTunConfig,
        admission: Option<Arc<Semaphore>>,
        tasks: &mut Vec<TunTask>,
        clients: TunClientFactory<'_>,
    ) -> io::Result<()> {
        let task = crate::tun::start_tun_server_retained(
            config.clone(),
            self.device.clone(),
            admission.clone(),
            clients.clone(),
        )
        .await?;
        // Registers the TUN task for caller cleanup before fallible REDIRECT setup.
        tasks.push(task);
        tasks.extend(
            self.start_redirects_with(config, admission, clients)?
                .into_iter()
                .map(TunTask::abort_on_stop),
        );
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn start_redirects(
        &self,
        config: &ResolvedTunConfig,
        resolver: Arc<dyn Resolver>,
        admission: Option<Arc<Semaphore>>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> io::Result<Vec<JoinHandle<io::Result<()>>>> {
        self.start_redirects_with(
            config,
            admission,
            TunClientFactory::new(
                resolver,
                &ClientTransportFactory::new(
                    resources,
                    WorkerCount::STANDALONE,
                    &Arc::new(RuntimeClock::default()),
                    &self.egress,
                ),
            ),
        )
    }

    fn start_redirects_with(
        &self,
        config: &ResolvedTunConfig,
        admission: Option<Arc<Semaphore>>,
        clients: TunClientFactory<'_>,
    ) -> io::Result<Vec<JoinHandle<io::Result<()>>>> {
        if self.listeners.is_empty() {
            return Ok(Vec::new());
        }
        let selector = clients.build(config)?;
        Ok(self
            .listeners
            .iter()
            .map(|listener| {
                tokio::spawn(serve(
                    listener.clone(),
                    selector.clone(),
                    clients.resolver.clone(),
                    admission.clone(),
                    clients.resources().clone(),
                    self.egress.clone(),
                ))
            })
            .collect())
    }
}

async fn loopback_available(handle: &Handle) -> io::Result<[bool; 2]> {
    // Nonlocal binding can succeed without an address or a local delivery route.
    let Some(link) = super::routes::link(handle, "lo").await? else {
        return Ok([false; 2]);
    };
    if !link
        .header
        .flags
        .contains(LinkFlags::Up | LinkFlags::Loopback)
    {
        return Ok([false; 2]);
    }
    let addresses = super::routes::request(
        handle
            .address()
            .get()
            .set_link_index_filter(link.header.index)
            .execute()
            .try_collect::<Vec<_>>(),
    )
    .await?;
    let mut available = [false; 2];
    for address in addresses {
        if address
            .header
            .flags
            .intersects(AddressHeaderFlags::Tentative | AddressHeaderFlags::Dadfailed)
        {
            continue;
        }
        if address.attributes.iter().any(|attribute| match attribute {
            AddressAttribute::Flags(flags) => {
                flags.intersects(AddressFlags::Tentative | AddressFlags::Dadfailed)
            }
            _ => false,
        }) {
            continue;
        }
        for attribute in address.attributes {
            if let AddressAttribute::Address(ip) | AddressAttribute::Local(ip) = attribute {
                match ip {
                    IpAddr::V4(Ipv4Addr::LOCALHOST) => available[0] = true,
                    IpAddr::V6(Ipv6Addr::LOCALHOST) => available[1] = true,
                    _ => {}
                }
            }
        }
    }
    Ok(available)
}

async fn serve(
    listener: Arc<TcpListener>,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    admission: Option<Arc<Semaphore>>,
    resources: Arc<crate::resources::ResourceScope>,
    egress: crate::socket_util::EgressSockets,
) -> io::Result<()> {
    let mut connections = JoinSet::new();
    loop {
        let (stream, source) = tokio::select! {
            _result = accept(&listener) => _result,
            _ = connections.join_next(), if !connections.is_empty() => continue,
        };
        let permit = match &admission {
            Some(admission) => match admission.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => continue,
            },
            None => None,
        };
        let target = match original_destination(&stream, &egress) {
            Ok(target) => target,
            Err(error) => {
                log::debug!("Rejected redirect connection: {error}");
                continue;
            }
        };
        let selector = selector.clone();
        let resolver = resolver.clone();
        let resources = resources.clone();
        connections.spawn(async move {
            let _permit = permit;
            let _ = crate::routing::packet_tcp::handle_tcp_connection(
                stream,
                crate::address::NetLocation::from_ip_addr(target.ip(), target.port()),
                selector,
                resolver,
                Some(source),
                &resources,
            )
            .await;
        });
    }
}

async fn accept(listener: &TcpListener) -> (tokio::net::TcpStream, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok(connection) => return connection,
            Err(error) => {
                log::warn!("Redirect accept failed: {error}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

fn original_destination(
    stream: &tokio::net::TcpStream,
    egress: &crate::socket_util::EgressSockets,
) -> io::Result<SocketAddr> {
    let socket = socket2::SockRef::from(stream);
    let local = stream.local_addr()?;
    let original = if local.is_ipv6() {
        socket.original_dst_v6()?
    } else {
        socket.original_dst_v4()?
    };
    let target = original
        .as_socket()
        .ok_or_else(|| io::Error::other("invalid redirect address family"))?;
    if target == local
        || target.ip().is_loopback()
        || target.ip().is_unspecified()
        || target.ip().is_multicast()
        || target.port() == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "connection was not redirected from an eligible destination",
        ));
    }
    egress.apply_mark(socket, None)?;
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn redirect_accept_recovers_after_descriptor_exhaustion() -> io::Result<()> {
        const CHILD: &str = "BLAZECORE_REDIRECT_EXHAUSTION";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", "desktop::linux::ingress::tests::redirect_accept_recovers_after_descriptor_exhaustion", "--nocapture"])
                .env(CHILD, "1").output()?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("test result: ok. 1 passed;"),
                "redirect exhaustion test failed: {}\n{stdout}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            return Ok(());
        }
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let client = tokio::net::TcpStream::connect(listener.local_addr()?).await?;
        let limit = libc::rlimit {
            rlim_cur: 128,
            rlim_max: 128,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
        let mut files = Vec::new();
        loop {
            match std::fs::File::open("/dev/null") {
                Ok(file) => files.push(file),
                Err(error) => {
                    assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
                    break;
                }
            }
        }
        let accept = accept(&listener);
        tokio::pin!(accept);
        assert!(futures::poll!(&mut accept).is_pending());
        drop(files);
        let (_, peer) = tokio::time::timeout(std::time::Duration::from_secs(2), accept).await?;
        assert_eq!(peer, client.local_addr()?);
        Ok(())
    }
}
