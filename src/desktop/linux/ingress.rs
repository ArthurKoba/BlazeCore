use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use futures::TryStreamExt;
use rtnetlink::Handle;
use rtnetlink::packet_route::{
    address::{AddressAttribute, AddressFlags, AddressHeaderFlags},
    link::LinkFlags,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinSet;

#[cfg(test)]
use crate::clock::RuntimeClock;
use crate::config::ResolvedTunConfig;
#[cfg(test)]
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
        tasks.extend(self.start_redirects_with(config, admission, clients)?);
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn start_redirects(
        &self,
        config: &ResolvedTunConfig,
        resolver: Arc<dyn Resolver>,
        admission: Option<Arc<Semaphore>>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> io::Result<Vec<TunTask>> {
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
    ) -> io::Result<Vec<TunTask>> {
        if self.listeners.is_empty() {
            return Ok(Vec::new());
        }
        let selector = clients.build(config)?;
        Ok(self
            .listeners
            .iter()
            .map(|listener| {
                let selector = selector.clone();
                let resolver = clients.resolver.clone();
                let resources = clients.resources().clone();
                let egress = self.egress.clone();
                start_redirect(
                    listener.clone(),
                    admission.clone(),
                    move |stream, source| {
                        let target = match original_destination(&stream, &egress) {
                            Ok(target) => target,
                            Err(error) => {
                                log::debug!("Rejected redirect connection: {error}");
                                return None;
                            }
                        };
                        let selector = selector.clone();
                        let resolver = resolver.clone();
                        let resources = resources.clone();
                        Some(async move {
                            let _ = crate::routing::packet_tcp::handle_tcp_connection(
                                stream,
                                crate::address::NetLocation::from_ip_addr(
                                    target.ip(),
                                    target.port(),
                                ),
                                selector,
                                resolver,
                                Some(source),
                                &resources,
                            )
                            .await;
                        })
                    },
                )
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

fn start_redirect<F>(
    listener: Arc<TcpListener>,
    admission: Option<Arc<Semaphore>>,
    mut handle: impl FnMut(TcpStream, SocketAddr) -> Option<F> + Send + 'static,
) -> TunTask
where
    F: Future<Output = ()> + Send + 'static,
{
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            let (stream, source) = tokio::select! {
                biased;
                _ = &mut shutdown_rx => break,
                _ = connections.join_next(), if !connections.is_empty() => continue,
                _result = accept(&listener) => _result,
            };
            let permit = admission
                .as_ref()
                .map(|limit| limit.clone().try_acquire_owned())
                .transpose();
            let Ok(permit) = permit else { continue };
            let Some(connection) = handle(stream, source) else {
                continue;
            };
            connections.spawn(async move {
                let _permit = permit;
                connection.await;
            });
        }
        connections.shutdown().await;
        Ok(())
    });
    TunTask::cooperative(shutdown_tx, task)
}

async fn accept(listener: &TcpListener) -> (TcpStream, SocketAddr) {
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
    stream: &TcpStream,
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
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn redirect_stop_waits_for_active_connection_resources() -> io::Result<()> {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await?);
        let address = listener.local_addr()?;
        let admission = Arc::new(Semaphore::new(1));
        let generation = Arc::new(());
        let retired_generation = Arc::downgrade(&generation);
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let mut connection_signals = Some((entered_tx, release_rx));
        let deadline = Duration::from_secs(5);
        let mut task = start_redirect(listener, Some(admission.clone()), move |stream, _| {
            let (entered, release) = connection_signals.take().unwrap();
            let generation = generation.clone();
            Some(async move {
                let _connection_resources = (stream, generation);
                entered.send(()).unwrap();
                // Keep this poll in progress so abort alone cannot release its resources.
                release.recv_timeout(deadline).unwrap();
                std::future::pending::<()>().await;
            })
        });
        let mut client = TcpStream::connect(address).await?;
        tokio::time::timeout(deadline, entered_rx).await?.unwrap();
        assert_eq!(admission.available_permits(), 0);

        task.request_stop();
        let stopped = task.wait();
        tokio::pin!(stopped);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut stopped)
                .await
                .is_err(),
            "redirect listener stopped while its connection was still running"
        );
        release_tx.send(()).unwrap();
        tokio::time::timeout(deadline, stopped).await???;

        assert_eq!(admission.available_permits(), 1);
        assert!(retired_generation.upgrade().is_none());
        assert_eq!(
            tokio::time::timeout(deadline, client.read(&mut [0])).await??,
            0
        );
        Ok(())
    }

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
