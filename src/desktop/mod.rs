#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub(crate) use windows::run_tun_service;

#[cfg(target_os = "linux")]
pub(crate) const MANAGED_STATE_DIRECTORY: &str = "/run/blazecore";

use std::io;
#[cfg(any(target_os = "linux", windows))]
use std::sync::Arc;

#[cfg(any(target_os = "linux", windows))]
use crate::{
    config::ResolvedTunConfig, resolver::Resolver, tcp::chain_builder::ClientTransportFactory,
    tun::TunTask,
};

#[cfg(all(test, any(target_os = "linux", windows)))]
type TestCapture = dyn Fn(ResolvedTunConfig, &mut Vec<TunTask>) -> io::Result<()> + Send + Sync;

#[cfg(any(target_os = "linux", windows))]
#[cfg_attr(test, derive(Clone))]
enum Capture {
    #[cfg(target_os = "linux")]
    Linux(Arc<linux::Ingress>),
    #[cfg(windows)]
    Windows(windows::WindowsTunDevice),
    #[cfg(test)]
    Test(Arc<TestCapture>),
}

/// Retained desktop capture attached to one process generation.
#[cfg(any(target_os = "linux", windows))]
#[cfg_attr(test, derive(Clone))]
pub(crate) struct CaptureAttachment(Capture);

#[cfg(any(target_os = "linux", windows))]
impl CaptureAttachment {
    pub(crate) async fn start_tun(
        &self,
        config: ResolvedTunConfig,
        resolver: Arc<dyn Resolver>,
        transport: &ClientTransportFactory<'_>,
        tasks: &mut Vec<TunTask>,
    ) -> io::Result<()> {
        match &self.0 {
            #[cfg(target_os = "linux")]
            Capture::Linux(ingress) => {
                let admission = linux::Ingress::tcp_admission(&config);
                ingress
                    .start_for_workers(
                        &config,
                        admission,
                        tasks,
                        crate::tun::TunClientFactory::new(resolver, transport),
                    )
                    .await
            }
            #[cfg(windows)]
            Capture::Windows(device) => {
                tasks.push(
                    device
                        .clone()
                        .start_for_workers(config, resolver, transport)
                        .await?,
                );
                Ok(())
            }
            #[cfg(test)]
            Capture::Test(start) => start(config, tasks),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        start: impl Fn(ResolvedTunConfig, &mut Vec<TunTask>) -> io::Result<()> + Send + Sync + 'static,
    ) -> Self {
        Self(Capture::Test(Arc::new(start)))
    }
}

#[cfg(any(target_os = "linux", windows))]
fn validate_topology<T: Eq>(current: Option<&T>, proposed: Option<&T>) -> io::Result<()> {
    use blazecore_domain::runtime::{ManagedTopologyChange, check_managed_topology};

    check_managed_topology(current, proposed).map_err(|change| {
        let message = match change {
            ManagedTopologyChange::Enable => "enabling managed TUN requires a restart",
            ManagedTopologyChange::Change => "managed TUN topology changes require a restart",
        };
        io::Error::new(io::ErrorKind::InvalidInput, message)
    })
}

#[derive(Default)]
pub(crate) struct NetworkSession {
    #[cfg(target_os = "linux")]
    session: Option<linux::Session>,
    #[cfg(windows)]
    session: Option<windows::Session>,
    #[cfg(target_os = "linux")]
    _standalone_events: Option<linux::NetworkEvents>,
    #[cfg(windows)]
    _standalone_events: Option<windows::NetworkEvents>,
    #[cfg(test)]
    test_events: Option<(
        tokio::sync::mpsc::Receiver<()>,
        tokio::sync::mpsc::Sender<()>,
    )>,
}

impl NetworkSession {
    pub(crate) async fn prepare(
        configs: &[crate::config::Config],
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
    ) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            if let Some(spec) = linux::Spec::from_configs(configs)? {
                return Ok(Self {
                    session: Some(linux::Session::prepare_scoped(spec, factory).await?),
                    ..Self::default()
                });
            }
        }
        #[cfg(windows)]
        if let Some(session) = windows::Session::prepare(configs, factory).await? {
            return Ok(Self {
                session: Some(session),
                ..Self::default()
            });
        }
        #[cfg(target_os = "linux")]
        let observation = linux::NetworkEvents::new(factory.resources().network_revision().clone());
        #[cfg(windows)]
        let observation =
            windows::NetworkEvents::new(factory.resources().network_revision().clone(), false);
        #[cfg(any(target_os = "linux", windows))]
        let session = Self {
            _standalone_events: match observation {
                Ok(events) => Some(events),
                Err(error) => {
                    log::warn!(
                        "Outbound network observation unavailable: {error}; automatic profiles will probe without reusing cached decisions"
                    );
                    None
                }
            },
            ..Self::default()
        };
        #[cfg(not(any(target_os = "linux", windows)))]
        let session = {
            let _ = (configs, factory);
            Self::default()
        };
        Ok(session)
    }

    pub(crate) fn egress(&self) -> crate::socket_util::EgressSockets {
        #[cfg(target_os = "linux")]
        if let Some(session) = &self.session {
            return session.egress().clone();
        }
        #[cfg(windows)]
        if let Some(session) = &self.session {
            return session.egress();
        }
        crate::socket_util::EgressSockets::Standalone
    }

    pub(crate) fn validate(&self, configs: &[crate::config::ResolvedConfig]) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        let result = match &self.session {
            Some(session) => session.validate(configs),
            None => validate_topology(None, linux::Spec::from_resolved_configs(configs)?.as_ref()),
        };
        #[cfg(windows)]
        let result = windows::Session::validate(self.session.as_ref(), configs);
        #[cfg(not(any(target_os = "linux", windows)))]
        let result = {
            let _ = configs;
            Ok(())
        };
        result
    }

    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn capture_attachment(&self) -> Option<CaptureAttachment> {
        #[cfg(target_os = "linux")]
        let capture = self
            .session
            .as_ref()
            .and_then(linux::Session::ingress)
            .map(Capture::Linux);
        #[cfg(windows)]
        let capture = self
            .session
            .as_ref()
            .and_then(windows::Session::device)
            .map(Capture::Windows);
        capture.map(CaptureAttachment)
    }

    pub(crate) async fn prepare_network(&mut self) -> io::Result<()> {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(session) = &mut self.session {
            session.prepare_network().await?;
        }
        Ok(())
    }

    pub(crate) async fn activate(&mut self) -> io::Result<()> {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(session) = &mut self.session {
            session.activate().await?;
        }
        Ok(())
    }

    pub(crate) async fn changed(&mut self) {
        #[cfg(test)]
        if let Some((changes, _)) = &mut self.test_events {
            changes.recv().await.unwrap();
            return;
        }
        #[cfg(any(target_os = "linux", windows))]
        if let Some(session) = &mut self.session {
            return session.changed().await;
        }
        std::future::pending().await
    }

    pub(crate) async fn reconcile(&mut self) -> io::Result<()> {
        #[cfg(test)]
        if let Some((_, reconciled)) = &self.test_events {
            reconciled.send(()).await.unwrap();
            return Ok(());
        }
        #[cfg(any(target_os = "linux", windows))]
        if let Some(session) = &mut self.session {
            session.reconcile().await?;
        }
        Ok(())
    }

    #[cfg(all(unix, test))]
    pub(crate) fn with_test_events(
        changes: tokio::sync::mpsc::Receiver<()>,
        reconciled: tokio::sync::mpsc::Sender<()>,
    ) -> Self {
        Self {
            test_events: Some((changes, reconciled)),
            ..Self::default()
        }
    }

    pub(crate) async fn deactivate(&mut self) -> io::Result<()> {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(session) = &mut self.session {
            session.deactivate().await?;
        }
        Ok(())
    }

    pub(crate) async fn close(&mut self) -> io::Result<()> {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(session) = &mut self.session {
            session.close().await?;
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub(crate) use linux::cleanup;

pub(crate) fn validate_config(configs: &[crate::config::ResolvedConfig]) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux::Spec::from_resolved_configs(configs)?;
    }
    #[cfg(windows)]
    windows::Session::validate_config(configs)?;
    #[cfg(not(any(target_os = "linux", windows)))]
    for config in configs {
        let crate::config::ResolvedConfig::TunServer(tun) = config else {
            continue;
        };
        if tun.has_managed_options() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "managed TUN is currently supported on Linux and Windows",
            ));
        }
    }
    Ok(())
}
