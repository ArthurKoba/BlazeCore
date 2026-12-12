#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub(crate) use windows::{run_native_guard_service, run_tun_service};

#[cfg(target_os = "linux")]
pub(crate) const MANAGED_STATE_DIRECTORY: &str = "/run/blazecore";

use std::io;
#[cfg(any(windows, all(target_os = "linux", feature = "flow-stack")))]
use std::sync::Arc;

#[cfg(any(windows, all(target_os = "linux", feature = "flow-stack")))]
use crate::{
    config::ResolvedTunConfig, resolver::Resolver, tcp::chain_builder::ClientTransportFactory,
    tun::TunTask,
};

#[cfg(all(test, any(windows, all(target_os = "linux", feature = "flow-stack"))))]
type TestCapture = dyn Fn(ResolvedTunConfig, &mut Vec<TunTask>) -> io::Result<()> + Send + Sync;

#[cfg(any(windows, all(target_os = "linux", feature = "flow-stack")))]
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
#[cfg(any(windows, all(target_os = "linux", feature = "flow-stack")))]
#[cfg_attr(test, derive(Clone))]
pub(crate) struct CaptureAttachment(Capture);

#[cfg(any(windows, all(target_os = "linux", feature = "flow-stack")))]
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

#[cfg(any(windows, all(target_os = "linux", feature = "flow-stack")))]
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
    session: Option<LinuxSession>,
    #[cfg(windows)]
    session: Option<WindowsSession>,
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

#[cfg(target_os = "linux")]
enum LinuxSession {
    #[cfg(feature = "flow-stack")]
    Managed(Box<linux::Session>),
    Wireguard(Box<linux::wireguard::Session>),
}

#[cfg(windows)]
enum WindowsSession {
    Managed(Box<windows::Session>),
    Wireguard(Box<windows::wireguard_nt::Session>),
}

impl NetworkSession {
    pub(crate) async fn prepare(
        configs: &[crate::config::Config],
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
    ) -> io::Result<Self> {
        #[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
        for config in configs {
            if let crate::config::Config::TunServer(tun) = config {
                tun.stack.validate_compiled_support()?;
            }
        }
        let native_requested = configs.iter().any(|config| {
            matches!(config, crate::config::Config::GlobalSettings(settings) if settings.linux_wireguard.is_some())
        });
        let windows_native_requested = configs.iter().any(|config| {
            matches!(config, crate::config::Config::GlobalSettings(settings) if settings.windows_wireguard.is_some())
        });
        if native_requested && !cfg!(target_os = "linux") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "global_settings.linux_wireguard requires the standalone Linux process",
            ));
        }
        if windows_native_requested && !cfg!(windows) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "global_settings.windows_wireguard requires the standalone Windows process",
            ));
        }
        #[cfg(all(target_os = "linux", feature = "flow-stack"))]
        {
            if let Some(spec) = linux::Spec::from_configs(configs)? {
                if native_requested {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Linux WireGuard cannot coexist with managed TUN capture",
                    ));
                }
                return Ok(Self {
                    session: Some(LinuxSession::Managed(Box::new(
                        linux::Session::prepare_scoped(spec, factory).await?,
                    ))),
                    ..Self::default()
                });
            }
        }
        #[cfg(windows)]
        if !windows_native_requested
            && let Some(session) = windows::Session::prepare(configs, factory).await?
        {
            return Ok(Self {
                session: Some(WindowsSession::Managed(Box::new(session))),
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

    #[cfg(target_os = "linux")]
    pub(crate) async fn prepare_native_wireguard(
        &mut self,
        plan: Option<crate::config::linux_wireguard::LinuxWireguardPlan>,
    ) -> io::Result<()> {
        let Some(plan) = plan else {
            return Ok(());
        };
        if self.session.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "native Linux WireGuard requires an independent network session",
            ));
        }
        let events = self._standalone_events.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "native Linux WireGuard requires route observation",
            )
        })?;
        self.session = Some(LinuxSession::Wireguard(Box::new(
            linux::wireguard::Session::prepare(plan, events).await?,
        )));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn validate_native_wireguard(
        &self,
        plan: Option<&crate::config::linux_wireguard::LinuxWireguardPlan>,
    ) -> io::Result<()> {
        match (&self.session, plan) {
            (Some(LinuxSession::Wireguard(session)), Some(plan)) if session.same_settings(plan) => {
                Ok(())
            }
            #[cfg(feature = "flow-stack")]
            (Some(LinuxSession::Managed(_)), None) => Ok(()),
            (None, None) => Ok(()),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Linux WireGuard preset changes require a restart",
            )),
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    pub(crate) async fn check_native_readiness(
        &self,
        revision: &crate::resources::NetworkRevision,
    ) -> io::Result<crate::resources::NetworkCheckpoint> {
        // WireGuardNT activation can publish several asynchronous interface
        // changes after UP. Recheck the live scope against the newer observation.
        let attempts = if cfg!(windows) { 3 } else { 1 };
        for _ in 0..attempts {
            let before = revision.checkpoint();
            if !before.cacheable() {
                return Err(io::Error::other(
                    "native WireGuard network observation is unavailable",
                ));
            }
            self.verify_active_wireguard().await?;
            if let Ok(verified) = revision.if_current(before, || before) {
                return Ok(verified);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "native WireGuard scope changed during readiness check",
        ))
    }

    #[cfg(target_os = "linux")]
    async fn verify_active_wireguard(&self) -> io::Result<()> {
        let Some(LinuxSession::Wireguard(session)) = &self.session else {
            return Err(io::Error::other(
                "Linux WireGuard readiness requires an active lease",
            ));
        };
        tokio::time::timeout(std::time::Duration::from_secs(3), session.verify_active())
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Linux WireGuard readiness check timed out",
                )
            })?
    }

    #[cfg(windows)]
    async fn verify_active_wireguard(&self) -> io::Result<()> {
        let Some(WindowsSession::Wireguard(session)) = &self.session else {
            return Err(io::Error::other(
                "WireGuardNT readiness requires an active lease",
            ));
        };
        session.verify_active().await
    }

    #[cfg(windows)]
    pub(crate) async fn prepare_native_wireguard(
        &mut self,
        plan: Option<crate::config::windows_wireguard::WindowsWireguardPlan>,
    ) -> io::Result<()> {
        let Some(plan) = plan else {
            return Ok(());
        };
        if self.session.is_some() || self._standalone_events.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "native WireGuardNT requires an independent network session and route observation",
            ));
        }
        self.session = Some(WindowsSession::Wireguard(Box::new(
            windows::wireguard_nt::Session::prepare(plan).await?,
        )));
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn validate_native_wireguard(
        &self,
        plan: Option<&crate::config::windows_wireguard::WindowsWireguardPlan>,
    ) -> io::Result<()> {
        match (&self.session, plan) {
            (Some(WindowsSession::Wireguard(session)), Some(plan))
                if session.same_settings(plan) =>
            {
                Ok(())
            }
            (None | Some(WindowsSession::Managed(_)), None) => Ok(()),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Windows WireGuardNT preset changes require a restart",
            )),
        }
    }

    pub(crate) fn egress(&self) -> crate::socket_util::EgressSockets {
        #[cfg(all(target_os = "linux", feature = "flow-stack"))]
        if let Some(LinuxSession::Managed(session)) = &self.session {
            return session.egress().clone();
        }
        #[cfg(windows)]
        if let Some(WindowsSession::Managed(session)) = &self.session {
            return session.egress();
        }
        crate::socket_util::EgressSockets::Standalone
    }

    pub(crate) fn validate(&self, configs: &[crate::config::ResolvedConfig]) -> io::Result<()> {
        #[cfg(all(target_os = "linux", feature = "flow-stack"))]
        let result = match &self.session {
            Some(LinuxSession::Managed(session)) => session.validate(configs),
            _ => validate_topology(None, linux::Spec::from_resolved_configs(configs)?.as_ref()),
        };
        #[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
        let result = validate_config(configs);
        #[cfg(windows)]
        let result = windows::Session::validate(
            match &self.session {
                Some(WindowsSession::Managed(session)) => Some(session),
                _ => None,
            },
            configs,
        );
        #[cfg(not(any(target_os = "linux", windows)))]
        let result = {
            let _ = configs;
            Ok(())
        };
        result
    }

    #[cfg(any(windows, all(target_os = "linux", feature = "flow-stack")))]
    pub(crate) fn capture_attachment(&self) -> Option<CaptureAttachment> {
        #[cfg(target_os = "linux")]
        let capture = match &self.session {
            Some(LinuxSession::Managed(session)) => session.ingress().map(Capture::Linux),
            _ => None,
        };
        #[cfg(windows)]
        let capture = match &self.session {
            Some(WindowsSession::Managed(session)) => session.device().map(Capture::Windows),
            _ => None,
        };
        capture.map(CaptureAttachment)
    }

    pub(crate) async fn prepare_network(&mut self) -> io::Result<()> {
        #[cfg(all(target_os = "linux", feature = "flow-stack"))]
        if let Some(LinuxSession::Managed(session)) = &mut self.session {
            session.prepare_network().await?;
        }
        #[cfg(windows)]
        if let Some(WindowsSession::Managed(session)) = &mut self.session {
            session.prepare_network().await?;
        }
        Ok(())
    }

    pub(crate) async fn activate(&mut self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        match &mut self.session {
            #[cfg(feature = "flow-stack")]
            Some(LinuxSession::Managed(session)) => session.activate().await?,
            Some(LinuxSession::Wireguard(session)) => session.activate().await?,
            None => {}
        }
        #[cfg(windows)]
        match &mut self.session {
            Some(WindowsSession::Managed(session)) => session.activate().await?,
            Some(WindowsSession::Wireguard(session)) => session.activate().await?,
            None => {}
        }
        Ok(())
    }

    pub(crate) fn reconnect_events(&self) -> Option<tokio::sync::watch::Receiver<(bool, u64)>> {
        #[cfg(all(target_os = "linux", feature = "flow-stack"))]
        if let Some(LinuxSession::Managed(session)) = &self.session {
            return Some(session.reconnect_events());
        }
        None
    }

    #[cfg(any(target_os = "linux", windows))]
    pub(crate) async fn check_reconnect_epoch(&mut self, epoch: u64) -> io::Result<()> {
        self.reconcile().await?;
        if self
            .reconnect_events()
            .is_some_and(|events| *events.borrow() == (true, epoch))
        {
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "managed TUN underlay changed during recovery",
        ))
    }

    pub(crate) async fn changed(&mut self) {
        #[cfg(test)]
        if let Some((changes, _)) = &mut self.test_events {
            changes.recv().await.unwrap();
            return;
        }
        #[cfg(target_os = "linux")]
        match (&mut self.session, &mut self._standalone_events) {
            #[cfg(feature = "flow-stack")]
            (Some(LinuxSession::Managed(session)), _) => return session.changed().await,
            (Some(LinuxSession::Wireguard(session)), Some(events)) => {
                return session.changed(events).await;
            }
            _ => {}
        }
        #[cfg(windows)]
        match (&mut self.session, &self._standalone_events) {
            (Some(WindowsSession::Managed(session)), _) => return session.changed().await,
            (Some(WindowsSession::Wireguard(session)), Some(events)) => {
                return session.changed(events).await;
            }
            _ => {}
        }
        std::future::pending().await
    }

    pub(crate) async fn reconcile(&mut self) -> io::Result<()> {
        #[cfg(test)]
        if let Some((_, reconciled)) = &self.test_events {
            reconciled.send(()).await.unwrap();
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        match &mut self.session {
            #[cfg(feature = "flow-stack")]
            Some(LinuxSession::Managed(session)) => session.reconcile().await?,
            Some(LinuxSession::Wireguard(session)) => session.reconcile().await?,
            None => {}
        }
        #[cfg(windows)]
        match &mut self.session {
            Some(WindowsSession::Managed(session)) => session.reconcile().await?,
            Some(WindowsSession::Wireguard(session)) => session.reconcile().await?,
            None => {}
        }
        Ok(())
    }

    #[cfg(all(unix, test))]
    pub(crate) fn with_test_events(
        changes: tokio::sync::mpsc::Receiver<()>,
        reconciled: tokio::sync::mpsc::Sender<()>,
    ) -> Self {
        Self {
            #[cfg(any(target_os = "linux", windows))]
            session: None,
            #[cfg(any(target_os = "linux", windows))]
            _standalone_events: None,
            test_events: Some((changes, reconciled)),
        }
    }

    pub(crate) async fn deactivate(&mut self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        match &mut self.session {
            #[cfg(feature = "flow-stack")]
            Some(LinuxSession::Managed(session)) => session.deactivate().await?,
            Some(LinuxSession::Wireguard(session)) => session.deactivate().await?,
            None => {}
        }
        #[cfg(windows)]
        match &mut self.session {
            Some(WindowsSession::Managed(session)) => session.deactivate().await?,
            Some(WindowsSession::Wireguard(session)) => session.deactivate().await?,
            None => {}
        }
        Ok(())
    }

    pub(crate) async fn close(&mut self) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        match &mut self.session {
            #[cfg(feature = "flow-stack")]
            Some(LinuxSession::Managed(session)) => session.close().await?,
            Some(LinuxSession::Wireguard(session)) => session.deactivate().await?,
            None => {}
        }
        #[cfg(windows)]
        match &mut self.session {
            Some(WindowsSession::Managed(session)) => session.close().await?,
            Some(WindowsSession::Wireguard(session)) => session.close().await?,
            None => {}
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub(crate) use linux::cleanup;

#[cfg(all(windows, any(feature = "wireguard", feature = "amneziawg")))]
pub(crate) use windows::wireguard_nt::bridge_transport_route;

pub(crate) fn validate_config(configs: &[crate::config::ResolvedConfig]) -> io::Result<()> {
    #[cfg(all(target_os = "linux", feature = "flow-stack"))]
    {
        linux::Spec::from_resolved_configs(configs)?;
    }
    #[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
    for config in configs {
        if let crate::config::ResolvedConfig::TunServer(tun) = config {
            tun.stack.validate_compiled_support()?;
        }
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
