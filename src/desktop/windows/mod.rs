mod broker;
mod capture;
mod dns;
mod events;
mod routes;
mod spec;
mod token;
pub(super) mod wireguard_nt;

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    num::NonZeroU32,
    sync::Arc,
};

#[cfg(test)]
use crate::{clock::RuntimeClock, thread_util::WorkerCount};
use crate::{
    config::{Config, ResolvedConfig, ResolvedTunConfig},
    resolver::Resolver,
    socket_policy::WindowsSocketPolicy,
    socket_util::EgressSockets,
    tcp::chain_builder::ClientTransportFactory,
    tun::{WindowsPacketIo, start_windows_tun},
};

use self::{capture::Capture, spec::Spec};
pub(crate) use events::Events as NetworkEvents;

pub(crate) use broker::run as run_tun_service;
pub(crate) use wireguard_nt::run_native_guard_service;

#[derive(Clone)]
pub(crate) enum WindowsTunDevice {
    Local(WindowsPacketIo),
    Service(broker::Device),
}

impl WindowsTunDevice {
    #[cfg(test)]
    pub(crate) async fn start(
        self,
        config: ResolvedTunConfig,
        resolver: Arc<dyn Resolver>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> io::Result<crate::tun::TunTask> {
        self.start_for_workers(
            config,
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

    pub(crate) async fn start_for_workers(
        self,
        config: ResolvedTunConfig,
        resolver: Arc<dyn Resolver>,
        transport: &ClientTransportFactory<'_>,
    ) -> io::Result<crate::tun::TunTask> {
        match self {
            Self::Local(device) => start_windows_tun(config, resolver, device, transport).await,
            Self::Service(device) => start_windows_tun(config, resolver, device, transport).await,
        }
    }
}

enum NetworkCapture {
    Local(Capture),
    Service(broker::Client),
}

impl NetworkCapture {
    fn index(&self) -> NonZeroU32 {
        match self {
            Self::Local(capture) => capture.index(),
            Self::Service(client) => client.index(),
        }
    }

    fn device(&self) -> WindowsTunDevice {
        match self {
            Self::Local(capture) => WindowsTunDevice::Local(capture.device()),
            Self::Service(client) => WindowsTunDevice::Service(client.device()),
        }
    }

    async fn activate(&mut self, spec: &Spec) -> io::Result<()> {
        match self {
            Self::Local(capture) => capture.activate(&spec.routes, &spec.dns),
            Self::Service(client) => client.activate().await,
        }
    }

    async fn verify_routes(&self) -> io::Result<()> {
        match self {
            Self::Local(capture) => capture.verify_routes(),
            Self::Service(client) => client.verify().await,
        }
    }

    async fn deactivate(&mut self) -> io::Result<()> {
        match self {
            Self::Local(capture) => capture.deactivate(),
            Self::Service(client) => client.deactivate().await,
        }
    }
}

pub(super) struct Session {
    spec: Spec,
    events: NetworkEvents,
    capture: Option<NetworkCapture>,
    active: bool,
    policy: Arc<WindowsSocketPolicy>,
    _bootstrap: Arc<dyn Resolver>,
}

impl Session {
    pub(super) async fn prepare(
        configs: &[Config],
        factory: &ClientTransportFactory<'_>,
    ) -> io::Result<Option<Self>> {
        let Some(spec) = Spec::from_configs(configs)? else {
            return Ok(None);
        };
        let resources = factory.resources().clone();
        let clock = factory.clock().clone();
        let workers = factory.workers();
        tokio::task::spawn_blocking(move || Self::with_spec(spec, &resources, workers, &clock))
            .await?
            .map(Some)
    }

    fn with_spec(
        spec: Spec,
        resources: &Arc<crate::resources::ResourceScope>,
        workers: crate::thread_util::WorkerCount,
        clock: &Arc<crate::clock::RuntimeClock>,
    ) -> io::Result<Self> {
        let events = NetworkEvents::new(resources.network_revision().clone(), true)?;
        let defaults = routes::default_interfaces(None)?;
        let loopback = [
            routes::best_interface(Ipv4Addr::LOCALHOST.into()).ok(),
            routes::best_interface(Ipv6Addr::LOCALHOST.into()).ok(),
        ];
        for endpoint in &spec.bootstrap {
            if routes::best_interface(endpoint.ip())
                .ok()
                .is_some_and(|interface| {
                    Some(interface) == loopback[usize::from(endpoint.is_ipv6())]
                })
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "bootstrap DNS cannot use a Windows host-local address",
                ));
            }
        }
        let policy = Arc::new(WindowsSocketPolicy::new(
            defaults,
            loopback,
            spec.device.networks.clone(),
            spec.bootstrap.clone(),
        )?);
        let egress = EgressSockets::ManagedWindows(policy.clone());
        let factory = ClientTransportFactory::new(resources, workers, clock, &egress);
        let bootstrap = crate::dns::controlled_bootstrap_for(&spec.bootstrap, &factory)?;
        policy.set_bootstrap(&bootstrap)?;
        Ok(Self {
            spec,
            events,
            capture: None,
            active: false,
            policy,
            _bootstrap: bootstrap,
        })
    }

    pub(super) fn egress(&self) -> EgressSockets {
        EgressSockets::ManagedWindows(self.policy.clone())
    }

    pub(super) fn validate_config(configs: &[ResolvedConfig]) -> io::Result<()> {
        Spec::from_resolved(configs).map(|_| ())
    }

    pub(super) fn validate(session: Option<&Self>, configs: &[ResolvedConfig]) -> io::Result<()> {
        let proposed = Spec::from_resolved(configs)?;
        super::validate_topology(session.map(|session| &session.spec), proposed.as_ref())
    }

    pub(super) async fn prepare_network(&mut self) -> io::Result<()> {
        if let Some(client) = broker::Client::connect(&self.spec).await? {
            self.set_capture(NetworkCapture::Service(client));
            return Ok(());
        }
        if !token::is_elevated()? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Windows TUN requires BlazeCoreTun to be installed for this user",
            ));
        }
        let config = self.spec.device.clone();
        let manage_dns = !self.spec.dns.is_empty();
        let capture =
            tokio::task::spawn_blocking(move || Capture::open(config, manage_dns)).await??;
        self.set_capture(NetworkCapture::Local(capture));
        Ok(())
    }

    fn set_capture(&mut self, capture: NetworkCapture) {
        self.events.set_capture(capture.index());
        self.policy.set_tunnel(capture.index());
        self.capture = Some(capture);
    }

    pub(super) fn device(&self) -> Option<WindowsTunDevice> {
        self.capture.as_ref().map(NetworkCapture::device)
    }

    pub(super) async fn activate(&mut self) -> io::Result<()> {
        let index = self
            .capture
            .as_ref()
            .ok_or_else(|| io::Error::other("managed Wintun session is missing"))?
            .index();
        let before = self.events.checkpoint();
        let checkpoint = self.apply_defaults(before, routes::default_interfaces(Some(index)))?;
        self.capture
            .as_mut()
            .expect("capture used for index")
            .activate(&self.spec)
            .await?;
        self.active = true;
        if let Some(checkpoint) = checkpoint {
            self.events.reconciled(checkpoint);
        }
        Ok(())
    }

    pub(super) async fn changed(&self) {
        self.events.changed().await;
    }

    pub(super) async fn reconcile(&mut self) -> io::Result<()> {
        if self.active
            && let Some(capture) = &self.capture
        {
            let before = self.events.checkpoint();
            let index = Some(capture.index());
            let current =
                tokio::task::spawn_blocking(move || routes::default_interfaces(index)).await?;
            let Some(checkpoint) = self.apply_defaults(before, current)? else {
                // A later native event will schedule reconciliation with a fresh route table.
                return Ok(());
            };
            capture.verify_routes().await?;
            self.events.reconciled(checkpoint);
        }
        Ok(())
    }

    fn apply_defaults(
        &self,
        before: crate::resources::NetworkCheckpoint,
        defaults: io::Result<[Option<NonZeroU32>; 2]>,
    ) -> io::Result<Option<crate::resources::NetworkCheckpoint>> {
        let Some(result) = self.events.with_binding_checkpoint(before, || {
            let defaults = defaults?;
            Ok::<_, io::Error>((defaults, self.policy.has_defaults(defaults)?))
        }) else {
            return Ok(None);
        };
        let (defaults, same_binding) = result?;
        let checkpoint = if same_binding {
            Some(before)
        } else {
            self.events.binding_change(before)
        };
        let Some(checkpoint) = checkpoint else {
            return Ok(None);
        };
        self.events
            .with_binding_checkpoint(checkpoint, || {
                self.policy.update_defaults(defaults).map(|()| checkpoint)
            })
            .transpose()
    }

    pub(super) async fn deactivate(&mut self) -> io::Result<()> {
        self.active = false;
        match self.capture.as_mut() {
            Some(capture) => capture.deactivate().await,
            None => Ok(()),
        }
    }

    pub(super) async fn close(&mut self) -> io::Result<()> {
        let result = self.deactivate().await;
        self.capture.take();
        self.policy.retire();
        result
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.policy.retire();
    }
}

#[cfg(test)]
mod tests;
