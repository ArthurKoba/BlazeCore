mod broker;
mod capture;
mod dns;
mod events;
mod routes;
mod spec;
mod token;

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    num::NonZeroU32,
    sync::Arc,
};

use crate::{
    config::{Config, ResolvedConfig, ResolvedTunConfig},
    resolver::Resolver,
    socket_policy::SocketPolicy,
    tun::{WindowsPacketIo, start_windows_tun},
};

use self::{capture::Capture, events::Events, spec::Spec};

pub(crate) use broker::run as run_tun_service;

#[derive(Clone)]
pub(crate) enum WindowsTunDevice {
    Local(WindowsPacketIo),
    Service(broker::Device),
}

impl WindowsTunDevice {
    pub(crate) async fn start(
        self,
        config: ResolvedTunConfig,
        resolver: Arc<dyn Resolver>,
    ) -> io::Result<tokio::task::JoinHandle<io::Result<()>>> {
        match self {
            Self::Local(device) => start_windows_tun(config, resolver, device).await,
            Self::Service(device) => start_windows_tun(config, resolver, device).await,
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
    events: Events,
    capture: Option<NetworkCapture>,
    active: bool,
    policy: SocketPolicy,
}

impl Session {
    pub(super) async fn prepare(configs: &[Config]) -> io::Result<Option<Self>> {
        let Some(spec) = Spec::from_configs(configs)? else {
            return Ok(None);
        };
        tokio::task::spawn_blocking(move || Self::with_spec(spec))
            .await?
            .map(Some)
    }

    fn with_spec(spec: Spec) -> io::Result<Self> {
        let events = Events::new()?;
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
        let bootstrap = crate::dns::controlled_bootstrap(&spec.bootstrap)?;
        let policy = SocketPolicy::install(
            defaults,
            loopback,
            spec.device.networks.clone(),
            bootstrap,
            spec.bootstrap.clone(),
        )?;
        Ok(Self {
            spec,
            events,
            capture: None,
            active: false,
            policy,
        })
    }

    pub(super) fn validate_config(configs: &[ResolvedConfig]) -> io::Result<bool> {
        Ok(Spec::from_resolved(configs)?.is_some())
    }

    pub(super) fn validate(&self, configs: &[ResolvedConfig]) -> io::Result<()> {
        if Spec::from_resolved(configs)?.as_ref() != Some(&self.spec) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "managed TUN topology changes require a restart",
            ));
        }
        Ok(())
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
        self.policy.set_tunnel(capture.index());
        self.capture = Some(capture);
    }

    pub(super) fn device(&self) -> Option<WindowsTunDevice> {
        self.capture.as_ref().map(NetworkCapture::device)
    }

    pub(super) async fn activate(&mut self) -> io::Result<()> {
        let capture = self
            .capture
            .as_mut()
            .ok_or_else(|| io::Error::other("managed Wintun session is missing"))?;
        self.policy
            .update_defaults(routes::default_interfaces(Some(capture.index()))?)?;
        capture.activate(&self.spec).await?;
        self.active = true;
        Ok(())
    }

    pub(super) async fn changed(&self) {
        self.events.changed().await;
    }

    pub(super) async fn reconcile(&mut self) -> io::Result<()> {
        if self.active
            && let Some(capture) = &self.capture
        {
            let index = Some(capture.index());
            let current =
                tokio::task::spawn_blocking(move || routes::default_interfaces(index)).await??;
            self.policy.update_defaults(current)?;
            capture.verify_routes().await?;
        }
        Ok(())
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
        result
    }
}

#[cfg(test)]
mod tests;
