mod dns;
mod events;
mod routes;
mod spec;

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    num::NonZeroU32,
};

use crate::{
    config::{Config, ResolvedConfig},
    socket_policy::SocketPolicy,
    tun::WindowsPacketIo,
};

use self::{dns::AdapterDns, events::Events, routes::CaptureRoutes, spec::Spec};

pub(super) struct Session {
    spec: Spec,
    events: Events,
    routes: CaptureRoutes,
    dns: Option<AdapterDns>,
    device: Option<WindowsPacketIo>,
    index: Option<NonZeroU32>,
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
            routes: CaptureRoutes::default(),
            dns: None,
            device: None,
            index: None,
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
        let config = self.spec.device.clone();
        let device = tokio::task::spawn_blocking(move || WindowsPacketIo::open(config)).await??;
        self.set_device(device)
    }

    fn set_device(&mut self, device: WindowsPacketIo) -> io::Result<()> {
        let index = NonZeroU32::new(device.interface_index()?)
            .ok_or_else(|| io::Error::other("Wintun returned a null interface index"))?;
        self.policy.set_tunnel(index);
        self.index = Some(index);
        if !self.spec.dns.is_empty() {
            self.dns = Some(AdapterDns::new(device.interface_luid())?);
        }
        self.device = Some(device);
        Ok(())
    }

    pub(super) fn device(&self) -> Option<WindowsPacketIo> {
        self.device.clone()
    }

    pub(super) async fn activate(&mut self) -> io::Result<()> {
        let device = self
            .device
            .as_ref()
            .ok_or_else(|| io::Error::other("managed Wintun session is missing"))?;
        let luid = device.interface_luid();
        self.policy
            .update_defaults(routes::default_interfaces(self.index)?)?;
        self.routes.install(luid, &self.spec.routes)?;
        self.routes.exists()?;
        if let Some(dns) = &mut self.dns {
            dns.install(&self.spec.dns)?;
        }
        self.active = true;
        Ok(())
    }

    pub(super) async fn changed(&self) {
        self.events.changed().await;
    }

    pub(super) async fn reconcile(&mut self) -> io::Result<()> {
        if self.active {
            let index = self.index;
            let current =
                tokio::task::spawn_blocking(move || routes::default_interfaces(index)).await??;
            self.policy.update_defaults(current)?;
            self.routes.exists()?;
        }
        Ok(())
    }

    pub(super) async fn deactivate(&mut self) -> io::Result<()> {
        self.active = false;
        let dns = self.dns.as_mut().map_or(Ok(()), AdapterDns::clear);
        let routes = self.routes.clear();
        dns.and(routes)
    }

    pub(super) async fn close(&mut self) -> io::Result<()> {
        let result = self.deactivate().await;
        self.device.take();
        result
    }
}

#[cfg(test)]
mod tests;
