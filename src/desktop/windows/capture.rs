use std::{io, net::IpAddr, num::NonZeroU32};

use ipnetwork::IpNetwork;

use crate::tun::{WindowsDeviceConfig, WindowsPacketIo};

use super::{dns::AdapterDns, routes::CaptureRoutes};

/// Owns the Windows adapter and the system network state created for it.
pub(super) struct Capture {
    routes: CaptureRoutes,
    dns: Option<AdapterDns>,
    device: WindowsPacketIo,
    index: NonZeroU32,
}

impl Capture {
    pub(super) fn open(config: WindowsDeviceConfig, manage_dns: bool) -> io::Result<Self> {
        Self::from_device(WindowsPacketIo::open(config)?, manage_dns)
    }

    pub(super) fn from_device(device: WindowsPacketIo, manage_dns: bool) -> io::Result<Self> {
        let index = NonZeroU32::new(device.interface_index()?)
            .ok_or_else(|| io::Error::other("Wintun returned a null interface index"))?;
        let dns = manage_dns
            .then(|| AdapterDns::new(device.interface_luid()))
            .transpose()?;
        Ok(Self {
            routes: CaptureRoutes::default(),
            dns,
            device,
            index,
        })
    }

    pub(super) fn index(&self) -> NonZeroU32 {
        self.index
    }

    pub(super) fn device(&self) -> WindowsPacketIo {
        self.device.clone()
    }

    pub(super) fn activate(&mut self, routes: &[IpNetwork], servers: &[IpAddr]) -> io::Result<()> {
        self.routes.install(self.device.interface_luid(), routes)?;
        self.verify_routes()?;
        if let Some(dns) = &mut self.dns {
            dns.install(servers)?;
        }
        Ok(())
    }

    pub(super) fn verify_routes(&self) -> io::Result<()> {
        self.routes.exists()
    }

    pub(super) fn deactivate(&mut self) -> io::Result<()> {
        let dns = self.dns.as_mut().map_or(Ok(()), AdapterDns::clear);
        let routes = self.routes.clear();
        dns.and(routes)
    }
}
