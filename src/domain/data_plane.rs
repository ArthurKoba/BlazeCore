//! Select a tunnel data plane from adapter capabilities for the requested route.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelProtocol {
    WireGuard,
    AmneziaWgV3_1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plane {
    Userspace,
    Native,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Policy {
    #[default]
    Auto,
    Prefer(Plane),
    Require(Plane),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Traffic {
    TcpUdp,
    RawIp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    Direct,
    Proxy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Requirements {
    pub protocol: TunnelProtocol,
    pub role: Role,
    pub traffic: Traffic,
    /// The route needs to exchange plaintext IP packets with the core.
    pub packet_io: bool,
    pub carrier: Carrier,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capabilities {
    pub client: bool,
    pub server: bool,
    pub tcp_udp: bool,
    pub raw_ip: bool,
    pub packet_io: bool,
    pub proxy_carrier: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unavailable {
    Missing,
    AdapterNotBuilt,
    PermissionDenied,
    Unsupported,
    Protocol,
    Role,
    Traffic,
    PacketIo,
    ProxyCarrier,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub protocol: TunnelProtocol,
    /// Adapters evaluate availability for the configured profile and runtime.
    pub availability: Result<Capabilities, Unavailable>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidates {
    pub userspace: Candidate,
    pub native: Candidate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rejection {
    pub plane: Plane,
    pub reason: Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    pub plane: Plane,
    pub fallback_from: Option<Rejection>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoCompatiblePlane {
    pub first: Rejection,
    pub second: Option<Rejection>,
}

impl Candidates {
    fn check(self, plane: Plane, requirements: Requirements) -> Result<(), Rejection> {
        let candidate = match plane {
            Plane::Userspace => self.userspace,
            Plane::Native => self.native,
        };
        candidate
            .check(requirements)
            .map_err(|reason| Rejection { plane, reason })
    }
}

impl Candidate {
    fn check(self, requirements: Requirements) -> Result<(), Unavailable> {
        if self.protocol != requirements.protocol {
            return Err(Unavailable::Protocol);
        }
        let capabilities = self.availability?;
        let role_supported = match requirements.role {
            Role::Client => capabilities.client,
            Role::Server => capabilities.server,
        };
        if !role_supported {
            return Err(Unavailable::Role);
        }
        let traffic_supported = match requirements.traffic {
            Traffic::TcpUdp => capabilities.tcp_udp,
            Traffic::RawIp => capabilities.raw_ip,
        };
        if !traffic_supported {
            return Err(Unavailable::Traffic);
        }
        if requirements.packet_io && !capabilities.packet_io {
            return Err(Unavailable::PacketIo);
        }
        if requirements.carrier == Carrier::Proxy && !capabilities.proxy_carrier {
            return Err(Unavailable::ProxyCarrier);
        }
        Ok(())
    }
}

pub fn resolve(
    requirements: Requirements,
    policy: Policy,
    candidates: Candidates,
) -> Result<Decision, NoCompatiblePlane> {
    let (first, second) = match policy {
        Policy::Auto | Policy::Prefer(Plane::Userspace) => (Plane::Userspace, Some(Plane::Native)),
        Policy::Prefer(Plane::Native) => (Plane::Native, Some(Plane::Userspace)),
        Policy::Require(plane) => (plane, None),
    };
    let first = match candidates.check(first, requirements) {
        Ok(()) => {
            return Ok(Decision {
                plane: first,
                fallback_from: None,
            });
        }
        Err(rejection) => rejection,
    };
    let second = second.ok_or(NoCompatiblePlane {
        first,
        second: None,
    })?;
    candidates
        .check(second, requirements)
        .map_err(|rejection| NoCompatiblePlane {
            first,
            second: Some(rejection),
        })?;
    Ok(Decision {
        plane: second,
        fallback_from: Some(first),
    })
}

#[cfg(test)]
mod tests;
