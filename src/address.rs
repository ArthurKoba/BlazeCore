//! Configuration codecs and native bind adapters over canonical domain values.
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::ops::Deref;

pub use blazecore_domain::endpoint::{Address, AddressMask};
use blazecore_domain::endpoint::{Endpoint, EndpointMask, PortRange, ResolvedEndpoint};
use blazecore_domain::route_preparation::RouteEndpoint;

mod codec;
mod native;
pub use codec::parse_address;
#[cfg(test)]
pub use codec::parse_address_mask;

/// Classifies an IP address within its supplied family.
#[cfg(any(unix, windows))]
pub(crate) fn is_unicast_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => !(ip.is_broadcast() || ip.is_multicast() || ip.is_unspecified()),
        IpAddr::V6(ip) => !(ip.is_multicast() || ip.is_unspecified()),
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct NetLocation(Endpoint);

impl NetLocation {
    pub const UNSPECIFIED: Self = Self(Endpoint::UNSPECIFIED);
    pub const fn new(address: Address, port: u16) -> Self {
        Self(Endpoint::new(address, port))
    }
    pub fn from_ip_addr(ip: IpAddr, port: u16) -> Self {
        Self(Endpoint::from_ip_addr(ip, port))
    }
    pub fn is_unspecified(&self) -> bool {
        self.0.is_unspecified()
    }
    pub fn unwrap_components(self) -> (Address, u16) {
        self.0.into_components()
    }
    pub fn to_socket_addr_nonblocking(&self) -> Option<SocketAddr> {
        self.0.socket_addr()
    }
}
impl From<Endpoint> for NetLocation {
    fn from(endpoint: Endpoint) -> Self {
        Self(endpoint)
    }
}
impl RouteEndpoint for NetLocation {
    fn as_endpoint(&self) -> &Endpoint {
        &self.0
    }
}
impl Deref for NetLocation {
    type Target = Endpoint;
    fn deref(&self) -> &Endpoint {
        &self.0
    }
}
impl fmt::Display for NetLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedLocation(ResolvedEndpoint<NetLocation>);
impl ResolvedLocation {
    pub fn new(location: NetLocation) -> Self {
        Self(ResolvedEndpoint::new(location))
    }
    #[cfg(test)]
    pub fn with_resolved(location: NetLocation, address: SocketAddr) -> Self {
        Self(ResolvedEndpoint::with_resolved(location, address))
    }
    pub fn location(&self) -> &NetLocation {
        self.0.endpoint()
    }
    pub fn into_location(self) -> NetLocation {
        self.0.into_endpoint()
    }
    pub fn resolved_addr(&self) -> Option<SocketAddr> {
        self.0.resolved_addr()
    }
    #[cfg(test)]
    pub fn port(&self) -> u16 {
        self.location().port()
    }
    pub fn address(&self) -> &Address {
        self.location().address()
    }
    pub fn set_resolved(&mut self, address: SocketAddr) {
        self.0.set_resolved(address);
    }
}
impl fmt::Display for ResolvedLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl From<ResolvedEndpoint<NetLocation>> for ResolvedLocation {
    fn from(endpoint: ResolvedEndpoint<NetLocation>) -> Self {
        Self(endpoint)
    }
}
impl From<ResolvedLocation> for ResolvedEndpoint<NetLocation> {
    fn from(location: ResolvedLocation) -> Self {
        location.0
    }
}
impl From<NetLocation> for ResolvedLocation {
    fn from(location: NetLocation) -> Self {
        Self::new(location)
    }
}
impl From<&NetLocation> for ResolvedLocation {
    fn from(location: &NetLocation) -> Self {
        Self::new(location.clone())
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct NetLocationPortRange(PortRange);
impl NetLocationPortRange {
    pub fn new(address: Address, ports: Vec<u16>) -> std::io::Result<Self> {
        PortRange::new(address, ports).map(Self).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "No valid ports specified")
        })
    }
    pub(crate) fn literal_socket_addr(&self) -> Option<SocketAddr> {
        self.0.literal_socket_addr().or_else(|| {
            let &[port] = self.ports() else {
                return None;
            };
            match self.address() {
                Address::Hostname(host) => format!("{host}:{port}").parse().ok(),
                _ => None,
            }
        })
    }
    pub(crate) fn is_literal(&self) -> bool {
        match self.address() {
            Address::Ipv4(_) | Address::Ipv6(_) => true,
            Address::Hostname(host) => format!("{host}:0").parse::<SocketAddr>().is_ok(),
        }
    }
}
impl Deref for NetLocationPortRange {
    type Target = PortRange;
    fn deref(&self) -> &PortRange {
        &self.0
    }
}
impl From<NetLocation> for NetLocationPortRange {
    fn from(location: NetLocation) -> Self {
        Self(location.0.into())
    }
}
impl fmt::Display for NetLocationPortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug, Clone)]
pub struct NetLocationMask(EndpointMask);
impl NetLocationMask {
    pub const ANY: Self = Self(EndpointMask::ANY);
    pub(crate) fn into_value(self) -> EndpointMask {
        self.0
    }
}
impl Deref for NetLocationMask {
    type Target = EndpointMask;
    fn deref(&self) -> &EndpointMask {
        &self.0
    }
}
impl fmt::Display for NetLocationMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests;
