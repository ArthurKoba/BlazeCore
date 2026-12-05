//! Canonical endpoint values and deterministic address/range operations.
//! Text grammars, serialization and hostname resolution belong to adapters.

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Address family restriction for a named Direct outbound.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum DirectIpFamily {
    Ipv4Only,
    Ipv6Only,
}

impl DirectIpFamily {
    pub const VALUES: [Self; 2] = [Self::Ipv4Only, Self::Ipv6Only];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4Only => "ipv4_only",
            Self::Ipv6Only => "ipv6_only",
        }
    }

    pub fn allows(self, address: IpAddr) -> bool {
        matches!(
            (self, address.to_canonical()),
            (Self::Ipv4Only, IpAddr::V4(_)) | (Self::Ipv6Only, IpAddr::V6(_))
        )
    }
}

/// Byte length of the optional NOP area in a Direct UDP IPv4 header.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Ipv4OptionPadding(u8);

impl Ipv4OptionPadding {
    pub const STEP_BYTES: u8 = 4;
    pub const MIN_BYTES: u8 = Self::STEP_BYTES;
    pub const MAX_BYTES: u8 = 40;

    pub const fn from_bytes(bytes: u8) -> Option<Self> {
        if bytes >= Self::MIN_BYTES
            && bytes <= Self::MAX_BYTES
            && bytes.is_multiple_of(Self::STEP_BYTES)
        {
            Some(Self(bytes))
        } else {
            None
        }
    }

    pub const fn as_bytes(self) -> u8 {
        self.0
    }
}

/// Maximum time for unacknowledged or unsent data on a Direct TCP socket.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct TcpUserTimeout(u32);

impl TcpUserTimeout {
    pub const MIN_MS: u32 = 1;
    pub const MAX_MS: u32 = i32::MAX as u32;

    pub const fn from_millis(milliseconds: u32) -> Option<Self> {
        if milliseconds >= Self::MIN_MS && milliseconds <= Self::MAX_MS {
            Some(Self(milliseconds))
        } else {
            None
        }
    }

    pub const fn as_millis(self) -> u32 {
        self.0
    }
}

/// An already-parsed listener destination. The Unix path remains adapter-owned.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ListenerTarget<'a, P: ?Sized> {
    Network,
    Unix(&'a P),
    Absent,
}

impl<P: ?Sized> ListenerTarget<'_, P> {
    pub const fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }

    pub const fn requires_tcp(&self) -> bool {
        matches!(self, Self::Unix(_))
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub enum Address {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    Hostname(String),
}

impl Address {
    pub const UNSPECIFIED: Self = Self::Ipv4(Ipv4Addr::UNSPECIFIED);

    pub fn is_ipv6(&self) -> bool {
        matches!(self, Self::Ipv6(_))
    }

    pub fn hostname(&self) -> Option<&str> {
        match self {
            Self::Hostname(hostname) => Some(hostname),
            _ => None,
        }
    }

    pub fn socket_addr(&self, port: u16) -> Option<SocketAddr> {
        match self {
            Self::Ipv4(ip) => Some(SocketAddr::new(IpAddr::V4(*ip), port)),
            Self::Ipv6(ip) => Some(SocketAddr::new(IpAddr::V6(*ip), port)),
            Self::Hostname(_) => None,
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4(ip) => ip.fmt(f),
            Self::Ipv6(ip) => ip.fmt(f),
            Self::Hostname(hostname) => f.write_str(hostname),
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
pub struct Endpoint {
    address: Address,
    port: u16,
}

impl Endpoint {
    pub const UNSPECIFIED: Self = Self::new(Address::UNSPECIFIED, 0);

    pub const fn new(address: Address, port: u16) -> Self {
        Self { address, port }
    }

    pub fn from_ip_addr(ip: IpAddr, port: u16) -> Self {
        let address = match ip {
            IpAddr::V4(ip) => Address::Ipv4(ip),
            IpAddr::V6(ip) => Address::Ipv6(ip),
        };
        Self::new(address, port)
    }

    pub fn is_unspecified(&self) -> bool {
        self == &Self::UNSPECIFIED
    }

    pub fn address(&self) -> &Address {
        &self.address
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn components(&self) -> (&Address, u16) {
        (&self.address, self.port)
    }

    pub fn into_components(self) -> (Address, u16) {
        (self.address, self.port)
    }

    pub fn socket_addr(&self) -> Option<SocketAddr> {
        self.address.socket_addr(self.port)
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.address, self.port)
    }
}

/// A selected logical destination with an optional already-resolved socket.
#[derive(Debug, Clone)]
pub struct ResolvedEndpoint<L = Endpoint> {
    endpoint: L,
    resolved: Option<SocketAddr>,
}

impl<L> ResolvedEndpoint<L> {
    pub fn new(endpoint: L) -> Self {
        Self {
            endpoint,
            resolved: None,
        }
    }

    pub fn with_resolved(endpoint: L, resolved: SocketAddr) -> Self {
        Self {
            endpoint,
            resolved: Some(resolved),
        }
    }

    pub fn endpoint(&self) -> &L {
        &self.endpoint
    }

    pub fn into_endpoint(self) -> L {
        self.endpoint
    }

    pub fn resolved_addr(&self) -> Option<SocketAddr> {
        self.resolved
    }

    pub fn set_resolved(&mut self, resolved: SocketAddr) {
        self.resolved = Some(resolved);
    }
}

impl<L: fmt::Display> fmt::Display for ResolvedEndpoint<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.resolved {
            Some(socket) => write!(f, "{} (resolved: {})", self.endpoint, socket),
            None => self.endpoint.fmt(f),
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct EmptyPorts;

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PortRange {
    address: Address,
    ports: Vec<u16>,
}

impl PortRange {
    pub fn new(address: Address, mut ports: Vec<u16>) -> Result<Self, EmptyPorts> {
        ports.sort_unstable();
        ports.dedup();
        if ports.is_empty() {
            return Err(EmptyPorts);
        }
        Ok(Self { address, ports })
    }

    pub fn address(&self) -> &Address {
        &self.address
    }

    pub fn ports(&self) -> &[u16] {
        &self.ports
    }

    pub fn may_overlap_socket(&self, socket: SocketAddr) -> bool {
        self.ports.contains(&socket.port())
            && match &self.address {
                Address::Ipv4(ip) => {
                    ip.is_unspecified()
                        || socket.ip().is_unspecified()
                        || socket.ip() == IpAddr::V4(*ip)
                }
                Address::Ipv6(ip) => {
                    ip.is_unspecified()
                        || socket.ip().is_unspecified()
                        || socket.ip() == IpAddr::V6(*ip)
                }
                Address::Hostname(_) => true,
            }
    }

    pub fn literal_socket_addr(&self) -> Option<SocketAddr> {
        let &[port] = self.ports.as_slice() else {
            return None;
        };
        self.address.socket_addr(port)
    }
}

impl From<Endpoint> for PortRange {
    fn from(endpoint: Endpoint) -> Self {
        let (address, port) = endpoint.into_components();
        Self {
            address,
            ports: vec![port],
        }
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:", self.address)?;
        let mut remaining = self.ports.as_slice();
        let mut separator = "";
        while let Some((&start, rest)) = remaining.split_first() {
            let consecutive = rest
                .iter()
                .scan(start, |previous, &port| {
                    if previous.checked_add(1) != Some(port) {
                        return None;
                    }
                    *previous = port;
                    Some(port)
                })
                .count();
            let end = remaining[consecutive];
            f.write_str(separator)?;
            write_port_span(f, start, end)?;
            remaining = &remaining[consecutive + 1..];
            separator = ",";
        }
        Ok(())
    }
}

fn write_port_span(f: &mut fmt::Formatter<'_>, start: u16, end: u16) -> fmt::Result {
    if start == end {
        write!(f, "{start}")
    } else if end - start == 1 {
        write!(f, "{start},{end}")
    } else {
        write!(f, "{start}-{end}")
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum MaskError {
    Ipv4Prefix(u8),
    Ipv6Prefix(u8),
    HostnamePrefix,
}

#[derive(Debug, Clone)]
pub struct AddressMask {
    pub address: Address,
    pub netmask: u128,
}

impl AddressMask {
    pub const ANY: Self = Self {
        address: Address::UNSPECIFIED,
        netmask: 0,
    };

    pub fn new(address: Address, prefix: Option<u8>) -> Result<Self, MaskError> {
        let keep_bits = match &address {
            Address::Ipv4(_) => ipv4_keep_bits(prefix.unwrap_or(32))?,
            Address::Ipv6(_) => {
                let bits = prefix.unwrap_or(128);
                if bits > 128 {
                    return Err(MaskError::Ipv6Prefix(bits));
                }
                bits
            }
            Address::Hostname(_) => {
                if prefix.is_some() {
                    return Err(MaskError::HostnamePrefix);
                }
                128
            }
        };
        let netmask = if keep_bits == 0 {
            0
        } else {
            u128::MAX << (128 - keep_bits)
        };
        Ok(Self { address, netmask })
    }
}

fn ipv4_keep_bits(bits: u8) -> Result<u8, MaskError> {
    if bits > 32 {
        return Err(MaskError::Ipv4Prefix(bits));
    }
    Ok(if bits == 0 { 0 } else { 96 + bits })
}

impl fmt::Display for AddressMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Address::Hostname(hostname) = &self.address {
            return f.write_str(hostname);
        }
        let bits = if self.netmask == 0 {
            0
        } else {
            128 - self.netmask.trailing_zeros() as u8
        };
        let display_bits = if matches!(self.address, Address::Ipv4(_)) && bits > 96 {
            bits - 96
        } else {
            bits
        };
        write!(f, "{}/{}", self.address, display_bits)
    }
}

#[derive(Debug, Clone)]
pub struct EndpointMask {
    pub address_mask: AddressMask,
    pub port: u16,
}

impl EndpointMask {
    pub const ANY: Self = Self {
        address_mask: AddressMask::ANY,
        port: 0,
    };
}

impl fmt::Display for EndpointMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.port == 0 {
            self.address_mask.fmt(f)
        } else {
            write!(f, "{}:{}", self.address_mask, self.port)
        }
    }
}

#[cfg(test)]
mod tests;
