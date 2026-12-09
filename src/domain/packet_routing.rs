//! IP route ownership and forwarding decisions, independent of packet codecs and I/O.

use core::net::IpAddr;

pub const MAX_PORTS: usize = 256;
pub const MAX_PREFIXES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Port(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Host,
    Tunnel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix {
    network: IpAddr,
    bits: u8,
}

impl Prefix {
    pub fn new(address: IpAddr, bits: u8) -> Option<Self> {
        let network = match address {
            IpAddr::V4(ip) if bits <= 32 => IpAddr::V4(
                (u32::from(ip) & u32::MAX.checked_shl(u32::from(32 - bits)).unwrap_or(0)).into(),
            ),
            IpAddr::V6(ip) if bits <= 128 => IpAddr::V6(
                (u128::from(ip) & u128::MAX.checked_shl(u32::from(128 - bits)).unwrap_or(0)).into(),
            ),
            _ => return None,
        };
        Some(Self { network, bits })
    }

    pub fn contains(self, address: IpAddr) -> bool {
        Self::new(address, self.bits).is_some_and(|other| other == self)
    }

    pub fn overlaps(self, other: Self) -> bool {
        self.contains(other.network) || other.contains(self.network)
    }

    fn conflicts(self, other: Self) -> bool {
        if self.bits == 0 || other.bits == 0 {
            // A default is fallback ownership. Each family can have only one owner for it.
            return self == other;
        }
        self.overlaps(other)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InvalidTable {
    Capacity,
    AmbiguousOwnership,
}

#[derive(Clone, Debug, Default)]
pub struct Table {
    entries: Vec<(Prefix, Port)>,
}

impl Table {
    pub fn new(entries: Vec<(Prefix, Port)>) -> Result<Self, InvalidTable> {
        if entries.len() > MAX_PREFIXES || entries.iter().any(|(_, port)| port.0 >= MAX_PORTS) {
            return Err(InvalidTable::Capacity);
        }
        for (index, (prefix, port)) in entries.iter().enumerate() {
            if entries[..index]
                .iter()
                .any(|(other, owner)| owner != port && prefix.conflicts(*other))
            {
                return Err(InvalidTable::AmbiguousOwnership);
            }
        }
        Ok(Self { entries })
    }

    pub fn route(&self, destination: IpAddr) -> Option<Port> {
        self.entries
            .iter()
            .filter(|(prefix, _)| prefix.contains(destination))
            .max_by_key(|(prefix, _)| prefix.bits)
            .map(|(_, port)| *port)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forward {
    pub port: Port,
    pub decrement_hop: bool,
}

impl Forward {
    pub fn between(port: Port, ingress: Kind, egress: Kind) -> Self {
        Self {
            port,
            decrement_hop: ingress == Kind::Tunnel && egress == Kind::Tunnel,
        }
    }
}

#[cfg(test)]
mod tests;
