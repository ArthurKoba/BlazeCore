//! Address-preserving IP packet plane shared by tunnel providers and platform TUNs.

mod config;
mod icmp;
mod packet;
mod runtime;
pub(crate) mod tun;

#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
pub(crate) fn destination(bytes: &[u8]) -> Option<std::net::IpAddr> {
    packet::parse(bytes).ok().map(|header| header.destination)
}

use blazecore_domain::packet_routing::{Kind, Port, Table};
use ipnetwork::IpNetwork;
use std::{io, net::IpAddr, sync::Arc};

use crate::rules::Predicate;

pub(crate) use config::compile;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
pub(crate) use runtime::Attachment;
pub(crate) use runtime::{PortHandle, Prepared, Running};

#[derive(Clone, Debug)]
pub(super) enum Action {
    Block,
    Fib,
    Port(Port),
}

#[derive(Clone, Debug)]
pub(super) struct Rule {
    predicate: Arc<Predicate>,
    action: Action,
}

#[derive(Clone, Debug)]
pub(super) struct PortConfig {
    name: String,
    kind: Kind,
    mtu: u16,
    local: Vec<IpAddr>,
    sources: Vec<IpNetwork>,
    destinations: Vec<IpNetwork>,
    remote_sources: Vec<IpNetwork>,
    rules: Option<Vec<Rule>>,
    handle: PortHandle,
}

#[derive(Clone, Debug)]
pub(crate) struct Plan {
    ports: Vec<PortConfig>,
    table: Table,
    devices: Vec<(Port, usize)>,
    forbidden: Vec<IpNetwork>,
}

impl Plan {
    pub(crate) fn exclude_synthetic(&mut self, ranges: &[IpNetwork]) -> io::Result<()> {
        if self
            .ports
            .iter()
            .flat_map(|port| &port.local)
            .any(|ip| ranges.iter().any(|range| range.contains(*ip)))
        {
            return Err(io::Error::other(
                "raw IP local address overlaps synthetic DNS space",
            ));
        }
        for range in ranges {
            if !self.forbidden.contains(range) {
                self.forbidden.push(*range);
            }
        }
        Ok(())
    }

    pub(crate) fn port_count(&self) -> usize {
        self.ports.len()
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests;
