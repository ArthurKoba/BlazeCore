//! Datagram setup policy independent of framing, timers, and sockets.
use core::time::Duration;

use crate::endpoint::Endpoint;
use crate::route_preparation::{RequestedAddress, RouteEndpoint};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeadlineProfile {
    /// One deadline covers preparation, inspection, selection, and acquisition.
    WholeSetup,
    /// Preparation and an early reply precede independent route and acquire budgets.
    RouteAndAcquire,
    /// An outer association driver already owns the deadline.
    Caller,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SetupBudget {
    Whole,
    Route,
    Acquire,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EarlyAction {
    /// A success reply is either unnecessary or sent after acquisition.
    None,
    /// Release an already queued response so the peer can send the first datagram.
    Flush,
    /// Send and flush the protocol's optimistic success reply.
    Acknowledge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplyFormat {
    Wire,
    Ip,
}

pub enum ReplyIdentity<L> {
    Ready(L),
    NeedsAddress(L),
}

impl ReplyFormat {
    pub fn identity<L: RouteEndpoint>(self, wire: L) -> ReplyIdentity<L> {
        if self == Self::Wire {
            return ReplyIdentity::Ready(wire);
        }
        let endpoint = wire.as_endpoint();
        match RequestedAddress::from_endpoint(endpoint) {
            RequestedAddress::LiteralIp(_) => ReplyIdentity::Ready(wire),
            RequestedAddress::NumericHostname(ip) => {
                ReplyIdentity::Ready(Endpoint::from_ip_addr(ip, endpoint.port()).into())
            }
            RequestedAddress::Hostname(_) => ReplyIdentity::NeedsAddress(wire),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeekLimit {
    pub timeout: Duration,
    pub buffer_bytes: usize,
}

pub const FIRST_DATAGRAM_PEEK: PeekLimit = PeekLimit {
    timeout: Duration::from_millis(300),
    buffer_bytes: 65_535,
};
