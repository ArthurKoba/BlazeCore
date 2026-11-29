//! Bounds and lifecycle decisions for routed datagram associations.
use core::time::Duration;

pub struct RouterProfile {
    pub packet_bytes: usize,
    pub pending_creates: usize,
    pub startup_packets_per_create: usize,
    pub blocked_entries: usize,
    pub remote_write_pool: usize,
    pub server_write_pool: usize,
    pub remote_writes_per_session: usize,
    pub server_writes_per_session: usize,
    pub pending_shutdowns: usize,
    pub idle_timeout: Duration,
    pub setup_timeout: Duration,
    pub drain_timeout: Duration,
    pub shutdown_timeout: Duration,
}

pub const ROUTER: RouterProfile = RouterProfile {
    packet_bytes: 65_535,
    pending_creates: 16,
    startup_packets_per_create: 4,
    blocked_entries: 80,
    remote_write_pool: 8,
    server_write_pool: 8,
    remote_writes_per_session: 4,
    server_writes_per_session: 4,
    pending_shutdowns: 16,
    idle_timeout: Duration::from_secs(200),
    setup_timeout: Duration::from_secs(30),
    drain_timeout: Duration::from_secs(30),
    shutdown_timeout: Duration::from_secs(5),
};

impl RouterProfile {
    pub const fn startup_slots(&self) -> usize {
        self.pending_creates * self.startup_packets_per_create
    }

    pub const fn startup_bytes(&self) -> usize {
        self.pending_creates * self.packet_bytes
    }

    pub fn outgoing_write(
        &self,
        write_closed: bool,
        pending_packets: usize,
        competing_sessions: bool,
    ) -> OutgoingWrite {
        if write_closed || (competing_sessions && pending_packets >= self.remote_writes_per_session)
        {
            OutgoingWrite::Skip
        } else if pending_packets != 0 {
            OutgoingWrite::Queue
        } else {
            OutgoingWrite::Poll
        }
    }

    pub fn evict_oldest_shutdown(&self, queued: usize) -> bool {
        queued >= self.pending_shutdowns
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutgoingWrite {
    Skip,
    Queue,
    Poll,
}

pub struct PacketProfile {
    pub session_idle: Duration,
    pub destination_idle: Duration,
    pub write_timeout: Duration,
    pub reclaim_interval: Duration,
    pub upload_channel: usize,
    pub response_channel: usize,
}

pub const PACKET: PacketProfile = PacketProfile {
    session_idle: Duration::from_secs(300),
    destination_idle: Duration::from_secs(120),
    write_timeout: Duration::from_secs(30),
    reclaim_interval: Duration::from_secs(30),
    upload_channel: 128,
    response_channel: 32,
};

impl PacketProfile {
    pub fn session_expired(&self, task_alive: bool, idle_for: impl FnOnce() -> Duration) -> bool {
        !task_alive || idle_for() > self.session_idle
    }

    pub fn permits_destination(&self, active: usize, limit: Option<usize>) -> bool {
        limit.is_none_or(|limit| active < limit)
    }

    pub fn queued_bytes(&self, wire_bytes: usize) -> usize {
        // Empty datagrams still occupy one queued packet.
        wire_bytes.max(1)
    }
}

pub const RELAY_CHANNEL_CAPACITY: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyRoute {
    Forward,
    FakeAddress,
    LocalDns,
}

/// The wire destination is insufficient for a payload-dependent policy or a
/// route whose identity depends on DNS state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockCache {
    Destination,
    Bypass,
}

impl BlockCache {
    pub fn select(route: ReplyRoute, protocol_rules: bool) -> Self {
        if route == ReplyRoute::Forward && !protocol_rules {
            Self::Destination
        } else {
            Self::Bypass
        }
    }

    pub fn eligible(self) -> bool {
        self == Self::Destination
    }
}

/// Values for the existing destination/session-id lookup. The adapter keeps
/// the lookup and the concrete connection table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteEntry<K> {
    Pending,
    Active(K),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramRead {
    Message,
    EndOfStream,
}

impl DatagramRead {
    pub fn classify(wire_bytes: usize, eof_on_empty: impl FnOnce() -> bool) -> Self {
        if wire_bytes == 0 && eof_on_empty() {
            Self::EndOfStream
        } else {
            Self::Message
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Directions {
    read_closed: bool,
    write_closed: bool,
}

impl Directions {
    pub fn read_closed(self) -> bool {
        self.read_closed
    }

    pub fn write_closed(self) -> bool {
        self.write_closed
    }

    pub fn both_closed(self) -> bool {
        self.read_closed && self.write_closed
    }

    /// Returns true on the first read-side closure.
    pub fn close_read(&mut self) -> bool {
        !core::mem::replace(&mut self.read_closed, true)
    }

    /// Returns true on the first write-side closure.
    pub fn close_write(&mut self) -> bool {
        !core::mem::replace(&mut self.write_closed, true)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEnd {
    TransportClosed,
    IdleExpired,
    Cancelled,
    ClientClosed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retirement {
    Shutdown,
    Drop,
}

impl SessionEnd {
    pub fn retirement(self) -> Retirement {
        match self {
            Self::TransportClosed | Self::IdleExpired => Retirement::Shutdown,
            Self::Cancelled | Self::ClientClosed => Retirement::Drop,
        }
    }
}

pub struct DrainWork {
    pub sessions: usize,
    pub pending_creates: usize,
    pub remote_writes: usize,
    pub server_writes: usize,
    pub remote_shutdowns: usize,
    pub server_flush: bool,
}

impl DrainWork {
    pub fn complete(self, server: Directions, deadline_elapsed: bool) -> bool {
        deadline_elapsed
            || server.both_closed()
            || (server.read_closed()
                && self.sessions == 0
                && self.pending_creates == 0
                && self.remote_writes == 0
                && self.server_writes == 0
                && self.remote_shutdowns == 0
                && !self.server_flush)
    }
}
