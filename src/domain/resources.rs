//! Resource admission arithmetic without synchronization or runtime ownership.

#[derive(Debug, Default)]
pub struct BudgetAccounting {
    limit: Option<usize>,
    active: usize,
    peak: usize,
    rejected: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetSnapshot {
    pub active: usize,
    pub peak: usize,
    pub rejected: u64,
}

impl BudgetAccounting {
    pub fn new(limit: Option<usize>) -> Self {
        Self {
            limit,
            ..Default::default()
        }
    }

    pub fn limit(&self) -> Option<usize> {
        self.limit
    }

    /// Existing reservations remain charged when admission policy changes.
    pub fn set_limit(&mut self, limit: Option<usize>) {
        self.limit = limit;
    }

    pub fn try_acquire(&mut self, count: usize) -> bool {
        let Some(active) = self.active.checked_add(count) else {
            return false;
        };
        if self.limit.is_some_and(|limit| active > limit) {
            self.rejected += 1;
            return false;
        }
        self.active = active;
        self.peak = self.peak.max(active);
        true
    }

    /// The caller must release only reservations it currently owns.
    pub fn release(&mut self, count: usize) {
        self.active -= count;
    }

    pub fn snapshot(&self) -> BudgetSnapshot {
        BudgetSnapshot {
            active: self.active,
            peak: self.peak,
            rejected: self.rejected,
        }
    }

    pub fn available(&self) -> usize {
        self.limit.unwrap_or(usize::MAX).saturating_sub(self.active)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PacketPolicy {
    pub tcp_buffer_size: usize,
    pub tcp_memory_bytes: Option<usize>,
    pub max_tcp_connections: Option<usize>,
    pub max_udp_sessions: Option<usize>,
    pub max_udp_destinations: Option<usize>,
    pub max_udp_destinations_per_session: Option<usize>,
    pub max_udp_queued_bytes: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPacketPolicy;

impl PacketPolicy {
    pub fn validate(self) -> Result<(), InvalidPacketPolicy> {
        let invalid = !(1024..=16 * 1024 * 1024).contains(&self.tcp_buffer_size)
            || self
                .tcp_memory_bytes
                .is_some_and(|bytes| bytes / 4 < self.tcp_buffer_size)
            || self.max_tcp_connections == Some(0)
            || self.max_udp_sessions == Some(0)
            || self.max_udp_destinations == Some(0)
            || self.max_udp_destinations_per_session == Some(0)
            || self.max_udp_queued_bytes.is_some_and(|bytes| bytes < 65535);
        if invalid {
            Err(InvalidPacketPolicy)
        } else {
            Ok(())
        }
    }

    /// The policy must be valid, including a nonzero TCP buffer size.
    pub fn tcp_connection_limit(self) -> Option<usize> {
        let memory_limit = self
            .tcp_memory_bytes
            .map(|bytes| bytes / 4 / self.tcp_buffer_size);
        match (self.max_tcp_connections, memory_limit) {
            (Some(count), Some(memory)) => Some(count.min(memory)),
            (count, None) => count,
            (None, memory) => memory,
        }
    }
}

/// Admission caps independent of configuration DTOs and synchronization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionLimits {
    pub connections: Option<usize>,
    pub connections_per_peer: Option<usize>,
    pub streams: Option<usize>,
    pub quic_memory_bytes: Option<usize>,
}

/// IPv4-mapped IPv6 peers share the IPv4 admission identity.
pub fn canonical_peer(peer: core::net::IpAddr) -> core::net::IpAddr {
    match peer {
        core::net::IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(core::net::IpAddr::V4)
            .unwrap_or(core::net::IpAddr::V6(ip)),
        peer => peer,
    }
}

/// The adapter synchronizes check/increment and release under one guard.
#[derive(Debug, Default)]
pub struct PeerAccounting {
    counts: std::collections::HashMap<core::net::IpAddr, usize>,
}

impl PeerAccounting {
    pub fn try_acquire(&mut self, peer: core::net::IpAddr, limit: Option<usize>) -> bool {
        let count = self.counts.entry(canonical_peer(peer)).or_default();
        if limit.is_some_and(|limit| *count >= limit) {
            return false;
        }
        let Some(next) = count.checked_add(1) else {
            return false;
        };
        *count = next;
        true
    }

    pub fn release(&mut self, peer: core::net::IpAddr) {
        let peer = canonical_peer(peer);
        if let Some(count) = self.counts.get_mut(&peer) {
            *count -= 1;
            if *count == 0 {
                self.counts.remove(&peer);
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.counts.is_empty()
    }

    pub fn active(&self, peer: core::net::IpAddr) -> usize {
        self.counts.get(&canonical_peer(peer)).copied().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests;
