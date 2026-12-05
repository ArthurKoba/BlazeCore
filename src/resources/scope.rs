//! One explicit admission owner per logical runtime; generations share this handle.
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

use blazecore_application::admission::{
    self, BudgetClass, BudgetEffects, BudgetRequest, ConnectionEffects,
};
use blazecore_domain::resources::{AdmissionLimits, PeerAccounting};
use parking_lot::{Mutex, RwLock, RwLockReadGuard};

use super::{Budget, BudgetPermit, NetworkRevision, ResourceExhausted, ResourceSnapshot};
use crate::atomic::AtomicU64;
use crate::config::GlobalLimits;

pub struct ResourceScope {
    limits: RwLock<GlobalLimits>,
    connections: Arc<Budget>,
    streams: Arc<Budget>,
    quic_bytes: Arc<Budget>,
    peers: Mutex<PeerAccounting>,
    peer_rejections: AtomicU64,
    inbound_access: OnceLock<Arc<crate::inbound_access::InboundAccess>>,
    outbound_probe_slots: tokio::sync::Semaphore,
    network_revision: NetworkRevision,
}

impl std::fmt::Debug for ResourceScope {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResourceScope")
            .finish_non_exhaustive()
    }
}

fn admission_limits(limits: GlobalLimits) -> AdmissionLimits {
    AdmissionLimits {
        connections: limits.max_connections,
        connections_per_peer: limits.max_connections_per_ip,
        streams: limits.max_streams,
        quic_memory_bytes: limits.quic_memory_bytes,
    }
}

impl ResourceScope {
    /// Delivery creates one explicit default-policy scope before preparation.
    /// Candidate settings do not configure this live scope until the old stage.
    pub fn new(initial: GlobalLimits) -> std::io::Result<Arc<Self>> {
        initial.validate()?;
        let caps = admission_limits(initial);
        Ok(Arc::new(Self {
            limits: RwLock::new(initial),
            connections: Arc::new(Budget::new(caps.connections)),
            streams: Arc::new(Budget::new(caps.streams)),
            quic_bytes: Arc::new(Budget::new(caps.quic_memory_bytes)),
            peers: Mutex::new(PeerAccounting::default()),
            peer_rejections: AtomicU64::new(0),
            inbound_access: OnceLock::new(),
            outbound_probe_slots: tokio::sync::Semaphore::new(4),
            network_revision: NetworkRevision::default(),
        }))
    }

    pub(crate) fn inbound_access(&self) -> &Arc<crate::inbound_access::InboundAccess> {
        self.inbound_access.get_or_init(Arc::default)
    }

    pub(crate) fn limits(&self) -> GlobalLimits {
        *self.limits.read()
    }

    pub(crate) fn configure(&self, limits: GlobalLimits) -> std::io::Result<()> {
        limits.validate()?;
        let mut current = self.limits.write();
        let caps = admission_limits(limits);
        // Preserve update order and every outstanding reservation.
        self.connections.set_limit(caps.connections);
        self.streams.set_limit(caps.streams);
        self.quic_bytes.set_limit(caps.quic_memory_bytes);
        *current = limits;
        Ok(())
    }

    pub(crate) fn try_connection(
        self: &Arc<Self>,
        peer: Option<IpAddr>,
    ) -> Option<ConnectionPermit> {
        let mut effects = ConnectionAdmission {
            scope: self,
            limits: self.limits.read(),
        };
        admission::connection(&mut effects, peer)
    }

    pub(crate) fn try_stream(&self) -> Option<BudgetPermit> {
        admission::budget(&BudgetAdmission(self), BudgetRequest::Stream)
    }

    pub(crate) fn try_outbound_probe(&self) -> Option<tokio::sync::SemaphorePermit<'_>> {
        self.outbound_probe_slots.try_acquire().ok()
    }

    pub(crate) fn network_revision(&self) -> &NetworkRevision {
        &self.network_revision
    }

    pub(crate) fn try_quic_memory(&self, bytes: usize) -> Option<BudgetPermit> {
        admission::budget(&BudgetAdmission(self), BudgetRequest::QuicMemory(bytes))
    }

    pub fn snapshot(&self) -> ResourceSnapshot {
        ResourceSnapshot {
            connections: self.connections.snapshot(),
            streams: self.streams.snapshot(),
            quic_buffer_bytes: self.quic_bytes.snapshot(),
            peer_rejections: self.peer_rejections.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn quic_memory_exhausted(&self, bytes: usize) -> std::io::Error {
        let state = self.quic_bytes.0.lock();
        let limit = state
            .limit()
            .map_or_else(|| "unlimited".to_owned(), |cap| cap.to_string());
        std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            ResourceExhausted(format!(
                "QUIC memory budget exhausted: requested {bytes} bytes, active {} bytes, live cap {limit}",
                state.snapshot().active,
            )),
        )
    }
}

struct BudgetAdmission<'a>(&'a ResourceScope);

impl BudgetEffects for BudgetAdmission<'_> {
    type Reservation = BudgetPermit;
    fn reserve(&self, class: BudgetClass, units: usize) -> Option<Self::Reservation> {
        // Stream and memory admission retain their original budget-only lock.
        match class {
            BudgetClass::Stream => self.0.streams.acquire(units),
            BudgetClass::QuicMemory => self.0.quic_bytes.acquire(units),
        }
    }
}

struct ConnectionAdmission<'a> {
    scope: &'a Arc<ResourceScope>,
    // Held across the complete application transaction, including rollback.
    limits: RwLockReadGuard<'a, GlobalLimits>,
}

impl ConnectionEffects for ConnectionAdmission<'_> {
    type GlobalReservation = BudgetPermit;
    type Permit = ConnectionPermit;

    fn reserve_global(&mut self) -> Option<BudgetPermit> {
        self.scope.connections.acquire(1)
    }

    fn reserve_peer(&mut self, peer: IpAddr) -> bool {
        let admitted = self
            .scope
            .peers
            .lock()
            .try_acquire(peer, admission_limits(*self.limits).connections_per_peer);
        if !admitted {
            self.scope.peer_rejections.fetch_add(1, Ordering::Relaxed);
        }
        admitted
    }

    fn commit(&mut self, global: BudgetPermit, peer: Option<IpAddr>) -> ConnectionPermit {
        ConnectionPermit {
            _global: global,
            scope: self.scope.clone(),
            peer,
        }
    }

    fn rollback_global(&mut self, global: BudgetPermit) {
        // The peer guard has already been released by reserve_peer.
        drop(global);
    }
}

pub(crate) struct ConnectionPermit {
    _global: BudgetPermit,
    scope: Arc<ResourceScope>,
    peer: Option<IpAddr>,
}

impl ConnectionPermit {
    pub(crate) fn resource_scope(&self) -> &Arc<ResourceScope> {
        &self.scope
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        if let Some(peer) = self.peer {
            self.scope.peers.lock().release(peer);
        }
        // The global reservation drops after peer accounting, as before.
    }
}

#[cfg(test)]
mod tests;
