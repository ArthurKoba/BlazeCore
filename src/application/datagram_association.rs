//! Establish a pending datagram association with accounting before storage.
use blazecore_domain::datagram_association::{BlockCache, PACKET, RELAY_CHANNEL_CAPACITY, ROUTER};

/// Reserve real accounting capacity. The adapter still owns its packet bytes,
/// the stream, and the FIFO queues that hold them.
pub trait StartupBudget {
    type Permit;

    fn reserve_stream(&mut self) -> Option<Self::Permit>;
    fn reserve_slot(&mut self) -> Option<Self::Permit>;
    fn reserve_bytes(&mut self, bytes: usize) -> Option<Self::Permit>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupPressure {
    AssociationQueueFull,
    SlotsFull,
    BytesFull,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartRejected {
    CachedBlock,
    StreamQuota,
    Startup(StartupPressure),
}

pub struct StartupReservation<P> {
    pub slot: P,
    pub bytes: P,
}

pub struct StartAdmission<P> {
    pub route: PendingRoute,
    pub stream: P,
    pub packet: StartupReservation<P>,
}

/// Check new-destination capacity before preparing or classifying the datagram.
/// Keep the live quota read conditional on there being a free create slot.
pub fn has_create_capacity(
    active: usize,
    pending: usize,
    destination_limit: impl FnOnce() -> Option<usize>,
) -> bool {
    pending < ROUTER.pending_creates
        && destination_limit().is_none_or(|limit| active.saturating_add(pending) < limit)
}

/// Look up a cacheable policy before touching budgets, then reserve the
/// association, slot, and bytes in order. No packet has been copied on return.
pub fn admit_start<B: StartupBudget>(
    cache: BlockCache,
    cached_block: impl FnOnce() -> bool,
    bytes: usize,
    budget: &mut B,
) -> Result<StartAdmission<B::Permit>, StartRejected> {
    if cache.eligible() && cached_block() {
        return Err(StartRejected::CachedBlock);
    }
    let stream = budget.reserve_stream().ok_or(StartRejected::StreamQuota)?;
    let packet = reserve_packet(bytes, budget).map_err(StartRejected::Startup)?;
    Ok(StartAdmission {
        route: PendingRoute::new(cache),
        stream,
        packet,
    })
}

/// Reserve one more packet behind the packets already retained for this
/// association. A full per-association queue is distinct from global pressure.
pub fn retain_pending<B: StartupBudget>(
    retained: usize,
    bytes: usize,
    budget: &mut B,
) -> Result<StartupReservation<B::Permit>, StartupPressure> {
    if retained >= ROUTER.startup_packets_per_create {
        return Err(StartupPressure::AssociationQueueFull);
    }
    reserve_packet(bytes, budget)
}

/// Reserve shared startup storage before materializing even an empty packet.
pub fn reserve_packet<B: StartupBudget>(
    bytes: usize,
    budget: &mut B,
) -> Result<StartupReservation<B::Permit>, StartupPressure> {
    let slot = budget.reserve_slot().ok_or(StartupPressure::SlotsFull)?;
    let bytes = budget
        .reserve_bytes(bytes)
        .ok_or(StartupPressure::BytesFull)?;
    Ok(StartupReservation { slot, bytes })
}

/// Admit a relay before allocating its two bounded transport channels. The
/// adapter carries the returned permit for the relay lifetime and owns launch.
pub fn open_relay<P, T>(
    reserve_stream: impl FnOnce() -> Option<P>,
    open_channels: impl FnOnce(usize) -> T,
) -> Option<(P, T)> {
    let permit = reserve_stream()?;
    let channels = open_channels(RELAY_CHANNEL_CAPACITY);
    Some((permit, channels))
}

/// Keep the queue charge with the payload through both packet upload queues.
/// The caller compacts or moves the packet only after the charge succeeds.
pub fn retain_packet<P, T>(
    wire_bytes: usize,
    reserve_bytes: impl FnOnce(usize) -> Option<P>,
    retain: impl FnOnce() -> T,
) -> Option<(P, T)> {
    let permit = reserve_bytes(PACKET.queued_bytes(wire_bytes))?;
    Some((permit, retain()))
}

/// Enforce the per-session limit before consuming a shared destination slot.
pub fn admit_packet_destination<P>(
    active: usize,
    limit: Option<usize>,
    reserve_slot: impl FnOnce() -> Option<P>,
) -> Option<P> {
    if !PACKET.permits_destination(active, limit) {
        return None;
    }
    reserve_slot()
}

/// Replace the cache flag on the pending request, without another index or a
/// second copy of the looked-up destination.
pub struct PendingRoute {
    cache: BlockCache,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupFailure {
    PolicyBlock,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupCompletion {
    Connected { cancelled: bool },
    Failed(SetupFailure),
    Abandoned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupResolution {
    Activate,
    ActivateThenCancel,
    Discard { cache_block: bool },
}

impl PendingRoute {
    pub fn new(cache: BlockCache) -> Self {
        Self { cache }
    }

    pub fn resolve(self, completion: SetupCompletion) -> SetupResolution {
        match completion {
            SetupCompletion::Connected { cancelled: false } => SetupResolution::Activate,
            SetupCompletion::Connected { cancelled: true } => SetupResolution::ActivateThenCancel,
            SetupCompletion::Failed(failure) => SetupResolution::Discard {
                cache_block: self.cache.eligible() && failure == SetupFailure::PolicyBlock,
            },
            SetupCompletion::Abandoned => SetupResolution::Discard { cache_block: false },
        }
    }
}

#[cfg(test)]
mod tests;
