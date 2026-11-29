//! Synchronous admission transactions. The adapter owns locks and reservations.
use core::net::IpAddr;

use blazecore_domain::resources::canonical_peer;

pub trait ConnectionEffects {
    type GlobalReservation;
    type Permit;

    fn reserve_global(&mut self) -> Option<Self::GlobalReservation>;
    fn reserve_peer(&mut self, peer: IpAddr) -> bool;
    fn commit(&mut self, global: Self::GlobalReservation, peer: Option<IpAddr>) -> Self::Permit;
    fn rollback_global(&mut self, global: Self::GlobalReservation);
}

/// The caller holds its limits read guard for the entire transaction.
/// Failed peer admission rolls back the global reservation before returning.
pub fn connection<E: ConnectionEffects>(
    effects: &mut E,
    peer: Option<IpAddr>,
) -> Option<E::Permit> {
    let global = effects.reserve_global()?;
    let peer = peer.map(canonical_peer);
    if let Some(peer) = peer
        && !effects.reserve_peer(peer)
    {
        effects.rollback_global(global);
        return None;
    }
    Some(effects.commit(global, peer))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetClass {
    Stream,
    QuicMemory,
}

#[derive(Debug, Clone, Copy)]
pub enum BudgetRequest {
    Stream,
    QuicMemory(usize),
}

pub trait BudgetEffects {
    type Reservation;
    fn reserve(&self, class: BudgetClass, units: usize) -> Option<Self::Reservation>;
}

/// Even a zero-byte request reaches accounting: a reduced cap can reject it
/// while existing reservations exceed the new cap.
pub fn budget<E: BudgetEffects>(effects: &E, request: BudgetRequest) -> Option<E::Reservation> {
    let (class, units) = match request {
        BudgetRequest::Stream => (BudgetClass::Stream, 1),
        BudgetRequest::QuicMemory(bytes) => (BudgetClass::QuicMemory, bytes),
    };
    effects.reserve(class, units)
}

#[cfg(test)]
mod tests;
