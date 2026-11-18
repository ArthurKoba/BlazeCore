use std::{collections::VecDeque, io, sync::Arc, time::Duration};

use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};

use super::{Lease, xmux};
use crate::tcp::carrier_dialer::{CarrierDialer, RouteKey};

pub(super) struct Pool {
    permits: Arc<Semaphore>,
    idle: parking_lot::Mutex<VecDeque<IdleUpload>>,
    idle_timeout: Duration,
}

struct IdleUpload {
    // Retain the selected chain for as long as the route identity is in the cache.
    dialer: Arc<dyn CarrierDialer>,
    lane: Lease,
    since: Instant,
}

impl IdleUpload {
    fn matches(&self, route: &RouteKey, client: &Arc<xmux::Reuse>) -> bool {
        self.dialer.route_key() == route && Arc::ptr_eq(&self.lane.logical, client)
    }

    fn valid(&self, timeout: Duration) -> bool {
        self.since.elapsed() < timeout && self.lane.carrier.reusable_h1()
    }
}

impl Pool {
    pub(super) fn new(limit: usize, idle_timeout: Duration) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(limit)),
            idle: Default::default(),
            idle_timeout,
        }
    }

    pub(super) fn reserve(
        &self,
        count: u32,
        upload: Option<(&RouteKey, &Arc<xmux::Reuse>)>,
    ) -> io::Result<(OwnedSemaphorePermit, Option<Lease>)> {
        let mut idle = self.idle.lock();
        let cached = upload.and_then(|(route, client)| self.take_from(&mut idle, route, client));
        let count = count - u32::from(cached.is_some());
        loop {
            if let Ok(permits) = self.permits.clone().try_acquire_many_owned(count) {
                return Ok((permits, cached.map(|entry| entry.lane)));
            }
            if idle.pop_front().is_none() {
                // Restore a viable cached upload when the other leg could not be admitted.
                if let Some(entry) = cached {
                    idle.push_back(entry);
                }
                return Err(crate::resources::exhausted());
            }
        }
    }

    fn take_from(
        &self,
        idle: &mut VecDeque<IdleUpload>,
        route: &RouteKey,
        client: &Arc<xmux::Reuse>,
    ) -> Option<IdleUpload> {
        idle.retain(|entry| entry.valid(self.idle_timeout));
        let index = idle
            .iter()
            .rposition(|entry| entry.matches(route, client))?;
        idle.remove(index)
    }

    pub(super) fn take(&self, route: &RouteKey, client: &Arc<xmux::Reuse>) -> Option<Lease> {
        self.take_from(&mut self.idle.lock(), route, client)
            .map(|entry| entry.lane)
    }

    pub(super) fn put(&self, dialer: Arc<dyn CarrierDialer>, lane: Lease) {
        if lane.carrier.reusable_h1() && lane.logical.keep_idle() {
            self.idle.lock().push_back(IdleUpload {
                dialer,
                lane,
                since: Instant::now(),
            });
        }
    }

    pub(super) fn prune(&self) {
        self.idle
            .lock()
            .retain(|entry| entry.valid(self.idle_timeout) && entry.lane.logical.keep_idle());
    }
}
