//! One event source and publication fence for each runtime's outbound network path.
use std::future::Future;
use std::io;
#[cfg(any(test, target_os = "linux", windows))]
use std::sync::{Arc, atomic::Ordering};

use tokio::sync::watch;

#[cfg(any(test, target_os = "linux", windows))]
use crate::atomic::AtomicU64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Observation {
    #[default]
    Unavailable,
    Watching,
    #[cfg(windows)]
    Degraded,
    #[cfg(windows)]
    Reconciling {
        degraded: bool,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NetworkCheckpoint {
    observer: u64,
    revision: u64,
    observation: Observation,
}

impl NetworkCheckpoint {
    pub(crate) fn cacheable(self) -> bool {
        self.observation == Observation::Watching
    }

    fn can_select(self) -> bool {
        #[cfg(windows)]
        if matches!(self.observation, Observation::Reconciling { .. }) {
            return false;
        }
        true
    }
}

#[derive(Clone, Debug)]
pub(crate) struct NetworkRevision {
    state: watch::Sender<NetworkCheckpoint>,
    #[cfg(any(test, target_os = "linux", windows))]
    next_observer: Arc<AtomicU64>,
}

impl Default for NetworkRevision {
    fn default() -> Self {
        Self {
            state: watch::Sender::new(NetworkCheckpoint::default()),
            #[cfg(any(test, target_os = "linux", windows))]
            next_observer: Arc::new(AtomicU64::new(1)),
        }
    }
}

impl NetworkRevision {
    pub(crate) fn checkpoint(&self) -> NetworkCheckpoint {
        *self.state.borrow()
    }

    #[cfg(any(test, target_os = "linux", windows))]
    pub(crate) fn observer(&self) -> NetworkObserver {
        NetworkObserver {
            owner: self.clone(),
            id: self.next_observer.fetch_add(1, Ordering::Relaxed),
        }
    }

    #[cfg(test)]
    pub(crate) fn monitor_started(&self) {
        self.observer().start();
    }

    #[cfg(test)]
    pub(crate) fn advance(&self) {
        let id = self.checkpoint().observer;
        NetworkObserver {
            owner: self.clone(),
            id,
        }
        .advance();
    }

    #[cfg(any(
        target_os = "android",
        target_os = "ios",
        all(target_os = "macos", feature = "ffi"),
        all(test, unix, feature = "ffi")
    ))]
    pub(crate) fn embedded_path_changed(&self) {
        self.state.send_modify(|current| {
            current.revision = current.revision.wrapping_add(1);
            current.observation = Observation::Watching;
        });
    }

    #[cfg(all(any(unix, windows), any(feature = "wireguard", feature = "amneziawg")))]
    pub(crate) async fn changed_from(&self, checkpoint: NetworkCheckpoint) {
        let _ = self
            .state
            .subscribe()
            .wait_for(|current| *current != checkpoint)
            .await;
    }

    pub(crate) fn if_current<T>(
        &self,
        expected: NetworkCheckpoint,
        effect: impl FnOnce() -> T,
    ) -> io::Result<T> {
        let current = self.state.borrow();
        if *current != expected || !current.can_select() {
            return Err(network_changed());
        }
        // The watch read guard serializes this synchronous publication with a network event.
        Ok(effect())
    }

    pub(crate) async fn while_current<T>(
        &self,
        expected: NetworkCheckpoint,
        work: impl Future<Output = T>,
    ) -> io::Result<T> {
        let mut observed = self.state.subscribe();
        self.if_current(expected, || ())?;
        tokio::select! {
            biased;
            _event = observed.changed() => Err(network_changed()),
            _result = work => self.if_current(expected, || _result),
        }
    }
}

#[derive(Clone, Debug)]
#[cfg(any(test, target_os = "linux", windows))]
pub(crate) struct NetworkObserver {
    owner: NetworkRevision,
    id: u64,
}

#[cfg(any(test, target_os = "linux", windows))]
impl NetworkObserver {
    pub(crate) fn start(&self) {
        self.activate(Observation::Watching);
    }

    #[cfg(windows)]
    pub(crate) fn start_degraded(&self) {
        self.activate(Observation::Degraded);
    }

    fn activate(&self, observation: Observation) {
        self.owner.state.send_if_modified(|current| {
            if self.id <= current.observer {
                return false;
            }
            current.observer = self.id;
            current.revision = current.revision.wrapping_add(1);
            current.observation = observation;
            true
        });
    }

    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn stop(&self) {
        self.change(|current| {
            current.observation = Observation::Unavailable;
            true
        });
    }

    pub(crate) fn advance(&self) {
        self.change(|_| true);
    }

    #[cfg(windows)]
    pub(crate) fn checkpoint(&self) -> NetworkCheckpoint {
        self.owner.checkpoint()
    }

    #[cfg(windows)]
    pub(crate) fn begin_reconcile(&self) {
        self.change(|current| {
            current.mark_reconciling();
            true
        });
    }

    #[cfg(windows)]
    pub(crate) fn begin_reconcile_if_current(
        &self,
        before: NetworkCheckpoint,
    ) -> Option<NetworkCheckpoint> {
        let mut checkpoint = None;
        self.owner.state.send_if_modified(|current| {
            if self.id != current.observer
                || *current != before
                || current.observation == Observation::Unavailable
            {
                return false;
            }
            let changed = current.mark_reconciling();
            if changed {
                current.revision = current.revision.wrapping_add(1);
            }
            checkpoint = Some(*current);
            changed
        });
        checkpoint
    }

    #[cfg(windows)]
    pub(crate) fn finish_reconcile(&self, before: NetworkCheckpoint) {
        self.change(|current| {
            if *current == before
                && let Observation::Reconciling { degraded } = current.observation
            {
                current.observation = if degraded {
                    Observation::Degraded
                } else {
                    Observation::Watching
                };
                return true;
            }
            false
        });
    }

    #[cfg(windows)]
    pub(crate) fn with_binding_checkpoint<T>(
        &self,
        expected: NetworkCheckpoint,
        effect: impl FnOnce() -> T,
    ) -> Option<T> {
        let current = self.owner.state.borrow();
        if current.observer != self.id
            || *current != expected
            || current.observation == Observation::Unavailable
        {
            return None;
        }
        Some(effect())
    }

    fn change(&self, update: impl FnOnce(&mut NetworkCheckpoint) -> bool) {
        self.owner.state.send_if_modified(|current| {
            if self.id != current.observer
                || current.observation == Observation::Unavailable
                || !update(current)
            {
                return false;
            }
            current.revision = current.revision.wrapping_add(1);
            true
        });
    }
}

#[cfg(windows)]
impl NetworkCheckpoint {
    fn mark_reconciling(&mut self) -> bool {
        if matches!(self.observation, Observation::Reconciling { .. }) {
            return false;
        }
        self.observation = Observation::Reconciling {
            degraded: self.observation == Observation::Degraded,
        };
        true
    }
}

fn network_changed() -> io::Error {
    io::Error::new(
        io::ErrorKind::Interrupted,
        "outbound network changed during automatic profile selection",
    )
}

#[cfg(all(test, windows))]
mod tests;
