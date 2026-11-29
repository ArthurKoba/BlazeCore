//! Tokio polling, semaphore acquisition, and generation-fence adapters.
use std::io;
use std::sync::atomic::Ordering;
use std::time::Instant;

use blazecore_application::probe::AttemptKind;
use blazecore_application::probe_scheduler::{
    Admission, Admitted, AutomaticGroup as ScheduledGroup, ProbeEffects, ScheduledAttempt,
    WindowWork, WorkWindow,
};
use futures::StreamExt;
use tokio::sync::SemaphorePermit;
use tokio_util::sync::CancellationToken;

use super::{
    ControlRuntime, Generation, ProbeKind, ProbeQuery, acquire_probe, probe_until, with_probe_epoch,
};
use crate::control::url_test::AutomaticGroup;

pub(super) struct FuturesWindow;

impl WorkWindow for FuturesWindow {
    async fn drive<J, W, O>(&self, limit: usize, mut jobs: J, work: &W, mut observed: O)
    where
        J: Iterator<Item = (usize, usize)> + Send,
        W: WindowWork,
        O: FnMut(W::Output) + Send,
    {
        let mut pending = futures::stream::FuturesUnordered::new();
        loop {
            while pending.len() < limit {
                let Some((ordinal, member)) = jobs.next() else {
                    break;
                };
                pending.push(work.run(ordinal, member));
            }
            let Some(output) = pending.next().await else {
                return;
            };
            observed(output);
        }
    }
}

pub(super) struct TokioRound<'a> {
    pub(super) runtime: &'a ControlRuntime,
    pub(super) generation: &'a Generation,
    pub(super) members: &'a [String],
    pub(super) query: &'a ProbeQuery,
    pub(super) epoch: &'a CancellationToken,
    pub(super) automatic: Option<&'a AutomaticGroup>,
}

impl<'a> ProbeEffects for TokioRound<'a> {
    type Permit = SemaphorePermit<'a>;
    type Error = io::Error;

    fn sample_time(&self) -> Instant {
        tokio::time::Instant::now().into_std()
    }

    fn activating(&self) -> bool {
        self.runtime.activating.load(Ordering::Acquire)
    }

    async fn admit(&self, admission: Admission) -> Admitted<Self::Permit> {
        let runtime = self.runtime;
        match admission {
            Admission::Request { deadline } => {
                tokio::select! {
                    biased;
                    _ = self.epoch.cancelled() => Admitted::Unavailable,
                    _ = runtime.shutdown.cancelled() => Admitted::Unavailable,
                    _result = acquire_probe(runtime, deadline.into()) => match _result {
                        Ok((permit, waited)) => Admitted::Acquired { permit, waited },
                        Err(_) => Admitted::Unavailable,
                    },
                }
            }
            Admission::Automatic => {
                tokio::select! {
                    biased;
                    _ = runtime.shutdown.cancelled() => Admitted::Unavailable,
                    _ = self.epoch.cancelled() => Admitted::Unavailable,
                    _result = runtime.probes.acquire() => match _result {
                        Ok(permit) => Admitted::Acquired { permit, waited: false },
                        Err(_) => Admitted::Unavailable,
                    },
                }
            }
        }
    }

    async fn attempt(&self, member: usize, timing: ScheduledAttempt) -> io::Result<u16> {
        let kind = match timing.kind {
            AttemptKind::Request { queued } => ProbeKind::Request { queued },
            AttemptKind::Automatic => {
                ProbeKind::Automatic(self.automatic.expect("automatic work has a group"))
            }
        };
        probe_until(
            self.runtime,
            self.generation,
            &self.members[member],
            self.query,
            timing.deadline.into(),
            self.epoch,
            kind,
        )
        .await
    }

    fn round_is_current(&self) -> bool {
        with_probe_epoch(self.runtime, self.generation, self.epoch, || ()).is_ok()
    }
}

impl ScheduledGroup for AutomaticGroup {
    fn open_check(&self, sampled_at: Instant) -> Option<std::ops::Range<usize>> {
        self.due_members(sampled_at.into())
    }

    fn cancel_check(&self) {
        AutomaticGroup::cancel_check(self);
    }
}
