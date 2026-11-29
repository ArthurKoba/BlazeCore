//! Runtime synchronization, revision tickets and cancellation adapters.
use std::future::Future;
use std::io;
use std::time::Instant;

use blazecore_application::probe::{
    AttemptBoundary, AttemptRecorder, AutomaticSample, ExecutionOutcome, Failure, Publication,
};
use blazecore_domain::probe::Observation;
use tokio_util::sync::CancellationToken;

use super::{
    ControlRuntime, Generation, ProbeKind, ProbeQuery, generation_changed, with_probe_epoch,
};
use crate::control::url_test::AutomaticGroup;

pub(super) struct TokioBoundary<'a> {
    pub(super) runtime: &'a ControlRuntime,
    pub(super) epoch: &'a CancellationToken,
}

impl AttemptBoundary<io::Error> for TokioBoundary<'_> {
    async fn wait<F>(&self, deadline: Instant, operation: F) -> ExecutionOutcome<io::Error>
    where
        F: Future<Output = Result<Observation, Failure<io::Error>>> + Send,
    {
        tokio::select! {
            biased;
            _ = self.runtime.shutdown.cancelled() => ExecutionOutcome::Cancelled(
                io::Error::new(io::ErrorKind::Interrupted, "controller stopped")
            ),
            _ = self.epoch.cancelled() => ExecutionOutcome::Cancelled(generation_changed()),
            _result = tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), operation) => {
                match _result {
                    Ok(result) => ExecutionOutcome::Completed(result),
                    Err(_) => ExecutionOutcome::Expired(
                        io::Error::new(io::ErrorKind::TimedOut, "Timeout")
                    ),
                }
            }
        }
    }
}

pub(super) struct GenerationRecorder<'a> {
    pub(super) runtime: &'a ControlRuntime,
    pub(super) generation: &'a Generation,
    pub(super) name: &'a str,
    pub(super) query: &'a ProbeQuery,
    pub(super) epoch: &'a CancellationToken,
    pub(super) kind: ProbeKind<'a>,
}

impl<'a> AttemptRecorder<io::Error> for GenerationRecorder<'a> {
    type Tickets = Vec<(&'a AutomaticGroup, u64)>;

    fn begin(&self, full_budget_request: bool) -> io::Result<()> {
        with_probe_epoch(self.runtime, self.generation, self.epoch, || {
            if full_budget_request {
                self.generation.probes.record_full_budget_attempt(
                    self.name,
                    self.query,
                    &self.generation.catalog.selection.automatic,
                );
            }
        })
    }

    fn capture_tickets(&self) -> Self::Tickets {
        match &self.kind {
            ProbeKind::Request { .. } => self
                .generation
                .catalog
                .selection
                .automatic
                .tickets(self.name, self.query.url.as_str()),
            ProbeKind::Automatic(group) => vec![(*group, group.revision())],
        }
    }

    fn publish(&self, publication: Option<Publication>, tickets: Self::Tickets) -> io::Result<()> {
        with_probe_epoch(self.runtime, self.generation, self.epoch, || {
            if let Some(publication) = publication {
                let observation = publication.observation;
                self.generation.probes.record(
                    self.name,
                    self.query.url.as_str(),
                    observation.delay,
                    observation.satisfied,
                );
                if let AutomaticSample::Replace(delay) = publication.automatic {
                    for (group, revision) in tickets {
                        group.record_if_current(self.name, revision, delay);
                    }
                }
            }
        })
    }
}
