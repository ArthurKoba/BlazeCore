//! One admitted probe attempt. Scheduling, wire I/O and synchronization are adapters.
use std::future::Future;
use std::time::Instant;

use blazecore_domain::probe::{Observation, StatusPolicy};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptKind {
    Request { queued: bool },
    Automatic,
}

impl AttemptKind {
    fn full_budget_request(self) -> bool {
        self == Self::Request { queued: false }
    }
    fn shortened_budget(self) -> bool {
        self == Self::Request { queued: true }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AttemptRequest<'a> {
    pub kind: AttemptKind,
    pub deadline: Instant,
    pub statuses: StatusPolicy<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureScope {
    Local,
    Remote,
}

#[derive(Debug)]
pub struct Failure<E> {
    pub scope: FailureScope,
    pub error: E,
}

pub enum ExecutionOutcome<E> {
    Completed(Result<Observation, Failure<E>>),
    Expired(E),
    Cancelled(E),
}

pub trait ProbeExecutor: Sync {
    type Error: Send;
    fn execute(&self) -> impl Future<Output = Result<Observation, Failure<Self::Error>>> + Send;
}

/// Supplies runtime-specific deadline and cancellation behavior, polling I/O inline.
pub trait AttemptBoundary<E: Send>: Sync {
    fn wait<F>(
        &self,
        deadline: Instant,
        operation: F,
    ) -> impl Future<Output = ExecutionOutcome<E>> + Send
    where
        F: Future<Output = Result<Observation, Failure<E>>> + Send;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutomaticSample {
    Unchanged,
    Replace(Option<u16>),
}

#[derive(Debug, Clone, Copy)]
pub struct Publication {
    pub observation: Observation,
    pub automatic: AutomaticSample,
}

impl Publication {
    fn new(observation: Observation, statuses: StatusPolicy<'_>) -> Self {
        Self {
            observation,
            automatic: if statuses.is_unrestricted() {
                AutomaticSample::Replace(observation.automatic_sample())
            } else {
                AutomaticSample::Unchanged
            },
        }
    }
}

/// Publication must validate generation/epoch and apply effects atomically.
/// A None publication still validates the fence, without changing history or health.
pub trait AttemptRecorder<E>: Sync {
    type Tickets: Send;
    fn begin(&self, full_budget_request: bool) -> Result<(), E>;
    fn capture_tickets(&self) -> Self::Tickets;
    fn publish(&self, publication: Option<Publication>, tickets: Self::Tickets) -> Result<(), E>;
}

pub async fn run_attempt<X, B, R>(
    request: AttemptRequest<'_>,
    executor: &X,
    boundary: &B,
    recorder: &R,
) -> Result<u16, X::Error>
where
    X: ProbeExecutor,
    B: AttemptBoundary<X::Error>,
    R: AttemptRecorder<X::Error>,
{
    recorder.begin(request.kind.full_budget_request())?;
    let tickets = recorder.capture_tickets();
    let result = match boundary.wait(request.deadline, executor.execute()).await {
        ExecutionOutcome::Completed(result) => result,
        ExecutionOutcome::Expired(error) if request.kind.shortened_budget() => return Err(error),
        ExecutionOutcome::Expired(error) => Err(Failure {
            scope: FailureScope::Remote,
            error,
        }),
        ExecutionOutcome::Cancelled(error) => return Err(error),
    };
    let observation = match &result {
        Ok(observation) => Some(*observation),
        Err(failure) if failure.scope == FailureScope::Remote => Some(Observation::FAILED),
        Err(_) => None,
    };
    recorder.publish(
        observation.map(|value| Publication::new(value, request.statuses)),
        tickets,
    )?;
    result
        .map(|observation| observation.delay)
        .map_err(|failure| failure.error)
}

#[cfg(test)]
mod tests;
