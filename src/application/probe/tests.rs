use super::*;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Error {
    Timeout,
    Shutdown,
    Epoch,
    Local,
    Remote,
}

#[derive(Default)]
struct Memory {
    invalid: bool,
    revision: u64,
    begun: Vec<bool>,
    history: Vec<Observation>,
    samples: Vec<Option<u16>>,
    events: Vec<&'static str>,
}

struct Recorder(Arc<Mutex<Memory>>);
impl AttemptRecorder<Error> for Recorder {
    type Tickets = u64;
    fn begin(&self, full: bool) -> Result<(), Error> {
        let mut memory = self.0.lock().unwrap();
        memory.events.push("begin");
        if memory.invalid {
            return Err(Error::Epoch);
        }
        memory.begun.push(full);
        Ok(())
    }
    fn capture_tickets(&self) -> u64 {
        let mut memory = self.0.lock().unwrap();
        memory.events.push("capture");
        memory.revision
    }
    fn publish(&self, publication: Option<Publication>, ticket: u64) -> Result<(), Error> {
        let mut memory = self.0.lock().unwrap();
        memory.events.push("publish");
        if memory.invalid {
            return Err(Error::Epoch);
        }
        if let Some(publication) = publication {
            memory.history.push(publication.observation);
            if memory.revision == ticket
                && let AutomaticSample::Replace(sample) = publication.automatic
            {
                memory.samples.push(sample);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Effect {
    None,
    Invalidate,
    ChangeRevision,
}

struct Executor {
    memory: Arc<Mutex<Memory>>,
    result: Mutex<Option<Result<Observation, Failure<Error>>>>,
    effect: Effect,
}
impl ProbeExecutor for Executor {
    type Error = Error;
    fn execute(&self) -> impl Future<Output = Result<Observation, Failure<Error>>> + Send {
        self.memory.lock().unwrap().events.push("execute");
        let result = self.result.lock().unwrap().take().unwrap();
        async move {
            match self.effect {
                Effect::None => {}
                Effect::Invalidate => self.memory.lock().unwrap().invalid = true,
                Effect::ChangeRevision => self.memory.lock().unwrap().revision += 1,
            }
            result
        }
    }
}

enum Boundary {
    Complete,
    Expire,
    Cancel,
}
impl AttemptBoundary<Error> for Boundary {
    async fn wait<F>(&self, _deadline: Instant, operation: F) -> ExecutionOutcome<Error>
    where
        F: Future<Output = Result<Observation, Failure<Error>>> + Send,
    {
        match self {
            Self::Complete => ExecutionOutcome::Completed(operation.await),
            Self::Expire => {
                drop(operation);
                ExecutionOutcome::Expired(Error::Timeout)
            }
            Self::Cancel => {
                drop(operation);
                ExecutionOutcome::Cancelled(Error::Shutdown)
            }
        }
    }
}

fn request(kind: AttemptKind, ranges: &[(u16, u16)]) -> AttemptRequest<'_> {
    AttemptRequest {
        kind,
        deadline: Instant::now(),
        statuses: StatusPolicy::new(ranges),
    }
}

fn executor(memory: &Arc<Mutex<Memory>>, result: Result<Observation, Failure<Error>>) -> Executor {
    Executor {
        memory: memory.clone(),
        result: Mutex::new(Some(result)),
        effect: Effect::None,
    }
}

fn complete<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("fixture must complete without a runtime"),
    }
}

fn healthy() -> Observation {
    Observation {
        delay: 7,
        satisfied: true,
    }
}

#[test]
fn queued_expiry_is_not_evidence_but_full_budget_expiry_records_dead() {
    for kind in [
        AttemptKind::Request { queued: true },
        AttemptKind::Request { queued: false },
        AttemptKind::Automatic,
    ] {
        let memory = Arc::new(Mutex::new(Memory::default()));
        let executor = executor(&memory, Ok(healthy()));
        let recorder = Recorder(memory.clone());
        assert_eq!(
            complete(run_attempt(
                request(kind, &[]),
                &executor,
                &Boundary::Expire,
                &recorder
            )),
            Err(Error::Timeout)
        );
        let memory = memory.lock().unwrap();
        let queued = kind == AttemptKind::Request { queued: true };
        assert_eq!(memory.history.len(), usize::from(!queued));
        assert_eq!(memory.samples.len(), usize::from(!queued));
        assert_eq!(
            memory.begun,
            [kind == AttemptKind::Request { queued: false }]
        );
    }
}

#[test]
fn local_failures_skip_history_and_automatic_health_but_retain_the_error() {
    let memory = Arc::new(Mutex::new(Memory::default()));
    let executor = executor(
        &memory,
        Err(Failure {
            scope: FailureScope::Local,
            error: Error::Local,
        }),
    );
    let recorder = Recorder(memory.clone());
    assert_eq!(
        complete(run_attempt(
            request(AttemptKind::Automatic, &[]),
            &executor,
            &Boundary::Complete,
            &recorder
        )),
        Err(Error::Local)
    );
    let memory = memory.lock().unwrap();
    assert!(memory.history.is_empty());
    assert!(memory.samples.is_empty());
    assert_eq!(memory.events, ["begin", "capture", "execute", "publish"]);
}

#[test]
fn remote_failure_records_dead_and_retains_the_original_error() {
    let memory = Arc::new(Mutex::new(Memory::default()));
    let executor = executor(
        &memory,
        Err(Failure {
            scope: FailureScope::Remote,
            error: Error::Remote,
        }),
    );
    let recorder = Recorder(memory.clone());
    assert_eq!(
        complete(run_attempt(
            request(AttemptKind::Automatic, &[]),
            &executor,
            &Boundary::Complete,
            &recorder
        )),
        Err(Error::Remote)
    );
    let memory = memory.lock().unwrap();
    assert_eq!(memory.history, [Observation::FAILED]);
    assert_eq!(memory.samples, [None]);
}

#[test]
fn explicit_status_mismatch_updates_history_without_automatic_samples() {
    let memory = Arc::new(Mutex::new(Memory::default()));
    let mismatch = Observation {
        delay: 9,
        satisfied: false,
    };
    let executor = executor(&memory, Ok(mismatch));
    let recorder = Recorder(memory.clone());
    assert_eq!(
        complete(run_attempt(
            request(AttemptKind::Request { queued: false }, &[(204, 204)]),
            &executor,
            &Boundary::Complete,
            &recorder
        )),
        Ok(9)
    );
    let memory = memory.lock().unwrap();
    assert_eq!(memory.history, [mismatch]);
    assert!(memory.samples.is_empty());
}

#[test]
fn preflight_and_cancelled_boundaries_never_publish() {
    let memory = Arc::new(Mutex::new(Memory::default()));
    memory.lock().unwrap().invalid = true;
    let executor = executor(&memory, Ok(healthy()));
    let recorder = Recorder(memory.clone());
    assert_eq!(
        complete(run_attempt(
            request(AttemptKind::Automatic, &[]),
            &executor,
            &Boundary::Complete,
            &recorder
        )),
        Err(Error::Epoch)
    );
    assert_eq!(memory.lock().unwrap().events, ["begin"]);
    memory.lock().unwrap().invalid = false;
    assert_eq!(
        complete(run_attempt(
            request(AttemptKind::Automatic, &[]),
            &executor,
            &Boundary::Cancel,
            &recorder
        )),
        Err(Error::Shutdown)
    );
    assert!(memory.lock().unwrap().history.is_empty());
    assert!(!memory.lock().unwrap().events.contains(&"publish"));
}

#[test]
fn publication_fence_rejects_generation_changed_during_execution() {
    let memory = Arc::new(Mutex::new(Memory::default()));
    let mut executor = executor(&memory, Ok(healthy()));
    executor.effect = Effect::Invalidate;
    let recorder = Recorder(memory.clone());
    assert_eq!(
        complete(run_attempt(
            request(AttemptKind::Automatic, &[]),
            &executor,
            &Boundary::Complete,
            &recorder
        )),
        Err(Error::Epoch)
    );
    assert!(memory.lock().unwrap().history.is_empty());
}

#[test]
fn changed_revision_discards_automatic_sample_but_keeps_history() {
    let memory = Arc::new(Mutex::new(Memory::default()));
    let mut executor = executor(&memory, Ok(healthy()));
    executor.effect = Effect::ChangeRevision;
    let recorder = Recorder(memory.clone());
    assert_eq!(
        complete(run_attempt(
            request(AttemptKind::Automatic, &[]),
            &executor,
            &Boundary::Complete,
            &recorder
        )),
        Ok(7)
    );
    let memory = memory.lock().unwrap();
    assert_eq!(memory.history, [healthy()]);
    assert!(memory.samples.is_empty());
}

struct PendingOperation(Arc<Mutex<Memory>>);
impl Future for PendingOperation {
    type Output = Result<Observation, Failure<Error>>;
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Pending
    }
}
impl Drop for PendingOperation {
    fn drop(&mut self) {
        self.0.lock().unwrap().events.push("operation dropped");
    }
}
struct PendingExecutor(Arc<Mutex<Memory>>);
impl ProbeExecutor for PendingExecutor {
    type Error = Error;
    fn execute(&self) -> impl Future<Output = Result<Observation, Failure<Error>>> + Send {
        PendingOperation(self.0.clone())
    }
}

#[test]
fn cancellation_drops_inline_operation_before_caller_releases_admission() {
    let memory = Arc::new(Mutex::new(Memory::default()));
    let executor = PendingExecutor(memory.clone());
    let recorder = Recorder(memory.clone());
    {
        let mut future = std::pin::pin!(run_attempt(
            request(AttemptKind::Automatic, &[]),
            &executor,
            &Boundary::Complete,
            &recorder
        ));
        let mut context = Context::from_waker(Waker::noop());
        assert!(future.as_mut().poll(&mut context).is_pending());
    }
    memory.lock().unwrap().events.push("admission released");
    let memory = memory.lock().unwrap();
    assert!(memory.history.is_empty());
    assert!(
        memory
            .events
            .ends_with(&["operation dropped", "admission released"])
    );
}

#[test]
fn successful_attempt_returns_delay_after_fenced_publication() {
    let memory = Arc::new(Mutex::new(Memory::default()));
    let executor = executor(&memory, Ok(healthy()));
    let recorder = Recorder(memory.clone());
    assert_eq!(
        complete(run_attempt(
            request(AttemptKind::Request { queued: false }, &[]),
            &executor,
            &Boundary::Complete,
            &recorder
        )),
        Ok(7)
    );
    let memory = memory.lock().unwrap();
    assert_eq!(memory.history, [healthy()]);
    assert_eq!(memory.samples, [Some(7)]);
}
