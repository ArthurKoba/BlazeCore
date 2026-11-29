use core::{
    pin::pin,
    task::{Context, Poll, Waker},
};
use std::sync::{Arc, Mutex};

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Load,
    NetworkSession,
    TrackedCandidate,
    AttachNetwork,
    ReserveListeners,
    ActivateWatches,
    ReleaseCandidate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    ReserveListeners,
}

#[derive(Debug)]
struct Configs;

type Trace = Arc<Mutex<Vec<Event>>>;

#[derive(Debug)]
struct Candidate(Trace);

impl Drop for Candidate {
    fn drop(&mut self) {
        self.0.lock().unwrap().push(Event::ReleaseCandidate);
    }
}

#[derive(Default)]
struct Fixture {
    trace: Trace,
    cancel_at: Option<Event>,
    reservation_fails: bool,
}

impl Fixture {
    fn record(&self, event: Event) {
        self.trace.lock().unwrap().push(event);
    }
}

impl Effects for Fixture {
    type Configs = Configs;
    type Candidate = Candidate;
    type Error = Failure;

    async fn load_configs_unless_shutdown(&mut self) -> Result<Option<Configs>, Failure> {
        self.record(Event::Load);
        Ok((self.cancel_at != Some(Event::Load)).then_some(Configs))
    }

    async fn prepare_network_session(&mut self, _: &Configs) -> Result<(), Failure> {
        self.record(Event::NetworkSession);
        Ok(())
    }

    async fn prepare_tracked_candidate_unless_shutdown(
        &mut self,
        _: Configs,
    ) -> Result<Option<Candidate>, Failure> {
        self.record(Event::TrackedCandidate);
        Ok(
            (self.cancel_at != Some(Event::TrackedCandidate))
                .then(|| Candidate(self.trace.clone())),
        )
    }

    async fn prepare_and_attach_network(&mut self, _: &mut Candidate) -> Result<(), Failure> {
        self.record(Event::AttachNetwork);
        Ok(())
    }

    fn reserve_listeners(&mut self, _: &mut Candidate) -> Result<(), Failure> {
        self.record(Event::ReserveListeners);
        if self.reservation_fails {
            Err(Failure::ReserveListeners)
        } else {
            Ok(())
        }
    }

    fn activate_reload_watches(&mut self, _: &Candidate) {
        self.record(Event::ActivateWatches);
    }
}

fn run(fixture: &mut Fixture) -> Result<Option<Candidate>, Failure> {
    let mut future = pin!(prepare(fixture));
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("all fixture effects complete immediately"),
    }
}

#[test]
fn activates_watches_after_attaching_network_and_reserving_listeners() {
    let mut fixture = Fixture::default();
    let candidate = run(&mut fixture).unwrap().unwrap();
    assert_eq!(
        *fixture.trace.lock().unwrap(),
        [
            Event::Load,
            Event::NetworkSession,
            Event::TrackedCandidate,
            Event::AttachNetwork,
            Event::ReserveListeners,
            Event::ActivateWatches,
        ],
    );
    drop(candidate);
}

#[test]
fn shutdown_stops_preparation_at_either_guarded_stage() {
    let cases = [
        (Event::Load, &[Event::Load][..]),
        (
            Event::TrackedCandidate,
            &[Event::Load, Event::NetworkSession, Event::TrackedCandidate],
        ),
    ];
    for (cancel_at, expected) in cases {
        let mut fixture = Fixture {
            cancel_at: Some(cancel_at),
            ..Fixture::default()
        };
        assert!(run(&mut fixture).unwrap().is_none());
        assert_eq!(fixture.trace.lock().unwrap().as_slice(), expected);
    }
}

#[test]
fn reservation_failure_releases_candidate_without_activating_watches() {
    let mut fixture = Fixture {
        reservation_fails: true,
        ..Fixture::default()
    };
    assert_eq!(run(&mut fixture).unwrap_err(), Failure::ReserveListeners);
    assert_eq!(
        *fixture.trace.lock().unwrap(),
        [
            Event::Load,
            Event::NetworkSession,
            Event::TrackedCandidate,
            Event::AttachNetwork,
            Event::ReserveListeners,
            Event::ReleaseCandidate,
        ],
    );
}
