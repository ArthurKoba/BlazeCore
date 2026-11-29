use super::*;
use std::task::{Context as TaskContext, Poll, Waker};

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Phase(SetupPhase),
    Prepare,
    EarlyAck,
    Inspect,
    Evaluate,
    Connect,
    FinalAck,
    EarlyData,
    Prefix(Vec<u8>),
    Failure,
    Cleanup,
}
struct Route {
    prefix: Vec<u8>,
    disposition: Disposition,
}
struct Fake {
    timing: RouteBudgetStart,
    optimistic: bool,
    blocked: bool,
    fail: Option<SetupStage>,
    events: Vec<Event>,
}
impl Fake {
    fn new(timing: RouteBudgetStart) -> Self {
        Self {
            timing,
            optimistic: false,
            blocked: false,
            fail: None,
            events: Vec::new(),
        }
    }
    fn check(&self, stage: SetupStage) -> Result<(), &'static str> {
        if self.fail == Some(stage) {
            Err("injected failure")
        } else {
            Ok(())
        }
    }
}
impl PhaseBoundary for Fake {
    fn begin_phase(&mut self, phase: SetupPhase) {
        self.events.push(Event::Phase(phase));
    }
}
impl Context for Fake {
    type Prepared = Vec<u8>;
    type Inspected = Vec<u8>;
    type Route = Route;
    type Connected = Route;
    type Error = &'static str;
    fn route_budget_start(&self) -> RouteBudgetStart {
        self.timing
    }
    fn prepare(&mut self) -> Result<Self::Prepared, Self::Error> {
        self.events.push(Event::Prepare);
        self.check(SetupStage::Prepare)?;
        Ok(b"prefix".to_vec())
    }
    fn needs_early_ack(&self, _: &Self::Prepared) -> bool {
        self.optimistic
    }
    async fn early_ack(&mut self) -> Result<(), Self::Error> {
        self.events.push(Event::EarlyAck);
        self.check(SetupStage::EarlyAck)
    }
    async fn inspect(&mut self, prepared: Self::Prepared) -> Result<Self::Inspected, Self::Error> {
        self.events.push(Event::Inspect);
        self.check(SetupStage::Inspect)?;
        Ok(prepared)
    }
    async fn evaluate_route(
        &mut self,
        inspected: Self::Inspected,
    ) -> Result<Self::Route, Self::Error> {
        self.events.push(Event::Evaluate);
        self.check(SetupStage::Evaluate)?;
        Ok(Route {
            prefix: inspected,
            disposition: if self.blocked {
                Disposition::Blocked
            } else {
                Disposition::Forward
            },
        })
    }
    fn disposition(&self, route: &Self::Route) -> Disposition {
        route.disposition
    }
    async fn acquire(&mut self, route: Self::Route) -> Result<Self::Connected, Self::Error> {
        self.events.push(Event::Connect);
        self.check(SetupStage::Connect)?;
        Ok(route)
    }
    async fn final_ack(&mut self, _: &mut Self::Connected) -> Result<(), Self::Error> {
        self.events.push(Event::FinalAck);
        self.check(SetupStage::FinalAck)
    }
    async fn initial_data(&mut self, connected: &mut Self::Connected) -> Result<(), Self::Error> {
        self.events.push(Event::EarlyData);
        self.check(SetupStage::InitialData)?;
        self.events
            .push(Event::Prefix(std::mem::take(&mut connected.prefix)));
        Ok(())
    }
    async fn failure_reply(&mut self, _: Failure<'_, Self::Error>) -> Result<(), Self::Error> {
        self.events.push(Event::Failure);
        self.check(SetupStage::FailureReply)
    }
    async fn cleanup(&mut self) {
        self.events.push(Event::Cleanup);
    }
}
fn run(context: &mut Fake) -> Result<Option<Route>, SetupError<&'static str>> {
    let mut future = std::pin::pin!(setup(context));
    match future
        .as_mut()
        .poll(&mut TaskContext::from_waker(Waker::noop()))
    {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("fake effect unexpectedly suspended"),
    }
}
#[test]
fn both_time_profiles_share_one_route_phase_then_a_fresh_connect_phase() {
    for timing in [
        RouteBudgetStart::BeforePrepare,
        RouteBudgetStart::AfterEarlyAck,
    ] {
        let mut context = Fake::new(timing);
        context.optimistic = true;
        let result = run(&mut context).unwrap().unwrap();
        assert!(result.prefix.is_empty());
        let mut expected = vec![Event::Prepare, Event::EarlyAck];
        if timing == RouteBudgetStart::BeforePrepare {
            expected.insert(0, Event::Phase(SetupPhase::Route));
        } else {
            expected.push(Event::Phase(SetupPhase::Route));
        }
        expected.extend([
            Event::Inspect,
            Event::Evaluate,
            Event::Phase(SetupPhase::Connect),
            Event::Connect,
            Event::EarlyData,
            Event::Prefix(b"prefix".to_vec()),
        ]);
        assert_eq!(context.events, expected);
    }
}
#[test]
fn partial_optimistic_write_commits_before_any_failure_can_be_reported() {
    let mut context = Fake::new(RouteBudgetStart::BeforePrepare);
    context.optimistic = true;
    context.fail = Some(SetupStage::EarlyAck);
    assert_eq!(run(&mut context).err().unwrap().stage, SetupStage::EarlyAck);
    assert_eq!(
        context.events,
        [
            Event::Phase(SetupPhase::Route),
            Event::Prepare,
            Event::EarlyAck,
            Event::Cleanup
        ]
    );
}
#[test]
fn setup_failures_reply_only_while_pending_and_cleanup_once() {
    for optimistic in [false, true] {
        for stage in [
            SetupStage::Prepare,
            SetupStage::Inspect,
            SetupStage::Evaluate,
            SetupStage::Connect,
        ] {
            let mut context = Fake::new(RouteBudgetStart::AfterEarlyAck);
            context.optimistic = optimistic;
            context.fail = Some(stage);
            assert_eq!(run(&mut context).err().unwrap().stage, stage);
            let committed = optimistic && stage != SetupStage::Prepare;
            assert_eq!(context.events.contains(&Event::Failure), !committed);
            assert_eq!(
                context
                    .events
                    .iter()
                    .filter(|event| **event == Event::Cleanup)
                    .count(),
                1
            );
            if matches!(
                stage,
                SetupStage::Prepare | SetupStage::Inspect | SetupStage::Evaluate
            ) {
                assert!(!context.events.contains(&Event::Connect));
            }
        }
    }
}
#[test]
fn blocked_routes_never_acquire_and_optimistic_routes_never_send_another_status() {
    for optimistic in [false, true] {
        let mut context = Fake::new(RouteBudgetStart::AfterEarlyAck);
        context.optimistic = optimistic;
        context.blocked = true;
        assert!(run(&mut context).unwrap().is_none());
        assert!(!context.events.contains(&Event::Connect));
        assert_eq!(context.events.contains(&Event::Failure), !optimistic);
        assert_eq!(context.events.last(), Some(&Event::Cleanup));
    }
}

#[test]
fn dropped_admitted_work_releases_permits_last() {
    use std::sync::{Arc, Mutex};

    struct RecordDrop {
        name: &'static str,
        events: Arc<Mutex<Vec<&'static str>>>,
    }
    impl Drop for RecordDrop {
        fn drop(&mut self) {
            self.events.lock().unwrap().push(self.name);
        }
    }

    for start in [false, true] {
        let events = Arc::new(Mutex::new(Vec::new()));
        let record = |name| RecordDrop {
            name,
            events: events.clone(),
        };
        let operation = record("operation");
        let work = async move {
            let _operation = operation;
            std::future::pending::<()>().await;
        };
        let mut admitted = Box::pin(run_admitted(
            record("permits"),
            std::future::pending::<()>(),
            work,
        ));
        if start {
            assert!(
                admitted
                    .as_mut()
                    .poll(&mut TaskContext::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        assert!(events.lock().unwrap().is_empty());
        drop(admitted);
        assert_eq!(&*events.lock().unwrap(), &["operation", "permits"]);
    }
}
#[test]
fn failure_reply_errors_propagate_and_cleanup_once() {
    let mut context = Fake::new(RouteBudgetStart::AfterEarlyAck);
    context.blocked = true;
    context.fail = Some(SetupStage::FailureReply);
    assert_eq!(
        run(&mut context).err().unwrap().stage,
        SetupStage::FailureReply
    );
    assert_eq!(
        context
            .events
            .iter()
            .filter(|event| **event == Event::Failure)
            .count(),
        1
    );
    assert_eq!(
        context
            .events
            .iter()
            .filter(|event| **event == Event::Cleanup)
            .count(),
        1
    );
}

#[test]
fn final_ack_or_initial_data_failures_never_send_a_failure_status() {
    for stage in [SetupStage::FinalAck, SetupStage::InitialData] {
        let mut context = Fake::new(RouteBudgetStart::BeforePrepare);
        context.fail = Some(stage);
        assert_eq!(run(&mut context).err().unwrap().stage, stage);
        assert!(!context.events.contains(&Event::Failure));
        assert_eq!(context.events.last(), Some(&Event::Cleanup));
    }
}
