use core::pin::pin;
use core::task::{Context as TaskContext, Poll, Waker};
use std::sync::Mutex;

use blazecore_domain::endpoint::Address;

use super::*;

type Error = &'static str;

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Budget(SetupBudget),
    Prepare,
    Early(EarlyAction),
    ReadyForRoute,
    Peek,
    Classify(usize),
    Select(Option<usize>),
    RejectBuffered,
    ResolveLocal(Endpoint),
    ResolveForward(Endpoint),
    OpenLocal,
    Acquire(SocketAddr),
}

struct Fixture<'a> {
    trace: &'a Mutex<Vec<Event>>,
    target: Endpoint,
    local: bool,
    blocked: bool,
    reject_buffered: bool,
    peek: Option<(Vec<u8>, bool)>,
    pin: Option<SocketAddr>,
}

impl<'a> Fixture<'a> {
    fn new(trace: &'a Mutex<Vec<Event>>) -> Self {
        Self {
            trace,
            target: hostname("effective.example", 5353),
            local: false,
            blocked: false,
            reject_buffered: false,
            peek: None,
            pin: None,
        }
    }

    fn record(&self, event: Event) {
        self.trace.lock().unwrap().push(event);
    }
}

impl Context for Fixture<'_> {
    type Requested = Endpoint;
    type Endpoint = Endpoint;
    type LocalDns = ();
    type Prepared = Endpoint;
    type Hint = usize;
    type Replay = Vec<u8>;
    type Route = ();
    type Connected = bool;
    type Error = Error;

    fn prepare(&mut self, wire: Endpoint) -> Result<Preparation<Self>, Error> {
        self.record(Event::Prepare);
        Ok(if self.local {
            Prepared::LocalDns { wire, service: () }
        } else {
            Prepared::Forward(wire)
        })
    }

    fn has_protocol_rules(&self) -> bool {
        true
    }

    async fn early_action(&mut self, action: EarlyAction) -> Result<(), Error> {
        self.record(Event::Early(action));
        Ok(())
    }

    fn ready_for_route(&mut self) {
        self.record(Event::ReadyForRoute);
    }

    async fn peek_first(&mut self, limit: PeekLimit) -> Result<PeekRead<Vec<u8>>, Error> {
        assert_eq!(limit.timeout.as_millis(), 300);
        assert_eq!(limit.buffer_bytes, 65_535);
        self.record(Event::Peek);
        Ok(match self.peek.take() {
            Some((bytes, empty_is_eof)) => PeekRead::Read {
                bytes,
                empty_is_eof,
            },
            None => PeekRead::TimedOut,
        })
    }

    fn classify(&self, datagram: &[u8]) -> Option<usize> {
        self.record(Event::Classify(datagram.len()));
        (!datagram.is_empty()).then_some(datagram.len())
    }

    async fn select(
        &mut self,
        wire: Endpoint,
        hint: Option<usize>,
    ) -> Result<Option<Forward<Endpoint, ()>>, Error> {
        self.record(Event::Select(hint));
        Ok((!self.blocked).then(|| Forward {
            wire,
            target: self.pin.map_or_else(
                || ResolvedEndpoint::new(self.target.clone()),
                |pin| ResolvedEndpoint::with_resolved(self.target.clone(), pin),
            ),
            route: (),
        }))
    }

    fn reject_buffered(&mut self, _: &Self::Route) -> Option<Self::Connected> {
        if self.reject_buffered {
            self.record(Event::RejectBuffered);
            Some(false)
        } else {
            None
        }
    }

    async fn resolve_local_reply(&mut self, wire: &Endpoint) -> Result<SocketAddr, Error> {
        self.record(Event::ResolveLocal(wire.clone()));
        Ok(SocketAddr::new("192.0.2.10".parse().unwrap(), wire.port()))
    }

    async fn resolve_forward_reply(
        &mut self,
        _: &mut (),
        target: &Endpoint,
    ) -> Result<SocketAddr, Error> {
        self.record(Event::ResolveForward(target.clone()));
        Ok(SocketAddr::new(
            "192.0.2.20".parse().unwrap(),
            target.port(),
        ))
    }

    fn open_local_dns(&mut self, (): ()) -> bool {
        self.record(Event::OpenLocal);
        false
    }

    async fn acquire(&mut self, (): (), target: ResolvedEndpoint) -> Result<bool, Error> {
        self.record(Event::Acquire(target.resolved_addr().unwrap()));
        Ok(true)
    }
}

struct BudgetDriver<'a>(&'a Mutex<Vec<Event>>);

impl Deadlines<Error> for BudgetDriver<'_> {
    async fn run<T: Send>(
        &self,
        budget: SetupBudget,
        effect: impl Future<Output = T> + Send,
    ) -> Result<T, Error> {
        self.0.lock().unwrap().push(Event::Budget(budget));
        Ok(effect.await)
    }
}

fn hostname(name: &str, port: u16) -> Endpoint {
    Endpoint::new(Address::Hostname(name.into()), port)
}

fn request(deadlines: DeadlineProfile, early_action: EarlyAction) -> Request<'static, Endpoint> {
    Request {
        requested: hostname("wire.example", 53),
        first_datagram: FirstDatagram::Peek,
        reply_format: ReplyFormat::Ip,
        early_action,
        deadlines,
    }
}

fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut TaskContext::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("fixture effects unexpectedly suspended"),
    }
}

#[test]
fn split_deadlines_ack_before_peek_and_pin_effective_target_before_acquire() {
    let trace = Mutex::default();
    let mut context = Fixture::new(&trace);
    context.peek = Some((vec![1, 2, 3], true));
    let setup = ready(setup(
        &mut context,
        &BudgetDriver(&trace),
        request(DeadlineProfile::RouteAndAcquire, EarlyAction::Acknowledge),
    ))
    .unwrap();
    assert_eq!(setup.replay, Some(vec![1, 2, 3]));
    assert_eq!(setup.reply, ReplyCheckpoint::Committed);
    let address: SocketAddr = "192.0.2.20:5353".parse().unwrap();
    assert_eq!(setup.reply_identity.socket_addr(), Some(address));
    assert_eq!(
        *trace.lock().unwrap(),
        [
            Event::Prepare,
            Event::Early(EarlyAction::Acknowledge),
            Event::ReadyForRoute,
            Event::Budget(SetupBudget::Route),
            Event::Peek,
            Event::Classify(3),
            Event::Select(Some(3)),
            Event::ResolveForward(hostname("effective.example", 5353)),
            Event::Budget(SetupBudget::Acquire),
            Event::Acquire(address),
        ],
    );
}

#[test]
fn whole_budget_covers_flush_peek_and_acquire_with_existing_pin() {
    let trace = Mutex::default();
    let mut context = Fixture::new(&trace);
    let address = "192.0.2.30:5353".parse().unwrap();
    context.pin = Some(address);
    let setup = ready(setup(
        &mut context,
        &BudgetDriver(&trace),
        request(DeadlineProfile::WholeSetup, EarlyAction::Flush),
    ))
    .unwrap();
    assert!(setup.initial_flush_done);
    assert_eq!(setup.replay, None);
    assert_eq!(setup.reply, ReplyCheckpoint::Pending);
    assert_eq!(setup.reply_identity.socket_addr(), Some(address));
    assert_eq!(
        *trace.lock().unwrap(),
        [
            Event::Budget(SetupBudget::Whole),
            Event::Prepare,
            Event::Early(EarlyAction::Flush),
            Event::ReadyForRoute,
            Event::Peek,
            Event::Select(None),
            Event::Acquire(address),
        ],
    );
}

#[test]
fn dns_interception_skips_ack_peek_and_route_selection() {
    let trace = Mutex::default();
    let mut context = Fixture::new(&trace);
    context.local = true;
    let setup = ready(setup(
        &mut context,
        &BudgetDriver(&trace),
        request(DeadlineProfile::Caller, EarlyAction::Acknowledge),
    ))
    .unwrap();
    assert!(!setup.outbound);
    assert_eq!(setup.reply, ReplyCheckpoint::Pending);
    assert_eq!(
        setup.reply_identity.socket_addr().unwrap(),
        "192.0.2.10:53".parse().unwrap()
    );
    assert_eq!(
        *trace.lock().unwrap(),
        [
            Event::Prepare,
            Event::ReadyForRoute,
            Event::ResolveLocal(hostname("wire.example", 53)),
            Event::OpenLocal,
        ],
    );
}

#[test]
fn empty_datagram_is_replayed_and_framed_eof_stops_after_committed_reply() {
    for empty_is_eof in [false, true] {
        let trace = Mutex::default();
        let mut context = Fixture::new(&trace);
        context.peek = Some((Vec::new(), empty_is_eof));
        let result = ready(setup(
            &mut context,
            &BudgetDriver(&trace),
            request(DeadlineProfile::Caller, EarlyAction::Acknowledge),
        ));
        if empty_is_eof {
            let failure = result.err().unwrap();
            assert_eq!(failure.stage, Stage::Inspect);
            assert_eq!(failure.cause, Cause::EndOfStream);
            assert_eq!(failure.reply, ReplyCheckpoint::Committed);
            assert_eq!(
                *trace.lock().unwrap(),
                [
                    Event::Prepare,
                    Event::Early(EarlyAction::Acknowledge),
                    Event::ReadyForRoute,
                    Event::Peek,
                ]
            );
        } else {
            assert_eq!(result.unwrap().replay, Some(Vec::new()));
            assert!(trace.lock().unwrap().contains(&Event::Classify(0)));
        }
    }
}

#[test]
fn buffered_packet_is_borrowed_and_block_skips_reply_resolution_and_acquisition() {
    let trace = Mutex::default();
    let mut context = Fixture::new(&trace);
    context.blocked = true;
    let mut request = request(DeadlineProfile::Caller, EarlyAction::Acknowledge);
    request.first_datagram = FirstDatagram::Buffered(&[1, 2]);
    let error = ready(setup(&mut context, &BudgetDriver(&trace), request))
        .err()
        .unwrap();
    assert_eq!(error.cause, Cause::Blocked);
    assert_eq!(error.reply, ReplyCheckpoint::Pending);
    assert_eq!(
        *trace.lock().unwrap(),
        [
            Event::Prepare,
            Event::ReadyForRoute,
            Event::Classify(2),
            Event::Select(Some(2))
        ]
    );
}

#[test]
fn buffered_rejection_runs_after_selection_before_reply_identity_for_either_format() {
    for format in [ReplyFormat::Ip, ReplyFormat::Wire] {
        let trace = Mutex::default();
        let mut context = Fixture::new(&trace);
        context.reject_buffered = true;
        let wire = hostname("wire.example", 53);
        let buffered = prepare_buffered(&mut context, wire.clone(), &[1, 2]).unwrap();
        let completed = ready(setup_buffered(&mut context, buffered, format)).unwrap();
        assert!(!completed.outbound);
        assert_eq!(completed.reply_identity, wire);
        assert_eq!(
            *trace.lock().unwrap(),
            [
                Event::Prepare,
                Event::Classify(2),
                Event::Select(Some(2)),
                Event::RejectBuffered
            ]
        );
    }

    let trace = Mutex::default();
    let mut context = Fixture::new(&trace);
    context.reject_buffered = true;
    let mut raw = request(DeadlineProfile::Caller, EarlyAction::None);
    raw.first_datagram = FirstDatagram::Buffered(&[1, 2]);
    let completed = ready(setup(&mut context, &BudgetDriver(&trace), raw)).unwrap();
    assert!(completed.outbound);
    assert_eq!(
        *trace.lock().unwrap(),
        [
            Event::Prepare,
            Event::ReadyForRoute,
            Event::Classify(2),
            Event::Select(Some(2)),
            Event::ResolveForward(hostname("effective.example", 5353)),
            Event::Acquire("192.0.2.20:5353".parse().unwrap()),
        ]
    );
}
