use super::*;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

struct TestWindow;

impl WorkWindow for TestWindow {
    async fn drive<J, W, O>(&self, limit: usize, jobs: J, work: &W, mut observed: O)
    where
        J: Iterator<Item = (usize, usize)> + Send,
        W: WindowWork,
        O: FnMut(W::Output) + Send,
    {
        assert_eq!(limit, 16);
        for (ordinal, member) in jobs {
            observed(work.run(ordinal, member).await);
        }
    }
}

fn ready<T>(future: impl Future<Output = T>) -> T {
    match std::pin::pin!(future)
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("scripted scheduler unexpectedly waited"),
    }
}

struct Permit<'a>(&'a AtomicUsize);

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Script {
    started_at: Instant,
    elapsed: AtomicU64,
    permits: AtomicUsize,
    attempts: Mutex<Vec<(usize, ScheduledAttempt)>>,
    mode: Option<u64>,
    failing: bool,
    current: bool,
}

impl Script {
    fn new(mode: Option<u64>) -> Self {
        Self {
            started_at: Instant::now(),
            elapsed: AtomicU64::new(0),
            permits: AtomicUsize::new(0),
            attempts: Mutex::new(Vec::new()),
            mode,
            failing: false,
            current: true,
        }
    }
}

impl<'a> ProbeEffects for &'a Script {
    type Permit = Permit<'a>;
    type Error = ();

    fn sample_time(&self) -> Instant {
        self.started_at + Duration::from_millis(self.elapsed.load(Ordering::Relaxed))
    }

    fn activating(&self) -> bool {
        false
    }

    async fn admit(&self, _: Admission) -> Admitted<Self::Permit> {
        let script = *self;
        let Some(ms) = self.mode else {
            return Admitted::Unavailable;
        };
        self.elapsed.fetch_add(ms, Ordering::Relaxed);
        self.permits.fetch_add(1, Ordering::Relaxed);
        Admitted::Acquired {
            permit: Permit(&script.permits),
            waited: ms != 0,
        }
    }

    async fn attempt(&self, member: usize, timing: ScheduledAttempt) -> Result<u16, Self::Error> {
        assert_eq!(self.permits.load(Ordering::Relaxed), 1);
        self.attempts.lock().unwrap().push((member, timing));
        if self.failing { Err(()) } else { Ok(7) }
    }

    fn round_is_current(&self) -> bool {
        self.current
    }
}

fn request_plan(script: &Script, members: &[String]) -> RequestRound {
    RequestRound::plan(
        script.started_at,
        Duration::from_millis(10),
        members,
        ProbeKey {
            url: "configured",
            filtered: false,
        },
        &FullBudgetLedger::default(),
    )
}

#[test]
fn buffered_requests_share_one_deadline_and_mark_later_slots_queued() {
    let members = (0..17).map(|index| index.to_string()).collect::<Vec<_>>();
    let script = Script::new(Some(0));
    let mut successes = Vec::new();
    assert_eq!(
        ready(run_request(
            request_plan(&script, &members),
            &TestWindow,
            &&script,
            |member, delay| successes.push((member, delay)),
        )),
        RequestOutcome::Success
    );
    assert_eq!(successes.len(), members.len());
    assert_eq!(script.permits.load(Ordering::Relaxed), 0);
    for (index, (member, timing)) in script.attempts.lock().unwrap().iter().enumerate() {
        assert_eq!(*member, index);
        assert_eq!(
            timing.deadline,
            script.started_at + Duration::from_millis(10)
        );
        assert_eq!(
            timing.kind,
            AttemptKind::Request {
                queued: index >= 16
            }
        );
    }
}

#[test]
fn expiration_after_admission_and_no_admission_differ_from_failed_attempt() {
    let members = ["member".into()];
    for delay in [None, Some(10)] {
        let script = Script::new(delay);
        assert_eq!(
            ready(run_request(
                request_plan(&script, &members),
                &TestWindow,
                &&script,
                |_, _| panic!("expired request succeeded"),
            )),
            RequestOutcome::Unavailable
        );
        assert!(script.attempts.lock().unwrap().is_empty());
        assert_eq!(script.permits.load(Ordering::Relaxed), 0);
    }
    let mut failed = Script::new(Some(1));
    failed.failing = true;
    assert_eq!(
        ready(run_request(
            request_plan(&failed, &members),
            &TestWindow,
            &&failed,
            |_, _| panic!("failed request succeeded"),
        )),
        RequestOutcome::NoSuccessfulAttempt
    );
    assert_eq!(
        failed.attempts.lock().unwrap()[0].1.kind,
        AttemptKind::Request { queued: true }
    );
}

struct Group {
    due: AtomicBool,
    cancelled: AtomicUsize,
}

impl Group {
    fn new() -> Self {
        Self {
            due: AtomicBool::new(true),
            cancelled: AtomicUsize::new(0),
        }
    }
}

impl AutomaticGroup for Group {
    fn open_check(&self, _: Instant) -> Option<Range<usize>> {
        self.due.swap(false, Ordering::Relaxed).then_some(0..1)
    }

    fn cancel_check(&self) {
        self.cancelled.fetch_add(1, Ordering::Relaxed);
        self.due.store(true, Ordering::Relaxed);
    }
}

#[test]
fn automatic_window_gives_late_admission_full_timeout_and_fences_completion() {
    let mut script = Script::new(Some(19));
    let timeout = Duration::from_millis(5);
    let group = Group::new();
    let groups = [&group];
    let mut rounds = AutomaticRounds::new(groups.len());

    let round = rounds.due(&groups, script.started_at).next().unwrap();
    assert!(rounds.due(&groups, script.started_at).next().is_none());
    script.current = false;
    let index = ready(run_automatic(round, timeout, &TestWindow, &&script));
    rounds.complete(index);
    let timing = script.attempts.lock().unwrap()[0].1;
    assert_eq!(timing.kind, AttemptKind::Automatic);
    assert_eq!(
        timing.deadline,
        script.started_at + Duration::from_millis(24)
    );
    assert_eq!(group.cancelled.load(Ordering::Relaxed), 1);

    let round = rounds.due(&groups, script.started_at).next().unwrap();
    script.current = true;
    let index = ready(run_automatic(round, timeout, &TestWindow, &&script));
    rounds.complete(index);
    assert_eq!(group.cancelled.load(Ordering::Relaxed), 1);
    assert!(rounds.due(&groups, script.started_at).next().is_none());
}

#[test]
fn dropping_unpolled_round_cancels_and_releases_the_due_check() {
    let group = Group::new();
    let groups = [&group];
    let script = Script::new(Some(0));
    let mut rounds = AutomaticRounds::new(1);
    let round = rounds.due(&groups, script.started_at).next().unwrap();
    let effects = &script;
    let pending = run_automatic(round, Duration::from_secs(1), &TestWindow, &effects);
    drop(pending);
    assert_eq!(group.cancelled.load(Ordering::Relaxed), 1);
    assert!(script.attempts.lock().unwrap().is_empty());
    assert!(group.due.load(Ordering::Relaxed));
}

#[test]
fn fairness_orders_never_attempted_first_and_is_url_and_status_scoped() {
    let start = Instant::now();
    let newer = start + Duration::from_secs(1);
    let mut ledger = FullBudgetLedger::default();
    ledger.record("a", "configured", FullBudgetKind::Configured, newer);
    ledger.record("b", "configured", FullBudgetKind::Unfiltered, start);
    for index in 0..10 {
        ledger.record("a", &index.to_string(), FullBudgetKind::Unfiltered, start);
    }
    ledger.record("a", "configured", FullBudgetKind::Filtered, start);
    assert_eq!(
        ledger.last(
            "a",
            ProbeKey {
                url: "configured",
                filtered: false
            }
        ),
        Some(newer)
    );
    assert_eq!(
        ledger.last(
            "a",
            ProbeKey {
                url: "configured",
                filtered: true
            }
        ),
        Some(start)
    );
    assert_eq!(
        ledger.last(
            "a",
            ProbeKey {
                url: "1",
                filtered: false
            }
        ),
        None
    );

    let members = ["a".into(), "b".into(), "c".into(), "d".into()];
    let plan = RequestRound::plan(
        start,
        Duration::from_secs(1),
        &members,
        ProbeKey {
            url: "configured",
            filtered: false,
        },
        &ledger,
    );
    assert_eq!(plan.members, [2, 3, 1, 0]);
}

#[test]
fn history_keeps_oldest_to_newest_samples_and_distinguishes_status_from_reachability() {
    let mut history = History::default();
    for url in 0..8 {
        history.record("member", &url.to_string(), 0, Observation::FAILED);
    }
    let mismatched = Observation {
        delay: 7,
        satisfied: false,
    };
    for tick in 1..=12 {
        history.record("member", "0", tick, mismatched);
    }
    history.record("member", "8", 13, mismatched);
    let member = history.member("member").unwrap();
    assert_eq!(
        member.urls().map(|(url, _)| url).collect::<Vec<_>>(),
        ["2", "3", "4", "5", "6", "7", "0", "8"]
    );
    assert!(member.alive);
    assert_eq!(member.samples.len(), 10);
    assert_eq!(member.samples.front().unwrap().at, 4);
    assert_eq!(member.samples.back().unwrap().delay, 7);
    let extra = member.url("0").unwrap();
    assert!(!extra.alive);
    assert_eq!(extra.samples.len(), 10);
    assert_eq!(extra.samples.front().unwrap().at, 3);
    assert!(extra.samples.iter().all(|sample| sample.delay == 0));
}
