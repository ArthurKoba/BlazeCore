//! Admission windows, round lifetime, and retained observations for controller probes.
use core::ops::Range;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::time::{Duration, Instant};

use blazecore_domain::probe::Observation;

use crate::probe::AttemptKind;

pub const PROBE_CONCURRENCY: usize = 16;
const RECENT_URLS: usize = 8;
const SAMPLE_LIMIT: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Request { deadline: Instant },
    Automatic,
}

pub enum Admitted<P> {
    Acquired { permit: P, waited: bool },
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduledAttempt {
    pub kind: AttemptKind,
    pub deadline: Instant,
}

/// Driver operations. Admission remembers the caller's existing epoch and
/// shutdown tokens. Attempt execution must pass through the attempt recorder,
/// whose generation/epoch fence protects publication and health replacement.
pub trait ProbeEffects: Sync {
    type Permit: Send;
    type Error: Send;

    fn sample_time(&self) -> Instant;
    fn activating(&self) -> bool;
    fn admit(&self, request: Admission) -> impl Future<Output = Admitted<Self::Permit>> + Send;
    fn attempt(
        &self,
        member: usize,
        timing: ScheduledAttempt,
    ) -> impl Future<Output = Result<u16, Self::Error>> + Send;
    fn round_is_current(&self) -> bool;
}

/// Poll jobs inline in completion order, starting at most `limit` at once.
/// The driver need not retain task outputs, spawn tasks, or allocate per job.
pub trait WorkWindow: Sync {
    fn drive<J, W, O>(
        &self,
        limit: usize,
        jobs: J,
        work: &W,
        observed: O,
    ) -> impl Future<Output = ()> + Send
    where
        J: Iterator<Item = (usize, usize)> + Send,
        W: WindowWork,
        O: FnMut(W::Output) + Send;
}

pub trait WindowWork: Sync {
    type Output: Send;

    fn run(&self, ordinal: usize, member: usize) -> impl Future<Output = Self::Output> + Send;
}

#[derive(Clone, Copy)]
enum Timing {
    Request(Instant),
    Automatic(Duration),
}

struct ProbeWork<'a, E> {
    effects: &'a E,
    timing: Timing,
}

impl<E: ProbeEffects> WindowWork for ProbeWork<'_, E> {
    type Output = (usize, Option<Result<u16, E::Error>>);

    async fn run(&self, ordinal: usize, member: usize) -> Self::Output {
        (
            member,
            run_member(self.effects, member, ordinal, self.timing).await,
        )
    }
}

async fn run_member<E: ProbeEffects>(
    effects: &E,
    member: usize,
    ordinal: usize,
    timing: Timing,
) -> Option<Result<u16, E::Error>> {
    let admission = match timing {
        Timing::Request(deadline) => {
            if !request_open(effects, deadline) {
                return None;
            }
            Admission::Request { deadline }
        }
        Timing::Automatic(_) => Admission::Automatic,
    };
    let Admitted::Acquired { permit, waited } = effects.admit(admission).await else {
        return None;
    };
    let request = match timing {
        Timing::Request(deadline) => {
            if !request_open(effects, deadline) {
                return None;
            }
            ScheduledAttempt {
                kind: AttemptKind::Request {
                    queued: waited || ordinal >= PROBE_CONCURRENCY,
                },
                deadline,
            }
        }
        Timing::Automatic(timeout) => ScheduledAttempt {
            kind: AttemptKind::Automatic,
            deadline: effects.sample_time() + timeout,
        },
    };
    let result = effects.attempt(member, request).await;
    drop(permit);
    Some(result)
}

fn request_open(effects: &impl ProbeEffects, deadline: Instant) -> bool {
    !effects.activating() && effects.sample_time() < deadline
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestOutcome {
    Unavailable,
    NoSuccessfulAttempt,
    Success,
}

pub struct RequestRound {
    deadline: Instant,
    members: Vec<usize>,
}

impl RequestRound {
    pub fn plan(
        started_at: Instant,
        timeout: Duration,
        members: &[String],
        key: ProbeKey<'_>,
        fairness: &FullBudgetLedger,
    ) -> Self {
        let deadline = started_at + timeout;
        let mut indices: Vec<_> = (0..members.len()).collect();
        fairness.order_members(&mut indices, members, key);
        Self {
            deadline,
            members: indices,
        }
    }
}

pub async fn run_request<E: ProbeEffects>(
    round: RequestRound,
    window: &impl WorkWindow,
    effects: &E,
    mut success: impl FnMut(usize, u16) + Send,
) -> RequestOutcome {
    let mut outcome = RequestOutcome::Unavailable;
    let work = ProbeWork {
        effects,
        timing: Timing::Request(round.deadline),
    };
    window
        .drive(
            PROBE_CONCURRENCY,
            round.members.into_iter().enumerate(),
            &work,
            |(member, result)| match result {
                Some(Ok(delay)) => {
                    success(member, delay);
                    outcome = RequestOutcome::Success;
                }
                Some(Err(_)) if outcome == RequestOutcome::Unavailable => {
                    outcome = RequestOutcome::NoSuccessfulAttempt;
                }
                _ => {}
            },
        )
        .await;
    outcome
}

/// Group due/recheck rules remain in the selection state. The scheduler opens
/// at most one round per group and resets the check when the round is abandoned.
pub trait AutomaticGroup: Sync {
    fn open_check(&self, sampled_at: Instant) -> Option<Range<usize>>;
    fn cancel_check(&self);
}

pub struct AutomaticRounds {
    checking: Vec<bool>,
}

impl AutomaticRounds {
    pub fn new(groups: usize) -> Self {
        Self {
            checking: vec![false; groups],
        }
    }

    pub fn complete(&mut self, index: usize) {
        self.checking[index] = false;
    }

    pub fn due<'a, 'g: 'a, G: AutomaticGroup>(
        &'a mut self,
        groups: &'a [&'g G],
        sampled_at: Instant,
    ) -> impl Iterator<Item = AutomaticRound<'g, G>> + 'a {
        debug_assert_eq!(self.checking.len(), groups.len());
        self.checking
            .iter_mut()
            .zip(groups.iter().copied())
            .enumerate()
            .filter_map(move |(index, (checking, group))| {
                if *checking {
                    return None;
                }
                let members = group.open_check(sampled_at)?;
                *checking = true;
                Some(AutomaticRound {
                    index,
                    group,
                    members,
                    completed: false,
                })
            })
    }
}

pub struct AutomaticRound<'a, G: AutomaticGroup> {
    index: usize,
    group: &'a G,
    members: Range<usize>,
    completed: bool,
}

impl<'a, G: AutomaticGroup> AutomaticRound<'a, G> {
    pub fn group(&self) -> &'a G {
        self.group
    }
}

impl<G: AutomaticGroup> Drop for AutomaticRound<'_, G> {
    fn drop(&mut self) {
        if !self.completed {
            self.group.cancel_check();
        }
    }
}

pub async fn run_automatic<G: AutomaticGroup, E: ProbeEffects>(
    mut round: AutomaticRound<'_, G>,
    timeout: Duration,
    window: &impl WorkWindow,
    effects: &E,
) -> usize {
    let work = ProbeWork {
        effects,
        timing: Timing::Automatic(timeout),
    };
    window
        .drive(
            PROBE_CONCURRENCY,
            round.members.clone().enumerate(),
            &work,
            |_| {},
        )
        .await;
    round.completed = effects.round_is_current();
    round.index
}

#[derive(Debug, Clone, Copy)]
pub struct ProbeKey<'a> {
    pub url: &'a str,
    pub filtered: bool,
}

#[derive(Debug, Clone, Copy)]
enum FullBudgetKind {
    Configured,
    Unfiltered,
    Filtered,
}

#[derive(Default)]
pub struct FullBudgetLedger {
    members: HashMap<String, MemberAttempts>,
}

#[derive(Default)]
struct MemberAttempts {
    configured: HashMap<String, Instant>,
    unfiltered: RecentUrls<Instant>,
    filtered: RecentUrls<Instant>,
}

impl FullBudgetLedger {
    pub fn order_members(&self, indices: &mut [usize], members: &[String], key: ProbeKey<'_>) {
        indices.sort_by_key(|&index| self.last(&members[index], key));
    }

    pub fn record_request(
        &mut self,
        member: &str,
        key: ProbeKey<'_>,
        configured: bool,
        sampled_at: Instant,
    ) {
        let kind = if key.filtered {
            FullBudgetKind::Filtered
        } else if configured {
            FullBudgetKind::Configured
        } else {
            FullBudgetKind::Unfiltered
        };
        self.record(member, key.url, kind, sampled_at);
    }

    pub fn last(&self, member: &str, key: ProbeKey<'_>) -> Option<Instant> {
        let attempts = self.members.get(member)?;
        if key.filtered {
            attempts.filtered.get(key.url).copied()
        } else {
            attempts
                .configured
                .get(key.url)
                .or_else(|| attempts.unfiltered.get(key.url))
                .copied()
        }
    }

    fn record(&mut self, member: &str, url: &str, kind: FullBudgetKind, sampled_at: Instant) {
        if let Some(attempts) = self.members.get_mut(member) {
            attempts.record(url, kind, sampled_at);
        } else {
            let mut attempts = MemberAttempts::default();
            attempts.record(url, kind, sampled_at);
            self.members.insert(member.into(), attempts);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

impl MemberAttempts {
    fn record(&mut self, url: &str, kind: FullBudgetKind, sampled_at: Instant) {
        match kind {
            FullBudgetKind::Configured => {
                if let Some(at) = self.configured.get_mut(url) {
                    *at = sampled_at;
                } else {
                    self.configured.insert(url.into(), sampled_at);
                }
            }
            FullBudgetKind::Unfiltered => self.unfiltered.update(url, |_| sampled_at),
            FullBudgetKind::Filtered => self.filtered.update(url, |_| sampled_at),
        }
    }
}

struct RecentUrls<T> {
    entries: VecDeque<(String, T)>,
}

impl<T> Default for RecentUrls<T> {
    fn default() -> Self {
        Self {
            entries: VecDeque::new(),
        }
    }
}

impl<T> RecentUrls<T> {
    fn get(&self, url: &str) -> Option<&T> {
        self.entries
            .iter()
            .find_map(|(key, sample)| (key == url).then_some(sample))
    }

    fn update(&mut self, url: &str, apply: impl FnOnce(Option<T>) -> T) {
        let found = self.entries.iter().position(|(key, _)| key == url);
        let (key, previous) = if let Some(index) = found {
            let (key, previous) = self.entries.remove(index).unwrap();
            (key, Some(previous))
        } else {
            (url.into(), None)
        };
        if self.entries.len() >= RECENT_URLS {
            self.entries.pop_front();
        }
        self.entries.push_back((key, apply(previous)));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistorySample<T> {
    pub at: T,
    pub delay: u16,
}

pub struct History<T> {
    members: HashMap<String, MemberHistory<T>>,
}

impl<T> Default for History<T> {
    fn default() -> Self {
        Self {
            members: HashMap::new(),
        }
    }
}

impl<T: Copy> History<T> {
    pub fn record(&mut self, member: &str, url: &str, at: T, observation: Observation) {
        if let Some(history) = self.members.get_mut(member) {
            history.record(url, at, observation);
        } else {
            let mut history = MemberHistory::default();
            history.record(url, at, observation);
            self.members.insert(member.into(), history);
        }
    }

    pub fn member(&self, member: &str) -> Option<&MemberHistory<T>> {
        self.members.get(member)
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

pub struct MemberHistory<T> {
    pub alive: bool,
    pub samples: VecDeque<HistorySample<T>>,
    urls: RecentUrls<UrlHistory<T>>,
}

impl<T> Default for MemberHistory<T> {
    fn default() -> Self {
        Self {
            alive: false,
            samples: VecDeque::new(),
            urls: RecentUrls::default(),
        }
    }
}

pub struct UrlHistory<T> {
    pub alive: bool,
    pub samples: VecDeque<HistorySample<T>>,
}

impl<T: Copy> MemberHistory<T> {
    pub fn url(&self, url: &str) -> Option<&UrlHistory<T>> {
        self.urls.get(url)
    }

    pub fn urls(&self) -> impl Iterator<Item = (&str, &UrlHistory<T>)> {
        self.urls
            .entries
            .iter()
            .map(|(key, history)| (key.as_str(), history))
    }

    fn record(&mut self, url: &str, at: T, observation: Observation) {
        self.alive = observation.delay != 0;
        push_sample(
            &mut self.samples,
            HistorySample {
                at,
                delay: observation.delay,
            },
        );
        self.urls.update(url, |previous| {
            let mut samples = previous.map(|value| value.samples).unwrap_or_default();
            let alive = observation.satisfied;
            push_sample(
                &mut samples,
                HistorySample {
                    at,
                    delay: if alive { observation.delay } else { 0 },
                },
            );
            UrlHistory { alive, samples }
        });
    }
}

fn push_sample<T>(samples: &mut VecDeque<HistorySample<T>>, sample: HistorySample<T>) {
    if samples.len() == SAMPLE_LIMIT {
        samples.pop_front();
    }
    samples.push_back(sample);
}

#[cfg(test)]
mod tests;
