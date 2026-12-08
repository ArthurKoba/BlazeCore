//! Deterministic automatic upstream selection. Callers supply monotonic time,
//! membership, validated policy, synchronization and probe execution.
#![forbid(unsafe_code)]

pub mod anti_dpi;
pub mod data_plane;
pub mod datagram_association;
pub mod datagram_setup;
pub mod endpoint;
pub mod graph;
pub mod group_selection;
pub mod inbound_access;
pub mod ingress;
pub mod manual_selection;
pub mod packet_routing;
pub mod probe;
pub mod resources;
pub mod route_preparation;
pub mod routing;
pub mod runtime;
pub mod source_plan;

#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
pub struct Policy {
    pub interval: Duration,
    pub timeout: Duration,
    pub tolerance: u16,
    pub lazy: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Unprobed,
    Stale,
    Healthy,
    Dead,
}

#[derive(Debug, Clone, Copy)]
struct Sample {
    at: Instant,
    delay: Option<u16>,
}

#[derive(Debug, Default)]
pub struct SelectionState {
    revision: u64,
    samples: HashMap<String, Sample>,
    incumbent: [Option<String>; 2],
    last_touch: Option<Instant>,
    last_check: Option<Instant>,
    recheck: bool,
}

impl SelectionState {
    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn record_if_current(
        &mut self,
        member: &str,
        revision: u64,
        delay: Option<u16>,
        now: Instant,
    ) {
        if self.revision == revision {
            self.samples
                .insert(member.into(), Sample { at: now, delay });
        }
    }

    pub fn choices_changed(&mut self) {
        self.revision = self.revision.wrapping_add(1);
        self.samples.clear();
        self.incumbent = [None, None];
        self.last_check = None;
    }

    pub fn touch(&mut self, failed: bool, now: Instant) {
        self.last_touch = Some(now);
        self.recheck |= failed;
    }

    fn fresh(policy: Policy, sample: &Sample, now: Instant) -> bool {
        now.duration_since(sample.at) <= policy.interval * 2 + policy.timeout
    }

    pub fn choose(
        &mut self,
        policy: Policy,
        members: &[String],
        eligible: &HashSet<&str>,
        udp: bool,
        now: Instant,
    ) -> Option<String> {
        let selected = self.peek(policy, members, eligible, udp, now);
        self.incumbent[usize::from(udp)] = selected.clone();
        selected
    }

    pub fn peek(
        &self,
        policy: Policy,
        members: &[String],
        eligible: &HashSet<&str>,
        udp: bool,
        now: Instant,
    ) -> Option<String> {
        self.select_member(policy, members, eligible, udp, now)
    }

    fn select_member(
        &self,
        policy: Policy,
        members: &[String],
        eligible: &HashSet<&str>,
        udp: bool,
        now: Instant,
    ) -> Option<String> {
        let delay = |name: &str| {
            self.samples
                .get(name)
                .filter(|sample| Self::fresh(policy, sample, now))
                .and_then(|sample| sample.delay)
        };
        let best = members
            .iter()
            .filter(|name| eligible.contains(name.as_str()))
            .filter_map(|name| delay(name).map(|delay| (name, delay)))
            .min_by_key(|(_, delay)| *delay);
        let incumbent = self.incumbent[usize::from(udp)]
            .as_ref()
            .filter(|name| eligible.contains(name.as_str()));
        match (best, incumbent) {
            (Some((best, best_delay)), Some(current)) => {
                if delay(current).is_some_and(|delay| {
                    u32::from(delay) <= u32::from(best_delay) + u32::from(policy.tolerance)
                }) {
                    Some(current.clone())
                } else {
                    Some(best.clone())
                }
            }
            (Some((best, _)), None) => Some(best.clone()),
            (None, Some(current)) => Some(current.clone()),
            (None, None) => members
                .iter()
                .find(|name| eligible.contains(name.as_str()))
                .cloned(),
        }
    }

    pub fn health(&self, policy: Policy, member: &str, now: Instant) -> Health {
        match self.samples.get(member) {
            None => Health::Unprobed,
            Some(sample) if !Self::fresh(policy, sample, now) => Health::Stale,
            Some(Sample { delay: Some(_), .. }) => Health::Healthy,
            Some(_) => Health::Dead,
        }
    }

    pub fn check_due(&mut self, policy: Policy, now: Instant) -> bool {
        let interval = policy.interval;
        if let Some(last_check) = self.last_check {
            let elapsed = now.duration_since(last_check);
            let recheck_due = self.recheck && elapsed >= Duration::from_secs(1);
            if !recheck_due {
                if elapsed < interval {
                    return false;
                }
                let idle = self
                    .last_touch
                    .is_none_or(|touch| now.duration_since(touch) >= interval);
                if policy.lazy && idle {
                    return false;
                }
            }
        }
        self.last_check = Some(now);
        self.recheck = false;
        true
    }

    pub fn cancel_check(&mut self) {
        self.last_check = None;
    }
}
