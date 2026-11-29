use std::{
    collections::HashMap,
    hash::Hash,
    io,
    sync::{
        Arc, Weak,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

use tokio::time::Instant;

use crate::config::xhttp::XhttpXmux;

use crate::xhttp::wire::sample;

pub(super) struct Policy {
    connections: (u32, u32),
    concurrency: (u32, u32),
    hard_cap: Option<usize>,
    uses: (u32, u32),
    requests: (u32, u32),
    lifetime: (u32, u32),
}

impl Policy {
    pub(super) fn new(xmux: Option<&XhttpXmux>, hard_cap: Option<usize>) -> io::Result<Self> {
        let Some(xmux) = xmux.filter(|config| !config.is_zero()) else {
            return Ok(Self {
                connections: if hard_cap.is_some() { (0, 0) } else { (3, 3) },
                concurrency: (0, 0),
                hard_cap,
                uses: (0, 0),
                requests: (600, 900),
                lifetime: (1800, 3000),
            });
        };
        let connections = xmux.max_connections.bounds((0, 0), false)?;
        let concurrency = xmux.max_concurrency.bounds((0, 0), false)?;
        let uses = xmux.c_max_reuse_times.bounds((0, 0), false)?;
        let requests = xmux.h_max_request_times.bounds((0, 0), false)?;
        let lifetime = xmux.h_max_reusable_secs.bounds((0, 0), false)?;
        Ok(Self {
            connections,
            concurrency,
            hard_cap,
            uses,
            requests,
            lifetime,
        })
    }

    fn route(&self) -> Route {
        Route {
            warm_connections: (sample(self.connections) as usize)
                .min(self.hard_cap.unwrap_or(usize::MAX)),
            concurrency: positive(sample(self.concurrency)),
            clients: Vec::new(),
        }
    }

    fn client(&self, concurrency: Option<u32>) -> Reuse {
        let uses = positive(sample(self.uses));
        let requests = positive(sample(self.requests));
        let secs = positive(sample(self.lifetime));
        Reuse {
            concurrency,
            joins: parking_lot::Mutex::new(Joins {
                active: Vec::new(),
                remaining: uses,
                last_join: Instant::now(),
            }),
            requests: requests.map(AtomicU32::new),
            expires: secs.map(|secs| Instant::now() + Duration::from_secs(secs.into())),
        }
    }
}

/// Reuse policy for logical HTTP clients. A client may hold multiple transport connections.
pub(super) struct Pool<K> {
    policy: Policy,
    routes: parking_lot::Mutex<HashMap<K, Route>>,
}

struct Route {
    warm_connections: usize,
    concurrency: Option<u32>,
    clients: Vec<Arc<Reuse>>,
}

impl<K: Clone + Eq + Hash> Pool<K> {
    #[cfg(test)]
    pub(super) fn new(xmux: Option<&XhttpXmux>, hard_cap: Option<usize>) -> io::Result<Self> {
        Ok(Self::from_policy(Policy::new(xmux, hard_cap)?))
    }

    pub(super) fn from_policy(policy: Policy) -> Self {
        Self {
            policy,
            routes: Default::default(),
        }
    }

    pub(super) fn packet_client(&self, route: &K, current: &Arc<Reuse>) -> Arc<Reuse> {
        if current.take_packet() {
            return current.clone();
        }
        // Xray charges the triggering POST to the old client. Rotation uses one
        // selection on the new client while the session stays attached to its initial legs.
        self.select(route, None, true)
    }

    pub(super) fn select(&self, route: &K, marker: Option<&Arc<()>>, may_grow: bool) -> Arc<Reuse> {
        let mut routes = self.routes.lock();
        let route = routes
            .entry(route.clone())
            .or_insert_with(|| self.policy.route());
        if let Some(client) =
            marker.and_then(|session| route.clients.iter().find(|client| client.contains(session)))
        {
            return client.clone();
        }
        let warm = route
            .clients
            .iter()
            .filter(|client| client.keep_idle())
            .count();
        let selected = if may_grow && warm < route.warm_connections {
            None
        } else {
            use rand::seq::IteratorRandom;
            route
                .clients
                .iter()
                .filter(|client| client.admits())
                .choose(&mut rand::rng())
                .cloned()
        };
        let selected = selected.unwrap_or_else(|| {
            let client = Arc::new(self.policy.client(route.concurrency));
            route.clients.push(client.clone());
            client
        });
        selected.join(marker);
        selected
    }

    pub(super) fn prune(&self, idle: Duration) {
        self.routes.lock().retain(|_, route| {
            route.clients.retain(|client| client.live_for(idle));
            !route.clients.is_empty()
        });
    }
}

fn positive(value: u32) -> Option<u32> {
    (value != 0).then_some(value)
}

struct Joins {
    active: Vec<Weak<()>>,
    remaining: Option<u32>,
    last_join: Instant,
}

pub(super) struct Reuse {
    concurrency: Option<u32>,
    joins: parking_lot::Mutex<Joins>,
    requests: Option<AtomicU32>,
    expires: Option<Instant>,
}

impl Reuse {
    fn contains(&self, marker: &Arc<()>) -> bool {
        self.joins
            .lock()
            .active
            .iter()
            .any(|session| session.as_ptr() == Arc::as_ptr(marker))
    }

    fn admits(&self) -> bool {
        if !self.has_requests() {
            return false;
        }
        let mut joins = self.joins.lock();
        joins.active.retain(|session| session.strong_count() != 0);
        joins.remaining != Some(0)
            && self
                .concurrency
                .is_none_or(|limit| joins.active.len() < limit as usize)
    }

    fn join(&self, marker: Option<&Arc<()>>) {
        let mut joins = self.joins.lock();
        joins.last_join = Instant::now();
        if let Some(marker) = marker {
            joins.active.push(Arc::downgrade(marker));
        }
        if let Some(remaining) = &mut joins.remaining {
            *remaining = remaining.saturating_sub(1);
        }
    }

    fn has_requests(&self) -> bool {
        self.expires.is_none_or(|expires| Instant::now() < expires)
            && self
                .requests
                .as_ref()
                .is_none_or(|left| left.load(Ordering::Relaxed) != 0)
    }

    pub(super) fn keep_idle(&self) -> bool {
        self.has_requests() && self.joins.lock().remaining != Some(0)
    }

    fn live_for(&self, idle: Duration) -> bool {
        let mut joins = self.joins.lock();
        joins.active.retain(|session| session.strong_count() != 0);
        !joins.active.is_empty()
            || (self.has_requests()
                && joins.remaining != Some(0)
                && joins.last_join.elapsed() < idle)
    }

    pub(super) fn used_request(&self) {
        if let Some(requests) = &self.requests {
            let _ = requests.try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(1)
            });
        }
    }

    fn take_packet(&self) -> bool {
        let remaining = self.requests.as_ref().is_none_or(|requests| {
            requests
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                    left.checked_sub(1)
                })
                .is_ok_and(|left| left > 1)
        });
        remaining && self.expires.is_none_or(|expires| Instant::now() < expires)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omitted_and_empty_xmux_use_the_xray_defaults() {
        let empty = XhttpXmux::default();
        for profile in [None, Some(&empty)] {
            let policy = Policy::new(profile, None).unwrap();
            assert_eq!(policy.route().warm_connections, 3);
            assert_eq!(policy.requests, (600, 900));
            assert_eq!(policy.lifetime, (1800, 3000));
        }
    }

    #[test]
    fn xmux_counts_each_session_once_and_retains_existing_sessions() {
        let config = serde_json::from_value(serde_json::json!({
            "maxConcurrency": 1, "cMaxReuseTimes": 2, "hMaxRequestTimes": 3,
        }))
        .unwrap();
        let pool = Pool::new(Some(&config), Some(3)).unwrap();
        let first = Arc::new(());
        let second = Arc::new(());
        let first_client = pool.select(&0, Some(&first), true);
        assert!(Arc::ptr_eq(
            &first_client,
            &pool.select(&0, Some(&first), true)
        ));
        assert!(!first_client.admits());
        drop(first);
        assert!(Arc::ptr_eq(
            &first_client,
            &pool.select(&0, Some(&second), true)
        ));
        assert!(!first_client.keep_idle());
        first_client.used_request();
        assert!(first_client.take_packet());
        assert!(!first_client.take_packet());
        let replacement = pool.packet_client(&0, &first_client);
        assert!(!Arc::ptr_eq(&first_client, &replacement));
        assert!(replacement.admits());
        assert!(Arc::ptr_eq(
            &first_client,
            &pool.select(&0, Some(&second), true)
        ));
        assert!(replacement.take_packet());
        assert!(replacement.take_packet());
        assert!(!replacement.take_packet());
    }
}
