mod network_revision;
mod packet;
mod scope;
#[cfg(any(target_os = "linux", windows))]
pub(crate) use network_revision::NetworkObserver;
pub(crate) use network_revision::{NetworkCheckpoint, NetworkRevision};
#[cfg(test)]
pub(crate) mod test_support;
pub use scope::ResourceScope;

pub use packet::TunResourceLimits as PacketResourceLimits;

use std::sync::{Arc, LazyLock, Weak};

use blazecore_domain::resources::BudgetAccounting;
use parking_lot::Mutex;

use crate::config::GlobalLimits;

#[derive(Debug)]
pub(crate) struct Budget(Mutex<BudgetAccounting>, Arc<tokio::sync::Notify>);

impl Budget {
    pub(crate) fn new(limit: Option<usize>) -> Self {
        Self(
            Mutex::new(BudgetAccounting::new(limit)),
            Arc::new(tokio::sync::Notify::new()),
        )
    }

    fn set_limit(&self, limit: Option<usize>) {
        // Keep outstanding reservations when a config reload changes admission policy.
        self.0.lock().set_limit(limit);
        self.1.notify_waiters();
    }

    pub(crate) fn limit(&self) -> Option<usize> {
        self.0.lock().limit()
    }

    pub(crate) fn released(&self) -> tokio::sync::futures::OwnedNotified {
        self.1.clone().notified_owned()
    }

    pub(crate) fn acquire(self: &Arc<Self>, count: usize) -> Option<BudgetPermit> {
        if !self.0.lock().try_acquire(count) {
            return None;
        }
        Some(BudgetPermit {
            budget: self.clone(),
            count,
        })
    }

    pub(crate) fn snapshot(&self) -> BudgetSnapshot {
        let state = self.0.lock().snapshot();
        BudgetSnapshot {
            active: state.active,
            peak: state.peak,
            rejected: state.rejected,
        }
    }

    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.0.lock().available()
    }
}

#[derive(Debug)]
pub(crate) struct BudgetPermit {
    budget: Arc<Budget>,
    count: usize,
}

impl BudgetPermit {
    pub(crate) fn merge(&mut self, mut other: Self) {
        assert!(Arc::ptr_eq(&self.budget, &other.budget));
        self.count += other.count;
        other.count = 0;
    }

    pub(crate) fn split(&mut self, count: usize) -> Self {
        assert!(count <= self.count);
        self.count -= count;
        Self {
            budget: self.budget.clone(),
            count,
        }
    }
}

impl Drop for BudgetPermit {
    fn drop(&mut self) {
        if self.count != 0 {
            self.budget.0.lock().release(self.count);
            self.budget.1.notify_waiters();
        }
    }
}

#[derive(Debug)]
struct ResourceExhausted(String);

impl std::fmt::Display for ResourceExhausted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for ResourceExhausted {}

pub(crate) fn is_exhausted(mut error: &(dyn std::error::Error + 'static)) -> bool {
    loop {
        if error.is::<ResourceExhausted>() {
            return true;
        }
        // io::Error::source can skip the wrapped error itself.
        let source = match error.downcast_ref::<std::io::Error>() {
            Some(error) => error.get_ref().map(|inner| inner as &dyn std::error::Error),
            None => error.source(),
        };
        let Some(source) = source else { return false };
        error = source;
    }
}

pub(crate) fn exhausted() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::ConnectionRefused,
        ResourceExhausted("process resource budget exhausted".into()),
    )
}

const DATAGRAM_BUFFER: usize = 256 << 10;

pub(crate) fn configure_quic_with_limits(
    config: &mut quinn::ServerConfig,
    bidi_streams: u32,
    uni_streams: u32,
    limits: GlobalLimits,
) -> usize {
    // Pending Initials are buffered before connection memory is reserved.
    config
        .max_incoming(limits.max_connections.unwrap_or(128).min(128))
        .incoming_buffer_size(65536)
        .incoming_buffer_size_total(1 << 20);
    let transport = Arc::get_mut(&mut config.transport).unwrap();
    let memory_bytes = configure_quic_transport_with_limits(transport, limits);
    // Quinn eagerly allocates advertised stream credit. Unlimited admission keeps
    // the protocol's existing flow-control window rather than advertising infinity.
    let (bidi_streams, uni_streams) = match limits.max_streams_per_connection {
        Some(limit) => {
            let limit = limit as u32;
            (limit, uni_streams.min(limit))
        }
        None => (bidi_streams, uni_streams),
    };
    transport
        .max_concurrent_bidi_streams(bidi_streams.into())
        .max_concurrent_uni_streams(uni_streams.into());
    memory_bytes
}

pub(crate) fn configure_quic_transport_with_limits(
    transport: &mut quinn::TransportConfig,
    limits: GlobalLimits,
) -> usize {
    transport
        .receive_window((limits.quic_receive_window as u32).into())
        .send_window(limits.quic_send_window as u64)
        .stream_receive_window(
            (limits.quic_stream_window.min(limits.quic_receive_window) as u32).into(),
        )
        .datagram_receive_buffer_size(Some(DATAGRAM_BUFFER))
        .datagram_send_buffer_size(DATAGRAM_BUFFER);
    limits.quic_receive_window + limits.quic_send_window + 2 * DATAGRAM_BUFFER
}

#[derive(Debug, Default)]
pub struct BudgetSnapshot {
    pub active: usize,
    pub peak: usize,
    pub rejected: u64,
}

#[derive(Debug, Default)]
pub struct ResourceSnapshot {
    pub connections: BudgetSnapshot,
    pub streams: BudgetSnapshot,
    pub quic_buffer_bytes: BudgetSnapshot,
    pub peer_rejections: u64,
}

impl std::fmt::Display for BudgetSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "active={} peak={} refused={}",
            self.active, self.peak, self.rejected
        )
    }
}

impl std::fmt::Display for ResourceSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "connections[{}] streams[{}] quic_reserved_bytes[{}] per_ip_refused={}",
            self.connections, self.streams, self.quic_buffer_bytes, self.peer_rejections
        )
    }
}

// Read-only presentation bridge. Admission never consults this handle.
static DISPLAY_SCOPE: LazyLock<Mutex<Weak<ResourceScope>>> = LazyLock::new(Default::default);

pub(crate) fn designate_snapshot(scope: &Arc<ResourceScope>) {
    *DISPLAY_SCOPE.lock() = Arc::downgrade(scope);
}

/// Snapshot of the delivery-designated runtime, or zero counters after it ends.
pub fn snapshot() -> ResourceSnapshot {
    DISPLAY_SCOPE
        .lock()
        .upgrade()
        .map_or_else(ResourceSnapshot::default, |scope| scope.snapshot())
}

pub(crate) struct ResourceReporter(tokio::task::AbortHandle);

impl ResourceReporter {
    pub fn start(scope: &Arc<ResourceScope>) -> Self {
        log::info!("Process resource limits: {:?}", scope.limits());
        let scope = Arc::downgrade(scope);
        let task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await;
            loop {
                interval.tick().await;
                let Some(scope) = scope.upgrade() else {
                    break;
                };
                log::info!("Resource usage: {}", scope.snapshot());
            }
        });
        Self(task.abort_handle())
    }
}

impl Drop for ResourceReporter {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn local_budget_errors_remain_identifiable_through_wrappers() {
        let error = exhausted();
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
        assert_eq!(error.to_string(), "process resource budget exhausted");
        assert!(is_exhausted(&error));
        let error = std::io::Error::other(std::io::Error::other(error));
        assert!(is_exhausted(&error));
        assert!(!is_exhausted(&std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "process resource budget exhausted",
        )));
    }

    #[test]
    fn unlimited_budget_tracks_usage_without_a_semaphore_ceiling() {
        let budget = Arc::new(Budget::new(None));
        let permit = budget.acquire(usize::MAX).unwrap();
        assert_eq!(budget.snapshot().active, usize::MAX);
        assert!(budget.acquire(1).is_none());
        drop(permit);
        assert_eq!(budget.snapshot().active, 0);
        assert!(budget.acquire(1024).is_some());
    }

    #[test]
    fn permits_bound_work_and_return_on_drop() {
        let budget = Arc::new(Budget::new(Some(3)));
        let first = budget.acquire(2).unwrap();
        assert!(budget.acquire(2).is_none());
        let second = budget.acquire(1).unwrap();
        assert_eq!(budget.snapshot().active, 3);
        assert_eq!(budget.snapshot().peak, 3);
        assert_eq!(budget.snapshot().rejected, 1);
        drop(first);
        drop(second);
        assert_eq!(budget.snapshot().active, 0);
        assert!(budget.acquire(3).is_some());
    }

    #[test]
    fn peer_entries_are_released_with_connections() {
        let scope = test_support::new_scope(GlobalLimits::default());
        let peer: IpAddr = "198.51.100.254".parse().unwrap();
        let permit = scope.try_connection(Some(peer)).unwrap();
        assert_eq!(scope.snapshot().connections.active, 1);
        drop(permit);
        assert_eq!(scope.snapshot().connections.active, 0);
    }

    #[tokio::test]
    async fn cancelled_work_returns_its_budget() {
        let budget = Arc::new(Budget::new(Some(1)));
        let permit = budget.acquire(1).unwrap();
        let task = tokio::spawn(async move {
            let _permit = permit;
            std::future::pending::<()>().await;
        });
        task.abort();
        let _ = task.await;
        assert_eq!(budget.snapshot().active, 0);
    }

    #[test]
    fn yaml_limits_apply_in_a_fresh_runtime_scope() {
        let scope = test_support::new_scope(GlobalLimits::default());
        verify_yaml_limits(&scope);
    }

    fn verify_yaml_limits(scope: &Arc<ResourceScope>) {
        let defaults = scope.limits();
        verify_unlimited_admission(scope, defaults);
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        configure_yaml_limits(scope);
        verify_connection_admission(scope, peer);
        verify_stream_reload(scope, defaults);
    }

    fn verify_unlimited_admission(scope: &Arc<ResourceScope>, defaults: GlobalLimits) {
        assert!(defaults.max_connections.is_none());
        assert!(defaults.max_connections_per_ip.is_none());
        assert!(defaults.max_streams.is_none());
        assert!(defaults.quic_memory_bytes.is_none());
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        let connections: Vec<_> = (0..1024)
            .map(|_| scope.try_connection(Some(peer)).unwrap())
            .collect();
        let streams: Vec<_> = (0..1024).map(|_| scope.try_stream().unwrap()).collect();
        let memory = scope.try_quic_memory(128 << 20).unwrap();
        drop((connections, streams, memory));
    }

    fn configure_yaml_limits(scope: &Arc<ResourceScope>) {
        let configs = serde_yaml::from_str(
            r#"- global_limits:
    max_connections: 2
    max_connections_per_ip: 1
    max_streams: 1
    quic_memory_bytes: 16777216
"#,
        )
        .unwrap();
        let config = crate::config::create_server_configs(configs).unwrap();
        scope.configure(config.global_limits).unwrap();
        assert_eq!(scope.limits().max_connections, Some(2));
        assert_eq!(scope.limits().max_connections_per_ip, Some(1));
    }

    fn verify_connection_admission(scope: &Arc<ResourceScope>, peer: IpAddr) {
        let first = scope.try_connection(Some(peer)).unwrap();
        assert!(scope.try_connection(Some(peer)).is_none());
        let second = scope.try_connection(None).unwrap();
        assert!(scope.try_connection(None).is_none());
        drop(first);
        drop(second);
        assert_eq!(scope.snapshot().connections.active, 0);
    }

    fn verify_stream_reload(scope: &Arc<ResourceScope>, defaults: GlobalLimits) {
        let stream = scope.try_stream().unwrap();
        assert!(scope.try_stream().is_none());
        scope.configure(defaults).unwrap();
        let second_stream = scope.try_stream().unwrap();
        assert_eq!(scope.snapshot().streams.active, 2);
        drop((stream, second_stream));
        assert_eq!(scope.snapshot().streams.active, 0);
    }

    #[test]
    fn changing_limits_preserves_outstanding_reservations() {
        let budget = Arc::new(Budget::new(None));
        let first = budget.acquire(3).unwrap();
        budget.set_limit(Some(2));
        assert_eq!(budget.snapshot().active, 3);
        assert!(budget.acquire(1).is_none());
        drop(first);
        let second = budget.acquire(2).unwrap();
        assert!(budget.acquire(1).is_none());
        budget.set_limit(None);
        let third = budget.acquire(1024).unwrap();
        drop((second, third));
        assert_eq!(budget.snapshot().active, 0);
    }

    #[tokio::test]
    async fn merging_permits_preserves_accounting_without_release_notifications() {
        let budget = Arc::new(Budget::new(Some(2)));
        let mut first = budget.acquire(1).unwrap();
        let second = budget.acquire(1).unwrap();
        let released = budget.released();
        tokio::pin!(released);
        assert!(futures::poll!(&mut released).is_pending());
        first.merge(second);
        drop(budget.acquire(0).unwrap());
        assert_eq!(budget.snapshot().active, 2);
        assert!(futures::poll!(&mut released).is_pending());
        drop(first.split(1));
        assert!(futures::poll!(&mut released).is_ready());
        assert_eq!(budget.snapshot().active, 1);
        drop(first);
        assert_eq!(budget.snapshot().active, 0);
    }

    #[test]
    fn concurrent_admission_does_not_exceed_explicit_limit() {
        let budget = Arc::new(Budget::new(Some(4)));
        let barrier = std::sync::Barrier::new(9);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let permit = budget.acquire(1);
                    barrier.wait();
                    barrier.wait();
                    drop(permit);
                });
            }
            barrier.wait();
            assert_eq!(budget.snapshot().active, 4);
            assert_eq!(budget.snapshot().rejected, 4);
            barrier.wait();
        });
        assert_eq!(budget.snapshot().active, 0);
        assert_eq!(budget.snapshot().peak, 4);
    }
}
