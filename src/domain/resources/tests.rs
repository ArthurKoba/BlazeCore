use super::*;

#[test]
fn unlimited_budget_rejects_overflow_without_counting_a_limit_rejection() {
    let mut budget = BudgetAccounting::new(None);
    assert!(budget.try_acquire(usize::MAX));
    assert_eq!(budget.available(), 0);
    assert!(!budget.try_acquire(1));
    assert_eq!(
        budget.snapshot(),
        BudgetSnapshot {
            active: usize::MAX,
            peak: usize::MAX,
            rejected: 0
        }
    );
    assert!(budget.try_acquire(0));
    budget.release(usize::MAX);
    assert_eq!(budget.available(), usize::MAX);
    assert_eq!(budget.snapshot().peak, usize::MAX);
}

#[test]
fn zero_and_reduced_caps_keep_existing_reservations() {
    let mut budget = BudgetAccounting::new(Some(0));
    assert!(budget.try_acquire(0));
    assert!(!budget.try_acquire(1));
    assert_eq!(budget.snapshot().rejected, 1);
    budget.set_limit(Some(4));
    assert!(budget.try_acquire(4));
    budget.set_limit(Some(2));
    assert_eq!(budget.limit(), Some(2));
    assert_eq!(budget.available(), 0);
    assert!(!budget.try_acquire(0));
    assert_eq!(budget.snapshot().rejected, 2);
    budget.release(3);
    assert_eq!(budget.available(), 1);
    assert!(budget.try_acquire(1));
    budget.release(2);
    assert_eq!(budget.snapshot().active, 0);
    assert_eq!(budget.snapshot().peak, 4);
}

fn policy() -> PacketPolicy {
    PacketPolicy {
        tcp_buffer_size: 128 * 1024,
        tcp_memory_bytes: None,
        max_tcp_connections: None,
        max_udp_sessions: None,
        max_udp_destinations: None,
        max_udp_destinations_per_session: None,
        max_udp_queued_bytes: None,
    }
}

#[test]
fn packet_boundaries_apply_to_every_admission_limit() {
    let base = policy();
    assert_eq!(base.validate(), Ok(()));
    for value in [1024, 16 * 1024 * 1024] {
        assert_eq!(
            PacketPolicy {
                tcp_buffer_size: value,
                ..base
            }
            .validate(),
            Ok(())
        );
    }
    let invalid = [
        PacketPolicy {
            tcp_buffer_size: 1023,
            ..base
        },
        PacketPolicy {
            tcp_buffer_size: 16 * 1024 * 1024 + 1,
            ..base
        },
        PacketPolicy {
            tcp_memory_bytes: Some(4 * base.tcp_buffer_size - 1),
            ..base
        },
        PacketPolicy {
            max_tcp_connections: Some(0),
            ..base
        },
        PacketPolicy {
            max_udp_sessions: Some(0),
            ..base
        },
        PacketPolicy {
            max_udp_destinations: Some(0),
            ..base
        },
        PacketPolicy {
            max_udp_destinations_per_session: Some(0),
            ..base
        },
        PacketPolicy {
            max_udp_queued_bytes: Some(65534),
            ..base
        },
    ];
    for policy in invalid {
        assert_eq!(policy.validate(), Err(InvalidPacketPolicy));
    }
    assert_eq!(
        PacketPolicy {
            max_udp_queued_bytes: Some(65535),
            ..base
        }
        .validate(),
        Ok(())
    );
}

#[test]
fn tcp_admission_uses_the_smaller_count_and_four_buffer_memory_capacity() {
    let mut policy = policy();
    assert_eq!(policy.tcp_connection_limit(), None);
    policy.max_tcp_connections = Some(1024);
    assert_eq!(policy.tcp_connection_limit(), Some(1024));
    policy.tcp_memory_bytes = Some(4 * policy.tcp_buffer_size);
    assert_eq!(policy.tcp_connection_limit(), Some(1));
    policy.max_tcp_connections = None;
    assert_eq!(policy.tcp_connection_limit(), Some(1));
    policy.tcp_memory_bytes = Some(usize::MAX);
    policy.tcp_buffer_size = 1024;
    assert_eq!(policy.tcp_connection_limit(), Some(usize::MAX / 4 / 1024));
}

#[test]
fn canonical_peer_limits_share_ipv4_mapped_identity_and_release() {
    let mut peers = PeerAccounting::default();
    let ipv4 = "192.0.2.1".parse().unwrap();
    let mapped = "::ffff:192.0.2.1".parse().unwrap();
    assert!(peers.try_acquire(ipv4, Some(1)));
    assert!(!peers.try_acquire(mapped, Some(1)));
    assert_eq!(peers.active(mapped), 1);
    peers.release(mapped);
    assert!(peers.is_empty());
    assert_eq!(peers.active(ipv4), 0);
    assert!(peers.try_acquire(mapped, Some(1)));
}

#[test]
fn reduced_cap_rejects_zero_byte_requests_until_live_usage_is_released() {
    let mut budget = BudgetAccounting::new(None);
    assert!(budget.try_acquire(2));
    budget.set_limit(Some(1));
    assert!(!budget.try_acquire(0));
    assert_eq!(budget.snapshot().rejected, 1);
    budget.release(2);
    assert!(budget.try_acquire(0));
    assert_eq!(budget.snapshot().active, 0);
}
