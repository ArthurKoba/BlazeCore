use super::*;

fn limits(connections: usize, per_peer: usize) -> GlobalLimits {
    GlobalLimits {
        max_connections: Some(connections),
        max_connections_per_ip: Some(per_peer),
        ..GlobalLimits::default()
    }
}

#[test]
fn independent_runtime_scopes_do_not_share_peer_or_global_capacity() {
    let first = crate::resources::test_support::new_scope(limits(1, 1));
    let second = crate::resources::test_support::new_scope(limits(1, 1));
    let peer = Some("192.0.2.1".parse().unwrap());
    let first_permit = first.try_connection(peer).unwrap();
    let second_permit = second.try_connection(peer).unwrap();
    assert!(first.try_connection(peer).is_none());
    assert_eq!(second.snapshot().connections.active, 1);
    assert_eq!(second.snapshot().connections.rejected, 0);
    drop(first_permit);
    drop(second_permit);
    assert_eq!(first.snapshot().connections.active, 0);
    assert_eq!(second.snapshot().connections.active, 0);
}

#[test]
fn per_peer_rejection_releases_global_but_keeps_peak() {
    let scope = crate::resources::test_support::new_scope(limits(8, 1));
    let held = scope
        .try_connection(Some("192.0.2.1".parse().unwrap()))
        .unwrap();
    assert!(
        scope
            .try_connection(Some("::ffff:192.0.2.1".parse().unwrap()))
            .is_none()
    );
    let snapshot = scope.snapshot();
    assert_eq!(snapshot.connections.active, 1);
    assert_eq!(snapshot.connections.peak, 2);
    assert_eq!(snapshot.connections.rejected, 0);
    assert_eq!(snapshot.peer_rejections, 1);
    drop(held);
    assert!(scope.peers.lock().is_empty());
    assert!(
        scope
            .try_connection(Some("192.0.2.1".parse().unwrap()))
            .is_some()
    );
}

#[test]
fn reconfiguration_preserves_held_permits_and_peer_identity() {
    let scope = crate::resources::test_support::new_scope(limits(8, 2));
    let peer = Some("192.0.2.1".parse().unwrap());
    let held = scope.try_connection(peer).unwrap();
    scope.configure(limits(1, 1)).unwrap();
    assert_eq!(scope.snapshot().connections.active, 1);
    assert!(scope.try_connection(peer).is_none());
    assert_eq!(scope.snapshot().peer_rejections, 0);
    scope.configure(limits(8, 2)).unwrap();
    let next = scope.try_connection(peer).unwrap();
    assert_eq!(scope.snapshot().connections.active, 2);
    drop(held);
    drop(next);
    assert_eq!(scope.snapshot().connections.active, 0);
}

#[test]
fn connection_permit_keeps_its_runtime_owner_until_release() {
    let scope = crate::resources::test_support::new_scope(limits(1, 1));
    let weak = Arc::downgrade(&scope);
    let permit = scope
        .try_connection(Some("192.0.2.1".parse().unwrap()))
        .unwrap();
    drop(scope);
    assert_eq!(weak.upgrade().unwrap().snapshot().connections.active, 1);
    drop(permit);
    assert!(weak.upgrade().is_none());
}

#[test]
fn zero_memory_reservation_rejects_when_reconfigured_below_live_usage() {
    let scope = crate::resources::test_support::new_scope(GlobalLimits {
        quic_memory_bytes: Some(2 << 20),
        ..GlobalLimits::default()
    });
    let held = scope.try_quic_memory(2 << 20).unwrap();
    scope
        .configure(GlobalLimits {
            quic_memory_bytes: Some(1 << 20),
            ..GlobalLimits::default()
        })
        .unwrap();
    assert!(scope.try_quic_memory(0).is_none());
    assert_eq!(scope.snapshot().quic_buffer_bytes.rejected, 1);
    drop(held);
    assert!(scope.try_quic_memory(0).is_some());
}
