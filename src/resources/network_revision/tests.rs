use super::*;

#[tokio::test]
async fn replacement_ignores_old_events_but_fences_an_in_flight_result() {
    let revision = NetworkRevision::default();
    let old = revision.observer();
    old.start();
    let before = revision.checkpoint();
    let current = revision.observer();
    assert_eq!(
        revision.checkpoint(),
        before,
        "draft observer must not own the active state"
    );
    current.start();
    let active = revision.checkpoint();
    old.advance();
    old.stop();
    assert_eq!(revision.checkpoint(), active);
    assert!(active.cacheable());

    let result = revision
        .while_current(active, async { current.advance() })
        .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
}

#[test]
fn degraded_observer_reconciles_without_restoring_cache_or_applying_a_stale_binding() {
    let revision = NetworkRevision::default();
    let observer = revision.observer();
    observer.start_degraded();
    let before = observer.checkpoint();
    assert!(!before.cacheable());
    observer.begin_reconcile();
    let waiting = observer.checkpoint();
    assert_ne!(before, waiting);
    assert!(revision.if_current(waiting, || ()).is_err());
    assert_eq!(
        observer.with_binding_checkpoint(before, || unreachable!()),
        None::<()>
    );
    assert_eq!(observer.with_binding_checkpoint(waiting, || ()), Some(()));

    observer.finish_reconcile(waiting);
    let after = observer.checkpoint();
    assert!(!after.cacheable());
    assert!(revision.if_current(after, || ()).is_ok());
    observer.advance();
    assert_ne!(observer.checkpoint(), after);
    assert!(!observer.checkpoint().cacheable());
}
