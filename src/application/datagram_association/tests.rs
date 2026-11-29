use super::*;
use blazecore_domain::datagram_association::{
    DatagramRead, Directions, DrainWork, OutgoingWrite, PACKET, ReplyRoute, Retirement, SessionEnd,
};
use core::cell::{Cell, RefCell};
use core::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reserve {
    Stream,
    Slot,
    Bytes(usize),
}

#[derive(Default)]
struct Ledger {
    attempts: RefCell<Vec<Reserve>>,
    active: Cell<usize>,
}

struct Permit<'a>(&'a Ledger);

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.active.set(self.0.active.get() - 1);
    }
}

struct Budget<'a> {
    ledger: &'a Ledger,
    fail: Option<Reserve>,
}

impl<'a> Budget<'a> {
    fn reserve(&self, wanted: Reserve) -> Option<Permit<'a>> {
        self.ledger.attempts.borrow_mut().push(wanted);
        if self.fail == Some(wanted) {
            return None;
        }
        self.ledger.active.set(self.ledger.active.get() + 1);
        Some(Permit(self.ledger))
    }
}

impl<'a> StartupBudget for Budget<'a> {
    type Permit = Permit<'a>;

    fn reserve_stream(&mut self) -> Option<Self::Permit> {
        self.reserve(Reserve::Stream)
    }

    fn reserve_slot(&mut self) -> Option<Self::Permit> {
        self.reserve(Reserve::Slot)
    }

    fn reserve_bytes(&mut self, bytes: usize) -> Option<Self::Permit> {
        self.reserve(Reserve::Bytes(bytes))
    }
}

#[test]
fn global_create_window_checks_live_quota_only_after_a_free_slot() {
    assert!(!has_create_capacity(0, ROUTER.pending_creates, || {
        panic!("full create window consulted destination quota")
    }));
    assert!(!has_create_capacity(2, 1, || Some(3)));
    assert!(has_create_capacity(2, 1, || Some(4)));
    assert!(has_create_capacity(2, 1, || None));
    assert_eq!(ROUTER.startup_slots(), 64);
    assert_eq!(ROUTER.startup_bytes(), 16 * 65_535);
}

#[test]
fn only_destination_stable_policy_consults_or_populates_the_block_cache() {
    let ledger = Ledger::default();
    let mut budget = Budget {
        ledger: &ledger,
        fail: Some(Reserve::Stream),
    };
    assert!(matches!(
        admit_start(
            BlockCache::select(ReplyRoute::Forward, false),
            || true,
            0,
            &mut budget
        ),
        Err(StartRejected::CachedBlock)
    ));
    assert!(ledger.attempts.borrow().is_empty());

    for (route, protocol_rules) in [
        (ReplyRoute::Forward, true),
        (ReplyRoute::FakeAddress, false),
        (ReplyRoute::LocalDns, false),
    ] {
        let cache = BlockCache::select(route, protocol_rules);
        assert!(matches!(
            admit_start(cache, || panic!("bypass looked up the LRU"), 0, &mut budget),
            Err(StartRejected::StreamQuota)
        ));
        assert_eq!(
            PendingRoute::new(cache).resolve(SetupCompletion::Failed(SetupFailure::PolicyBlock)),
            SetupResolution::Discard { cache_block: false }
        );
    }
}

#[test]
fn startup_reserves_stream_slot_and_bytes_before_retaining_and_rolls_back_on_pressure() {
    let ledger = Ledger::default();
    let mut budget = Budget {
        ledger: &ledger,
        fail: Some(Reserve::Bytes(3)),
    };
    let (cache, no_match) = (BlockCache::Destination, || false);
    assert!(matches!(
        admit_start(cache, no_match, 3, &mut budget),
        Err(StartRejected::Startup(StartupPressure::BytesFull))
    ));
    assert_eq!(
        *ledger.attempts.borrow(),
        [Reserve::Stream, Reserve::Slot, Reserve::Bytes(3)]
    );
    assert_eq!(ledger.active.get(), 0);
    ledger.attempts.borrow_mut().clear();

    let Ok(StartAdmission {
        route,
        stream,
        packet,
    }) = admit_start(cache, no_match, 0, &mut budget)
    else {
        panic!("empty datagram did not acquire a retained slot");
    };
    assert_eq!(
        *ledger.attempts.borrow(),
        [Reserve::Stream, Reserve::Slot, Reserve::Bytes(0)]
    );
    assert_eq!(ledger.active.get(), 3);
    drop(packet);
    assert_eq!(ledger.active.get(), 1);
    assert_eq!(
        route.resolve(SetupCompletion::Connected { cancelled: true }),
        SetupResolution::ActivateThenCancel
    );
    drop(stream);
    assert_eq!(ledger.active.get(), 0);
}

#[test]
fn pending_write_queue_never_restarts_a_later_packet_ahead_of_the_head() {
    let ledger = Ledger::default();
    let mut budget = Budget {
        ledger: &ledger,
        fail: None,
    };
    assert!(matches!(
        retain_pending(ROUTER.startup_packets_per_create, 3, &mut budget),
        Err(StartupPressure::AssociationQueueFull)
    ));
    assert!(ledger.attempts.borrow().is_empty());
    let retained = retain_pending(1, 3, &mut budget).ok().unwrap();
    assert_eq!(
        *ledger.attempts.borrow(),
        [Reserve::Slot, Reserve::Bytes(3)]
    );
    assert_eq!(ROUTER.outgoing_write(false, 1, true), OutgoingWrite::Queue);
    assert_eq!(ROUTER.outgoing_write(false, 4, true), OutgoingWrite::Skip);
    assert_eq!(ROUTER.outgoing_write(false, 4, false), OutgoingWrite::Queue);
    assert_eq!(ROUTER.outgoing_write(false, 0, true), OutgoingWrite::Poll);
    assert_eq!(ROUTER.outgoing_write(true, 0, false), OutgoingWrite::Skip);
    drop(retained);
    assert_eq!(ledger.active.get(), 0);
}

#[test]
fn abandoning_or_failing_setup_never_activates_and_only_policy_failures_cache() {
    for (completion, cache_block) in [
        (SetupCompletion::Abandoned, false),
        (SetupCompletion::Failed(SetupFailure::Other), false),
        (SetupCompletion::Failed(SetupFailure::PolicyBlock), true),
    ] {
        assert_eq!(
            PendingRoute::new(BlockCache::Destination).resolve(completion),
            SetupResolution::Discard { cache_block }
        );
    }
    assert_eq!(
        PendingRoute::new(BlockCache::Destination)
            .resolve(SetupCompletion::Connected { cancelled: false }),
        SetupResolution::Activate
    );
    assert_eq!(SessionEnd::Cancelled.retirement(), Retirement::Drop);
    assert_eq!(SessionEnd::ClientClosed.retirement(), Retirement::Drop);
    assert_eq!(SessionEnd::IdleExpired.retirement(), Retirement::Shutdown);
    assert!(!ROUTER.evict_oldest_shutdown(15));
    assert!(ROUTER.evict_oldest_shutdown(16));
}

#[test]
fn read_eof_keeps_accepted_creates_until_empty_or_until_the_drain_deadline() {
    let ready = |pending_creates| DrainWork {
        sessions: 0,
        pending_creates,
        remote_writes: 0,
        server_writes: 0,
        remote_shutdowns: 0,
        server_flush: false,
    };
    let mut server = Directions::default();
    assert!(!ready(0).complete(server, false));
    assert_eq!(DatagramRead::classify(0, || false), DatagramRead::Message);
    assert_eq!(
        DatagramRead::classify(0, || true),
        DatagramRead::EndOfStream
    );
    assert_eq!(
        DatagramRead::classify(1, || panic!("message consulted EOF-on-empty")),
        DatagramRead::Message
    );
    assert!(server.close_read());
    assert!(!ready(1).complete(server, false));
    assert!(ready(0).complete(server, false));
    assert!(ready(1).complete(server, true));
    assert!(server.close_write());
    assert!(ready(1).complete(server, false));
}

#[test]
fn relay_channels_open_only_after_admission_and_packet_idle_profile_stays_distinct() {
    assert!(open_relay::<(), ()>(|| None, |_| panic!("denied relay allocated channels")).is_none());
    assert_eq!(open_relay(|| Some(7), |n| n), Some((7, 4)));
    assert_eq!(ROUTER.idle_timeout, Duration::from_secs(200));
    assert_eq!(PACKET.session_idle, Duration::from_secs(300));
    assert_eq!(PACKET.destination_idle, Duration::from_secs(120));
    assert_eq!(PACKET.write_timeout, Duration::from_secs(30));
    assert_eq!((PACKET.upload_channel, PACKET.response_channel), (128, 32));
}

#[test]
fn packet_storage_rejects_before_compaction_and_local_limit_precedes_shared_slots() {
    assert!(retain_packet::<(), ()>(8, |_| None, || panic!("retained without permit")).is_none());
    assert_eq!(retain_packet(0, Some, || "empty"), Some((1, "empty")));
    assert!(
        admit_packet_destination::<()>(1, Some(1), || panic!("checked shared slots")).is_none()
    );
    assert_eq!(admit_packet_destination(1, Some(2), || Some(7)), Some(7));
    assert!(!PACKET.session_expired(true, || PACKET.session_idle));
    assert!(PACKET.session_expired(true, || PACKET.session_idle + Duration::from_nanos(1)));
    assert!(PACKET.session_expired(false, || panic!("queried idle for a dead task")));
}
