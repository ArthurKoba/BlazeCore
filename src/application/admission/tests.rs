use super::*;

struct Effects {
    global: bool,
    peer: bool,
    trace: Vec<&'static str>,
    seen_peer: Option<IpAddr>,
}
impl Effects {
    fn new(global: bool, peer: bool) -> Self {
        Self {
            global,
            peer,
            trace: Vec::new(),
            seen_peer: None,
        }
    }
}
impl ConnectionEffects for Effects {
    type GlobalReservation = u8;
    type Permit = (u8, Option<IpAddr>);
    fn reserve_global(&mut self) -> Option<u8> {
        self.trace.push("global");
        self.global.then_some(7)
    }
    fn reserve_peer(&mut self, peer: IpAddr) -> bool {
        self.trace.push("peer");
        self.seen_peer = Some(peer);
        self.peer
    }
    fn commit(&mut self, global: u8, peer: Option<IpAddr>) -> Self::Permit {
        self.trace.push("commit");
        (global, peer)
    }
    fn rollback_global(&mut self, global: u8) {
        assert_eq!(global, 7);
        self.trace.push("rollback");
    }
}

#[test]
fn global_failure_never_attempts_peer_admission() {
    let mut effects = Effects::new(false, false);
    assert!(connection(&mut effects, Some("127.0.0.1".parse().unwrap())).is_none());
    assert_eq!(effects.trace, ["global"]);
}
#[test]
fn peer_failure_rolls_back_before_return() {
    let mut effects = Effects::new(true, false);
    assert!(connection(&mut effects, Some("127.0.0.1".parse().unwrap())).is_none());
    assert_eq!(effects.trace, ["global", "peer", "rollback"]);
}
#[test]
fn peerless_connection_skips_peer_effect_entirely() {
    let mut effects = Effects::new(true, false);
    assert_eq!(connection(&mut effects, None), Some((7, None)));
    assert_eq!(effects.trace, ["global", "commit"]);
}
#[test]
fn mapped_peer_is_canonical_for_check_and_committed_permit() {
    let mut effects = Effects::new(true, true);
    let peer = "127.0.0.1".parse().unwrap();
    assert_eq!(
        connection(&mut effects, Some("::ffff:127.0.0.1".parse().unwrap())),
        Some((7, Some(peer)))
    );
    assert_eq!(effects.seen_peer, Some(peer));
    assert_eq!(effects.trace, ["global", "peer", "commit"]);
}
