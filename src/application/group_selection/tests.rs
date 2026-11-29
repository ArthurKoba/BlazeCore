use super::*;
use blazecore_domain::group_selection::ChainCapabilities;
use std::sync::{Arc, Mutex};
#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Next(Cursor),
    Select(usize, bool),
    Touch,
}
type Events = Arc<Mutex<Vec<Event>>>;
struct Cursors {
    values: [u32; 2],
    events: Events,
}
impl CursorEffects for Cursors {
    fn next(&mut self, cursor: Cursor) -> u32 {
        self.events.lock().unwrap().push(Event::Next(cursor));
        let index = usize::from(cursor == Cursor::Udp);
        let ticket = self.values[index];
        self.values[index] = ticket.wrapping_add(1);
        ticket
    }
}
struct Paths {
    events: Events,
    fail: bool,
}
impl PathEffects for Paths {
    type Path = (usize, bool);
    type Error = &'static str;
    fn select(&mut self, index: usize, require_udp: bool) -> Result<Self::Path, Self::Error> {
        self.events
            .lock()
            .unwrap()
            .push(Event::Select(index, require_udp));
        if self.fail {
            return Err("path unavailable");
        }
        Ok((index, require_udp))
    }
    fn touch_automatic(&mut self, _: &Self::Path) {
        self.events.lock().unwrap().push(Event::Touch);
    }
}
fn fixture(direct_only: bool, udp: bool) -> (GroupPlan, Cursors, Paths) {
    let events = Events::default();
    let plan = GroupPlan::new((0..3).map(|_| ChainCapabilities {
        udp,
        direct_only,
        may_direct: direct_only,
    }))
    .unwrap();
    (
        plan,
        Cursors {
            values: [0; 2],
            events: events.clone(),
        },
        Paths {
            events,
            fail: false,
        },
    )
}
#[test]
fn tcp_is_independent_and_dns_shares_udp_cursor() {
    let (plan, mut cursors, mut paths) = fixture(true, true);
    for (purpose, expected) in [
        (Purpose::Udp, (0, true)),
        (Purpose::Tcp, (0, false)),
        (Purpose::DnsDirectInterface, (1, true)),
        (Purpose::Udp, (2, true)),
        (Purpose::Tcp, (1, false)),
    ] {
        assert_eq!(
            select(&plan, purpose, &mut cursors, &mut paths),
            Ok(expected)
        );
    }
    assert_eq!(
        *paths.events.lock().unwrap(),
        [
            Event::Next(Cursor::Udp),
            Event::Select(0, true),
            Event::Next(Cursor::Tcp),
            Event::Select(0, false),
            Event::Next(Cursor::Udp),
            Event::Select(1, true),
            Event::Touch,
            Event::Next(Cursor::Udp),
            Event::Select(2, true),
            Event::Next(Cursor::Tcp),
            Event::Select(1, false),
        ]
    );
}
#[test]
fn rejected_preflight_has_no_effects() {
    let (plan, mut cursors, mut paths) = fixture(false, false);
    for (purpose, error) in [
        (Purpose::Udp, GroupError::UnsupportedUdp),
        (Purpose::DnsDirectInterface, GroupError::DnsRequiresDirect),
    ] {
        assert_eq!(
            select(&plan, purpose, &mut cursors, &mut paths),
            Err(SelectionError::Group(error))
        );
    }
    assert!(paths.events.lock().unwrap().is_empty());
    assert_eq!(cursors.values, [0, 0]);
}
#[test]
fn failed_inner_path_consumes_ticket_without_automatic_touch() {
    let (plan, mut cursors, mut paths) = fixture(true, true);
    paths.fail = true;
    assert_eq!(
        select(&plan, Purpose::DnsDirectInterface, &mut cursors, &mut paths),
        Err(SelectionError::Path("path unavailable"))
    );
    paths.fail = false;
    assert_eq!(
        select(&plan, Purpose::Udp, &mut cursors, &mut paths),
        Ok((1, true))
    );
    assert_eq!(
        *paths.events.lock().unwrap(),
        [
            Event::Next(Cursor::Udp),
            Event::Select(0, true),
            Event::Next(Cursor::Udp),
            Event::Select(1, true)
        ]
    );
}
#[test]
fn cursor_wrap_keeps_u32_ticket_semantics() {
    let (plan, mut cursors, mut paths) = fixture(true, true);
    cursors.values[1] = u32::MAX;
    assert_eq!(
        select(&plan, Purpose::Udp, &mut cursors, &mut paths),
        Ok((u32::MAX as usize % 3, true))
    );
    assert_eq!(
        select(&plan, Purpose::DnsDirectInterface, &mut cursors, &mut paths),
        Ok((0, true))
    );
    assert_eq!(cursors.values, [0, 1]);
}
