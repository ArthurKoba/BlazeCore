use blazecore_domain::datagram_association::ROUTER;
use blazecore_domain::datagram_setup::FIRST_DATAGRAM_PEEK;
use tokio::sync::oneshot;
use tokio::time::{Instant, timeout_at};

use crate::sniff::QuicVersion;
use crate::sniff::udp::{AutoInitial, PendingInitial, Progress};

use super::ingress::DatagramTarget;

pub(super) struct HostnameReceiver {
    receiver: oneshot::Receiver<Option<String>>,
    deadline: Instant,
    verify_authority: Option<QuicVersion>,
    route_hostname: bool,
}

pub(super) struct PendingQuic {
    probe: Box<PendingInitial>,
    hostname: oneshot::Sender<Option<String>>,
    deadline: Instant,
}

pub(super) fn start(target: &mut DatagramTarget) -> Option<(PendingQuic, HostnameReceiver)> {
    let hint = target.hint_mut()?;
    let (probe, verify_authority, route_hostname) = match hint.start_auto_authority() {
        Some((probe, version, route_hostname)) => (probe, Some(version), route_hostname),
        None => (hint.pending_initial.take()?, None, true),
    };
    let deadline = Instant::now() + FIRST_DATAGRAM_PEEK.timeout;
    let (hostname, receiver) = oneshot::channel();
    Some((
        PendingQuic {
            probe,
            hostname,
            deadline,
        },
        HostnameReceiver {
            receiver,
            deadline,
            verify_authority,
            route_hostname,
        },
    ))
}

pub(super) fn observe(state: &mut Option<PendingQuic>, packet: &[u8], retained: usize) {
    let Some(pending) = state.as_mut() else {
        return;
    };
    if Instant::now() >= pending.deadline {
        *state = None;
        return;
    }
    let hostname = match pending.probe.observe(packet) {
        Progress::Finished(hostname) => hostname,
        Progress::Pending if retained < ROUTER.startup_packets_per_create => return,
        Progress::Pending => None,
    };
    if let Some(pending) = state.take() {
        let _ = pending.hostname.send(hostname);
    }
}

pub(super) fn discard_closed(state: &mut Option<PendingQuic>) {
    if state
        .as_ref()
        .is_some_and(|pending| pending.hostname.is_closed())
    {
        *state = None;
    }
}

pub(super) async fn apply_hostname(target: &mut DatagramTarget, hostname: HostnameReceiver) {
    let HostnameReceiver {
        receiver,
        deadline,
        verify_authority,
        route_hostname,
    } = hostname;
    if let Ok(Ok(Some(hostname))) = timeout_at(deadline, receiver).await
        && let Some(hint) = target.hint_mut()
    {
        if let Some(version) = verify_authority {
            if route_hostname {
                hint.hostname = Some(hostname.clone());
            }
            hint.auto_initial = Some(AutoInitial::VerifiedName(version, hostname));
        } else {
            hint.hostname = Some(hostname);
        }
    }
}
