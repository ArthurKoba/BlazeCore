use std::io;
use std::pin::Pin;
use std::sync::Weak;
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use tokio::io::ReadBuf;
use tokio::time::{Instant, Sleep, sleep_until};

use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncShutdownMessage,
    AsyncWriteMessage,
};
use crate::control::flows::FlowRegistry;
use crate::sniff::udp::{
    RepeatInitial, RepeatProgress, RetryHint, RetryOriginal, VersionNegotiationHint,
    discord_ip_discovery_request, dtls_repeat_eligibility, quic_initial_envelope,
    stun_repeat_eligibility, version_negotiation_envelope, wireguard_control, wireguard_initiation,
};

use super::dtls_flight_repeat::DtlsFlightRepeat;
use super::one_shot_repeat::{one_shot_eligibility, one_shot_limits};
use super::paced_repeat::PacedRepeats;
use super::quic_reorder::QuicInitialReorder;
use super::{InitialProtocol, NoteEvent, note_udp, send_udp_repeats};
use blazecore_domain::anti_dpi::{
    DatagramStrategy, DtlsRepeatBudget, ProtocolBranch, QuicReorderBudget, QuicRepeatBudget,
    UdpProtocolProfiles, UnmatchedProtocol,
};

enum RepeatWindow {
    // Only a tracked strict map observes rejection while classification is pending.
    First(Option<Weak<FlowRegistry>>),
    Open {
        expiry: Pin<Box<Sleep>>,
        remaining: u8,
        flight: Flight,
    },
    Closed,
    FirstWriteFailed,
}

enum MappedFirst {
    Quic,
    QuicReorder(QuicReorderBudget),
    DtlsFlight(DtlsRepeatBudget),
    OneShot {
        strategy: DatagramStrategy,
        eligible: bool,
    },
    Pass,
    Reject,
}

#[derive(Clone, Copy)]
pub(crate) enum UdpFirstProtocol {
    Quic,
    Discord,
    Stun { binding: bool },
    Wireguard { initiation: bool },
    Dtls { client_hello: bool },
    Unrecognized,
}

impl UdpFirstProtocol {
    pub(crate) fn detect(bytes: &[u8]) -> Self {
        if discord_ip_discovery_request(bytes) {
            Self::Discord
        } else if quic_initial_envelope(bytes) {
            Self::Quic
        } else if let Some(binding) = stun_repeat_eligibility(bytes) {
            Self::Stun { binding }
        } else if wireguard_control(bytes) {
            Self::Wireguard {
                initiation: wireguard_initiation(bytes),
            }
        } else if let Some(client_hello) = dtls_repeat_eligibility(bytes) {
            Self::Dtls { client_hello }
        } else {
            Self::Unrecognized
        }
    }
}

impl MappedFirst {
    fn classify(profiles: UdpProtocolProfiles, first: UdpFirstProtocol) -> Self {
        let (branch, eligible) = match first {
            UdpFirstProtocol::Quic => (profiles.quic_branch(), true),
            UdpFirstProtocol::Discord => (profiles.discord_branch(), true),
            UdpFirstProtocol::Stun { binding } => (profiles.stun_branch(), binding),
            UdpFirstProtocol::Wireguard { initiation } => (profiles.wireguard_branch(), initiation),
            UdpFirstProtocol::Dtls { client_hello } => (profiles.dtls_branch(), client_hello),
            UdpFirstProtocol::Unrecognized => (None, false),
        };
        match branch {
            Some(ProtocolBranch::Profile(strategy)) => match strategy {
                DatagramStrategy::QuicInitialReorder(budget) => Self::QuicReorder(budget),
                DatagramStrategy::QuicInitialRepeat(_) => Self::Quic,
                DatagramStrategy::DtlsClientHelloRepeat(budget) if budget.tracks_flight() => {
                    Self::DtlsFlight(budget)
                }
                _ => Self::OneShot { strategy, eligible },
            },
            Some(ProtocolBranch::Pass) => Self::Pass,
            Some(ProtocolBranch::Reject) => Self::Reject,
            None => match profiles.unmatched() {
                UnmatchedProtocol::Pass => Self::Pass,
                UnmatchedProtocol::Reject => Self::Reject,
            },
        }
    }
}

fn mapped_strategy(profiles: UdpProtocolProfiles) -> DatagramStrategy {
    profiles
        .quic()
        .or_else(|| profiles.discord())
        .or_else(|| profiles.stun())
        .or_else(|| profiles.wireguard())
        .or_else(|| profiles.dtls())
        .expect("UDP protocol profiles always contain at least one profile")
}

pub(crate) fn reject_buffered_udp(
    profiles: UdpProtocolProfiles,
    first: UdpFirstProtocol,
    registry: Option<&FlowRegistry>,
) -> Option<Box<dyn AsyncMessageStream>> {
    if !matches!(MappedFirst::classify(profiles, first), MappedFirst::Reject) {
        return None;
    }
    if let Some(registry) = registry {
        registry.record_anti_dpi_udp_reject();
    }
    Some(Box::new(QuicInitialRepeat {
        inner: None,
        window: RepeatWindow::Closed,
        remaining_repeat_payload_bytes: None,
        strategy: mapped_strategy(profiles),
        protocols: None,
        initial_reader: None,
        paced: None,
        pacing_closed: false,
    }))
}

enum Flight {
    ClientHello {
        hello: Box<RepeatInitial>,
        previous: Option<RepeatRetryOriginal>,
        previous_version: Option<Box<RetryOriginal>>,
    },
    Retryable(RetryFlight),
}

struct RepeatRetryOriginal {
    identity: RetryOriginal,
    token: Option<Box<[u8; 32]>>,
}

impl RepeatRetryOriginal {
    fn from_first(bytes: &[u8]) -> Option<Self> {
        let (identity, token) = RetryOriginal::from_repeat_initial(bytes)?;
        Some(Self {
            identity,
            token: token.map(Box::new),
        })
    }

    fn matches(&self, bytes: &[u8]) -> bool {
        self.identity
            .matches_repeat_initial(bytes, self.token.as_deref())
    }
}

struct RetryFlight {
    original: RepeatRetryOriginal,
    hello: Option<Box<RepeatInitial>>,
    hint: Option<RetryHint>,
    version_hint: Option<VersionNegotiationHint>,
    previous_version: Option<Box<RetryOriginal>>,
}

impl Flight {
    fn sent(self, bytes: &[u8]) -> (Option<Self>, bool) {
        let previous_version = match &self {
            Self::Retryable(flight) => &flight.previous_version,
            Self::ClientHello {
                previous_version, ..
            } => previous_version,
        };
        if previous_version
            .as_ref()
            .is_some_and(|previous| previous.matches_cold_initial(bytes))
        {
            return (Some(self), false);
        }
        match self {
            Self::ClientHello {
                previous: Some(ref original),
                ..
            } if original.matches(bytes) => (Some(self), false),
            Self::ClientHello {
                hello,
                previous,
                previous_version,
            } => Self::from_progress(hello.observe(bytes), previous, previous_version),
            Self::Retryable(flight) => flight.sent(bytes),
        }
    }

    fn retryable(
        progress: RepeatProgress,
        original: RepeatRetryOriginal,
        previous_version: Option<Box<RetryOriginal>>,
    ) -> (Option<Self>, bool) {
        let (hello, repeat) = progress_parts(progress);
        (
            Some(Self::Retryable(RetryFlight {
                original,
                hello,
                hint: None,
                version_hint: None,
                previous_version,
            })),
            repeat,
        )
    }

    fn from_progress(
        progress: Option<RepeatProgress>,
        previous: Option<RepeatRetryOriginal>,
        previous_version: Option<Box<RetryOriginal>>,
    ) -> (Option<Self>, bool) {
        let Some(progress) = progress else {
            return (None, false);
        };
        let (hello, repeat) = progress_parts(progress);
        (
            hello.map(|hello| Self::ClientHello {
                hello,
                previous,
                previous_version,
            }),
            repeat,
        )
    }

    fn first(progress: RepeatProgress, bytes: &[u8]) -> (Option<Self>, bool) {
        if let Some(original) = RepeatRetryOriginal::from_first(bytes) {
            return Self::retryable(progress, original, None);
        }
        Self::from_progress(Some(progress), None, None)
    }

    fn observe_reply(&mut self, bytes: &[u8]) -> bool {
        match self {
            Self::ClientHello { hello, .. } => {
                hello.observe_server_initial(bytes);
                true
            }
            Self::Retryable(flight) => {
                if flight.observe_hint(bytes) {
                    return true;
                }
                if let Some(mut hello) = flight.hello.take() {
                    hello.observe_server_initial(bytes);
                    // A normal server reply ends hint eligibility. An existing
                    // fragmented ClientHello can still finish.
                    *self = Self::ClientHello {
                        hello,
                        previous: None,
                        previous_version: flight.previous_version.take(),
                    };
                    return true;
                }
                false
            }
        }
    }
}

impl RetryFlight {
    fn sent(self, bytes: &[u8]) -> (Option<Flight>, bool) {
        if self.original.matches(bytes) {
            return self.sent_original(bytes);
        }
        if let Some(hint) = self.hint {
            // Release the pre-Retry assembly before starting the new flight.
            drop(self.hello);
            return Flight::from_progress(
                self.original.identity.follow_initial(&hint, bytes),
                Some(self.original),
                self.previous_version,
            );
        }
        if let Some(hint) = self.version_hint {
            if let Some((identity, progress)) = self
                .original
                .identity
                .follow_negotiated_initial(hint, bytes)
            {
                let original = RepeatRetryOriginal {
                    identity,
                    token: None,
                };
                return Flight::retryable(
                    progress,
                    original,
                    Some(Box::new(self.original.identity)),
                );
            }
            return (Some(Flight::Retryable(self)), false);
        }
        (None, false)
    }

    fn sent_original(mut self, bytes: &[u8]) -> (Option<Flight>, bool) {
        let repeat = match self.hello.take() {
            Some(hello) if self.hint.is_none() => {
                let Some(progress) = hello.observe(bytes) else {
                    return (None, false);
                };
                let (hello, repeat) = progress_parts(progress);
                self.hello = hello;
                repeat
            }
            hello => {
                self.hello = hello;
                false
            }
        };
        (Some(Flight::Retryable(self)), repeat)
    }

    fn observe_hint(&mut self, bytes: &[u8]) -> bool {
        if version_negotiation_envelope(bytes) {
            if self.original.token.is_none()
                && self.hint.is_none()
                && self.previous_version.is_none()
            {
                self.original
                    .identity
                    .observe_version_negotiation(bytes, &mut self.version_hint);
            }
            return true;
        }
        self.original.identity.observe_retry(bytes, &mut self.hint)
    }
}

fn progress_parts(progress: RepeatProgress) -> (Option<Box<RepeatInitial>>, bool) {
    match progress {
        RepeatProgress::Complete { repeat } => (None, repeat),
        RepeatProgress::Incomplete { hello, repeat } => (Some(hello), repeat),
    }
}

pub(crate) struct QuicInitialRepeat {
    // Absent after a strict unmatched decision. The logical destination remains live.
    inner: Option<Box<dyn AsyncMessageStream>>,
    window: RepeatWindow,
    remaining_repeat_payload_bytes: Option<u32>,
    strategy: DatagramStrategy,
    protocols: Option<UdpProtocolProfiles>,
    initial_reader: Option<Waker>,
    paced: Option<Box<PacedRepeats>>,
    pacing_closed: bool,
}

impl QuicInitialRepeat {
    pub(crate) fn new(inner: Box<dyn AsyncMessageStream>, budget: QuicRepeatBudget) -> Self {
        Self::for_strategy(inner, DatagramStrategy::QuicInitialRepeat(budget))
    }

    pub(super) fn with_discord(
        inner: Box<dyn AsyncMessageStream>,
        budget: QuicRepeatBudget,
    ) -> Self {
        Self::for_strategy(inner, DatagramStrategy::UdpInitialRepeat(budget))
    }

    pub(super) fn with_protocols(
        inner: Box<dyn AsyncMessageStream>,
        protocols: UdpProtocolProfiles,
        rejects: Option<Weak<FlowRegistry>>,
    ) -> Self {
        let strategy = mapped_strategy(protocols);
        Self {
            inner: Some(inner),
            window: RepeatWindow::First(rejects),
            remaining_repeat_payload_bytes: None,
            strategy,
            protocols: Some(protocols),
            initial_reader: None,
            paced: None,
            pacing_closed: false,
        }
    }

    pub(super) fn for_strategy(
        inner: Box<dyn AsyncMessageStream>,
        strategy: DatagramStrategy,
    ) -> Self {
        let repeat = Self {
            inner: Some(inner),
            window: RepeatWindow::First(None),
            remaining_repeat_payload_bytes: None,
            strategy,
            protocols: None,
            initial_reader: None,
            paced: PacedRepeats::for_strategy(strategy),
            pacing_closed: false,
        };
        repeat.note(NoteEvent::Selected);
        repeat
    }

    fn note(&self, event: NoteEvent) {
        if let Some(inner) = &self.inner {
            note_udp(&**inner, self.strategy, event);
        }
    }

    fn poll_expiry(&mut self, cx: &mut Context<'_>) {
        if let RepeatWindow::Open { expiry, .. } = &mut self.window
            && expired(expiry, cx)
        {
            self.window = RepeatWindow::Closed;
        }
    }

    fn observe_sent(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        accepted_at: Option<Instant>,
    ) -> Option<Instant> {
        if matches!(
            self.window,
            RepeatWindow::Closed | RepeatWindow::FirstWriteFailed
        ) {
            return None;
        }
        let budget = self.strategy.quic_repeat_budget()?;
        let ((flight, repeat), remaining, expiry, deadline) =
            match std::mem::replace(&mut self.window, RepeatWindow::Closed) {
                RepeatWindow::First(_) => {
                    self.remaining_repeat_payload_bytes = budget
                        .max_repeat_payload_bytes()
                        .map(|limit| limit.as_bytes());
                    let start = accepted_at.unwrap_or_else(Instant::now);
                    let deadline =
                        start + Duration::from_millis(u64::from(budget.repeat_window_ms()));
                    (
                        self.first_sent(bytes),
                        budget.max_initial_datagrams(),
                        None,
                        deadline,
                    )
                }
                RepeatWindow::Open {
                    expiry,
                    remaining,
                    flight,
                } if Instant::now() < expiry.deadline() => {
                    let deadline = expiry.deadline();
                    (flight.sent(bytes), remaining, Some(expiry), deadline)
                }
                _ => return None,
            };
        if Instant::now() >= deadline {
            return None;
        }
        if remaining > 1
            && let Some(flight) = flight
        {
            self.window = RepeatWindow::Open {
                expiry: expiry.unwrap_or_else(|| Box::pin(sleep_until(deadline))),
                remaining: remaining - 1,
                flight,
            };
            self.poll_expiry(cx);
        }
        repeat.then_some(deadline)
    }

    fn first_sent(&self, bytes: &[u8]) -> (Option<Flight>, bool) {
        match RepeatInitial::start(bytes) {
            Some(progress) => {
                if matches!(self.strategy, DatagramStrategy::UdpInitialRepeat(_)) {
                    self.note(NoteEvent::Classified(InitialProtocol::Quic));
                }
                Flight::first(progress, bytes)
            }
            None => {
                self.note(NoteEvent::Skipped);
                (None, false)
            }
        }
    }

    fn repeat_one_shot_if_first(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        accepted_at: Option<Instant>,
    ) -> bool {
        if !matches!(self.window, RepeatWindow::First(_)) {
            return false;
        }
        let eligible = if matches!(self.strategy, DatagramStrategy::UdpInitialRepeat(_))
            && discord_ip_discovery_request(bytes)
        {
            self.note(NoteEvent::Classified(InitialProtocol::Discord));
            true
        } else if let Some(eligible) = one_shot_eligibility(self.strategy, bytes) {
            eligible
        } else {
            return false;
        };
        self.window = RepeatWindow::Closed;
        self.emit_one_shot(cx, bytes, accepted_at, eligible);
        true
    }

    fn poll_mapped_first(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        protocols: UdpProtocolProfiles,
    ) -> Poll<io::Result<()>> {
        let first = MappedFirst::classify(protocols, UdpFirstProtocol::detect(bytes));
        if matches!(first, MappedFirst::Reject) {
            // A write error could retire the destination and let the next datagram reclassify it.
            if let Some(registry) = self
                .take_reject_registry()
                .and_then(|registry| registry.upgrade())
            {
                registry.record_anti_dpi_udp_reject();
            }
            self.protocols = None;
            self.initial_reader = None;
            self.paced = None;
            self.window = RepeatWindow::Closed;
            drop(self.inner.take());
            return Poll::Ready(Ok(()));
        }
        if self.inner.is_none() {
            return Poll::Ready(Ok(()));
        }
        if matches!(
            first,
            MappedFirst::QuicReorder(_) | MappedFirst::DtlsFlight(_)
        ) {
            return self.poll_mapped_flight(cx, bytes, first, protocols.can_reject());
        }
        let stamp = match first {
            MappedFirst::Quic => true,
            MappedFirst::OneShot { strategy, eligible } => {
                eligible
                    && strategy
                        .one_shot_budget()
                        .and_then(|budget| budget.effective_window_ms())
                        .is_some()
            }
            _ => false,
        };
        let accepted_at = match ready!(self.poll_original_write(cx, bytes, stamp)) {
            Ok(accepted_at) => accepted_at,
            Err(error) if protocols.can_reject() => {
                self.fail_initial_write();
                return Poll::Ready(Err(crate::async_stream::terminal_datagram_write(error)));
            }
            Err(error) => return Poll::Ready(Err(error)),
        };
        drop(self.take_reject_registry());
        self.protocols = None;
        if let Some(reader) = self.initial_reader.take() {
            reader.wake();
        }
        match first {
            MappedFirst::Quic => {
                self.enable_selected_pacing();
                self.note(NoteEvent::Selected);
                if let Some(deadline) = self.observe_sent(cx, bytes, accepted_at) {
                    self.emit_copies(cx, bytes, accepted_at, Some(deadline));
                }
            }
            MappedFirst::OneShot { strategy, eligible } => {
                self.window = RepeatWindow::Closed;
                self.strategy = strategy;
                self.note(NoteEvent::Selected);
                if eligible {
                    self.enable_selected_pacing();
                }
                self.emit_one_shot(cx, bytes, accepted_at, eligible);
            }
            MappedFirst::Pass => {
                self.window = RepeatWindow::Closed;
                self.paced = None;
            }
            MappedFirst::Reject => unreachable!("rejected before writing the original"),
            MappedFirst::QuicReorder(_) | MappedFirst::DtlsFlight(_) => {
                unreachable!("the flight adapter owns the original write")
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_mapped_flight(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        first: MappedFirst,
        strict: bool,
    ) -> Poll<io::Result<()>> {
        let inner = self.inner.take().expect("mapped stream has an outbound");
        self.window = RepeatWindow::Closed;
        self.protocols = None;
        self.inner = Some(match first {
            MappedFirst::QuicReorder(budget) => Box::new(
                QuicInitialReorder::with_first_write_policy(inner, budget, strict),
            ),
            MappedFirst::DtlsFlight(budget) => {
                Box::new(DtlsFlightRepeat::new(inner, budget, strict))
            }
            _ => unreachable!("expected a flight adapter"),
        });
        if let Some(reader) = self.initial_reader.take() {
            reader.wake();
        }
        self.poll_original_write(cx, bytes, false).map_ok(|_| ())
    }

    fn take_reject_registry(&mut self) -> Option<Weak<FlowRegistry>> {
        match &mut self.window {
            RepeatWindow::First(registry) => registry.take(),
            _ => None,
        }
    }

    fn fail_initial_write(&mut self) {
        self.window = RepeatWindow::FirstWriteFailed;
        self.protocols = None;
        self.paced = None;
        drop(self.inner.take());
        if let Some(reader) = self.initial_reader.take() {
            reader.wake();
        }
    }

    fn observe_reply(&mut self, bytes: &[u8]) {
        if let RepeatWindow::Open { flight, .. } = &mut self.window
            && !flight.observe_reply(bytes)
        {
            self.window = RepeatWindow::Closed;
        }
    }

    fn poll_original_write(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        always_stamp: bool,
    ) -> Poll<io::Result<Option<Instant>>> {
        let Some(inner) = &mut self.inner else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let result = Pin::new(inner).poll_write_message(cx, bytes);
        let accepted_at = (matches!(result, Poll::Ready(Ok(())))
            && (always_stamp || self.paced.is_some()))
        .then(Instant::now);
        if let Some(paced) = &mut self.paced {
            paced.original_polled(&result);
        }
        result.map(|result| result.map(|()| accepted_at))
    }

    fn emit_copies(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        accepted_at: Option<Instant>,
        deadline: Option<Instant>,
    ) {
        if let Some(paced) = &mut self.paced {
            if let Some(accepted_at) = accepted_at {
                // Composite Discovery uses a fixed lifetime. QUIC and
                // standalone paced profiles pass their own deadlines.
                let deadline = deadline.unwrap_or_else(|| {
                    accepted_at
                        + Duration::from_millis(u64::from(QuicRepeatBudget::MAX_REPEAT_WINDOW_MS))
                });
                if let Some(event) = paced.enqueue(
                    bytes,
                    self.strategy.repeat_copies().get(),
                    accepted_at,
                    deadline,
                ) {
                    self.note(event);
                }
            }
        } else if !self.pacing_closed || self.strategy.repeat_delay().is_none() {
            self.send_copies(cx, bytes, deadline);
        }
    }

    fn emit_one_shot(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        accepted_at: Option<Instant>,
        eligible: bool,
    ) {
        if !eligible {
            self.note(NoteEvent::Skipped);
            return;
        }
        let Some(budget) = self.strategy.one_shot_budget() else {
            self.emit_copies(cx, bytes, accepted_at, None);
            return;
        };
        let (deadline, mut remaining) = one_shot_limits(budget, accepted_at);
        if self.paced.is_some() {
            if remaining.is_some_and(|remaining| bytes.len() > remaining as usize) {
                self.note(NoteEvent::RepeatPayloadBudget);
                return;
            }
            self.remaining_repeat_payload_bytes = remaining;
            self.emit_copies(cx, bytes, accepted_at, deadline);
        } else if (!self.pacing_closed || budget.repeat_delay().is_none())
            && let Some(inner) = &mut self.inner
        {
            send_udp_repeats(
                &mut **inner,
                self.strategy,
                cx,
                bytes,
                deadline,
                remaining.as_mut(),
            );
        }
    }

    fn enable_selected_pacing(&mut self) {
        if !self.pacing_closed {
            self.paced = PacedRepeats::for_strategy(self.strategy);
        }
    }

    fn poll_paced_copies(&mut self, cx: &mut Context<'_>) {
        if let (Some(inner), Some(paced)) = (&mut self.inner, &mut self.paced) {
            paced.poll_one(
                &mut **inner,
                self.strategy,
                self.remaining_repeat_payload_bytes.as_mut(),
                cx,
            );
        }
    }

    fn close_pacing(&mut self) {
        self.pacing_closed = true;
        if let Some(paced) = &mut self.paced {
            paced.close();
        }
    }

    fn send_copies(&mut self, cx: &mut Context<'_>, bytes: &[u8], deadline: Option<Instant>) {
        if let Some(inner) = &mut self.inner {
            let remaining_bytes = deadline.and(self.remaining_repeat_payload_bytes.as_mut());
            send_udp_repeats(
                &mut **inner,
                self.strategy,
                cx,
                bytes,
                deadline,
                remaining_bytes,
            );
        }
    }
}

fn expired(expiry: &mut Pin<Box<Sleep>>, cx: &mut Context<'_>) -> bool {
    Instant::now() >= expiry.deadline() || expiry.as_mut().poll(cx).is_ready()
}

impl AsyncWriteMessage for QuicInitialRepeat {
    fn poll_write_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<()>> {
        if let Some(protocols) = self.protocols {
            return self.poll_mapped_first(cx, bytes, protocols);
        }
        if self.inner.is_none() {
            return if matches!(self.window, RepeatWindow::FirstWriteFailed) {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            } else {
                Poll::Ready(Ok(()))
            };
        }
        self.poll_expiry(cx);
        let accepted_at = ready!(self.poll_original_write(cx, bytes, false))?;
        if !self.repeat_one_shot_if_first(cx, bytes, accepted_at)
            && let Some(deadline) = self.observe_sent(cx, bytes, accepted_at)
        {
            self.emit_copies(cx, bytes, accepted_at, Some(deadline));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncReadMessage for QuicInitialRepeat {
    fn read_message_eof_on_empty(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|inner| inner.read_message_eof_on_empty())
    }

    fn poll_read_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.protocols.is_some() {
            match &mut self.initial_reader {
                Some(reader) => reader.clone_from(cx.waker()),
                None => self.initial_reader = Some(cx.waker().clone()),
            }
            return Poll::Pending;
        }
        self.poll_expiry(cx);
        let paced = self.paced.is_some();
        let Some(inner) = &mut self.inner else {
            if matches!(self.window, RepeatWindow::FirstWriteFailed) {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            return Poll::Pending;
        };
        let before = buffer.filled().len();
        let read = Pin::new(&mut *inner).poll_read_message(cx, buffer);
        match read {
            Poll::Pending => {
                self.poll_paced_copies(cx);
                return Poll::Pending;
            }
            Poll::Ready(Err(error)) => {
                self.close_pacing();
                return Poll::Ready(Err(error));
            }
            Poll::Ready(Ok(())) => {}
        }
        let eof = paced && buffer.filled().len() == before && inner.read_message_eof_on_empty();
        if eof {
            self.close_pacing();
        } else if let Some(paced) = &mut self.paced {
            paced.cancel_copies();
        }
        self.observe_reply(&buffer.filled()[before..]);
        Poll::Ready(Ok(()))
    }
}

impl AsyncFlushMessage for QuicInitialRepeat {
    fn poll_flush_message(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            Some(inner) => Pin::new(inner).poll_flush_message(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncShutdownMessage for QuicInitialRepeat {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.close_pacing();
        match &mut self.inner {
            Some(inner) => Pin::new(inner).poll_shutdown_message(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncPing for QuicInitialRepeat {
    fn supports_ping(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|inner| inner.supports_ping())
    }

    fn poll_write_ping(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        match &mut self.inner {
            Some(inner) => Pin::new(inner).poll_write_ping(cx),
            None => Poll::Ready(Ok(false)),
        }
    }
}

impl AsyncMessageStream for QuicInitialRepeat {
    fn flow(&self) -> Option<&std::sync::Arc<crate::control::flows::FlowEntry>> {
        self.inner.as_ref().and_then(|inner| inner.flow())
    }

    fn waiting_for_next_datagram(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|inner| inner.waiting_for_next_datagram())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::Waker;

    const REPEAT_WINDOW: Duration =
        Duration::from_millis(QuicRepeatBudget::MAX_REPEAT_WINDOW_MS as u64);
    const MAX_INITIAL_DATAGRAMS: u8 = QuicRepeatBudget::MAX_INITIAL_DATAGRAMS;

    fn cold_initial_header() -> Vec<u8> {
        let mut bytes = vec![0xc0, 0, 0, 0, 1, 8];
        // RFC 9001 Appendix A.2 original DCID and empty client SCID.
        bytes.extend_from_slice(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
        bytes.push(0);
        bytes.push(0);
        let payload = 1200 - bytes.len() - 2;
        bytes.extend_from_slice(&(0x4000 | payload as u16).to_be_bytes());
        bytes.resize(1200, 0);
        bytes
    }

    // RFC 9001 Appendix A.4.
    const RETRY: &[u8] = &[
        0xff, 0, 0, 0, 1, 0, 8, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5, 0x74, 0x6f, 0x6b,
        0x65, 0x6e, 0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58, 0xfb, 0x3f, 0x0f,
        0x24, 0x96, 0xba,
    ];

    fn invalid_retry() -> Vec<u8> {
        let mut bytes = RETRY.to_vec();
        *bytes.last_mut().unwrap() ^= 1;
        bytes
    }

    fn version_negotiation(destination_id: &[u8]) -> Vec<u8> {
        let mut reply = vec![0x80, 0, 0, 0, 0, 0, destination_id.len() as u8];
        reply.extend_from_slice(destination_id);
        reply.extend_from_slice(&0x0a1a_2a3a_u32.to_be_bytes());
        reply.extend_from_slice(&0x6b33_43cf_u32.to_be_bytes());
        reply
    }

    #[test]
    fn version_hint_needs_an_independently_validated_fresh_initial() {
        let mut cold = cold_initial_header();
        cold[6] ^= 1;
        let (Some(mut flight), _) = Flight::first(RepeatInitial::test_partial(&cold), &cold) else {
            panic!("expected an active tokenless flight");
        };
        let hint = version_negotiation(&cold[6..14]);
        let mut invalid = hint.clone();
        invalid.extend_from_slice(&1u32.to_be_bytes());
        assert!(flight.observe_reply(&invalid));
        invalid = hint.clone();
        invalid[7] ^= 1;
        assert!(flight.observe_reply(&invalid));
        assert!(matches!(
            &flight,
            Flight::Retryable(RetryFlight {
                version_hint: None,
                ..
            })
        ));
        assert!(flight.observe_reply(&hint));

        let alternate = blazecore_test_support::quic::rfc9369_v2_client_initial();
        let mut failed_protection = alternate.clone();
        *failed_protection.last_mut().unwrap() ^= 1;
        let (Some(flight), false) = flight.sent(&failed_protection) else {
            panic!("failed Initial protection must leave the hint untouched");
        };
        let (Some(flight), true) = flight.sent(&alternate) else {
            panic!("the independently validated alternate Initial should be eligible");
        };
        let (Some(mut flight), false) = flight.sent(&cold) else {
            panic!("late old Initial should pass without restarting the current flight");
        };
        assert!(flight.observe_reply(&hint));
        assert!(matches!(
            flight,
            Flight::Retryable(RetryFlight {
                previous_version: Some(_),
                version_hint: None,
                ..
            })
        ));
    }

    #[test]
    fn retry_hint_can_arrive_before_the_tokenless_client_hello_is_complete() {
        let cold = cold_initial_header();
        let (Some(mut flight), true) = Flight::first(RepeatInitial::test_partial(&cold), &cold)
        else {
            panic!("expected an active partial ClientHello");
        };
        assert!(flight.observe_reply(&RETRY[..5]));
        assert!(flight.observe_reply(&invalid_retry()));
        assert!(flight.observe_reply(&version_negotiation(&cold[6..14])));
        assert!(matches!(
            &flight,
            Flight::Retryable(RetryFlight {
                hello: Some(_),
                hint: None,
                version_hint: Some(_),
                ..
            })
        ));
        assert!(flight.observe_reply(RETRY));
        assert!(flight.observe_reply(&invalid_retry()));
        assert!(matches!(
            &flight,
            Flight::Retryable(RetryFlight {
                hello: Some(_),
                hint: Some(_),
                ..
            })
        ));
        assert!(flight.observe_reply(b"ordinary server datagram"));
        assert!(matches!(flight, Flight::ClientHello { previous: None, .. }));
    }

    #[tokio::test(start_paused = true)]
    async fn configured_quic_repeat_budget_starts_on_accepted_original() {
        let mut endpoint = quinn_proto::Endpoint::new(
            Arc::new(quinn_proto::EndpointConfig::default()),
            None,
            false,
            None,
        );
        let client =
            quinn_proto::ClientConfig::with_root_certificates(Arc::new(rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            }))
            .unwrap();
        let now = Instant::now().into_std();
        let (_, mut connection) = endpoint
            .connect(now, client, "127.0.0.1:4433".parse().unwrap(), "quic.test")
            .unwrap();
        let mut packet = Vec::new();
        let transmit = connection.poll_transmit(now, 1, &mut packet).unwrap();
        packet.truncate(transmit.size);

        let mut stream = QuicInitialRepeat::new(
            Box::new(RecordedSocket {
                operations: Arc::new(Mutex::new(Vec::new())),
                writes: [
                    Poll::Pending,
                    Poll::Ready(Ok(())),
                    Poll::Ready(Ok(())),
                    Poll::Ready(Ok(())),
                ]
                .into(),
            }),
            QuicRepeatBudget::new(2, 9).unwrap(),
        );
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(
            Pin::new(&mut stream)
                .poll_write_message(cx, &packet)
                .is_pending()
        );
        assert!(matches!(stream.window, RepeatWindow::First(None)));

        tokio::time::advance(Duration::from_millis(100)).await;
        let cx = &mut Context::from_waker(Waker::noop());
        let accepted_at = Instant::now();
        assert!(matches!(
            Pin::new(&mut stream).poll_write_message(cx, &packet),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            &stream.window,
            RepeatWindow::Open { expiry, remaining: 1, .. }
                if expiry.deadline() == accepted_at + Duration::from_millis(9)
        ));

        tokio::time::advance(Duration::from_millis(9)).await;
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_write_message(cx, &packet),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(stream.window, RepeatWindow::Closed));
        stream.window = RepeatWindow::First(None);
        assert!(
            stream
                .observe_sent(cx, &packet, Some(accepted_at))
                .is_none()
        );
        assert!(matches!(stream.window, RepeatWindow::Closed));
    }

    #[tokio::test(start_paused = true)]
    async fn stale_token_initial_follows_retry_without_recopying_old_original() {
        use blazecore_domain::anti_dpi::RepeatPayloadLimit;

        let (cold, retry, after) = RetryOriginal::test_stale_token_retry_exchange();
        let copy_bytes = u32::try_from(cold.len() + after.len()).unwrap();
        let budget = QuicRepeatBudget::default()
            .with_max_repeat_payload_bytes(RepeatPayloadLimit::from_bytes(copy_bytes).unwrap());
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut stream = QuicInitialRepeat::new(
            Box::new(RecordedSocket {
                operations: Arc::clone(&operations),
                writes: (0..6).map(|_| Poll::Ready(Ok(()))).collect(),
            }),
            budget,
        );
        let cx = &mut Context::from_waker(Waker::noop());
        let deadline = Instant::now() + REPEAT_WINDOW;
        assert!(matches!(
            Pin::new(&mut stream).poll_write_message(cx, &cold),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(
            stream.remaining_repeat_payload_bytes,
            Some(after.len() as u32)
        );

        assert!(matches!(
            Pin::new(&mut stream).poll_write_message(cx, &cold),
            Poll::Ready(Ok(()))
        ));
        let mut damaged = retry.clone();
        *damaged.last_mut().unwrap() ^= 1;
        stream.observe_reply(&damaged);
        assert!(matches!(
            &stream.window,
            RepeatWindow::Open {
                flight: Flight::Retryable(RetryFlight { hint: None, .. }),
                ..
            }
        ));
        stream.observe_reply(&retry);
        assert!(matches!(
            Pin::new(&mut stream).poll_write_message(cx, &cold),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            &stream.window,
            RepeatWindow::Open {
                expiry,
                remaining: 1,
                flight: Flight::Retryable(RetryFlight { hint: Some(_), .. }),
            } if expiry.deadline() == deadline
        ));
        assert_eq!(
            stream.remaining_repeat_payload_bytes,
            Some(after.len() as u32)
        );
        assert!(matches!(
            Pin::new(&mut stream).poll_write_message(cx, &after),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(stream.remaining_repeat_payload_bytes, Some(0));
        assert_eq!(
            *operations.lock().unwrap(),
            [&cold, &cold, &cold, &cold, &after, &after]
                .map(|packet| Operation::Write(packet.to_vec()))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn awaiting_retry_uses_the_same_accepted_datagram_budget_and_deadline() {
        let cold = cold_initial_header();
        let mut stream = QuicInitialRepeat::new(
            Box::new(RecordedSocket {
                operations: Arc::new(Mutex::new(Vec::new())),
                writes: VecDeque::new(),
            }),
            QuicRepeatBudget::default(),
        );
        let cx = &mut Context::from_waker(Waker::noop());
        let deadline = Instant::now() + REPEAT_WINDOW;

        for should_expire in [false, true] {
            stream.window = RepeatWindow::Open {
                expiry: Box::pin(sleep_until(deadline)),
                remaining: MAX_INITIAL_DATAGRAMS - 1,
                flight: Flight::Retryable(RetryFlight {
                    original: RepeatRetryOriginal::from_first(&cold).unwrap(),
                    hello: None,
                    hint: None,
                    version_hint: None,
                    previous_version: None,
                }),
            };
            stream.observe_reply(RETRY);
            stream.observe_reply(&invalid_retry());
            if should_expire {
                tokio::time::advance(REPEAT_WINDOW).await;
                stream.poll_expiry(cx);
                assert!(matches!(stream.window, RepeatWindow::Closed));
                break;
            }
            for expected_remaining in (1..MAX_INITIAL_DATAGRAMS - 1).rev() {
                assert!(stream.observe_sent(cx, &cold, None).is_none());
                assert!(matches!(
                    &stream.window,
                    RepeatWindow::Open {
                        expiry,
                        remaining,
                        flight: Flight::Retryable(RetryFlight { hint: Some(_), .. }),
                    } if expiry.deadline() == deadline && *remaining == expected_remaining
                ));
            }
            assert!(stream.observe_sent(cx, &cold, None).is_none());
            assert!(matches!(stream.window, RepeatWindow::Closed));
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Operation {
        Write(Vec<u8>),
        Read,
        Flush,
        Shutdown,
        Drop,
    }

    #[tokio::test(start_paused = true)]
    async fn quic_repeat_payload_budget_charges_only_accepted_copies_and_survives_retry() {
        use blazecore_domain::anti_dpi::RepeatPayloadLimit;

        let cold = cold_initial_header();
        let deadline = Instant::now() + REPEAT_WINDOW;
        let operations = Arc::new(Mutex::new(Vec::new()));
        let budget = QuicRepeatBudget::default()
            .with_max_repeat_payload_bytes(RepeatPayloadLimit::from_bytes(9).unwrap());
        let mut stream = QuicInitialRepeat::new(
            Box::new(RecordedSocket {
                operations: Arc::clone(&operations),
                writes: [
                    Poll::Ready(Ok(())),
                    Poll::Pending,
                    Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
                    Poll::Ready(Ok(())),
                ]
                .into(),
            }),
            budget,
        );
        // Start after classification and exercise only optional sends on the native stream.
        stream.window = RepeatWindow::Open {
            expiry: Box::pin(sleep_until(deadline)),
            remaining: MAX_INITIAL_DATAGRAMS - 1,
            flight: Flight::Retryable(RetryFlight {
                original: RepeatRetryOriginal::from_first(&cold).unwrap(),
                hello: None,
                hint: None,
                version_hint: None,
                previous_version: None,
            }),
        };
        stream.remaining_repeat_payload_bytes = budget
            .max_repeat_payload_bytes()
            .map(|limit| limit.as_bytes());
        let cx = &mut Context::from_waker(Waker::noop());
        stream.send_copies(cx, b"large", Some(deadline));
        assert_eq!(stream.remaining_repeat_payload_bytes, Some(4));
        stream.observe_reply(RETRY);
        assert!(matches!(
            &stream.window,
            RepeatWindow::Open {
                flight: Flight::Retryable(RetryFlight { hint: Some(_), .. }),
                ..
            }
        ));
        for bytes in [b"large".as_slice(), b"busy", b"fail"] {
            stream.send_copies(cx, bytes, Some(deadline));
            assert_eq!(stream.remaining_repeat_payload_bytes, Some(4));
        }
        stream.send_copies(cx, b"fits", Some(deadline));
        stream.send_copies(cx, b"x", Some(deadline));
        assert_eq!(stream.remaining_repeat_payload_bytes, Some(0));
        assert_eq!(
            *operations.lock().unwrap(),
            [b"large".as_slice(), b"busy", b"fail", b"fits"]
                .map(|bytes| Operation::Write(bytes.into()))
        );
    }

    struct RecordedSocket {
        operations: Arc<Mutex<Vec<Operation>>>,
        writes: VecDeque<Poll<io::Result<()>>>,
    }

    impl Drop for RecordedSocket {
        fn drop(&mut self) {
            if let Ok(mut operations) = self.operations.lock() {
                operations.push(Operation::Drop);
            }
        }
    }

    impl AsyncWriteMessage for RecordedSocket {
        fn poll_write_message(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<()>> {
            self.operations
                .lock()
                .unwrap()
                .push(Operation::Write(bytes.into()));
            self.writes.pop_front().expect("unexpected write attempt")
        }
    }

    impl AsyncFlushMessage for RecordedSocket {
        fn poll_flush_message(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.operations.lock().unwrap().push(Operation::Flush);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncShutdownMessage for RecordedSocket {
        fn poll_shutdown_message(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            self.operations.lock().unwrap().push(Operation::Shutdown);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncReadMessage for RecordedSocket {
        fn poll_read_message(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.operations.lock().unwrap().push(Operation::Read);
            Poll::Pending
        }
    }

    impl AsyncPing for RecordedSocket {
        fn supports_ping(&self) -> bool {
            false
        }

        fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
            Poll::Ready(Ok(false))
        }
    }

    impl AsyncMessageStream for RecordedSocket {}

    #[derive(Default)]
    struct ReaderWake(AtomicBool);

    impl std::task::Wake for ReaderWake {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    fn discord_discovery_request() -> [u8; 74] {
        let mut bytes = [0; 74];
        bytes[..8].copy_from_slice(&[0, 1, 0, 70, 0x12, 0x34, 0x56, 0x78]);
        bytes
    }

    #[tokio::test(start_paused = true)]
    async fn paced_repeats_wait_for_the_pending_original_and_resume_on_the_reader() {
        use blazecore_domain::anti_dpi::{RepeatCopies, RepeatDelay};

        let budget = QuicRepeatBudget::default()
            .with_copies(RepeatCopies::Two)
            .with_repeat_delay(RepeatDelay::from_millis(20).unwrap());
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut stream = QuicInitialRepeat::with_discord(
            Box::new(RecordedSocket {
                operations: Arc::clone(&operations),
                writes: [
                    Poll::Ready(Ok(())),
                    Poll::Pending,
                    Poll::Ready(Ok(())),
                    Poll::Ready(Ok(())),
                    Poll::Ready(Ok(())),
                ]
                .into(),
            }),
            budget,
        );
        let reader = Arc::new(ReaderWake::default());
        let read_waker = Waker::from(Arc::clone(&reader));
        let read_cx = &mut Context::from_waker(&read_waker);
        let write_cx = &mut Context::from_waker(Waker::noop());
        let mut bytes = [0; 128];
        let mut buffer = ReadBuf::new(&mut bytes);
        let read =
            |stream: &mut QuicInitialRepeat, cx: &mut Context<'_>, buffer: &mut ReadBuf<'_>| {
                assert!(Pin::new(stream).poll_read_message(cx, buffer).is_pending());
            };
        let write_count = || {
            operations
                .lock()
                .unwrap()
                .iter()
                .filter(|operation| matches!(operation, Operation::Write(_)))
                .count()
        };
        let discovery = discord_discovery_request();
        read(&mut stream, read_cx, &mut buffer);
        assert!(matches!(
            Pin::new(&mut stream).poll_write_message(write_cx, &discovery),
            Poll::Ready(Ok(()))
        ));
        assert!(reader.0.load(Ordering::Relaxed));
        assert!(matches!(stream.window, RepeatWindow::Closed));
        assert_eq!(write_count(), 1);
        assert!(
            Pin::new(&mut stream)
                .poll_write_message(write_cx, b"ordinary")
                .is_pending()
        );

        tokio::time::advance(Duration::from_millis(20)).await;
        read(&mut stream, read_cx, &mut buffer);
        assert_eq!(write_count(), 2);
        reader.0.store(false, Ordering::Relaxed);
        assert!(matches!(
            Pin::new(&mut stream).poll_write_message(write_cx, b"ordinary"),
            Poll::Ready(Ok(()))
        ));
        assert!(reader.0.load(Ordering::Relaxed));
        read(&mut stream, read_cx, &mut buffer);
        assert_eq!(write_count(), 4);
        tokio::time::advance(Duration::from_millis(19)).await;
        read(&mut stream, read_cx, &mut buffer);
        assert_eq!(write_count(), 4);
        tokio::time::advance(Duration::from_millis(1)).await;
        read(&mut stream, read_cx, &mut buffer);
        let writes: Vec<_> = operations
            .lock()
            .unwrap()
            .iter()
            .filter_map(|operation| match operation {
                Operation::Write(bytes) => Some(bytes.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(
            writes,
            [
                discovery.to_vec(),
                b"ordinary".to_vec(),
                b"ordinary".to_vec(),
                discovery.to_vec(),
                discovery.to_vec()
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn paced_final_quic_copies_debit_only_the_accepted_attempt() {
        use blazecore_domain::anti_dpi::{RepeatCopies, RepeatDelay, RepeatPayloadLimit};

        let initial = blazecore_test_support::quic::rfc9369_v2_client_initial();
        let bytes = initial.len() as u32;
        for (window, limit, optional, remaining) in [
            (100, bytes, Poll::Ready(Ok(())), 0),
            (100, bytes, Poll::Pending, bytes),
            (40, 2 * bytes, Poll::Ready(Ok(())), bytes),
        ] {
            let budget = QuicRepeatBudget::new(1, window)
                .unwrap()
                .with_copies(RepeatCopies::Two)
                .with_repeat_delay(RepeatDelay::from_millis(20).unwrap())
                .with_max_repeat_payload_bytes(RepeatPayloadLimit::from_bytes(limit).unwrap());
            let operations = Arc::new(Mutex::new(Vec::new()));
            let mut stream = QuicInitialRepeat::new(
                Box::new(RecordedSocket {
                    operations: Arc::clone(&operations),
                    writes: [Poll::Ready(Ok(())), optional].into(),
                }),
                budget,
            );
            let cx = &mut Context::from_waker(Waker::noop());
            assert!(matches!(
                Pin::new(&mut stream).poll_write_message(cx, &initial),
                Poll::Ready(Ok(()))
            ));
            assert!(matches!(stream.window, RepeatWindow::Closed));
            assert_eq!(stream.remaining_repeat_payload_bytes, Some(limit));
            let mut storage = [0; 128];
            let mut buffer = ReadBuf::new(&mut storage);
            for _ in 0..2 {
                tokio::time::advance(Duration::from_millis(20)).await;
                assert!(
                    Pin::new(&mut stream)
                        .poll_read_message(cx, &mut buffer)
                        .is_pending()
                );
                assert_eq!(stream.remaining_repeat_payload_bytes, Some(remaining));
            }
            assert_eq!(
                operations
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|operation| matches!(operation, Operation::Write(_)))
                    .count(),
                2
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn paced_stun_map_uses_the_selected_budget_instead_of_the_quic_budget() {
        use blazecore_domain::anti_dpi::{
            OneShotRepeatBudget, RepeatCopies, RepeatDelay, RepeatPayloadLimit,
        };

        let request = crate::sniff::udp::tests::stun_packet();
        let payload = request.len() as u32;
        let quic = QuicRepeatBudget::new(4, 20)
            .unwrap()
            .with_repeat_delay(RepeatDelay::from_millis(10).unwrap())
            .with_max_repeat_payload_bytes(RepeatPayloadLimit::from_bytes(1).unwrap());
        let stun = OneShotRepeatBudget::new(RepeatCopies::Two)
            .with_repeat_delay(RepeatDelay::from_millis(80).unwrap())
            .with_repeat_window_ms(160)
            .unwrap()
            .with_max_repeat_payload_bytes(RepeatPayloadLimit::from_bytes(2 * payload).unwrap());
        let profiles = UdpProtocolProfiles::with_budgets(
            Some(ProtocolBranch::Profile(quic)),
            None,
            Some(ProtocolBranch::Profile(stun)),
            UnmatchedProtocol::Reject,
        )
        .unwrap();
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut stream = QuicInitialRepeat::with_protocols(
            Box::new(RecordedSocket {
                operations: Arc::clone(&operations),
                writes: [Poll::Ready(Ok(())), Poll::Ready(Ok(()))].into(),
            }),
            profiles,
            None,
        );
        assert!(stream.paced.is_none());
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_write_message(cx, &request),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(stream.strategy, DatagramStrategy::StunBindingRepeat(stun));
        assert!(stream.protocols.is_none());
        let mut storage = [0; 128];
        let mut buffer = ReadBuf::new(&mut storage);
        for (elapsed, copies) in [(10, 0), (69, 0), (1, 1), (79, 1), (1, 1)] {
            tokio::time::advance(Duration::from_millis(elapsed)).await;
            assert!(
                Pin::new(&mut stream)
                    .poll_read_message(cx, &mut buffer)
                    .is_pending()
            );
            let operations = operations.lock().unwrap();
            let sent = operations
                .iter()
                .filter(
                    |operation| matches!(operation, Operation::Write(bytes) if *bytes == request),
                )
                .count();
            assert_eq!(sent, 1 + copies);
            assert_eq!(
                stream.remaining_repeat_payload_bytes,
                Some((2 - copies as u32) * payload)
            );
        }
    }

    #[test]
    fn immediate_one_shot_payload_limit_applies_without_a_window() {
        use blazecore_domain::anti_dpi::{OneShotRepeatBudget, RepeatCopies, RepeatPayloadLimit};

        let request = crate::sniff::udp::tests::stun_packet();
        let strategy = DatagramStrategy::StunBindingRepeat(
            OneShotRepeatBudget::new(RepeatCopies::Two).with_max_repeat_payload_bytes(
                RepeatPayloadLimit::from_bytes(request.len() as u32).unwrap(),
            ),
        );
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut stream = super::super::wrap_udp(
            Box::new(RecordedSocket {
                operations: Arc::clone(&operations),
                writes: [Poll::Ready(Ok(())), Poll::Ready(Ok(()))].into(),
            }),
            Some(blazecore_domain::anti_dpi::UdpProfiles::Fixed(strategy)),
            None,
        );
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut *stream).poll_write_message(cx, &request),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(
            *operations.lock().unwrap(),
            [Operation::Write(request.clone()), Operation::Write(request)]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn immediate_one_shot_window_expires_from_original_acceptance() {
        use blazecore_domain::anti_dpi::{OneShotRepeatBudget, RepeatCopies};

        let strategy = DatagramStrategy::DiscordDiscoveryRepeat(
            OneShotRepeatBudget::new(RepeatCopies::One)
                .with_repeat_window_ms(20)
                .unwrap(),
        );
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut stream = QuicInitialRepeat::for_strategy(
            Box::new(RecordedSocket {
                operations: Arc::clone(&operations),
                writes: [Poll::Ready(Ok(()))].into(),
            }),
            strategy,
        );
        let cx = &mut Context::from_waker(Waker::noop());
        let accepted_at = Instant::now();
        let request = discord_discovery_request();
        tokio::time::advance(Duration::from_millis(19)).await;
        stream.emit_one_shot(cx, &request, Some(accepted_at), true);
        tokio::time::advance(Duration::from_millis(1)).await;
        stream.emit_one_shot(cx, &request, Some(accepted_at), true);
        assert_eq!(
            *operations.lock().unwrap(),
            [Operation::Write(request.into())]
        );
    }

    #[test]
    fn udp_protocol_map_rejects_before_native_reads_and_writes() {
        use blazecore_domain::anti_dpi::RepeatDelay;

        let quic =
            QuicRepeatBudget::default().with_repeat_delay(RepeatDelay::from_millis(20).unwrap());
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut stream = QuicInitialRepeat::with_protocols(
            Box::new(RecordedSocket {
                operations: Arc::clone(&operations),
                writes: VecDeque::new(),
            }),
            UdpProtocolProfiles::new(Some(quic), None, UnmatchedProtocol::Reject).unwrap(),
            None,
        );
        let cx = &mut Context::from_waker(Waker::noop());
        let mut storage = [0; 128];
        let mut buffer = ReadBuf::new(&mut storage);
        assert!(
            Pin::new(&mut stream)
                .poll_read_message(cx, &mut buffer)
                .is_pending()
        );
        assert!(stream.paced.is_none());
        let initial = blazecore_test_support::quic::rfc9369_v2_client_initial();
        for packet in [b"unmatched".as_slice(), initial.as_slice()] {
            assert!(matches!(
                Pin::new(&mut stream).poll_write_message(cx, packet),
                Poll::Ready(Ok(()))
            ));
        }
        assert!(stream.paced.is_none());
        assert!(matches!(stream.window, RepeatWindow::Closed));
        assert!(
            Pin::new(&mut stream)
                .poll_read_message(cx, &mut buffer)
                .is_pending()
        );
        assert_rejected_stream_lifecycle(&mut stream, cx);
        assert_eq!(*operations.lock().unwrap(), [Operation::Drop]);
    }

    fn assert_rejected_stream_lifecycle(stream: &mut QuicInitialRepeat, cx: &mut Context<'_>) {
        assert!(matches!(
            Pin::new(&mut *stream).poll_flush_message(cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            Pin::new(&mut *stream).poll_shutdown_message(cx),
            Poll::Ready(Ok(()))
        ));
        assert!(!stream.supports_ping());
        assert!(matches!(
            Pin::new(&mut *stream).poll_write_ping(cx),
            Poll::Ready(Ok(false))
        ));
        assert!(stream.flow().is_none());
    }

    #[tokio::test]
    async fn udp_protocol_map_releases_rejected_native_socket_immediately() {
        use crate::control::{flows, tracked_stream::TrackedMessageStream};
        use tokio::net::UdpSocket;

        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(origin.local_addr().unwrap()).await.unwrap();
        let address = socket.local_addr().unwrap();
        let tracked = TrackedMessageStream::new(Box::new(socket), flows::test_guard());
        let mut stream = QuicInitialRepeat::with_protocols(
            Box::new(tracked),
            UdpProtocolProfiles::new(None, Some(Default::default()), UnmatchedProtocol::Reject)
                .unwrap(),
            None,
        );
        assert!(stream.flow().is_some());
        assert_eq!(
            UdpSocket::bind(address).await.unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );

        let cx = &mut Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_write_message(cx, b"unmatched"),
            Poll::Ready(Ok(()))
        ));
        let _rebound = UdpSocket::bind(address).await.unwrap();
        assert!(stream.flow().is_none());
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(matches!(
            Pin::new(&mut stream).poll_write_message(cx, &discord_discovery_request()),
            Poll::Ready(Ok(()))
        ));
    }

    #[test]
    fn udp_protocol_map_explicit_reject_never_polls_native_socket() {
        let operations = Arc::new(Mutex::new(Vec::new()));
        let registry = Arc::new(FlowRegistry::default());
        let protocols = UdpProtocolProfiles::with_branches(
            Some(ProtocolBranch::Profile(QuicRepeatBudget::default())),
            Some(ProtocolBranch::Reject),
            UnmatchedProtocol::Pass,
        )
        .unwrap();
        let mut stream = super::super::wrap_udp(
            Box::new(RecordedSocket {
                operations: Arc::clone(&operations),
                writes: VecDeque::new(),
            }),
            Some(blazecore_domain::anti_dpi::UdpProfiles::ByProtocol(
                protocols,
            )),
            Some(&registry),
        );
        let cx = &mut Context::from_waker(Waker::noop());
        let mut storage = [0; 128];
        let mut buffer = ReadBuf::new(&mut storage);
        assert!(
            Pin::new(&mut *stream)
                .poll_read_message(cx, &mut buffer)
                .is_pending()
        );
        for bytes in [&discord_discovery_request()[..], b"unclassified"] {
            assert!(matches!(
                Pin::new(&mut *stream).poll_write_message(cx, bytes),
                Poll::Ready(Ok(()))
            ));
        }
        assert!(
            Pin::new(&mut *stream)
                .poll_read_message(cx, &mut buffer)
                .is_pending()
        );
        assert_eq!(*operations.lock().unwrap(), [Operation::Drop]);
        let snapshot = serde_json::to_value(registry.snapshot(0)).unwrap();
        assert_eq!(
            snapshot["blazecoreAntiDpiRejects"],
            serde_json::json!({"tcpFlows": 0, "udpDestinations": 1})
        );
    }

    #[test]
    fn udp_protocol_map_waits_for_acceptance_and_wakes_its_reader() {
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut stream = QuicInitialRepeat::with_protocols(
            Box::new(RecordedSocket {
                operations: Arc::clone(&operations),
                writes: [Poll::Pending, Poll::Ready(Ok(())), Poll::Ready(Ok(()))].into(),
            }),
            UdpProtocolProfiles::new(None, Some(Default::default()), UnmatchedProtocol::Reject)
                .unwrap(),
            None,
        );
        let reader = Arc::new(ReaderWake::default());
        let read_waker = Waker::from(Arc::clone(&reader));
        let read_cx = &mut Context::from_waker(&read_waker);
        let write_cx = &mut Context::from_waker(Waker::noop());
        let mut storage = [0; 128];
        let mut buffer = ReadBuf::new(&mut storage);
        assert!(
            Pin::new(&mut stream)
                .poll_read_message(read_cx, &mut buffer)
                .is_pending()
        );
        let packet = discord_discovery_request();
        assert!(
            Pin::new(&mut stream)
                .poll_write_message(write_cx, &packet)
                .is_pending()
        );
        assert!(!reader.0.load(Ordering::Relaxed));
        assert!(matches!(
            Pin::new(&mut stream).poll_write_message(write_cx, &packet),
            Poll::Ready(Ok(()))
        ));
        assert!(reader.0.load(Ordering::Relaxed));
        assert!(
            Pin::new(&mut stream)
                .poll_read_message(read_cx, &mut buffer)
                .is_pending()
        );
        assert_eq!(
            *operations.lock().unwrap(),
            [
                Operation::Write(packet.into()),
                Operation::Write(packet.into()),
                Operation::Write(packet.into()),
                Operation::Read
            ]
        );
    }

    fn expect_message_poll_error(result: Poll<io::Result<()>>) -> io::Error {
        match result {
            Poll::Ready(Err(error)) => error,
            other => panic!("expected a completed message error, got {other:?}"),
        }
    }

    #[test]
    fn strict_quic_reorder_first_passthrough_failure_is_terminal_after_pending() {
        use blazecore_domain::anti_dpi::QuicUdpProfile;

        let packet = blazecore_test_support::quic::rfc9369_v2_client_initial();
        assert!(crate::sniff::udp::InitialReorderFlight::start(&packet).is_none());
        let protocols = UdpProtocolProfiles::with_quic_profile(
            Some(ProtocolBranch::Profile(QuicUdpProfile::Reorder(
                QuicReorderBudget::default(),
            ))),
            None,
            None,
            None,
            None,
            UnmatchedProtocol::Reject,
        )
        .unwrap();
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut stream = QuicInitialRepeat::with_protocols(
            Box::new(RecordedSocket {
                operations: Arc::clone(&operations),
                writes: [
                    Poll::Pending,
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::NetworkUnreachable,
                        "controlled outbound UDP failure",
                    ))),
                ]
                .into(),
            }),
            protocols,
            None,
        );
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(
            Pin::new(&mut stream)
                .poll_write_message(cx, &packet)
                .is_pending()
        );
        let error =
            expect_message_poll_error(Pin::new(&mut stream).poll_write_message(cx, &packet));
        assert_eq!(error.kind(), io::ErrorKind::NetworkUnreachable);
        assert_eq!(error.to_string(), "controlled outbound UDP failure");
        assert!(crate::async_stream::is_terminal_datagram_write(&error));

        let mut storage = [0; 128];
        let mut buffer = ReadBuf::new(&mut storage);
        let read = Pin::new(&mut stream).poll_read_message(cx, &mut buffer);
        assert_eq!(
            expect_message_poll_error(read).kind(),
            io::ErrorKind::BrokenPipe
        );
        let write = Pin::new(&mut stream).poll_write_message(cx, &packet);
        assert_eq!(
            expect_message_poll_error(write).kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            *operations.lock().unwrap(),
            [Operation::Write(packet.clone()), Operation::Write(packet)]
        );
    }

    #[test]
    fn strict_udp_protocol_map_ends_both_sides_after_first_allowed_write_fails() {
        let operations = Arc::new(Mutex::new(Vec::new()));
        let registry = Arc::new(FlowRegistry::default());
        let failure = io::ErrorKind::NetworkUnreachable;
        let message = "controlled outbound UDP failure";
        let mut stream = QuicInitialRepeat::with_protocols(
            Box::new(RecordedSocket {
                operations: Arc::clone(&operations),
                writes: [
                    Poll::Pending,
                    Poll::Ready(Err(io::Error::new(failure, message))),
                ]
                .into(),
            }),
            UdpProtocolProfiles::new(None, Some(Default::default()), UnmatchedProtocol::Reject)
                .unwrap(),
            Some(Arc::downgrade(&registry)),
        );
        let reader = Arc::new(ReaderWake::default());
        let read_waker = Waker::from(Arc::clone(&reader));
        let read_cx = &mut Context::from_waker(&read_waker);
        let write_cx = &mut Context::from_waker(Waker::noop());
        let mut storage = [0; 128];
        let mut buffer = ReadBuf::new(&mut storage);
        assert!(
            Pin::new(&mut stream)
                .poll_read_message(read_cx, &mut buffer)
                .is_pending()
        );

        let packet = discord_discovery_request();
        assert!(
            Pin::new(&mut stream)
                .poll_write_message(write_cx, &packet)
                .is_pending()
        );
        assert!(!reader.0.load(Ordering::Relaxed));
        let write = Pin::new(&mut stream).poll_write_message(write_cx, &packet);
        let error = expect_message_poll_error(write);
        assert_eq!(error.kind(), failure);
        assert_eq!(error.to_string(), message);
        assert!(crate::async_stream::is_terminal_datagram_write(&error));
        assert!(reader.0.load(Ordering::Relaxed));
        assert!(
            serde_json::to_value(registry.snapshot(0))
                .unwrap()
                .get("blazecoreAntiDpiRejects")
                .is_none()
        );

        let read = Pin::new(&mut stream).poll_read_message(read_cx, &mut buffer);
        assert_eq!(
            expect_message_poll_error(read).kind(),
            io::ErrorKind::BrokenPipe
        );
        assert!(buffer.filled().is_empty());
        let write = Pin::new(&mut stream).poll_write_message(write_cx, &packet);
        assert_eq!(
            expect_message_poll_error(write).kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            *operations.lock().unwrap(),
            [
                Operation::Write(packet.into()),
                Operation::Write(packet.into()),
                Operation::Drop
            ]
        );
    }

    #[test]
    fn discord_repeat_waits_for_original_acceptance_and_never_queues_a_copy() {
        use blazecore_domain::anti_dpi::RepeatCopies;

        for strategy in [
            DatagramStrategy::DiscordDiscoveryRepeat(RepeatCopies::Two.into()),
            DatagramStrategy::UdpInitialRepeat(
                QuicRepeatBudget::default().with_copies(RepeatCopies::Two),
            ),
        ] {
            assert_one_shot_repeat_waits_for_acceptance(strategy, &discord_discovery_request());
        }
    }

    #[test]
    fn stun_repeat_waits_for_original_acceptance_and_never_queues_a_copy() {
        assert_one_shot_repeat_waits_for_acceptance(
            DatagramStrategy::StunBindingRepeat(
                blazecore_domain::anti_dpi::RepeatCopies::Two.into(),
            ),
            &crate::sniff::udp::tests::stun_packet(),
        );
    }

    fn assert_one_shot_repeat_waits_for_acceptance(strategy: DatagramStrategy, bytes: &[u8]) {
        let failure = io::ErrorKind::NetworkUnreachable;
        for copy in [Poll::Pending, Poll::Ready(Err(failure.into()))] {
            let operations = Arc::new(Mutex::new(Vec::new()));
            let mut stream = super::super::wrap_udp(
                Box::new(RecordedSocket {
                    operations: Arc::clone(&operations),
                    writes: [
                        Poll::Pending,
                        Poll::Ready(Err(failure.into())),
                        Poll::Ready(Ok(())),
                        copy,
                        Poll::Ready(Ok(())),
                    ]
                    .into(),
                }),
                Some(blazecore_domain::anti_dpi::UdpProfiles::Fixed(strategy)),
                None,
            );
            let cx = &mut Context::from_waker(Waker::noop());
            assert!(
                Pin::new(&mut *stream)
                    .poll_write_message(cx, bytes)
                    .is_pending()
            );
            assert!(matches!(
                Pin::new(&mut *stream).poll_write_message(cx, bytes),
                Poll::Ready(Err(error)) if error.kind() == failure
            ));
            assert!(matches!(
                Pin::new(&mut *stream).poll_write_message(cx, bytes),
                Poll::Ready(Ok(()))
            ));
            assert!(matches!(
                Pin::new(&mut *stream).poll_flush_message(cx),
                Poll::Ready(Ok(()))
            ));
            assert!(matches!(
                Pin::new(&mut *stream).poll_write_message(cx, bytes),
                Poll::Ready(Ok(()))
            ));
            assert!(matches!(
                Pin::new(&mut *stream).poll_shutdown_message(cx),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(
                *operations.lock().unwrap(),
                [
                    Operation::Write(bytes.into()),
                    Operation::Write(bytes.into()),
                    Operation::Write(bytes.into()),
                    Operation::Write(bytes.into()),
                    Operation::Flush,
                    Operation::Write(bytes.into()),
                    Operation::Shutdown,
                ]
            );
        }
    }

    #[test]
    fn discord_repeat_ignores_discovery_after_first_ordinary_datagram() {
        use blazecore_domain::anti_dpi::{OneShotRepeatBudget, RepeatDelay};

        let paced =
            OneShotRepeatBudget::default().with_repeat_delay(RepeatDelay::from_millis(20).unwrap());
        for strategy in [
            DatagramStrategy::DiscordDiscoveryRepeat(Default::default()),
            DatagramStrategy::DiscordDiscoveryRepeat(paced),
            DatagramStrategy::UdpInitialRepeat(QuicRepeatBudget::default()),
        ] {
            assert_discovery_repeat_ignores_later_request(strategy);
        }
    }

    fn assert_discovery_repeat_ignores_later_request(strategy: DatagramStrategy) {
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut stream = super::super::wrap_udp(
            Box::new(RecordedSocket {
                operations: Arc::clone(&operations),
                writes: [Poll::Ready(Ok(())), Poll::Ready(Ok(()))].into(),
            }),
            Some(blazecore_domain::anti_dpi::UdpProfiles::Fixed(strategy)),
            None,
        );
        let cx = &mut Context::from_waker(Waker::noop());
        let bytes = discord_discovery_request();
        for packet in [&bytes[..73], bytes.as_slice()] {
            assert!(matches!(
                Pin::new(&mut *stream).poll_write_message(cx, packet),
                Poll::Ready(Ok(()))
            ));
        }
        assert_eq!(
            *operations.lock().unwrap(),
            [
                Operation::Write(bytes[..73].into()),
                Operation::Write(bytes.into())
            ]
        );
    }

    #[test]
    fn busy_optional_repeat_does_not_delay_next_original_flush_or_shutdown() {
        use blazecore_domain::anti_dpi::RepeatCopies;

        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut stream = QuicInitialRepeat::new(
            Box::new(RecordedSocket {
                operations: Arc::clone(&operations),
                writes: [Poll::Ready(Ok(())), Poll::Pending, Poll::Ready(Ok(()))].into(),
            }),
            QuicRepeatBudget::default().with_copies(RepeatCopies::Two),
        );
        let cx = &mut Context::from_waker(Waker::noop());
        let first = b"first original";
        assert!(matches!(
            Pin::new(&mut stream).poll_write_message(cx, first),
            Poll::Ready(Ok(()))
        ));
        // Simulate the eligible repeat attempt after the accepted original.
        stream.send_copies(cx, first, Some(Instant::now() + REPEAT_WINDOW));
        assert!(matches!(
            Pin::new(&mut stream).poll_flush_message(cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            Pin::new(&mut stream).poll_write_message(cx, b"next original"),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            Pin::new(&mut stream).poll_shutdown_message(cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(
            *operations.lock().unwrap(),
            [
                Operation::Write(first.to_vec()),
                Operation::Write(first.to_vec()),
                Operation::Flush,
                Operation::Write(b"next original".to_vec()),
                Operation::Shutdown,
            ]
        );
    }

    #[test]
    fn original_send_failure_is_returned_without_an_extra_attempt() {
        let operations = Arc::new(Mutex::new(Vec::new()));
        let failure = io::ErrorKind::NetworkUnreachable;
        let mut stream = QuicInitialRepeat::new(
            Box::new(RecordedSocket {
                operations: Arc::clone(&operations),
                writes: [Poll::Ready(Err(failure.into()))].into(),
            }),
            QuicRepeatBudget::default(),
        );
        let cx = &mut Context::from_waker(Waker::noop());
        let result = Pin::new(&mut stream).poll_write_message(cx, b"original");
        assert!(matches!(result, Poll::Ready(Err(error)) if error.kind() == failure));
        assert_eq!(
            *operations.lock().unwrap(),
            [Operation::Write(b"original".to_vec())]
        );
    }
}
