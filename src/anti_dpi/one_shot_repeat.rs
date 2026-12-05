use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use blazecore_domain::anti_dpi::{DatagramStrategy, OneShotRepeatBudget, RepeatPayloadLimit};
use tokio::io::ReadBuf;
use tokio::time::Instant;

use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncShutdownMessage,
    AsyncWriteMessage,
};
use crate::sniff::udp::{
    discord_ip_discovery_request, dtls_repeat_eligibility, stun_binding_request,
    wireguard_initiation,
};

use super::{NoteEvent, note_udp, send_udp_repeats};

pub(super) struct OneShotRepeat {
    inner: Box<dyn AsyncMessageStream>,
    strategy: DatagramStrategy,
    first: bool,
}

impl OneShotRepeat {
    pub(super) fn new(inner: Box<dyn AsyncMessageStream>, strategy: DatagramStrategy) -> Self {
        note_udp(&*inner, strategy, NoteEvent::Selected);
        Self {
            inner,
            strategy,
            first: true,
        }
    }
}

impl AsyncWriteMessage for OneShotRepeat {
    fn poll_write_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<()>> {
        ready!(Pin::new(&mut self.inner).poll_write_message(cx, bytes))?;
        if std::mem::take(&mut self.first) {
            let strategy = self.strategy;
            let budget = strategy
                .one_shot_budget()
                .expect("one-shot repeat requires a one-shot profile");
            let accepted_at = budget.effective_window_ms().is_some().then(Instant::now);
            let eligible = one_shot_eligibility(strategy, bytes)
                .expect("one-shot repeat requires a one-shot profile");
            if eligible {
                let (deadline, mut remaining) = one_shot_limits(budget, accepted_at);
                send_udp_repeats(
                    &mut *self.inner,
                    strategy,
                    cx,
                    bytes,
                    deadline,
                    remaining.as_mut(),
                );
            } else {
                note_udp(&*self.inner, strategy, NoteEvent::Skipped);
            }
        }
        Poll::Ready(Ok(()))
    }
}

pub(super) fn one_shot_limits(
    budget: OneShotRepeatBudget,
    accepted_at: Option<Instant>,
) -> (Option<Instant>, Option<u32>) {
    let deadline = accepted_at
        .zip(budget.effective_window_ms())
        .map(|(start, ms)| start + Duration::from_millis(u64::from(ms)));
    let remaining = budget
        .max_repeat_payload_bytes()
        .map(RepeatPayloadLimit::as_bytes);
    (deadline, remaining)
}

pub(super) fn one_shot_eligibility(strategy: DatagramStrategy, bytes: &[u8]) -> Option<bool> {
    match strategy {
        DatagramStrategy::DiscordDiscoveryRepeat(_) => Some(discord_ip_discovery_request(bytes)),
        DatagramStrategy::DtlsClientHelloRepeat(_) => {
            Some(dtls_repeat_eligibility(bytes) == Some(true))
        }
        DatagramStrategy::StunBindingRepeat(_) => Some(stun_binding_request(bytes)),
        DatagramStrategy::WireguardInitiationRepeat(_) => Some(wireguard_initiation(bytes)),
        _ => None,
    }
}

impl AsyncReadMessage for OneShotRepeat {
    fn read_message_eof_on_empty(&self) -> bool {
        self.inner.read_message_eof_on_empty()
    }

    fn poll_read_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read_message(cx, buffer)
    }
}

impl AsyncFlushMessage for OneShotRepeat {
    fn poll_flush_message(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush_message(cx)
    }
}

impl AsyncShutdownMessage for OneShotRepeat {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown_message(cx)
    }
}

impl AsyncPing for OneShotRepeat {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Pin::new(&mut self.inner).poll_write_ping(cx)
    }
}

impl AsyncMessageStream for OneShotRepeat {
    fn flow(&self) -> Option<&std::sync::Arc<crate::control::flows::FlowEntry>> {
        self.inner.flow()
    }
}
