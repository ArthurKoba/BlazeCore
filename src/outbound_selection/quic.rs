use std::future::{Future, poll_fn};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU8;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use blazecore_domain::anti_dpi::UdpProfiles;
use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::ReadBuf;
use tokio::sync::mpsc;
use tokio_util::sync::PollSender;
use tokio_util::sync::ReusableBoxFuture;

use super::ProbePlan;
use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncShutdownMessage,
    AsyncWriteMessage,
};
use crate::control::probes::BodySampling;

const MAX_PAYLOAD: usize = 1452;
const QUEUE_SIZE: usize = 8;
const RECEIVE_BUDGET: usize = 128 * 1024;
const SEND_BUDGET: usize = 64 * 1024;
const MAX_DATAGRAMS: usize = 128;

pub(super) async fn request(
    plan: &ProbePlan,
    peer: SocketAddr,
    strategy: UdpProfiles,
    dial: impl Future<Output = io::Result<Box<dyn AsyncMessageStream>>>,
) -> io::Result<()> {
    let evidence = Arc::new(AtomicBool::new(false));
    let budget = BudgetDatagrams {
        inner: dial.await?,
        receive: RECEIVE_BUDGET,
        send: SEND_BUDGET,
        receives: MAX_DATAGRAMS,
        sends: MAX_DATAGRAMS,
        evidence: evidence.clone(),
    };
    let stream = crate::anti_dpi::wrap_udp(Box::new(budget), Some(strategy), None);
    let (to_peer, outgoing) = mpsc::channel(QUEUE_SIZE);
    let (incoming, from_peer) = mpsc::channel(QUEUE_SIZE);
    let socket = Arc::new(PeerSocket {
        peer,
        to_peer,
        from_peer: Mutex::new(from_peer),
    });
    let sample = crate::anti_dpi_probe::sample_quic_socket(
        socket,
        peer,
        &plan.url,
        &plan.tls,
        plan.quic_version,
        BodySampling::FirstChunk,
        |_| {},
    );
    let response = tokio::select! {
        biased;
        _result = sample => _result?,
        _result = exchange(stream, outgoing, incoming) => return _result,
    };
    if !(200..300).contains(&response.status) || !response.body_bytes.is_some_and(|count| count > 0)
    {
        return Err(super::incompatible(
            "HTTP/3 probe requires a 2xx response with a body",
        ));
    }
    if !evidence.load(Ordering::Relaxed) {
        return Err(super::incompatible(
            "profile did not act on the QUIC probe Initial flight",
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct PeerSocket {
    peer: SocketAddr,
    to_peer: mpsc::Sender<Vec<u8>>,
    from_peer: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl AsyncUdpSocket for PeerSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(SendPoller {
            sender: self.to_peer.clone(),
            pending: ReusableBoxFuture::new(writable(self.to_peer.clone())),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if transmit.destination != self.peer
            || transmit.segment_size.is_some()
            || transmit.contents.len() > MAX_PAYLOAD
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unexpected QUIC probe datagram",
            ));
        }
        let permit = self.to_peer.try_reserve().map_err(|error| match error {
            mpsc::error::TrySendError::Full(()) => io::ErrorKind::WouldBlock,
            mpsc::error::TrySendError::Closed(()) => io::ErrorKind::BrokenPipe,
        })?;
        permit.send(transmit.contents.to_vec());
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let Some(packet) = ready!(self.from_peer.lock().poll_recv(cx)) else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        if packet.len() > bufs[0].len() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "QUIC receive buffer is too small",
            )));
        }
        bufs[0][..packet.len()].copy_from_slice(&packet);
        meta[0] = RecvMeta {
            addr: self.peer,
            len: packet.len(),
            stride: packet.len(),
            ecn: None,
            dst_ip: None,
        };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        let ip = if self.peer.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        Ok(SocketAddr::new(ip, 0))
    }
}

struct SendPoller {
    sender: mpsc::Sender<Vec<u8>>,
    pending: ReusableBoxFuture<'static, io::Result<()>>,
}

impl std::fmt::Debug for SendPoller {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("SendPoller").finish_non_exhaustive()
    }
}

async fn writable(sender: mpsc::Sender<Vec<u8>>) -> io::Result<()> {
    sender
        .reserve_owned()
        .await
        .map(|_| ())
        .map_err(|_| io::ErrorKind::BrokenPipe.into())
}

impl UdpPoller for SendPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = self.pending.poll(cx);
        if result.is_ready() {
            let sender = self.sender.clone();
            self.pending.set(writable(sender));
        }
        result
    }
}

async fn exchange(
    mut stream: Box<dyn AsyncMessageStream>,
    mut outgoing: mpsc::Receiver<Vec<u8>>,
    incoming: mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    let mut incoming = PollSender::new(incoming);
    let mut pending = None;
    let mut flush = false;
    poll_fn(|cx| {
        poll_outgoing(&mut *stream, &mut outgoing, &mut pending, &mut flush, cx)?;
        poll_incoming(&mut *stream, &mut incoming, cx)?;
        Poll::Pending
    })
    .await
}

fn poll_outgoing(
    stream: &mut dyn AsyncMessageStream,
    outgoing: &mut mpsc::Receiver<Vec<u8>>,
    pending: &mut Option<Vec<u8>>,
    flush: &mut bool,
    cx: &mut Context<'_>,
) -> io::Result<()> {
    if !*flush || stream.waiting_for_next_datagram() {
        if pending.is_none()
            && let Poll::Ready(packet) = outgoing.poll_recv(cx)
        {
            *pending = Some(packet.ok_or(io::ErrorKind::BrokenPipe)?);
        }
        if let Some(packet) = pending
            && let Poll::Ready(result) = Pin::new(&mut *stream).poll_write_message(cx, packet)
        {
            result?;
            *pending = None;
            *flush = true;
            cx.waker().wake_by_ref();
        }
    }
    if *flush && let Poll::Ready(result) = Pin::new(stream).poll_flush_message(cx) {
        result?;
        *flush = false;
        cx.waker().wake_by_ref();
    }
    Ok(())
}

fn poll_incoming(
    stream: &mut dyn AsyncMessageStream,
    incoming: &mut PollSender<Vec<u8>>,
    cx: &mut Context<'_>,
) -> io::Result<()> {
    let Poll::Ready(permit) = incoming.poll_reserve(cx) else {
        return Ok(());
    };
    permit.map_err(|_| io::ErrorKind::BrokenPipe)?;
    let mut bytes = [0; MAX_PAYLOAD + 1];
    let mut input = ReadBuf::new(&mut bytes);
    if let Poll::Ready(result) = Pin::new(&mut *stream).poll_read_message(cx, &mut input) {
        result?;
        let packet = input.filled();
        if packet.is_empty() && stream.read_message_eof_on_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if !packet.is_empty() && packet.len() <= MAX_PAYLOAD {
            incoming
                .send_item(packet.to_vec())
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        cx.waker().wake_by_ref();
    }
    Ok(())
}

struct BudgetDatagrams {
    inner: Box<dyn AsyncMessageStream>,
    receive: usize,
    send: usize,
    receives: usize,
    sends: usize,
    evidence: Arc<AtomicBool>,
}

impl AsyncReadMessage for BudgetDatagrams {
    fn read_message_eof_on_empty(&self) -> bool {
        self.inner.read_message_eof_on_empty()
    }

    fn poll_read_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = input.filled().len();
        if self.receives == 0 || self.receive < input.remaining() {
            return Poll::Ready(Err(byte_limit()));
        }
        ready!(Pin::new(&mut self.inner).poll_read_message(cx, input))?;
        self.receive -= input.filled().len() - before;
        self.receives -= 1;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWriteMessage for BudgetDatagrams {
    fn poll_write_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<()>> {
        if self.sends == 0 || self.send < bytes.len() {
            return Poll::Ready(Err(byte_limit()));
        }
        ready!(Pin::new(&mut self.inner).poll_write_message(cx, bytes))?;
        self.send -= bytes.len();
        self.sends -= 1;
        Poll::Ready(Ok(()))
    }
}

impl AsyncFlushMessage for BudgetDatagrams {
    fn poll_flush_message(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush_message(cx)
    }
}

impl AsyncShutdownMessage for BudgetDatagrams {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown_message(cx)
    }
}

impl AsyncPing for BudgetDatagrams {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncMessageStream for BudgetDatagrams {
    fn poll_udp_copy_with_hop_limit(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
        limit: NonZeroU8,
    ) -> Poll<io::Result<()>> {
        if self.sends == 0 || self.send < bytes.len() {
            return Poll::Ready(Err(byte_limit()));
        }
        ready!(Pin::new(&mut self.inner).poll_udp_copy_with_hop_limit(cx, bytes, limit))?;
        self.send -= bytes.len();
        self.sends -= 1;
        Poll::Ready(Ok(()))
    }

    fn record_udp_profile_effect(&self) {
        self.evidence.store(true, Ordering::Relaxed);
    }
}

fn byte_limit() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "HTTP/3 probe exceeded its byte limit",
    )
}
