//! Session-based forwarding for UDP packets received from an IP stack.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use blazecore_application::datagram_association::{admit_packet_destination, retain_packet};
use blazecore_domain::datagram_association::{DatagramRead, PACKET};
use futures::{StreamExt, stream::FuturesUnordered};
use log::debug;
use lru::LruCache;
use tokio::io::ReadBuf;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::{Instant, interval};

use crate::address::NetLocation;
use crate::async_stream::AsyncMessageStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::resolver::Resolver;
use crate::resources::{Budget, BudgetPermit, PacketResourceLimits};
use crate::routing::ingress::DatagramCapability;

use crate::ip_stack::{packet::PacketBuffer, udp_packet::UdpMessage};

use super::channel::{UdpReader, UdpWriter};

/// Session timeout - sessions without activity are expired
#[cfg(test)]
const SESSION_TIMEOUT: Duration = PACKET.session_idle;

/// Holds an upload burst while the next task is waiting to be scheduled.
const CHANNEL_SIZE: usize = PACKET.upload_channel;

/// Bounds concurrent destination setup within a single source session.
const MAX_OPENING_DESTINATIONS: usize = 16;

/// Response channel buffer size. Bounds memory growth when destination
/// tasks produce responses faster than the manager can write to the stack.
const RESPONSE_CHANNEL_SIZE: usize = PACKET.response_channel;

/// Per-destination connection timeout (self-enforced by destination tasks)
const CONNECTION_TIMEOUT: Duration = PACKET.destination_idle;

/// Maximum time to wait for a single write to complete before treating
/// the connection as dead. Bounds orphan lifetime if the underlying
/// stream stalls (e.g. unresponsive remote, full TCP send buffer).
const WRITE_TIMEOUT: Duration = PACKET.write_timeout;

/// Routes UDP packets from a TUN or WireGuard stack through the selected outbound.
///
/// Sessions are keyed by the local (app) address, ensuring each app's
/// traffic is handled independently and responses are routed correctly.
pub struct PacketUdpManager {
    reader: UdpReader,
    writer: UdpWriter,
    sessions: LruCache<SocketAddr, Session>,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    /// Receives responses from destination tasks (across all sessions)
    response_rx: mpsc::Receiver<UdpMessage>,
    /// Cloned into each session, then into each destination task
    response_tx: mpsc::Sender<UdpMessage>,
    destination_limits: DestinationLimits,
    queued_bytes: Arc<Budget>,
    compact_payloads: bool,
}

struct QueuedPacket {
    payload: PacketBuffer,
    _permit: BudgetPermit,
}

impl QueuedPacket {
    fn reserve(payload: PacketBuffer, budget: &Arc<Budget>, compact: bool) -> Option<Self> {
        let (permit, payload) = retain_packet(
            payload.len(),
            |bytes| budget.acquire(bytes),
            || payload.into_payload(compact),
        )?;
        Some(Self {
            payload,
            _permit: permit,
        })
    }
}

/// Holds a source queue slot until the packet reaches a destination task or is dropped.
struct SessionPacket {
    packet: QueuedPacket,
    _slot: OwnedSemaphorePermit,
}

/// A UDP session for a single local (app) address.
struct Session {
    /// Channel to send outgoing packets to the session task
    tx: mpsc::Sender<(SocketAddr, SessionPacket)>,
    /// Shared by the ingress channel and packets retained while opening destinations.
    backlog: Arc<Semaphore>,
    /// Handle to the session task
    handle: tokio::task::JoinHandle<()>,
    /// Last activity time
    last_active: Instant,
}

impl Session {
    fn is_alive(&self) -> bool {
        !self.handle.is_finished()
    }

    fn try_send(
        &self,
        address: SocketAddr,
        packet: QueuedPacket,
    ) -> Result<(), mpsc::error::TrySendError<(SocketAddr, QueuedPacket)>> {
        use mpsc::error::TrySendError;

        let Ok(slot) = self.backlog.clone().try_acquire_owned() else {
            return Err(TrySendError::Full((address, packet)));
        };
        let packet = SessionPacket {
            packet,
            _slot: slot,
        };
        self.tx
            .try_send((address, packet))
            .map_err(|error| match error {
                TrySendError::Full((addr, packet)) => TrySendError::Full((addr, packet.packet)),
                TrySendError::Closed((addr, packet)) => TrySendError::Closed((addr, packet.packet)),
            })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

impl PacketUdpManager {
    #[cfg(any(test, feature = "wireguard", feature = "amneziawg"))]
    pub(crate) fn destination_counter(&self) -> Arc<Budget> {
        self.destination_limits.total.clone()
    }

    /// Create a new TUN UDP manager.
    pub fn new(
        reader: UdpReader,
        writer: UdpWriter,
        proxy_selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        limits: PacketResourceLimits,
    ) -> Self {
        let (response_tx, response_rx) = mpsc::channel(RESPONSE_CHANNEL_SIZE);
        let mut sessions = LruCache::unbounded();
        if let Some(limit) = limits.max_udp_sessions {
            sessions.resize(NonZeroUsize::new(limit).unwrap());
        }

        Self {
            reader,
            writer,
            sessions,
            proxy_selector,
            resolver,
            response_rx,
            response_tx,
            destination_limits: DestinationLimits {
                total: Arc::new(Budget::new(limits.max_udp_destinations)),
                per_session: limits.max_udp_destinations_per_session,
            },
            queued_bytes: Arc::new(Budget::new(limits.max_udp_queued_bytes)),
            compact_payloads: limits.max_udp_queued_bytes.is_some(),
        }
    }

    /// Run the UDP manager until shutdown.
    pub async fn run(mut self) -> io::Result<()> {
        debug!("[TunUdpManager] Starting");

        let mut cleanup_interval = interval(PACKET.reclaim_interval);

        loop {
            tokio::select! {
                Some(_response) = self.response_rx.recv() => {
                    self.write_response(_response).await?;
                }

                // Handle packets from TUN (route to sessions)
                _packet = self.reader.next() => {
                    match _packet {
                        Some((payload, local_addr, remote_addr)) => {
                            debug!(
                                "[TunUdpManager] Packet: {} -> {} ({} bytes)",
                                local_addr, remote_addr, payload.len()
                            );

                            self.handle_packet(local_addr, remote_addr, payload);
                        }
                        None => {
                            debug!("[TunUdpManager] TUN reader closed");
                            break;
                        }
                    }
                }

                // Periodic cleanup
                _ = cleanup_interval.tick() => {
                    self.cleanup_sessions();
                }
            }
        }

        debug!("[TunUdpManager] Stopping");
        Ok(())
    }

    async fn write_response(&mut self, response: UdpMessage) -> io::Result<()> {
        let (_, src_addr, dst_addr) = &response;
        if let Some(session) = self.sessions.get_mut(dst_addr) {
            session.last_active = Instant::now();
        }
        debug!(
            "[TunUdpManager] Response: {} -> {} ({} bytes)",
            src_addr,
            dst_addr,
            response.0.len()
        );
        if let Err(error) = self.writer.send(response).await {
            if error.kind() == io::ErrorKind::BrokenPipe {
                return Err(error);
            }
            debug!("[TunUdpManager] Failed to write response to TUN: {}", error);
        }
        Ok(())
    }

    /// Handle an incoming UDP packet from the TUN.
    ///
    /// Uses try_send to avoid blocking the manager event loop on a single
    /// overloaded session (prevents head-of-line blocking at the manager level).
    fn handle_packet(
        &mut self,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        payload: PacketBuffer,
    ) {
        let Some(packet) =
            QueuedPacket::reserve(payload, &self.queued_bytes, self.compact_payloads)
        else {
            debug!("[TunUdpManager] UDP queued byte budget exhausted, dropping packet");
            return;
        };
        if let Some(session) = self.sessions.get_mut(&local_addr) {
            session.last_active = Instant::now();

            if !session.is_alive() {
                debug!(
                    "[TunUdpManager] Session for {} died, recreating",
                    local_addr
                );
                self.sessions.pop(&local_addr);
                self.create_session(local_addr);
            }
        } else {
            self.create_session(local_addr);
        }

        let session = self.sessions.get_mut(&local_addr).unwrap();
        match session.try_send(remote_addr, packet) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                debug!(
                    "[TunUdpManager] Session queue full for {}, dropping packet",
                    local_addr
                );
            }
            Err(mpsc::error::TrySendError::Closed((address, packet))) => {
                debug!(
                    "[TunUdpManager] Session for {} closed, recreating",
                    local_addr
                );
                self.sessions.pop(&local_addr);
                self.create_session(local_addr);
                // Retry once on the fresh session
                if let Some(session) = self.sessions.get_mut(&local_addr) {
                    let _ = session.try_send(address, packet);
                }
            }
        }
    }

    /// Create a new session for a local address.
    fn create_session(&mut self, peer_addr: SocketAddr) {
        debug!("[TunUdpManager] Creating session for {}", peer_addr);

        let (tx, rx) = mpsc::channel(CHANNEL_SIZE);

        let handle = tokio::spawn(session_task(
            peer_addr,
            rx,
            self.response_tx.clone(),
            self.proxy_selector.clone(),
            self.resolver.clone(),
            self.destination_limits.clone(),
        ));

        let session = Session {
            tx,
            backlog: Arc::new(Semaphore::new(CHANNEL_SIZE)),
            handle,
            last_active: Instant::now(),
        };

        self.sessions.push(peer_addr, session);
    }

    /// Clean up expired and dead sessions.
    fn cleanup_sessions(&mut self) {
        let now = Instant::now();
        let expired: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, session)| {
                PACKET.session_expired(session.is_alive(), || {
                    now.duration_since(session.last_active)
                })
            })
            .map(|(addr, _)| *addr)
            .collect();

        for addr in expired {
            debug!("[TunUdpManager] Removing expired session for {}", addr);
            self.sessions.pop(&addr);
        }
    }
}

/// Per-destination state tracked by the session task.
///
/// Aborts the destination task on drop, ensuring child tasks are cleaned
/// up in all exit paths: graceful shutdown, LRU eviction, abort cancellation.
struct DestinationEntry {
    /// Sends write requests to the destination task
    write_tx: mpsc::Sender<QueuedPacket>,
    /// Aborted on drop to terminate the destination task immediately
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for DestinationEntry {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[derive(Clone)]
struct DestinationLimits {
    total: Arc<Budget>,
    per_session: Option<usize>,
}

#[derive(Default)]
struct Destinations {
    active: HashMap<NetLocation, DestinationEntry>,
    /// Initial and following packets for destinations that are waiting or opening.
    pending: HashMap<NetLocation, VecDeque<SessionPacket>>,
    /// Arrival order for destinations whose setup has not started.
    waiting: VecDeque<NetLocation>,
}

impl Destinations {
    /// Route to an existing destination or queue its packets for setup.
    fn route_packet(
        &mut self,
        peer_addr: SocketAddr,
        destination: NetLocation,
        packet: SessionPacket,
    ) {
        if let Some(pending) = self.pending.get_mut(&destination) {
            pending.push_back(packet);
            return;
        }
        if let Some(entry) = self.active.get(&destination) {
            if !entry.handle.is_finished() {
                send_to_destination(&mut self.active, peer_addr, &destination, packet.packet);
                return;
            }
            self.active.remove(&destination);
        }

        self.pending
            .insert(destination.clone(), VecDeque::from([packet]));
        self.waiting.push_back(destination);
    }

    fn next_open(
        &mut self,
        opening: usize,
        limits: &DestinationLimits,
    ) -> Option<(NetLocation, SessionPacket, BudgetPermit)> {
        if self.waiting.is_empty() {
            return None;
        }
        if !PACKET.permits_destination(self.active.len(), limits.per_session) {
            self.discard_waiting();
            return None;
        }
        let Some(permit) =
            admit_packet_destination(self.active.len() + opening, limits.per_session, || {
                limits.total.acquire(1)
            })
        else {
            // An in-flight open for this source can still free a destination slot.
            if opening == 0 {
                self.discard_waiting();
            }
            return None;
        };

        let destination = self.waiting.pop_front().unwrap();
        let first = self
            .pending
            .get_mut(&destination)
            .unwrap()
            .pop_front()
            .unwrap();
        Some((destination, first, permit))
    }

    fn discard_waiting(&mut self) {
        for destination in self.waiting.drain(..) {
            self.pending.remove(&destination);
        }
    }

    fn finish_open(
        &mut self,
        peer_addr: SocketAddr,
        destination: NetLocation,
        entry: Option<DestinationEntry>,
    ) {
        let pending = self.pending.remove(&destination).unwrap();
        if let Some(entry) = entry {
            self.active.insert(destination.clone(), entry);
            for packet in pending {
                if !send_to_destination(&mut self.active, peer_addr, &destination, packet.packet) {
                    break;
                }
            }
        }
    }
}

/// Session task - handles UDP traffic for one local (app) address.
///
/// Routes outbound packets to per-destination tasks and lets those tasks
/// forward responses directly to the TUN manager. The select loop is fully
/// event-driven with no polling.
async fn session_task(
    peer_addr: SocketAddr,
    mut rx: mpsc::Receiver<(SocketAddr, SessionPacket)>,
    response_tx: mpsc::Sender<UdpMessage>,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    limits: DestinationLimits,
) {
    debug!("[TunUdpSession {}] Starting", peer_addr);

    let mut destinations = Destinations::default();
    // Setup futures are polled alongside established flows and dropped with this session.
    let mut opens = FuturesUnordered::new();
    let mut cleanup_interval = interval(PACKET.reclaim_interval);

    loop {
        tokio::select! {
            _received = rx.recv() => {
                let Some((dest_addr, packet)) = _received else {
                    break;
                };
                let dest = NetLocation::from_ip_addr(dest_addr.ip(), dest_addr.port());
                destinations.route_packet(peer_addr, dest, packet);
            }
            Some((_dest, _entry)) = opens.next(), if !opens.is_empty() => {
                destinations.finish_open(peer_addr, _dest, _entry);
            }
            _ = cleanup_interval.tick() => {
                destinations.active.retain(|_, entry| !entry.handle.is_finished());
            }
        }
        if opens.len() < MAX_OPENING_DESTINATIONS
            && let Some((destination, first, permit)) = destinations.next_open(opens.len(), &limits)
        {
            opens.push(open_udp_destination(
                peer_addr,
                destination,
                first,
                &proxy_selector,
                &resolver,
                &response_tx,
                permit,
            ));
        }
    }

    debug!("[TunUdpSession {}] Stopping", peer_addr);
}

// A full destination queue must not block forwarding for other destinations.
fn send_to_destination(
    destinations: &mut HashMap<NetLocation, DestinationEntry>,
    peer_addr: SocketAddr,
    dest: &NetLocation,
    packet: QueuedPacket,
) -> bool {
    let entry = destinations.get(dest).unwrap();
    match entry.write_tx.try_send(packet) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            debug!(
                "[TunUdpSession {}] Destination queue full for {}, dropping packet",
                peer_addr, dest
            );
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            debug!(
                "[TunUdpSession {}] Destination task for {} died on send",
                peer_addr, dest
            );
            destinations.remove(dest);
            return false;
        }
    }
    true
}

async fn open_udp_destination(
    peer_addr: SocketAddr,
    destination: NetLocation,
    first: SessionPacket,
    selector: &ClientProxySelector,
    resolver: &Arc<dyn Resolver>,
    responses: &mpsc::Sender<UdpMessage>,
    permit: BudgetPermit,
) -> (NetLocation, Option<DestinationEntry>) {
    let datagrams = DatagramCapability::new(selector, resolver);
    let setup = tokio::time::timeout(
        WRITE_TIMEOUT,
        datagrams.connect_packet(destination.clone(), Some(peer_addr), &first.packet.payload),
    )
    .await
    .unwrap_or_else(|_| {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TUN UDP setup timed out",
        ))
    });
    let stream = match setup {
        Ok(stream) => stream,
        Err(error) => {
            debug!(
                "[TunUdpSession {}] Failed to connect to {}: {}",
                peer_addr, destination, error
            );
            return (destination, None);
        }
    };
    let source_addr = destination.to_socket_addr_nonblocking().unwrap();
    let (write_tx, write_rx) = mpsc::channel(CHANNEL_SIZE);
    // Queue the initial packet before making the destination visible to the session.
    assert!(write_tx.try_send(first.packet).is_ok());
    let handle = tokio::spawn(destination_task(
        peer_addr,
        source_addr,
        stream,
        write_rx,
        responses.clone(),
        permit,
    ));
    debug!(
        "[TunUdpSession {}] Created destination task for {}",
        peer_addr, destination
    );
    (destination, Some(DestinationEntry { write_tx, handle }))
}

/// Per-destination task. Owns the proxy stream exclusively, handling both
/// reads (blocking) and writes (via channel). Self-terminates after
/// CONNECTION_TIMEOUT of inactivity. Sends responses directly to the
/// TUN manager, bypassing the session task.
async fn destination_task(
    peer_addr: SocketAddr,
    source_addr: SocketAddr,
    mut stream: Box<dyn AsyncMessageStream>,
    mut write_rx: mpsc::Receiver<QueuedPacket>,
    response_tx: mpsc::Sender<UdpMessage>,
    _permit: BudgetPermit,
) {
    let mut read_buf = vec![0u8; 65535];
    let sleep = tokio::time::sleep(CONNECTION_TIMEOUT);
    tokio::pin!(sleep);
    let write_timeout = tokio::time::sleep(WRITE_TIMEOUT);
    tokio::pin!(write_timeout);
    let mut pending: Option<QueuedPacket> = None;
    let mut flushing = false;

    loop {
        let mut buf = ReadBuf::new(&mut read_buf);

        // All branches return an Action value, deferring stream/buf access
        // to after the select block where all future borrows are released.
        enum Action {
            Read(io::Result<()>),
            Write(Option<QueuedPacket>),
            Written(io::Result<()>),
            Timeout,
        }

        let io = std::future::poll_fn(|cx| {
            // Local DNS writes can depend on the read side finishing an exchange.
            if let Some(packet) = &pending {
                if !flushing {
                    match Pin::new(&mut *stream).poll_write_message(cx, &packet.payload) {
                        Poll::Ready(Ok(())) => flushing = true,
                        Poll::Ready(Err(error)) => return Poll::Ready(Action::Written(Err(error))),
                        Poll::Pending => (),
                    }
                }
                if flushing
                    && let Poll::Ready(result) = Pin::new(&mut *stream).poll_flush_message(cx)
                {
                    return Poll::Ready(Action::Written(result));
                }
            }
            if let Poll::Ready(result) = Pin::new(&mut *stream).poll_read_message(cx, &mut buf) {
                return Poll::Ready(Action::Read(result));
            }
            Poll::Pending
        });
        let action = tokio::select! {
            _action = io => _action,
            _msg = write_rx.recv(), if pending.is_none() => Action::Write(_msg),
            _ = &mut write_timeout, if pending.is_some() => Action::Timeout,
            _ = &mut sleep => Action::Timeout,
        };

        match action {
            Action::Read(Ok(())) => {
                let len = buf.filled().len();
                if DatagramRead::classify(len, || stream.read_message_eof_on_empty())
                    == DatagramRead::EndOfStream
                {
                    break;
                }
                sleep.as_mut().reset(Instant::now() + CONNECTION_TIMEOUT);

                debug!(
                    "[TunUdpSession {}] Response from {}: {} bytes",
                    peer_addr, source_addr, len
                );

                // Buffered proxy frames can fill the queue before its consumer runs.
                // Reserves capacity before copying, retaining at most the current read.
                let Ok(Ok(permit)) =
                    tokio::time::timeout(WRITE_TIMEOUT, response_tx.reserve()).await
                else {
                    break;
                };
                permit.send((
                    PacketBuffer::copy_from_slice(buf.filled()),
                    source_addr,
                    peer_addr,
                ));
            }
            Action::Read(Err(e)) => {
                debug!(
                    "[TunUdpSession {}] Read error from {}: {}",
                    peer_addr, source_addr, e
                );
                break;
            }
            Action::Write(Some(packet)) => {
                sleep.as_mut().reset(Instant::now() + CONNECTION_TIMEOUT);
                write_timeout.as_mut().reset(Instant::now() + WRITE_TIMEOUT);
                pending = Some(packet);
                flushing = false;
            }
            Action::Written(Ok(())) => {
                pending = None;
            }
            Action::Written(Err(error)) => {
                debug!(
                    "[TunUdpSession {}] Send error to {}: {}",
                    peer_addr, source_addr, error
                );
                break;
            }
            Action::Write(None) => break,
            Action::Timeout => {
                debug!(
                    "[TunUdpSession {}] Idle timeout for {}",
                    peer_addr, source_addr
                );
                break;
            }
        }
    }
}

#[cfg(test)]
mod lifecycle_tests;
