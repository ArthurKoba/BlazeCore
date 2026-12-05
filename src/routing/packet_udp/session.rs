//! Session-based forwarding for UDP packets received from an IP stack.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use blazecore_application::datagram_association::{admit_packet_destination, retain_packet};
use blazecore_application::datagram_setup::Disposition;
use blazecore_domain::datagram_association::{DatagramRead, PACKET};
use futures::{StreamExt, stream::FuturesUnordered};
use log::debug;
use lru::LruCache;
use tokio::io::ReadBuf;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::{Instant, Sleep, interval};
use tokio_util::time::{DelayQueue, delay_queue};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::address::NetLocation;
use crate::async_stream::AsyncMessageStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::resolver::Resolver;
use crate::resources::{Budget, BudgetPermit, PacketResourceLimits};
use crate::routing::ingress::{DatagramCapability, DatagramTarget};
use crate::routing::quic_startup::{self, HostnameReceiver, PendingQuic};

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

/// Maximum number of accepted datagrams an adapter can hold while awaiting a fourth.
const MAX_DEFERRED_WRITES: usize = 3;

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
    response_rx: mpsc::Receiver<DestinationResponse>,
    destination_tasks: DestinationTasks,
    destination_limits: DestinationLimits,
    queued_bytes: Arc<Budget>,
    compact_payloads: bool,
}

#[derive(Clone)]
struct DestinationTasks {
    responses: mpsc::Sender<DestinationResponse>,
    tracker: TaskTracker,
}

struct DestinationResponse {
    message: UdpMessage,
    cancellation: Option<CancellationToken>,
}

async fn wait_response_cancel(cancellation: Option<&CancellationToken>) {
    match cancellation {
        Some(cancellation) => cancellation.cancelled().await,
        None => std::future::pending().await,
    }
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
        tasks: TaskTracker,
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
            destination_tasks: DestinationTasks {
                responses: response_tx,
                tracker: tasks,
            },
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

    async fn write_response(&mut self, response: DestinationResponse) -> io::Result<()> {
        let DestinationResponse {
            message,
            cancellation,
        } = response;
        let (src_addr, dst_addr, len) = (message.1, message.2, message.0.len());
        let received_at = Instant::now();
        let result = tokio::select! {
            biased;
            () = wait_response_cancel(cancellation.as_ref()) => return Ok(()),
            _result = self.writer.send(message) => _result,
        };
        if let Some(session) = self.sessions.get_mut(&dst_addr) {
            session.last_active = received_at;
        }
        debug!(
            "[TunUdpManager] Response: {} -> {} ({} bytes)",
            src_addr, dst_addr, len
        );
        if let Err(error) = result {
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

        let handle = self.destination_tasks.tracker.spawn(session_task(
            peer_addr,
            rx,
            self.destination_tasks.clone(),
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
struct ForwardingDestination {
    /// Sends write requests to the destination task
    write_tx: mpsc::Sender<QueuedPacket>,
    /// Aborted on drop to terminate the destination task immediately
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for ForwardingDestination {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

enum OpenedDestination {
    Forwarding(ForwardingDestination),
    Rejected(BudgetPermit),
}

enum DestinationEntry {
    Forwarding(ForwardingDestination),
    Rejected {
        expiry: delay_queue::Key,
        _permit: BudgetPermit,
    },
}

#[derive(Clone)]
struct DestinationLimits {
    total: Arc<Budget>,
    per_session: Option<usize>,
}

struct PendingDestination {
    packets: VecDeque<SessionPacket>,
    quic: Option<PendingQuic>,
}

#[derive(Default)]
struct Destinations {
    active: HashMap<NetLocation, DestinationEntry>,
    /// Allocated only for source sessions with a rejected destination.
    rejected_expiry: Option<Box<DelayQueue<NetLocation>>>,
    /// Packets retained during QUIC inspection, admission, and connection setup.
    pending: HashMap<NetLocation, PendingDestination>,
    /// Prepared destinations in the order they became ready for connection setup.
    waiting: VecDeque<(NetLocation, DatagramTarget)>,
}

impl Destinations {
    /// Route to an existing destination or queue its packets for setup.
    fn route_packet(
        &mut self,
        peer_addr: SocketAddr,
        destination: NetLocation,
        packet: SessionPacket,
        datagrams: &DatagramCapability<'_>,
        per_session: Option<usize>,
    ) -> Option<(NetLocation, DatagramTarget, HostnameReceiver)> {
        if let Some(pending) = self.pending.get_mut(&destination) {
            quic_startup::observe(
                &mut pending.quic,
                &packet.packet.payload,
                pending.packets.len() + 1,
            );
            pending.packets.push_back(packet);
            return None;
        }
        match self.active.get(&destination) {
            Some(DestinationEntry::Forwarding(entry)) if !entry.handle.is_finished() => {
                send_to_destination(&mut self.active, peer_addr, &destination, packet.packet);
                return None;
            }
            Some(DestinationEntry::Rejected { expiry, .. })
                if refresh_rejected_expiry(self.rejected_expiry.as_mut().unwrap(), expiry) =>
            {
                return None;
            }
            Some(_) => {
                self.active.remove(&destination);
            }
            None => {}
        }
        if !PACKET.permits_destination(self.active.len(), per_session) {
            return None;
        }

        let mut prepared = match datagrams
            .prepare_association(destination.clone(), &packet.packet.payload)
        {
            Ok(prepared) => prepared,
            Err(error) => {
                debug!(
                    "[TunUdpSession {peer_addr}] Cannot prepare UDP destination {destination}: {error}"
                );
                return None;
            }
        };
        let (quic, hostname) = quic_startup::start(&mut prepared).unzip();
        self.pending.insert(
            destination.clone(),
            PendingDestination {
                packets: VecDeque::from([packet]),
                quic,
            },
        );
        if let Some(hostname) = hostname {
            return Some((destination, prepared, hostname));
        }
        self.waiting.push_back((destination, prepared));
        None
    }

    fn finish_probe(&mut self, destination: NetLocation, prepared: DatagramTarget) {
        self.pending.get_mut(&destination).unwrap().quic = None;
        self.waiting.push_back((destination, prepared));
    }

    fn next_open(
        &mut self,
        opening: usize,
        limits: &DestinationLimits,
    ) -> Option<(NetLocation, DatagramTarget, SessionPacket, BudgetPermit)> {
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

        let (destination, prepared) = self.waiting.pop_front().unwrap();
        let first = self
            .pending
            .get_mut(&destination)
            .unwrap()
            .packets
            .pop_front()
            .unwrap();
        Some((destination, prepared, first, permit))
    }

    fn discard_waiting(&mut self) {
        for (destination, _) in self.waiting.drain(..) {
            self.pending.remove(&destination);
        }
    }

    fn finish_open(
        &mut self,
        peer_addr: SocketAddr,
        destination: NetLocation,
        entry: Option<OpenedDestination>,
    ) {
        let pending = self.pending.remove(&destination).unwrap();
        match entry {
            Some(OpenedDestination::Forwarding(entry)) => {
                self.active
                    .insert(destination.clone(), DestinationEntry::Forwarding(entry));
                for packet in pending.packets {
                    if !send_to_destination(
                        &mut self.active,
                        peer_addr,
                        &destination,
                        packet.packet,
                    ) {
                        break;
                    }
                }
            }
            Some(OpenedDestination::Rejected(permit)) => {
                let expiry = self
                    .rejected_expiry
                    .get_or_insert_default()
                    .insert(destination.clone(), CONNECTION_TIMEOUT);
                self.active.insert(
                    destination,
                    DestinationEntry::Rejected {
                        expiry,
                        _permit: permit,
                    },
                );
            }
            None => {}
        }
    }

    async fn expire_rejected(&mut self) -> Option<NetLocation> {
        let destination = self.rejected_expiry.as_mut()?.next().await?.into_inner();
        self.active.remove(&destination);
        Some(destination)
    }
}

fn refresh_rejected_expiry(queue: &mut DelayQueue<NetLocation>, key: &delay_queue::Key) -> bool {
    if queue.deadline(key) <= Instant::now() {
        queue.remove(key);
        return false;
    }
    queue.reset(key, CONNECTION_TIMEOUT);
    true
}

/// Session task - handles UDP traffic for one local (app) address.
///
/// Routes outbound packets to per-destination tasks and lets those tasks
/// forward responses directly to the TUN manager. The select loop is fully
/// event-driven with no polling.
async fn session_task(
    peer_addr: SocketAddr,
    mut rx: mpsc::Receiver<(SocketAddr, SessionPacket)>,
    tasks: DestinationTasks,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    limits: DestinationLimits,
) {
    debug!("[TunUdpSession {}] Starting", peer_addr);

    let datagrams = DatagramCapability::new(&proxy_selector, &resolver);
    let mut destinations = Destinations::default();
    // QUIC inspection holds queue slots but does not occupy a connection setup slot.
    let mut probes = FuturesUnordered::new();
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
                if let Some((destination, prepared, hostname)) =
                    destinations.route_packet(peer_addr, dest, packet, &datagrams, limits.per_session)
                {
                    probes.push(probe_destination(destination, prepared, hostname));
                }
            }
            Some((_dest, _prepared)) = probes.next(), if !probes.is_empty() => {
                destinations.finish_probe(_dest, _prepared);
            }
            Some((_dest, _entry)) = opens.next(), if !opens.is_empty() => {
                destinations.finish_open(peer_addr, _dest, _entry);
            }
            Some(_) = destinations.expire_rejected() => {}
            _ = cleanup_interval.tick() => {
                destinations.active.retain(|_, entry| match entry {
                    DestinationEntry::Forwarding(entry) => !entry.handle.is_finished(),
                    DestinationEntry::Rejected { .. } => true,
                });
            }
        }
        if opens.len() < MAX_OPENING_DESTINATIONS
            && let Some((destination, prepared, first, permit)) =
                destinations.next_open(opens.len(), &limits)
        {
            opens.push(open_udp_destination(
                peer_addr,
                destination,
                prepared,
                first,
                &datagrams,
                &tasks,
                permit,
            ));
        }
    }

    debug!("[TunUdpSession {}] Stopping", peer_addr);
}

async fn probe_destination(
    destination: NetLocation,
    mut prepared: DatagramTarget,
    hostname: HostnameReceiver,
) -> (NetLocation, DatagramTarget) {
    quic_startup::apply_hostname(&mut prepared, hostname).await;
    (destination, prepared)
}

// A full destination queue must not block forwarding for other destinations.
fn send_to_destination(
    destinations: &mut HashMap<NetLocation, DestinationEntry>,
    peer_addr: SocketAddr,
    dest: &NetLocation,
    packet: QueuedPacket,
) -> bool {
    let DestinationEntry::Forwarding(entry) = destinations.get(dest).unwrap() else {
        unreachable!("only forwarding destinations have a write queue");
    };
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
    prepared: DatagramTarget,
    first: SessionPacket,
    datagrams: &DatagramCapability<'_>,
    tasks: &DestinationTasks,
    permit: BudgetPermit,
) -> (NetLocation, Option<OpenedDestination>) {
    let setup = tokio::time::timeout(
        WRITE_TIMEOUT,
        datagrams.connect(prepared, false, Some(peer_addr)),
    )
    .await
    .unwrap_or_else(|_| {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TUN UDP setup timed out",
        ))
    });
    let stream = match setup {
        Ok(setup) if setup.disposition == Disposition::Rejected => {
            return (destination, Some(OpenedDestination::Rejected(permit)));
        }
        Ok(setup) => setup.stream,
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
    let handle = tasks.tracker.spawn(destination_task(
        peer_addr,
        source_addr,
        stream,
        write_rx,
        tasks.responses.clone(),
        permit,
    ));
    debug!(
        "[TunUdpSession {}] Created destination task for {}",
        peer_addr, destination
    );
    (
        destination,
        Some(OpenedDestination::Forwarding(ForwardingDestination {
            write_tx,
            handle,
        })),
    )
}

/// Per-destination task. Owns the proxy stream exclusively, handling both
/// reads (blocking) and writes (via channel). Self-terminates after
/// CONNECTION_TIMEOUT of inactivity. Sends responses directly to the
/// TUN manager, bypassing the session task.
async fn destination_task(
    peer_addr: SocketAddr,
    source_addr: SocketAddr,
    stream: Box<dyn AsyncMessageStream>,
    write_rx: mpsc::Receiver<QueuedPacket>,
    response_tx: mpsc::Sender<DestinationResponse>,
    _permit: BudgetPermit,
) {
    let cancellation = stream.flow().map(|flow| flow.cancel.clone());
    tokio::select! {
        biased;
        () = wait_response_cancel(cancellation.as_ref()) => {}
        () = forward_destination(peer_addr, source_addr, stream, write_rx, response_tx, cancellation.as_ref()) => {}
    }
}

enum DestinationWrite {
    Deferred,
    Flushed(io::Result<()>),
}

#[derive(Default)]
struct DestinationWriter {
    pending: Option<QueuedPacket>,
    // Keep the accepted bytes charged to the queue until the adapter flushes them.
    deferred: Option<BudgetPermit>,
    deferred_count: usize,
    flushing: bool,
}

impl DestinationWriter {
    fn poll(
        &mut self,
        stream: &mut dyn AsyncMessageStream,
        cx: &mut Context<'_>,
        allow_lookahead: bool,
    ) -> Poll<DestinationWrite> {
        if let Some(packet) = &self.pending
            && !self.flushing
        {
            match Pin::new(&mut *stream).poll_write_message(cx, &packet.payload) {
                Poll::Ready(Ok(())) => self.flushing = true,
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(DestinationWrite::Flushed(Err(error)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if !self.flushing && self.deferred.is_none() {
            return Poll::Pending;
        }
        match Pin::new(&mut *stream).poll_flush_message(cx) {
            Poll::Ready(result) => Poll::Ready(DestinationWrite::Flushed(result)),
            Poll::Pending
                if allow_lookahead
                    && self.pending.is_some()
                    && self.deferred_count < MAX_DEFERRED_WRITES
                    && stream.waiting_for_next_datagram() =>
            {
                Poll::Ready(DestinationWrite::Deferred)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn defer_pending(&mut self) {
        let QueuedPacket {
            _permit: permit, ..
        } = self.pending.take().expect("accepted datagram");
        if let Some(deferred) = &mut self.deferred {
            // All queued packets for this destination share the manager's byte budget.
            deferred.merge(permit);
        } else {
            self.deferred = Some(permit);
        }
        self.deferred_count += 1;
        self.flushing = false;
    }

    async fn reserve_response<'a>(
        &mut self,
        stream: &mut dyn AsyncMessageStream,
        response_tx: &'a mpsc::Sender<DestinationResponse>,
        write_timeout: Pin<&mut Sleep>,
    ) -> io::Result<Option<mpsc::Permit<'a, DestinationResponse>>> {
        let capacity = tokio::time::timeout(WRITE_TIMEOUT, response_tx.reserve());
        tokio::pin!(capacity);
        if self.deferred.is_some() {
            // A staged original still has to flush while response delivery is backpressured.
            let written = tokio::select! {
                _result = std::future::poll_fn(|cx| self.poll(stream, cx, false)) => _result,
                () = write_timeout => return Ok(None),
                _slot = &mut capacity => return Ok(_slot.ok().and_then(Result::ok)),
            };
            let DestinationWrite::Flushed(result) = written else {
                unreachable!("an original is already deferred");
            };
            result?;
            *self = Self::default();
        }
        Ok(capacity.await.ok().and_then(Result::ok))
    }
}

async fn forward_destination(
    peer_addr: SocketAddr,
    source_addr: SocketAddr,
    mut stream: Box<dyn AsyncMessageStream>,
    mut write_rx: mpsc::Receiver<QueuedPacket>,
    response_tx: mpsc::Sender<DestinationResponse>,
    cancellation: Option<&CancellationToken>,
) {
    let mut read_buf = vec![0u8; 65535];
    let sleep = tokio::time::sleep(CONNECTION_TIMEOUT);
    tokio::pin!(sleep);
    let write_timeout = tokio::time::sleep(WRITE_TIMEOUT);
    tokio::pin!(write_timeout);
    let mut writer = DestinationWriter::default();

    loop {
        let mut buf = ReadBuf::new(&mut read_buf);

        // All branches return an Action value, deferring stream/buf access
        // to after the select block where all future borrows are released.
        enum Action {
            Read(io::Result<()>),
            Write(Option<QueuedPacket>),
            Written(DestinationWrite),
            Timeout,
        }

        let can_take_next = writer.pending.is_none();
        let has_write = writer.pending.is_some() || writer.deferred.is_some();
        let io = std::future::poll_fn(|cx| {
            // Local DNS writes can depend on the read side finishing an exchange.
            if let Poll::Ready(progress) = writer.poll(&mut *stream, cx, true) {
                return Poll::Ready(Action::Written(progress));
            }
            if let Poll::Ready(result) = Pin::new(&mut *stream).poll_read_message(cx, &mut buf) {
                return Poll::Ready(Action::Read(result));
            }
            Poll::Pending
        });
        let action = tokio::select! {
            _action = io => _action,
            _msg = write_rx.recv(), if can_take_next => Action::Write(_msg),
            _ = &mut write_timeout, if has_write => Action::Timeout,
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
                let Some(permit) = writer
                    .reserve_response(&mut *stream, &response_tx, write_timeout.as_mut())
                    .await
                    .unwrap_or_else(|error| {
                        debug!(
                            "[TunUdpSession {}] Send error to {}: {}",
                            peer_addr, source_addr, error
                        );
                        None
                    })
                else {
                    break;
                };
                permit.send(DestinationResponse {
                    message: (
                        PacketBuffer::copy_from_slice(buf.filled()),
                        source_addr,
                        peer_addr,
                    ),
                    cancellation: cancellation.cloned(),
                });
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
                writer.pending = Some(packet);
                writer.flushing = false;
            }
            Action::Written(DestinationWrite::Deferred) => {
                writer.defer_pending();
            }
            Action::Written(DestinationWrite::Flushed(Ok(()))) => {
                writer = DestinationWriter::default();
            }
            Action::Written(DestinationWrite::Flushed(Err(error))) => {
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
