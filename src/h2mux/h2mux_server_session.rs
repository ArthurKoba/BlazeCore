//! H2MUX Server Session
//!
//! Accepts incoming HTTP/2 streams and demultiplexes them into individual proxy streams.
//! Includes idle timeout support matching sing-mux behavior.

use crate::resources::ResourceScope;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use http::Response;
use log::{debug, info};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Duration, interval, timeout};

use crate::client_proxy_selector::ClientProxySelector;
use crate::copy_bidirectional::copy_bidirectional;
use crate::resolver::Resolver;
use crate::routing::ingress::fixed::FixedUdpIngress;
use crate::routing::ingress::targeted::TargetedUdpIngress;
use crate::tcp::ingress::{IngressCapability, implicit};
use crate::tcp::tcp_server::run_udp_copy;
use crate::uot::SocksPacketAddrStream;
use crate::util::{SHUTDOWN_TIMEOUT, shutdown_stream, timeout_stream_setup};

use super::MuxProtocol;
use super::activity_tracked_stream::ActivityTrackedStream;
use super::activity_tracker::{ActivityTracker, IDLE_TIMEOUT, SHUTDOWN_DRAIN_TIMEOUT};
use super::h2mux_padding::H2MuxPaddingStream;
use super::h2mux_protocol::{SessionRequest, StreamRequest};
use super::h2mux_server_stream::H2MuxServerStream;
use super::h2mux_stream::H2MuxStream;
use crate::prepend_stream::PrependStream;

/// HTTP/2 window and frame size configuration
const STREAM_WINDOW_SIZE: u32 = 256 * 1024; // 256 KB per stream
const CONNECTION_WINDOW_SIZE: u32 = 1 << 20; // 1 MB (matches Go's http2 default)
const MAX_FRAME_SIZE: u32 = 16 * 1024;

/// Channel buffer size for inbound streams
const INBOUND_BUFFER: usize = 128;

/// An incoming stream with its destination
pub struct InboundStream {
    _permit: crate::resources::BudgetPermit,
    _local_permit: crate::resources::BudgetPermit,
    /// The multiplexed stream (wrapped with deferred status response)
    pub stream: H2MuxServerStream,
    /// Stream request with destination info
    pub request: StreamRequest,
}

/// Server session that accepts multiplexed streams.
pub struct H2MuxServerSession {
    driver: AbortHandle,
    /// Receiver for incoming streams
    inbound_rx: mpsc::Receiver<InboundStream>,
    /// Session closed flag (shared with accept loop)
    #[allow(dead_code)]
    is_closed: Arc<AtomicBool>,
    /// Session protocol
    protocol: MuxProtocol,
    /// Padding enabled
    padding_enabled: bool,
}

impl Drop for H2MuxServerSession {
    fn drop(&mut self) {
        self.close();
    }
}

impl H2MuxServerSession {
    /// Create a new server session from a raw connection.
    ///
    /// This performs:
    /// 1. Read session request header on RAW stream (unpadded)
    /// 2. Apply padding layer if client requested it
    /// 3. Perform HTTP/2 server handshake over (potentially padded) stream
    /// 4. Start accepting streams with idle timeout monitoring
    pub async fn new<IO>(mut conn: IO, resources: &Arc<ResourceScope>) -> io::Result<Self>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Read session request header on RAW stream (before padding)
        let session_req = SessionRequest::decode(&mut conn).await?;

        if session_req.protocol != MuxProtocol::H2Mux {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported mux protocol: {:?}", session_req.protocol),
            ));
        }

        debug!(
            "H2MuxServerSession: received session request (version={}, protocol={:?}, padding={})",
            session_req.version, session_req.protocol, session_req.padding
        );

        // Apply padding layer and perform handshake
        if session_req.padding {
            let padded = H2MuxPaddingStream::new(conn);
            Self::handshake_and_spawn(padded, session_req.protocol, session_req.padding, resources)
                .await
        } else {
            Self::handshake_and_spawn(conn, session_req.protocol, session_req.padding, resources)
                .await
        }
    }

    /// Perform HTTP/2 handshake and spawn acceptor task.
    async fn handshake_and_spawn<IO>(
        conn: IO,
        protocol: MuxProtocol,
        padding_enabled: bool,
        resources: &Arc<ResourceScope>,
    ) -> io::Result<Self>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Create channel for inbound streams
        let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_BUFFER);
        let is_closed = Arc::new(AtomicBool::new(false));

        // Create activity tracker for idle timeout.
        // Wrap the connection with ActivityTrackedStream so that ALL HTTP/2 frames
        // (including PING, SETTINGS, WINDOW_UPDATE) count as activity,
        // matching Go's http2.Server.IdleTimeout behavior.
        let activity = ActivityTracker::new();
        let conn = ActivityTrackedStream::new(conn, activity.clone());

        // Perform H2 server handshake
        let connection = h2::server::Builder::new()
            .initial_window_size(STREAM_WINDOW_SIZE)
            .initial_connection_window_size(CONNECTION_WINDOW_SIZE)
            .max_frame_size(MAX_FRAME_SIZE)
            .max_concurrent_streams(
                resources
                    .limits()
                    .max_streams_per_connection
                    .unwrap_or(u32::MAX as usize) as u32,
            )
            .handshake(conn)
            .await
            .map_err(|e| io::Error::other(format!("H2 server handshake failed: {}", e)))?;

        debug!("H2MuxServerSession: H2 handshake complete");

        // Spawn acceptor task with idle timeout monitoring
        let is_closed_clone = Arc::clone(&is_closed);
        let resources = resources.clone();
        let driver = tokio::spawn(async move {
            Self::accept_loop(
                connection,
                inbound_tx,
                is_closed_clone,
                activity,
                &resources,
            )
            .await;
        });

        Ok(Self {
            driver: driver.abort_handle(),
            inbound_rx,
            is_closed,
            protocol,
            padding_enabled,
        })
    }

    /// Accept loop - handles incoming H2 streams with idle timeout.
    ///
    /// Activity tracking is handled at the IO level by ActivityTrackedStream,
    /// so we don't need to manually record activity on stream accept/read/write.
    async fn accept_loop(
        mut connection: h2::server::Connection<impl AsyncRead + AsyncWrite + Unpin, Bytes>,
        inbound_tx: mpsc::Sender<InboundStream>,
        is_closed: Arc<AtomicBool>,
        activity: ActivityTracker,
        resources: &Arc<ResourceScope>,
    ) {
        // Check idle timeout periodically (6 times per timeout period)
        let check_interval = IDLE_TIMEOUT / 6;
        let mut idle_timer = interval(check_interval);
        idle_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip the first tick which returns immediately
        idle_timer.tick().await;
        let mut tasks = JoinSet::new();
        let slots = Arc::new(crate::resources::Budget::new(
            resources.limits().max_streams_per_connection,
        ));

        loop {
            tokio::select! {
                _ = tasks.join_next(), if !tasks.is_empty() => {}
                // Accept new streams
                _result = connection.accept() => {
                    match _result {
                        Some(Ok((request, respond))) => {
                            Self::spawn_stream(request, respond, &inbound_tx, &slots, &mut tasks, resources, "H2MuxServerSession: stream error");
                        }
                        Some(Err(e)) => {
                            debug!("H2MuxServerSession: accept error: {}", e);
                            break;
                        }
                        None => break,
                    }
                }

                // Check for idle timeout
                _ = idle_timer.tick() => {
                    if is_closed.load(Ordering::Relaxed) {
                        break;
                    }

                    if activity.is_idle(IDLE_TIMEOUT) {
                        debug!("H2MuxServerSession: idle timeout, initiating graceful shutdown");
                        Self::finish_idle_session(
                            &mut connection, &inbound_tx, &slots, &mut tasks, resources
                        ).await;
                        break;
                    }
                }
            }
        }

        is_closed.store(true, Ordering::Relaxed);
        debug!("H2MuxServerSession: accept loop ended");
    }

    async fn finish_idle_session(
        connection: &mut h2::server::Connection<impl AsyncRead + AsyncWrite + Unpin, Bytes>,
        inbound_tx: &mpsc::Sender<InboundStream>,
        slots: &Arc<crate::resources::Budget>,
        tasks: &mut JoinSet<()>,
        resources: &Arc<ResourceScope>,
    ) {
        connection.graceful_shutdown();
        // Bound how long an idle peer can keep the carrier open after GOAWAY.
        let result = tokio::time::timeout(
            SHUTDOWN_DRAIN_TIMEOUT,
            Self::drain_accepts(connection, inbound_tx, slots, tasks, resources),
        )
        .await;
        if result.is_err() {
            debug!("H2MuxServerSession: drain timeout, forcing close");
        }
    }

    async fn drain_accepts(
        connection: &mut h2::server::Connection<impl AsyncRead + AsyncWrite + Unpin, Bytes>,
        inbound_tx: &mpsc::Sender<InboundStream>,
        slots: &Arc<crate::resources::Budget>,
        tasks: &mut JoinSet<()>,
        resources: &Arc<ResourceScope>,
    ) {
        loop {
            let _result = tokio::select! {
                _result = connection.accept() => _result,
                _ = tasks.join_next(), if !tasks.is_empty() => continue,
            };
            let Some(_result) = _result else { break };
            match _result {
                Ok((request, respond)) => {
                    Self::spawn_stream(
                        request,
                        respond,
                        inbound_tx,
                        slots,
                        tasks,
                        resources,
                        "H2MuxServerSession: stream error during drain",
                    );
                }
                Err(e) => {
                    debug!("H2MuxServerSession: error during drain, stopping: {}", e);
                    break;
                }
            }
        }
    }

    fn spawn_stream(
        request: http::Request<h2::RecvStream>,
        respond: h2::server::SendResponse<Bytes>,
        inbound_tx: &mpsc::Sender<InboundStream>,
        slots: &Arc<crate::resources::Budget>,
        tasks: &mut JoinSet<()>,
        resources: &Arc<ResourceScope>,
        error_message: &'static str,
    ) {
        let inbound_tx = inbound_tx.clone();
        let slots = slots.clone();
        let resources = resources.clone();
        tasks.spawn(async move {
            if let Err(error) =
                Self::handle_stream(request, respond, inbound_tx, slots, &resources).await
            {
                debug!("{}: {}", error_message, error);
            }
        });
    }

    /// Handle a single incoming H2 stream
    async fn handle_stream(
        request: http::Request<h2::RecvStream>,
        mut respond: h2::server::SendResponse<Bytes>,
        inbound_tx: mpsc::Sender<InboundStream>,
        slots: Arc<crate::resources::Budget>,
        resources: &Arc<ResourceScope>,
    ) -> io::Result<()> {
        let Some(local_permit) = slots.acquire(1) else {
            respond.send_reset(h2::Reason::REFUSED_STREAM);
            return Ok(());
        };
        let permit = match resources.try_stream() {
            Some(permit) => permit,
            None => {
                respond.send_reset(h2::Reason::REFUSED_STREAM);
                return Ok(());
            }
        };
        // Send 200 OK response
        let response = Response::builder()
            .status(http::StatusCode::OK)
            .body(())
            .map_err(|e| io::Error::other(format!("failed to build H2 response: {e}")))?;

        let send_stream = respond
            .send_response(response, false)
            .map_err(|e| io::Error::other(format!("failed to send H2 response: {e}")))?;

        let recv_stream = request.into_body();

        // Create H2MuxStream
        let mut stream = H2MuxStream::new(send_stream, recv_stream);

        // Read stream request (destination)
        let stream_request = timeout(
            Duration::from_secs(30),
            StreamRequest::decode_async(&mut stream),
        )
        .await??;

        debug!(
            "H2MuxServerSession: new stream to {} ({})",
            stream_request.destination, stream_request.network
        );

        // Wrap with server stream that sends status on first write
        let server_stream = H2MuxServerStream::new(stream);

        // Send to inbound channel
        let inbound = InboundStream {
            _permit: permit,
            _local_permit: local_permit,
            stream: server_stream,
            request: stream_request,
        };

        inbound_tx
            .send(inbound)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "inbound channel closed"))?;

        Ok(())
    }

    /// Accept the next incoming stream.
    ///
    /// Returns None when the session is closed.
    pub async fn accept(&mut self) -> Option<InboundStream> {
        self.inbound_rx.recv().await
    }

    /// Close the session.
    pub fn close(&self) {
        self.is_closed.store(true, Ordering::Relaxed);
        self.driver.abort();
    }

    /// Get the protocol being used
    pub fn protocol(&self) -> MuxProtocol {
        self.protocol
    }

    /// Check if padding is enabled
    pub fn padding_enabled(&self) -> bool {
        self.padding_enabled
    }
}

#[derive(Clone)]
struct H2MuxRoutes {
    selector: Arc<ClientProxySelector>,
    fixed_udp: FixedUdpIngress,
    targeted_udp: TargetedUdpIngress,
}

impl H2MuxRoutes {
    fn new(selector: Arc<ClientProxySelector>) -> Self {
        Self {
            fixed_udp: FixedUdpIngress::new(selector.clone()),
            targeted_udp: TargetedUdpIngress::new(selector.clone()),
            selector,
        }
    }
}

/// Handle an H2MUX session on a stream.
///
/// This function is called when a protocol handler detects the h2mux magic address.
/// It reads the session header, sets up HTTP/2, and handles each multiplexed stream.
pub async fn handle_h2mux_session<S>(
    stream: S,
    initial_data: Option<Box<[u8]>>,
    udp_enabled: bool,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> io::Result<()>
where
    S: crate::async_stream::AsyncStream + 'static,
{
    handle_h2mux_session_with_routes(
        stream,
        initial_data,
        udp_enabled,
        H2MuxRoutes::new(proxy_selector),
        resolver,
        resources,
    )
    .await
}

async fn handle_h2mux_session_with_routes<S>(
    stream: S,
    initial_data: Option<Box<[u8]>>,
    udp_enabled: bool,
    routes: H2MuxRoutes,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> io::Result<()>
where
    S: crate::async_stream::AsyncStream + 'static,
{
    let peer = stream.peer_addr();
    info!("H2MUX: Starting server session");

    // Wrap with PrependStream if there's initial data from protocol parsing
    let stream = PrependStream::new(stream, initial_data);
    let mut session = timeout(
        Duration::from_secs(30),
        H2MuxServerSession::new(stream, resources),
    )
    .await??;
    let mut tasks = JoinSet::new();

    info!(
        "H2MUX: Session established (protocol={:?}, padding={})",
        session.protocol(),
        session.padding_enabled()
    );

    loop {
        let inbound = tokio::select! {
            _inbound = session.accept() => _inbound,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        let Some(mut inbound) = inbound else { break };
        inbound.stream.peer = peer;
        let routes = routes.clone();
        let resolver = resolver.clone();
        let resources = resources.clone();

        tasks.spawn(crate::inbound_access::inherit_accounting(async move {
            if let Err(e) =
                handle_h2mux_stream(inbound, udp_enabled, routes, resolver, &resources).await
            {
                debug!("H2MUX stream error: {}", e);
            }
        }));
    }

    debug!("H2MUX: Session ended");
    Ok(())
}

/// Handle a single h2mux stream
async fn handle_h2mux_stream(
    inbound: InboundStream,
    udp_enabled: bool,
    routes: H2MuxRoutes,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> io::Result<()> {
    let InboundStream {
        _permit,
        _local_permit,
        mut stream,
        request,
    } = inbound;
    let is_udp = request.is_udp();
    let packet_addr = request.packet_addr;
    let destination = request.destination;

    info!(
        "H2MUX stream: {} -> {} (udp={}, packet_addr={})",
        if is_udp { "UDP" } else { "TCP" },
        destination,
        is_udp,
        packet_addr
    );

    if !is_udp {
        return handle_h2mux_tcp(stream, destination, routes.selector, resolver).await;
    }

    if !udp_enabled {
        reject_h2mux_stream(&mut stream, "UDP not enabled").await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "UDP not enabled",
        ));
    }

    if packet_addr {
        handle_h2mux_udp_packet_addr(stream, routes.targeted_udp, resolver, resources).await
    } else {
        handle_h2mux_udp(stream, destination, routes.fixed_udp, resolver).await
    }
}

async fn reject_h2mux_stream(stream: &mut H2MuxServerStream, message: &str) {
    let _ = timeout(SHUTDOWN_TIMEOUT, stream.write_error_response(message)).await;
    shutdown_stream(stream).await;
}

/// Handle TCP stream from h2mux
async fn handle_h2mux_tcp(
    mut stream: H2MuxServerStream,
    destination: crate::address::NetLocation,
    proxy_selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
) -> io::Result<()> {
    let service = IngressCapability::from(proxy_selector).bind(resolver);
    let peer = stream.peer;
    let connected = implicit::setup(
        &mut stream,
        service,
        |service| {
            Ok(service
                .prepare(destination.clone(), Vec::new())?
                .with_source(peer))
        },
        |target| debug!("H2MUX TCP: connected to {} via chain", target),
    )
    .await?;

    let Some(routed) = connected else {
        debug!("H2MUX TCP: blocked by rules: {}", destination);
        reject_h2mux_stream(&mut stream, "Connection blocked by rules").await;
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("Connection to {} blocked", destination),
        ));
    };

    let mut client_stream = routed
        .setup
        .expect("acquired routes have a stream")
        .client_stream;
    let result = copy_bidirectional(&mut stream, &mut *client_stream, false, false).await;
    crate::util::shutdown_stream_pair(&mut stream, &mut client_stream).await;
    result
}

/// Handle UDP stream with fixed destination
async fn handle_h2mux_udp(
    mut stream: H2MuxServerStream,
    destination: crate::address::NetLocation,
    ingress: FixedUdpIngress,
    resolver: Arc<dyn Resolver>,
) -> io::Result<()> {
    debug!("H2MUX UDP fixed: {}", destination);

    use crate::routing::ingress::fixed::{
        DeadlineProfile, DeferredVless, EarlyAction, FixedRequest,
    };

    let peer = stream.peer;
    let mut inbound = DeferredVless::new(&mut stream, H2DatagramAck);
    let setup = match ingress
        .setup(
            &mut inbound,
            &resolver,
            FixedRequest {
                destination,
                source: peer,
                early_action: EarlyAction::Acknowledge,
                deadlines: DeadlineProfile::RouteAndAcquire,
            },
        )
        .await
    {
        Ok(setup) => setup,
        Err(failure) => {
            drop(inbound);
            return Err(h2_udp_setup_error(&mut stream, failure).await);
        }
    };
    run_udp_copy(inbound.into_framed(), setup.outbound.stream, false, false).await
}

struct H2DatagramAck;

impl crate::routing::ingress::fixed::Acknowledge<&mut H2MuxServerStream> for H2DatagramAck {
    async fn acknowledge(&mut self, stream: &mut &mut H2MuxServerStream) -> io::Result<()> {
        timeout_stream_setup(async {
            // An empty write emits status; write_all(&[]) would skip poll_write.
            let _written = stream.write(&[]).await?;
            stream.flush().await
        })
        .await
    }
}

async fn h2_udp_setup_error(
    stream: &mut H2MuxServerStream,
    failure: crate::routing::ingress::fixed::FixedError,
) -> io::Error {
    use crate::routing::ingress::fixed::{into_io_error, route_permission_denial};
    if !route_permission_denial(&failure) {
        return into_io_error(failure);
    }
    if failure.reply.may_fail() {
        reject_h2mux_stream(stream, "Connection blocked by rules").await;
    } else {
        shutdown_stream(stream).await;
    }
    io::Error::new(
        io::ErrorKind::ConnectionRefused,
        "UDP connection blocked by rules",
    )
}

/// Handle UDP stream with per-packet addressing (packet_addr mode)
async fn handle_h2mux_udp_packet_addr(
    stream: H2MuxServerStream,
    ingress: TargetedUdpIngress,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> io::Result<()> {
    debug!("H2MUX UDP packet_addr mode - entering");

    // Uses the sing-mux SOCKS packet serializer for h2mux `packet_addr`.
    let packet_stream = SocksPacketAddrStream::new_socks(Box::new(stream));

    debug!("H2MUX UDP packet_addr mode - starting routing");
    let result = ingress
        .run(Box::new(packet_stream), resolver, false, resources)
        .await;

    debug!("H2MUX UDP packet_addr mode - routing ended: {:?}", result);
    result
}

#[cfg(test)]
fn server_fixture<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    conn: IO,
) -> impl std::future::Future<Output = io::Result<H2MuxServerSession>> + Send {
    let resources =
        crate::resources::test_support::new_scope(crate::config::GlobalLimits::default());
    async move { H2MuxServerSession::new(conn, &resources).await }
}
#[cfg(all(test, feature = "optional-peer-tests"))]
#[path = "singbox_interop_tests.rs"]
mod singbox_interop_tests;

#[cfg(test)]
fn stream_fixture(
    inbound: InboundStream,
    udp_enabled: bool,
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> impl Future<Output = io::Result<()>> + Send + 'static {
    let resources = resources.clone();
    async move {
        handle_h2mux_stream(
            inbound,
            udp_enabled,
            H2MuxRoutes::new(selector),
            resolver,
            &resources,
        )
        .await
    }
}

#[cfg(test)]
#[path = "test_io.rs"]
mod test_io;

#[cfg(test)]
mod tests {
    use super::test_io::H2Writes;
    use super::*;
    use crate::address::NetLocation;
    use crate::async_stream::{AsyncTargetedMessageStream, test_streams::FlushGatedStream};
    use crate::h2mux::{H2MuxClientSession, H2MuxOptions};
    use crate::routing::ingress::{
        UdpSetup,
        fixed::{
            DeadlineProfile, EarlyAction, FixedError, FixedInbound, FixedRequest, FixedSetup,
            FixedUdpSetup,
        },
        targeted::TargetedUdpSetup,
        tests::PacketMode,
    };
    use crate::vless::VlessMessageStream;
    use blazecore_application::datagram_setup::PeekRead;
    use blazecore_domain::{datagram_setup::FIRST_DATAGRAM_PEEK, ingress::ReplyCheckpoint};
    use std::{future::poll_fn, net::SocketAddr, pin::Pin};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf};
    use tokio::sync::{Notify, oneshot};
    use tokio_util::task::AbortOnDropHandle;

    const ADDRESSED_PACKETS: [(&str, &[u8], &str, &[u8]); 2] = [
        (
            "192.0.2.10:5353",
            b"first",
            "198.51.100.12:1234",
            b"reply one",
        ),
        (
            "target.invalid:53",
            b"second",
            "[2001:db8::4]:8443",
            b"reply two",
        ),
    ];

    struct TestAddressedUdpSetup {
        source: SocketAddr,
        resolver: Arc<dyn Resolver>,
        resources: Arc<ResourceScope>,
        drained: Notify,
        lifetime: parking_lot::Mutex<Option<oneshot::Sender<()>>>,
    }

    #[async_trait::async_trait]
    impl TargetedUdpSetup for TestAddressedUdpSetup {
        async fn run(
            self: Arc<Self>,
            mut stream: Box<dyn AsyncTargetedMessageStream>,
            resolver: Arc<dyn Resolver>,
            need_initial_flush: bool,
            resources: &Arc<ResourceScope>,
        ) -> io::Result<()> {
            assert!(!need_initial_flush);
            assert!(Arc::ptr_eq(&resolver, &self.resolver));
            assert!(Arc::ptr_eq(resources, &self.resources));
            assert_eq!(stream.peer_addr(), Some(self.source));
            let lifetime = self
                .lifetime
                .lock()
                .take()
                .expect("one addressed UDP relay");
            let mut bytes = [0; 32];
            let mut packet = ReadBuf::new(&mut bytes);
            for (target, request, source, reply) in ADDRESSED_PACKETS {
                packet.clear();
                let destination = poll_fn(|cx| {
                    Pin::new(&mut *stream).poll_read_targeted_message(cx, &mut packet)
                })
                .await?;
                assert_eq!(destination, NetLocation::from_str(target, None).unwrap());
                assert_eq!(packet.filled(), request);

                let source = NetLocation::from_str(source, None).unwrap();
                poll_fn(|cx| Pin::new(&mut *stream).poll_write_sourced_message(cx, reply, &source))
                    .await?;
                poll_fn(|cx| Pin::new(&mut *stream).poll_flush_message(cx)).await?;
            }
            packet.clear();
            let destination =
                poll_fn(|cx| Pin::new(&mut *stream).poll_read_targeted_message(cx, &mut packet))
                    .await?;
            assert_eq!(destination, NetLocation::UNSPECIFIED);
            assert!(
                packet.filled().is_empty(),
                "an addressed packet was delivered twice"
            );
            self.drained.notify_one();

            let result = std::future::pending().await;
            drop(lifetime);
            result
        }
    }

    #[tokio::test]
    async fn packet_addr_uses_injected_router_and_preserves_preread() {
        timeout(Duration::from_secs(5), async {
            let resources =
                crate::resources::test_support::new_scope(crate::config::GlobalLimits {
                    max_streams: Some(1),
                    ..Default::default()
                });
            let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
            let source = "198.51.100.7:24000".parse().unwrap();
            let (lifetime, dropped) = oneshot::channel();
            let setup = Arc::new(TestAddressedUdpSetup {
                source,
                resolver: resolver.clone(),
                resources: resources.clone(),
                drained: Notify::new(),
                lifetime: parking_lot::Mutex::new(Some(lifetime)),
            });
            let selector = Arc::new(ClientProxySelector::new(Vec::new()));
            let routes = H2MuxRoutes {
                fixed_udp: FixedUdpIngress::new(selector.clone()),
                selector,
                targeted_udp: TargetedUdpIngress::new(setup.clone()),
            };
            let (mut peer, server) = tokio::io::duplex(8192);
            SessionRequest::new(MuxProtocol::H2Mux, false)
                .write(&mut peer)
                .await
                .unwrap();
            let server_resources = resources.clone();
            let server = AbortOnDropHandle::new(tokio::spawn(async move {
                handle_h2mux_session_with_routes(
                    FlushGatedStream::new(server).with_peer_addr(source),
                    None,
                    true,
                    routes,
                    resolver,
                    &server_resources,
                )
                .await
            }));
            let (mut client, connection) = h2::client::handshake(peer).await.unwrap();
            let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
            let request = http::Request::builder()
                .method("CONNECT")
                .uri("mux.example:443")
                .body(())
                .unwrap();
            let (response, mut send) = client.send_request(request, false).unwrap();

            let header_target = NetLocation::from_str("203.0.113.7:9", None).unwrap();
            let mut initial = StreamRequest::udp(header_target, true).encode().unwrap();
            let (first_target, first_request, _, _) = ADDRESSED_PACKETS[0];
            initial.extend(PacketMode::Socks.packet(
                &NetLocation::from_str(first_target, None).unwrap(),
                first_request,
            ));
            send.send_data(Bytes::from(initial), false).unwrap();

            let response = response.await.unwrap();
            assert_eq!(response.status(), http::StatusCode::OK);
            let mut peer = H2MuxStream::new(send, response.into_body());
            assert_eq!(
                peer.read_u8().await.unwrap(),
                super::super::h2mux_protocol::STATUS_SUCCESS
            );
            for (index, (target, request, source, reply)) in
                ADDRESSED_PACKETS.into_iter().enumerate()
            {
                if index != 0 {
                    let target = NetLocation::from_str(target, None).unwrap();
                    peer.write_all(&PacketMode::Socks.packet(&target, request))
                        .await
                        .unwrap();
                    peer.flush().await.unwrap();
                }
                let source = NetLocation::from_str(source, None).unwrap();
                let expected = PacketMode::Socks.packet(&source, reply);
                let mut bytes = vec![0; expected.len()];
                peer.read_exact(&mut bytes).await.unwrap();
                assert_eq!(bytes, expected);
            }

            peer.shutdown().await.unwrap();
            setup.drained.notified().await;
            assert_eq!(resources.snapshot().streams.active, 1);
            assert!(!server.is_finished());
            server.abort();
            assert!(server.await.unwrap_err().is_cancelled());
            assert!(dropped.await.is_err());
            while resources.snapshot().streams.active != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("H2MUX addressed UDP should preserve both packets and release its relay");
    }

    struct TestFixedUdpSetup {
        destination: NetLocation,
        source: SocketAddr,
        resolver: Arc<dyn Resolver>,
        exchange: parking_lot::Mutex<Option<(DuplexStream, oneshot::Receiver<()>)>>,
    }

    #[async_trait::async_trait]
    impl FixedUdpSetup for TestFixedUdpSetup {
        async fn setup(
            &self,
            inbound: &mut dyn FixedInbound,
            resolver: &Arc<dyn Resolver>,
            request: FixedRequest,
        ) -> Result<FixedSetup, FixedError> {
            assert!(Arc::ptr_eq(resolver, &self.resolver));
            assert_eq!(request.source, Some(self.source));
            assert_eq!(request.destination, self.destination);
            assert_eq!(request.early_action, EarlyAction::Acknowledge);
            assert_eq!(request.deadlines, DeadlineProfile::RouteAndAcquire);
            let (outbound, ack_seen) = self.exchange.lock().take().expect("one fixed UDP setup");
            inbound.early_action(request.early_action).await.unwrap();
            ack_seen.await.unwrap();

            inbound.ready_for_route();
            let PeekRead::Read { bytes, .. } = inbound.capture(FIRST_DATAGRAM_PEEK).await.unwrap()
            else {
                panic!("the fixed route should inspect the first datagram");
            };
            assert_eq!(&*bytes, b"data");
            inbound.replay(Some(bytes));
            Ok(FixedSetup {
                outbound: UdpSetup {
                    stream: Box::new(VlessMessageStream::new(outbound)),
                    reply_identity: request.destination,
                    disposition: blazecore_application::datagram_setup::Disposition::Forwarding,
                },
                reply: ReplyCheckpoint::Committed,
                initial_flush_done: true,
            })
        }
    }

    #[tokio::test]
    async fn fixed_udp_acks_before_routing_and_relays_preread_once() {
        timeout(Duration::from_secs(5), async {
            let resources =
                crate::resources::test_support::new_scope(crate::config::GlobalLimits {
                    max_streams: Some(1),
                    ..Default::default()
                });
            let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
            let source = "198.51.100.7:24000".parse().unwrap();
            let destination = NetLocation::from_str("192.0.2.10:5353", None).unwrap();
            let (outbound, mut target) = tokio::io::duplex(256);
            let (ack_seen, ack) = oneshot::channel();
            let mut routes = H2MuxRoutes::new(Arc::new(ClientProxySelector::new(Vec::new())));
            routes.fixed_udp = FixedUdpIngress::new(Arc::new(TestFixedUdpSetup {
                destination: destination.clone(),
                source,
                resolver: resolver.clone(),
                exchange: parking_lot::Mutex::new(Some((outbound, ack))),
            }));

            let (mut peer, server) = tokio::io::duplex(8192);
            SessionRequest::new(MuxProtocol::H2Mux, false)
                .write(&mut peer)
                .await
                .unwrap();
            let server_resources = resources.clone();
            let server = AbortOnDropHandle::new(tokio::spawn(async move {
                handle_h2mux_session_with_routes(
                    FlushGatedStream::new(server).with_peer_addr(source),
                    None,
                    true,
                    routes,
                    resolver,
                    &server_resources,
                )
                .await
            }));
            let (mut client, connection) = h2::client::handshake(peer).await.unwrap();
            let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
            let request = http::Request::builder()
                .method("CONNECT")
                .uri("mux.example:443")
                .body(())
                .unwrap();
            let (response, mut send) = client.send_request(request, false).unwrap();
            let first = b"\x00\x04data";
            let mut initial = StreamRequest::udp(destination, false).encode().unwrap();
            initial.extend_from_slice(first);
            send.send_data(Bytes::from(initial), false).unwrap();

            let response = response.await.unwrap();
            assert_eq!(response.status(), http::StatusCode::OK);
            let mut peer = H2MuxStream::new(send, response.into_body());
            assert_eq!(
                peer.read_u8().await.unwrap(),
                super::super::h2mux_protocol::STATUS_SUCCESS
            );
            ack_seen.send(()).unwrap();

            let mut forwarded = [0; 6];
            target.read_exact(&mut forwarded).await.unwrap();
            assert_eq!(&forwarded, first);
            let reply = b"\x00\x05reply";
            target.write_all(reply).await.unwrap();
            let mut response = [0; 7];
            peer.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, reply);

            let next = b"\x00\x04next";
            peer.write_all(next).await.unwrap();
            peer.flush().await.unwrap();
            target.read_exact(&mut forwarded).await.unwrap();
            assert_eq!(&forwarded, next, "the preread datagram was replayed twice");

            assert_eq!(resources.snapshot().streams.active, 1);
            assert!(!server.is_finished());
            server.abort();
            assert!(server.await.unwrap_err().is_cancelled());
            let mut trailing = Vec::new();
            target.read_to_end(&mut trailing).await.unwrap();
            assert!(
                trailing.is_empty(),
                "extra datagrams after the second message"
            );
            while resources.snapshot().streams.active != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("H2MUX fixed UDP should ACK, relay both frames, and release the cancelled stream");
    }

    #[tokio::test]
    async fn fake_dns_udp_modes() {
        use crate::routing::ingress::tests::{UdpCase, UdpFixture};
        timeout(Duration::from_secs(10), async {
            for packet_addr in [false, true] {
                for case in UdpCase::ALL {
                    let mut tasks = JoinSet::new();
                    let resources = crate::resources::test_support::new_scope(Default::default());
                    let fixture = UdpFixture::new(case, &mut tasks, &resources).await;
                    let mode = if packet_addr {
                        PacketMode::Socks
                    } else {
                        PacketMode::Fixed
                    };
                    let (mut peer, server) = tokio::io::duplex(65536);
                    SessionRequest::new(MuxProtocol::H2Mux, false)
                        .write(&mut peer)
                        .await
                        .unwrap();
                    let (client, server) = tokio::join!(
                        h2::client::handshake(peer),
                        H2MuxServerSession::new(server, &resources)
                    );
                    let (mut client, connection) = client.unwrap();
                    let mut server = server.unwrap();
                    let _driver =
                        tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
                    let request = http::Request::builder()
                        .method("CONNECT")
                        .uri("mux.example:443")
                        .body(())
                        .unwrap();
                    let (response, mut send) = client.send_request(request, false).unwrap();
                    let mut bytes = StreamRequest::udp(fixture.target.clone(), packet_addr)
                        .encode()
                        .unwrap();
                    let response_gated = !packet_addr && case == UdpCase::Stun;
                    if !response_gated {
                        bytes.extend(fixture.request(mode));
                    }
                    send.send_data(Bytes::from(bytes), false).unwrap();
                    let inbound = server.accept().await.unwrap();
                    assert_eq!(inbound.request.packet_addr, packet_addr);
                    assert!(inbound.request.is_udp());
                    let _handler =
                        tokio_util::task::AbortOnDropHandle::new(tokio::spawn(stream_fixture(
                            inbound,
                            true,
                            fixture.selector.clone(),
                            fixture.resolver.clone(),
                            &resources,
                        )));
                    let response = response.await.unwrap();
                    assert_eq!(response.status(), http::StatusCode::OK);
                    let mut peer = H2MuxStream::new(send, response.into_body());
                    assert_eq!(
                        peer.read_u8().await.unwrap(),
                        super::super::h2mux_protocol::STATUS_SUCCESS
                    );
                    if response_gated {
                        peer.write_all(&fixture.request(mode)).await.unwrap();
                    }
                    fixture.read_reply(&mut peer, mode).await;
                    while let Some(result) = tasks.join_next().await {
                        result.unwrap();
                    }
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn udp_optimistic_failures_close_without_a_second_status() {
        use crate::routing::ingress::tests::{PacketMode, protocol_failure_selector};
        timeout(Duration::from_secs(5), async {
            for blocked in [true, false] {
                let resources = crate::resources::test_support::new_scope(Default::default());
                let target = NetLocation::from_str("192.0.2.1:443", None).unwrap();
                let (mut peer, server) = tokio::io::duplex(8192);
                SessionRequest::new(MuxProtocol::H2Mux, false)
                    .write(&mut peer)
                    .await
                    .unwrap();
                let (client, server) = tokio::join!(
                    h2::client::handshake(peer),
                    H2MuxServerSession::new(server, &resources)
                );
                let (mut client, connection) = client.unwrap();
                let mut server = server.unwrap();
                let _driver = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));
                let request = http::Request::builder()
                    .method("CONNECT")
                    .uri("mux.example:443")
                    .body(())
                    .unwrap();
                let (response, mut send) = client.send_request(request, false).unwrap();
                send.send_data(
                    Bytes::from(StreamRequest::udp(target.clone(), false).encode().unwrap()),
                    false,
                )
                .unwrap();
                let inbound = server.accept().await.unwrap();
                let handler =
                    tokio_util::task::AbortOnDropHandle::new(tokio::spawn(stream_fixture(
                        inbound,
                        true,
                        protocol_failure_selector(blocked),
                        Arc::new(crate::resolver::NativeResolver),
                        &resources,
                    )));
                let mut peer = H2MuxStream::new(send, response.await.unwrap().into_body());
                assert_eq!(
                    peer.read_u8().await.unwrap(),
                    super::super::h2mux_protocol::STATUS_SUCCESS
                );
                peer.write_all(
                    &PacketMode::Fixed.packet(&target, &crate::sniff::udp::tests::stun_packet()),
                )
                .await
                .unwrap();
                peer.flush().await.unwrap();
                assert_eq!(
                    handler.await.unwrap().unwrap_err().kind(),
                    if blocked {
                        io::ErrorKind::ConnectionRefused
                    } else {
                        io::ErrorKind::PermissionDenied
                    }
                );
                let mut extra = Vec::new();
                let _ = peer.read_to_end(&mut extra).await;
                assert!(extra.is_empty(), "second status after optimistic success");
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn fake_dns_adapter_contract() {
        use crate::tcp::ingress::tests::FakeTcpCase;
        timeout(Duration::from_secs(10), async {
            for case in [
                FakeTcpCase::Dns,
                FakeTcpCase::Tls,
                FakeTcpCase::Http,
                FakeTcpCase::Plain,
                FakeTcpCase::Unknown,
            ] {
                let mut tasks = JoinSet::new();
                let resources = crate::resources::test_support::new_scope(Default::default());
                let (selector, resolver, target, payload) =
                    case.fixture(&mut tasks, &resources).await;
                let (client, server) = tokio::io::duplex(65536);
                let options = H2MuxOptions::default();
                let (client, server) = tokio::join!(
                    H2MuxClientSession::new(client, &options),
                    H2MuxServerSession::new(server, &resources)
                );
                let mut client = client.unwrap();
                let mut server = server.unwrap();
                let mut stream = client.open_tcp(&target).await.unwrap();
                stream
                    .write_all(if case == FakeTcpCase::Unknown {
                        b"x"
                    } else {
                        &payload
                    })
                    .await
                    .unwrap();
                stream.shutdown().await.unwrap();
                let inbound = server.accept().await.unwrap();
                tasks.spawn(async move {
                    let result = handle_h2mux_tcp(inbound.stream, target, selector, resolver).await;
                    assert_eq!(result.is_err(), case == FakeTcpCase::Unknown);
                });
                let mut reply = Vec::new();
                let result = stream.read_to_end(&mut reply).await;
                if case == FakeTcpCase::Unknown {
                    assert!(reply.is_empty());
                } else {
                    result.unwrap();
                    case.assert_reply(&reply);
                }
                while let Some(result) = tasks.join_next().await {
                    result.unwrap();
                }
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn sniffed_stream_preserves_lazy_status_early_data_and_half_close() {
        timeout(Duration::from_secs(5), async {
            let mut tasks = JoinSet::new();
            let hello = crate::sniff::tests::hello(&rustls::version::TLS13, true);
            let resources = crate::resources::test_support::new_scope(Default::default());
            let (selector, resolver) =
                crate::tcp::ingress::tests::socks_target(hello.clone(), &mut tasks, &resources)
                    .await;
            let (client, server) = tokio::io::duplex(65536);
            let options = H2MuxOptions::default();
            let (client, server) = tokio::join!(
                H2MuxClientSession::new(client, &options),
                H2MuxServerSession::new(server, &resources),
            );
            let mut client = client.unwrap();
            let mut server = server.unwrap();
            let location = NetLocation::from_str(crate::tcp::ingress::tests::TARGET, None).unwrap();
            let mut stream = client.open_tcp(&location).await.unwrap();
            stream.write_all(&hello).await.unwrap();
            stream.shutdown().await.unwrap();
            let inbound = server.accept().await.unwrap();
            tasks.spawn(async move {
                handle_h2mux_tcp(inbound.stream, location, selector, resolver)
                    .await
                    .unwrap();
            });
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"greetinglater");
            while let Some(result) = tasks.join_next().await {
                result.unwrap();
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn idle_goaway_allows_existing_stream_to_finish() {
        timeout(Duration::from_secs(30), exercise_idle_shutdown(true))
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn idle_goaway_bounds_stalled_stream_drain() {
        timeout(Duration::from_secs(30), exercise_idle_shutdown(false))
            .await
            .unwrap();
    }

    async fn exercise_idle_shutdown(finish_stream: bool) {
        let resources = crate::resources::test_support::new_scope(Default::default());
        let (client_io, server_io) = tokio::io::duplex(65536);
        let writes = H2Writes::default();
        let (client, server) = tokio::join!(
            h2::client::handshake(client_io),
            h2::server::handshake(writes.wrap(server_io)),
        );
        let (mut sender, client) = client.unwrap();
        let mut server = server.unwrap();
        let mut ping = server.ping_pong().unwrap();
        let (inbound_tx, mut inbound_rx) = mpsc::channel(8);
        let closed = Arc::new(AtomicBool::new(false));
        let mut drivers = JoinSet::new();
        let closed_flag = closed.clone();
        drivers.spawn(async move {
            // Synthetic inactivity isolates the idle branch from control-frame
            // activity; the real-peer test covers normal PING keepalive.
            H2MuxServerSession::accept_loop(
                server,
                inbound_tx,
                closed_flag,
                ActivityTracker::already_idle(),
                &resources,
            )
            .await;
        });
        drivers.spawn(async move { client.await.unwrap() });

        let (stream, mut inbound) = open_idle_stream(&mut sender, &mut inbound_rx).await;
        let drain_started = assert_idle_goaway(&writes, &mut ping, sender, &closed).await;

        if finish_stream {
            finish_idle_stream(stream, inbound).await;
        } else {
            assert_stalled_stream_deadline(&mut inbound, drain_started, &closed).await;
        }
        while let Some(result) = drivers.join_next().await {
            result.unwrap();
        }
        assert!(closed.load(Ordering::Relaxed));
        writes.assert_graceful_goaway();
    }

    async fn open_idle_stream(
        sender: &mut h2::client::SendRequest<Bytes>,
        inbound_rx: &mut mpsc::Receiver<InboundStream>,
    ) -> (H2MuxStream, InboundStream) {
        let location = crate::address::NetLocation::from_str("echo.test:1234", None).unwrap();
        let (response, mut body) = sender
            .send_request(
                http::Request::builder()
                    .uri("https://localhost/")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        body.send_data(
            StreamRequest::tcp(location).encode().unwrap().freeze(),
            false,
        )
        .unwrap();
        let mut inbound = inbound_rx.recv().await.unwrap();
        let mut stream = H2MuxStream::new(body, response.await.unwrap().into_body());
        inbound.stream.write_all(b"before").await.unwrap();
        let mut before = [0; 7];
        stream.read_exact(&mut before).await.unwrap();
        assert_eq!(&before, b"\0before");
        (stream, inbound)
    }

    async fn assert_idle_goaway(
        writes: &H2Writes,
        ping: &mut h2::PingPong,
        sender: h2::client::SendRequest<Bytes>,
        closed: &AtomicBool,
    ) -> tokio::time::Instant {
        tokio::time::advance(IDLE_TIMEOUT / 6).await;
        writes.wait_for_goaway().await;
        let drain_started = tokio::time::Instant::now();
        // The ACK follows GOAWAY processing in the peer's read loop.
        ping.ping(h2::Ping::opaque()).await.unwrap();
        let error = sender.ready().await.unwrap_err();
        assert!(error.is_go_away());
        assert_eq!(error.reason(), Some(h2::Reason::NO_ERROR));
        assert!(!closed.load(Ordering::Relaxed));
        drain_started
    }

    async fn finish_idle_stream(mut stream: H2MuxStream, mut inbound: InboundStream) {
        stream.write_all(b"after").await.unwrap();
        let mut received = [0; 5];
        inbound.stream.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"after");
        inbound.stream.write_all(&received).await.unwrap();
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"after");
        stream.shutdown().await.unwrap();
        assert_eq!(inbound.stream.read(&mut [0]).await.unwrap(), 0);
        inbound.stream.shutdown().await.unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        drop(stream);
        drop(inbound);
    }

    async fn assert_stalled_stream_deadline(
        inbound: &mut InboundStream,
        drain_started: tokio::time::Instant,
        closed: &AtomicBool,
    ) {
        let before_deadline = SHUTDOWN_DRAIN_TIMEOUT - Duration::from_millis(1);
        tokio::time::advance(before_deadline).await;
        assert!(!closed.load(Ordering::Relaxed));
        let mut byte = [0];
        let read = inbound.stream.read(&mut byte);
        tokio::pin!(read);
        assert!(futures::poll!(&mut read).is_pending());
        assert_eq!(drain_started.elapsed(), before_deadline);

        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(read.await.is_err());
        assert_eq!(drain_started.elapsed(), SHUTDOWN_DRAIN_TIMEOUT);
    }

    #[tokio::test]
    async fn dropping_server_closes_driver_and_waiting_streams() {
        let (client, server) = tokio::io::duplex(65536);
        let options = H2MuxOptions::default();
        let (client, server) = tokio::join!(
            H2MuxClientSession::new(client, &options),
            server_fixture(server),
        );
        let mut client = client.unwrap();
        let mut server = server.unwrap();
        let driver = server.driver.clone();
        let location = crate::address::NetLocation::from_str("example.com:443", None).unwrap();
        let mut stream = client.open_tcp(&location).await.unwrap();
        stream.write_all(b"probe").await.unwrap();
        stream.flush().await.unwrap();
        let inbound = timeout(Duration::from_secs(1), server.accept())
            .await
            .unwrap()
            .unwrap();
        drop(server);
        timeout(Duration::from_secs(1), async {
            while !driver.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        drop(inbound);
        drop(stream);
    }
}
