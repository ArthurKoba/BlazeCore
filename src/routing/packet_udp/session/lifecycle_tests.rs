use super::*;
use crate::async_stream::{
    AsyncFlushMessage, AsyncPing, AsyncReadMessage, AsyncShutdownMessage, AsyncWriteMessage,
};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::task::Context;

#[derive(Default)]
struct FlushState {
    mode: AtomicU8,
    entered: tokio::sync::Notify,
    waker: futures::task::AtomicWaker,
    accept_next_before_flush: bool,
    early_reply: AtomicBool,
}

struct StalledFlush(Arc<FlushState>);

impl AsyncReadMessage for StalledFlush {
    fn poll_read_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.0.early_reply.swap(false, Ordering::AcqRel) {
            buffer.put_slice(b"early reply");
            // As with a held QUIC original, an incoming reply releases the hold.
            self.0.mode.store(1, Ordering::Release);
            self.0.waker.wake();
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

impl AsyncWriteMessage for StalledFlush {
    fn poll_write_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<()>> {
        assert_eq!(data, b"packet");
        Poll::Ready(Ok(()))
    }
}

impl AsyncFlushMessage for StalledFlush {
    fn poll_flush_message(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.waker.register(cx.waker());
        self.0.entered.notify_one();
        match self.0.mode.load(Ordering::Acquire) {
            1 => Poll::Ready(Ok(())),
            2 => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            _ => Poll::Pending,
        }
    }
}

impl AsyncShutdownMessage for StalledFlush {
    fn poll_shutdown_message(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for StalledFlush {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncMessageStream for StalledFlush {
    fn waiting_for_next_datagram(&self) -> bool {
        self.0.accept_next_before_flush && self.0.mode.load(Ordering::Acquire) == 0
    }
}

async fn buffered_xudp_replies(count: u16) -> Box<dyn AsyncMessageStream> {
    use crate::xudp::frame::{FrameMetadata, FrameOption, SessionStatus};
    use bytes::{BufMut, BytesMut};
    use tokio::io::AsyncWriteExt;

    let mut frames = BytesMut::new();
    for sequence in 0..count {
        FrameMetadata {
            session_id: 0,
            status: SessionStatus::Keep,
            option: FrameOption::new().with_data(),
            target: None,
            network: None,
        }
        .encode(&mut frames)
        .unwrap();
        frames.put_u16(2);
        frames.put_u16(sequence);
    }
    let (inner, mut peer) = tokio::io::duplex(frames.len());
    peer.write_all(&frames).await.unwrap();
    Box::new(crate::xudp::client_stream::XudpClientStream::new(
        Box::new(inner),
        NetLocation::UNSPECIFIED,
    ))
}

fn untracked_response(message: UdpMessage) -> DestinationResponse {
    DestinationResponse {
        message,
        cancellation: None,
    }
}

#[tokio::test(start_paused = true)]
async fn buffered_xudp_replies_survive_response_queue_backpressure() {
    const COUNT: u16 = 128;
    let peer = "10.0.0.2:1234".parse().unwrap();
    let source = "1.1.1.1:443".parse().unwrap();
    let (_write_tx, write_rx) = mpsc::channel(1);
    let (response_tx, mut response_rx) = mpsc::channel(RESPONSE_CHANNEL_SIZE);
    let slots = Arc::new(Budget::new(Some(1)));
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(destination_task(
        peer,
        source,
        buffered_xudp_replies(COUNT).await,
        write_rx,
        response_tx,
        slots.acquire(1).unwrap(),
    ));
    tokio::time::timeout(Duration::from_secs(1), async {
        for sequence in 0..COUNT {
            let (payload, actual_source, actual_peer) = response_rx.recv().await.unwrap().message;
            assert_eq!(&*payload, &sequence.to_be_bytes());
            assert_eq!((actual_source, actual_peer), (source, peer));
        }
        tasks.join_next().await.unwrap().unwrap();
    })
    .await
    .unwrap();
    assert_eq!(slots.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn manager_replies_survive_tun_queue_backpressure() {
    const COUNT: u16 = 128;
    let (_input, from_tun) = mpsc::channel(1);
    let (to_tun, output) = mpsc::channel(1);
    let (wake, _receiver) = crate::ip_stack::wake::Wake::new().unwrap();
    let (reader, writer) =
        super::super::channel::UdpHandler::new(from_tun, to_tun, wake.clone()).split();
    let manager = PacketUdpManager::new(
        reader,
        writer,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        PacketResourceLimits::default(),
        TaskTracker::new(),
    );
    let (unused, _) = mpsc::channel(1);
    let (mut received, _) = super::super::channel::UdpHandler::new(output, unused, wake).split();
    let responses = manager.destination_tasks.responses.clone();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(manager.run());
    tasks.spawn(async move {
        for sequence in 0..COUNT {
            responses
                .send(untracked_response((
                    PacketBuffer::copy_from_slice(&sequence.to_be_bytes()),
                    "1.1.1.1:443".parse().unwrap(),
                    "10.0.0.2:1234".parse().unwrap(),
                )))
                .await
                .unwrap();
        }
        Ok(())
    });
    tokio::time::timeout(Duration::from_secs(1), async {
        for sequence in 0..COUNT {
            let (payload, _, _) = received.next().await.unwrap();
            assert_eq!(&*payload, &sequence.to_be_bytes());
        }
    })
    .await
    .unwrap();
    tasks.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn packet_udp_flow_cancel_discards_blocked_and_queued_replies() {
    use crate::control::flows::{FlowContext, FlowRegistry};
    use crate::control::tracked_stream::TrackedMessageStream;
    use crate::ip_stack::udp_packet::parse_udp_packet;

    let peer = "10.0.0.2:1234".parse().unwrap();
    let source = "127.0.0.1:53".parse::<SocketAddr>().unwrap();
    let sibling = "127.0.0.1:54".parse().unwrap();
    let (_input, from_tun) = mpsc::channel(1);
    let (to_tun, mut output) = mpsc::channel(1);
    let (wake, _receiver) = crate::ip_stack::wake::Wake::new().unwrap();
    let (reader, writer) = super::super::channel::UdpHandler::new(from_tun, to_tun, wake).split();
    let mut manager = PacketUdpManager::new(
        reader,
        writer,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        PacketResourceLimits::default(),
        TaskTracker::new(),
    );
    manager
        .write_response(untracked_response((
            PacketBuffer::copy_from_slice(b"occupied"),
            sibling,
            peer,
        )))
        .await
        .unwrap();

    let registry = Arc::new(FlowRegistry::default());
    let guard = FlowContext {
        registry: Arc::clone(&registry),
        generation: 1,
        inbound: "test".into(),
        scope: "root".into(),
        protocol: "PacketIo".into(),
    }
    .register(
        "udp",
        &NetLocation::from_ip_addr(source.ip(), source.port()).into(),
        vec!["DIRECT".into()],
        "all",
        Default::default(),
    );
    let flow = Arc::clone(&guard.entry);
    let stream = TrackedMessageStream::new(buffered_xudp_replies(3).await, guard);
    let (_write_tx, write_rx) = mpsc::channel(1);
    let (responses, mut queued) = mpsc::channel(1);
    let slots = Arc::new(Budget::new(Some(1)));
    let mut task = Box::pin(destination_task(
        peer,
        source,
        Box::new(stream),
        write_rx,
        responses.clone(),
        slots.acquire(1).unwrap(),
    ));
    assert!(futures::poll!(task.as_mut()).is_pending());
    assert_eq!(flow.counters.totals().1, 4);
    let first = queued.try_recv().unwrap();
    let mut delivering = Box::pin(manager.write_response(first));
    assert!(futures::poll!(delivering.as_mut()).is_pending());
    assert!(futures::poll!(task.as_mut()).is_pending());
    assert_eq!(flow.counters.totals().1, 6);
    assert_eq!(queued.len(), 1);
    assert_eq!(slots.available_permits(), 0);

    registry.cancel(&flow.id);
    assert!(futures::poll!(task.as_mut()).is_ready());
    assert_eq!(slots.available_permits(), 1);
    assert!(registry.snapshot(0).connections.is_empty());
    assert!(matches!(
        futures::poll!(delivering.as_mut()),
        Poll::Ready(Ok(()))
    ));
    drop(delivering);
    let mut delivering = Box::pin(manager.write_response(queued.try_recv().unwrap()));
    assert!(matches!(
        futures::poll!(delivering.as_mut()),
        Poll::Ready(Ok(()))
    ));
    drop(delivering);
    assert!(matches!(
        queued.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    let (payload, actual_source, actual_peer) =
        parse_udp_packet(output.try_recv().unwrap()).unwrap();
    assert_eq!(&*payload, b"occupied");
    assert_eq!((actual_source, actual_peer), (sibling, peer));
    assert!(matches!(
        output.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    let (_write_tx, write_rx) = mpsc::channel(1);
    destination_task(
        peer,
        sibling,
        buffered_xudp_replies(1).await,
        write_rx,
        responses,
        slots.acquire(1).unwrap(),
    )
    .await;
    manager
        .write_response(queued.try_recv().unwrap())
        .await
        .unwrap();
    let (payload, actual_source, actual_peer) =
        parse_udp_packet(output.try_recv().unwrap()).unwrap();
    assert_eq!(&*payload, &0u16.to_be_bytes());
    assert_eq!((actual_source, actual_peer), (sibling, peer));
    assert_eq!(slots.available_permits(), 1);
}

async fn hybrid_quinn_initials() -> [Vec<u8>; 2] {
    capture_hybrid_initials(0).await
}

async fn capture_hybrid_initials<const DATAGRAMS: usize>(
    additional_alpn: u8,
) -> [Vec<u8>; DATAGRAMS] {
    let sink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519MLKEM768);
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        })
        .with_no_client_auth();
    if additional_alpn != 0 {
        tls.alpn_protocols =
            blazecore_test_support::quic::h3_alpn_with_extra_offers(additional_alpn);
    }
    let quic = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut config = quinn::ClientConfig::new(Arc::new(quic));
    let mut transport = quinn::TransportConfig::default();
    transport
        .initial_mtu(1200)
        .min_mtu(1200)
        .mtu_discovery_config(None);
    config.transport_config(Arc::new(transport));
    client.set_default_client_config(config);
    let _connecting = client
        .connect(sink.local_addr().unwrap(), "quic.test")
        .unwrap();
    let mut flight = std::array::from_fn(|_| Vec::new());
    let mut buffer = [0; 2048];
    for datagram in &mut flight {
        let length = sink.recv(&mut buffer).await.unwrap();
        datagram.extend_from_slice(&buffer[..length]);
    }
    client.close(0u32.into(), b"");
    assert_ne!(flight[0], flight[1]);
    assert!(
        crate::sniff::udp::inspect(&flight[0], true, true)
            .expect("the first datagram must be a QUIC Initial")
            .pending_initial
            .is_some(),
        "the first datagram must contain only part of the ClientHello"
    );
    flight
}

fn quic_hostname_selector(
    named: SocketAddr,
    resolver: &Arc<dyn Resolver>,
) -> Arc<ClientProxySelector> {
    use crate::address::NetLocationMask;
    use crate::client_proxy_selector::{ConnectAction, ConnectRule};
    use crate::rules::{Compiler, Expression};
    use crate::tcp::chain_builder::build_direct_chain_group;

    let resources = crate::resources::test_support::new_scope(Default::default());
    let direct = || build_direct_chain_group(resolver.clone(), &resources);
    let expression = Expression::from_config(serde_json::json!({
        "all": [{"protocol": "quic"}, {"domain": ["quic.test"]}]
    }))
    .unwrap();
    let named = NetLocation::from_ip_addr(named.ip(), named.port());
    let selector = ClientProxySelector::new(vec![
        ConnectRule::compiled(
            Compiler::default().compile(expression).unwrap(),
            false,
            ConnectAction::new_allow(Some(named), direct()),
        ),
        ConnectRule::new(
            vec![NetLocationMask::from("127.0.0.0/8").unwrap()],
            ConnectAction::new_allow(None, direct()),
        ),
    ]);
    Arc::new(selector.with_sniff(true))
}

async fn assert_partial_quic_falls_back_after_peek_timeout(
    input: &mpsc::Sender<PacketBuffer>,
    named: &tokio::net::UdpSocket,
    fallback: &tokio::net::UdpSocket,
    datagram: &[u8],
) {
    use blazecore_domain::datagram_setup::FIRST_DATAGRAM_PEEK;

    let source = "10.0.0.2:1235".parse().unwrap();
    let destination = fallback.local_addr().unwrap();
    let packet =
        crate::ip_stack::udp_packet::build_udp_packet(datagram, source, destination).unwrap();
    let slot = input.reserve().await.unwrap();
    let enqueued = Instant::now();
    slot.send(packet);

    let mut received = [0; 2048];
    let length = fallback.recv(&mut received).await.unwrap();
    assert!(
        enqueued.elapsed() >= FIRST_DATAGRAM_PEEK.timeout,
        "the original destination received a partial Initial before the peek deadline"
    );
    assert_eq!(&received[..length], datagram);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), named.recv(&mut received))
            .await
            .is_err(),
        "the named origin received a partial Initial"
    );
}

#[tokio::test]
async fn packet_udp_routes_split_quic_initials_by_hostname_and_preserves_order() {
    use crate::ip_stack::udp_packet::build_udp_packet;
    use tokio::net::UdpSocket;

    tokio::time::timeout(Duration::from_secs(5), async {
        let flight = hybrid_quinn_initials().await;
        let named = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fallback = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = fallback.local_addr().unwrap();
        let source = "10.0.0.2:1234".parse().unwrap();
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let selector = quic_hostname_selector(named.local_addr().unwrap(), &resolver);
        let (input, from_tun) = mpsc::channel(flight.len());
        let (to_tun, _output) = mpsc::channel(1);
        let (wake, _receiver) = crate::ip_stack::wake::Wake::new().unwrap();
        let (reader, writer) =
            super::super::channel::UdpHandler::new(from_tun, to_tun, wake).split();
        let manager = PacketUdpManager::new(
            reader,
            writer,
            selector,
            resolver,
            PacketResourceLimits::default(),
            TaskTracker::new(),
        );
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(manager.run());

        for datagram in &flight {
            input
                .send(build_udp_packet(datagram, source, destination).unwrap())
                .await
                .unwrap();
        }
        let mut received = [0; 2048];
        for datagram in &flight {
            let length = named.recv(&mut received).await.unwrap();
            assert_eq!(&received[..length], datagram.as_slice());
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(100), fallback.recv(&mut received))
                .await
                .is_err(),
            "the original IP destination received a QUIC Initial"
        );
        assert_partial_quic_falls_back_after_peek_timeout(&input, &named, &fallback, &flight[0])
            .await;
        drop(input);
        tasks.join_next().await.unwrap().unwrap().unwrap();
    })
    .await
    .expect("packet UDP routing did not complete for the split or partial ClientHello");
}

fn quic_reorder_selector(
    destination: SocketAddr,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
    datagrams: usize,
) -> ClientProxySelector {
    use crate::address::NetLocationMask;
    use crate::client_proxy_selector::{ConnectAction, ConnectRule};
    use crate::tcp::chain_builder::build_direct_chain_group;
    use blazecore_domain::anti_dpi::{
        DatagramStrategy, ProfileStrategies, QuicReorderBudget, Strategy,
    };

    let reorder = DatagramStrategy::QuicInitialReorder(
        QuicReorderBudget::new(100)
            .unwrap()
            .with_max_initial_datagrams(datagrams.try_into().unwrap())
            .unwrap(),
    );
    let direct = build_direct_chain_group(resolver, resources)
        .with_anti_dpi(Some(ProfileStrategies::single(Strategy::Datagram(reorder))));
    ClientProxySelector::new(vec![ConnectRule::new(
        vec![NetLocationMask::from(&destination.to_string()).unwrap()],
        ConnectAction::new_allow(None, direct),
    )])
}

async fn observe_quic_initial_reorder_through_packet_udp_manager(flight: &[Vec<u8>]) {
    use crate::ip_stack::udp_packet::{build_udp_packet, parse_udp_packet};
    use tokio::net::UdpSocket;

    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = origin.local_addr().unwrap();
    let source = "10.0.0.2:1234".parse().unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let resources = crate::resources::test_support::new_scope(Default::default());
    let selector = quic_reorder_selector(destination, resolver.clone(), &resources, flight.len());

    let (input, from_tun) = mpsc::channel(flight.len());
    let (to_tun, mut output) = mpsc::channel(1);
    let (wake, _receiver) = crate::ip_stack::wake::Wake::new().unwrap();
    let (reader, writer) = super::super::channel::UdpHandler::new(from_tun, to_tun, wake).split();
    let tracker = TaskTracker::new();
    let capacity = flight.iter().map(Vec::len).sum();
    let limits = PacketResourceLimits {
        max_udp_queued_bytes: Some(capacity),
        ..Default::default()
    };
    let manager = PacketUdpManager::new(
        reader,
        writer,
        Arc::new(selector),
        resolver,
        limits,
        tracker.clone(),
    );
    let queued_bytes = manager.queued_bytes.clone();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(manager.run());

    let (last, prefix) = flight.split_last().unwrap();
    enqueue_flight_prefix(&input, source, destination, prefix, &queued_bytes, capacity).await;
    tokio::time::advance(Duration::from_millis(20)).await;
    assert!(!tracker.is_empty());
    assert_eq!(queued_bytes.available_permits(), last.len());
    input
        .try_send(build_udp_packet(last, source, destination).unwrap())
        .unwrap();

    let peer = expect_reversed_flight(&origin, last, prefix).await;
    origin.send_to(b"packet UDP reply", peer).await.unwrap();
    let (reply, sender, recipient) = parse_udp_packet(output.recv().await.unwrap()).unwrap();
    assert_eq!(&*reply, b"packet UDP reply");
    assert_eq!((sender, recipient), (destination, source));
    assert_eq!(queued_bytes.available_permits(), capacity);
    drop(input);
    tasks.join_next().await.unwrap().unwrap().unwrap();
    tracker.close();
    tracker.wait().await;
}

async fn enqueue_flight_prefix(
    input: &mpsc::Sender<PacketBuffer>,
    source: SocketAddr,
    destination: SocketAddr,
    prefix: &[Vec<u8>],
    queued_bytes: &Budget,
    mut remaining: usize,
) {
    use crate::ip_stack::udp_packet::build_udp_packet;

    for datagram in prefix {
        input
            .try_send(build_udp_packet(datagram, source, destination).unwrap())
            .unwrap();
        remaining -= datagram.len();
        while queued_bytes.available_permits() != remaining {
            tokio::task::yield_now().await;
        }
    }
}

async fn expect_reversed_flight(
    origin: &tokio::net::UdpSocket,
    last: &[u8],
    prefix: &[Vec<u8>],
) -> SocketAddr {
    let mut buffer = [0; 2048];
    let (length, peer) = origin.recv_from(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..length], last);
    for expected in prefix.iter().rev() {
        let (length, same_peer) = origin.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..length], expected.as_slice());
        assert_eq!(peer, same_peer);
    }
    assert!(peer.ip().is_loopback());
    peer
}

async fn check_packet_udp_reorder<const DATAGRAMS: usize>(additional_alpn: u8) {
    // Keep virtual time frozen through native I/O, with a separate real-time bound.
    let (finished, pending) = std::sync::mpsc::channel::<()>();
    let mut watchdog =
        tokio::task::spawn_blocking(move || pending.recv_timeout(Duration::from_secs(8)));
    tokio::select! {
        biased;
        _ = &mut watchdog => panic!("packet UDP Initial reorder did not complete before timeout"),
        () = async {
            let flight = capture_hybrid_initials::<DATAGRAMS>(additional_alpn).await;
            observe_quic_initial_reorder_through_packet_udp_manager(&flight).await;
        } => {}
    }
    drop(finished);
    assert_eq!(
        watchdog.await.unwrap(),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
    );
}

#[tokio::test(start_paused = true)]
async fn packet_udp_accepts_a_second_initial_while_the_first_flush_is_pending() {
    check_packet_udp_reorder::<2>(0).await;
}

#[tokio::test(start_paused = true)]
async fn packet_udp_retains_four_initial_permits_until_the_flight_flushes() {
    check_packet_udp_reorder::<4>(9).await;
}

#[tokio::test]
async fn packet_udp_discards_new_partial_quic_when_session_destination_limit_is_full() {
    let [first, _] = tokio::time::timeout(Duration::from_secs(5), hybrid_quinn_initials())
        .await
        .expect("Quinn did not send the split ClientHello");
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let selector = quic_hostname_selector("127.0.0.1:4443".parse().unwrap(), &resolver);
    let datagrams = DatagramCapability::new(&selector, &resolver);
    let mut destinations = Destinations::default();
    let (write_tx, _write_rx) = mpsc::channel(1);
    destinations.active.insert(
        NetLocation::from_str("127.0.0.1:443", None).unwrap(),
        DestinationEntry::Forwarding(ForwardingDestination {
            write_tx,
            handle: tokio::spawn(std::future::pending()),
        }),
    );

    let bytes = Arc::new(Budget::new(Some(first.len())));
    let backlog = Arc::new(Semaphore::new(1));
    let packet = SessionPacket {
        packet: QueuedPacket::reserve(PacketBuffer::copy_from_slice(&first), &bytes, true).unwrap(),
        _slot: backlog.clone().try_acquire_owned().unwrap(),
    };
    assert!(
        destinations
            .route_packet(
                "10.0.0.2:1234".parse().unwrap(),
                NetLocation::from_str("127.0.0.1:8443", None).unwrap(),
                packet,
                &datagrams,
                Some(1),
            )
            .is_none(),
        "a new inspection was started with the active destination limit already full"
    );
    assert_eq!(destinations.active.len(), 1);
    assert!(destinations.pending.is_empty());
    assert!(destinations.waiting.is_empty());
    assert_eq!(bytes.available_permits(), first.len());
    assert_eq!(backlog.available_permits(), 1);
}

async fn open_rejected_destination(
    destinations: &mut Destinations,
    destination: &NetLocation,
    peer: SocketAddr,
    packet: SessionPacket,
    datagrams: &DatagramCapability<'_>,
    tasks: &DestinationTasks,
    limits: &DestinationLimits,
) {
    assert!(
        destinations
            .route_packet(
                peer,
                destination.clone(),
                packet,
                datagrams,
                limits.per_session
            )
            .is_none()
    );
    let (key, prepared, first, permit) = destinations.next_open(0, limits).unwrap();
    let (key, entry) =
        open_udp_destination(peer, key, prepared, first, datagrams, tasks, permit).await;
    assert_eq!(&key, destination);
    assert!(matches!(&entry, Some(OpenedDestination::Rejected(_))));
    destinations.finish_open(peer, key, entry);
}

#[tokio::test(start_paused = true)]
async fn rejected_packet_destination_retains_only_its_slot_until_refreshed_expiry() {
    use crate::address::NetLocationMask;
    use crate::client_proxy_selector::{ConnectAction, ConnectRule};
    use blazecore_domain::anti_dpi::{ProfileStrategies, UdpProtocolProfiles, UnmatchedProtocol};

    let denied_origin = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    denied_origin.set_nonblocking(true).unwrap();
    let denied_addr = denied_origin.local_addr().unwrap();
    let denied = NetLocation::from_ip_addr(denied_addr.ip(), denied_addr.port());
    let peer = "127.0.0.1:40000".parse().unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let resources = crate::resources::test_support::new_scope(Default::default());
    let protocols =
        UdpProtocolProfiles::new(Some(Default::default()), None, UnmatchedProtocol::Reject)
            .unwrap();
    let strict = crate::tcp::chain_builder::build_direct_chain_group(resolver.clone(), &resources)
        .with_anti_dpi(ProfileStrategies::udp_by_protocol(None, protocols));
    let selector = ClientProxySelector::new(vec![ConnectRule::new(
        vec![NetLocationMask::from(&denied_addr.to_string()).unwrap()],
        ConnectAction::new_allow(None, strict),
    )]);
    let datagrams = DatagramCapability::new(&selector, &resolver);
    let limits = DestinationLimits {
        total: Arc::new(Budget::new(Some(2))),
        per_session: Some(2),
    };
    let (responses, mut response_rx) = mpsc::channel(1);
    let tasks = DestinationTasks {
        responses,
        tracker: TaskTracker::new(),
    };
    let bytes = Arc::new(Budget::new(Some(64)));
    let backlog = Arc::new(Semaphore::new(1));
    let packet = || SessionPacket {
        packet: QueuedPacket::reserve(PacketBuffer::copy_from_slice(b"packet"), &bytes, true)
            .unwrap(),
        _slot: backlog.clone().try_acquire_owned().unwrap(),
    };
    let mut destinations = Destinations::default();
    open_rejected_destination(
        &mut destinations,
        &denied,
        peer,
        packet(),
        &datagrams,
        &tasks,
        &limits,
    )
    .await;
    let DestinationEntry::Rejected { expiry, .. } = &destinations.active[&denied] else {
        panic!("expected a rejected destination")
    };
    let expiry = *expiry;
    assert_eq!(limits.total.available_permits(), 1);
    assert!(tasks.tracker.is_empty());
    assert_eq!(bytes.available_permits(), 64);
    assert_eq!(backlog.available_permits(), 1);

    let step = Duration::from_secs(1);
    tokio::time::advance(CONNECTION_TIMEOUT - step).await;
    assert!(
        destinations
            .route_packet(
                peer,
                denied.clone(),
                packet(),
                &datagrams,
                limits.per_session
            )
            .is_none()
    );
    assert!(destinations.next_open(0, &limits).is_none());
    assert!(
        matches!(&destinations.active[&denied], DestinationEntry::Rejected { expiry: key, .. } if *key == expiry)
    );
    assert_eq!(destinations.active.len(), 1);
    assert_eq!(limits.total.available_permits(), 1);
    assert_eq!(bytes.available_permits(), 64);
    assert_eq!(backlog.available_permits(), 1);
    assert!(tasks.tracker.is_empty());
    tokio::time::advance(2 * step).await;
    assert!(futures::poll!(std::pin::pin!(destinations.expire_rejected())).is_pending());

    let sibling_addr = "127.0.0.1:53".parse::<SocketAddr>().unwrap();
    let sibling = NetLocation::from_ip_addr(sibling_addr.ip(), sibling_addr.port());
    let healthy = Arc::new(FlushState::default());
    healthy.mode.store(1, Ordering::Release);
    let (write_tx, write_rx) = mpsc::channel(1);
    let handle = tasks.tracker.spawn(destination_task(
        peer,
        sibling_addr,
        Box::new(StalledFlush(healthy.clone())),
        write_rx,
        tasks.responses.clone(),
        limits.total.acquire(1).unwrap(),
    ));
    destinations.active.insert(
        sibling.clone(),
        DestinationEntry::Forwarding(ForwardingDestination { write_tx, handle }),
    );
    assert_eq!(limits.total.available_permits(), 0);

    tokio::time::advance(CONNECTION_TIMEOUT - 3 * step).await;
    assert!(futures::poll!(std::pin::pin!(destinations.expire_rejected())).is_pending());
    tokio::time::advance(step).await;
    assert_eq!(
        futures::poll!(std::pin::pin!(destinations.expire_rejected())),
        Poll::Ready(Some(denied.clone()))
    );
    assert!(!destinations.active.contains_key(&denied));
    assert_eq!(limits.total.available_permits(), 1);
    assert_eq!(tasks.tracker.len(), 1);
    assert!(
        destinations
            .route_packet(peer, sibling, packet(), &datagrams, limits.per_session)
            .is_none()
    );
    tokio::time::timeout(step, healthy.entered.notified())
        .await
        .unwrap();
    assert_eq!(bytes.available_permits(), 64);
    assert!(matches!(
        response_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(
        denied_origin.recv_from(&mut [0; 32]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );

    open_rejected_destination(
        &mut destinations,
        &denied,
        peer,
        packet(),
        &datagrams,
        &tasks,
        &limits,
    )
    .await;
    assert_eq!(limits.total.available_permits(), 0);
    assert_eq!(tasks.tracker.len(), 1);
    drop(destinations);
    tasks.tracker.close();
    tokio::time::timeout(step, tasks.tracker.wait())
        .await
        .unwrap();
    assert_eq!(limits.total.available_permits(), 2);
}

#[tokio::test(start_paused = true)]
async fn backpressured_reply_releases_destination_on_every_exit_path() {
    for completion in ["success", "closed", "timeout", "cancel"] {
        let peer = "10.0.0.2:1234".parse().unwrap();
        let source = "1.1.1.1:443".parse().unwrap();
        let (_write_tx, write_rx) = mpsc::channel(1);
        let (response_tx, mut response_rx) = mpsc::channel(1);
        response_tx
            .send(untracked_response((
                PacketBuffer::copy_from_slice(b"occupied"),
                source,
                peer,
            )))
            .await
            .unwrap();
        let slots = Arc::new(Budget::new(Some(1)));
        let mut task = Box::pin(destination_task(
            peer,
            source,
            buffered_xudp_replies(1).await,
            write_rx,
            response_tx,
            slots.acquire(1).unwrap(),
        ));
        assert!(futures::poll!(task.as_mut()).is_pending());
        assert_eq!(slots.available_permits(), 0);
        assert_eq!(response_rx.len(), 1);
        match completion {
            "success" => {
                response_rx.recv().await.unwrap();
                task.await;
                let (payload, _, _) = response_rx.recv().await.unwrap().message;
                assert_eq!(&*payload, &0u16.to_be_bytes());
            }
            "closed" => {
                drop(response_rx);
                task.await;
            }
            "timeout" => {
                tokio::time::advance(WRITE_TIMEOUT).await;
                task.await;
                assert_eq!(response_rx.len(), 1);
            }
            "cancel" => drop(task),
            _ => unreachable!(),
        }
        assert_eq!(slots.available_permits(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn buffered_reply_bursts_share_capacity_without_losing_other_flows() {
    const COUNT: u16 = 128;
    const FLOWS: usize = 4;
    let (responses, mut received) = mpsc::channel(1);
    let slots = Arc::new(Budget::new(Some(FLOWS)));
    let mut tasks = tokio::task::JoinSet::new();
    let mut writers = Vec::new();
    for flow in 0..FLOWS {
        let (tx, rx) = mpsc::channel(1);
        writers.push(tx);
        tasks.spawn(destination_task(
            SocketAddr::from(([10, 0, 0, 2], 1000 + flow as u16)),
            "1.1.1.1:443".parse().unwrap(),
            buffered_xudp_replies(COUNT).await,
            rx,
            responses.clone(),
            slots.acquire(1).unwrap(),
        ));
    }
    drop(responses);
    let mut next = [0u16; FLOWS];
    tokio::time::timeout(Duration::from_secs(1), async {
        while let Some(response) = received.recv().await {
            let (payload, _, peer) = response.message;
            let sequence = &mut next[usize::from(peer.port() - 1000)];
            assert_eq!(&*payload, &sequence.to_be_bytes());
            *sequence += 1;
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(next, [COUNT; FLOWS]);
    assert_eq!(slots.available_permits(), FLOWS);
}

#[tokio::test(start_paused = true)]
async fn closed_tun_output_stops_the_udp_manager() {
    let (_input, from_tun) = mpsc::channel(1);
    let (to_tun, output) = mpsc::channel(1);
    let (wake, _receiver) = crate::ip_stack::wake::Wake::new().unwrap();
    let (reader, writer) = super::super::channel::UdpHandler::new(from_tun, to_tun, wake).split();
    let manager = PacketUdpManager::new(
        reader,
        writer,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        PacketResourceLimits::default(),
        TaskTracker::new(),
    );
    manager
        .destination_tasks
        .responses
        .send(untracked_response((
            PacketBuffer::copy_from_slice(b"reply"),
            "1.1.1.1:443".parse().unwrap(),
            "10.0.0.2:1234".parse().unwrap(),
        )))
        .await
        .unwrap();
    drop(output);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), manager.run())
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test(start_paused = true)]
async fn queued_fake_dns_writes_continue_polling_delayed_replies() {
    use hickory_resolver::proto::{
        op::{Message, Query},
        rr::{Name, RecordType},
    };
    #[derive(Debug)]
    struct DelayedDns;
    impl Resolver for DelayedDns {
        fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
            unreachable!()
        }
        fn exchange(&self, bytes: Vec<u8>) -> crate::resolver::DnsExchangeFuture {
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok(Message::from_vec(&bytes)
                    .unwrap()
                    .into_response()
                    .to_vec()
                    .unwrap())
            })
        }
    }
    let context =
        Arc::new(crate::dns::DnsContext::new(Default::default(), Arc::new(DelayedDns)).unwrap());
    let budget = Arc::new(Budget::new(Some(4096)));
    let slots = Arc::new(Budget::new(Some(1)));
    let (tx, rx) = mpsc::channel(8);
    let (responses, mut received) = mpsc::channel(8);
    for id in 0..8 {
        let mut query = Message::query();
        query.metadata.id = id;
        query.add_query(Query::query(
            Name::from_ascii("queued.example.").unwrap(),
            if id % 2 == 0 {
                RecordType::TXT
            } else {
                RecordType::A
            },
        ));
        assert!(
            tx.try_send(
                QueuedPacket::reserve(
                    PacketBuffer::copy_from_slice(&query.to_vec().unwrap()),
                    &budget,
                    true,
                )
                .unwrap(),
            )
            .is_ok()
        );
    }
    let task = tokio::spawn(destination_task(
        "10.0.0.2:1234".parse().unwrap(),
        "198.18.0.1:53".parse().unwrap(),
        context.udp_stream(),
        rx,
        responses,
        slots.acquire(1).unwrap(),
    ));
    tokio::time::timeout(Duration::from_secs(1), async {
        for id in 0..8 {
            let (bytes, source, peer) = received.recv().await.unwrap().message;
            assert_eq!(source, "198.18.0.1:53".parse().unwrap());
            assert_eq!(peer, "10.0.0.2:1234".parse().unwrap());
            assert_eq!(Message::from_vec(&bytes).unwrap().metadata.id, id);
        }
    })
    .await
    .unwrap();
    drop(tx);
    task.await.unwrap();
    assert_eq!(budget.available_permits(), 4096);
    assert_eq!(slots.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn packet_udp_flushes_a_deferred_original_while_the_reply_queue_is_full() {
    let peer = "10.0.0.2:1234".parse().unwrap();
    let source = "127.0.0.1:443".parse().unwrap();
    let bytes = Arc::new(Budget::new(Some(6)));
    let destinations = Arc::new(Budget::new(Some(1)));
    let state = Arc::new(FlushState {
        accept_next_before_flush: true,
        ..Default::default()
    });
    let (write_tx, write_rx) = mpsc::channel(1);
    let (response_tx, mut response_rx) = mpsc::channel(1);
    let first =
        QueuedPacket::reserve(PacketBuffer::copy_from_slice(b"packet"), &bytes, true).unwrap();
    assert!(write_tx.try_send(first).is_ok());
    response_tx
        .try_send(untracked_response((
            PacketBuffer::copy_from_slice(b"occupied"),
            source,
            peer,
        )))
        .unwrap();
    let mut task = Box::pin(destination_task(
        peer,
        source,
        Box::new(StalledFlush(state.clone())),
        write_rx,
        response_tx,
        destinations.acquire(1).unwrap(),
    ));

    assert!(futures::poll!(task.as_mut()).is_pending());
    assert_eq!(
        bytes.available_permits(),
        0,
        "the deferred original is charged"
    );
    state.early_reply.store(true, Ordering::Release);
    assert!(futures::poll!(task.as_mut()).is_pending());
    assert!(!state.early_reply.load(Ordering::Acquire));
    assert_eq!(response_rx.len(), 1);
    assert_eq!(
        bytes.available_permits(),
        6,
        "the original must flush before space is freed for the reply"
    );

    let (occupied, _, _) = response_rx.try_recv().unwrap().message;
    assert_eq!(&*occupied, b"occupied");
    assert!(futures::poll!(task.as_mut()).is_pending());
    let (reply, sender, recipient) = response_rx.try_recv().unwrap().message;
    assert_eq!(&*reply, b"early reply");
    assert_eq!((sender, recipient), (source, peer));
    assert!(matches!(
        response_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    drop(write_tx);
    task.await;
    assert_eq!(destinations.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn packet_permit_survives_pending_flush_and_all_termination_paths() {
    for completion in ["success", "error", "timeout", "cancel"] {
        let budget = Arc::new(Budget::new(Some(6)));
        let slots = Arc::new(Budget::new(Some(1)));
        let state = Arc::new(FlushState::default());
        let (write_tx, write_rx) = mpsc::channel(1);
        let (response_tx, _response_rx) = mpsc::channel(1);
        let packet =
            QueuedPacket::reserve(PacketBuffer::copy_from_slice(b"packet"), &budget, true).unwrap();
        assert!(write_tx.try_send(packet).is_ok());
        let task = tokio::spawn(destination_task(
            "127.0.0.1:1234".parse().unwrap(),
            "127.0.0.1:4321".parse().unwrap(),
            Box::new(StalledFlush(state.clone())),
            write_rx,
            response_tx,
            slots.acquire(1).unwrap(),
        ));
        state.entered.notified().await;
        assert_eq!(budget.available_permits(), 0);
        assert_eq!(slots.available_permits(), 0);
        match completion {
            "success" | "error" => {
                state.mode.store(
                    if completion == "success" { 1 } else { 2 },
                    Ordering::Release,
                );
                state.waker.wake();
            }
            "timeout" => tokio::time::advance(WRITE_TIMEOUT + Duration::from_secs(1)).await,
            "cancel" => task.abort(),
            _ => unreachable!(),
        }
        drop(write_tx);
        let result = task.await;
        assert!(result.is_ok() || completion == "cancel" && result.unwrap_err().is_cancelled());
        assert_eq!(budget.available_permits(), 6);
        assert_eq!(slots.available_permits(), 1);
    }
}

#[test]
fn rejected_queue_packets_release_their_payload_permits() {
    let budget = Arc::new(Budget::new(Some(64)));
    let packet =
        || QueuedPacket::reserve(PacketBuffer::copy_from_slice(b"packet"), &budget, true).unwrap();
    let (tx, mut rx) = mpsc::channel(1);
    assert!(tx.try_send(packet()).is_ok());
    assert!(tx.try_send(packet()).is_err());
    assert_eq!(budget.available_permits(), 58);
    rx.close();
    assert!(tx.try_send(packet()).is_err());
    assert_eq!(budget.available_permits(), 58);
    drop(rx);
    assert_eq!(budget.available_permits(), 64);
}

#[tokio::test]
async fn default_session_admission_does_not_evict_at_the_old_limit() {
    let (_, from_tun) = mpsc::channel(1);
    let (to_tun, _) = mpsc::channel(1);
    let (wake, _receiver) = crate::ip_stack::wake::Wake::new().unwrap();
    let (reader, writer) = super::super::channel::UdpHandler::new(from_tun, to_tun, wake).split();
    let mut manager = PacketUdpManager::new(
        reader,
        writer,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        PacketResourceLimits::default(),
        TaskTracker::new(),
    );
    for port in 10000..10300 {
        manager.create_session(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    assert_eq!(manager.sessions.len(), 300);
    assert!(
        manager
            .sessions
            .contains(&SocketAddr::from(([127, 0, 0, 1], 10000)))
    );
}

#[test]
fn session_limit_does_not_preallocate_entries() {
    let limits = PacketResourceLimits {
        max_udp_sessions: Some(usize::MAX),
        ..Default::default()
    };
    limits.validate().unwrap();
    let (_, from_tun) = mpsc::channel(1);
    let (to_tun, _) = mpsc::channel(1);
    let (wake, _receiver) = crate::ip_stack::wake::Wake::new().unwrap();
    let (reader, writer) = super::super::channel::UdpHandler::new(from_tun, to_tun, wake).split();
    let manager = PacketUdpManager::new(
        reader,
        writer,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        limits,
        TaskTracker::new(),
    );
    assert!(manager.sessions.is_empty());
    assert_eq!(manager.sessions.cap().get(), usize::MAX);
}

#[tokio::test]
async fn burst_packets_share_a_byte_budget_across_both_queue_stages() {
    const BURST: usize = 128;
    let budget = Arc::new(Budget::new(Some(BURST * 10)));
    let (session_tx, mut session_rx) = mpsc::channel(CHANNEL_SIZE);
    let (destination_tx, destination_rx) = mpsc::channel(CHANNEL_SIZE);
    for _ in 0..BURST {
        let packet =
            QueuedPacket::reserve(PacketBuffer::copy_from_slice(&[0; 10]), &budget, true).unwrap();
        assert!(session_tx.try_send(packet).is_ok());
    }
    assert_eq!(budget.available_permits(), 0);
    assert!(QueuedPacket::reserve(PacketBuffer::copy_from_slice(&[0]), &budget, true).is_none());
    for _ in 0..BURST {
        assert!(
            destination_tx
                .try_send(session_rx.recv().await.unwrap())
                .is_ok()
        );
    }
    assert_eq!(budget.available_permits(), 0);
    drop(destination_rx);
    assert_eq!(budget.available_permits(), BURST * 10);
    assert!(
        QueuedPacket::reserve(
            PacketBuffer::copy_from_slice(&[0; BURST * 10 + 1]),
            &budget,
            true
        )
        .is_none()
    );
    let empty = QueuedPacket::reserve(PacketBuffer::copy_from_slice(&[]), &budget, true).unwrap();
    assert_eq!(budget.available_permits(), BURST * 10 - 1);
    drop(empty);
    assert_eq!(budget.available_permits(), BURST * 10);
}

#[tokio::test]
async fn empty_udp_reply_does_not_close_destination() {
    let remote = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let source = SocketAddr::from(([127, 0, 0, 1], remote.local_addr().unwrap().port()));
    socket.connect(source).await.unwrap();
    let budget = Arc::new(Budget::new(Some(64)));
    let (write_tx, write_rx) = mpsc::channel(CHANNEL_SIZE);
    let (response_tx, mut response_rx) = mpsc::channel(RESPONSE_CHANNEL_SIZE);
    let permit = Arc::new(Budget::new(Some(1))).acquire(1).unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(destination_task(
        "127.0.0.1:1234".parse().unwrap(),
        source,
        Box::new(socket),
        write_rx,
        response_tx,
        permit,
    ));
    for payload in [b"".as_slice(), b"still open".as_slice()] {
        assert!(
            write_tx
                .try_send(
                    QueuedPacket::reserve(PacketBuffer::copy_from_slice(payload), &budget, true)
                        .unwrap()
                )
                .is_ok()
        );
        let mut bytes = [0; 64];
        let (length, peer) =
            tokio::time::timeout(Duration::from_secs(1), remote.recv_from(&mut bytes))
                .await
                .unwrap()
                .unwrap();
        remote.send_to(&bytes[..length], peer).await.unwrap();
        let (response, _, _) = tokio::time::timeout(Duration::from_secs(1), response_rx.recv())
            .await
            .unwrap()
            .unwrap()
            .message;
        assert_eq!(&*response, payload);
    }
}

#[derive(Debug)]
struct GatedResolver(mpsc::UnboundedSender<Resolution>);

type Resolution = tokio::sync::oneshot::Sender<Vec<SocketAddr>>;

impl Resolver for GatedResolver {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        let (reply, resolved) = tokio::sync::oneshot::channel();
        self.0.send(reply).unwrap();
        Box::pin(async move {
            resolved
                .await
                .map_err(|_| io::Error::other("test resolver response dropped"))
        })
    }
}

fn gated_routes() -> (
    Arc<ClientProxySelector>,
    Arc<dyn Resolver>,
    mpsc::UnboundedReceiver<Resolution>,
) {
    use crate::address::NetLocationMask;
    use crate::client_proxy_selector::{ConnectAction, ConnectRule};
    use crate::tcp::chain_builder::build_direct_chain_group;

    let (requests, resolutions) = mpsc::unbounded_channel();
    let resolver: Arc<dyn Resolver> = Arc::new(GatedResolver(requests));
    let resources = crate::resources::test_support::new_scope(Default::default());
    let direct = || build_direct_chain_group(resolver.clone(), &resources);
    let selector = Arc::new(ClientProxySelector::new(vec![
        ConnectRule::new(
            vec![NetLocationMask::from("192.0.2.0/24").unwrap()],
            ConnectAction::new_allow(
                Some(NetLocation::from_str("gated.invalid:53", None).unwrap()),
                direct(),
            ),
        ),
        ConnectRule::new(
            vec![NetLocationMask::from("127.0.0.0/8").unwrap()],
            ConnectAction::new_allow(None, direct()),
        ),
    ]));
    (selector, resolver, resolutions)
}

async fn assert_udp_payload(socket: &tokio::net::UdpSocket, value: u8) {
    let mut payload = [0; 1];
    assert_eq!(socket.recv(&mut payload).await.unwrap(), 1);
    assert_eq!(payload, [value]);
}

fn gated_manager(
    limits: PacketResourceLimits,
) -> (
    PacketUdpManager,
    mpsc::UnboundedReceiver<Resolution>,
    mpsc::Receiver<PacketBuffer>,
) {
    let (selector, resolver, resolutions) = gated_routes();
    let (_input, from_tun) = mpsc::channel(1);
    let (to_tun, output) = mpsc::channel(1);
    let (wake, _receiver) = crate::ip_stack::wake::Wake::new().unwrap();
    let (reader, writer) = super::super::channel::UdpHandler::new(from_tun, to_tun, wake).split();
    (
        PacketUdpManager::new(
            reader,
            writer,
            selector,
            resolver,
            limits,
            TaskTracker::new(),
        ),
        resolutions,
        output,
    )
}

#[tokio::test]
async fn pending_destination_setup_retains_a_burst_without_stalling_other_flows() {
    use tokio::net::UdpSocket;

    const BURST: u8 = 32;
    tokio::time::timeout(Duration::from_secs(5), async {
        let (selector, resolver, mut resolutions) = gated_routes();
        let established = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolved = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fresh = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let delayed = "192.0.2.1:53".parse().unwrap();
        let abandoned = "192.0.2.2:53".parse().unwrap();
        let limits = DestinationLimits {
            total: Arc::new(Budget::new(Some(4))),
            per_session: Some(4),
        };
        let bytes = Arc::new(Budget::new(Some(64)));
        let (tx, rx) = mpsc::channel(CHANNEL_SIZE);
        let (responses, mut received) = mpsc::channel(1);
        let mut session = Session {
            tx,
            backlog: Arc::new(Semaphore::new(CHANNEL_SIZE)),
            handle: tokio::spawn(session_task(
                "10.0.0.2:1234".parse().unwrap(),
                rx,
                DestinationTasks {
                    responses,
                    tracker: TaskTracker::new(),
                },
                selector,
                resolver,
                limits.clone(),
            )),
            last_active: Instant::now(),
        };
        let send = |destination, value| {
            let packet =
                QueuedPacket::reserve(PacketBuffer::copy_from_slice(&[value]), &bytes, true)
                    .unwrap();
            assert!(session.try_send(destination, packet).is_ok());
        };
        let established_addr = established.local_addr().unwrap();
        send(established_addr, 1);
        assert_udp_payload(&established, 1).await;

        send(delayed, 2);
        let release = resolutions.recv().await.unwrap();
        // Retain a bounded FIFO for this destination while serving other flows.
        for value in 3..2 + BURST {
            send(delayed, value);
        }
        send(established_addr, 8);
        send(fresh.local_addr().unwrap(), 9);
        assert_udp_payload(&established, 8).await;
        assert_udp_payload(&fresh, 9).await;
        assert_eq!(
            session.backlog.available_permits(),
            CHANNEL_SIZE - usize::from(BURST)
        );
        assert_eq!(bytes.available_permits(), 64 - usize::from(BURST));
        assert!(resolutions.try_recv().is_err());

        release.send(vec![resolved.local_addr().unwrap()]).unwrap();
        for value in 2..2 + BURST {
            assert_udp_payload(&resolved, value).await;
        }

        send(abandoned, 10);
        let mut cancelled = resolutions.recv().await.unwrap();
        assert_eq!(limits.total.available_permits(), 0);
        session.handle.abort();
        assert!((&mut session.handle).await.unwrap_err().is_cancelled());
        cancelled.closed().await;
        assert!(received.recv().await.is_none());
        assert_eq!(session.backlog.available_permits(), CHANNEL_SIZE);
        assert_eq!(limits.total.available_permits(), 4);
        assert_eq!(bytes.available_permits(), 64);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn slow_packet_udp_sources_do_not_block_a_seventeenth_source() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut manager, mut resolutions, mut output) = gated_manager(PacketResourceLimits {
            max_udp_destinations: Some(17),
            max_udp_queued_bytes: Some(65535),
            ..Default::default()
        });
        let total = manager.destination_counter();
        let bytes = manager.queued_bytes.clone();
        let delayed = "192.0.2.1:53".parse().unwrap();
        let mut blocked = Vec::new();
        for port in 10000..10016 {
            let source = SocketAddr::from(([10, 0, 0, 2], port));
            manager.handle_packet(source, delayed, PacketBuffer::copy_from_slice(&[1]));
            blocked.push(resolutions.recv().await.unwrap());
        }
        assert_eq!(total.available_permits(), 1);
        assert_eq!(bytes.available_permits(), 65535 - 16);
        let fresh = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        manager.handle_packet(
            "10.0.0.2:10016".parse().unwrap(),
            fresh.local_addr().unwrap(),
            PacketBuffer::copy_from_slice(&[2]),
        );
        assert_udp_payload(&fresh, 2).await;

        drop(manager);
        for mut cancelled in blocked {
            cancelled.closed().await;
        }
        assert!(output.recv().await.is_none());
        assert_eq!(total.available_permits(), 17);
        assert_eq!(bytes.available_permits(), 65535);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn waiting_destination_does_not_consume_the_last_global_slot() {
    use tokio::net::UdpSocket;

    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut manager, mut resolutions, _output) = gated_manager(PacketResourceLimits {
            max_udp_destinations: Some(17),
            ..Default::default()
        });
        let source = "10.0.0.2:10000".parse().unwrap();
        let mut send = |destination, value| {
            manager.handle_packet(source, destination, PacketBuffer::copy_from_slice(&[value]));
        };
        for suffix in 1..=16 {
            send(SocketAddr::from(([192, 0, 2, suffix], 53)), suffix);
        }
        let mut blocked = Vec::new();
        for _ in 0..16 {
            blocked.push(resolutions.recv().await.unwrap());
        }
        let waiting = "192.0.2.100:53".parse().unwrap();
        send(waiting, 2);
        send(waiting, 3);
        wait_for_source_queue_to_drain(&manager, &source).await;
        assert_eq!(manager.destination_counter().available_permits(), 1);
        assert!(resolutions.try_recv().is_err());

        let fast = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        manager.handle_packet(
            "10.0.0.2:10001".parse().unwrap(),
            fast.local_addr().unwrap(),
            PacketBuffer::copy_from_slice(&[4]),
        );
        assert_udp_payload(&fast, 4).await;
        assert_eq!(manager.destination_counter().available_permits(), 0);

        // A failed setup frees a slot too. The next destination receives both packets.
        drop(blocked.pop().unwrap());
        let ready = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let release = resolutions.recv().await.unwrap();
        release.send(vec![ready.local_addr().unwrap()]).unwrap();
        assert_udp_payload(&ready, 2).await;
        assert_udp_payload(&ready, 3).await;
    })
    .await
    .unwrap();
}

async fn wait_for_source_queue_to_drain(manager: &PacketUdpManager, source: &SocketAddr) {
    while manager.sessions.peek(source).unwrap().tx.capacity() < CHANNEL_SIZE {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn waiting_destination_can_open_after_failed_setup_releases_a_slot() {
    use tokio::net::UdpSocket;

    for limits in [
        PacketResourceLimits {
            max_udp_destinations_per_session: Some(1),
            ..Default::default()
        },
        PacketResourceLimits {
            max_udp_destinations: Some(1),
            ..Default::default()
        },
    ] {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (mut manager, mut resolutions, _output) = gated_manager(limits);
            let source = "10.0.0.2:10000".parse().unwrap();
            let delayed = "192.0.2.1:53".parse().unwrap();
            manager.handle_packet(source, delayed, PacketBuffer::copy_from_slice(&[1]));
            let blocked = resolutions.recv().await.unwrap();
            let ready = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            manager.handle_packet(
                source,
                ready.local_addr().unwrap(),
                PacketBuffer::copy_from_slice(&[2]),
            );
            wait_for_source_queue_to_drain(&manager, &source).await;
            let backlog = &manager.sessions.peek(&source).unwrap().backlog;
            assert_eq!(backlog.available_permits(), CHANNEL_SIZE - 2);
            drop(blocked);
            assert_udp_payload(&ready, 2).await;
            assert_eq!(backlog.available_permits(), CHANNEL_SIZE);
        })
        .await
        .unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn reply_only_sessions_expire_only_after_inactivity() {
    let (_input, from_tun) = mpsc::channel(1);
    let (to_tun, mut output) = mpsc::channel(1);
    let (wake, _receiver) = crate::ip_stack::wake::Wake::new().unwrap();
    let (reader, writer) = super::super::channel::UdpHandler::new(from_tun, to_tun, wake).split();
    let mut manager = PacketUdpManager::new(
        reader,
        writer,
        Arc::new(ClientProxySelector::new(Vec::new())),
        Arc::new(crate::resolver::NativeResolver::new()),
        PacketResourceLimits::default(),
        TaskTracker::new(),
    );
    let (tx, _rx) = mpsc::channel(1);
    let (alive, mut closed) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _alive = alive;
        std::future::pending::<()>().await;
    });
    let local = "10.0.0.2:1234".parse().unwrap();
    manager.sessions.push(
        local,
        Session {
            tx,
            backlog: Arc::new(Semaphore::new(1)),
            handle,
            last_active: Instant::now(),
        },
    );
    let responses = manager.destination_tasks.responses.clone();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(manager.run());
    for _ in 0..12 {
        tokio::time::advance(Duration::from_secs(30)).await;
        responses
            .send(untracked_response((
                PacketBuffer::copy_from_slice(b""),
                "1.1.1.1:443".parse().unwrap(),
                local,
            )))
            .await
            .unwrap();
        output.recv().await.unwrap();
        assert!(matches!(
            closed.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ));
    }
    tokio::time::advance(SESSION_TIMEOUT + Duration::from_secs(31)).await;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), closed)
            .await
            .unwrap()
            .is_err()
    );
    tasks.shutdown().await;
}

#[tokio::test]
async fn lru_eviction_aborts_stalled_session() {
    let marker = Arc::new(());
    let weak = Arc::downgrade(&marker);
    let make_session = |marker| {
        let (tx, _rx) = mpsc::channel(1);
        Session {
            tx,
            backlog: Arc::new(Semaphore::new(1)),
            handle: tokio::spawn(async move {
                let _marker = marker;
                std::future::pending::<()>().await;
            }),
            last_active: Instant::now(),
        }
    };
    let mut sessions = LruCache::new(NonZeroUsize::new(1).unwrap());
    sessions.push(1, make_session(marker));
    tokio::task::yield_now().await;
    sessions.push(2, make_session(Arc::new(())));
    tokio::task::yield_now().await;
    assert_eq!(weak.strong_count(), 0);
}
