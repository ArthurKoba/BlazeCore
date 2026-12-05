use super::*;
use crate::{
    address::{NetLocation, ResolvedLocation},
    resolver::{ResolveFuture, Resolver},
    socket_util::EgressSockets,
    tcp::{
        chain_builder::ClientTransportFactory, socket_connector::SocketConnector,
        socket_connector_impl::SocketConnectorImpl,
    },
};
use std::{future::poll_fn, net::SocketAddr, pin::Pin, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadBuf},
    net::{TcpListener, UdpSocket},
    time::{Duration, timeout},
};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{
        ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToAlias, GetBestInterfaceEx,
    },
    Networking::WinSock::getsockopt,
};

fn interface_for(address: SocketAddr) -> (String, u32) {
    let address = socket2::SockAddr::from(address);
    let mut index = 0;
    check(unsafe { GetBestInterfaceEx(address.as_ptr().cast(), &mut index) }).unwrap();
    let mut luid = NET_LUID_LH::default();
    check(unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) }).unwrap();
    let mut alias = [0; IF_MAX_STRING_SIZE as usize + 1];
    check(unsafe { ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) }).unwrap();
    let len = alias.iter().position(|&unit| unit == 0).unwrap();
    (String::from_utf16(&alias[..len]).unwrap(), index)
}

fn selected_index(socket: &impl AsRawSocket, ipv6: bool) -> u32 {
    let (level, option) = if ipv6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF)
    } else {
        (IPPROTO_IP, IP_UNICAST_IF)
    };
    let mut index = 0_u32;
    let mut length = size_of::<u32>() as i32;
    let result = unsafe {
        getsockopt(
            socket.as_raw_socket() as usize,
            level,
            option,
            (&raw mut index).cast(),
            &mut length,
        )
    };
    assert_eq!(result, 0, "{}", io::Error::last_os_error());
    assert_eq!(length, size_of::<u32>() as i32);
    // Winsock returns the index in host byte order for both families.
    index
}

#[test]
fn invalid_interface_alias_does_not_leave_a_socket_unbound() {
    for alias in ["", "invalid\0suffix", &"x".repeat(257)] {
        assert_eq!(
            interface_index(alias).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert!(interface_index("blazecore-missing-interface-9c43661c").is_err());
}

#[tokio::test]
async fn binds_tcp_and_udp_to_the_named_interface() {
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        let bind: SocketAddr = bind.parse().unwrap();
        let (alias, index) = interface_for(bind);
        let listener = TcpListener::bind(bind).await.unwrap();
        let socket =
            crate::socket_util::new_tcp_socket(Some(alias.clone()), bind.is_ipv6()).unwrap();
        assert_eq!(selected_index(&socket, bind.is_ipv6()), index);
        let _stream = timeout(
            Duration::from_secs(2),
            socket.connect(listener.local_addr().unwrap()),
        )
        .await
        .unwrap()
        .unwrap();

        let peer = UdpSocket::bind(bind).await.unwrap();
        let socket = crate::socket_util::new_udp_socket(bind.is_ipv6(), Some(alias)).unwrap();
        assert_eq!(selected_index(&socket, bind.is_ipv6()), index);
        assert_eq!(selected_index(&socket, false), index);
        socket
            .send_to(b"test", peer.local_addr().unwrap())
            .await
            .unwrap();
        let mut received = [0; 4];
        let (size, _) = timeout(Duration::from_secs(2), peer.recv_from(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&received[..size], b"test");
    }
}

#[tokio::test]
async fn managed_egress_applies_its_own_windows_socket_selection() {
    let local: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let (_, index) = interface_for(local);
    let loopback = NonZeroU32::new(index).unwrap();
    let policy = Arc::new(
        WindowsSocketPolicy::new(
            [Some(loopback), None],
            [Some(loopback), None],
            Vec::new(),
            vec!["192.0.2.53:53".parse().unwrap()],
        )
        .unwrap(),
    );
    let managed = EgressSockets::ManagedWindows(policy.clone());
    let tcp = managed.tcp_for(None, local).unwrap();
    let udp = managed.udp_for(local, None).unwrap();
    assert_eq!(selected_index(&tcp, false), index);
    assert_eq!(selected_index(&udp, false), index);
    policy.set_tunnel(loopback);
    assert_eq!(
        managed.tcp_for(None, local).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert!(EgressSockets::Standalone.tcp_for(None, local).is_ok());
    policy.retire();
    assert_eq!(
        managed.udp_for(local, None).unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
}

#[derive(Debug)]
struct LoopbackCandidates(Vec<SocketAddr>);

impl Resolver for LoopbackCandidates {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        assert_eq!(location.address().hostname(), Some("final-peer.test"));
        let candidates = self.0.clone();
        Box::pin(async move { Ok(candidates) })
    }
}

fn managed_loopback_with_protected_network(network: &str) -> EgressSockets {
    let (_, index) = interface_for("127.0.0.1:0".parse().unwrap());
    let loopback = NonZeroU32::new(index).unwrap();
    EgressSockets::ManagedWindows(Arc::new(
        WindowsSocketPolicy::new(
            [Some(loopback), None],
            [Some(loopback), None],
            vec![network.parse().unwrap()],
            vec!["192.0.2.53:53".parse().unwrap()],
        )
        .unwrap(),
    ))
}

fn direct_connector(egress: &EgressSockets) -> SocketConnectorImpl {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let clock = Arc::default();
    let factory = ClientTransportFactory::new(
        &resources,
        crate::thread_util::WorkerCount::STANDALONE,
        &clock,
        egress,
    );
    SocketConnectorImpl::from_config_with_limits(
        &crate::config::ResolvedClientConfig::default(),
        None,
        resources.limits(),
        &factory,
    )
    .unwrap()
}

fn assert_managed_target_denied<T>(result: io::Result<T>) {
    let Err(error) = result else {
        panic!("the protected loopback peer was unexpectedly accepted");
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(
        error.to_string(),
        "managed TUN subnet cannot be an outbound target"
    );
}

#[tokio::test]
async fn managed_egress_denies_late_resolved_tcp_udp_and_first_lazy_write() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer = origin.local_addr().unwrap();
    let protected = managed_loopback_with_protected_network("127.0.0.1/32");
    let bad_interface = Some("blazecore-missing-interface-9c43661c".to_owned());
    let mapped = SocketAddr::new(
        std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(),
        peer.port(),
    );
    for candidate in [peer, mapped] {
        assert_managed_target_denied(protected.tcp_for(bad_interface.clone(), candidate));
        assert_managed_target_denied(protected.udp_for(candidate, bad_interface.clone()));
    }

    let udp_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tcp_resolver: Arc<dyn Resolver> = Arc::new(LoopbackCandidates(vec![peer]));
    let udp_resolver: Arc<dyn Resolver> =
        Arc::new(LoopbackCandidates(vec![udp_origin.local_addr().unwrap()]));
    let target: ResolvedLocation = NetLocation::from_str("final-peer.test:443", None)
        .unwrap()
        .into();
    let connector = direct_connector(&protected);
    timeout(Duration::from_secs(3), async {
        assert_managed_target_denied(connector.connect(&tcp_resolver, &target).await);
        assert_managed_target_denied(
            connector
                .connect_udp_bidirectional(&udp_resolver, target.clone())
                .await,
        );
        assert_managed_target_denied(
            connector
                .connect_udp_peer_only(&udp_resolver, target, true)
                .await,
        );

        let allowed = NetLocation::from_ip_addr(std::net::Ipv6Addr::LOCALHOST.into(), peer.port());
        let mut lazy = connector
            .connect_udp_peer_only(&udp_resolver, allowed.into(), true)
            .await
            .unwrap();
        let EgressSockets::ManagedWindows(policy) = &protected else {
            unreachable!();
        };
        policy.retire();
        let error = poll_fn(|cx| Pin::new(&mut *lazy).poll_write_message(cx, b"local UDP"))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    })
    .await
    .expect("managed denial did not complete locally");
}

#[tokio::test]
async fn managed_egress_uses_allowed_late_candidates_and_standalone_still_exchanges() {
    let tcp_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let allowed_peer = tcp_origin.local_addr().unwrap();
    let denied_peer = SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), allowed_peer.port());
    let udp_origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_peer = udp_origin.local_addr().unwrap();
    let denied_udp_peer = SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), udp_peer.port());
    let target: ResolvedLocation = NetLocation::from_str("final-peer.test:443", None)
        .unwrap()
        .into();

    for (egress, tcp_candidates, udp_candidates) in [
        (
            managed_loopback_with_protected_network("::1/128"),
            vec![denied_peer, allowed_peer],
            vec![denied_udp_peer, udp_peer],
        ),
        (
            EgressSockets::Standalone,
            vec![allowed_peer],
            vec![udp_peer],
        ),
    ] {
        let tcp_resolver: Arc<dyn Resolver> = Arc::new(LoopbackCandidates(tcp_candidates));
        let udp_resolver: Arc<dyn Resolver> = Arc::new(LoopbackCandidates(udp_candidates));
        let connector = direct_connector(&egress);
        timeout(Duration::from_secs(3), async {
            let mut stream = connector.connect(&tcp_resolver, &target).await.unwrap();
            let (mut upstream, _) = tcp_origin.accept().await.unwrap();
            stream.write_all(b"tcp").await.unwrap();
            let mut tcp = [0; 3];
            upstream.read_exact(&mut tcp).await.unwrap();
            assert_eq!(&tcp, b"tcp");
            upstream.write_all(b"ack").await.unwrap();
            stream.read_exact(&mut tcp).await.unwrap();
            assert_eq!(&tcp, b"ack");

            let datagrams = if matches!(egress, EgressSockets::Standalone) {
                connector
                    .connect_udp_bidirectional(&udp_resolver, target.clone())
                    .await
            } else {
                connector
                    .connect_udp_peer_only(&udp_resolver, target.clone(), true)
                    .await
            }
            .unwrap();
            assert_loopback_udp_exchange(&udp_origin, datagrams, b"udp", 1).await;
        })
        .await
        .expect("permitted loopback exchange did not complete");
    }
}

async fn assert_loopback_udp_exchange(
    origin: &UdpSocket,
    mut datagrams: Box<dyn crate::async_stream::AsyncMessageStream>,
    request: &[u8],
    packets: usize,
) {
    poll_fn(|cx| Pin::new(&mut *datagrams).poll_write_message(cx, request))
        .await
        .unwrap();
    let mut bytes = [0; 128];
    let (length, source) = origin.recv_from(&mut bytes).await.unwrap();
    assert_eq!(&bytes[..length], request);
    for _ in 1..packets {
        let (length, repeated_source) = origin.recv_from(&mut bytes).await.unwrap();
        assert_eq!(&bytes[..length], request);
        assert_eq!(repeated_source, source);
    }
    origin.send_to(b"ack", source).await.unwrap();
    let mut reply = ReadBuf::new(&mut bytes);
    poll_fn(|cx| Pin::new(&mut *datagrams).poll_read_message(cx, &mut reply))
        .await
        .unwrap();
    assert_eq!(reply.filled(), b"ack");
}

#[tokio::test]
async fn managed_addressed_direct_udp_pins_the_reply_to_the_permitted_dns_candidate() {
    use crate::{
        address::NetLocationMask,
        client_proxy_chain::{ClientChainGroup, ClientProxyChain, InitialHopEntry},
        client_proxy_selector::{ClientProxySelector, ConnectAction, ConnectRule},
        routing::ingress::DatagramCapability,
    };
    use blazecore_domain::anti_dpi::{DatagramStrategy, ProfileStrategies, Strategy};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug)]
    struct CountedCandidates {
        fixed: LoopbackCandidates,
        calls: AtomicUsize,
    }
    impl Resolver for CountedCandidates {
        fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.fixed.resolve_location(location)
        }
    }

    let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let allowed = origin.local_addr().unwrap();
    let denied = SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), allowed.port());
    let resolver = Arc::new(CountedCandidates {
        fixed: LoopbackCandidates(vec![denied, allowed]),
        calls: AtomicUsize::new(0),
    });
    let dns: Arc<dyn Resolver> = resolver.clone();
    let egress = managed_loopback_with_protected_network("::1/128");
    let group = ClientChainGroup::new(vec![ClientProxyChain::new(
        vec![InitialHopEntry::Direct(Arc::new(direct_connector(&egress)))],
        Vec::new(),
    )])
    .with_anti_dpi(Some(ProfileStrategies::single(Strategy::Datagram(
        DatagramStrategy::DiscordDiscoveryRepeat(Default::default()),
    ))));
    let selector = ClientProxySelector::new(vec![ConnectRule::new(
        vec![NetLocationMask::ANY],
        ConnectAction::new_allow(None, group),
    )])
    .with_egress(&egress);
    let capability = DatagramCapability::new(&selector, &dns);
    let target = NetLocation::from_str("final-peer.test", Some(allowed.port())).unwrap();
    let mut request = [0; 74];
    request[..8].copy_from_slice(&[0, 1, 0, 70, 0x12, 0x34, 0x56, 0x78]);
    let prepared = capability.prepare(target, &request).unwrap();
    timeout(Duration::from_secs(3), async {
        let setup = capability.connect(prepared, true, None).await.unwrap();
        assert_eq!(
            setup.reply_identity.to_socket_addr_nonblocking(),
            Some(allowed)
        );
        assert_loopback_udp_exchange(&origin, setup.stream, &request, 2).await;
    })
    .await
    .unwrap();
    assert_eq!(resolver.calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn hostname_udp_uses_the_interface_for_mapped_ipv4() {
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (alias, index) = interface_for(bind);
    let peer = UdpSocket::bind(bind).await.unwrap();
    let socket = crate::socket_util::new_hostname_udp_socket(Some(alias)).unwrap();
    assert_eq!(selected_index(&socket, false), index);
    let target = SocketAddr::new(
        std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(),
        peer.local_addr().unwrap().port(),
    );
    socket.send_to(b"mapped", target).await.unwrap();
    let mut received = [0; 6];
    let (size, _) = timeout(Duration::from_secs(2), peer.recv_from(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received[..size], b"mapped");
}
