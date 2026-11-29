use super::*;
use std::net::SocketAddr;
use tokio::{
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
    use crate::socket_util::EgressSockets;
    use std::sync::Arc;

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
