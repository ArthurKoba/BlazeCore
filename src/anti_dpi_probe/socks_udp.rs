use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

use super::traffic::{MeasuredTcp, TrafficCounter};

use crate::address::NetLocation;
use crate::socks_handler::{
    CMD_UDP_ASSOCIATE, METHOD_INVALID, METHOD_NONE, RESULT_SUCCESS, SocksRejection, VER_SOCKS5,
    read_location_direct, write_location_to_vec,
};

pub(super) async fn associate(
    proxy: SocketAddr,
    traffic: &TrafficCounter,
    on_connected: impl FnOnce(),
) -> io::Result<(MeasuredTcp, UdpSocket, IpAddr)> {
    let mut control = MeasuredTcp::connect(proxy, traffic).await?;
    on_connected();
    control.write_all(&[VER_SOCKS5, 1, METHOD_NONE]).await?;
    let mut greeting = [0; 2];
    control.read_exact(&mut greeting).await?;
    if greeting != [VER_SOCKS5, METHOD_NONE] {
        let message = "SOCKS relay requires an unsupported authentication method";
        return Err(if greeting == [VER_SOCKS5, METHOD_INVALID] {
            SocksRejection::error(io::ErrorKind::Other, message)
        } else {
            io::Error::other(message)
        });
    }

    // The local UDP endpoint is unknown until the relay supplies its address (RFC 1928 §6).
    let unspecified = match proxy.ip() {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let mut request = vec![VER_SOCKS5, CMD_UDP_ASSOCIATE, 0];
    request.extend(write_location_to_vec(&NetLocation::from_ip_addr(
        unspecified,
        0,
    ))?);
    control.write_all(&request).await?;
    let mut reply = [0; 3];
    control.read_exact(&mut reply).await?;
    if reply != [VER_SOCKS5, RESULT_SUCCESS, 0] {
        let message = format!("SOCKS UDP ASSOCIATE failed ({reply:02x?})");
        return Err(if reply[0] == VER_SOCKS5 && reply[2] == 0 {
            SocksRejection::from_reply(io::ErrorKind::Other, reply[1], message)
        } else {
            io::Error::other(message)
        });
    }
    let mut relay = read_location_direct(&mut control)
        .await?
        .to_socket_addr_nonblocking()
        .ok_or_else(|| io::Error::other("SOCKS UDP relay must return a literal address"))?;
    if relay.ip().is_unspecified() {
        relay.set_ip(proxy.ip());
    }
    if !relay.ip().is_loopback() || relay.port() == 0 {
        return Err(io::Error::other(
            "SOCKS UDP relay must be local and have a nonzero port",
        ));
    }
    let bind_ip = match (proxy.ip(), relay.ip()) {
        (IpAddr::V4(_), IpAddr::V6(_)) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        (IpAddr::V6(_), IpAddr::V4(_)) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        (ip, _) => ip,
    };
    let udp = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
    udp.connect(relay).await?;

    Ok((control, udp, bind_ip))
}

pub(super) fn packet_header(target: &NetLocation) -> io::Result<Vec<u8>> {
    let mut header = vec![0, 0, 0];
    header.extend(write_location_to_vec(target)?);
    Ok(header)
}

pub(super) async fn control_failure(control: &mut MeasuredTcp) -> io::Error {
    // RFC 1928 §6 ties the UDP association to this TCP connection.
    let mut byte = [0];
    match control.read(&mut byte).await {
        Ok(0) => io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "SOCKS UDP association control connection closed",
        ),
        Ok(_) => io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected data on SOCKS UDP association control connection",
        ),
        Err(error) => io::Error::new(
            error.kind(),
            format!("SOCKS UDP association control connection failed: {error}"),
        ),
    }
}
