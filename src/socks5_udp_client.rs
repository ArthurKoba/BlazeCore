//! Connected, fixed-target SOCKS5 UDP association.

use std::{
    io,
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll},
};

use futures::ready;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{
    address::{Address, NetLocation},
    async_stream::{
        AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncShutdownMessage,
        AsyncStream, AsyncWriteMessage,
    },
    socks_handler::write_location_to_vec,
    socks5_udp_relay::parse_socks5_udp_packet,
    tcp::{carrier_dialer::CarrierDialer, tcp_handler::TcpClientSetupResult},
};

const MAX_DATAGRAM: usize = 65507;

pub(crate) async fn associate(
    carrier: &dyn CarrierDialer,
    control: TcpClientSetupResult,
    bound: NetLocation,
    target: NetLocation,
) -> io::Result<Box<dyn AsyncMessageStream>> {
    if control.early_data.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected UDP ASSOCIATE control data",
        ));
    }
    let bound = relay_location(carrier, control.client_stream.as_ref(), bound)?;
    let mut header = vec![0, 0, 0];
    header.extend(write_location_to_vec(&target)?);
    let datagrams = carrier.open_datagram_to(&bound).await?;
    Ok(Box::new(Association {
        control: control.client_stream,
        datagrams,
        target,
        header,
        send_buffer: Vec::new(),
        receive_buffer: vec![0; 65535].into_boxed_slice(),
    }))
}

fn relay_location(
    carrier: &dyn CarrierDialer,
    stream: &dyn AsyncStream,
    bound: NetLocation,
) -> io::Result<NetLocation> {
    let port = bound.port();
    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS server returned a zero relay port",
        ));
    }
    if !ip(bound.address()).is_some_and(|address| address.is_unspecified()) {
        return Ok(bound);
    }
    if carrier.has_direct_peer()
        && let Some(address) = stream.peer_addr()
    {
        return Ok(NetLocation::from_ip_addr(address.ip().to_canonical(), port));
    }
    let target = carrier.target().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "SOCKS wildcard relay needs a known control server",
        )
    })?;
    Ok(NetLocation::new(target.address().clone(), port))
}

fn ip(address: &Address) -> Option<IpAddr> {
    match address {
        Address::Ipv4(address) => Some((*address).into()),
        Address::Ipv6(address) => Some(IpAddr::V6(*address).to_canonical()),
        Address::Hostname(_) => None,
    }
}

fn expected_source(target: &NetLocation, source: &NetLocation) -> bool {
    if source.port() != target.port() {
        return false;
    }
    match (target.address(), source.address()) {
        (Address::Hostname(expected), Address::Hostname(actual)) => {
            expected.eq_ignore_ascii_case(actual)
        }
        // The authenticated association allows the proxy to resolve the requested hostname.
        (Address::Hostname(_), address) => ip(address).is_some_and(crate::address::is_unicast_ip),
        (expected, actual) => ip(expected) == ip(actual),
    }
}

struct Association {
    control: Box<dyn AsyncStream>,
    datagrams: Box<dyn AsyncMessageStream>,
    target: NetLocation,
    header: Vec<u8>,
    send_buffer: Vec<u8>,
    receive_buffer: Box<[u8]>,
}

impl Association {
    fn check_control(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let mut byte = [0];
        let mut probe = ReadBuf::new(&mut byte);
        match Pin::new(&mut self.control).poll_read(cx, &mut probe) {
            Poll::Pending => Ok(()),
            Poll::Ready(Ok(())) if probe.filled().is_empty() => {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            Poll::Ready(Ok(())) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected UDP association control data",
            )),
            Poll::Ready(Err(error)) => Err(error),
        }
    }
}

impl AsyncReadMessage for Association {
    fn read_message_eof_on_empty(&self) -> bool {
        false
    }

    fn poll_read_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_control(cx)?;
        let eof_on_empty = this.datagrams.read_message_eof_on_empty();
        for _ in 0..16 {
            let mut datagram = ReadBuf::new(&mut this.receive_buffer);
            ready!(Pin::new(&mut this.datagrams).poll_read_message(cx, &mut datagram))?;
            if eof_on_empty && datagram.filled().is_empty() {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if let Ok((source, payload)) = parse_socks5_udp_packet(datagram.filled())
                && expected_source(&this.target, &source)
                && payload.len() <= output.remaining()
            {
                output.put_slice(payload);
                return Poll::Ready(Ok(()));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl AsyncWriteMessage for Association {
    fn poll_write_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        payload: &[u8],
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_control(cx)?;
        if payload.len() > MAX_DATAGRAM - this.header.len() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SOCKS UDP datagram is too large",
            )));
        }
        this.send_buffer.clear();
        this.send_buffer.extend_from_slice(&this.header);
        this.send_buffer.extend_from_slice(payload);
        Pin::new(&mut this.datagrams).poll_write_message(cx, &this.send_buffer)
    }
}

impl AsyncFlushMessage for Association {
    fn poll_flush_message(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_control(cx)?;
        Pin::new(&mut this.datagrams).poll_flush_message(cx)
    }
}

impl AsyncShutdownMessage for Association {
    fn poll_shutdown_message(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(Pin::new(&mut this.datagrams).poll_shutdown_message(cx))?;
        Pin::new(&mut this.control).poll_shutdown(cx)
    }
}

impl AsyncPing for Association {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncMessageStream for Association {}
