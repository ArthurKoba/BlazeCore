use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use parking_lot::Mutex;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};

use crate::async_stream::{AsyncPing, AsyncStream};

/// Bytes transferred through the attempt's local SOCKS5 TCP and UDP sockets.
///
/// Includes SOCKS5 framing and encrypted transport bytes. Excludes IP and
/// transport headers, and stops counting when the attempt completes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SocksTraffic {
    pub tcp_sent_bytes: u64,
    pub tcp_received_bytes: u64,
    pub udp_sent_bytes: u64,
    pub udp_received_bytes: u64,
}

#[derive(Clone, Debug)]
pub(super) struct TrafficCounter(Arc<Mutex<Option<SocksTraffic>>>);

impl TrafficCounter {
    pub(super) fn new() -> Self {
        Self(Arc::new(Mutex::new(Some(SocksTraffic::default()))))
    }

    pub(super) fn seal(&self) -> SocksTraffic {
        self.0.lock().take().expect("attempt seals traffic once")
    }

    fn add(&self, bytes: usize, field: impl FnOnce(&mut SocksTraffic) -> &mut u64) {
        if bytes != 0 {
            add_bytes(self.0.lock().as_mut().map(field), bytes);
        }
    }

    pub(super) fn udp_sent(&self, bytes: usize) {
        self.add(bytes, |traffic| &mut traffic.udp_sent_bytes);
    }

    pub(super) fn udp_received(&self, bytes: usize) {
        self.add(bytes, |traffic| &mut traffic.udp_received_bytes);
    }

    // Quinn's endpoint can perform I/O after the attempt returns. Order each
    // nonblocking operation and its count together with respect to sealing.
    pub(super) fn try_udp_send(&self, udp: &UdpSocket, packet: &[u8]) -> io::Result<()> {
        let mut traffic = self.0.lock();
        let sent = udp.try_send(packet)?;
        add_bytes(
            traffic.as_mut().map(|value| &mut value.udp_sent_bytes),
            sent,
        );
        Ok(())
    }

    pub(super) fn poll_udp_recv(
        &self,
        udp: &UdpSocket,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut traffic = self.0.lock();
        let before = buf.filled().len();
        ready!(udp.poll_recv(cx, buf))?;
        add_bytes(
            traffic.as_mut().map(|value| &mut value.udp_received_bytes),
            buf.filled().len() - before,
        );
        Poll::Ready(Ok(()))
    }
}

fn add_bytes(total: Option<&mut u64>, bytes: usize) {
    if let Some(total) = total {
        *total = total.saturating_add(bytes as u64);
    }
}

pub(super) struct MeasuredTcp {
    stream: TcpStream,
    traffic: TrafficCounter,
}

impl MeasuredTcp {
    pub(super) async fn connect(address: SocketAddr, traffic: &TrafficCounter) -> io::Result<Self> {
        Ok(Self {
            stream: TcpStream::connect(address).await?,
            traffic: traffic.clone(),
        })
    }
}

impl AsyncRead for MeasuredTcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.stream).poll_read(cx, buf))?;
        self.traffic.add(buf.filled().len() - before, |traffic| {
            &mut traffic.tcp_received_bytes
        });
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MeasuredTcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let sent = ready!(Pin::new(&mut self.stream).poll_write(cx, buf))?;
        self.traffic
            .add(sent, |traffic| &mut traffic.tcp_sent_bytes);
        Poll::Ready(Ok(sent))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let sent = ready!(Pin::new(&mut self.stream).poll_write_vectored(cx, bufs))?;
        self.traffic
            .add(sent, |traffic| &mut traffic.tcp_sent_bytes);
        Poll::Ready(Ok(sent))
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl AsyncPing for MeasuredTcp {
    fn supports_ping(&self) -> bool {
        self.stream.supports_ping()
    }

    fn poll_write_ping(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Pin::new(&mut self.stream).poll_write_ping(cx)
    }
}

impl AsyncStream for MeasuredTcp {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.stream.local_addr().ok()
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.stream.peer_addr().ok()
    }
}
