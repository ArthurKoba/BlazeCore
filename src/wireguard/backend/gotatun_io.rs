//! GotaTun adapters for the shared WireGuard packet channels and UDP transport.

use std::{io, net::SocketAddr, sync::atomic::Ordering};

use gotatun::{
    packet::{Ip, Packet, PacketBufPool},
    tun::{IpRecv, IpSend, MtuWatcher},
    udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams},
};

use super::super::io::{Factory, IpSink, IpSource, UdpReceiver, UdpSender};

impl IpSend for IpSink {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        let packet = packet.into_bytes();
        if packet.len() > self.mtu as usize {
            self.drops.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let Some(packet) = self.packet(&packet) else {
            self.drops.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };
        if self.budget.is_some() {
            return match self.sender.try_send(packet) {
                Ok(()) => {
                    self.notify();
                    Ok(())
                }
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    self.drops.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    Err(io::ErrorKind::BrokenPipe.into())
                }
            };
        }
        self.sender
            .send(packet)
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.notify();
        Ok(())
    }
}

impl IpRecv for IpSource {
    async fn recv<'a>(
        &'a mut self,
        pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        let packet = self
            .receiver
            .recv()
            .await
            .ok_or(io::ErrorKind::BrokenPipe)?;
        let packet = pool
            .get()
            .overwrite_with(&*packet)
            .try_into_ip()
            .map_err(io::Error::other)?;
        Ok(std::iter::once(packet))
    }
    fn mtu(&self) -> MtuWatcher {
        MtuWatcher::new(self.mtu)
    }
}

impl UdpTransportFactory for Factory {
    type Send = UdpSender;
    type Recv = UdpReceiver;
    async fn bind(
        &mut self,
        _: &UdpTransportFactoryParams,
    ) -> io::Result<(UdpSender, UdpReceiver)> {
        self.take_pair().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "WireGuard socket reconfiguration requires reload",
            )
        })
    }
}

impl UdpSend for UdpSender {
    type SendManyBuf = ();
    async fn send_to(&self, packet: Packet, target: SocketAddr) -> io::Result<()> {
        self.send_datagram(&packet, target).await
    }
    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        match self {
            Self::Direct(socket) => socket.local_addr(),
            #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
            Self::Detour(_) => Ok(None),
        }
    }
}

impl UdpRecv for UdpReceiver {
    type RecvManyBuf = ();
    async fn recv_from(&mut self, pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        match self {
            Self::Direct(socket) => {
                let mut packet = pool.get();
                let (len, source) = socket.recv_datagram(packet.buf_mut()).await?;
                packet.truncate(len);
                Ok((packet, source))
            }
            #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
            Self::Detour(receiver) => {
                let (packet, source) = receiver.recv_datagram().await?;
                Ok((pool.get().overwrite_with(packet.as_slice()), source))
            }
        }
    }
}
