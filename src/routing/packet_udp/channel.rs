use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use futures::{Stream, ready};
use tokio::sync::mpsc::{Receiver, Sender};

use crate::ip_stack::{
    packet::PacketBuffer,
    udp_packet::{UdpMessage, build_udp_packet, parse_udp_packet},
    wake::Wake,
};

/// UDP packet channels between a packet stack and its relay.
pub struct UdpHandler {
    /// Receiver for UDP packets from the stack
    from_stack_rx: Receiver<PacketBuffer>,
    /// Sender for UDP packets to the stack
    to_stack_tx: Sender<PacketBuffer>,
    wake: Wake,
}

impl UdpHandler {
    /// Create a new UDP handler.
    pub fn new(
        from_stack_rx: Receiver<PacketBuffer>,
        to_stack_tx: Sender<PacketBuffer>,
        wake: Wake,
    ) -> Self {
        Self {
            from_stack_rx,
            to_stack_tx,
            wake,
        }
    }

    /// Split into read and write halves.
    pub fn split(self) -> (UdpReader, UdpWriter) {
        (
            UdpReader {
                from_stack_rx: self.from_stack_rx,
            },
            UdpWriter {
                to_stack_tx: self.to_stack_tx,
                wake: self.wake,
            },
        )
    }
}

/// Read half for receiving UDP packets.
pub struct UdpReader {
    from_stack_rx: Receiver<PacketBuffer>,
}

/// Write half for sending UDP packets.
pub struct UdpWriter {
    to_stack_tx: Sender<PacketBuffer>,
    wake: Wake,
}

impl UdpWriter {
    /// Applies bounded backpressure until the stack thread accepts the packet.
    pub async fn send(&self, message: UdpMessage) -> io::Result<()> {
        let (payload, src_addr, dst_addr) = message;
        let packet = build_udp_packet(&payload, src_addr, dst_addr)?;
        self.to_stack_tx
            .send(packet)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "channel closed"))?;
        self.wake.notify();
        Ok(())
    }
}

impl Stream for UdpReader {
    type Item = UdpMessage;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        while let Some(packet) = ready!(self.from_stack_rx.poll_recv(cx)) {
            if let Some(message) = parse_udp_packet(packet) {
                return Poll::Ready(Some(message));
            }
        }
        Poll::Ready(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_skips_invalid_packets_before_pending_delivery_and_eof() {
        let (sender, from_stack_rx) = tokio::sync::mpsc::channel(2);
        let mut reader = UdpReader { from_stack_rx };
        let mut cx = Context::from_waker(std::task::Waker::noop());

        sender
            .try_send(PacketBuffer::copy_from_slice(&[0]))
            .unwrap();
        assert!(Pin::new(&mut reader).poll_next(&mut cx).is_pending());

        let src = "192.0.2.1:1234".parse().unwrap();
        let dst = "198.51.100.1:53".parse().unwrap();
        sender
            .try_send(PacketBuffer::copy_from_slice(&[0]))
            .unwrap();
        sender
            .try_send(build_udp_packet(b"payload", src, dst).unwrap())
            .unwrap();
        let Poll::Ready(Some((payload, actual_src, actual_dst))) =
            Pin::new(&mut reader).poll_next(&mut cx)
        else {
            panic!("queued UDP packet was not delivered");
        };
        assert_eq!(&*payload, b"payload");
        assert_eq!((actual_src, actual_dst), (src, dst));

        sender
            .try_send(PacketBuffer::copy_from_slice(&[0]))
            .unwrap();
        drop(sender);
        assert!(matches!(
            Pin::new(&mut reader).poll_next(&mut cx),
            Poll::Ready(None)
        ));
    }

    #[tokio::test]
    async fn only_successful_response_enqueues_notify_the_stack() {
        use std::time::Duration;
        use tokio::sync::mpsc;

        let (wake, mut receiver) = Wake::new().unwrap();
        let (_, input) = mpsc::channel(1);
        let (output, mut queued) = mpsc::channel(1);
        let (_, writer) = UdpHandler::new(input, output, wake).split();
        let message = || {
            (
                PacketBuffer::copy_from_slice(b"reply"),
                "1.1.1.1:53".parse().unwrap(),
                "10.0.0.2:1000".parse().unwrap(),
            )
        };
        writer.send(message()).await.unwrap();
        assert!(receiver.wait(-1, Some(Duration::ZERO)).unwrap());
        receiver.drain().unwrap();
        let send = writer.send(message());
        tokio::pin!(send);
        assert!(futures::poll!(&mut send).is_pending());
        assert_eq!(queued.len(), 1);
        assert!(!receiver.wait(-1, Some(Duration::ZERO)).unwrap());
        queued.recv().await.unwrap();
        send.await.unwrap();
        assert_eq!(queued.len(), 1);
        assert!(receiver.wait(-1, Some(Duration::ZERO)).unwrap());
        receiver.drain().unwrap();
        let send = writer.send(message());
        tokio::pin!(send);
        assert!(futures::poll!(&mut send).is_pending());
        drop(queued);
        assert_eq!(send.await.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
        assert!(!receiver.wait(-1, Some(Duration::ZERO)).unwrap());
    }
}
