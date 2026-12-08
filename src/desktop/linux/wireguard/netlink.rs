//! Bounded Generic Netlink requests for an already registered WireGuard family.

use std::{io, num::NonZeroU32, time::Duration};

use rtnetlink::sys::{Socket, SocketAddr, protocols::NETLINK_GENERIC};
use tokio::io::{Interest, unix::AsyncFd};
use zeroize::Zeroizing;

use crate::config::linux_wireguard::Protocol;

mod awg;
mod codec;
mod wg;

use codec::{CONTROL, GET_FAMILY, MAX_DATAGRAM, Message, Messages, Request, invalid, unique};
pub(super) use wg::{DeviceChanges, DeviceSnapshot, PeerConfig, PeerSnapshot};

const TIMEOUT: Duration = Duration::from_secs(3);
const MAX_REPLY_BYTES: usize = 2 * 1024 * 1024;
const MAX_REPLIES: usize = 128;
const DUMP: u16 = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
const ACKNOWLEDGE: u16 = (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16;

#[derive(Clone, Copy)]
pub(super) struct WireguardFamily(u16, Protocol);

impl WireguardFamily {
    fn version(self) -> u8 {
        match self.1 {
            Protocol::Wireguard => wg::VERSION,
            Protocol::Amneziawg => awg::VERSION,
        }
    }
}

#[derive(Default)]
pub(super) struct DeviceExpectation<'a> {
    pub(super) psk: Option<&'a [u8; 32]>,
    pub(super) peers: &'a [crate::config::linux_wireguard::Peer],
    #[cfg(feature = "amneziawg")]
    pub(super) amnezia: Option<&'a crate::config::linux_wireguard::AmneziaProfile>,
}

pub(super) struct GenericNetlink {
    socket: AsyncFd<Socket>,
    port: u32,
    sequence: u32,
}

impl GenericNetlink {
    pub(super) fn open() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_GENERIC)?;
        let port = socket.bind_auto()?.port_number();
        socket.set_non_blocking(true)?;
        // The socket owns its descriptor, which remains stable while registered.
        let socket = unsafe { AsyncFd::register(socket) }?;
        Ok(Self {
            socket,
            port,
            sequence: 0,
        })
    }

    pub(super) async fn tunnel_family(
        &mut self,
        protocol: Protocol,
    ) -> io::Result<Option<WireguardFamily>> {
        let sequence = self.next_sequence();
        // Dump registered families instead of using a named lookup which can load a module.
        let request = Request::new(CONTROL, DUMP, sequence, self.port, GET_FAMILY, 2);
        let mut family = None;
        within_timeout(self.dump(request, sequence, |reply| {
            if let Some(id) = codec::tunnel_family(&reply, protocol)? {
                unique(&mut family, id)?;
            }
            Ok(())
        }))
        .await?;
        Ok(family.map(|id| WireguardFamily(id, protocol)))
    }

    pub(super) async fn read_device(
        &mut self,
        family: WireguardFamily,
        index: NonZeroU32,
        expected: DeviceExpectation<'_>,
    ) -> io::Result<DeviceSnapshot> {
        let sequence = self.next_sequence();
        let mut request = Request::new(
            family.0,
            DUMP,
            sequence,
            self.port,
            wg::GET_DEVICE,
            family.version(),
        );
        wg::select_interface(&mut request, index)?;
        let mut device = wg::DeviceDump::new(index, expected);
        within_timeout(self.dump(request, sequence, |reply| device.receive(family, reply))).await?;
        device.finish()
    }

    pub(super) async fn set_device(
        &mut self,
        family: WireguardFamily,
        index: NonZeroU32,
        changes: DeviceChanges<'_>,
    ) -> io::Result<()> {
        // Keep private or preshared keys out of a kernel error's echoed request.
        self.socket.get_ref().set_cap_ack(true)?;
        let sequence = self.next_sequence();
        let mut request = Request::new(
            family.0,
            ACKNOWLEDGE,
            sequence,
            self.port,
            wg::SET_DEVICE,
            family.version(),
        );
        wg::set_interface(&mut request, index, family.1, changes)?;
        within_timeout(self.set(request, sequence)).await
    }

    fn next_sequence(&mut self) -> u32 {
        self.sequence = self.sequence.checked_add(1).unwrap_or(1);
        self.sequence
    }

    async fn dump(
        &self,
        mut request: Request,
        sequence: u32,
        mut on_data: impl FnMut(Message<'_>) -> io::Result<()>,
    ) -> io::Result<()> {
        self.send(&mut request).await?;
        let mut buffer = reply_buffer();
        let mut total_bytes = 0;
        for _ in 0..MAX_REPLIES {
            let datagram = self.receive(&mut buffer).await?;
            total_bytes += datagram.len();
            if total_bytes > MAX_REPLY_BYTES {
                return Err(invalid("netlink dump exceeds its size limit"));
            }
            let mut messages = Messages::new(datagram)?;
            while let Some(message) = messages.next() {
                let message = message?;
                self.check_reply(&message, sequence)?;
                match i32::from(message.kind) {
                    libc::NLMSG_ERROR => {
                        message.ack(&request)?;
                        return Err(invalid(
                            "netlink dump returned an ACK instead of completion",
                        ));
                    }
                    libc::NLMSG_DONE => {
                        message.done()?;
                        return last_message(messages);
                    }
                    _ if message.flags & libc::NLM_F_MULTI as u16 != 0 => on_data(message)?,
                    _ => return Err(invalid("unexpected reply to a netlink dump")),
                }
            }
        }
        Err(invalid("netlink dump exceeds its reply limit"))
    }

    async fn set(&self, mut request: Request, sequence: u32) -> io::Result<()> {
        self.send(&mut request).await?;
        let mut buffer = reply_buffer();
        let mut messages = Messages::new(self.receive(&mut buffer).await?)?;
        let reply = messages
            .next()
            .ok_or_else(|| invalid("missing netlink acknowledgement"))??;
        self.check_reply(&reply, sequence)?;
        if i32::from(reply.kind) != libc::NLMSG_ERROR || reply.flags & libc::NLM_F_MULTI as u16 != 0
        {
            return Err(invalid("unexpected reply to a netlink SET request"));
        }
        reply.ack(&request)?;
        last_message(messages)
    }

    fn check_reply(&self, message: &Message<'_>, sequence: u32) -> io::Result<()> {
        if message.sequence != sequence || message.port != self.port {
            return Err(invalid("netlink reply does not match the request"));
        }
        if message.flags & libc::NLM_F_DUMP_INTR as u16 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "netlink dump was interrupted",
            ));
        }
        Ok(())
    }

    async fn send(&self, request: &mut Request) -> io::Result<()> {
        let bytes = request.finish();
        let written = self
            .socket
            .async_io(Interest::WRITABLE, |socket| {
                socket.send_to(bytes, &SocketAddr::new(0, 0), 0)
            })
            .await?;
        if written != bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short netlink request write",
            ));
        }
        Ok(())
    }

    async fn receive<'a>(&self, buffer: &'a mut [u8]) -> io::Result<&'a [u8]> {
        let (size, sender) = self
            .socket
            .async_io(Interest::READABLE, |socket| {
                socket.recv_from(&mut &mut buffer[..], libc::MSG_TRUNC)
            })
            .await?;
        if sender.port_number() != 0 || sender.multicast_groups() != 0 {
            return Err(invalid("netlink reply sender is not the kernel"));
        }
        buffer
            .get(..size)
            .ok_or_else(|| invalid("truncated netlink reply"))
    }
}

fn reply_buffer() -> Zeroizing<Box<[u8]>> {
    Zeroizing::new(vec![0; MAX_DATAGRAM].into_boxed_slice())
}

fn last_message(mut messages: Messages<'_>) -> io::Result<()> {
    if messages.next().is_some() {
        return Err(invalid("netlink response contains data after completion"));
    }
    Ok(())
}

async fn within_timeout<T>(operation: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    tokio::time::timeout(TIMEOUT, operation)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "netlink operation timed out"))?
}

#[cfg(test)]
mod tests;
