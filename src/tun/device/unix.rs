use std::time::Duration;
use std::{
    io,
    num::NonZeroU16,
    os::fd::{AsRawFd, OwnedFd, RawFd},
};

use log::trace;

use crate::ip_stack::wake::WakeReceiver;
use crate::ip_stack::{packet::PacketBuffer, packet_io::PacketIo};
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use crate::tun::offload;

pub(in crate::tun) struct UnixPacketIo {
    fd: OwnedFd,
    mtu: usize,
    receive_buffer: Option<PacketBuffer>,
    packet_information: bool,
    #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
    offload: bool,
}

#[cfg(target_os = "linux")]
impl AsRawFd for UnixPacketIo {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

#[cfg(all(
    target_os = "linux",
    any(feature = "flow-stack", feature = "wireguard", feature = "amneziawg")
))]
pub(in crate::tun) fn open_linux_tun(name: &str, flags: i32) -> io::Result<OwnedFd> {
    use std::os::unix::fs::OpenOptionsExt;

    if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TUN device name",
        ));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/dev/net/tun")?;
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (target, source) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *target = source as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = flags as libc::c_short;
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file.into())
}

#[cfg(target_os = "linux")]
impl UnixPacketIo {
    pub(in crate::tun) fn verify_packet_bridge(
        &self,
        config: &crate::config::ResolvedTunConfig,
    ) -> io::Result<()> {
        use std::{
            fs::File,
            os::{fd::FromRawFd, unix::fs::MetadataExt},
        };

        if !config.linux_packet_bridge {
            return Ok(());
        }
        let expected = config
            .device_name
            .as_deref()
            .ok_or_else(|| io::Error::other("packet bridge is missing its configured TUN name"))?;
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        if unsafe { libc::ioctl(self.as_raw_fd(), libc::TUNGETIFF, &mut request) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let name: Vec<_> = request
            .ifr_name
            .iter()
            .copied()
            .take_while(|byte| *byte != 0)
            .map(|byte| u8::from_ne_bytes(byte.to_ne_bytes()))
            .collect();
        let flags = i32::from(unsafe { request.ifr_ifru.ifru_flags });
        let required = libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_PERSIST;
        let checked = required | libc::IFF_TAP | libc::IFF_VNET_HDR | libc::IFF_MULTI_QUEUE;
        if name != expected.as_bytes() || flags & checked != required {
            return Err(io::Error::other(
                "packet bridge descriptor does not match the declared persistent unframed single-queue TUN",
            ));
        }
        let netns = unsafe { libc::ioctl(self.as_raw_fd(), libc::TUNGETDEVNETNS) };
        if netns < 0 {
            return Err(io::Error::last_os_error());
        }
        let device = unsafe { File::from_raw_fd(netns) }.metadata()?;
        let current = File::open("/proc/thread-self/ns/net")?.metadata()?;
        if (device.dev(), device.ino()) != (current.dev(), current.ino()) {
            return Err(io::Error::other(
                "packet bridge TUN belongs to another network namespace",
            ));
        }
        Ok(())
    }
}

impl UnixPacketIo {
    pub(in crate::tun) fn attach(
        fd: OwnedFd,
        mtu: u16,
        packet_information: bool,
        offload: bool,
    ) -> io::Result<Self> {
        #[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
        if offload {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TUN offload requires the flow stack",
            ));
        }
        set_nonblocking(fd.as_raw_fd())?;
        Ok(Self::new(
            fd,
            usize::from(mtu),
            packet_information,
            #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
            offload,
        ))
    }

    pub(in crate::tun) fn new(
        fd: OwnedFd,
        mtu: usize,
        packet_information: bool,
        #[cfg(any(feature = "flow-stack", not(target_os = "linux")))] offload: bool,
    ) -> Self {
        Self {
            fd,
            mtu,
            receive_buffer: None,
            packet_information,
            #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
            offload,
        }
    }

    fn framing_bytes(&self) -> usize {
        #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
        if self.offload {
            return offload::HEADER_LEN + 1;
        }
        4
    }

    fn strip_framing(&self, packet: &mut PacketBuffer, len: usize) -> io::Result<()> {
        packet.truncate(len);
        #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
        if self.offload {
            offload::validate_rx(packet, self.mtu)?;
            packet.retain_range(offload::HEADER_LEN..len);
        }
        if self.packet_information {
            if packet.len() < 5 || packet[..4] != packet_header(packet[4])? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid TUN packet information",
                ));
            }
            packet.retain_range(4..packet.len());
        }
        Ok(())
    }
}

impl PacketIo for UnixPacketIo {
    fn receive(&mut self) -> io::Result<Option<PacketBuffer>> {
        let mut packet = self.receive_buffer.take().unwrap_or_else(|| {
            let length = self.mtu + self.framing_bytes();
            let mut packet = PacketBuffer::with_capacity(length);
            packet.resize(length);
            packet
        });
        match read_nonblocking(self.fd.as_raw_fd(), &mut packet) {
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TUN device closed (EOF)",
            )),
            Ok(len) => {
                self.strip_framing(&mut packet, len)?;
                Ok(Some(packet))
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                // Keep the initialized buffer for the next poll without touching the global pool.
                self.receive_buffer = Some(packet);
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
    fn send_ip(&self, packet: &[u8]) -> io::Result<()> {
        if self.offload {
            return write_framed_packet(self.fd.as_raw_fd(), packet, &[0; offload::HEADER_LEN])
                .map(|_| ());
        }
        write_packet(self.fd.as_raw_fd(), packet, self.packet_information).map(|_| ())
    }

    fn send_stack(&self, packet: &mut [u8], segment_size: Option<NonZeroU16>) -> io::Result<bool> {
        #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
        if self.offload {
            return offload::tx_header(packet, segment_size)
                .and_then(|header| write_framed_packet(self.fd.as_raw_fd(), packet, &header));
        }
        #[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
        let _ = segment_size;
        write_packet(self.fd.as_raw_fd(), packet, self.packet_information)
    }

    #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
    fn max_ipv4_tcp_segmented_packet(&self) -> Option<usize> {
        self.offload.then_some(offload::MAX_PACKET_LEN)
    }

    fn wait(&self, wake: &WakeReceiver, delay: Option<Duration>) -> io::Result<bool> {
        wake.wait(self.fd.as_raw_fd(), delay)
    }
}

/// Set a file descriptor to non-blocking mode (call once at startup).
pub(in crate::tun) fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if (flags & libc::O_NONBLOCK) == 0
        && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(in crate::tun) fn packet_header(first_byte: u8) -> io::Result<[u8; 4]> {
    let version = first_byte >> 4;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let protocol = match version {
        4 => libc::AF_INET as u32,
        6 => libc::AF_INET6 as u32,
        _ => 0,
    };
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    let protocol: u32 = match version {
        4 => 0x0800,
        6 => 0x86dd,
        _ => 0,
    };
    if protocol == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid IP version",
        ));
    }
    Ok(protocol.to_be_bytes())
}

fn write_packet(fd: RawFd, data: &[u8], packet_information: bool) -> io::Result<bool> {
    let header = match data.first() {
        Some(first) if packet_information => Some(packet_header(*first)?),
        _ => None,
    };
    write_framed_packet(fd, data, header.as_ref().map_or(&[], |v| &v[..]))
}

fn write_framed_packet(fd: RawFd, data: &[u8], header: &[u8]) -> io::Result<bool> {
    write_framed_packet_with(data, header, |header, payload| {
        let n = if header.is_empty() {
            unsafe { libc::write(fd, payload.as_ptr().cast(), payload.len()) }
        } else {
            let buffers = [
                libc::iovec {
                    iov_base: header.as_ptr().cast_mut().cast(),
                    iov_len: header.len(),
                },
                libc::iovec {
                    iov_base: payload.as_ptr().cast_mut().cast(),
                    iov_len: payload.len(),
                },
            ];
            unsafe { libc::writev(fd, buffers.as_ptr(), buffers.len() as libc::c_int) }
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    })
}

/// Non-blocking read from a file descriptor (fd must already be non-blocking).
/// Returns Err(WouldBlock) when no data is available, so callers can
/// distinguish it from Ok(0) which indicates EOF.
fn read_nonblocking(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(all(test, any(feature = "flow-stack", not(target_os = "linux"))))]
pub(in crate::tun) fn write_packet_with(
    data: &[u8],
    packet_information: bool,
    write: impl FnMut(&[u8], &[u8]) -> io::Result<usize>,
) -> io::Result<()> {
    let Some(&first_byte) = data.first() else {
        return Ok(());
    };
    let header = if packet_information {
        Some(packet_header(first_byte)?)
    } else {
        None
    };
    let header = header.as_ref().map_or(&[][..], |header| &header[..]);
    write_framed_packet_with(data, header, write).map(|_| ())
}

pub(in crate::tun) fn write_framed_packet_with(
    data: &[u8],
    header: &[u8],
    mut write: impl FnMut(&[u8], &[u8]) -> io::Result<usize>,
) -> io::Result<bool> {
    if data.is_empty() {
        return Ok(false);
    }
    let length = header.len() + data.len();
    loop {
        match write(header, data) {
            Ok(n) if n == length => return Ok(true),
            // A suffix write would become a second, malformed TUN packet.
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short TUN packet write",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            // Linux rejects writes to an administratively down TUN with EIO.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Err(error) if error.raw_os_error() == Some(libc::EIO) => {
                trace!("TUN interface down, packet dropped");
                return Ok(false);
            }
            // Apple netif-mode utun reports a full input queue as ENOSPC.
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            Err(error) if error.raw_os_error() == Some(libc::ENOSPC) => {
                trace!("TUN input queue full, packet dropped");
                return Ok(false);
            }
            Err(error)
                if error.raw_os_error() == Some(libc::ENOBUFS)
                    || error.kind() == io::ErrorKind::WouldBlock =>
            {
                trace!("TUN write {}, packet dropped", error);
                return Ok(false);
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use super::*;

    #[test]
    fn empty_reads_reuse_storage_for_the_next_packet() -> io::Result<()> {
        let data = [0x45; 20];
        for framed in [false, true] {
            let (peer, fd) = UnixDatagram::pair()?;
            let mut device = UnixPacketIo::attach(fd.into(), 1500, framed, false)?;
            assert!(device.receive()?.is_none());
            let storage = device.receive_buffer.as_ref().unwrap().as_ptr();
            for _ in 0..3 {
                assert!(device.receive()?.is_none());
                assert_eq!(device.receive_buffer.as_ref().unwrap().as_ptr(), storage);
            }

            let mut frame = Vec::new();
            if framed {
                frame.extend(packet_header(data[0])?);
            }
            frame.extend(data);
            assert_eq!(peer.send(&frame)?, frame.len());
            let packet = device.receive()?.unwrap();
            assert_eq!(&*packet, &data);
            assert_eq!(
                packet.as_ptr(),
                storage.wrapping_add(frame.len() - data.len())
            );
            assert!(device.receive_buffer.is_none());
        }
        Ok(())
    }
}
