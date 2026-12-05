use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU8;
use std::os::windows::io::AsRawSocket;
use std::ptr::null_mut;

use socket2::{SockAddr, SockRef};
use tokio::net::UdpSocket;
use windows_sys::Win32::Networking::WinSock::{
    CMSGHDR, IPPROTO_IPV6, IPV6_HOPLIMIT, SOCKET, SOCKET_ERROR, WSABUF, WSAGetLastError, WSAMSG,
    WSASendMsg,
};

use super::UdpCopyOutcome;

// Windows SDK WSA_CMSG_LEN/SPACE use the natural alignment (pointer size
// on supported Windows targets) and the CMSGHDR alignment.
const NATURAL_ALIGN: usize = size_of::<usize>();
const CONTROL_VALUE_OFFSET: usize = size_of::<CMSGHDR>().next_multiple_of(NATURAL_ALIGN);
const CONTROL_LEN: usize = CONTROL_VALUE_OFFSET + size_of::<u32>();
const CONTROL_SPACE: usize = (size_of::<CMSGHDR>()
    + size_of::<u32>().next_multiple_of(align_of::<CMSGHDR>()))
.next_multiple_of(NATURAL_ALIGN);

#[repr(C)]
struct Ipv6HopControl {
    alignment: [CMSGHDR; 0],
    bytes: [u8; CONTROL_SPACE],
}

impl Ipv6HopControl {
    fn new(hop_limit: NonZeroU8) -> Self {
        let mut bytes = [0; CONTROL_SPACE];
        let level = std::mem::offset_of!(CMSGHDR, cmsg_level);
        let kind = std::mem::offset_of!(CMSGHDR, cmsg_type);
        bytes[..size_of::<usize>()].copy_from_slice(&CONTROL_LEN.to_ne_bytes());
        bytes[level..level + size_of::<i32>()].copy_from_slice(&IPPROTO_IPV6.to_ne_bytes());
        bytes[kind..kind + size_of::<i32>()].copy_from_slice(&IPV6_HOPLIMIT.to_ne_bytes());
        bytes[CONTROL_VALUE_OFFSET..CONTROL_LEN]
            .copy_from_slice(&u32::from(hop_limit.get()).to_ne_bytes());
        Self {
            alignment: [],
            bytes,
        }
    }

    fn buffer(&mut self) -> WSABUF {
        WSABUF {
            len: CONTROL_SPACE as u32,
            buf: self.bytes.as_mut_ptr(),
        }
    }
}

pub(super) fn send(
    socket: &UdpSocket,
    peer: SocketAddr,
    bytes: &[u8],
    hop_limit: NonZeroU8,
) -> io::Result<UdpCopyOutcome> {
    let destination = SockAddr::from(peer);
    if peer.ip().to_canonical().is_ipv6() {
        return send_ipv6(socket, &destination, bytes, hop_limit)
            .map(|()| UdpCopyOutcome::Accepted);
    }

    // Winsock rejects IP_TTL ancillary for both native and mapped IPv4.
    // Keep the original destination and use IP_TTL for that one send.
    let socket = SockRef::from(socket);
    let original = socket.ttl_v4()?;
    if !(1..=255).contains(&original) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid native IPv4 TTL",
        ));
    }
    send_scoped_ipv4(
        original,
        u32::from(hop_limit.get()),
        |ttl| socket.set_ttl_v4(ttl),
        || require_full_send(socket.send_to(bytes, &destination)?, bytes.len()),
    )
}

fn send_scoped_ipv4(
    original: u32,
    hop_limit: u32,
    mut set: impl FnMut(u32) -> io::Result<()>,
    send: impl FnOnce() -> io::Result<()>,
) -> io::Result<UdpCopyOutcome> {
    set(hop_limit)?;
    let sent = send();
    if let Err(error) = set(original) {
        return Ok(UdpCopyOutcome::SocketUnusable {
            accepted: sent.is_ok(),
            error,
        });
    }
    sent.map(|()| UdpCopyOutcome::Accepted)
}

fn send_ipv6(
    socket: &UdpSocket,
    destination: &SockAddr,
    bytes: &[u8],
    hop_limit: NonZeroU8,
) -> io::Result<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "oversized UDP datagram"))?;
    let mut payload = WSABUF {
        len,
        buf: bytes.as_ptr().cast_mut(),
    };
    let mut control = Ipv6HopControl::new(hop_limit);
    let message = WSAMSG {
        name: destination.as_ptr().cast_mut().cast(),
        namelen: destination.len(),
        lpBuffers: &mut payload,
        dwBufferCount: 1,
        Control: control.buffer(),
        dwFlags: 0,
    };
    let mut sent = 0;
    // This is a synchronous call on the existing nonblocking socket.
    // Winsock reads the valid sockaddr, payload and control storage during the call.
    let result = unsafe {
        WSASendMsg(
            socket.as_raw_socket() as SOCKET,
            &message,
            0,
            &mut sent,
            null_mut(),
            None,
        )
    };
    if result == SOCKET_ERROR {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    require_full_send(sent as usize, bytes.len())
}

fn require_full_send(sent: usize, expected: usize) -> io::Result<()> {
    if sent == expected {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "incomplete UDP datagram send",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_ipv4_hop_limit_restores_on_would_block() {
        let mut values = Vec::new();
        let result = send_scoped_ipv4(
            128,
            37,
            |value| {
                values.push(value);
                Ok(())
            },
            || Err(io::ErrorKind::WouldBlock.into()),
        );
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::WouldBlock));
        assert_eq!(values, [37, 128]);
    }

    #[test]
    fn scoped_ipv4_hop_limit_restore_failure_distinguishes_accepted_copy() {
        for accepted in [false, true] {
            let result = send_scoped_ipv4(
                128,
                37,
                |value| {
                    if value == 128 {
                        Err(io::ErrorKind::PermissionDenied.into())
                    } else {
                        Ok(())
                    }
                },
                || {
                    if accepted {
                        Ok(())
                    } else {
                        Err(io::ErrorKind::WouldBlock.into())
                    }
                },
            );
            assert!(matches!(
                result,
                Ok(UdpCopyOutcome::SocketUnusable { accepted: sent, error })
                    if sent == accepted && error.kind() == io::ErrorKind::PermissionDenied
            ));
        }
    }
}
