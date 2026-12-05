use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::num::NonZeroU8;

use socket2::{MsgHdr, SockAddr, SockRef};
use tokio::net::UdpSocket;

use super::UdpCopyOutcome;

const VALUE_LEN: libc::c_uint = std::mem::size_of::<libc::c_int>() as libc::c_uint;
// VALUE_LEN is one native int, so the CMSG_SPACE arithmetic fits.
const CONTROL_LEN: usize = unsafe { libc::CMSG_SPACE(VALUE_LEN) } as usize;

#[repr(C)]
struct AlignedControl {
    alignment: [libc::cmsghdr; 0],
    bytes: [u8; CONTROL_LEN],
}

pub(super) fn send(
    socket: &UdpSocket,
    peer: SocketAddr,
    bytes: &[u8],
    hop_limit: NonZeroU8,
) -> io::Result<UdpCopyOutcome> {
    // Keep the selected sockaddr, including its scope. Linux sends mapped
    // peers through its IPv4 UDP path even when the socket is dual-stack.
    let (level, kind) = if peer.ip().to_canonical().is_ipv6() {
        (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT)
    } else {
        (libc::IPPROTO_IP, libc::IP_TTL)
    };
    let mut control = AlignedControl {
        alignment: [],
        bytes: [0; CONTROL_LEN],
    };
    let value = libc::c_int::from(hop_limit.get()).to_ne_bytes();
    // The aligned buffer has CMSG_SPACE bytes, enough for this header and
    // value. Field writes leave all existing padding initialized.
    unsafe {
        let header = control.bytes.as_mut_ptr().cast::<libc::cmsghdr>();
        (&raw mut (*header).cmsg_len).write(libc::CMSG_LEN(VALUE_LEN) as _);
        (&raw mut (*header).cmsg_level).write(level);
        (&raw mut (*header).cmsg_type).write(kind);
        libc::CMSG_DATA(header).copy_from_nonoverlapping(value.as_ptr(), value.len());
    }
    let destination = SockAddr::from(peer);
    let payload = [IoSlice::new(bytes)];
    let message = MsgHdr::new()
        .with_addr(&destination)
        .with_buffers(&payload)
        .with_control(&control.bytes);
    let sent = SockRef::from(socket).sendmsg(&message, libc::MSG_DONTWAIT)?;
    if sent != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "incomplete UDP datagram send",
        ));
    }
    Ok(UdpCopyOutcome::Accepted)
}
