use std::{io, num::NonZeroU32, os::windows::io::AsRawSocket};

use crate::socket_policy::WindowsSocketPolicy;

use windows_sys::Win32::{
    Foundation::ERROR_SUCCESS,
    NetworkManagement::{
        IpHelper::{ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex},
        Ndis::{IF_MAX_STRING_SIZE, NET_LUID_LH},
    },
    Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET_ERROR, WSAGetLastError,
        setsockopt,
    },
};

pub(super) fn bind_tcp(
    socket: &tokio::net::TcpSocket,
    ipv6: bool,
    interface: Option<&str>,
    local: bool,
    policy: Option<&WindowsSocketPolicy>,
) -> io::Result<()> {
    bind_selected(
        socket,
        ipv6,
        interface.map(interface_index).transpose()?,
        local,
        policy,
    )
}

pub(super) fn bind_udp(
    socket: &socket2::Socket,
    ipv6: bool,
    interface: Option<&str>,
    local: bool,
    policy: Option<&WindowsSocketPolicy>,
) -> io::Result<()> {
    let index = interface.map(interface_index).transpose()?;
    if ipv6 {
        bind_selected(socket, true, index, local, policy)?;
    }
    // Every IPv6 UDP socket from socket_util is dual-stack.
    bind_selected(socket, false, index, local, policy)
}

fn bind_selected(
    socket: &impl AsRawSocket,
    ipv6: bool,
    explicit: Option<NonZeroU32>,
    local: bool,
    policy: Option<&WindowsSocketPolicy>,
) -> io::Result<()> {
    let index = match policy {
        Some(policy) => Some(policy.socket_index(explicit, ipv6, local)?),
        None => explicit,
    };
    if let Some(index) = index {
        bind_unicast(socket, ipv6, index)?;
    }
    Ok(())
}

fn interface_index(alias: &str) -> io::Result<NonZeroU32> {
    let mut wide = [0; IF_MAX_STRING_SIZE as usize + 1];
    let mut length = 0;
    for unit in alias.encode_utf16() {
        if unit == 0 || length == IF_MAX_STRING_SIZE as usize {
            return Err(invalid_alias());
        }
        wide[length] = unit;
        length += 1;
    }
    if length == 0 {
        return Err(invalid_alias());
    }
    let mut luid = NET_LUID_LH::default();
    check(unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) })?;
    let mut index = 0;
    check(unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) })?;
    NonZeroU32::new(index)
        .ok_or_else(|| io::Error::other("Windows returned a null interface index"))
}

fn invalid_alias() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid Windows network interface alias",
    )
}

fn bind_unicast(socket: &impl AsRawSocket, ipv6: bool, index: NonZeroU32) -> io::Result<()> {
    let (level, option, index) = if ipv6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index.get())
    } else {
        (IPPROTO_IP, IP_UNICAST_IF, index.get().to_be())
    };
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            level,
            option,
            (&raw const index).cast(),
            size_of::<u32>() as i32,
        )
    };
    if result == SOCKET_ERROR {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

fn check(status: u32) -> io::Result<()> {
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

#[cfg(test)]
mod tests;
