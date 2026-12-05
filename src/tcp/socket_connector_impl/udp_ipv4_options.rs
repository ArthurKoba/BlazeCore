use std::io;

use blazecore_domain::endpoint::Ipv4OptionPadding;
use tokio::net::UdpSocket;

pub(super) fn set(socket: &UdpSocket, padding: Ipv4OptionPadding) -> io::Result<()> {
    let options = [1; Ipv4OptionPadding::MAX_BYTES as usize];
    set_native(socket, &options[..usize::from(padding.as_bytes())])
}

#[cfg(target_os = "linux")]
fn set_native(socket: &UdpSocket, options: &[u8]) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    // The existing socket and the initialized options slice are live for the call.
    let status = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_OPTIONS,
            options.as_ptr().cast(),
            options.len() as libc::socklen_t,
        )
    };
    if status == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn set_native(socket: &UdpSocket, options: &[u8]) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        IP_OPTIONS, IPPROTO_IP, SOCKET, SOCKET_ERROR, WSAGetLastError, setsockopt,
    };

    // The existing socket and the initialized options slice are live for the call.
    let status = unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            IPPROTO_IP,
            IP_OPTIONS,
            options.as_ptr(),
            options.len() as i32,
        )
    };
    if status == SOCKET_ERROR {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", windows)))]
fn set_native(_socket: &UdpSocket, _options: &[u8]) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "udp_ipv4_option_padding_bytes requires Windows or Linux",
    ))
}

#[cfg(all(test, any(target_os = "linux", windows)))]
pub(super) fn readback(socket: &UdpSocket) -> io::Result<Vec<u8>> {
    let mut buffer = [0; Ipv4OptionPadding::MAX_BYTES as usize];
    let len = get_native(socket, &mut buffer)?;
    buffer
        .get(..len)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| io::Error::other("invalid IPv4 options readback length"))
}

#[cfg(all(test, target_os = "linux"))]
fn get_native(socket: &UdpSocket, options: &mut [u8]) -> io::Result<usize> {
    use std::os::fd::AsRawFd;

    let mut len = options.len() as libc::socklen_t;
    // Both output arguments are valid for the duration of getsockopt.
    let status = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_OPTIONS,
            options.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if status == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(len as usize)
}

#[cfg(all(test, windows))]
fn get_native(socket: &UdpSocket, options: &mut [u8]) -> io::Result<usize> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        IP_OPTIONS, IPPROTO_IP, SOCKET, SOCKET_ERROR, WSAGetLastError, getsockopt,
    };

    let mut len = options.len() as i32;
    // Both output arguments are valid for the duration of getsockopt.
    let status = unsafe {
        getsockopt(
            socket.as_raw_socket() as SOCKET,
            IPPROTO_IP,
            IP_OPTIONS,
            options.as_mut_ptr(),
            &mut len,
        )
    };
    if status == SOCKET_ERROR {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(len as usize)
}
