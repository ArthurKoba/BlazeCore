//! Attach the raw-IP relay to a caller-provisioned Linux TUN descriptor.

use std::{
    ffi::{CStr, CString},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
};

use tokio::io::{Interest, unix::AsyncFd};

use crate::{config::raw_tun::RawTunnelPlan, socket_util::EgressSockets, wireguard::raw_runtime};

use super::{TunShutdown, TunTask, device::unix::UnixPacketIo, report_startup, spawn_tun_task};

pub(crate) async fn start_raw_tun(
    fd: OwnedFd,
    plan: RawTunnelPlan,
    egress: EgressSockets,
) -> io::Result<TunTask> {
    if !matches!(egress, EgressSockets::Standalone) {
        return Err(invalid(
            "stack: raw_ip requires standalone underlay sockets",
        ));
    }
    verify_device(&fd, &plan)?;
    let packets = UnixPacketIo::attach(fd, plan.device.mtu, false, false)?;
    // The adapter owns one stable descriptor for the whole registration.
    let packets = unsafe { AsyncFd::register_with_interest(packets, Interest::READABLE) }?;
    spawn_tun_task(TunShutdown::Managed, move |shutdown, ready| async move {
        let mut ready = Some(ready);
        let result = raw_runtime::run(packets, plan, egress, shutdown, &mut ready).await;
        report_startup(result, ready)
    })
    .await
}

fn verify_device(fd: &OwnedFd, plan: &RawTunnelPlan) -> io::Result<()> {
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNGETIFF, &mut request) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let flags = i32::from(unsafe { request.ifr_ifru.ifru_flags });
    let required = libc::IFF_TUN | libc::IFF_NO_PI;
    let unsupported = libc::IFF_TAP | libc::IFF_VNET_HDR | libc::IFF_MULTI_QUEUE;
    if flags & required != required || flags & unsupported != 0 {
        return Err(invalid(
            "stack: raw_ip requires an unframed TUN without offload",
        ));
    }
    verify_namespace(fd)?;
    let name_bytes = request.ifr_name.map(|byte| byte as u8);
    let name = CStr::from_bytes_until_nul(&name_bytes)
        .map_err(|_| invalid("invalid inherited TUN interface name"))?;
    verify_underlay(name, plan.device.bind_interface.as_deref())?;
    if mtu(&mut request)? != i32::from(plan.device.mtu) {
        return Err(invalid(
            "inherited TUN MTU differs from the configured raw IP tunnel MTU",
        ));
    }
    if !crate::socket_policy::local_address(plan.local, Some(name))? {
        return Err(invalid(
            "the raw IP tunnel address is not assigned to the inherited TUN",
        ));
    }
    Ok(())
}

fn verify_namespace(fd: &OwnedFd) -> io::Result<()> {
    let namespace = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNGETDEVNETNS) };
    if namespace < 0 {
        return Err(io::Error::last_os_error());
    }
    // TUNGETDEVNETNS returns one owned close-on-exec namespace descriptor.
    let namespace = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(namespace) });
    let device = namespace.metadata()?;
    let current = std::fs::metadata("/proc/thread-self/ns/net")?;
    if (device.dev(), device.ino()) != (current.dev(), current.ino()) {
        return Err(invalid(
            "inherited TUN belongs to another network namespace",
        ));
    }
    Ok(())
}

fn verify_underlay(tun_name: &CStr, interface: Option<&str>) -> io::Result<()> {
    let underlay = interface
        .and_then(|interface| CString::new(interface).ok())
        .filter(|interface| !interface.as_bytes().is_empty())
        .ok_or_else(|| invalid("invalid raw WireGuard underlay interface"))?;
    if underlay.as_c_str() == tun_name {
        return Err(invalid(
            "raw WireGuard underlay must use a separate interface",
        ));
    }
    if unsafe { libc::if_nametoindex(underlay.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn mtu(request: &mut libc::ifreq) -> io::Result<i32> {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
    let request_ptr = std::ptr::from_mut(request);
    if unsafe {
        libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCGIFMTU as libc::Ioctl,
            request_ptr,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { request.ifr_ifru.ifru_mtu })
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
