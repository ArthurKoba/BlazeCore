//! Linux profile attachment to the common portable IP packet plane.
use super::{
    TunShutdown, TunTask,
    device::unix::{UnixPacketIo, open_linux_tun},
    report_startup, spawn_tun_task,
};
use crate::{config::ResolvedTunConfig, ip_stack::wake::Wake};
use std::{ffi::CString, io, os::fd::OwnedFd};

fn open_named_bridge(config: &ResolvedTunConfig) -> io::Result<OwnedFd> {
    let name = config
        .device_name
        .as_deref()
        .ok_or_else(|| io::Error::other("packet bridge is missing its configured TUN name"))?;
    let c_name = CString::new(name)?;
    let link_index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if link_index == 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = open_linux_tun(name, libc::IFF_TUN | libc::IFF_NO_PI)?;
    if unsafe { libc::if_nametoindex(c_name.as_ptr()) } != link_index {
        return Err(io::Error::other(
            "packet bridge interface changed during attachment",
        ));
    }
    Ok(fd)
}

pub(crate) async fn start_raw_tun(
    fd: Option<OwnedFd>,
    config: ResolvedTunConfig,
) -> io::Result<TunTask> {
    let handle = config
        .packet_port
        .clone()
        .ok_or_else(|| io::Error::other("raw IP packet port is not prepared"))?;
    let fd = match fd {
        Some(fd) => fd,
        None if config.linux_packet_bridge => open_named_bridge(&config)?,
        None => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "stack: raw_ip requires an explicitly inherited TUN descriptor",
            ));
        }
    };
    let device = UnixPacketIo::attach(
        fd,
        config.mtu,
        config.packet_information.unwrap_or(false),
        false,
    )?;
    device.verify_packet_bridge(&config)?;
    spawn_tun_task(TunShutdown::Managed, move |shutdown, ready| async move {
        let mut ready = Some(ready);
        let result =
            crate::packet_router::tun::run(device, handle, Wake::new()?, shutdown, &mut ready)
                .await;
        report_startup(result, ready)
    })
    .await
}
