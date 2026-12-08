//! Reduced Linux profile attachment to the common portable IP packet plane.
use super::{TunShutdown, TunTask, device::unix::UnixPacketIo, report_startup, spawn_tun_task};
use crate::{config::ResolvedTunConfig, ip_stack::wake::Wake};
use std::{io, os::fd::OwnedFd};

pub(crate) async fn start_raw_tun(fd: OwnedFd, config: ResolvedTunConfig) -> io::Result<TunTask> {
    let handle = config
        .packet_port
        .clone()
        .ok_or_else(|| io::Error::other("raw IP packet port is not prepared"))?;
    let device = UnixPacketIo::attach(
        fd,
        config.mtu,
        config.packet_information.unwrap_or(false),
        false,
    )?;
    spawn_tun_task(TunShutdown::Managed, move |shutdown, ready| async move {
        let mut ready = Some(ready);
        let result =
            crate::packet_router::tun::run(device, handle, Wake::new()?, shutdown, &mut ready)
                .await;
        report_startup(result, ready)
    })
    .await
}
