//! Platform handoff for the packet-driven mobile TUN.

use std::{io, sync::Arc};

#[cfg(any(target_os = "android", all(test, unix, feature = "ffi")))]
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

use tokio::sync::oneshot;

use crate::{
    config::ResolvedTunConfig,
    ip_stack::{
        packet_io::PacketIo,
        wake::{Wake, WakeReceiver},
    },
    resolver::Resolver,
};

#[cfg(any(
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
use super::device::packet_flow::PacketFlowDevice;
#[cfg(any(target_os = "android", all(test, unix, feature = "ffi")))]
use super::device::unix::UnixPacketIo;
use super::{StackConfig, TcpStackDirect, proxy_selector, relay_tun};

#[cfg(any(target_os = "android", all(test, unix, feature = "ffi")))]
pub(crate) fn duplicate_mobile_tun_fd(fd: RawFd) -> io::Result<OwnedFd> {
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(io::Error::last_os_error());
    }
    // F_DUPFD_CLOEXEC transferred a new descriptor to this process.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
}

#[cfg(any(target_os = "android", all(test, unix, feature = "ffi")))]
pub(crate) async fn run_mobile_tun_fd(
    config: ResolvedTunConfig,
    fd: OwnedFd,
    shutdown: oneshot::Receiver<()>,
    resolver: Arc<dyn Resolver>,
) -> io::Result<()> {
    run_attached(config, shutdown, resolver, |mtu| {
        let device = UnixPacketIo::attach(fd, mtu, false, false)?;
        Ok((device, Wake::new()?))
    })
    .await
}

#[cfg(any(
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
pub(crate) async fn run_packet_flow(
    config: ResolvedTunConfig,
    mut device: PacketFlowDevice,
    shutdown: oneshot::Receiver<()>,
    resolver: Arc<dyn Resolver>,
) -> io::Result<()> {
    run_attached(config, shutdown, resolver, |_| {
        let wake = device.take_wake();
        Ok((device, wake))
    })
    .await
}

async fn run_attached<D: PacketIo>(
    config: ResolvedTunConfig,
    shutdown: oneshot::Receiver<()>,
    resolver: Arc<dyn Resolver>,
    attach: impl FnOnce(u16) -> io::Result<(D, (Wake, WakeReceiver))>,
) -> io::Result<()> {
    let selector = proxy_selector(&config, resolver.clone())?;
    let stack = StackConfig::from(&config);
    stack.resource_limits.validate()?;
    let (device, wake) = attach(stack.mtu)?;
    let worker = TcpStackDirect::with_device_and_wake(device, stack.clone(), None, wake)?;
    relay_tun(worker, stack, selector, resolver, shutdown, &mut None).await
}
