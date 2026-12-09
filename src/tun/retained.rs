use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::fd::OwnedFd;

pub(crate) struct RetainedDevice {
    fd: OwnedFd,
    pub(super) offload: bool,
}

impl RetainedDevice {
    #[cfg(target_os = "linux")]
    pub(crate) fn create(name: &str, requested_offload: Option<bool>) -> io::Result<Self> {
        let create = |offload: bool| -> io::Result<Self> {
            // EXCL prevents accidentally attaching to a device created after preflight.
            let flags = libc::IFF_TUN
                | libc::IFF_NO_PI
                | libc::IFF_TUN_EXCL
                | if offload { libc::IFF_VNET_HDR } else { 0 };
            let fd = super::device::unix::open_linux_tun(name, flags)?;
            if offload {
                super::offload::configure(fd.as_raw_fd())?;
            }
            Ok(Self { fd, offload })
        };
        match create(requested_offload.unwrap_or(true)) {
            Err(error) if requested_offload.is_none() => {
                log::warn!("Managed TUN offload unavailable: {error}; trying ordinary packets");
                create(false)
            }
            result => result,
        }
    }

    pub(super) fn duplicate(&self) -> io::Result<OwnedFd> {
        self.fd.try_clone()
    }
}
