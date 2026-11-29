use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

pub(crate) fn duplicate_tun_fd(fd: RawFd) -> io::Result<OwnedFd> {
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(io::Error::last_os_error());
    }
    // The successful fcntl returned a new descriptor owned by this caller.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
}

pub(super) fn resolve_tun_fd(
    numeric: Option<RawFd>,
    owned: Option<OwnedFd>,
) -> io::Result<Option<OwnedFd>> {
    match (numeric, owned) {
        (Some(_), Some(_)) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a transferred TUN descriptor cannot be combined with a numeric descriptor",
        )),
        (Some(fd), None) => duplicate_tun_fd(fd).map(Some),
        (None, owned) => Ok(owned),
    }
}
