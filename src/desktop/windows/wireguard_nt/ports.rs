//! Reject every existing binding after the reservation transaction and before driver UP.
use std::{
    io,
    mem::{offset_of, size_of},
};
use windows_sys::Win32::{
    Foundation::ERROR_INSUFFICIENT_BUFFER,
    NetworkManagement::IpHelper::*,
    Networking::WinSock::{AF_INET, AF_INET6},
};
pub(super) fn verify_unbound(ports: &[u16]) -> io::Result<()> {
    verify_family(ports, AF_INET as u32, false)?;
    verify_family(ports, AF_INET6 as u32, true)
}
fn verify_family(ports: &[u16], family: u32, v6: bool) -> io::Result<()> {
    let mut size = 0;
    let code = unsafe {
        GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            family,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if code != ERROR_INSUFFICIENT_BUFFER {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    for _ in 0..3 {
        if size == 0 || size > 4 * 1024 * 1024 {
            return Err(io::Error::other(
                "UDP binding table exceeds native guard bounds",
            ));
        }
        let mut data = vec![0u64; (size as usize).div_ceil(8)];
        let capacity = data.len() * 8;
        let code = unsafe {
            GetExtendedUdpTable(
                data.as_mut_ptr().cast(),
                &mut size,
                0,
                family,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if code == ERROR_INSUFFICIENT_BUFFER {
            continue;
        }
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let count = unsafe { *data.as_ptr().cast::<u32>() } as usize;
        let (offset, stride) = if v6 {
            (
                offset_of!(MIB_UDP6TABLE_OWNER_PID, table),
                size_of::<MIB_UDP6ROW_OWNER_PID>(),
            )
        } else {
            (
                offset_of!(MIB_UDPTABLE_OWNER_PID, table),
                size_of::<MIB_UDPROW_OWNER_PID>(),
            )
        };
        if offset + count * stride > size as usize || size as usize > capacity {
            return Err(io::Error::other("invalid UDP binding table"));
        }
        for index in 0..count {
            let row = unsafe { data.as_ptr().cast::<u8>().add(offset + index * stride) };
            let port = if v6 {
                unsafe { (*row.cast::<MIB_UDP6ROW_OWNER_PID>()).dwLocalPort }
            } else {
                unsafe { (*row.cast::<MIB_UDPROW_OWNER_PID>()).dwLocalPort }
            };
            if ports.contains(&u16::from_be(port as u16)) {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "reserved native UDP port already has a binding while all owned adapters are DOWN",
                ));
            }
        }
        return Ok(());
    }
    Err(io::Error::other(
        "UDP binding table did not stabilize within the native guard budget",
    ))
}
