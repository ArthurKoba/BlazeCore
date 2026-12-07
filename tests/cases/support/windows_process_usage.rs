//! Read-only process usage sampling for owned test children.

use std::io;
use std::mem::size_of;
use std::os::windows::io::{AsHandle, AsRawHandle};
use std::process::Child;

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::GetProcessTimes;

pub(super) struct ProcessUsage {
    pub(super) user_100ns: u64,
    pub(super) kernel_100ns: u64,
    pub(super) working_set_bytes: usize,
}

pub(super) fn sample(child: &Child) -> io::Result<ProcessUsage> {
    let handle = child.as_handle();
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // The child owns the borrowed handle, and each output points to a distinct FILETIME.
    let success = unsafe {
        GetProcessTimes(
            handle.as_raw_handle(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }

    const SIZE: u32 = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    let mut memory = PROCESS_MEMORY_COUNTERS {
        cb: SIZE,
        ..Default::default()
    };
    // The same handle remains live and the buffer matches the supplied size.
    let success = unsafe { K32GetProcessMemoryInfo(handle.as_raw_handle(), &mut memory, SIZE) };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(ProcessUsage {
        user_100ns: ticks(user),
        kernel_100ns: ticks(kernel),
        working_set_bytes: memory.WorkingSetSize,
    })
}

fn ticks(time: FILETIME) -> u64 {
    u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime)
}
