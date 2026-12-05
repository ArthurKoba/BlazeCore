use std::ffi::OsStr;
use std::io;
use std::iter::once;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null;

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, GetLastError, SetLastError, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Console::{
    CTRL_C_EVENT, GenerateConsoleCtrlEvent, GetConsoleProcessList, SetConsoleCtrlHandler,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, OpenJobObjectW,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_CONSOLE, CREATE_SUSPENDED, CreateProcessW, GetCurrentProcess, GetExitCodeProcess,
    GetStartupInfoW, PROCESS_INFORMATION, ResumeThread, STARTF_USESHOWWINDOW, STARTUPINFOW,
    TerminateProcess, WaitForSingleObject,
};

use super::Process;

const PROFILED_SHUTDOWN_WORKER: &str = "anti_dpi::windows_console::profiled_shutdown_worker";
const PROBE_INTERRUPTION_WORKER: &str = "anti_dpi::windows_console::probe_interruption_worker";
// Distinguish a completed fixture from libtest matching no tests.
const WORKER_SUCCESS: i32 = 42;
const SW_HIDE: u16 = 0;
const JOB_OBJECT_QUERY: u32 = 0x0004;

pub(super) async fn run_worker() {
    launch_worker(PROFILED_SHUTDOWN_WORKER).await;
}

pub(super) async fn run_probe_worker() {
    launch_worker(PROBE_INTERRUPTION_WORKER).await;
}

async fn launch_worker(worker: &'static str) {
    tokio::task::spawn_blocking(move || run_in_new_console(worker))
        .await
        .expect("Windows console worker launcher panicked")
        .expect("Windows console worker failed");
}

fn run_in_new_console(worker: &str) -> io::Result<()> {
    let executable = std::env::current_exe()?;
    let path: Vec<u16> = executable
        .as_os_str()
        .encode_wide()
        .chain(once(0))
        .collect();
    let mut command: Vec<u16> = once(u16::from(b'"'))
        .chain(executable.as_os_str().encode_wide())
        .chain(format!("\" --ignored --exact {worker}").encode_utf16())
        .chain(once(0))
        .collect();
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        dwFlags: STARTF_USESHOWWINDOW,
        wShowWindow: SW_HIDE,
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    // The UTF-16 buffers and process structures remain valid through CreateProcessW.
    check(unsafe {
        CreateProcessW(
            path.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_NEW_CONSOLE | CREATE_SUSPENDED,
            null(),
            null(),
            &startup,
            &mut info,
        )
    })?;
    // Successful creation transfers these two handles to the caller.
    let worker = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
    let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread) };
    let _job = own_suspended_worker(&worker, info.dwProcessId)?;
    if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
        return Err(io::Error::last_os_error());
    }
    // The job drops on every return path, including timeout, and owns the worker's descendants.
    match unsafe { WaitForSingleObject(worker.as_raw_handle(), 30_000) } {
        WAIT_OBJECT_0 => {}
        WAIT_TIMEOUT => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Windows console worker timed out",
            ));
        }
        _ => return Err(io::Error::last_os_error()),
    }
    let mut status = 0;
    check(unsafe { GetExitCodeProcess(worker.as_raw_handle(), &mut status) })?;
    if status != WORKER_SUCCESS as u32 {
        return Err(io::Error::other(format!(
            "Windows console worker exited with code {status}"
        )));
    }
    Ok(())
}

fn own_suspended_worker(worker: &OwnedHandle, pid: u32) -> io::Result<OwnedHandle> {
    let attach = || {
        let job = kill_on_close_job(pid)?;
        check(unsafe { AssignProcessToJobObject(job.as_raw_handle(), worker.as_raw_handle()) })?;
        Ok(job)
    };
    let result = attach();
    if let Err(error) = &result {
        // The worker never ran. Terminate and reap only this held process.
        check(unsafe { TerminateProcess(worker.as_raw_handle(), 1) })?;
        if unsafe { WaitForSingleObject(worker.as_raw_handle(), 2_000) } != WAIT_OBJECT_0 {
            return Err(io::Error::other(format!(
                "failed to reap unassigned Windows console worker after {error}"
            )));
        }
    }
    result
}

fn job_name(pid: u32) -> Vec<u16> {
    format!("Local\\BlazeCoreProfiledShutdown-{pid}")
        .encode_utf16()
        .chain(once(0))
        .collect()
}

fn kill_on_close_job(pid: u32) -> io::Result<OwnedHandle> {
    let name = job_name(pid);
    // The launcher alone owns the noninheritable handle and refuses pre-existing jobs.
    let handle = unsafe {
        SetLastError(0);
        CreateJobObjectW(null(), name.as_ptr())
    };
    let status = unsafe { GetLastError() };
    if handle.is_null() {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let job = unsafe { OwnedHandle::from_raw_handle(handle) };
    if status == ERROR_ALREADY_EXISTS {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    check(unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    })?;
    Ok(job)
}

fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[tokio::test]
#[ignore = "launches in the private console created by its parent test"]
async fn profiled_shutdown_worker() {
    if !prepare_worker(PROFILED_SHUTDOWN_WORKER) {
        return;
    }
    super::diagnostics::assert_profiled_shutdown(signal_profiled_process).await;
    std::process::exit(WORKER_SUCCESS);
}

#[tokio::test]
#[ignore = "launches in the private console created by its parent test"]
async fn probe_interruption_worker() {
    if !prepare_worker(PROBE_INTERRUPTION_WORKER) {
        return;
    }
    super::probe_api::assert_probe_cli_interrupted(signal_ctrl_c).await;
    std::process::exit(WORKER_SUCCESS);
}

fn prepare_worker(worker: &str) -> bool {
    // Broad libtest runs of ignored tests are never allowed to signal their own console.
    if !std::env::args_os()
        .skip(1)
        .eq(["--ignored", "--exact", worker].map(OsStr::new))
    {
        return false;
    }
    let mut startup = STARTUPINFOW::default();
    unsafe { GetStartupInfoW(&mut startup) };
    assert!(startup.dwFlags & STARTF_USESHOWWINDOW != 0);
    assert_eq!(startup.wShowWindow, SW_HIDE);
    require_launcher_job().unwrap();
    require_console_members(&[std::process::id()]);
    // A child inherits the caller's Ctrl+C ignore state. Enable it before creating BlazeCore.
    check(unsafe { SetConsoleCtrlHandler(None, 0) }).unwrap();
    true
}

fn require_launcher_job() -> io::Result<()> {
    let name = job_name(std::process::id());
    let handle = unsafe { OpenJobObjectW(JOB_OBJECT_QUERY, 0, name.as_ptr()) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // Release the query handle before starting the fixture so only the launcher owns cleanup.
    let job = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut member = 0;
    check(unsafe { IsProcessInJob(GetCurrentProcess(), job.as_raw_handle(), &mut member) })?;
    if member == 0 {
        return Err(io::Error::other(
            "Windows console worker is outside its launcher job",
        ));
    }
    Ok(())
}

fn signal_profiled_process(process: &mut Process) {
    assert!(process.child.try_wait().unwrap().is_none());
    signal_ctrl_c(process.child.id());
}

fn signal_ctrl_c(child_pid: u32) {
    check(unsafe { SetConsoleCtrlHandler(None, 1) }).unwrap();
    require_console_members(&[std::process::id(), child_pid]);
    // Windows can broadcast Ctrl+C only to the caller's whole console. The caller is the
    // isolated worker and the preceding inventory excludes every process except its child.
    check(unsafe { GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0) }).unwrap();
}

fn require_console_members(expected: &[u32]) {
    let mut pids = [0; 3];
    // The array has room for the two owned processes and one unexpected member.
    let count = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
    assert_eq!(
        count as usize,
        expected.len(),
        "unexpected Windows console membership"
    );
    assert!(
        expected
            .iter()
            .all(|pid| pids[..count as usize].contains(pid)),
        "unexpected Windows console process IDs"
    );
}
