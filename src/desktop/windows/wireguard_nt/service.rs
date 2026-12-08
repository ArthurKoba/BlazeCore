use std::{io, mem, os::windows::io::AsRawHandle, ptr, sync::OnceLock};

use tokio::net::windows::named_pipe::NamedPipeClient;
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::{
    Foundation::{
        ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_SPECIFIC_ERROR,
    },
    System::{
        Pipes::GetNamedPipeServerProcessId,
        Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
            RegisterServiceCtrlHandlerExW, SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
            SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
            SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
            SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STATUS_PROCESS,
            SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
            SetServiceStatus, StartServiceCtrlDispatcherW,
        },
    },
};

use super::{pipe, server};

pub(super) const NAME: &str = "BlazeCoreNativeGuard";

struct Service {
    sid: String,
    stop: CancellationToken,
}

static SERVICE: OnceLock<Service> = OnceLock::new();

pub(crate) fn run(sid: &str) -> io::Result<()> {
    let sid = pipe::canonical_sid(sid)?;
    SERVICE
        .set(Service {
            sid,
            stop: CancellationToken::new(),
        })
        .map_err(|_| io::Error::other("Windows native guard service already initialized"))?;
    let mut name = wide(NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    // A panic must never unwind across the Windows dispatcher callback.
    let _ = std::panic::catch_unwind(|| {
        let Some(service) = SERVICE.get() else { return };
        let name = wide(NAME);
        let handle =
            unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control), ptr::null()) };
        if handle.is_null() {
            return;
        }
        let result = serve(service, handle);
        let _ = report(handle, SERVICE_STOPPED, 0, result.is_err());
    });
}

fn serve(service: &Service, handle: SERVICE_STATUS_HANDLE) -> io::Result<()> {
    report(handle, SERVICE_START_PENDING, 0, false)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    runtime.block_on(async {
        verify_configuration(&service.sid)?;
        let identity = super::identity::Identity::current()?;
        identity.verify_current()?;
        let generation = server::recover().await?;
        let listener = pipe::listen(pipe::NAME, &service.sid, true)?;
        report(
            handle,
            SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
            false,
        )?;
        let task = server::run(listener, generation, service.stop.clone(), || {
            pipe::listen(pipe::NAME, &service.sid, false)
        });
        tokio::pin!(task);
        tokio::select! {
            _result = &mut task => _result,
            _ = service.stop.cancelled() => {
                let status = report(handle, SERVICE_STOP_PENDING, 0, false);
                task.await.and(status)
            }
        }
    })
}

unsafe extern "system" fn control(
    code: u32,
    _event: u32,
    _data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Some(service) = SERVICE.get() {
                service.stop.cancel();
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn report(handle: SERVICE_STATUS_HANDLE, state: u32, accepts: u32, failed: bool) -> io::Result<()> {
    let pending = matches!(state, SERVICE_START_PENDING | SERVICE_STOP_PENDING);
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accepts,
        dwWin32ExitCode: if failed {
            ERROR_SERVICE_SPECIFIC_ERROR
        } else {
            0
        },
        dwServiceSpecificExitCode: u32::from(failed),
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { 15_000 } else { 0 },
    };
    if unsafe { SetServiceStatus(handle, &status) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

struct Handle(SC_HANDLE);

impl Handle {
    fn checked(raw: SC_HANDLE) -> io::Result<Self> {
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(raw))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

/// An absent service permits the existing direct launch. A registered service owns capture.
pub(in crate::desktop::windows) fn running_pid() -> io::Result<Option<u32>> {
    let manager =
        Handle::checked(unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) })?;
    let name = wide(NAME);
    let raw = unsafe { OpenServiceW(manager.0, name.as_ptr(), SERVICE_QUERY_STATUS) };
    let service = match Handle::checked(raw) {
        Ok(service) => service,
        Err(error) if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0;
    let result = unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            (&raw mut status).cast(),
            mem::size_of_val(&status) as u32,
            &mut needed,
        )
    };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    if status.dwCurrentState != SERVICE_RUNNING || status.dwProcessId == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "BlazeCoreNativeGuard is installed but not running",
        ));
    }
    Ok(Some(status.dwProcessId))
}

pub(super) fn verify_peer(pipe: &NamedPipeClient, expected: u32) -> io::Result<()> {
    let mut actual = 0;
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut actual) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "BlazeCore TUN pipe belongs to a different process",
        ));
    }
    Ok(())
}

pub(super) fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}

fn verify_configuration(operator: &str) -> io::Result<()> {
    use windows_sys::Win32::System::Services::*;
    let manager =
        Handle::checked(unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) })?;
    let service = Handle::checked(unsafe {
        OpenServiceW(manager.0, wide(NAME).as_ptr(), SERVICE_QUERY_CONFIG)
    })?;
    let mut needed = 0;
    unsafe { QueryServiceConfigW(service.0, ptr::null_mut(), 0, &mut needed) };
    if needed == 0 || needed > 65536 {
        return Err(io::Error::last_os_error());
    }
    let mut data = vec![0u64; (needed as usize).div_ceil(8)];
    if unsafe { QueryServiceConfigW(service.0, data.as_mut_ptr().cast(), needed, &mut needed) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let config = unsafe { &*data.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
    let expected = format!(
        "\"{}\" windows-native-guard-service {}",
        super::loader::system_directory()?
            .join("blazecore.exe")
            .display(),
        operator
    );
    if config.dwServiceType != SERVICE_WIN32_OWN_PROCESS
        || config.dwStartType != SERVICE_AUTO_START
        || read_string(config.lpBinaryPathName)? != expected
        || read_string(config.lpServiceStartName)? != "LocalSystem"
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "native guard SCM configuration differs from the protected service contract",
        ));
    }
    let mut sid = SERVICE_SID_INFO::default();
    if unsafe {
        QueryServiceConfig2W(
            service.0,
            SERVICE_CONFIG_SERVICE_SID_INFO,
            (&raw mut sid).cast(),
            mem::size_of_val(&sid) as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    if sid.dwServiceSidType != SERVICE_SID_TYPE_UNRESTRICTED {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "native guard service SID must be enabled",
        ));
    }
    Ok(())
}
fn read_string(value: *const u16) -> io::Result<String> {
    if value.is_null() {
        return Err(io::Error::other("missing SCM string"));
    }
    let mut len = 0;
    while len < 32768 && unsafe { *value.add(len) } != 0 {
        len += 1;
    }
    if len == 32768 {
        return Err(io::Error::other("SCM string exceeds limit"));
    }
    String::from_utf16(unsafe { std::slice::from_raw_parts(value, len) }).map_err(io::Error::other)
}
