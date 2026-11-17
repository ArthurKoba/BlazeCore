use std::{ffi::c_void, io, mem, ptr, time::Duration};

use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use windows_sys::Win32::{
    Foundation::{ERROR_PIPE_BUSY, ERROR_PIPE_NOT_CONNECTED, INVALID_HANDLE_VALUE, LocalFree},
    Security::{
        Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
            SDDL_REVISION_1,
        },
        SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA,
        OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE,
    },
};

use super::{protocol, service::wide};

pub(super) const NAME: &str = r"\\.\pipe\BlazeCore.Tun.v1";

// Data read/write, read attributes, synchronize. Excludes FILE_CREATE_PIPE_INSTANCE.
const ACCESS: u32 = FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

/// Accepts only the canonical Windows SID spelling before embedding it in the ACL.
pub(super) fn canonical_sid(sid: &str) -> io::Result<String> {
    if !sid.starts_with("S-1-5-21-")
        || sid.split('-').count() != 8
        || !sid.split('-').skip(4).all(canonical_component)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected the SID of a local or domain user",
        ));
    }
    let input = wide(sid);
    let mut parsed = Local(ptr::null_mut());
    if unsafe { ConvertStringSidToSidW(input.as_ptr(), &mut parsed.0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sid.to_owned())
}

fn canonical_component(value: &str) -> bool {
    value
        .parse::<u32>()
        .is_ok_and(|number| number.to_string() == value)
}

pub(super) fn listen(name: &str, sid: &str, first: bool) -> io::Result<NamedPipeServer> {
    // LocalSystem owns the pipe; only the configured operator can open the client endpoint.
    let sddl = wide(&format!("D:P(A;;GA;;;SY)(A;;0x{ACCESS:08X};;;{sid})"));
    let mut descriptor = Local(ptr::null_mut());
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor.0,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut security = SECURITY_ATTRIBUTES {
        nLength: mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // CreateNamedPipe copies the descriptor before returning.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(name, (&raw mut security).cast())
    }
}

pub(super) async fn open_when_idle(name: &str) -> io::Result<NamedPipeClient> {
    // On a quick reconnect, the service may still be releasing the previous adapter.
    protocol::timeout(protocol::CONTROL_TIMEOUT, async {
        loop {
            match open(name) {
                Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                result => return result,
            }
        }
    })
    .await
}

fn open(name: &str) -> io::Result<NamedPipeClient> {
    let name = wide(name);
    let raw = unsafe {
        CreateFileW(
            name.as_ptr(),
            ACCESS,
            0,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // Tokio takes ownership of this overlapped handle.
    unsafe { NamedPipeClient::from_raw_handle(raw) }
}

pub(super) fn disconnect(pipe: &NamedPipeServer) -> io::Result<()> {
    match pipe.disconnect() {
        Err(error) if error.raw_os_error() == Some(ERROR_PIPE_NOT_CONNECTED as i32) => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operator_sid_is_numeric_and_has_no_acl_syntax() {
        assert!(canonical_sid("S-1-5-21-42-43-44-1001").is_ok());
        for other in [
            "IU",
            "S-1-5-18",
            "S-1-5-21-42-43-44-0001",
            "S-1-5-21-42-43-44-0)(A;;GA;;;WD)",
        ] {
            assert!(canonical_sid(other).is_err());
        }
        assert_eq!(ACCESS & 4, 0);
    }

    #[tokio::test]
    async fn reconnect_waits_until_the_previous_pipe_is_released() {
        let name = format!(r"\\.\pipe\BlazeCore.Tun.Reconnect.{}", std::process::id());
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&name)
            .unwrap();
        let previous = open(&name).unwrap();
        server.connect().await.unwrap();
        assert_eq!(
            open(&name).unwrap_err().raw_os_error(),
            Some(ERROR_PIPE_BUSY as i32)
        );

        let opened = open_when_idle(&name);
        let release = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(previous);
            let next = ServerOptions::new().create(&name).unwrap();
            drop(server);
            next.connect().await.unwrap();
        };
        let (client, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(opened, release)
        })
        .await
        .unwrap();
        assert!(client.is_ok());
    }
}
