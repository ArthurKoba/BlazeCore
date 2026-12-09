//! Service-only socket identity; an ordinary user/admin SID cannot authorize crypto traffic.
use super::loader;
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io,
    io::Read,
    mem,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr,
    sync::Arc,
};
use windows_sys::Win32::System::SystemServices::{SE_GROUP_ENABLED, SE_GROUP_USE_FOR_DENY_ONLY};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{Authorization::*, *},
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Stamp {
    pub executable: [u8; 32],
    pub sid: String,
    pub app: Vec<u8>,
    pub descriptor: Vec<u8>,
}
#[derive(Clone)]
pub(super) struct Identity {
    pub app: Vec<u8>,
    pub descriptor: Vec<u8>,
    stamp: Stamp,
    _pins: Arc<Vec<(File, bool)>>,
}
impl Identity {
    pub(super) fn current() -> io::Result<Self> {
        let path = std::env::current_exe()?;
        if path != loader::system_directory()?.join("blazecore.exe") {
            return Err(invalid(
                "native guard executable must be protected blazecore.exe in System32",
            ));
        }
        let mut pins = Vec::new();
        let mut file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)?;
        verify_file(&file, false)?;
        if file.metadata()?.len() > 128 * 1024 * 1024 {
            return Err(invalid("native guard executable exceeds size limit"));
        }
        let mut hash = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
        let mut bytes = [0u8; 8192];
        loop {
            let n = file.read(&mut bytes)?;
            if n == 0 {
                break;
            }
            hash.update(&bytes[..n]);
        }
        let executable = hash.finish().as_ref().try_into().unwrap();
        pins.push((file, false));
        for parent in path.ancestors().skip(1) {
            let directory = pin_directory(parent)?;
            let volume_root = parent.parent().is_none();
            verify_file(&directory, volume_root)?;
            pins.push((directory, volume_root));
        }
        let sid = service_sid()?;
        verify_enabled(&sid)?;
        let descriptor = security_descriptor(&format!("D:P(A;;0x1;;;{sid})"))?;
        let wide: Vec<_> = path
            .as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain([0])
            .collect();
        let mut app = ptr::null_mut();
        wfp_check(unsafe {
            windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmGetAppIdFromFileName0(wide.as_ptr(),&mut app)
        })?;
        if app.is_null() {
            return Err(invalid("missing native guard AppID"));
        }
        let value = unsafe { &*app };
        let app_bytes =
            unsafe { std::slice::from_raw_parts(value.data, value.size as usize) }.to_vec();
        let mut memory = app.cast();
        unsafe {
            windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmFreeMemory0(
                &mut memory,
            )
        };
        let stamp = Stamp {
            executable,
            sid,
            app: app_bytes.clone(),
            descriptor: descriptor.clone(),
        };
        Ok(Self {
            app: app_bytes,
            descriptor,
            stamp,
            _pins: Arc::new(pins),
        })
    }
    pub(super) fn stamp(&self) -> io::Result<Vec<u8>> {
        serde_json::to_vec(&self.stamp).map_err(io::Error::other)
    }
    pub(super) fn verify_current(&self) -> io::Result<()> {
        verify_enabled(&self.stamp.sid)?;
        for (file, volume_root) in self._pins.iter() {
            verify_file(file, *volume_root)?;
        }
        Ok(())
    }
}

fn pin_directory(path: &std::path::Path) -> io::Result<File> {
    // Deny deletion or renaming of the directory itself. Journal replacement
    // needs write sharing on the parent even after the staging file is closed.
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

#[cfg(test)]
#[test]
fn pinned_directory_allows_journal_rename_without_allowing_directory_rename() -> io::Result<()> {
    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().join("guard");
    std::fs::create_dir(&directory)?;
    let pin = pin_directory(&directory)?;

    let staging = directory.join("journal.new");
    let journal = directory.join("journal.json");
    std::fs::write(&staging, b"record")?;
    std::fs::rename(&staging, &journal)?;
    assert_eq!(std::fs::read(&journal)?, b"record");
    assert!(std::fs::rename(directory, temporary.path().join("renamed")).is_err());
    drop(pin);
    Ok(())
}
struct Local(*mut core::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}
fn wfp_check(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}
fn sid_string(sid: PSID) -> io::Result<String> {
    let mut output = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut output) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _memory = Local(output.cast());
    let mut len = 0;
    while len < 256 && unsafe { *output.add(len) } != 0 {
        len += 1;
    }
    if len == 256 {
        return Err(invalid("SID exceeds identity bound"));
    }
    String::from_utf16(unsafe { std::slice::from_raw_parts(output, len) })
        .map_err(|_| invalid("invalid service SID"))
}
fn service_sid() -> io::Result<String> {
    let account = wide(&format!(r"NT SERVICE\{}", super::service::NAME));
    let mut sid_len = 0;
    let mut domain_len = 0;
    let mut kind = 0;
    unsafe {
        LookupAccountNameW(
            ptr::null(),
            account.as_ptr(),
            ptr::null_mut(),
            &mut sid_len,
            ptr::null_mut(),
            &mut domain_len,
            &mut kind,
        )
    };
    if sid_len == 0 || sid_len > 256 || domain_len > 256 {
        return Err(io::Error::last_os_error());
    }
    let mut sid = vec![0u32; (sid_len as usize).div_ceil(4)];
    let mut domain = vec![0u16; domain_len as usize];
    if unsafe {
        LookupAccountNameW(
            ptr::null(),
            account.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let value = sid_string(sid.as_mut_ptr().cast())?;
    if !value.starts_with("S-1-5-80-") {
        return Err(invalid("native guard needs its unique service SID"));
    }
    Ok(value)
}
fn verify_enabled(expected: &str) -> io::Result<()> {
    let mut raw = ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut size = 0;
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenGroups,
            ptr::null_mut(),
            0,
            &mut size,
        )
    };
    if size as usize > 65536 || size == 0 {
        return Err(invalid("native service token group bound exceeded"));
    }
    let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenGroups,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let groups = buffer.as_ptr().cast::<TOKEN_GROUPS>();
    let count = unsafe { (*groups).GroupCount } as usize;
    if mem::offset_of!(TOKEN_GROUPS, Groups) + count * mem::size_of::<SID_AND_ATTRIBUTES>()
        > size as usize
    {
        return Err(invalid("invalid native service group storage"));
    }
    let rows = unsafe { std::slice::from_raw_parts((*groups).Groups.as_ptr(), count) };
    for group in rows {
        if group.Attributes & SE_GROUP_ENABLED as u32 != 0
            && group.Attributes & SE_GROUP_USE_FOR_DENY_ONLY as u32 == 0
            && sid_string(group.Sid)? == expected
        {
            return Ok(());
        }
    }
    Err(invalid(
        "native guard service SID is absent or disabled in the process token",
    ))
}
fn security_descriptor(sddl: &str) -> io::Result<Vec<u8>> {
    let mut sd = Local(ptr::null_mut());
    let mut size = 0;
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(sddl).as_ptr(),
            SDDL_REVISION_1,
            &mut sd.0,
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { std::slice::from_raw_parts(sd.0.cast::<u8>(), size as usize) }.to_vec())
}
fn trusted(sid: PSID) -> io::Result<bool> {
    Ok(matches!(
        sid_string(sid)?.as_str(),
        "S-1-5-18"
            | "S-1-5-32-544"
            | "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
    ))
}
fn verify_file(file: &File, volume_root: bool) -> io::Result<()> {
    if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(invalid("native guard paths cannot be reparse points"));
    }
    let mut owner = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sd = Local(ptr::null_mut());
    wfp_check(unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd.0,
        )
    })?;
    if owner.is_null() || dacl.is_null() || !trusted(owner)? {
        return Err(invalid(
            "native guard path has an untrusted owner or null DACL",
        ));
    }
    let mut info = ACL_SIZE_INFORMATION::default();
    if unsafe {
        GetAclInformation(
            dacl,
            (&raw mut info).cast(),
            mem::size_of_val(&info) as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    for index in 0..info.AceCount {
        let mut ace = ptr::null_mut();
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0 {
            continue;
        }
        if header.AceType == 1 {
            continue;
        } // ACCESS_DENIED_ACE_TYPE
        if header.AceType != 0 {
            return Err(invalid("native guard DACL has an unsupported ACE type"));
        }
        let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        // FILE write/delete/ACL/owner rights, including GENERIC_WRITE/ALL.
        // Creating a sibling at a volume root cannot replace the already pinned Windows directory.
        // DELETE_CHILD/ACL/owner/write-attributes still remain forbidden at every ancestor.
        let write_mask = if volume_root {
            0x500d_0150
        } else {
            0x500d_0156
        };
        if allowed.Mask & write_mask != 0
            && !trusted((&raw const allowed.SidStart).cast_mut().cast())?
        {
            return Err(invalid(
                "native guard path grants unprivileged write access",
            ));
        }
    }
    Ok(())
}
