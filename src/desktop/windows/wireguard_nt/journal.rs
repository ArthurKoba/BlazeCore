//! Exclusive, durable authority to return a borrowed adapter to DOWN.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    ptr,
};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use windows_sys::Win32::{
    Foundation::ERROR_FILE_NOT_FOUND,
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, MOVEFILE_WRITE_THROUGH,
        MoveFileExW,
    },
    System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_WOW64_64KEY, REG_CREATED_NEW_KEY,
        REG_OPTION_VOLATILE, RegCloseKey, RegCreateKeyExW, RegDeleteKeyExW, RegOpenKeyExW,
    },
};

use super::super::routes::check;

const RECORD_LIMIT: u64 = 4096;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub(super) adapter_guid: [u8; 16],
    pub(super) luid: u64,
    pub(super) fingerprint: [u8; 32],
    pub(super) generation: [u8; 32],
    marker: [u8; 16],
    // Both an acknowledged UP and an ambiguous UP are recovered as an armed lease.
    stage: Stage,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Stage {
    Armed,
}

pub(super) struct Journal {
    _lock: File,
    path: PathBuf,
    staging: PathBuf,
}

impl Journal {
    pub(super) fn lock(directory: &Path, adapter: uuid::Uuid) -> io::Result<Self> {
        let lock = options()
            .write(true)
            .create(true)
            .open(directory.join(format!("blazecore-wireguardnt-{adapter}.lock")))?;
        verify_regular(&lock)?;
        let journal = Self {
            _lock: lock,
            path: directory.join(format!("blazecore-wireguardnt-{adapter}.json")),
            staging: directory.join(format!("blazecore-wireguardnt-{adapter}.new")),
        };
        // A crash before publishing the durable record could not have reached UP.
        journal.remove_staging()?;
        Ok(journal)
    }

    pub(super) fn load(&self) -> io::Result<Option<Record>> {
        let file = match options().open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        verify_regular(&file)?;
        let mut bytes = Vec::new();
        file.take(RECORD_LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > RECORD_LIMIT {
            return Err(invalid());
        }
        let record: Record = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        verify_marker(&record.marker)?;
        Ok(Some(record))
    }

    pub(super) fn arm(
        &self,
        adapter_guid: [u8; 16],
        luid: u64,
        fingerprint: [u8; 32],
        generation: [u8; 32],
    ) -> io::Result<Record> {
        let marker = create_marker()?;
        let record = Record {
            adapter_guid,
            luid,
            fingerprint,
            generation,
            marker,
            stage: Stage::Armed,
        };
        if let Err(error) = self.save(&record) {
            remove_marker(&marker);
            return Err(error);
        }
        Ok(record)
    }

    fn save(&self, record: &Record) -> io::Result<()> {
        let encoded = serde_json::to_vec(record).map_err(|_| invalid())?;
        let mut file = options().write(true).create_new(true).open(&self.staging)?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        drop(file);
        let staging: Vec<_> = self.staging.as_os_str().encode_wide().chain([0]).collect();
        let record: Vec<_> = self.path.as_os_str().encode_wide().chain([0]).collect();
        if unsafe { MoveFileExW(staging.as_ptr(), record.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn clear(&self, record: &Record) -> io::Result<()> {
        fs::remove_file(&self.path)?;
        remove_marker(&record.marker);
        Ok(())
    }

    fn remove_staging(&self) -> io::Result<()> {
        let file = match options().open(&self.staging) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        verify_regular(&file)?;
        drop(file);
        fs::remove_file(&self.staging)
    }
}

fn create_marker() -> io::Result<[u8; 16]> {
    let mut marker = [0; 16];
    SystemRandom::new()
        .fill(&mut marker)
        .map_err(|_| invalid())?;
    let path = marker_path(&marker);
    let mut key = ptr::null_mut();
    let mut disposition = 0;
    check(unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_VOLATILE,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            ptr::null(),
            &mut key,
            &mut disposition,
        )
    })?;
    unsafe { RegCloseKey(key) };
    // REG_OPTION_VOLATILE does not apply when opening an existing key.
    if disposition != REG_CREATED_NEW_KEY {
        return Err(invalid());
    }
    Ok(marker)
}

fn verify_marker(marker: &[u8; 16]) -> io::Result<()> {
    let path = marker_path(marker);
    let mut key: HKEY = ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut key,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WireGuardNT lease journal has no marker in the current Windows registry hive",
        ));
    }
    check(status)?;
    unsafe { RegCloseKey(key) };
    Ok(())
}

fn remove_marker(marker: &[u8; 16]) {
    let path = marker_path(marker);
    // The durable journal is already gone, or arming failed before UP.
    unsafe { RegDeleteKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), KEY_WOW64_64KEY, 0) };
}

fn marker_path(marker: &[u8; 16]) -> Vec<u16> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut path = r"SYSTEM\CurrentControlSet\Control\BlazeCoreWireGuardNTLease-"
        .encode_utf16()
        .collect::<Vec<_>>();
    for &byte in marker {
        path.push(u16::from(HEX[usize::from(byte >> 4)]));
        path.push(u16::from(HEX[usize::from(byte & 0x0f)]));
    }
    path.push(0);
    path
}

fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    options
}

fn verify_regular(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(invalid());
    }
    Ok(())
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid WireGuardNT lease journal",
    )
}
