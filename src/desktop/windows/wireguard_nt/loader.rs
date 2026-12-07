//! Load the approved WireGuardNT SDK from the protected system directory.

use std::{
    ffi::{OsString, c_void},
    fs::{File, OpenOptions},
    io::{self, Read},
    mem,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
    },
    path::{Path, PathBuf},
    ptr::{self, NonNull},
    sync::OnceLock,
};

use aws_lc_rs::digest::{Context, SHA256};
use windows_sys::Win32::{
    Foundation::{ERROR_MORE_DATA, FARPROC, FreeLibrary, HMODULE},
    NetworkManagement::Ndis::NET_LUID_LH,
    Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
    },
    System::{
        LibraryLoader::{
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_PIN,
            GetModuleFileNameW, GetModuleHandleExW, GetModuleHandleW, GetProcAddress,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
        },
        SystemInformation::GetSystemDirectoryW,
    },
};
use zeroize::Zeroizing;

use super::abi::{self, Snapshot};

const BUFFER_BYTES: usize = 64 * 1024;
const MAX_SDK_BYTES: u64 = 8 * 1024 * 1024;
const DRIVER_VERSION: u32 = 0x0001_0001;
const SDK_AMD64: [u8; 32] = [
    0xb1, 0xb8, 0x5e, 0x07, 0x2c, 0x45, 0xd8, 0x13, 0x58, 0xbe, 0x29, 0xd9, 0x4c, 0x59, 0x9d, 0xc7,
    0x66, 0x52, 0xf9, 0x12, 0xbe, 0x8c, 0x0f, 0x0a, 0x41, 0xe2, 0xd5, 0xd8, 0x9a, 0x64, 0x61, 0xd3,
];
const SDK_ARM64: [u8; 32] = [
    0x75, 0xbc, 0xdc, 0x02, 0x5d, 0x6c, 0x00, 0xe8, 0x31, 0x5a, 0xf5, 0xd6, 0x2b, 0x86, 0x9d, 0x76,
    0x0c, 0xa6, 0xa2, 0x53, 0xfc, 0x82, 0xd7, 0x0f, 0x14, 0x6e, 0x78, 0x9f, 0x05, 0x9a, 0x3e, 0x0c,
];

type Handle = *mut c_void;
type OpenAdapter = unsafe extern "system" fn(*const u16) -> Handle;
type CloseAdapter = unsafe extern "system" fn(Handle);
type AdapterLuid = unsafe extern "system" fn(Handle, *mut NET_LUID_LH);
type DriverVersion = unsafe extern "system" fn() -> u32;
type GetConfiguration = unsafe extern "system" fn(Handle, *mut c_void, *mut u32) -> i32;
type SetState = unsafe extern "system" fn(Handle, u32) -> i32;
type GetState = unsafe extern "system" fn(Handle, *mut u32) -> i32;

static SDK: OnceLock<Api> = OnceLock::new();

pub(super) struct Api {
    open: OpenAdapter,
    close: CloseAdapter,
    luid: AdapterLuid,
    version: DriverVersion,
    read: GetConfiguration,
    set_state: SetState,
    get_state: GetState,
}

impl Api {
    pub(super) fn load(directory: &Path) -> io::Result<&'static Self> {
        // The narrow bootstrap mutex prevents two loads from racing the first process pin.
        static LOAD: parking_lot::Mutex<()> = parking_lot::Mutex::new(());
        let _load = LOAD.lock();
        if let Some(api) = SDK.get() {
            return Ok(api);
        }
        verify_deployment(directory)?;
        let api = load(directory.join("wireguard.dll"))?;
        Ok(SDK.get_or_init(|| api))
    }

    pub(super) fn verify_driver(&self) -> io::Result<()> {
        match unsafe { (self.version)() } {
            DRIVER_VERSION => Ok(()),
            0 => Err(io::Error::last_os_error()),
            _ => Err(unsupported(
                "unsupported running WireGuardNT driver version",
            )),
        }
    }

    pub(super) fn open(&'static self, name: &str) -> io::Result<Adapter> {
        let name: Vec<_> = name.encode_utf16().chain([0]).collect();
        let handle = NonNull::new(unsafe { (self.open)(name.as_ptr()) })
            .ok_or_else(io::Error::last_os_error)?;
        Ok(Adapter {
            api: self,
            handle,
            release: true,
        })
    }
}

fn verify_deployment(directory: &Path) -> io::Result<()> {
    let executable = std::env::current_exe()?;
    if executable.parent() != Some(directory)
        || executable.file_name() != Some(std::ffi::OsStr::new("blazecore.exe"))
    {
        return Err(unsupported(
            "WireGuardNT requires the standalone executable in the Windows system directory",
        ));
    }
    for path in [
        directory.join("blazecore.exe.local"),
        directory.join("blazecore.exe.manifest"),
    ] {
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(unsupported(
                    "WireGuardNT requires deployment without executable DLL redirection",
                ));
            }
            Err(error) => return Err(error),
        }
    }
    let dll: Vec<_> = "wireguard.dll".encode_utf16().chain([0]).collect();
    if !unsafe { GetModuleHandleW(dll.as_ptr()) }.is_null() {
        return Err(unsupported(
            "WireGuardNT SDK was loaded outside the native session",
        ));
    }
    Ok(())
}

pub(super) struct Adapter {
    api: &'static Api,
    handle: NonNull<c_void>,
    release: bool,
}

// The SDK handle owns a reference to a PnP device and is used serially by the session.
unsafe impl Send for Adapter {}

impl Adapter {
    pub(super) fn luid(&self) -> u64 {
        let mut luid = NET_LUID_LH::default();
        unsafe {
            (self.api.luid)(self.handle.as_ptr(), &mut luid);
            luid.Value
        }
    }

    pub(super) fn read(&self) -> io::Result<Snapshot> {
        // A u64 allocation supplies the alignment required by the SDK's records.
        let mut buffer = Zeroizing::new(vec![0u64; BUFFER_BYTES / size_of::<u64>()]);
        let mut size = BUFFER_BYTES as u32;
        if unsafe { (self.api.read)(self.handle.as_ptr(), buffer.as_mut_ptr().cast(), &mut size) }
            == 0
        {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_MORE_DATA as i32) {
                Err(unsupported(
                    "WireGuardNT configuration exceeds the readback limit",
                ))
            } else {
                Err(error)
            };
        }
        if size as usize > BUFFER_BYTES {
            return Err(unsupported(
                "invalid WireGuardNT configuration readback length",
            ));
        }
        // The allocation is fully initialized, and the reported count was checked above.
        let bytes =
            unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), size as usize) };
        abi::decode(bytes)
    }

    pub(super) fn is_up(&self) -> io::Result<bool> {
        let mut state = u32::MAX;
        if unsafe { (self.api.get_state)(self.handle.as_ptr(), &mut state) } == 0 {
            return Err(io::Error::last_os_error());
        }
        match state {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(unsupported("unknown WireGuardNT adapter state")),
        }
    }

    pub(super) fn set_up(&self, up: bool) -> io::Result<()> {
        if unsafe { (self.api.set_state)(self.handle.as_ptr(), u32::from(up)) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub(super) fn defer_close(&mut self) {
        self.release = false;
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        if self.release {
            unsafe { (self.api.close)(self.handle.as_ptr()) };
        }
    }
}

pub(super) fn system_directory() -> io::Result<PathBuf> {
    let mut buffer = [0u16; 260];
    let size = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if size == 0 || size >= buffer.len() {
        return Err(unsupported("cannot identify the Windows system directory"));
    }
    let directory = PathBuf::from(OsString::from_wide(&buffer[..size]));
    if !directory.is_absolute() {
        return Err(unsupported("Windows system directory is not absolute"));
    }
    Ok(directory)
}

fn load(path: PathBuf) -> io::Result<Api> {
    // Keep the hashed DLL open with no write/delete share until Windows maps it.
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)?;
    verify_file(&mut file)?;
    let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let handle = unsafe {
        LoadLibraryExW(
            wide.as_ptr(),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
        )
    };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    let library = Library(handle);
    library.verify_path(&wide[..wide.len() - 1])?;
    let api = library.api()?;
    library.pin()?;
    Ok(api)
}

fn verify_file(file: &mut File) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;

    let expected = if cfg!(target_arch = "x86_64") {
        &SDK_AMD64
    } else if cfg!(target_arch = "aarch64") {
        &SDK_ARM64
    } else {
        return Err(unsupported(
            "WireGuardNT requires a supported 64-bit Windows architecture",
        ));
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || metadata.len() > MAX_SDK_BYTES
    {
        return Err(unsupported(
            "WireGuardNT SDK file is outside the approved bounds",
        ));
    }
    let mut hash = Context::new(&SHA256);
    let mut buffer = [0; 8192];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
    }
    if hash.finish().as_ref() != expected {
        return Err(unsupported(
            "WireGuardNT SDK does not match the approved 1.1 release",
        ));
    }
    Ok(())
}

struct Library(HMODULE);

impl Library {
    fn verify_path(&self, expected: &[u16]) -> io::Result<()> {
        let mut buffer = [0u16; 260];
        let size = unsafe { GetModuleFileNameW(self.0, buffer.as_mut_ptr(), buffer.len() as u32) }
            as usize;
        if size == 0 || size >= buffer.len() || buffer[..size] != *expected {
            return Err(unsupported(
                "loaded WireGuardNT library path does not match the approved file",
            ));
        }
        Ok(())
    }

    fn api(&self) -> io::Result<Api> {
        // The release checksum and exact named exports identify each SDK signature.
        Ok(unsafe {
            Api {
                open: mem::transmute::<FARPROC, OpenAdapter>(self.symbol(c"WireGuardOpenAdapter")?),
                close: mem::transmute::<FARPROC, CloseAdapter>(
                    self.symbol(c"WireGuardCloseAdapter")?,
                ),
                luid: mem::transmute::<FARPROC, AdapterLuid>(
                    self.symbol(c"WireGuardGetAdapterLUID")?,
                ),
                version: mem::transmute::<FARPROC, DriverVersion>(
                    self.symbol(c"WireGuardGetRunningDriverVersion")?,
                ),
                read: mem::transmute::<FARPROC, GetConfiguration>(
                    self.symbol(c"WireGuardGetConfiguration")?,
                ),
                set_state: mem::transmute::<FARPROC, SetState>(
                    self.symbol(c"WireGuardSetAdapterState")?,
                ),
                get_state: mem::transmute::<FARPROC, GetState>(
                    self.symbol(c"WireGuardGetAdapterState")?,
                ),
            }
        })
    }

    fn symbol(&self, name: &std::ffi::CStr) -> io::Result<FARPROC> {
        let address = unsafe { GetProcAddress(self.0, name.as_ptr().cast()) };
        if address.is_none() {
            return Err(unsupported("approved WireGuardNT SDK export is missing"));
        }
        Ok(address)
    }

    fn pin(&self) -> io::Result<()> {
        let mut pinned = ptr::null_mut();
        // Open and Close can enqueue SDK callbacks that outlive their call.
        if unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                self.0.cast(),
                &mut pinned,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        unsafe { FreeLibrary(self.0) };
    }
}

fn unsupported(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}
