//! Keeps a temporary WireGuardNT 1.1 fixture adapter alive while stdin is open.
//! The caller provisions and verifies the isolated test addresses and routes.

#[cfg(not(windows))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "WireGuardNT operator fixture requires Windows",
    ))
}

#[cfg(windows)]
fn main() -> std::io::Result<()> {
    windows::run()
}

#[cfg(windows)]
mod windows {
    use std::{
        ffi::{CStr, OsString, c_char, c_void},
        fs::{File, OpenOptions},
        io::{self, Read, Write},
        net::{Ipv4Addr, SocketAddrV4},
        os::windows::{
            ffi::{OsStrExt, OsStringExt},
            fs::{MetadataExt, OpenOptionsExt},
        },
        path::{Path, PathBuf},
        ptr::{self, NonNull},
    };

    use aws_lc_rs::digest::{SHA256, digest};
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    type Handle = *mut c_void;
    type Procedure = Option<unsafe extern "system" fn() -> isize>;
    type Create = unsafe extern "system" fn(*const u16, *const u16, *const Guid) -> Handle;
    type Close = unsafe extern "system" fn(Handle);
    type GetLuid = unsafe extern "system" fn(Handle, *mut u64);
    type GetState = unsafe extern "system" fn(Handle, *mut u32) -> i32;
    type SetConfiguration = unsafe extern "system" fn(Handle, *const Configuration, u32) -> i32;
    type DriverVersion = unsafe extern "system" fn() -> u32;

    // See WireGuardNT 1.1 api/wireguard.h for the SDK exports and record ABI.
    const SEARCH_DLL_LOAD_DIR: u32 = 0x100;
    const SEARCH_SYSTEM32: u32 = 0x800;
    const MODULE_PIN_FROM_ADDRESS: u32 = 0x5;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_SHARE_READ: u32 = 1;
    const MAX_SDK_BYTES: u64 = 8 * 1024 * 1024;
    const VERSION_1_1: u32 = 0x0001_0001;
    const AF_INET: u16 = 2;
    const AMD64_SHA256: [u8; 32] = [
        0xb1, 0xb8, 0x5e, 0x07, 0x2c, 0x45, 0xd8, 0x13, 0x58, 0xbe, 0x29, 0xd9, 0x4c, 0x59, 0x9d,
        0xc7, 0x66, 0x52, 0xf9, 0x12, 0xbe, 0x8c, 0x0f, 0x0a, 0x41, 0xe2, 0xd5, 0xd8, 0x9a, 0x64,
        0x61, 0xd3,
    ];
    const ARM64_SHA256: [u8; 32] = [
        0x75, 0xbc, 0xdc, 0x02, 0x5d, 0x6c, 0x00, 0xe8, 0x31, 0x5a, 0xf5, 0xd6, 0x2b, 0x86, 0x9d,
        0x76, 0x0c, 0xa6, 0xa2, 0x53, 0xfc, 0x82, 0xd7, 0x0f, 0x14, 0x6e, 0x78, 0x9f, 0x05, 0x9a,
        0x3e, 0x0c,
    ];

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, len: u32) -> u32;
        fn GetModuleHandleW(name: *const u16) -> Handle;
        fn GetModuleHandleExW(flags: u32, name_or_address: *const u16, result: *mut Handle) -> i32;
        fn GetModuleFileNameW(module: Handle, buffer: *mut u16, len: u32) -> u32;
        fn LoadLibraryExW(path: *const u16, reserved: Handle, flags: u32) -> Handle;
        fn GetProcAddress(module: Handle, name: *const c_char) -> Procedure;
        fn FreeLibrary(module: Handle) -> i32;
    }

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    impl Guid {
        fn parse(value: &str) -> io::Result<Self> {
            let value = value
                .strip_prefix('{')
                .and_then(|value| value.strip_suffix('}'))
                .unwrap_or(value);
            let parts: Vec<_> = value.split('-').collect();
            if parts.iter().map(|part| part.len()).ne([8, 4, 4, 4, 12])
                || !parts
                    .iter()
                    .all(|part| part.bytes().all(|byte| byte.is_ascii_hexdigit()))
            {
                return Err(invalid("expected a canonical nonzero fixture GUID"));
            }
            let hex = parts.concat();
            let value = u128::from_str_radix(&hex, 16)
                .ok()
                .filter(|value| *value != 0)
                .ok_or_else(|| invalid("expected a canonical nonzero fixture GUID"))?;
            Ok(Self {
                data1: (value >> 96) as u32,
                data2: (value >> 80) as u16,
                data3: (value >> 64) as u16,
                data4: (value as u64).to_be_bytes(),
            })
        }
    }

    #[repr(C, align(8))]
    struct Configuration([u8; 240]);

    const _: () = {
        assert!(std::mem::size_of::<Guid>() == 16);
        assert!(std::mem::size_of::<Configuration>() == 240);
        assert!(std::mem::align_of::<Configuration>() == 8);
    };

    impl Drop for Configuration {
        fn drop(&mut self) {
            // Erase the local private key in the SDK input after the synchronous call.
            erase(&mut self.0[6..38]);
        }
    }

    fn configuration(
        key_path: &Path,
        listen_port: u16,
        endpoint: SocketAddrV4,
        protected: Ipv4Addr,
    ) -> io::Result<Configuration> {
        let mut keys = Vec::with_capacity(129);
        let mut config = Configuration([0; 240]);
        let result = File::open(key_path)?
            .take(129)
            .read_to_end(&mut keys)
            .and_then(|_| read_keys(&keys, &mut config));
        erase(&mut keys);
        result?;

        const PRIVATE_KEY_AND_LISTEN_PORT: u32 = (1 << 1) | (1 << 2);
        const PEER_KEY_KEEPALIVE_AND_ENDPOINT: u32 = (1 << 0) | (1 << 2) | (1 << 3);
        config.0[..4].copy_from_slice(&PRIVATE_KEY_AND_LISTEN_PORT.to_ne_bytes());
        config.0[4..6].copy_from_slice(&listen_port.to_ne_bytes());
        config.0[72..76].copy_from_slice(&1u32.to_ne_bytes()); // Interface.PeersCount
        config.0[80..84].copy_from_slice(&PEER_KEY_KEEPALIVE_AND_ENDPOINT.to_ne_bytes());
        config.0[156..158].copy_from_slice(&AF_INET.to_ne_bytes());
        config.0[158..160].copy_from_slice(&endpoint.port().to_be_bytes());
        config.0[160..164].copy_from_slice(&endpoint.ip().octets());
        config.0[208..212].copy_from_slice(&1u32.to_ne_bytes()); // Peer.AllowedIPsCount
        config.0[216..220].copy_from_slice(&protected.octets());
        config.0[232..234].copy_from_slice(&AF_INET.to_ne_bytes());
        config.0[234] = 32;
        Ok(config)
    }

    fn read_keys(bytes: &[u8], config: &mut Configuration) -> io::Result<()> {
        let malformed = || invalid("expected two base64 WireGuard keys in the isolated key file");
        let [local, remote] = str::from_utf8(bytes)
            .map_err(|_| malformed())?
            .lines()
            .collect::<Vec<_>>()[..]
        else {
            return Err(malformed());
        };
        for (encoded, target) in [(local, 6..38), (remote, 88..120)] {
            let mut decoded = [0; 33];
            let result = STANDARD.decode_slice(encoded, &mut decoded);
            let valid = matches!(result, Ok(32)) && decoded[..32].iter().any(|byte| *byte != 0);
            if valid {
                config.0[target].copy_from_slice(&decoded[..32]);
            }
            erase(&mut decoded);
            if !valid {
                return Err(malformed());
            }
        }
        Ok(())
    }

    fn erase(bytes: &mut [u8]) {
        for byte in bytes {
            // The buffer is uniquely borrowed; the volatile store is kept on optimized builds.
            unsafe { ptr::write_volatile(byte, 0) };
        }
    }

    struct Library(NonNull<c_void>);

    impl Library {
        fn load() -> io::Result<Self> {
            verify_no_redirection()?;
            let path = system_directory()?.join("wireguard.dll");
            let mut file = OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&path)?;
            verify_sdk(&mut file)?;
            let dll: Vec<_> = "wireguard.dll".encode_utf16().chain([0]).collect();
            if !unsafe { GetModuleHandleW(dll.as_ptr()) }.is_null() {
                return Err(invalid("WireGuardNT SDK was already loaded"));
            }
            let path: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
            let handle = unsafe {
                LoadLibraryExW(
                    path.as_ptr(),
                    ptr::null_mut(),
                    SEARCH_SYSTEM32 | SEARCH_DLL_LOAD_DIR,
                )
            };
            let library = Self(NonNull::new(handle).ok_or_else(io::Error::last_os_error)?);
            let mut actual = [0u16; 260];
            let len =
                unsafe { GetModuleFileNameW(handle, actual.as_mut_ptr(), actual.len() as u32) }
                    as usize;
            if len >= actual.len() || len != path.len() - 1 || actual[..len] != path[..len] {
                return Err(invalid(
                    "loaded WireGuardNT DLL differs from verified System32 path",
                ));
            }
            // Hold the module for the helper lifetime, including SDK background cleanup.
            let mut pinned = ptr::null_mut();
            if unsafe { GetModuleHandleExW(MODULE_PIN_FROM_ADDRESS, handle.cast(), &mut pinned) }
                == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(library)
        }

        fn export(&self, name: &CStr) -> io::Result<Procedure> {
            let procedure = unsafe { GetProcAddress(self.0.as_ptr(), name.as_ptr()) };
            if procedure.is_none() {
                return Err(io::Error::last_os_error());
            }
            Ok(procedure)
        }
    }

    fn verify_no_redirection() -> io::Result<()> {
        let executable = std::env::current_exe()?;
        for suffix in [".local", ".manifest"] {
            let mut path = executable.as_os_str().to_os_string();
            path.push(suffix);
            match std::fs::symlink_metadata(path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Ok(_) => return Err(invalid("fixture executable must not use DLL redirection")),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    impl Drop for Library {
        fn drop(&mut self) {
            unsafe { FreeLibrary(self.0.as_ptr()) };
        }
    }

    fn system_directory() -> io::Result<PathBuf> {
        let mut actual = [0u16; 260];
        let len = unsafe { GetSystemDirectoryW(actual.as_mut_ptr(), actual.len() as u32) } as usize;
        if len == 0 || len >= actual.len() {
            return Err(invalid("cannot identify the Windows system directory"));
        }
        Ok(PathBuf::from(OsString::from_wide(&actual[..len])))
    }

    fn verify_sdk(file: &mut File) -> io::Result<()> {
        let expected = match std::env::consts::ARCH {
            "x86_64" => &AMD64_SHA256,
            "aarch64" => &ARM64_SHA256,
            _ => return Err(invalid("WireGuardNT fixture requires AMD64 or ARM64")),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || metadata.len() > MAX_SDK_BYTES
        {
            return Err(invalid("WireGuardNT SDK file fails system DLL checks"));
        }
        let mut bytes = Vec::new();
        file.take(MAX_SDK_BYTES + 1).read_to_end(&mut bytes)?;
        if digest(&SHA256, &bytes).as_ref() != expected {
            return Err(invalid(
                "system WireGuardNT SDK hash differs from pinned 1.1 release",
            ));
        }
        Ok(())
    }

    struct Adapter<'a> {
        _library: &'a Library,
        handle: NonNull<c_void>,
        close: Close,
    }

    impl Drop for Adapter<'_> {
        fn drop(&mut self) {
            unsafe { (self.close)(self.handle.as_ptr()) };
        }
    }

    fn make_adapter<'a>(
        library: &'a Library,
        alias: &str,
        guid: &Guid,
        config: Configuration,
    ) -> io::Result<(Adapter<'a>, u64)> {
        // The pinned release and exact export names bind these ABI signatures.
        let (create, close, get_luid, get_state, set_configuration, version) = unsafe {
            (
                std::mem::transmute::<Procedure, Create>(
                    library.export(c"WireGuardCreateAdapter")?,
                ),
                std::mem::transmute::<Procedure, Close>(library.export(c"WireGuardCloseAdapter")?),
                std::mem::transmute::<Procedure, GetLuid>(
                    library.export(c"WireGuardGetAdapterLUID")?,
                ),
                std::mem::transmute::<Procedure, GetState>(
                    library.export(c"WireGuardGetAdapterState")?,
                ),
                std::mem::transmute::<Procedure, SetConfiguration>(
                    library.export(c"WireGuardSetConfiguration")?,
                ),
                std::mem::transmute::<Procedure, DriverVersion>(
                    library.export(c"WireGuardGetRunningDriverVersion")?,
                ),
            )
        };
        let name: Vec<_> = alias.encode_utf16().chain([0]).collect();
        let kind: Vec<_> = "BlazeCore acceptance".encode_utf16().chain([0]).collect();
        let handle = unsafe { create(name.as_ptr(), kind.as_ptr(), guid) };
        let handle = NonNull::new(handle).ok_or_else(io::Error::last_os_error)?;
        let adapter = Adapter {
            _library: library,
            handle,
            close,
        };
        if unsafe { version() } != VERSION_1_1 {
            return Err(invalid("running WireGuardNT driver is not version 1.1"));
        }
        check_down(handle, get_state)?;
        if unsafe { set_configuration(handle.as_ptr(), &config, config.0.len() as u32) } == 0 {
            return Err(io::Error::last_os_error());
        }
        check_down(handle, get_state)?;
        let mut luid = 0;
        unsafe { get_luid(handle.as_ptr(), &mut luid) };
        if luid == 0 {
            return Err(invalid("temporary WireGuardNT adapter has no LUID"));
        }
        Ok((adapter, luid))
    }

    fn check_down(handle: NonNull<c_void>, get_state: GetState) -> io::Result<()> {
        let mut state = u32::MAX;
        if unsafe { get_state(handle.as_ptr(), &mut state) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if state != 0 {
            return Err(invalid(
                "temporary WireGuardNT adapter must stay DOWN during preparation",
            ));
        }
        Ok(())
    }

    pub(super) fn run() -> io::Result<()> {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        let [alias, guid, key_file, listen_port, endpoint, protected] = args.as_slice() else {
            return Err(invalid(
                "usage: wireguard_nt_operator <BCNT-Test-alias> <guid> <absolute-key-file> <listen-port> <peer-ip:port> <protected-peer-v4>",
            ));
        };
        let alias = alias
            .to_str()
            .ok_or_else(|| invalid("invalid fixture alias"))?;
        if !alias.starts_with("BCNT-Test-")
            || !(11..=63).contains(&alias.len())
            || !alias
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(invalid(
                "use a fresh BCNT-Test- alias and an alphanumeric suffix",
            ));
        }
        let guid = Guid::parse(guid.to_str().unwrap_or_default())?;
        let key_file = Path::new(key_file);
        if !key_file.is_absolute() {
            return Err(invalid("fixture key file path must be absolute"));
        }
        let listen_port = parse(listen_port)?;
        let endpoint: SocketAddrV4 = parse(endpoint)?;
        let protected = parse(protected)?;
        if listen_port == 0
            || endpoint.port() == 0
            || !fixture_address(*endpoint.ip())
            || !fixture_address(protected)
            || endpoint.ip() == &protected
        {
            return Err(invalid(
                "fixture requires fixed UDP ports and a distinct protected peer",
            ));
        }
        let config = configuration(key_file, listen_port, endpoint, protected)?;
        let library = Library::load()?;
        let (_adapter, luid) = make_adapter(&library, alias, &guid, config)?;
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "ready alias={alias} luid={luid}")?;
        stdout.flush()?;
        drop(stdout);
        io::stdin().read(&mut [0]).map(|_| ())
    }

    fn parse<T: std::str::FromStr>(value: &std::ffi::OsStr) -> io::Result<T> {
        value
            .to_str()
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| invalid("invalid fixture port or IPv4 address"))
    }

    fn fixture_address(ip: Ipv4Addr) -> bool {
        !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() && !ip.is_loopback()
    }

    fn invalid(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, message)
    }
}
