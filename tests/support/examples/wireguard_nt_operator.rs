//! Keeps a temporary WireGuardNT 1.1 fixture adapter alive while stdin is open.
//! The caller provisions and verifies the isolated test addresses and routes.
//! Supply an endpoint and comma-separated AllowedIPs for each peer. The key
//! file lists the local private key, then each peer public key in argument order.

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
        net::{IpAddr, SocketAddr},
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
    type SetConfiguration = unsafe extern "system" fn(Handle, *const c_void, u32) -> i32;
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
    const AF_INET6: u16 = 23;
    const INTERFACE_SIZE: usize = 80;
    const PEER_SIZE: usize = 136;
    const PREFIX_SIZE: usize = 24;
    const MAX_PEERS: usize = 16;
    const MAX_PREFIXES: usize = 32;
    const MAX_CONFIG_SIZE: usize =
        INTERFACE_SIZE + MAX_PEERS * PEER_SIZE + MAX_PREFIXES * PREFIX_SIZE;
    const MAX_KEY_FILE_SIZE: u64 = ((MAX_PEERS + 1) * 46 + 1) as u64;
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
    struct Configuration {
        bytes: [u8; MAX_CONFIG_SIZE],
        used: usize,
    }

    const _: () = {
        assert!(std::mem::size_of::<Guid>() == 16);
        assert!(std::mem::align_of::<Configuration>() == 8);
        assert!(std::mem::offset_of!(Configuration, bytes) == 0);
    };

    impl Drop for Configuration {
        fn drop(&mut self) {
            erase(&mut self.bytes[6..38]);
        }
    }

    #[derive(Clone, Copy, Eq, Hash, PartialEq)]
    struct Prefix {
        address: IpAddr,
        cidr: u8,
    }

    struct Peer {
        endpoint: SocketAddr,
        prefixes: Vec<Prefix>,
    }

    fn configuration(
        key_path: &Path,
        listen_port: u16,
        peers: &[Peer],
    ) -> io::Result<Configuration> {
        let mut keys = Vec::with_capacity(MAX_KEY_FILE_SIZE as usize);
        let mut config = Configuration {
            bytes: [0; MAX_CONFIG_SIZE],
            used: INTERFACE_SIZE,
        };
        let result = File::open(key_path)?
            .take(MAX_KEY_FILE_SIZE)
            .read_to_end(&mut keys)
            .and_then(|_| write_configuration(&keys, listen_port, peers, &mut config));
        erase(&mut keys);
        result?;
        Ok(config)
    }

    fn write_configuration(
        keys: &[u8],
        listen_port: u16,
        peers: &[Peer],
        config: &mut Configuration,
    ) -> io::Result<()> {
        const PRIVATE_KEY_AND_LISTEN_PORT: u32 = (1 << 1) | (1 << 2);
        config.bytes[..4].copy_from_slice(&PRIVATE_KEY_AND_LISTEN_PORT.to_ne_bytes());
        config.bytes[4..6].copy_from_slice(&listen_port.to_ne_bytes());
        config.bytes[72..76].copy_from_slice(&(peers.len() as u32).to_ne_bytes());

        let mut keys = str::from_utf8(keys).map_err(|_| malformed_keys())?.lines();
        write_key(keys.next(), &mut config.bytes[6..38])?;
        for peer in peers {
            write_peer(peer, keys.next(), config)?;
        }
        if keys.next().is_some() {
            return Err(malformed_keys());
        }
        Ok(())
    }

    fn write_peer(peer: &Peer, key: Option<&str>, config: &mut Configuration) -> io::Result<()> {
        const PEER_KEY_KEEPALIVE_AND_ENDPOINT: u32 = (1 << 0) | (1 << 2) | (1 << 3);
        let record = config.used;
        let endpoint = record + 76;
        config.bytes[record..record + 4]
            .copy_from_slice(&PEER_KEY_KEEPALIVE_AND_ENDPOINT.to_ne_bytes());
        write_key(key, &mut config.bytes[record + 8..record + 40])?;
        write_endpoint(peer.endpoint, &mut config.bytes[endpoint..endpoint + 28]);
        config.bytes[record + 128..record + 132]
            .copy_from_slice(&(peer.prefixes.len() as u32).to_ne_bytes());
        config.used += PEER_SIZE;

        for prefix in &peer.prefixes {
            let record = config.used;
            let family = write_address(prefix.address, &mut config.bytes[record..record + 16]);
            config.bytes[record + 16..record + 18].copy_from_slice(&family.to_ne_bytes());
            config.bytes[record + 18] = prefix.cidr;
            config.used += PREFIX_SIZE;
        }
        Ok(())
    }

    fn write_endpoint(endpoint: SocketAddr, record: &mut [u8]) {
        record[2..4].copy_from_slice(&endpoint.port().to_be_bytes());
        let family = match endpoint {
            SocketAddr::V4(endpoint) => write_address((*endpoint.ip()).into(), &mut record[4..8]),
            SocketAddr::V6(endpoint) => {
                record[4..8].copy_from_slice(&endpoint.flowinfo().to_be_bytes());
                record[24..28].copy_from_slice(&endpoint.scope_id().to_ne_bytes());
                write_address((*endpoint.ip()).into(), &mut record[8..24])
            }
        };
        record[..2].copy_from_slice(&family.to_ne_bytes());
    }

    fn write_address(address: IpAddr, record: &mut [u8]) -> u16 {
        match address {
            IpAddr::V4(address) => {
                record[..4].copy_from_slice(&address.octets());
                AF_INET
            }
            IpAddr::V6(address) => {
                record.copy_from_slice(&address.octets());
                AF_INET6
            }
        }
    }

    fn write_key(encoded: Option<&str>, target: &mut [u8]) -> io::Result<()> {
        let mut decoded = [0; 33];
        let result = STANDARD.decode_slice(encoded.ok_or_else(malformed_keys)?, &mut decoded);
        let valid = matches!(result, Ok(32)) && decoded[..32].iter().any(|byte| *byte != 0);
        if valid {
            target.copy_from_slice(&decoded[..32]);
        }
        erase(&mut decoded);
        valid.then_some(()).ok_or_else(malformed_keys)
    }

    fn malformed_keys() -> io::Error {
        invalid("expected the local private key and one public key per peer, in argument order")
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
        let input = config.bytes.as_ptr().cast();
        if unsafe { set_configuration(handle.as_ptr(), input, config.used as u32) } == 0 {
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
        let [alias, guid, key_file, listen_port, peers @ ..] = args.as_slice() else {
            return Err(invalid(
                "usage: wireguard_nt_operator <BCNT-Test-alias> <guid> <absolute-key-file> <listen-port> <peer-ip:port> <allowed-ip[,cidr...]> [<peer-ip:port> <allowed-ip[,cidr...]> ...]",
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
        if listen_port == 0 {
            return Err(invalid("fixture requires a fixed nonzero listen port"));
        }
        let peers = parse_peers(peers)?;
        let config = configuration(key_file, listen_port, &peers)?;
        let library = Library::load()?;
        let (_adapter, luid) = make_adapter(&library, alias, &guid, config)?;
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "ready alias={alias} luid={luid}")?;
        stdout.flush()?;
        drop(stdout);
        io::stdin().read(&mut [0]).map(|_| ())
    }

    fn parse_peers(args: &[OsString]) -> io::Result<Vec<Peer>> {
        if args.is_empty() || !args.len().is_multiple_of(2) || args.len() > MAX_PEERS * 2 {
            return Err(invalid(
                "expected one to sixteen endpoint and AllowedIPs pairs",
            ));
        }
        let mut peers = Vec::new();
        let mut endpoints = std::collections::HashSet::new();
        let mut prefixes = std::collections::HashSet::new();
        for [endpoint, allowed] in args.as_chunks::<2>().0 {
            let peer = parse_peer(endpoint, allowed)?;
            if !endpoints.insert(peer.endpoint)
                || peer.prefixes.iter().any(|prefix| !prefixes.insert(*prefix))
                || prefixes.len() > MAX_PREFIXES
            {
                return Err(invalid(
                    "fixture requires unique endpoints and at most 32 distinct AllowedIPs",
                ));
            }
            peers.push(peer);
        }
        Ok(peers)
    }

    fn parse_peer(endpoint: &std::ffi::OsStr, allowed: &std::ffi::OsStr) -> io::Result<Peer> {
        let endpoint: SocketAddr = parse(endpoint)?;
        if endpoint.port() == 0 || !fixture_address(endpoint.ip()) {
            return Err(invalid(
                "fixture requires a fixed unicast endpoint and UDP port",
            ));
        }
        let allowed = allowed
            .to_str()
            .ok_or_else(|| invalid("invalid fixture AllowedIPs"))?;
        let prefixes = allowed
            .split(',')
            .take(MAX_PREFIXES + 1)
            .map(parse_prefix)
            .collect::<io::Result<Vec<_>>>()?;
        if prefixes
            .iter()
            .any(|prefix| prefix.address == endpoint.ip())
        {
            return Err(invalid(
                "the protected address and transport endpoint must differ",
            ));
        }
        Ok(Peer { endpoint, prefixes })
    }

    fn parse_prefix(value: &str) -> io::Result<Prefix> {
        let malformed = || invalid("expected an IP address or canonical AllowedIPs CIDR");
        let (address, cidr) = match value.split_once('/') {
            Some((address, cidr)) => (address, Some(cidr.parse().map_err(|_| malformed())?)),
            None => (value, None),
        };
        let address: IpAddr = address.parse().map_err(|_| malformed())?;
        let (width, zero_bits) = match address {
            IpAddr::V4(address) => (32, u32::from(address).trailing_zeros()),
            IpAddr::V6(address) => (128, u128::from(address).trailing_zeros()),
        };
        let cidr = cidr.unwrap_or(width);
        if cidr > width
            || zero_bits < u32::from(width - cidr)
            || !(cidr == 0 || fixture_address(address))
        {
            return Err(malformed());
        }
        Ok(Prefix { address, cidr })
    }

    fn parse<T: std::str::FromStr>(value: &std::ffi::OsStr) -> io::Result<T> {
        value
            .to_str()
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| invalid("invalid fixture port or peer endpoint"))
    }

    fn fixture_address(ip: IpAddr) -> bool {
        !ip.is_unspecified()
            && !ip.is_multicast()
            && !ip.is_loopback()
            && !matches!(ip, IpAddr::V4(address) if address.is_broadcast())
    }

    fn invalid(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidInput, message)
    }

    #[cfg(test)]
    #[test]
    fn encodes_two_peers_with_dual_stack_sites_and_endpoints() -> io::Result<()> {
        let args = [
            "192.0.2.1:51820",
            "10.42.0.0/24,fd42:10::/64",
            "[2001:db8:20::1]:51821",
            "0.0.0.0/0,fd42:20::/64",
        ]
        .map(OsString::from);
        let peers = parse_peers(&args)?;
        let keys = [1, 2, 3].map(|key| STANDARD.encode([key; 32])).join("\r\n");
        let mut config = Configuration {
            bytes: [0; MAX_CONFIG_SIZE],
            used: INTERFACE_SIZE,
        };
        write_configuration(keys.as_bytes(), 51820, &peers, &mut config)?;

        let bytes = &config.bytes[..config.used];
        assert_eq!(
            bytes.len(),
            INTERFACE_SIZE + 2 * PEER_SIZE + 4 * PREFIX_SIZE
        );
        assert_eq!(&bytes[72..76], &2u32.to_ne_bytes());
        assert_eq!(&bytes[88..120], &[2; 32]);
        assert_eq!(&bytes[156..158], &AF_INET.to_ne_bytes());
        assert_eq!(&bytes[158..160], &51820u16.to_be_bytes());
        assert_eq!(&bytes[160..164], &[192, 0, 2, 1]);
        assert_eq!(&bytes[208..212], &2u32.to_ne_bytes());
        assert_eq!(&bytes[216..220], &[10, 42, 0, 0]);
        assert_eq!(bytes[234], 24);
        assert_eq!(&bytes[256..258], &AF_INET6.to_ne_bytes());
        assert_eq!(bytes[258], 64);

        let second_peer = INTERFACE_SIZE + PEER_SIZE + 2 * PREFIX_SIZE;
        assert_eq!(&bytes[second_peer + 8..second_peer + 40], &[3; 32]);
        assert_eq!(
            &bytes[second_peer + 76..second_peer + 78],
            &AF_INET6.to_ne_bytes()
        );
        assert_eq!(
            &bytes[second_peer + 78..second_peer + 80],
            &51821u16.to_be_bytes()
        );
        assert_eq!(
            &bytes[second_peer + 84..second_peer + 100],
            &[0x20, 1, 0x0d, 0xb8, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
        assert_eq!(bytes[second_peer + PEER_SIZE + 18], 0);
        Ok(())
    }
}
