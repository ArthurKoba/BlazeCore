use std::ffi::{CStr, CString, c_char, c_int, c_long, c_uint, c_void};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, PathBuf, Prefix};
use std::ptr::{self, NonNull};
use std::time::Duration;

use windows_sys::Win32::{
    Foundation::{FreeLibrary, HMODULE},
    System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
        LoadLibraryExW,
    },
};

#[path = "npcap_capture/tcp_data.rs"]
mod tcp_data;

const DLT_NULL: c_int = 0;
const MAX_CAPTURE_BYTES: usize = 4 + u16::MAX as usize;
const PCAP_ERROR_BYTES: usize = 256;

type CaptureHandle = *mut c_void;

#[repr(C)]
struct PacketHeader {
    seconds: c_long,
    microseconds: c_long,
    captured_len: u32,
    wire_len: u32,
}

// libpcap's Windows pcap_stat includes the three trailing platform counters.
#[repr(C)]
#[derive(Default)]
struct PacketStats {
    _received: c_uint,
    dropped: c_uint,
    interface_dropped: c_uint,
    _captured: c_uint,
    _sent: c_uint,
    _network_dropped: c_uint,
}

#[repr(C)]
struct FilterProgram {
    len: c_uint,
    code: *mut c_void,
}

type OpenLive =
    unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> CaptureHandle;
type Close = unsafe extern "C" fn(CaptureHandle);
type DataLink = unsafe extern "C" fn(CaptureHandle) -> c_int;
type Compile =
    unsafe extern "C" fn(CaptureHandle, *mut FilterProgram, *const c_char, c_int, u32) -> c_int;
type SetFilter = unsafe extern "C" fn(CaptureHandle, *mut FilterProgram) -> c_int;
type FreeCode = unsafe extern "C" fn(*mut FilterProgram);
type SetNonblock = unsafe extern "C" fn(CaptureHandle, c_int, *mut c_char) -> c_int;
type Next = unsafe extern "C" fn(CaptureHandle, *mut *mut PacketHeader, *mut *const u8) -> c_int;
type Stats = unsafe extern "C" fn(CaptureHandle, *mut PacketStats) -> c_int;
type SystemProc = unsafe extern "system" fn() -> isize;

struct Library(HMODULE);

impl Library {
    fn open() -> io::Result<Self> {
        let path = std::env::var_os("BLAZECORE_TEST_WPCAP")
            .map(PathBuf::from)
            .filter(|path| {
                path.is_absolute()
                    && matches!(
                        path.components().next(),
                        Some(Component::Prefix(prefix))
                            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
                    )
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "set BLAZECORE_TEST_WPCAP to an absolute Npcap DLL path on a local drive",
                )
            })?;
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Npcap DLL path contains NUL",
            ));
        }
        wide.push(0);
        // The absolute NUL-terminated path stays live, and dependency search is scoped to
        // this DLL's directory and System32.
        let module = unsafe {
            LoadLibraryExW(
                wide.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(module))
    }

    fn symbol(&self, name: &CStr) -> io::Result<SystemProc> {
        // This library owns a live reference and the C string is NUL terminated.
        unsafe { GetProcAddress(self.0, name.as_ptr().cast()) }.ok_or_else(io::Error::last_os_error)
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // This handle represents the reference obtained by this Library.
        unsafe { FreeLibrary(self.0) };
    }
}

struct Api {
    open_live: OpenLive,
    close: Close,
    data_link: DataLink,
    compile: Compile,
    set_filter: SetFilter,
    free_code: FreeCode,
    set_nonblock: SetNonblock,
    next: Next,
    stats: Stats,
    _library: Library,
}

impl Api {
    fn load() -> io::Result<Self> {
        let library = Library::open()?;
        macro_rules! function {
            ($name:literal, $signature:ty) => {{
                let raw = library.symbol($name)?;
                // Each named Npcap export uses the corresponding libpcap C ABI above.
                unsafe { std::mem::transmute::<SystemProc, $signature>(raw) }
            }};
        }
        Ok(Self {
            open_live: function!(c"pcap_open_live", OpenLive),
            close: function!(c"pcap_close", Close),
            data_link: function!(c"pcap_datalink", DataLink),
            compile: function!(c"pcap_compile", Compile),
            set_filter: function!(c"pcap_setfilter", SetFilter),
            free_code: function!(c"pcap_freecode", FreeCode),
            set_nonblock: function!(c"pcap_setnonblock", SetNonblock),
            next: function!(c"pcap_next_ex", Next),
            stats: function!(c"pcap_stats", Stats),
            _library: library,
        })
    }
}

pub(super) struct Capture {
    handle: NonNull<c_void>,
    api: Api,
    destination: SocketAddrV4,
}

pub(super) struct CapturedUdp {
    pub(super) source_port: u16,
    pub(super) dont_fragment: bool,
    pub(super) ttl: u8,
}

pub(super) struct CapturedSyn {
    pub(super) source_port: u16,
    pub(super) ttl: u8,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct CapturedTcpSegment {
    pub(super) offset: usize,
    pub(super) len: usize,
    pub(super) elapsed: Duration,
}

struct CapturedPacket<'a> {
    bytes: &'a [u8],
    timestamp: Option<Duration>,
}

enum FilterKind {
    Udp,
    TcpSyn,
    TcpData,
}

impl Capture {
    pub(super) fn open(destination: SocketAddrV4) -> io::Result<Self> {
        Self::open_filtered(destination, FilterKind::Udp)
    }

    pub(super) fn open_tcp_syn(destination: SocketAddrV4) -> io::Result<Self> {
        Self::open_filtered(destination, FilterKind::TcpSyn)
    }

    pub(super) fn open_tcp_data(destination: SocketAddrV4) -> io::Result<Self> {
        Self::open_filtered(destination, FilterKind::TcpData)
    }

    fn open_filtered(destination: SocketAddrV4, kind: FilterKind) -> io::Result<Self> {
        if *destination.ip() != Ipv4Addr::LOCALHOST || destination.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected an owned IPv4 loopback port",
            ));
        }
        let api = Api::load()?;
        let mut error = [0; PCAP_ERROR_BYTES];
        // Npcap writes diagnostics into the documented 256-byte buffer.
        let raw = unsafe {
            (api.open_live)(
                cr"\Device\NPF_Loopback".as_ptr(),
                MAX_CAPTURE_BYTES as c_int,
                0,
                20,
                error.as_mut_ptr(),
            )
        };
        let handle = NonNull::new(raw)
            .ok_or_else(|| io::Error::other("could not open Npcap loopback capture"))?;
        let capture = Self {
            handle,
            api,
            destination,
        };
        capture.set_filter(kind)?;
        // The capture and diagnostic buffer remain live for the call.
        if unsafe { (capture.api.set_nonblock)(handle.as_ptr(), 1, error.as_mut_ptr()) } != 0 {
            return Err(io::Error::other("could not enable nonblocking Npcap reads"));
        }
        Ok(capture)
    }

    fn set_filter(&self, kind: FilterKind) -> io::Result<()> {
        let handle = self.handle.as_ptr();
        // The live capture handle owns its link type.
        if unsafe { (self.api.data_link)(handle) } != DLT_NULL {
            return Err(io::Error::other("Npcap loopback did not report DLT_NULL"));
        }
        let port = self.destination.port();
        let filter = match kind {
            FilterKind::Udp => {
                format!(
                    "ip and udp and src host 127.0.0.1 and dst host 127.0.0.1 and dst port {port}"
                )
            }
            FilterKind::TcpSyn => format!(
                "ip and tcp and src host 127.0.0.1 and dst host 127.0.0.1 and dst port {port} and (tcp[13] & 0x12 = 0x02)"
            ),
            FilterKind::TcpData => format!(
                "ip and tcp and src host 127.0.0.1 and dst host 127.0.0.1 and dst port {port}"
            ),
        };
        let filter = CString::new(filter).expect("ASCII IPv4 loopback capture filter");
        let mut program = FilterProgram {
            len: 0,
            code: ptr::null_mut(),
        };
        // The output program and filter are initialized for pcap_compile, which owns any
        // allocated instructions until pcap_freecode.
        let compiled =
            unsafe { (self.api.compile)(handle, &mut program, filter.as_ptr(), 1, u32::MAX) };
        if compiled != 0 {
            return Err(io::Error::other(
                "could not compile owned-loopback capture filter",
            ));
        }
        // pcap_setfilter installs a copy of the instructions.
        let result = unsafe {
            let result = (self.api.set_filter)(handle, &mut program);
            (self.api.free_code)(&mut program);
            result
        };
        if result != 0 {
            return Err(io::Error::other(
                "could not install owned-loopback capture filter",
            ));
        }
        Ok(())
    }

    pub(super) async fn receive(
        &mut self,
        expected_payload: &[u8],
        timeout: Duration,
    ) -> io::Result<CapturedUdp> {
        let destination_port = self.destination.port();
        self.receive_matching(timeout, "expected UDP payload was not captured", |packet| {
            Ok(parse_loopback_udp(
                packet.bytes,
                destination_port,
                expected_payload,
            ))
        })
        .await
    }

    pub(super) async fn receive_syn(
        &mut self,
        source_port: u16,
        timeout: Duration,
    ) -> io::Result<CapturedSyn> {
        let destination_port = self.destination.port();
        self.receive_matching(timeout, "expected TCP SYN was not captured", |packet| {
            Ok(parse_loopback_syn(packet.bytes, destination_port)
                .filter(|observed| observed.source_port == source_port))
        })
        .await
    }

    async fn receive_matching<T>(
        &mut self,
        timeout: Duration,
        timeout_message: &'static str,
        mut parse: impl FnMut(CapturedPacket<'_>) -> io::Result<Option<T>>,
    ) -> io::Result<T> {
        tokio::time::timeout(timeout, async {
            loop {
                for _ in 0..32 {
                    if let Some(packet) = self.next_packet()?
                        && let Some(observed) = parse(packet)?
                    {
                        return Ok(observed);
                    }
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, timeout_message))?
    }

    fn next_packet(&mut self) -> io::Result<Option<CapturedPacket<'_>>> {
        let mut header = ptr::null_mut();
        let mut data = ptr::null();
        // Nonblocking pcap_next_ex borrows its output buffers until the next read.
        match unsafe { (self.api.next)(self.handle.as_ptr(), &mut header, &mut data) } {
            1 if !header.is_null() && !data.is_null() => {
                // A successful read with nonnull outputs supplies a header and caplen bytes.
                let header = unsafe { &*header };
                let captured_len = header.captured_len as usize;
                if captured_len > MAX_CAPTURE_BYTES {
                    return Err(io::Error::other(
                        "Npcap returned a capture larger than the snapshot limit",
                    ));
                }
                if header.captured_len != header.wire_len {
                    return Ok(None);
                }
                let timestamp = (header.seconds >= 0
                    && (0..1_000_000).contains(&header.microseconds))
                .then(|| Duration::new(header.seconds as u64, header.microseconds as u32 * 1000));
                // The data remains live until the next Npcap read on this handle.
                let bytes = unsafe { std::slice::from_raw_parts(data, captured_len) };
                Ok(Some(CapturedPacket { bytes, timestamp }))
            }
            0 => Ok(None),
            _ => Err(io::Error::other("Npcap loopback read failed")),
        }
    }

    fn check_reported_capture_drops(&self) -> io::Result<()> {
        let mut stats = PacketStats::default();
        // This live handle owns the capture. The output follows Windows libpcap's ABI.
        if unsafe { (self.api.stats)(self.handle.as_ptr(), &mut stats) } != 0 {
            return Err(io::Error::other("Npcap did not provide capture statistics"));
        }
        if stats.dropped != 0 || stats.interface_dropped != 0 {
            return Err(io::Error::other("Npcap reported capture drops"));
        }
        Ok(())
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        // Close before the field owning the Npcap library is dropped.
        unsafe { (self.api.close)(self.handle.as_ptr()) };
    }
}

struct LoopbackIpv4<'a> {
    transport: &'a [u8],
    flags: u16,
    ttl: u8,
}

fn parse_loopback_ipv4(packet: &[u8], protocol: u8) -> Option<LoopbackIpv4<'_>> {
    let ipv4 = packet.strip_prefix(&2u32.to_ne_bytes())?;
    let header = ipv4.get(..20)?;
    let header_len = usize::from(header[0] & 0x0f) * 4;
    let total_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    let flags = u16::from_be_bytes([header[6], header[7]]);
    if header[0] >> 4 != 4
        || header_len < 20
        || header[9] != protocol
        || flags & 0x3fff != 0
        || header[12..16] != Ipv4Addr::LOCALHOST.octets()
        || header[16..20] != Ipv4Addr::LOCALHOST.octets()
    {
        return None;
    }
    Some(LoopbackIpv4 {
        transport: ipv4.get(header_len..total_len)?,
        flags,
        ttl: header[8],
    })
}

fn parse_loopback_udp(
    packet: &[u8],
    destination_port: u16,
    expected: &[u8],
) -> Option<CapturedUdp> {
    let ipv4 = parse_loopback_ipv4(packet, 17)?;
    let udp = ipv4.transport;
    let ports = udp.get(..8)?;
    let source_port = u16::from_be_bytes([ports[0], ports[1]]);
    let destination = u16::from_be_bytes([ports[2], ports[3]]);
    let udp_len = usize::from(u16::from_be_bytes([ports[4], ports[5]]));
    (source_port != 0
        && destination == destination_port
        && udp.len() == udp_len
        && &udp[8..] == expected)
        .then_some(CapturedUdp {
            source_port,
            dont_fragment: ipv4.flags & 0x4000 != 0,
            ttl: ipv4.ttl,
        })
}

fn parse_loopback_syn(packet: &[u8], destination_port: u16) -> Option<CapturedSyn> {
    let tcp = parse_loopback_tcp(packet, destination_port)?;
    tcp.is_syn().then_some(CapturedSyn {
        source_port: tcp.source_port,
        ttl: tcp.ttl,
    })
}

struct LoopbackTcp<'a> {
    source_port: u16,
    sequence: u32,
    flags: u8,
    payload: &'a [u8],
    ttl: u8,
}

impl LoopbackTcp<'_> {
    fn is_syn(&self) -> bool {
        self.flags & 0x12 == 0x02
    }
}

fn parse_loopback_tcp(packet: &[u8], destination_port: u16) -> Option<LoopbackTcp<'_>> {
    let ipv4 = parse_loopback_ipv4(packet, 6)?;
    let tcp = ipv4.transport.get(..20)?;
    let header_len = usize::from(tcp[12] >> 4) * 4;
    let source_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let destination = u16::from_be_bytes([tcp[2], tcp[3]]);
    if source_port == 0 || destination != destination_port || header_len < 20 {
        return None;
    }
    let payload = ipv4.transport.get(header_len..)?;
    Some(LoopbackTcp {
        source_port,
        sequence: u32::from_be_bytes(tcp[4..8].try_into().ok()?),
        flags: tcp[13],
        payload,
        ttl: ipv4.ttl,
    })
}
