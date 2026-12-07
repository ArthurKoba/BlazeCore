use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use tokio::task::{JoinHandle, spawn_blocking};

use crate::resources::BudgetPermit;

const READ_CHUNK_BYTES: u64 = 16 * 1024;

// Keep the reservation with the file while a blocking read owns it.
struct ReservedFile {
    file: File,
    _permit: BudgetPermit,
}

impl ReservedFile {
    fn read_chunk(mut self, size: usize) -> io::Result<(Self, Bytes)> {
        let mut bytes = vec![0; size];
        let length = loop {
            match self.file.read(&mut bytes) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => break result?,
            }
        };
        if length == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "fallback file truncated",
            ));
        }
        bytes.truncate(length);
        Ok((self, Bytes::from(bytes)))
    }
}

pub(super) struct FileBody {
    file: Option<ReservedFile>,
    pending: Option<JoinHandle<io::Result<(ReservedFile, Bytes)>>>,
    remaining: u64,
}

impl FileBody {
    pub(super) fn from_file(file: File, length: u64, permit: BudgetPermit) -> Self {
        Self {
            file: Some(ReservedFile {
                file,
                _permit: permit,
            }),
            pending: None,
            remaining: length,
        }
    }
}

impl Body for FileBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let Self {
            file,
            pending,
            remaining,
        } = self.as_mut().get_mut();
        if *remaining == 0 {
            return Poll::Ready(None);
        }
        let task = pending.get_or_insert_with(|| {
            let file = file.take().expect("fallback file between reads");
            let size = (*remaining).min(READ_CHUNK_BYTES) as usize;
            spawn_blocking(move || file.read_chunk(size))
        });
        let result = ready!(Pin::new(task).poll(cx));
        *pending = None;
        match result.map_err(io::Error::other).and_then(|result| result) {
            Ok((opened, bytes)) => {
                *remaining -= bytes.len() as u64;
                *file = Some(opened);
                Poll::Ready(Some(Ok(Frame::data(bytes))))
            }
            Err(error) => {
                *remaining = 0;
                Poll::Ready(Some(Err(error)))
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

pub(super) async fn open(
    root: PathBuf,
    request: String,
    permit: BudgetPermit,
) -> io::Result<(FileBody, PathBuf, u64)> {
    spawn_blocking(move || {
        let (file, path, length) = open_file(&root, &request)?;
        let body = FileBody::from_file(file, length, permit);
        Ok((body, path, length))
    })
    .await
    .map_err(io::Error::other)?
}

fn open_file(root: &Path, request: &str) -> io::Result<(File, PathBuf, u64)> {
    let mut relative = request_path(request)?;
    let root_path = root.canonicalize()?;
    let root = options(true).open(&root_path)?;
    if !root.metadata()?.is_dir() {
        return Err(forbidden());
    }
    let mut file = open_candidate(&root, &root_path, &relative)?;
    let mut metadata = file.metadata()?;
    if metadata.is_dir() {
        relative.push("index.html");
        file = open_candidate(&root, &root_path, &relative)?;
        metadata = file.metadata()?;
    }
    if !metadata.is_file() {
        return Err(forbidden());
    }
    Ok((file, relative, metadata.len()))
}

fn request_path(request: &str) -> io::Result<PathBuf> {
    #[cfg(windows)]
    if request.contains(':') {
        return Err(forbidden());
    }
    let mut relative = PathBuf::new();
    for component in Path::new(request).components() {
        match component {
            Component::Normal(name) => relative.push(name),
            Component::CurDir => {}
            _ => return Err(forbidden()),
        }
    }
    Ok(relative)
}

fn forbidden() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "invalid static fallback path",
    )
}

fn options(directory: bool) -> OpenOptions {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if directory {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let search = libc::O_PATH;
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let search = 0;
            options.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | search);
        } else {
            // Opening a FIFO must not block while checking the file type.
            options.custom_flags(libc::O_NONBLOCK);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
        if directory {
            options.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = directory;
    options
}

fn open_candidate(root: &File, root_path: &Path, relative: &Path) -> io::Result<File> {
    // Resolve legitimate links first. The handle checks below guard the actual open.
    let path = root_path.join(relative).canonicalize()?;
    let relative = path.strip_prefix(root_path).map_err(|_| forbidden())?;
    #[cfg(target_os = "linux")]
    match open_beneath(root, relative) {
        Err(error) if error.raw_os_error() == Some(libc::ENOSYS) => {}
        result => return result,
    }
    #[cfg(not(target_os = "linux"))]
    let _ = relative;

    let file = options(false).open(path)?;
    if handle_path(root)? != root_path || !handle_path(&file)?.starts_with(root_path) {
        return Err(forbidden());
    }
    Ok(file)
}

#[cfg(target_os = "linux")]
fn open_beneath(root: &File, relative: &Path) -> io::Result<File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    let path = if relative.as_os_str().is_empty() {
        Path::new(".")
    } else {
        relative
    };
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| forbidden())?;
    // All fields of the extendible kernel ABI are integers, with zero padding.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS;
    // The string and kernel ABI struct are alive for the syscall.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of_val(&how),
        )
    };
    if fd < 0 {
        let error = io::Error::last_os_error();
        return Err(match error.raw_os_error() {
            Some(libc::EXDEV) | Some(libc::ELOOP) | Some(libc::EAGAIN) => forbidden(),
            _ => error,
        });
    }
    // A successful openat2 transfers ownership of a new descriptor.
    Ok(unsafe { File::from_raw_fd(fd as libc::c_int) })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn handle_path(file: &File) -> io::Result<PathBuf> {
    use std::os::fd::AsRawFd;
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

#[cfg(target_vendor = "apple")]
fn handle_path(file: &File) -> io::Result<PathBuf> {
    use std::ffi::{CStr, OsStr};
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

    let mut buffer = [0; libc::PATH_MAX as usize];
    // F_GETPATH writes a NUL-terminated path into the caller's PATH_MAX buffer.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, buffer.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let path = CStr::from_bytes_until_nul(&buffer).map_err(io::Error::other)?;
    Ok(PathBuf::from(OsStr::from_bytes(path.to_bytes())))
}

#[cfg(windows)]
fn handle_path(file: &File) -> io::Result<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::{ffi::OsStringExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
    };

    let mut buffer = vec![0; 512];
    loop {
        // The open handle and writable UTF-16 buffer remain live for the call.
        let length = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            )
        } as usize;
        match length {
            0 => return Err(io::Error::last_os_error()),
            length if length < buffer.len() => {
                return Ok(PathBuf::from(OsString::from_wide(&buffer[..length])));
            }
            length => buffer.resize(length + 1, 0),
        }
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
)))]
fn handle_path(_: &File) -> io::Result<PathBuf> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "static fallback requires opened-file path verification",
    ))
}
