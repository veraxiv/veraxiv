//! Filesystem boundaries for private service sockets. Peer credentials must
//! still be checked by each server; group access alone is not authentication.
use std::{
    fs, io,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt, chown},
            net::{UnixListener, UnixStream},
        },
    },
    path::Path,
};

/// Kernel identity of the connected endpoint, independent of socket pathname.
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    #[cfg(target_os = "linux")]
    {
        let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut credentials as *mut libc::ucred).cast(),
                &mut length,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if length as usize != std::mem::size_of::<libc::ucred>() {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        return Ok(credentials.uid);
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        let (mut uid, mut gid) = (0, 0);
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok(uid);
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

fn parent(path: &Path, owner: u32, group: Option<u32>) -> io::Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let metadata = fs::symlink_metadata(directory)?;
    let mode = if group.is_some() { 0o710 } else { 0o700 };
    if !metadata.is_dir()
        || metadata.uid() != owner
        || metadata.mode() & 0o777 != mode
        || group.is_some_and(|gid| gid == 0 || metadata.gid() != gid)
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    Ok(())
}

pub fn verify(path: &str, owner: u32, group: Option<u32>) -> io::Result<()> {
    let path = Path::new(path);
    parent(path, owner, group)?;
    let metadata = fs::symlink_metadata(path)?;
    let mode = if group.is_some() { 0o660 } else { 0o600 };
    if !metadata.file_type().is_socket()
        || metadata.uid() != owner
        || metadata.mode() & 0o777 != mode
        || group.is_some_and(|gid| metadata.gid() != gid)
    {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    Ok(())
}

/// Bounded local connect followed by actual kernel-peer verification. No
/// payload is written until this returns. Full backlogs fail without retry.
pub fn connect_verified(path: &str, owner: u32, group: Option<u32>) -> io::Result<UnixStream> {
    if owner == 0 || group == Some(0) || !Path::new(path).is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    verify(path, owner, group)?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        let bytes = path.as_bytes();
        if bytes.is_empty() || bytes.len() >= address.sun_path.len() || bytes.contains(&0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (index, byte) in bytes.iter().enumerate() {
            address.sun_path[index] = *byte as libc::c_char;
        }
        let raw = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let length =
            (std::mem::size_of::<libc::sa_family_t>() + bytes.len() + 1) as libc::socklen_t;
        if unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&address as *const libc::sockaddr_un).cast(),
                length,
            )
        } != 0
        {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINPROGRESS) {
                return Err(error);
            }
            let mut poll = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            if unsafe { libc::poll(&mut poll, 1, 3000) } != 1 {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let mut error: libc::c_int = 0;
            let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            if unsafe {
                libc::getsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&mut error as *mut libc::c_int).cast(),
                    &mut length,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            if error != 0 {
                return Err(io::Error::from_raw_os_error(error));
            }
            if length as usize != std::mem::size_of::<libc::c_int>() {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        let stream = unsafe { UnixStream::from_raw_fd(fd.into_raw_fd()) };
        stream.set_nonblocking(false)?;
        if peer_uid(&stream)? != owner {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(stream)
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd};
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        let bytes = path.as_bytes();
        if bytes.is_empty() || bytes.len() >= address.sun_path.len() || bytes.contains(&0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
        address.sun_len = u8::try_from(length).map_err(|_| io::ErrorKind::InvalidInput)?;
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (index, byte) in bytes.iter().enumerate() {
            address.sun_path[index] = *byte as libc::c_char;
        }
        let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // BSD sockets lack the Linux atomic socket flags. Set both immediately
        // on the owned descriptor, before connection or any assertion bytes.
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0
            || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        if unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&address as *const libc::sockaddr_un).cast(),
                length as libc::socklen_t,
            )
        } != 0
        {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINPROGRESS) {
                return Err(error);
            }
            let mut poll = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            if unsafe { libc::poll(&mut poll, 1, 3000) } != 1 {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let mut error: libc::c_int = 0;
            let mut size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            if unsafe {
                libc::getsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&mut error as *mut libc::c_int).cast(),
                    &mut size,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            if size as usize != std::mem::size_of::<libc::c_int>() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if error != 0 {
                return Err(io::Error::from_raw_os_error(error));
            }
        }
        let stream = unsafe { UnixStream::from_raw_fd(fd.into_raw_fd()) };
        stream.set_nonblocking(false)?;
        if peer_uid(&stream)? != owner {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(stream)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    Err(io::ErrorKind::Unsupported.into())
}

pub fn bind(path: &str, owner: u32, group: Option<u32>) -> io::Result<UnixListener> {
    let path = Path::new(path);
    parent(path, owner, group)?;
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
        Ok(_) => return Err(io::Error::from(io::ErrorKind::AlreadyExists)),
    }
    let listener = UnixListener::bind(path)?;
    if let Some(gid) = group {
        chown(path, None, Some(gid))?;
    }
    fs::set_permissions(
        path,
        fs::Permissions::from_mode(if group.is_some() { 0o660 } else { 0o600 }),
    )?;
    Ok(listener)
}
