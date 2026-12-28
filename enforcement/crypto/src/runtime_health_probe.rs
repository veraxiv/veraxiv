//! Fixed read-only probe over a verified adapter socket. It transports no
//! credential, target selector, action or authorization request.
use crate::{Error, Result};
use serde_json::Value;
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};
#[cfg(target_os = "linux")]
fn connect(path: &str) -> Result<UnixStream> {
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() >= address.sun_path.len() || bytes.contains(&0) {
        return Err(Error::Schema);
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (index, byte) in bytes.iter().enumerate() {
        address.sun_path[index] = *byte as libc::c_char;
    }
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err(Error::Schema);
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let length = (std::mem::size_of::<libc::sa_family_t>() + bytes.len() + 1) as libc::socklen_t;
    if unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast(),
            length,
        )
    } != 0
    {
        // Full Unix backlogs (EAGAIN) are unavailable, never blindly retried.
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(Error::Schema);
        }
        let mut poll = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        if unsafe { libc::poll(&mut poll, 1, 3000) } != 1 {
            return Err(Error::Schema);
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
            || error != 0
            || length as usize != std::mem::size_of::<libc::c_int>()
        {
            return Err(Error::Schema);
        }
    }
    let stream = unsafe { UnixStream::from_raw_fd(fd.into_raw_fd()) };
    stream.set_nonblocking(false).map_err(|_| Error::Schema)?;
    Ok(stream)
}
#[cfg(not(target_os = "linux"))]
fn connect(_: &str) -> Result<UnixStream> {
    Err(Error::Schema)
}
pub fn probe(path: &str, owner: u32, group: Option<u32>) -> Result<Value> {
    if unsafe { libc::geteuid() } == 0 || owner == 0 || group == Some(0) {
        return Err(Error::Schema);
    }
    crate::local_ipc::verify(path, owner, group).map_err(|_| Error::Schema)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut stream = connect(path)?;
    if crate::local_ipc::peer_uid(&stream).map_err(|_| Error::Schema)? != owner {
        return Err(Error::Schema);
    }
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|_| Error::Schema)?;
    stream.write_all(b"POST /v1/health/target HTTP/1.1\r\nHost: adapter.invalid\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").map_err(|_|Error::Schema)?;
    let mut raw = Vec::new();
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(Error::Schema)?;
        if remaining.is_zero() {
            return Err(Error::Schema);
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|_| Error::Schema)?;
        let mut bytes = [0u8; 1024];
        let size = stream.read(&mut bytes).map_err(|_| Error::Schema)?;
        if size == 0 {
            break;
        }
        if size > 8192 - raw.len() {
            return Err(Error::Schema);
        }
        raw.extend_from_slice(&bytes[..size]);
    }
    if raw.len() > 8192 {
        return Err(Error::Schema);
    }
    let split = raw
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .ok_or(Error::Schema)?;
    let headers = std::str::from_utf8(&raw[..split]).map_err(|_| Error::Schema)?;
    let mut lines = headers.split("\r\n");
    let status = lines.next().ok_or(Error::Schema)?;
    let fields: Vec<_> = status.split(' ').collect();
    if fields.len() < 3 || fields[0] != "HTTP/1.1" || !matches!(fields[1], "200" | "503") {
        return Err(Error::Schema);
    }
    let mut length = None;
    let mut content_type = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(Error::Schema)?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(Error::Schema);
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(Error::Schema);
            }
            length = Some(value.trim().parse::<usize>().map_err(|_| Error::Schema)?);
        }
        if name.eq_ignore_ascii_case("content-type") {
            if content_type || value.trim().split(';').next() != Some("application/json") {
                return Err(Error::Schema);
            }
            content_type = true;
        }
    }
    let body = &raw[split + 4..];
    if !content_type || length != Some(body.len()) || body.len() > 1024 {
        return Err(Error::Schema);
    }
    let value = crate::parse(body)?;
    if value.as_object().ok_or(Error::Schema)?.len() != 2
        || !value["recorded"].is_boolean()
        || (value["recorded"] == true
            && (!matches!(
                value["status"].as_str(),
                Some("AVAILABLE" | "UNAVAILABLE" | "DEGRADED")
            ) || fields[1] != "200"))
        || (value["recorded"] == false && (value["status"] != "UNKNOWN" || fields[1] != "503"))
    {
        return Err(Error::Schema);
    }
    Ok(value)
}
