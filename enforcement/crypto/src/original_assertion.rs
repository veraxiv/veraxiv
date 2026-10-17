//! Original proof transport only. Native identity owns signature, enrollment,
//! replay and expiry admission. This module never constructs signed claims.
use serde::Deserialize;
use std::{
    io::{Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    path::Path,
    time::{Duration, Instant},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub socket_path: String,
    pub owner_uid: u32,
    pub socket_gid: u32,
}
pub struct Sensitive(pub Vec<u8>);
impl Drop for Sensitive {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}
// The stream is nonblocking. Polling preserves one absolute deadline without
// refreshing SO_RCVTIMEO after the peer has closed its write side (Darwin can
// reject that update even while the rest of a framed response is buffered).
fn read_until(stream: &mut UnixStream, mut output: &mut [u8], deadline: Instant) -> Result<(), ()> {
    use std::os::fd::AsRawFd;
    while !output.is_empty() {
        let remaining = deadline.checked_duration_since(Instant::now()).ok_or(())?;
        if remaining.is_zero() {
            return Err(());
        }
        let timeout = remaining
            .as_millis()
            .saturating_add(1)
            .min(i32::MAX as u128) as i32;
        let mut descriptor = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut descriptor, 1, timeout) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(());
        }
        if ready == 0 {
            continue;
        }
        if descriptor.revents & libc::POLLNVAL != 0 {
            return Err(());
        }
        let count = match stream.read(output) {
            Ok(count) => count,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => return Err(()),
        };
        if count == 0 {
            return Err(());
        }
        output = &mut output[count..];
    }
    if Instant::now() >= deadline {
        return Err(());
    }
    Ok(())
}

impl Source {
    pub fn validate(&self) -> Result<(), ()> {
        if self.owner_uid == 0
            || self.socket_gid == 0
            || !Path::new(&self.socket_path).is_absolute()
            || self.socket_path.len() > 100
        {
            return Err(());
        }
        Ok(())
    }
    pub fn fetch(&self) -> Result<Sensitive, ()> {
        self.validate()?;
        if unsafe { libc::geteuid() } == 0 {
            return Err(());
        }
        let mut stream = crate::local_ipc::connect_verified(
            &self.socket_path,
            self.owner_uid,
            Some(self.socket_gid),
        )
        .map_err(|_| ())?;
        stream.set_nonblocking(true).map_err(|_| ())?;
        let request = br#"{"schema_version":"1.0","operation":"get-workload-assertion"}"#;
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .map_err(|_| ())?;
        stream
            .write_all(&(request.len() as u32).to_be_bytes())
            .map_err(|_| ())?;
        stream.write_all(request).map_err(|_| ())?;
        stream.shutdown(Shutdown::Write).map_err(|_| ())?;
        let deadline = Instant::now() + Duration::from_secs(12);
        let mut size = [0; 4];
        read_until(&mut stream, &mut size, deadline)?;
        let size = u32::from_be_bytes(size) as usize;
        if size == 0 || size > 20000 {
            return Err(());
        }
        let mut raw = Sensitive(vec![0; size]);
        read_until(&mut stream, &mut raw.0, deadline)?;
        let value = crate::parse(&raw.0).map_err(|_| ())?;
        let token = value["assertion"].as_str().ok_or(())?;
        if value.as_object().ok_or(())?.len() != 2
            || value["schema_version"] != "1.0"
            || token.is_empty()
            || token.len() > 16384
            || token.split('.').count() != 3
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(());
        }
        Ok(Sensitive(token.as_bytes().to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(1);
    struct Broker {
        root: std::path::PathBuf,
        source: Source,
        listener: std::os::unix::net::UnixListener,
    }
    impl Broker {
        fn new() -> Self {
            let uid = unsafe { libc::geteuid() };
            let gid = unsafe { libc::getegid() };
            assert!(
                uid != 0 && gid != 0,
                "original proof fixture requires a nonroot service user/group"
            );
            let root = std::path::PathBuf::from(format!(
                "/tmp/vrx-proof-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir(&root).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o710)).unwrap();
            std::os::unix::fs::chown(&root, None, Some(gid)).unwrap();
            let path = root.join("proof.sock");
            let listener = crate::local_ipc::bind(path.to_str().unwrap(), uid, Some(gid)).unwrap();
            Self {
                root,
                source: Source {
                    socket_path: path.to_str().unwrap().into(),
                    owner_uid: uid,
                    socket_gid: gid,
                },
                listener,
            }
        }
        fn respond(
            &self,
            response: Vec<u8>,
            declared: Option<usize>,
            fragment: bool,
        ) -> std::thread::JoinHandle<()> {
            let listener = self.listener.try_clone().unwrap();
            std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut length = [0; 4];
                stream.read_exact(&mut length).unwrap();
                let size = u32::from_be_bytes(length) as usize;
                assert!(size <= 128);
                let mut request = vec![0; size];
                stream.read_exact(&mut request).unwrap();
                assert_eq!(
                    crate::parse(&request).unwrap(),
                    serde_json::json!({"schema_version":"1.0","operation":"get-workload-assertion"})
                );
                let mut extra = [0];
                assert_eq!(stream.read(&mut extra).unwrap(), 0);
                stream
                    .write_all(&(declared.unwrap_or(response.len()) as u32).to_be_bytes())
                    .unwrap();
                if fragment {
                    for chunk in response.chunks(3) {
                        if stream.write_all(chunk).is_err() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                } else {
                    let _ = stream.write_all(&response);
                }
                let _ = stream.shutdown(Shutdown::Write);
            })
        }
    }
    impl Drop for Broker {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).unwrap();
        }
    }
    #[test]
    fn original_proof_transport_reads_immediate_response_after_header() {
        let b = Broker::new();
        let w = b.respond(
            br#"{"schema_version":"1.0","assertion":"synthetic.header.signature"}"#.to_vec(),
            None,
            false,
        );
        let proof = b
            .source
            .fetch()
            .expect("exact original-proof transport frame");
        assert!(proof.0 == b"synthetic.header.signature");
        w.join().unwrap();
    }
    #[test]
    fn original_proof_transport_retains_absolute_deadline_across_fragments() {
        let (mut receiver, mut sender) = UnixStream::pair().unwrap();
        receiver.set_nonblocking(true).unwrap();
        let w = std::thread::spawn(move || {
            for _ in 0..10 {
                if sender.write_all(b"a").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let start = Instant::now();
        assert!(
            read_until(
                &mut receiver,
                &mut [0; 16],
                start + Duration::from_millis(40)
            )
            .is_err()
        );
        assert!(start.elapsed() < Duration::from_millis(500));
        drop(receiver);
        w.join().unwrap();
    }
    #[test]
    fn original_proof_transport_reads_fragmented_exact_frame() {
        let b = Broker::new();
        let w = b.respond(
            br#"{"schema_version":"1.0","assertion":"synthetic.header.signature"}"#.to_vec(),
            None,
            true,
        );
        let proof = b.source.fetch().expect("fragmented original-proof frame");
        assert!(proof.0 == b"synthetic.header.signature");
        w.join().unwrap();
    }
    #[test]
    fn original_proof_transport_refuses_truncated_declared_response() {
        let b = Broker::new();
        let w = b.respond(b"{}".to_vec(), Some(100), false);
        assert!(b.source.fetch().is_err());
        w.join().unwrap();
    }
    #[test]
    fn original_proof_transport_refuses_closed_shape_and_duplicate_fields() {
        for raw in [
            br#"{"schema_version":"1.0","assertion":"a.b.c","extra":true}"#.as_slice(),
            br#"{"schema_version":"1.0","assertion":"a.b.c","assertion":"d.e.f"}"#.as_slice(),
        ] {
            let b = Broker::new();
            let w = b.respond(raw.to_vec(), None, false);
            assert!(b.source.fetch().is_err());
            w.join().unwrap();
        }
    }
    #[test]
    fn original_proof_transport_refuses_wrong_peer_and_unbounded_configuration() {
        let mut b = Broker::new();
        b.source.owner_uid += 1;
        assert!(b.source.fetch().is_err());
        b.source.owner_uid = unsafe { libc::geteuid() };
        b.source.socket_path = "/".repeat(101);
        assert!(b.source.validate().is_err());
    }
}
