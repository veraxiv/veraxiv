//! Real private Unix socket checks. Run as the non-root service/operator user.
use std::{
    fs,
    io::{Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::PathBuf,
};
use veraxiv_crypto::local_ipc;
struct Fixture {
    directory: PathBuf,
    path: String,
    listener: UnixListener,
    uid: u32,
}
impl Fixture {
    fn new() -> Self {
        let uid = unsafe { libc::geteuid() };
        assert!(uid > 0, "private IPC checks require a non-root user");
        let mut random = [0u8; 8];
        getrandom::getrandom(&mut random).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "vrx-ipc-{}",
            random
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.join("s").to_str().unwrap().to_owned();
        let listener = local_ipc::bind(&path, uid, None).unwrap();
        Self {
            directory,
            path,
            listener,
            uid,
        }
    }
    fn no_connection(&self) {
        self.listener.set_nonblocking(true).unwrap();
        assert_eq!(
            self.listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.directory).unwrap();
    }
}
#[test]
fn verifies_connected_kernel_peer_before_real_bidirectional_bytes() {
    let fixture = Fixture::new();
    let mut client = local_ipc::connect_verified(&fixture.path, fixture.uid, None).unwrap();
    assert_eq!(local_ipc::peer_uid(&client).unwrap(), fixture.uid);
    let (mut server, _) = fixture.listener.accept().unwrap();
    assert_eq!(local_ipc::peer_uid(&server).unwrap(), fixture.uid);
    client.write_all(b"bounded-original-frame").unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let mut frame = Vec::new();
    server.read_to_end(&mut frame).unwrap();
    assert_eq!(frame, b"bounded-original-frame");
    server.write_all(b"observed-peer").unwrap();
    server.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"observed-peer");
}
#[test]
fn rejects_shared_socket_and_parent_modes_before_connection() {
    let fixture = Fixture::new();
    fs::set_permissions(&fixture.path, fs::Permissions::from_mode(0o660)).unwrap();
    assert!(local_ipc::connect_verified(&fixture.path, fixture.uid, None).is_err());
    fixture.no_connection();
    fs::set_permissions(&fixture.path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&fixture.directory, fs::Permissions::from_mode(0o770)).unwrap();
    assert!(local_ipc::connect_verified(&fixture.path, fixture.uid, None).is_err());
    fixture.no_connection();
}
#[test]
fn refuses_wrong_owner_root_identity_relative_and_ambiguous_paths() {
    let fixture = Fixture::new();
    for (path, owner) in [(&fixture.path, fixture.uid + 1), (&fixture.path, 0)] {
        assert!(local_ipc::connect_verified(path, owner, None).is_err());
    }
    for path in ["relative.sock", "", "bad\0socket"] {
        assert!(local_ipc::connect_verified(path, fixture.uid, None).is_err());
    }
    assert!(local_ipc::connect_verified(&fixture.path, fixture.uid, Some(0)).is_err());
    fixture.no_connection();
}
#[test]
fn socket_links_and_regular_files_cannot_substitute_for_the_private_endpoint() {
    let fixture = Fixture::new();
    let linked = fixture.directory.join("link");
    std::os::unix::fs::symlink(&fixture.path, &linked).unwrap();
    assert!(local_ipc::connect_verified(linked.to_str().unwrap(), fixture.uid, None).is_err());
    let file = fixture.directory.join("file");
    fs::write(&file, b"not a socket").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(local_ipc::connect_verified(file.to_str().unwrap(), fixture.uid, None).is_err());
    fixture.no_connection();
}
#[test]
fn stale_endpoint_fails_without_retry_or_returning_an_unverified_stream() {
    let fixture = Fixture::new();
    let path = fixture.directory.join("stale");
    let listener = local_ipc::bind(path.to_str().unwrap(), fixture.uid, None).unwrap();
    drop(listener);
    let start = std::time::Instant::now();
    assert!(local_ipc::connect_verified(path.to_str().unwrap(), fixture.uid, None).is_err());
    assert!(start.elapsed() < std::time::Duration::from_secs(4));
    fixture.no_connection();
}
