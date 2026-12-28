//! Private, single-packet Unix transport. This validates content and framing,
//! not authority: callers must authenticate kernel peers and consumed admission.
use crate::application_secret::SecretBytes;
use crate::{
    Error, Result,
    application_secret::{MAX_SECRET_PACKET_BYTES, SecretPacket, SecretVersionRef},
};
use std::{
    io::{Read, Write},
    net::Shutdown,
    os::{fd::AsRawFd, unix::net::UnixStream},
    time::Instant,
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"VXT1";
const REQUEST_MAGIC: &[u8; 4] = b"VXA1";

fn valid_authorization_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
/// Metadata-only request on a verified, dedicated native connection. No source
/// path, tenant, recipient, version or secret value is accepted from the peer.
pub fn request(stream: &mut UnixStream, authorization_id: &str, deadline: Instant) -> Result<()> {
    if !valid_authorization_id(authorization_id) {
        return Err(Error::Malformed);
    }
    stream
        .set_nonblocking(true)
        .map_err(|_| Error::Unavailable)?;
    let mut header = [0u8; 6];
    header[..4].copy_from_slice(REQUEST_MAGIC);
    header[4..].copy_from_slice(&(authorization_id.len() as u16).to_be_bytes());
    write(stream, &header, deadline)?;
    write(stream, authorization_id.as_bytes(), deadline)?;
    if Instant::now() >= deadline {
        return Err(Error::Unavailable);
    }
    stream
        .shutdown(Shutdown::Write)
        .map_err(|_| Error::Unavailable)
}
pub fn receive_request(stream: &mut UnixStream, deadline: Instant) -> Result<String> {
    stream
        .set_nonblocking(true)
        .map_err(|_| Error::Unavailable)?;
    let mut header = [0u8; 6];
    exact(stream, &mut header, deadline)?;
    let length = u16::from_be_bytes([header[4], header[5]]) as usize;
    if &header[..4] != REQUEST_MAGIC || length == 0 || length > 128 {
        return Err(Error::Malformed);
    }
    let mut bytes = vec![0u8; length];
    exact(stream, &mut bytes, deadline)?;
    let mut trailing = [0u8; 1];
    if read(stream, &mut trailing, deadline)? != 0 {
        return Err(Error::Malformed);
    }
    let id = String::from_utf8(bytes).map_err(|_| Error::Malformed)?;
    if !valid_authorization_id(&id) {
        return Err(Error::Malformed);
    }
    Ok(id)
}

pub fn request_http(
    stream: &mut UnixStream,
    authorization_id: &str,
    deadline: Instant,
) -> Result<()> {
    if !valid_authorization_id(authorization_id) {
        return Err(Error::Malformed);
    }
    stream
        .set_nonblocking(true)
        .map_err(|_| Error::Unavailable)?;
    let body = format!("{{\"authorization_id\":\"{authorization_id}\"}}");
    let header = format!(
        "POST /v1/dispatch-secret HTTP/1.1\r\nHost: local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    write(stream, header.as_bytes(), deadline)?;
    write(stream, body.as_bytes(), deadline)?;
    stream
        .shutdown(Shutdown::Write)
        .map_err(|_| Error::Unavailable)
}

pub fn send_original_read_request(
    stream: &mut UnixStream,
    action_id: &str,
    authorization: &str,
    body: &serde_json::Value,
    deadline: Instant,
) -> Result<()> {
    if action_id.is_empty()
        || action_id.len() > 128
        || !action_id.as_bytes()[0].is_ascii_alphanumeric()
        || !action_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
    {
        return Err(Error::Malformed);
    }
    let token = authorization
        .strip_prefix("Bearer ")
        .ok_or(Error::Malformed)?;
    if token.is_empty()
        || token.len() > 16384
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
    {
        return Err(Error::Malformed);
    }
    veraxiv_contracts::validate("execute-request", body).map_err(|_| Error::Malformed)?;
    let body = serde_json::to_vec(body).map_err(|_| Error::Malformed)?;
    let mut frame=Zeroizing::new(format!("POST /v1/actions/{action_id}/read-secret HTTP/1.1\r\nHost: veraxiv-rust\r\nAuthorization: {authorization}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).into_bytes());
    frame.extend_from_slice(&body);
    stream
        .set_nonblocking(true)
        .map_err(|_| Error::Unavailable)?;
    write(stream, &frame, deadline)?;
    stream
        .shutdown(Shutdown::Write)
        .map_err(|_| Error::Unavailable)
}
pub fn send_http(stream: &mut UnixStream, packet: &SecretPacket, deadline: Instant) -> Result<()> {
    stream
        .set_nonblocking(true)
        .map_err(|_| Error::Unavailable)?;
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.veraxiv.secret-packet\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        8 + packet.packet_bytes().len()
    );
    write(stream, header.as_bytes(), deadline)?;
    send(stream, packet, deadline)
}
pub fn receive_http(
    stream: &mut UnixStream,
    reference: &SecretVersionRef,
    deadline: Instant,
) -> Result<SecretPacket> {
    stream
        .set_nonblocking(true)
        .map_err(|_| Error::Unavailable)?;
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        if header.len() >= 2048 {
            return Err(Error::Malformed);
        }
        let mut byte = [0u8; 1];
        exact(stream, &mut byte, deadline)?;
        header.push(byte[0]);
    }
    let header = std::str::from_utf8(&header).map_err(|_| Error::Malformed)?;
    let mut lines = header.split("\r\n");
    if lines.next() != Some("HTTP/1.1 200 OK") {
        return Err(Error::Malformed);
    }
    let mut fields = std::collections::BTreeMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(": ").ok_or(Error::Malformed)?;
        let name = name.to_ascii_lowercase();
        if fields.insert(name, value).is_some() {
            return Err(Error::Malformed);
        }
    }
    if fields.len() != 4
        || fields.get("content-type") != Some(&"application/vnd.veraxiv.secret-packet")
        || fields.get("connection") != Some(&"close")
        || fields.get("cache-control") != Some(&"no-store")
    {
        return Err(Error::Malformed);
    }
    let length = fields.get("content-length").ok_or(Error::Malformed)?;
    if !length.bytes().all(|b| b.is_ascii_digit()) || length.starts_with('0') {
        return Err(Error::Malformed);
    }
    let length: usize = length.parse().map_err(|_| Error::Malformed)?;
    if length <= 8 || length > 8 + MAX_SECRET_PACKET_BYTES {
        return Err(Error::Malformed);
    }
    let packet = receive(stream, reference, deadline)?;
    if length != 8 + packet.packet_bytes().len() {
        return Err(Error::Tampered);
    }
    Ok(packet)
}
/// Public original-workload response only AFTER durable release claim. No salt
/// or packet envelope reaches the workload; transport failure is not retried.
pub fn send_value_http(
    stream: &mut UnixStream,
    packet: &SecretPacket,
    deadline: Instant,
) -> Result<()> {
    stream
        .set_nonblocking(true)
        .map_err(|_| Error::Unavailable)?;
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nCache-Control: no-store\r\nPragma: no-cache\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        packet.value_bytes().len()
    );
    write(stream, header.as_bytes(), deadline)?;
    write(stream, packet.value_bytes(), deadline)?;
    if Instant::now() >= deadline {
        return Err(Error::Unavailable);
    }
    stream
        .shutdown(Shutdown::Write)
        .map_err(|_| Error::Unavailable)
}

/// Checked original-response bytes for the dedicated native workload client.
/// This is not a source lookup or fresh permission; the server owns authority.
pub fn receive_value_http(stream: &mut UnixStream, deadline: Instant) -> Result<SecretBytes> {
    stream
        .set_nonblocking(true)
        .map_err(|_| Error::Unavailable)?;
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        if header.len() >= 2048 {
            return Err(Error::Malformed);
        }
        let mut byte = [0u8; 1];
        exact(stream, &mut byte, deadline)?;
        header.push(byte[0]);
    }
    let header = std::str::from_utf8(&header).map_err(|_| Error::Malformed)?;
    let mut lines = header.split("\r\n");
    let status = lines.next().ok_or(Error::Malformed)?;
    if status != "HTTP/1.1 200 OK" {
        return Err(
            match status.split_whitespace().collect::<Vec<_>>().as_slice() {
                ["HTTP/1.1", "401", ..] => Error::Identity,
                ["HTTP/1.1", "403", ..] => Error::Trust,
                ["HTTP/1.1", "404", ..] => Error::NotFound,
                ["HTTP/1.1", "409", ..] => Error::Conflict,
                _ => Error::Unavailable,
            },
        );
    }
    let mut fields = std::collections::BTreeMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(": ").ok_or(Error::Malformed)?;
        if fields.insert(name.to_ascii_lowercase(), value).is_some() {
            return Err(Error::Malformed);
        }
    }
    if fields.len() != 6
        || fields.get("content-type") != Some(&"application/octet-stream")
        || fields.get("cache-control") != Some(&"no-store")
        || fields.get("pragma") != Some(&"no-cache")
        || fields.get("x-content-type-options") != Some(&"nosniff")
        || fields.get("connection") != Some(&"close")
    {
        return Err(Error::Malformed);
    }
    let length = fields.get("content-length").ok_or(Error::Malformed)?;
    if length.is_empty() || !length.bytes().all(|b| b.is_ascii_digit()) || length.starts_with('0') {
        return Err(Error::Malformed);
    }
    let length: usize = length.parse().map_err(|_| Error::Malformed)?;
    if length == 0 || length > super::application_secret::MAX_SECRET_VALUE_BYTES {
        return Err(Error::Malformed);
    }
    let mut bytes = Zeroizing::new(vec![0u8; length]);
    exact(stream, &mut bytes, deadline)?;
    let mut trailing = Zeroizing::new([0u8; 1]);
    if read(stream, trailing.as_mut(), deadline)? != 0 {
        return Err(Error::Malformed);
    }
    if Instant::now() >= deadline {
        return Err(Error::Unavailable);
    }
    SecretBytes::from_response(std::mem::take(&mut *bytes))
}

fn wait(stream: &UnixStream, deadline: Instant, event: i16) -> Result<()> {
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(Error::Unavailable)?;
        let milliseconds = remaining
            .as_millis()
            .saturating_add(1)
            .min(i32::MAX as u128) as i32;
        let mut descriptor = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: event,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut descriptor, 1, milliseconds) };
        if result < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if result <= 0
            || Instant::now() >= deadline
            || descriptor.revents & (libc::POLLNVAL | libc::POLLERR) != 0
        {
            return Err(Error::Unavailable);
        }
        // POLLHUP also wakes a reader so it can distinguish EOF from truncation.
        if descriptor.revents & (event | libc::POLLHUP) != 0 {
            return Ok(());
        }
    }
}
fn read(stream: &mut UnixStream, bytes: &mut [u8], deadline: Instant) -> Result<usize> {
    loop {
        wait(stream, deadline, libc::POLLIN)?;
        match stream.read(bytes) {
            Ok(size) => return Ok(size),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return Err(Error::Unavailable),
        }
    }
}
fn exact(stream: &mut UnixStream, mut bytes: &mut [u8], deadline: Instant) -> Result<()> {
    while !bytes.is_empty() {
        let size = read(stream, bytes, deadline)?;
        if size == 0 {
            return Err(Error::Tampered);
        }
        bytes = &mut bytes[size..];
    }
    Ok(())
}
fn write(stream: &mut UnixStream, mut bytes: &[u8], deadline: Instant) -> Result<()> {
    while !bytes.is_empty() {
        wait(stream, deadline, libc::POLLOUT)?;
        match stream.write(bytes) {
            Ok(0) => return Err(Error::Unavailable),
            Ok(size) => bytes = &bytes[size..],
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return Err(Error::Unavailable),
        }
    }
    Ok(())
}
/// Takes over stream framing/nonblocking mode; exactly one response then EOF.
/// The supplied absolute deadline must come from the verified admission and
/// must include source access and all prior hops, not restart for each read.
pub fn send(stream: &mut UnixStream, packet: &SecretPacket, deadline: Instant) -> Result<()> {
    stream
        .set_nonblocking(true)
        .map_err(|_| Error::Unavailable)?;
    let mut header = [0u8; 8];
    header[..4].copy_from_slice(MAGIC);
    header[4..].copy_from_slice(&(packet.packet_bytes().len() as u32).to_be_bytes());
    write(stream, &header, deadline)?;
    write(stream, packet.packet_bytes(), deadline)?;
    if Instant::now() >= deadline {
        return Err(Error::Unavailable);
    }
    stream
        .shutdown(Shutdown::Write)
        .map_err(|_| Error::Unavailable)
}
/// A failure returns only a static error; the partially read owned payload is
/// zeroized. Complete packet validation is repeated independently at each hop.
pub fn receive(
    stream: &mut UnixStream,
    reference: &SecretVersionRef,
    deadline: Instant,
) -> Result<SecretPacket> {
    reference.validate()?;
    stream
        .set_nonblocking(true)
        .map_err(|_| Error::Unavailable)?;
    let mut header = [0u8; 8];
    exact(stream, &mut header, deadline)?;
    let length = u32::from_be_bytes(header[4..].try_into().map_err(|_| Error::Tampered)?) as usize;
    if &header[..4] != MAGIC || length == 0 || length > MAX_SECRET_PACKET_BYTES {
        return Err(Error::Tampered);
    }
    let mut bytes = Zeroizing::new(vec![0u8; length]);
    exact(stream, &mut bytes, deadline)?;
    let mut trailing = Zeroizing::new([0u8; 1]);
    if read(stream, trailing.as_mut(), deadline)? != 0 {
        return Err(Error::Tampered);
    }
    let packet = SecretPacket::from_bytes(reference, std::mem::take(&mut *bytes))?;
    if Instant::now() >= deadline {
        return Err(Error::Unavailable);
    }
    Ok(packet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{thread, time::Duration};
    fn fixture() -> (SecretVersionRef, Vec<u8>) {
        let id = b"secret-a";
        let version = format!("sv-{}", "a".repeat(32));
        let value: Vec<u8> = (0..16384).map(|n| (n % 256) as u8).collect();
        let mut bytes = b"VXS1".to_vec();
        bytes.extend_from_slice(&[17; 32]);
        bytes.extend_from_slice(&(id.len() as u16).to_be_bytes());
        bytes.extend_from_slice(id);
        bytes.extend_from_slice(&(version.len() as u16).to_be_bytes());
        bytes.extend_from_slice(version.as_bytes());
        bytes.extend_from_slice(&(value.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&value);
        (
            SecretVersionRef {
                secret_id: "secret-a".into(),
                version_id: version,
                object_digest: veraxiv_crypto::raw_digest(&bytes),
            },
            bytes,
        )
    }
    fn raw(bytes: &[u8]) -> Vec<u8> {
        let mut frame = MAGIC.to_vec();
        frame.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        frame.extend_from_slice(bytes);
        frame
    }
    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(2)
    }
    #[test]
    fn custody_request_roundtrips_only_one_bounded_authorization_id() {
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        let writer =
            thread::spawn(move || request(&mut sender, "authorization_a-1", deadline()).unwrap());
        assert_eq!(
            receive_request(&mut receiver, deadline()).unwrap(),
            "authorization_a-1"
        );
        writer.join().unwrap();
    }
    #[test]
    fn private_http_hop_preserves_and_rechecks_the_complete_packet() {
        let (reference, bytes) = fixture();
        let packet = SecretPacket::from_bytes(&reference, bytes).unwrap();
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        let writer = thread::spawn(move || send_http(&mut sender, &packet, deadline()).unwrap());
        let received = receive_http(&mut receiver, &reference, deadline()).unwrap();
        writer.join().unwrap();
        assert_eq!(received.value_bytes().len(), 16384);
    }
    #[test]
    fn original_value_client_receives_only_checked_bounded_value_bytes() {
        let (reference, bytes) = fixture();
        let packet = SecretPacket::from_bytes(&reference, bytes).unwrap();
        let expected = packet.value_bytes().to_vec();
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        let writer =
            thread::spawn(move || send_value_http(&mut sender, &packet, deadline()).unwrap());
        let value = receive_value_http(&mut receiver, deadline()).unwrap();
        writer.join().unwrap();
        assert_eq!(value.as_bytes(), expected);
    }
    #[test]
    fn original_value_client_maps_refusal_status_without_consuming_error_body() {
        for (status, expected) in [
            (401, Error::Identity),
            (403, Error::Trust),
            (404, Error::NotFound),
            (409, Error::Conflict),
            (503, Error::Unavailable),
        ] {
            let (mut sender, mut receiver) = UnixStream::pair().unwrap();
            let header = format!("HTTP/1.1 {status} Refused\r\nContent-Length: 999999\r\n\r\n");
            sender.write_all(header.as_bytes()).unwrap();
            // Keep the writer open and send no body: a refusal must return
            // without reading a potentially private or unbounded error body.
            assert!(
                matches!(receive_value_http(&mut receiver, deadline()), Err(error) if error == expected)
            );
        }
    }
    #[test]
    fn original_value_client_refuses_json_cacheable_or_unbounded_responses_before_payload() {
        for (kind, cache, length) in [
            ("application/json", "no-store", "5"),
            ("application/octet-stream", "public", "5"),
            ("application/octet-stream", "no-store", "0"),
            ("application/octet-stream", "no-store", "01"),
            ("application/octet-stream", "no-store", "16385"),
        ] {
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {length}\r\nCache-Control: {cache}\r\nPragma: no-cache\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n"
            );
            let (mut sender, mut receiver) = UnixStream::pair().unwrap();
            sender.write_all(header.as_bytes()).unwrap();
            assert!(receive_value_http(&mut receiver, deadline()).is_err());
        }
    }
    #[test]
    fn original_value_client_refuses_truncated_and_trailing_value_bytes() {
        for payload in [b"ab".as_slice(), b"abcd"] {
            let (mut sender, mut receiver) = UnixStream::pair().unwrap();
            sender.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 3\r\nCache-Control: no-store\r\nPragma: no-cache\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n").unwrap();
            sender.write_all(payload).unwrap();
            sender.shutdown(Shutdown::Write).unwrap();
            assert!(receive_value_http(&mut receiver, deadline()).is_err());
        }
    }
    #[test]
    fn original_read_request_has_exact_action_bearer_and_metadata_body() {
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        let body = serde_json::json!({"schema_version":"1.0","idempotency_key":"execute-a"});
        send_original_read_request(
            &mut sender,
            "read-a",
            "Bearer original-proof",
            &body,
            deadline(),
        )
        .unwrap();
        let mut raw = String::new();
        receiver.read_to_string(&mut raw).unwrap();
        let (header, payload) = raw.split_once("\r\n\r\n").unwrap();
        assert!(header.starts_with("POST /v1/actions/read-a/read-secret HTTP/1.1\r\n"));
        assert!(header.contains("\r\nAuthorization: Bearer original-proof\r\n"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(payload).unwrap(),
            body
        );
    }
    #[test]
    fn original_read_request_cannot_inject_a_path_header_recipient_or_body_authority() {
        let body = serde_json::json!({"schema_version":"1.0","idempotency_key":"execute-a"});
        let mut injected = body.clone();
        injected["recipient_principal_id"] = serde_json::json!("other");
        for (id, authorization, body) in [
            ("../other", "Bearer original-proof", body.clone()),
            (
                "read-a",
                "Bearer original-proof\r\nX-Injected: true",
                body.clone(),
            ),
            ("read-a", "Basic proof", body.clone()),
            ("read-a", "Bearer original-proof", injected),
        ] {
            let (mut sender, mut receiver) = UnixStream::pair().unwrap();
            assert!(
                send_original_read_request(&mut sender, id, authorization, &body, deadline())
                    .is_err()
            );
            receiver.set_nonblocking(true).unwrap();
            assert!(
                matches!(receiver.read(&mut [0u8;1]),Err(error) if error.kind()==std::io::ErrorKind::WouldBlock)
            );
        }
    }
    #[test]
    fn public_http_response_contains_only_value_bytes_and_no_private_salt() {
        let (reference, bytes) = fixture();
        let packet = SecretPacket::from_bytes(&reference, bytes).unwrap();
        let expected = packet.value_bytes().to_vec();
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        let writer =
            thread::spawn(move || send_value_http(&mut sender, &packet, deadline()).unwrap());
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut received = Vec::new();
        receiver.read_to_end(&mut received).unwrap();
        writer.join().unwrap();
        let split = received.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let header = std::str::from_utf8(&received[..split]).unwrap();
        assert!(header.contains("Cache-Control: no-store\r\n"));
        assert!(header.contains("Content-Type: application/octet-stream\r\n"));
        assert_eq!(&received[split..], expected);
        assert!(
            !received[..split]
                .windows(reference.object_digest.len())
                .any(|w| w == reference.object_digest.as_bytes())
        );
    }
    #[test]
    fn private_http_rejects_duplicate_chunked_and_wrong_type_headers_before_payload() {
        let (reference, _) = fixture();
        for header in [
            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.veraxiv.secret-packet\r\nContent-Length: 100\r\ncontent-length: 100\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.veraxiv.secret-packet\r\nTransfer-Encoding: chunked\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        ] {
            let (mut sender, mut receiver) = UnixStream::pair().unwrap();
            sender.write_all(header.as_bytes()).unwrap();
            assert!(receive_http(&mut receiver, &reference, deadline()).is_err());
        }
    }
    #[test]
    fn private_http_declared_length_must_equal_the_validated_frame() {
        let (reference, bytes) = fixture();
        let frame = raw(&bytes);
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.veraxiv.secret-packet\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
            frame.len() + 1
        );
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        let writer = thread::spawn(move || {
            sender.write_all(header.as_bytes()).unwrap();
            sender.write_all(&frame).unwrap();
            sender.shutdown(Shutdown::Write).unwrap();
        });
        assert!(receive_http(&mut receiver, &reference, deadline()).is_err());
        writer.join().unwrap();
    }
    #[test]
    fn native_http_request_encodes_only_authorization_metadata() {
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        request_http(&mut sender, "authorization-a", deadline()).unwrap();
        let mut received = String::new();
        receiver.read_to_string(&mut received).unwrap();
        let (header, body) = received.split_once("\r\n\r\n").unwrap();
        assert!(header.starts_with("POST /v1/dispatch-secret HTTP/1.1\r\n"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(body).unwrap(),
            serde_json::json!({"authorization_id":"authorization-a"})
        );
    }
    #[test]
    fn invalid_request_selectors_are_refused_before_writing() {
        for id in [
            "".to_string(),
            "x".repeat(129),
            "../source".into(),
            "tenant:other".into(),
            "id\nvalue".into(),
        ] {
            let (mut sender, mut receiver) = UnixStream::pair().unwrap();
            assert!(request(&mut sender, &id, deadline()).is_err());
            receiver.set_nonblocking(true).unwrap();
            assert!(
                matches!(receiver.read(&mut [0u8;1]),Err(error) if error.kind()==std::io::ErrorKind::WouldBlock)
            );
        }
    }
    #[test]
    fn untrusted_request_length_and_magic_cannot_allocate_or_wait_for_body() {
        for frame in [b"VXA1\xff\xff".as_slice(), b"VXA1\0\0", b"NOPE\0\x01"] {
            let (mut sender, mut receiver) = UnixStream::pair().unwrap();
            sender.write_all(frame).unwrap();
            assert!(receive_request(&mut receiver, deadline()).is_err());
        }
    }
    #[test]
    fn truncated_injected_and_non_ascii_requests_fail_closed() {
        for frame in [
            b"VXA1\0\x02a".as_slice(),
            b"VXA1\0\x01ab",
            b"VXA1\0\x01\xff",
        ] {
            let (mut sender, mut receiver) = UnixStream::pair().unwrap();
            sender.write_all(frame).unwrap();
            sender.shutdown(Shutdown::Write).unwrap();
            assert!(receive_request(&mut receiver, deadline()).is_err());
        }
    }
    #[test]
    fn request_without_eof_cannot_hold_custody_beyond_absolute_deadline() {
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        sender.write_all(b"VXA1\0\x01a").unwrap();
        let start = Instant::now();
        assert!(receive_request(&mut receiver, start + Duration::from_millis(100)).is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
    }
    #[test]
    fn private_binary_transport_roundtrips_complete_maximum_value() {
        let (reference, bytes) = fixture();
        let packet = SecretPacket::from_bytes(&reference, bytes).unwrap();
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        let writer = thread::spawn(move || send(&mut sender, &packet, deadline()).unwrap());
        let received = receive(&mut receiver, &reference, deadline()).unwrap();
        writer.join().unwrap();
        assert_eq!(received.value_bytes().len(), 16384);
        assert_eq!(received.value_bytes()[257], 1);
    }
    #[test]
    fn oversized_or_invalid_frame_refuses_without_waiting_for_payload() {
        let (reference, _) = fixture();
        for header in [
            b"VXT1\xff\xff\xff\xff".as_slice(),
            b"NOPE\0\0\0\x01",
            b"VXT1\0\0\0\0",
        ] {
            let (mut sender, mut receiver) = UnixStream::pair().unwrap();
            sender.write_all(header).unwrap();
            let start = Instant::now();
            assert!(receive(&mut receiver, &reference, deadline()).is_err());
            assert!(start.elapsed() < Duration::from_secs(1));
        }
    }
    #[test]
    fn complete_frame_with_wrong_commitment_never_releases_value() {
        let (reference, mut bytes) = fixture();
        bytes[10] ^= 1;
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        let writer = thread::spawn(move || {
            sender.write_all(&raw(&bytes)).unwrap();
            sender.shutdown(Shutdown::Write).unwrap();
        });
        assert!(receive(&mut receiver, &reference, deadline()).is_err());
        writer.join().unwrap();
    }
    #[test]
    fn truncated_or_trailing_frame_never_releases_value() {
        let (reference, bytes) = fixture();
        for trailing in [false, true] {
            let mut frame = raw(&bytes);
            if trailing {
                frame.push(55);
            } else {
                frame.pop();
            }
            let (mut sender, mut receiver) = UnixStream::pair().unwrap();
            let writer = thread::spawn(move || {
                sender.write_all(&frame).unwrap();
                sender.shutdown(Shutdown::Write).unwrap();
            });
            assert!(receive(&mut receiver, &reference, deadline()).is_err());
            writer.join().unwrap();
        }
    }
    #[test]
    fn slow_header_cannot_restart_absolute_deadline() {
        let (reference, _) = fixture();
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        let writer = thread::spawn(move || {
            for byte in MAGIC {
                if sender.write_all(&[*byte]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
        });
        let start = Instant::now();
        assert!(
            receive(
                &mut receiver,
                &reference,
                start + Duration::from_millis(250)
            )
            .is_err()
        );
        assert!(start.elapsed() < Duration::from_secs(1));
        drop(receiver);
        writer.join().unwrap();
    }
    #[test]
    fn complete_payload_without_eof_and_expired_sender_both_refuse() {
        let (reference, bytes) = fixture();
        let frame = raw(&bytes);
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        let writer = thread::spawn(move || {
            sender.write_all(&frame).unwrap();
            thread::sleep(Duration::from_millis(400));
        });
        assert!(
            receive(
                &mut receiver,
                &reference,
                Instant::now() + Duration::from_millis(150)
            )
            .is_err()
        );
        drop(receiver);
        writer.join().unwrap();
        let packet = SecretPacket::from_bytes(&reference, bytes).unwrap();
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        assert!(send(&mut sender, &packet, Instant::now()).is_err());
        receiver.set_nonblocking(true).unwrap();
        let mut probe = [0u8; 1];
        assert!(
            matches!(receiver.read(&mut probe),Err(error) if error.kind()==std::io::ErrorKind::WouldBlock)
        );
    }
}
