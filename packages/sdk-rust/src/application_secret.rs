//! Original-workload byte delivery only, never a client authorization decision.
use super::{Client, ClientError};
use std::io::Read;
use zeroize::Zeroizing;
/// Deliberately no Debug, Display, Serialize, Clone or implicit dereference.
/// Clears this owned buffer on drop, not every caller/OS/compiler copy.
pub struct SecretValue(Zeroizing<Vec<u8>>);
impl SecretValue {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    pub fn clear(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
impl Client {
    /// Executes one managed read using a fresh credential callback. Never retries
    /// a refusal/lost response and never decodes or echoes an error body.
    pub fn read_secret(&self, id: &str, idempotency_key: &str) -> Result<SecretValue, ClientError> {
        super::valid_id(id)?;
        super::valid_id(idempotency_key)?;
        let token =
            Zeroizing::new((self.inner.credential)().map_err(|_| {
                ClientError::new("CREDENTIAL_INVALID", "credential provider failed")
            })?);
        if token.trim().is_empty() || token.contains(['\r', '\n']) {
            return Err(ClientError::new(
                "CREDENTIAL_INVALID",
                "credential provider returned an invalid credential",
            ));
        }
        let mut url = self.inner.endpoint.clone();
        url.set_path(&format!(
            "{}/v1/actions/{id}/read-secret",
            self.inner.endpoint.path().trim_end_matches('/')
        ));
        let body = serde_json::to_vec(
            &serde_json::json!({"schema_version":"1.0","idempotency_key":idempotency_key}),
        )
        .map_err(|_| ClientError::new("REQUEST_ENCODE", "request could not be encoded"))?;
        let response = self
            .inner
            .http
            .post(url)
            .timeout(self.inner.timeout)
            .bearer_auth(token.as_str())
            .header("Accept", "application/octet-stream")
            .header("Accept-Encoding", "identity")
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .map_err(|_| {
                ClientError::new(
                    "TRANSPORT_ERROR",
                    "secret read transport failed; action may already be spent",
                )
            })?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(ClientError {
                status: Some(status),
                ..ClientError::new(
                    "SECRET_READ_REFUSED",
                    "secret read refused; action may already be spent",
                )
            });
        }
        let invalid = || ClientError {
            status: Some(status),
            ..ClientError::new(
                "SECRET_RESPONSE_INVALID",
                "invalid or incomplete secret response; action may already be spent",
            )
        };
        let headers = response.headers();
        let length = headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(invalid)?;
        if headers.get_all("content-length").iter().count() != 1
            || headers.get("content-type").and_then(|v| v.to_str().ok())
                != Some("application/octet-stream")
            || headers.get("cache-control").and_then(|v| v.to_str().ok()) != Some("no-store")
            || headers.contains_key("content-encoding")
            || headers.contains_key("transfer-encoding")
            || length.starts_with('0')
            || !length.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(invalid());
        }
        let length: usize = length.parse().map_err(|_| invalid())?;
        if !(1..=16384).contains(&length) {
            return Err(invalid());
        }
        let mut value = Zeroizing::new(Vec::with_capacity(16385));
        response
            .take(16385)
            .read_to_end(&mut value)
            .map_err(|_| invalid())?;
        if value.len() != length {
            return Err(invalid());
        }
        Ok(SecretValue(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };
    fn serve(response: Vec<u8>, slow: bool) -> (String, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            let (mut stream, _) = loop {
                match listener.accept() {
                    Ok(value) => break value,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < deadline,
                            "owned server did not receive request"
                        );
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
                assert!(request.len() < 32768);
            }
            let header = String::from_utf8(request.clone()).unwrap();
            let length: usize = header
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .map(str::to_string)
                })
                .unwrap()
                .parse()
                .unwrap();
            let mut body = vec![0u8; length];
            stream.read_exact(&mut body).unwrap();
            request.extend(body);
            stream.write_all(&response).unwrap();
            if slow {
                thread::sleep(Duration::from_millis(500));
                let _ = stream.write_all(&[2]);
            }
            String::from_utf8(request).unwrap()
        });
        (endpoint, worker)
    }
    fn frame(kind: &str, cache: &str, length: &str, value: &[u8]) -> Vec<u8> {
        let mut bytes=format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nCache-Control: {cache}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n").into_bytes();
        bytes.extend(value);
        bytes
    }
    fn client(endpoint: &str, timeout: Duration) -> (Client, Arc<AtomicUsize>) {
        let count = Arc::new(AtomicUsize::new(0));
        let calls = count.clone();
        (
            Client::new(
                endpoint,
                move || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok("original-workload-proof".into())
                },
                timeout,
                4,
            )
            .unwrap(),
            count,
        )
    }
    #[test]
    fn secret_original_binary_value_is_not_json_and_request_is_sent_once() {
        let expected = [0, 255, 13, 10, 4];
        let (endpoint, worker) = serve(
            frame("application/octet-stream", "no-store", "5", &expected),
            false,
        );
        let (client, calls) = client(&endpoint, Duration::from_secs(2));
        let mut value = client.read_secret("read-a", "execute-a").unwrap();
        assert_eq!(value.as_bytes(), expected);
        let request = worker.join().unwrap();
        assert!(request.starts_with("POST /v1/actions/read-a/read-secret HTTP/1.1\r\n"));
        assert!(
            request
                .to_ascii_lowercase()
                .contains("authorization: bearer original-workload-proof\r\n")
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(request.split_once("\r\n\r\n").unwrap().1)
                .unwrap(),
            serde_json::json!({"schema_version":"1.0","idempotency_key":"execute-a"})
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        value.clear();
        assert!(value.is_empty());
    }
    #[test]
    fn secret_refusal_and_redirect_are_static_and_never_retried() {
        for status in [302, 401, 503] {
            let response=format!("HTTP/1.1 {status} Refused\r\nContent-Length: 28\r\nLocation: http://127.0.0.1:9/must-not-follow\r\nConnection: close\r\n\r\nSYNTHETIC_PRIVATE_ERROR_BODY").into_bytes();
            let (endpoint, worker) = serve(response, false);
            let (client, calls) = client(&endpoint, Duration::from_secs(2));
            let error = client.read_secret("read-a", "execute-a").err().unwrap();
            assert_eq!(error.code, "SECRET_READ_REFUSED");
            assert!(!error.retryable);
            assert!(!error.message.contains("SYNTHETIC"));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            worker.join().unwrap();
        }
    }
    #[test]
    fn secret_invalid_framing_and_partial_body_cannot_return_a_value() {
        for (kind, cache, length, value) in [
            ("application/json", "no-store", "2", b"ab".as_slice()),
            ("application/octet-stream", "public", "2", b"ab"),
            ("application/octet-stream", "no-store", "0", b""),
            ("application/octet-stream", "no-store", "16385", b"ab"),
            ("application/octet-stream", "no-store", "3", b"ab"),
        ] {
            let (endpoint, worker) = serve(frame(kind, cache, length, value), false);
            let (client, calls) = client(&endpoint, Duration::from_secs(2));
            assert_eq!(
                client
                    .read_secret("read-a", "execute-a")
                    .err()
                    .unwrap()
                    .code,
                "SECRET_RESPONSE_INVALID"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            worker.join().unwrap();
        }
    }
    #[test]
    fn secret_response_deadline_cannot_be_renewed_by_a_partial_value() {
        let (endpoint, worker) = serve(
            frame("application/octet-stream", "no-store", "2", &[1]),
            true,
        );
        let (client, calls) = client(&endpoint, Duration::from_millis(100));
        let start = Instant::now();
        assert!(client.read_secret("read-a", "execute-a").is_err());
        assert!(start.elapsed() < Duration::from_millis(400));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        worker.join().unwrap();
    }
    #[test]
    fn secret_invalid_selectors_refuse_before_credentials_or_network() {
        let (client, calls) = client("http://127.0.0.1:1", Duration::from_secs(1));
        for (id, key) in [
            ("../other", "execute-a"),
            ("read-a", ""),
            ("read-a?tenant=b", "execute-a"),
        ] {
            assert!(client.read_secret(id, key).is_err());
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}
