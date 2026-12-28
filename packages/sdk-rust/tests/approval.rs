//! Controlled HTTP transport evidence, not original MFA issuance qualification.
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use veraxiv_sdk::Client;
fn operation(outer: &str, inner: &str) -> Value {
    let mut state: Value =
        serde_json::from_str(include_str!("fixtures/action-state-proposed.json")).unwrap();
    state["action_id"] = json!(inner);
    json!({"schema_version":"1.0","operation_id":"approval-1","action_id":outer,"state":state})
}
fn fixture(
    responses: Vec<(u16, String, String)>,
) -> (String, thread::JoinHandle<Vec<(String, String, Value)>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let worker = thread::spawn(move || {
        let mut seen = vec![];
        for (status, body, extra) in responses {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "expected owned HTTP request");
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let route = line.trim().to_owned();
            let mut auth = String::new();
            let mut length = 0;
            loop {
                line.clear();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                let lower = line.to_ascii_lowercase();
                if lower.starts_with("authorization:") {
                    auth = line.split_once(':').unwrap().1.trim().into();
                }
                if lower.starts_with("content-length:") {
                    length = line.split_once(':').unwrap().1.trim().parse().unwrap();
                }
            }
            let mut raw = vec![0; length];
            reader.read_exact(&mut raw).unwrap();
            let value = if raw.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&raw).unwrap()
            };
            seen.push((route, auth, value));
            write!(stream,"HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}",body.len()).unwrap();
            stream.flush().unwrap();
        }
        seen
    });
    (endpoint, worker)
}
fn client(endpoint: &str, reads: Arc<AtomicUsize>) -> Client {
    Client::new(
        endpoint,
        move || {
            reads.fetch_add(1, Ordering::SeqCst);
            Ok("workload-original".into())
        },
        Duration::from_millis(500),
        3,
    )
    .unwrap()
}
#[test]
fn approval_both_dispositions_exact_human_proof_body_and_following_workload() {
    for disposition in ["APPROVED", "DENIED"] {
        let state = include_str!("fixtures/action-state-proposed.json");
        let (endpoint, worker) = fixture(vec![
            (
                200,
                operation("action-1", "action-1").to_string(),
                String::new(),
            ),
            (200, state.into(), String::new()),
        ]);
        let reads = Arc::new(AtomicUsize::new(0));
        let client = client(&endpoint, reads.clone());
        let result = client
            .approve(
                "action-1",
                disposition,
                "approval-idem",
                "human-original.proof",
            )
            .unwrap();
        assert_eq!(result.action_id, "action-1");
        assert_eq!(reads.load(Ordering::SeqCst), 0);
        client.get_action("action-1").unwrap();
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        let seen = worker.join().unwrap();
        assert_eq!(
            seen[0],
            (
                "POST /v1/actions/action-1/approvals HTTP/1.1".into(),
                "Bearer human-original.proof".into(),
                json!({"schema_version":"1.0","disposition":disposition,"idempotency_key":"approval-idem"})
            )
        );
        assert_eq!(seen[1].1, "Bearer workload-original");
    }
}
#[test]
fn approval_invalid_inputs_before_credentials_network() {
    let reads = Arc::new(AtomicUsize::new(0));
    let client = client("http://127.0.0.1:1", reads.clone());
    let large = "x".repeat(16385);
    for (a, d, k, t) in [
        ("bad/id", "APPROVED", "key", "proof"),
        ("action-1", "ALLOW", "key", "proof"),
        ("action-1", "APPROVED", "bad key", "proof"),
        ("action-1", "DENIED", "key", ""),
        ("action-1", "DENIED", "key", "a\r\nb"),
        ("action-1", "DENIED", "key", "日本語"),
        ("action-1", "DENIED", "key", large.as_str()),
    ] {
        assert!(client.approve(a, d, k, t).is_err());
    }
    assert_eq!(reads.load(Ordering::SeqCst), 0);
}
#[test]
fn approval_outer_and_nested_action_substitution_refuse() {
    for (outer, inner) in [("other-action", "action-1"), ("action-1", "other-action")] {
        let (endpoint, worker) = fixture(vec![(
            200,
            operation(outer, inner).to_string(),
            String::new(),
        )]);
        let error = client(&endpoint, Arc::new(AtomicUsize::new(0)))
            .approve("action-1", "APPROVED", "key", "proof")
            .unwrap_err();
        assert_eq!(error.code, "RESPONSE_BINDING_INVALID");
        worker.join().unwrap();
    }
}
#[test]
fn approval_schema_and_authority_injection_refuse() {
    let mut injected = operation("action-1", "action-1");
    injected["allow"] = json!(true);
    for raw in ["not-json".into(), injected.to_string()] {
        let (endpoint, worker) = fixture(vec![(200, raw, String::new())]);
        let error = client(&endpoint, Arc::new(AtomicUsize::new(0)))
            .approve("action-1", "APPROVED", "key", "proof")
            .unwrap_err();
        assert_eq!(error.code, "RESPONSE_SCHEMA_INVALID");
        worker.join().unwrap();
    }
}
#[test]
fn approval_unavailable_never_retries_or_falls_back_and_redacts_human_proof() {
    let(endpoint,worker)=fixture(vec![(503,json!({"error":{"code":"UNAVAILABLE","message":"reject human-private.proof","request_id":"request-1","retryable":true}}).to_string(),String::new())]);
    let reads = Arc::new(AtomicUsize::new(0));
    let error = client(&endpoint, reads.clone())
        .approve("action-1", "DENIED", "key", "human-private.proof")
        .unwrap_err();
    assert_eq!(error.code, "UNAVAILABLE");
    assert!(!error.to_string().contains("human-private.proof"));
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    assert_eq!(worker.join().unwrap().len(), 1);
}
#[test]
fn approval_redirect_refuses_instead_of_forwarding_human_proof() {
    let (endpoint, worker) = fixture(vec![(
        307,
        "{}".into(),
        "Location: http://127.0.0.1:1/redirect-target\r\n".into(),
    )]);
    let error = client(&endpoint, Arc::new(AtomicUsize::new(0)))
        .approve("action-1", "APPROVED", "key", "proof")
        .unwrap_err();
    assert_eq!(error.status, Some(307));
    worker.join().unwrap();
}
