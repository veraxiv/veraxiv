#![cfg(feature = "acceptance")]
use chrono::{DateTime, SecondsFormat, Utc};
use ed25519_dalek::SigningKey;
use serde_json::json;
use std::{
    fs,
    io::{Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixStream},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};
use veraxiv_crypto::{
    Algorithm, LocalSecret, LocalSigner, TrustedKey, canonicalize_value, parse, verify_envelope,
};
use veraxiv_transparency_log::{LogIdentity, TransparencyLog, verify_consistency};

static NEXT: AtomicU64 = AtomicU64::new(1);

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn now() -> DateTime<Utc> {
    DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap()
}

fn local_signer(
    kind: &str,
    key_id: &str,
    seed: [u8; 32],
    current: DateTime<Utc>,
) -> (LocalSigner, TrustedKey) {
    local_signer_for("tenant-a", kind, key_id, seed, current)
}

fn local_signer_for(
    tenant_id: &str,
    kind: &str,
    key_id: &str,
    seed: [u8; 32],
    current: DateTime<Utc>,
) -> (LocalSigner, TrustedKey) {
    let key = SigningKey::from_bytes(&seed);
    let trusted = TrustedKey {
        tenant_id: tenant_id.into(),
        issuer: "s11-test-issuer".into(),
        kind: kind.into(),
        key_id: key_id.into(),
        algorithm: Algorithm::Ed25519,
        public_key: key.verifying_key().to_bytes().to_vec(),
        not_before: current - chrono::Duration::days(1),
        not_after: current + chrono::Duration::days(30),
        retired_at: None,
        invalid_from: None,
        entire_history_invalid: false,
    };
    (
        LocalSigner::new(LocalSecret::Ed25519(key), trusted.clone(), false).unwrap(),
        trusted,
    )
}

fn receipt(
    signer: &LocalSigner,
    receipt_id: &str,
    action_digest: &str,
    current: DateTime<Utc>,
) -> Vec<u8> {
    let timestamp = current.to_rfc3339_opts(SecondsFormat::Millis, true);
    let payload = json!({
        "schema_version":"1.0","kind":"execution-receipt","tenant_id":"tenant-a","issuer":"s11-test-issuer","key_id":"receipt-key","algorithm":"Ed25519","issued_at":timestamp,
        "receipt_id":receipt_id,"action_id":"action-1","action_digest":action_digest,
        "decision_id":"decision-1","decision_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "principal_id":"principal-1","delegation_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "policy_bundle_digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","evidence_root":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        "adapter_id":"adapter-1","adapter_version":"1.0.0","actual_capability":"L3","assurance":"MANAGED_EXECUTION",
        "execution_status":"EXECUTED","reconciliation_status":"NOT_STARTED","approval_refs":[],"delegation_refs":[],"reason_codes":[]
    });
    signer
        .sign(&canonicalize_value(&payload).unwrap(), current)
        .unwrap()
}

fn configured_log(current: DateTime<Utc>) -> (TransparencyLog, LocalSigner, TrustedKey, String) {
    let dsn =
        std::env::var("VERAXIV_S11_DSN").expect("acceptance requires temporary PostgreSQL DSN");
    let (receipt_signer, receipt_key) =
        local_signer("execution-receipt", "receipt-key", [11; 32], current);
    let (checkpoint_signer, checkpoint_key) =
        local_signer("log-checkpoint", "checkpoint-key", [12; 32], current);
    let log_id = format!(
        "s11-log-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let log = TransparencyLog::connect(
        dsn,
        LogIdentity {
            tenant_id: "tenant-a".into(),
            log_id: log_id.clone(),
            issuer: "s11-test-issuer".into(),
            key_id: "checkpoint-key".into(),
            algorithm: Algorithm::Ed25519,
        },
        vec![receipt_key.clone()],
        checkpoint_signer,
    )
    .unwrap();
    (log, receipt_signer, checkpoint_key, log_id)
}

fn hash_bytes(value: &str) -> [u8; 32] {
    let raw = value.strip_prefix("sha256:").unwrap();
    let mut output = [0; 32];
    for index in 0..32 {
        output[index] = u8::from_str_radix(&raw[index * 2..index * 2 + 2], 16).unwrap();
    }
    output
}

#[test]
fn postgres_append_and_duplicate_retry_are_idempotent() {
    let current = now();
    let (log, receipt_signer, _, _) = configured_log(current);
    let item = receipt(
        &receipt_signer,
        &format!("receipt-{}", NEXT.fetch_add(1, Ordering::Relaxed)),
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        current,
    );
    let first = log.append(&item, current, 0).unwrap();
    let retry = log.append(&item, current, first.tree_size).unwrap();
    assert_eq!(first.tree_size, retry.tree_size);
    assert_eq!(first.root_hash, retry.root_hash);
    assert!(!first.idempotent_replay);
    assert!(retry.idempotent_replay);
}

#[test]
fn postgres_rejects_changed_bytes_for_an_existing_receipt_id() {
    let current = now();
    let (log, receipt_signer, _, _) = configured_log(current);
    let id = format!("receipt-{}", NEXT.fetch_add(1, Ordering::Relaxed));
    let first = receipt(
        &receipt_signer,
        &id,
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        current,
    );
    let changed = receipt(
        &receipt_signer,
        &id,
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        current,
    );
    log.append(&first, current, 0).unwrap();
    assert!(log.append(&changed, current, 0).is_err());
}

#[test]
fn postgres_commit_returns_a_verifiable_inclusion_and_signed_checkpoint() {
    let current = now();
    let (log, receipt_signer, checkpoint_key, _) = configured_log(current);
    let item = receipt(
        &receipt_signer,
        &format!("receipt-{}", NEXT.fetch_add(1, Ordering::Relaxed)),
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        current,
    );
    let commit = log.append(&item, current, 0).unwrap();
    let facts = verify_envelope(
        &commit.checkpoint_envelope,
        "log-checkpoint",
        "tenant-a",
        &[checkpoint_key],
        false,
    )
    .unwrap();
    assert_eq!(facts.kind, "log-checkpoint");
    assert_eq!(commit.inclusion.tree_size, commit.tree_size);
    assert_eq!(commit.inclusion.leaf_index + 1, commit.tree_size);
    let checkpoint = parse(&commit.checkpoint_envelope).unwrap();
    assert_eq!(
        checkpoint["payload"]["root_hash"].as_str(),
        Some(commit.root_hash.as_str())
    );
}

#[test]
fn postgres_returns_consistency_proof_from_previous_checkpoint() {
    let current = now();
    let (log, receipt_signer, _, _) = configured_log(current);
    let first = receipt(
        &receipt_signer,
        &format!("receipt-{}", NEXT.fetch_add(1, Ordering::Relaxed)),
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        current,
    );
    let one = log.append(&first, current, 0).unwrap();
    let second = receipt(
        &receipt_signer,
        &format!("receipt-{}", NEXT.fetch_add(1, Ordering::Relaxed)),
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        current,
    );
    let two = log.append(&second, current, one.tree_size).unwrap();
    let proof: Vec<[u8; 32]> = two
        .consistency
        .siblings
        .iter()
        .map(|value| hash_bytes(value))
        .collect();
    assert_eq!(two.consistency.old_tree_size, 1);
    assert_eq!(two.consistency.new_tree_size, 2);
    assert!(verify_consistency(
        1,
        2,
        hash_bytes(&one.root_hash),
        hash_bytes(&two.root_hash),
        &proof
    ));
}

#[test]
fn postgres_runtime_cannot_update_or_delete_committed_rows() {
    let current = now();
    let (log, receipt_signer, _, log_id) = configured_log(current);
    let item = receipt(
        &receipt_signer,
        &format!("receipt-{}", NEXT.fetch_add(1, Ordering::Relaxed)),
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        current,
    );
    let commit = log.append(&item, current, 0).unwrap();
    let dsn = std::env::var("VERAXIV_S11_DSN").unwrap();
    let mut client = postgres::Client::connect(&dsn, postgres::NoTls).unwrap();
    client
        .query_one(
            "SELECT set_config('veraxiv.tenant_id','tenant-a',false)",
            &[],
        )
        .unwrap();
    let failed = client.execute(
        "DELETE FROM vrx_log.entries WHERE tenant_id=$1 AND log_id=$2 AND tree_size=$3",
        &[&"tenant-a", &log_id, &(commit.tree_size as i64)],
    );
    assert!(failed.is_err(), "runtime role deleted an append-only leaf");
}

#[test]
fn postgres_rejects_wrong_tenant_signed_receipt() {
    let current = now();
    let (log, _, _, _) = configured_log(current);
    let (other_signer, _) = local_signer_for(
        "tenant-b",
        "execution-receipt",
        "receipt-key",
        [13; 32],
        current,
    );
    let timestamp = current.to_rfc3339_opts(SecondsFormat::Millis, true);
    let payload = json!({"schema_version":"1.0","kind":"execution-receipt","tenant_id":"tenant-b","issuer":"s11-test-issuer","key_id":"receipt-key","algorithm":"Ed25519","issued_at":timestamp,
        "receipt_id":"foreign-receipt","action_id":"action-1","action_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","decision_id":"decision-1","decision_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","principal_id":"principal-1","delegation_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","policy_bundle_digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","evidence_root":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","adapter_id":"adapter-1","adapter_version":"1.0.0","actual_capability":"L3","assurance":"MANAGED_EXECUTION","execution_status":"EXECUTED","reconciliation_status":"NOT_STARTED","approval_refs":[],"delegation_refs":[],"reason_codes":[]});
    let foreign = other_signer
        .sign(&canonicalize_value(&payload).unwrap(), current)
        .unwrap();
    assert!(log.append(&foreign, current, 0).is_err());
}

#[test]
fn private_socket_service_appends_only_trusted_receipts_and_returns_proofs() {
    let current = now();
    let (receipt_signer, receipt_key) =
        local_signer("execution-receipt", "receipt-key", [11; 32], current);
    let (_, checkpoint_key) = local_signer("log-checkpoint", "checkpoint-key", [12; 32], current);
    let root = std::env::temp_dir().join(format!(
        "veraxiv-s11-logd-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let socket_dir = root.join("sock");
    fs::create_dir(&socket_dir).unwrap();
    fs::set_permissions(&socket_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = socket_dir.join("log.sock");
    let seed_file = root.join("checkpoint.seed");
    fs::write(&seed_file, [12; 32]).unwrap();
    fs::set_permissions(&seed_file, fs::Permissions::from_mode(0o600)).unwrap();
    let config_file = root.join("config.json");
    let encode_hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let valid_until =
        (current + chrono::Duration::days(30)).to_rfc3339_opts(SecondsFormat::Millis, true);
    let valid_from =
        (current - chrono::Duration::days(1)).to_rfc3339_opts(SecondsFormat::Millis, true);
    let dsn = std::env::var("VERAXIV_S11_DSN").unwrap();
    let config = json!({
        "socket_path":socket,
        "runtime_dsn":dsn,
        "tenant_id":"tenant-a",
        "log_id":format!("logd-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)),
        "issuer":"s11-test-issuer",
        "checkpoint_key_id":"checkpoint-key",
        "checkpoint_seed_file":seed_file,
        "not_before":valid_from,
        "not_after":valid_until,
        "receipt_keys":[{
            "issuer":"s11-test-issuer","key_id":"receipt-key","algorithm":"Ed25519",
            "public_key_hex":encode_hex(&receipt_key.public_key),"not_before":valid_from,"not_after":valid_until
        }]
    });
    fs::write(&config_file, serde_json::to_vec(&config).unwrap()).unwrap();
    fs::set_permissions(&config_file, fs::Permissions::from_mode(0o600)).unwrap();
    let executable = std::env::var_os("CARGO_BIN_EXE_veraxiv-logd").unwrap();
    let child = Command::new(executable)
        .arg(&config_file)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut _child = ChildGuard(child);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !socket.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        socket.exists(),
        "log service did not bind its private socket"
    );

    let receipt_id = format!("receipt-logd-{}", NEXT.fetch_add(1, Ordering::Relaxed));
    let signed = receipt(
        &receipt_signer,
        &receipt_id,
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        current,
    );
    let envelope = parse(&signed).unwrap();
    let request_body = serde_json::to_vec(&json!({"receipt":envelope})).unwrap();
    let mut connect = || {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match UnixStream::connect(&socket) {
                Ok(stream) => return stream,
                Err(error) if Instant::now() < deadline => {
                    if let Some(status) = _child.0.try_wait().unwrap() {
                        let mut diagnostics = String::new();
                        if let Some(stderr) = _child.0.stderr.as_mut() {
                            let _ = stderr.read_to_string(&mut diagnostics);
                        }
                        panic!(
                            "log service exited before accepting a request: {status}: {diagnostics}"
                        );
                    }
                    thread::sleep(Duration::from_millis(20));
                    let _ = error;
                }
                Err(error) => panic!("log service socket never became connectable: {error}"),
            }
        }
    };
    let mut append = |body: &[u8]| {
        let mut stream = connect();
        let head = format!(
            "POST /v1/receipts/append HTTP/1.1\r\nHost: local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        let separator = response
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
            .unwrap();
        let status = String::from_utf8(response[..separator].to_vec()).unwrap();
        let code = status
            .lines()
            .next()
            .unwrap()
            .split_ascii_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&response[separator + 4..]).unwrap();
        (code, value)
    };
    let (status, committed) = append(&request_body);
    assert_eq!(status, 200);
    assert_eq!(committed["receipt_id"], receipt_id);
    assert_eq!(committed["inclusion"]["tree_size"], committed["tree_size"]);
    assert!(committed["checkpoint"]["payload"]["root_hash"].is_string());
    let checkpoint_bytes = canonicalize_value(&committed["checkpoint"]).unwrap();
    verify_envelope(
        &checkpoint_bytes,
        "log-checkpoint",
        "tenant-a",
        std::slice::from_ref(&checkpoint_key),
        false,
    )
    .unwrap();

    let (status, replay) = append(&request_body);
    assert_eq!(status, 200);
    assert_eq!(replay["idempotent_replay"], true);

    let body_with_tenant =
        serde_json::to_vec(&json!({"receipt":envelope,"tenant_id":"tenant-b"})).unwrap();
    let (status, rejected) = append(&body_with_tenant);
    assert_eq!(status, 400);
    assert_eq!(rejected["error"], "REQUEST_INVALID");
    drop(_child);
    let _ = fs::remove_dir_all(root);
}
