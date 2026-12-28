//! Single-tenant private-socket transparency append service. Tenant authority
//! is fixed by owner-only service configuration, never supplied by a caller.
use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    env,
    fs::{self,OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        net::UnixStream,
    },
    path::Path,
};
use veraxiv_crypto::{Algorithm, LocalSecret, LocalSigner, TrustedKey};
use veraxiv_crypto::signing::ScopedSigner;
use veraxiv_transparency_log::{Error as LogError, LogIdentity, TransparencyLog};

const MAX_CONFIG: usize = 32 * 1024;
const MAX_REQUEST: usize = 1_056_768;
const MAX_HEADER: usize = 8192;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    #[serde(default)]
    generic_v2: bool,
    socket_path: String,
    #[serde(default)]
    socket_gid: Option<u32>,
    #[serde(default)]
    allowed_uids: Vec<u32>,
    runtime_dsn: String,
    tenant_id: String,
    log_id: String,
    issuer: String,
    checkpoint_key_id: String,
    checkpoint_seed_file: Option<String>,
    managed_signer_profile_path: Option<String>,
    checkpoint_key_history_file: Option<String>,
    #[serde(default)]
    checkpoint_p256_enabled: bool,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    receipt_keys: Vec<ReceiptKeyConfig>,
    #[serde(default)]
    receipt_p256_enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptKeyConfig {
    issuer: String,
    key_id: String,
    algorithm: String,
    public_key_hex: String,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    #[serde(default)]
    retired_at: Option<DateTime<Utc>>,
    #[serde(default)]
    invalid_from: Option<DateTime<Utc>>,
    #[serde(default)]
    entire_history_invalid: bool,
}

fn secure_read(path: &Path, limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut options = OpenOptions::new();
    if !path.is_absolute() || std::fs::canonicalize(path).map_err(|_|"FILE_UNAVAILABLE")? != path {return Err("FILE_UNAVAILABLE");}
    options.read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = options.open(path).map_err(|_| "FILE_UNAVAILABLE")?;
    let metadata = file.metadata().map_err(|_| "FILE_UNAVAILABLE")?;
    // SAFETY: geteuid has no pointer arguments or memory requirements.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.nlink()!=1
        || metadata.len()==0
        || metadata.len() as usize > limit
    {
        return Err("FILE_PERMISSIONS_OR_LIMIT");
    }
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "FILE_UNAVAILABLE")?;
    if bytes.len() > limit {
        return Err("FILE_PERMISSIONS_OR_LIMIT");
    }
    Ok(bytes)
}

fn decode_hex(text: &str) -> Result<Vec<u8>, &'static str> {
    if text.is_empty()
        || !text.len().is_multiple_of(2)
        || !text.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("KEY_ENCODING");
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| "KEY_ENCODING"))
        .collect()
}

fn checkpoint_signing(config:&Configuration)->Result<(Box<dyn ScopedSigner>,TrustedKey), &'static str> {
    let managed=config.managed_signer_profile_path.is_some();
    if config.checkpoint_seed_file.is_some()==managed || (managed && (!config.checkpoint_p256_enabled || config.checkpoint_key_history_file.is_none()))
        || (!managed && env::var("VERAXIV_RUNTIME_MODE").as_deref()==Ok("HOSTED_MANAGED")) {return Err("CHECKPOINT_CUSTODY_CONFIGURATION_INVALID");}
    if let Some(path)=&config.managed_signer_profile_path {
        #[cfg(feature="aws-kms")]
        {
            let history_path=config.checkpoint_key_history_file.as_ref().ok_or("CHECKPOINT_HISTORY_REQUIRED")?;
            let history=veraxiv_crypto::history::trusted_history(&secure_read(Path::new(history_path),MAX_CONFIG)?,&config.tenant_id,"log-checkpoint",config.checkpoint_p256_enabled).map_err(|_|"CHECKPOINT_HISTORY_INVALID")?;
            let key=history.iter().find(|key|key.key_id==config.checkpoint_key_id && key.issuer==config.issuer && key.not_before==config.not_before && key.not_after==config.not_after && key.algorithm==Algorithm::P256).ok_or("CHECKPOINT_HISTORY_MISMATCH")?.clone();
            let backend=veraxiv_local_policy_signer::managed_profile::ManagedProfile::pinned_backend(Path::new(path),&key,Utc::now())?;
            let signer=veraxiv_crypto::signing::CheckedP256Signer::new(backend,key.clone(),config.checkpoint_p256_enabled).map_err(|_|"CHECKPOINT_KEY_INVALID")?;return Ok((Box::new(signer),key));
        }
        #[cfg(not(feature="aws-kms"))]
        {let _=path;return Err("CHECKPOINT_KMS_FEATURE_REQUIRED");}
    }
    let path=config.checkpoint_seed_file.as_ref().ok_or("CHECKPOINT_KEY_INVALID")?;
    let mut seed=secure_read(Path::new(path),32)?;if seed.len()!=32 {seed.fill(0);return Err("CHECKPOINT_KEY_INVALID");}
    let mut bytes=[0u8;32];bytes.copy_from_slice(&seed);seed.fill(0);let secret=SigningKey::from_bytes(&bytes);bytes.fill(0);
    let key=TrustedKey{tenant_id:config.tenant_id.clone(),issuer:config.issuer.clone(),kind:"log-checkpoint".into(),key_id:config.checkpoint_key_id.clone(),algorithm:Algorithm::Ed25519,public_key:secret.verifying_key().to_bytes().to_vec(),not_before:config.not_before,not_after:config.not_after,retired_at:None,invalid_from:None,entire_history_invalid:false};
    let signer=LocalSigner::new(LocalSecret::Ed25519(secret),key.clone(),false).map_err(|_|"CHECKPOINT_KEY_INVALID")?;Ok((Box::new(signer),key))
}

fn make_log(config: Configuration) -> Result<(TransparencyLog, String), &'static str> {
    if config.socket_path.is_empty()
        || config.socket_path.len() > 100
        || config.runtime_dsn.is_empty()
        || config.tenant_id.is_empty()
        || config.log_id.is_empty()
        || config.issuer.is_empty()
        || config.checkpoint_key_id.is_empty()
        || config.not_before >= config.not_after
        || config.receipt_keys.is_empty()
    {
        return Err("CONFIG_INVALID");
    }
    let mut receipt_keys = Vec::with_capacity(config.receipt_keys.len());
    for entry in &config.receipt_keys {
        let algorithm=match entry.algorithm.as_str(){"Ed25519"=>Algorithm::Ed25519,"P256" if config.receipt_p256_enabled=>Algorithm::P256,_=>return Err("UNSUPPORTED_KEY_ALGORITHM")};
        receipt_keys.push(TrustedKey {
            tenant_id: config.tenant_id.clone(),
            issuer: entry.issuer.clone(),
            kind: if config.generic_v2 {"generic-receipt-disclosure"} else {"execution-receipt"}.into(),
            key_id: entry.key_id.clone(),
            algorithm,
            public_key: decode_hex(&entry.public_key_hex)?,
            not_before: entry.not_before,
            not_after: entry.not_after,
            retired_at: entry.retired_at,
            invalid_from: entry.invalid_from,
            entire_history_invalid: entry.entire_history_invalid,
        });
    }
    let (checkpoint_signer,checkpoint_trust)=checkpoint_signing(&config)?;
    let identity = LogIdentity {
        tenant_id: config.tenant_id,
        log_id: config.log_id,
        issuer: config.issuer,
        key_id: config.checkpoint_key_id,
        algorithm: checkpoint_trust.algorithm,
    };
    let socket_path = config.socket_path;
    let connect = if config.generic_v2 {TransparencyLog::connect_generic_scoped} else {TransparencyLog::connect_scoped};
    let log = connect(
        config.runtime_dsn,
        identity,
        receipt_keys,
        checkpoint_signer,
        config.receipt_p256_enabled || config.checkpoint_p256_enabled,
    )
    .map_err(|_| "CONFIG_TRUST_INVALID")?;
    Ok((log, socket_path))
}

fn decode_append_body(raw: &[u8]) -> Result<Vec<u8>, &'static str> {
    let value = veraxiv_crypto::parse(raw).map_err(|_| "REQUEST_INVALID")?;
    let object = value.as_object().ok_or("REQUEST_INVALID")?;
    if object.len() != 1 || !object.contains_key("receipt") {
        return Err("REQUEST_INVALID");
    }
    let envelope = object.get("receipt").ok_or("REQUEST_INVALID")?;
    veraxiv_contracts::validate("execution-receipt-envelope", envelope)
        .map_err(|_| "RECEIPT_SCHEMA_INVALID")?;
    veraxiv_crypto::canonicalize_value(envelope).map_err(|_| "REQUEST_INVALID")
}

fn decode_generic_append_body(raw: &[u8]) -> Result<Value, &'static str> {
    let value = veraxiv_crypto::parse(raw).map_err(|_| "REQUEST_INVALID")?;
    let object = value.as_object().ok_or("REQUEST_INVALID")?;
    if object.len()!=2 || !object.contains_key("disclosure") || !object.contains_key("previous_tree_size") {
        return Err("REQUEST_INVALID");
    }
    let previous = value["previous_tree_size"].as_u64().filter(|n| *n<=1_000_000).ok_or("REQUEST_INVALID")?;
    veraxiv_contracts::validate("generic-receipt-disclosure-envelope", &value["disclosure"]).map_err(|_| "RECEIPT_SCHEMA_INVALID")?;
    let receipt=veraxiv_crypto::canonicalize_value(&value["disclosure"]).map_err(|_| "REQUEST_INVALID")?;
    Ok(json!({"receipt":receipt,"previous_tree_size":previous,"generic_v2":true}))
}

fn read_request(stream: &mut UnixStream) -> Result<(u16, Value), &'static str> {
    let mut head = Vec::with_capacity(1024);
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HEADER {
            return Err("REQUEST_INVALID");
        }
        stream
            .read_exact(&mut byte)
            .map_err(|_| "REQUEST_INVALID")?;
        head.push(byte[0]);
    }
    let header = std::str::from_utf8(&head).map_err(|_| "REQUEST_INVALID")?;
    let mut lines = header.split("\r\n");
    let request_line = lines.next().ok_or("REQUEST_INVALID")?;
    let mut parts = request_line.split_ascii_whitespace();
    let method = parts.next().ok_or("REQUEST_INVALID")?;
    let path = parts.next().ok_or("REQUEST_INVALID")?;
    let protocol = parts.next().ok_or("REQUEST_INVALID")?;
    if parts.next().is_some() || protocol != "HTTP/1.1" || path.contains('?') {
        return Err("REQUEST_INVALID");
    }
    let mut host = false;
    let mut content_length = None;
    let mut content_type_seen = false;
    let mut json_content_type = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or("REQUEST_INVALID")?;
        if name.eq_ignore_ascii_case("host") {
            if host || value.trim().is_empty() {
                return Err("REQUEST_INVALID");
            }
            host = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err("REQUEST_INVALID");
            }
            content_length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| "REQUEST_INVALID")?,
            );
        } else if name.eq_ignore_ascii_case("content-type") {
            if content_type_seen {
                return Err("REQUEST_INVALID");
            }
            content_type_seen = true;
            json_content_type = value.trim().eq_ignore_ascii_case("application/json");
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err("REQUEST_INVALID");
        }
    }
    if !host || !json_content_type {
        return Err("REQUEST_INVALID");
    }
    let Some(length) = content_length else {
        return Err("REQUEST_INVALID");
    };
    if length == 0 || length > MAX_REQUEST {
        return Err("REQUEST_INVALID");
    }
    let mut body = vec![0_u8; length];
    stream
        .read_exact(&mut body)
        .map_err(|_| "REQUEST_INVALID")?;
    if method == "POST" && path == "/v2/checkpoint" {
        let value=veraxiv_crypto::parse(&body).map_err(|_|"REQUEST_INVALID")?;
        if value.as_object().is_none_or(|object| !object.is_empty()) {return Err("REQUEST_INVALID");}
        return Ok((200,json!({"snapshot":true})));
    }
    if method == "POST" && path == "/v2/receipts/append" {
        return Ok((200,decode_generic_append_body(&body)?));
    }
    let status = if method == "POST" && path == "/v1/receipts/append" {
        200
    } else {
        404
    };
    let receipt = if status == 200 {
        decode_append_body(&body)?
    } else {
        return Ok((status, json!({"error":"route_not_found"})));
    };
    Ok((status, json!({"receipt":receipt})))
}

fn response(stream: &mut UnixStream, status: u16, body: &Value) {
    let raw = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        _ => "Service Unavailable",
    };
    let headers = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        raw.len()
    );
    let _ = stream
        .write_all(headers.as_bytes())
        .and_then(|_| stream.write_all(&raw));
}

fn append(log: &TransparencyLog, receipt: &[u8], previous: u64, generic: bool) -> Result<Value, (u16, &'static str)> {
    let commit = log
        .append(receipt, Utc::now(), previous)
        .map_err(|error| match error {
            LogError::Invalid => (400, "receipt_invalid"),
            LogError::UntrustedReceipt => (403, "receipt_untrusted"),
            LogError::Conflict => (409, "receipt_conflict"),
            LogError::Storage | LogError::Signing | LogError::Proof => (503, "log_unavailable"),
        })?;
    let checkpoint =
        veraxiv_crypto::parse(&commit.checkpoint_envelope).map_err(|_| (503, "log_unavailable"))?;
    Ok(json!({
        "schema_version":if generic {"2.0"} else {"1.0"},
        "receipt_id":commit.receipt_id,
        "receipt_digest":commit.receipt_digest,
        "tree_size":commit.tree_size,
        "root_hash":commit.root_hash,
        "checkpoint":checkpoint,
        "inclusion":{"log_id":commit.inclusion.log_id,"leaf_index":commit.inclusion.leaf_index,"tree_size":commit.inclusion.tree_size,"siblings":commit.inclusion.siblings},
        "consistency":{"log_id":commit.consistency.log_id,"old_tree_size":commit.consistency.old_tree_size,"new_tree_size":commit.consistency.new_tree_size,"siblings":commit.consistency.siblings},
        "idempotent_replay":commit.idempotent_replay
    }))
}

fn serve_connection(stream: &mut UnixStream, log: &TransparencyLog) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    match read_request(stream) {
        Ok((404, body)) => response(stream, 404, &body),
        Ok((_, body)) => {
            if body["snapshot"] == true {
                match log.snapshot_generic(Utc::now()).and_then(|bytes| veraxiv_crypto::parse(&bytes).map_err(|_|LogError::Invalid)) {
                    Ok(checkpoint)=>response(stream,200,&json!({"schema_version":"2.0","checkpoint":checkpoint})),
                    Err(_)=>response(stream,503,&json!({"error":"log_unavailable"})),
                }
                return;
            }
            let receipt = body["receipt"]
                .as_array()
                .and_then(|array| array.iter().map(Value::as_u64).collect::<Option<Vec<_>>>())
                .and_then(|array| {
                    array
                        .into_iter()
                        .map(|byte| u8::try_from(byte).ok())
                        .collect::<Option<Vec<_>>>()
                });
            match receipt {
                Some(receipt) => match append(log, &receipt, body["previous_tree_size"].as_u64().unwrap_or(0), body["generic_v2"]==true) {
                    Ok(result) => response(stream, 200, &result),
                    Err((status, code)) => response(stream, status, &json!({"error":code})),
                },
                None => response(stream, 400, &json!({"error":"receipt_invalid"})),
            }
        }
        Err(code) => {
            let status = if code == "REQUEST_INVALID" || code == "RECEIPT_SCHEMA_INVALID" {
                400
            } else {
                503
            };
            response(stream, status, &json!({"error":code}));
        }
    }
}

fn run(path: &Path) -> Result<(), &'static str> {
    let config_bytes = secure_read(path, MAX_CONFIG)?;
    let value = veraxiv_crypto::parse(&config_bytes).map_err(|_| "CONFIG_INVALID")?;
    let config: Configuration = serde_json::from_value(value).map_err(|_| "CONFIG_INVALID")?;
    let socket_gid = config.socket_gid;
    let allowed_uids = config.allowed_uids.clone();
    if socket_gid.is_some() && (allowed_uids.is_empty() || allowed_uids.contains(&0)) {
        return Err("SOCKET_PEER_ALLOWLIST_REQUIRED");
    }
    let (log, socket_path) = make_log(config)?;
    let socket = Path::new(&socket_path);
    let listener = veraxiv_crypto::local_ipc::bind(&socket_path, unsafe { libc::geteuid() }, socket_gid)
        .map_err(|_| "SOCKET_BIND_FAILED")?;
    for mut stream in listener.incoming().flatten() {
        if !allowed_uids.is_empty() && !allowed_peer(&stream, &allowed_uids) {
            response(&mut stream,403,&json!({"error":"forbidden"}));
            continue;
        }
        serve_connection(&mut stream, &log);
    }
    drop(listener);
    let _ = fs::remove_file(socket);
    Ok(())
}

fn allowed_peer(stream: &UnixStream, allowed: &[u32]) -> bool {
    use std::os::fd::AsRawFd;
    #[cfg(target_os = "linux")]
    {
        let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let result = unsafe { libc::getsockopt(stream.as_raw_fd(),libc::SOL_SOCKET,libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(), &mut length) };
        result == 0 && length as usize == std::mem::size_of::<libc::ucred>() && allowed.contains(&credentials.uid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut uid = 0;
        let mut gid = 0;
        (unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) }) == 0 && allowed.contains(&uid)
    }
}

fn main() {
    let mut args = env::args_os().skip(1);
    let Some(config) = args.next() else {
        std::process::exit(2)
    };
    if args.next().is_some() || run(Path::new(&config)).is_err() {
        eprintln!("transparency log service startup failed");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_body_contains_only_a_valid_signed_receipt_envelope() {
        let envelope = json!({"payload":{"kind":"execution-receipt"},"signature":"x"});
        assert!(
            decode_append_body(
                serde_json::to_string(&json!({"receipt":envelope}))
                    .unwrap()
                    .as_bytes()
            )
            .is_err()
        );
        assert!(decode_append_body(br#"{"receipt":{},"tenant_id":"tenant-b"}"#).is_err());
        assert!(decode_append_body(br#"{"receipt":{},"\u0072eceipt":{}}"#).is_err());
    }
}
