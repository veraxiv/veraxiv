//! Offline signed SQL access facts; public trust is independently supplied.
//! This verifies historical audit facts, never current SQL-read permission.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::io::{Read, Write};
use veraxiv_crypto::{Algorithm, Error, Result, TrustedKey};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    expected_kind: String,
    trusted_tenant: String,
    p256_enabled: bool,
    keys: Vec<Key>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    tenant_id: String,
    issuer: String,
    kind: String,
    key_id: String,
    algorithm: Algorithm,
    public_key: String,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    retired_at: Option<DateTime<Utc>>,
    invalid_from: Option<DateTime<Utc>>,
    entire_history_invalid: bool,
}
fn run() -> Result<Vec<u8>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [path] = args.as_slice() else {
        return Err(Error::Trust);
    };
    let mut config = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| Error::Trust)?
        .take((veraxiv_crypto::MAX_BYTES + 1) as u64)
        .read_to_end(&mut config)
        .map_err(|_| Error::Trust)?;
    let cfg: Configuration =
        serde_json::from_value(veraxiv_crypto::parse(&config)?).map_err(|_| Error::Trust)?;
    let mut keys = Vec::new();
    for k in cfg.keys {
        let public_key = URL_SAFE_NO_PAD
            .decode(&k.public_key)
            .map_err(|_| Error::Key)?;
        if URL_SAFE_NO_PAD.encode(&public_key) != k.public_key {
            return Err(Error::Key);
        }
        keys.push(TrustedKey {
            tenant_id: k.tenant_id,
            issuer: k.issuer,
            kind: k.kind,
            key_id: k.key_id,
            algorithm: k.algorithm,
            public_key,
            not_before: k.not_before,
            not_after: k.not_after,
            retired_at: k.retired_at,
            invalid_from: k.invalid_from,
            entire_history_invalid: k.entire_history_invalid,
        });
    }
    let mut raw = Vec::new();
    std::io::stdin()
        .take((veraxiv_crypto::MAX_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| Error::Json)?;
    if cfg.expected_kind != "evidence-record" {
        return Err(Error::Trust);
    }
    let bundle = veraxiv_crypto::parse(&raw)?;
    let fields = bundle.as_object().ok_or(Error::Schema)?;
    if fields.len() != 2 || !fields.contains_key("envelope") || !fields.contains_key("content") {
        return Err(Error::Schema);
    }
    let envelope = veraxiv_crypto::canonicalize_value(&bundle["envelope"])?;
    let content = veraxiv_crypto::canonicalize_value(&bundle["content"])?;
    let facts = veraxiv_crypto::verify_envelope(
        &envelope,
        &cfg.expected_kind,
        &cfg.trusted_tenant,
        &keys,
        cfg.p256_enabled,
    )?;
    let value = &bundle["content"];
    let allowed = [
        "schema_version",
        "kind",
        "authorization",
        "event",
        "tenant_id",
        "action_id",
        "action_digest",
        "decision_digest",
        "decision_context_digest",
        "reviewer_principal_id",
        "reviewer_version",
        "original_proof_digest",
        "request_digest",
        "occurred_at",
    ];
    if value.as_object().is_none_or(|object| {
        object.len() != allowed.len() || allowed.iter().any(|key| !object.contains_key(*key))
    }) || bundle["envelope"]["payload"]["type"] != "postgres.review-access"
        || bundle["envelope"]["payload"]["content_digest"] != veraxiv_crypto::raw_digest(&content)
        || value["schema_version"] != "1.0"
        || value["kind"] != "postgres-review-access"
        || value["authorization"] != "NONE"
        || value["event"] != "CURRENT_REVIEWER_DISCLOSURE_ADMITTED"
        || value["tenant_id"] != cfg.trusted_tenant
        || value["reviewer_version"]
            .as_i64()
            .is_none_or(|version| version < 1)
        || value["occurred_at"] != bundle["envelope"]["payload"]["observed_at"]
        || bundle["envelope"]["payload"]["related_actions"]
            != serde_json::json!([value["action_id"]])
    {
        return Err(Error::Metadata);
    }
    for field in [
        "action_digest",
        "decision_digest",
        "decision_context_digest",
        "original_proof_digest",
        "request_digest",
    ] {
        let digest = value[field].as_str().ok_or(Error::Schema)?;
        if digest.len() != 71
            || !digest.starts_with("sha256:")
            || !digest[7..]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::Schema);
        }
    }
    let _ = facts;
    serde_json::to_vec(&serde_json::json!({"status":"SIGNATURE_CONTENT_AND_BINDINGS_VERIFIED","authorization":"NONE","access_id":bundle["envelope"]["payload"]["evidence_id"],"action_id":value["action_id"],"reviewer_principal_id":value["reviewer_principal_id"],"request_digest":value["request_digest"]})).map_err(|_| Error::Json)
}
fn main() {
    match run() {
        Ok(bytes) => {
            if std::io::stdout().write_all(&bytes).is_err() {
                std::process::exit(1);
            }
        }
        Err(error) => {
            eprintln!("{{\"operation\":\"sql-review-access.verify\",\"code\":\"{error}\"}}");
            std::process::exit(1);
        }
    }
}
