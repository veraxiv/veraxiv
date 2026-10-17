//! Read-only review facts. A verified packet never grants execution authority.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;
use std::{
    env,
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};
use veraxiv_crypto::{Algorithm, TrustedKey};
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
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trust {
    tenant_id: String,
    p256_enabled: bool,
    keys: Vec<Key>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Packet {
    intent: Value,
    decision: Value,
    evidence: Vec<Value>,
    signals: Vec<Value>,
}
fn run() -> Result<(), ()> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let [path, tenant, action, action_digest, decision_digest] = arguments.as_slice() else {
        return Err(());
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| ())?;
    let metadata = file.metadata().map_err(|_| ())?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.len() > 1_048_576
    {
        return Err(());
    }
    let mut raw = Vec::new();
    file.take(1_048_577).read_to_end(&mut raw).map_err(|_| ())?;
    let trust: Trust =
        serde_json::from_value(veraxiv_crypto::parse(&raw).map_err(|_| ())?).map_err(|_| ())?;
    if trust.tenant_id != *tenant || trust.keys.is_empty() || trust.keys.len() > 256 {
        return Err(());
    }
    let mut keys = Vec::new();
    for key in trust.keys {
        if key.tenant_id != *tenant {
            return Err(());
        }
        let public_key = URL_SAFE_NO_PAD.decode(&key.public_key).map_err(|_| ())?;
        if URL_SAFE_NO_PAD.encode(&public_key) != key.public_key {
            return Err(());
        }
        keys.push(TrustedKey {
            tenant_id: key.tenant_id,
            issuer: key.issuer,
            kind: key.kind,
            key_id: key.key_id,
            algorithm: key.algorithm,
            public_key,
            not_before: key.not_before,
            not_after: key.not_after,
            retired_at: key.retired_at,
            invalid_from: key.invalid_from,
            entire_history_invalid: key.entire_history_invalid,
        });
    }
    raw.clear();
    std::io::stdin()
        .take(4_194_305)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    if raw.len() > 4_194_304 {
        return Err(());
    }
    // The private caller strictly decodes/serializes each source object first;
    // this outer struct rejects duplicate/unknown fields and each part below
    // goes through the bounded native canonical/schema/crypto contracts.
    let packet: Packet = serde_json::from_slice(&raw).map_err(|_| ())?;
    if packet.evidence.len() > 64 || packet.signals.len() > 64 {
        return Err(());
    }
    veraxiv_contracts::validate("action-intent", &packet.intent).map_err(|_| ())?;
    let intent_bytes = veraxiv_crypto::canonicalize_value(&packet.intent).map_err(|_| ())?;
    if veraxiv_crypto::object_digest("action-intent", &intent_bytes).map_err(|_| ())?
        != *action_digest
        || packet.intent["tenant_id"] != tenant.as_str()
        || packet.intent["action_id"] != action.as_str()
    {
        return Err(());
    }
    veraxiv_contracts::validate("policy-decision-envelope", &packet.decision).map_err(|_| ())?;
    let decision_bytes = veraxiv_crypto::canonicalize_value(&packet.decision).map_err(|_| ())?;
    if veraxiv_crypto::raw_digest(&decision_bytes) != *decision_digest {
        return Err(());
    }
    veraxiv_crypto::verify_envelope(
        &decision_bytes,
        "policy-decision",
        tenant,
        &keys,
        trust.p256_enabled,
    )
    .map_err(|_| ())?;
    let facts = &packet.decision["payload"];
    let now = Utc::now();
    let issued = facts["issued_at"]
        .as_str()
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
        .ok_or(())?;
    let expires = facts["expires_at"]
        .as_str()
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
        .ok_or(())?;
    if facts["tenant_id"] != tenant.as_str()
        || facts["action_id"] != action.as_str()
        || facts["action_digest"] != action_digest.as_str()
        || facts["principal_id"] != packet.intent["principal_id"]
        || issued.with_timezone(&Utc) > now
        || expires.with_timezone(&Utc) <= now
    {
        return Err(());
    }
    if facts["evidence_root"]
        != veraxiv_crypto::evidence_envelope_root(&packet.evidence).map_err(|_| ())?
    {
        return Err(());
    }
    for envelope in &packet.evidence {
        let bytes = veraxiv_crypto::canonicalize_value(envelope).map_err(|_| ())?;
        veraxiv_crypto::verify_envelope(
            &bytes,
            "evidence-record",
            tenant,
            &keys,
            trust.p256_enabled,
        )
        .map_err(|_| ())?;
    }
    let references = facts["signal_refs"].as_array().ok_or(())?;
    if references.len() != packet.signals.len() {
        return Err(());
    }
    let mut seen = std::collections::HashSet::new();
    for signal in &packet.signals {
        let id = signal["signal_id"].as_str().ok_or(())?;
        let bytes = veraxiv_crypto::canonicalize_value(signal).map_err(|_| ())?;
        let digest = veraxiv_crypto::raw_digest(&bytes);
        if !seen.insert(id)
            || signal["tenant_id"] != tenant.as_str()
            || signal["action_id"] != action.as_str()
            || signal["action_digest"] != action_digest.as_str()
            || !references
                .iter()
                .any(|reference| reference["id"] == id && reference["digest"] == digest)
        {
            return Err(());
        }
        veraxiv_contracts::validate("decision-signal", &signal["signal"]).map_err(|_| ())?;
        let expires = signal["expires_at"]
            .as_str()
            .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
            .ok_or(())?;
        if expires.with_timezone(&Utc) <= now {
            return Err(());
        }
    }
    std::io::stdout()
        .write_all(
            b"{\"status\":\"SIGNATURES_ROOT_AND_BINDINGS_VERIFIED\",\"authorization\":\"NONE\"}",
        )
        .map_err(|_| ())
}
fn main() {
    if run().is_err() {
        eprintln!("REVIEW_PACKET_UNAVAILABLE");
        std::process::exit(1);
    }
}
