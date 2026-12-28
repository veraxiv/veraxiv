//! Local single-tenant receipt issuer/commit worker.
//!
//! It reads only terminal execution snapshots from the forced-RLS outbox,
//! signs receipts with an owner-only, purpose-specific key, persists SIGNED
//! and COMMITMENT_PENDING before contacting logd, then independently verifies
//! the returned receipt/checkpoint/inclusion proof before marking COMMITTED.
use chrono::{DateTime, SecondsFormat, Utc};
use ed25519_dalek::SigningKey;
use postgres::{Client, NoTls, Row};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    env,
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        net::UnixStream,
    },
    path::Path,
};
use veraxiv_crypto::signing::ScopedSigner;
use veraxiv_crypto::{
    Algorithm, LocalSecret, LocalSigner, TrustedKey, canonicalize_value, object_digest, raw_digest,
    verify_envelope,
};
use veraxiv_receipt_verifier::{Check, Options, verify_bundle};
#[path = "receipt/github_managed_merge.rs"]
mod managed_merge_receipt;

const MAX_CONFIG: usize = 32 * 1024;
const MAX_RESPONSE: usize = 2 * 1024 * 1024;
const MAX_BATCH: i64 = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    #[serde(default)]
    github_release: Option<ReleaseReceiptProfile>,
    #[serde(default)]
    github_managed_merge: Option<managed_merge_receipt::Profile>,
    #[serde(default)]
    application_secret_configuration_trust_path: Option<String>,
    runtime_dsn: String,
    tenant_id: String,
    issuer: String,
    key_id: String,
    seed_file: Option<String>,
    managed_signer_profile_path: Option<String>,
    receipt_key_history_file: Option<String>,
    #[serde(default)]
    receipt_p256_enabled: bool,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    log_socket_path: String,
    #[serde(default)]
    log_peer_uid: Option<u32>,
    #[serde(default)]
    log_socket_gid: Option<u32>,
    log_id: String,
    checkpoint_issuer: String,
    checkpoint_key_id: String,
    checkpoint_public_key_hex: String,
    #[serde(default)]
    checkpoint_p256_enabled: bool,
    checkpoint_not_before: DateTime<Utc>,
    checkpoint_not_after: DateTime<Utc>,
    #[serde(default = "batch_default")]
    max_batch: i64,
    #[serde(default)]
    evidence_keys: Vec<EvidenceKeyConfig>,
    #[serde(default)]
    evidence_p256_enabled: bool,
    #[serde(default)]
    approval_keys: Vec<EvidenceKeyConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseReceiptProfile {
    source: veraxiv_execution::github_release_evidence::Source,
    writer_uid: u32,
    observer_uid: u32,
}
#[derive(Clone, Copy)]
struct ReleaseReceiptContext {
    writer_uid: u32,
    observer_uid: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceKeyConfig {
    tenant_id: String,
    issuer: String,
    kind: String,
    key_id: String,
    algorithm: String,
    public_key_hex: String,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
}

fn batch_default() -> i64 {
    32
}

struct Keys {
    secret_configuration_trust: Option<(Vec<TrustedKey>, bool)>,
    receipt_signer: Box<dyn ScopedSigner>,
    receipt_trust: TrustedKey,
    receipt_history: Vec<TrustedKey>,
    checkpoint_trust: TrustedKey,
    evidence_trust: Vec<TrustedKey>,
    approval_trust: Vec<TrustedKey>,
}

#[derive(Clone)]
struct PendingReceipt {
    merge_audit: Option<Value>,
    merge_context: Option<managed_merge_receipt::Context>,
    release_audit: Option<Value>,
    release_context: Option<ReleaseReceiptContext>,
    dispatch_consumed_at: Option<DateTime<Utc>>,
    dispatch_completed_at: Option<DateTime<Utc>>,
    dispatch_expires_at: Option<DateTime<Utc>>,
    secret_configuration:
        Option<veraxiv_execution::application_secret_observation::VerifiedConfiguration>,
    secret_audit: Option<Value>,
    secret_wait: bool,
    authorization_id: String,
    action_id: String,
    receipt_id: String,
    status: String,
    result: Value,
    receipt_envelope: Option<Value>,
    intent: Value,
    action_digest: String,
    decision_envelope: Value,
    decision_digest: String,
    policy_bundle_digest: String,
    adapter_id: String,
    adapter_version: String,
    admission_status: String,
    principal_id: String,
    agent_id: String,
    instance_id: String,
}

enum StatusAdvance<'a> {
    Signed {
        envelope: &'a Value,
        at: DateTime<Utc>,
    },
    CommitmentPending,
    Committed {
        commitment: &'a Value,
        at: DateTime<Utc>,
    },
}

fn secure_read(path: &Path, limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut options = OpenOptions::new();
    if !path.is_absolute() || fs::canonicalize(path).map_err(|_| "FILE_UNAVAILABLE")? != path {
        return Err("FILE_UNAVAILABLE");
    }
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = options.open(path).map_err(|_| "FILE_UNAVAILABLE")?;
    let metadata = file.metadata().map_err(|_| "FILE_UNAVAILABLE")?;
    // SAFETY: geteuid has no pointer arguments or memory requirements.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.len() == 0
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

fn load_receipt_signing(
    config: &Configuration,
) -> Result<(Box<dyn ScopedSigner>, TrustedKey, Vec<TrustedKey>), &'static str> {
    let managed = config.managed_signer_profile_path.is_some();
    if config.seed_file.is_some() == managed
        || (managed && (!config.receipt_p256_enabled || config.receipt_key_history_file.is_none()))
        || (!managed && env::var("VERAXIV_RUNTIME_MODE").as_deref() == Ok("HOSTED_MANAGED"))
    {
        return Err("RECEIPT_CUSTODY_CONFIGURATION_INVALID");
    }
    let configured_history = match &config.receipt_key_history_file {
        Some(path) => Some(
            veraxiv_crypto::history::trusted_history(
                &secure_read(Path::new(path), MAX_CONFIG)?,
                &config.tenant_id,
                "execution-receipt",
                config.receipt_p256_enabled,
            )
            .map_err(|_| "RECEIPT_HISTORY_INVALID")?,
        ),
        None => None,
    };
    if let Some(path) = &config.managed_signer_profile_path {
        #[cfg(feature = "aws-kms")]
        {
            let history = configured_history.ok_or("RECEIPT_HISTORY_REQUIRED")?;
            let key = history
                .iter()
                .find(|key| {
                    key.key_id == config.key_id
                        && key.issuer == config.issuer
                        && key.not_before == config.not_before
                        && key.not_after == config.not_after
                        && key.algorithm == Algorithm::P256
                })
                .ok_or("RECEIPT_HISTORY_MISMATCH")?
                .clone();
            let profile = veraxiv_local_policy_signer::managed_profile::ManagedProfile::read(
                Path::new(path),
            )?;
            let signer = profile.signer(&key, Utc::now())?;
            return Ok((Box::new(signer), key, history));
        }
        #[cfg(not(feature = "aws-kms"))]
        {
            let _ = (path, configured_history);
            return Err("RECEIPT_KMS_FEATURE_REQUIRED");
        }
    }
    let path = config.seed_file.as_ref().ok_or("RECEIPT_KEY_INVALID")?;
    let mut seed = secure_read(Path::new(path), 32)?;
    if seed.len() != 32 {
        seed.fill(0);
        return Err("RECEIPT_KEY_INVALID");
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&seed);
    seed.fill(0);
    let secret = SigningKey::from_bytes(&bytes);
    bytes.fill(0);
    let expected = TrustedKey {
        tenant_id: config.tenant_id.clone(),
        issuer: config.issuer.clone(),
        kind: "execution-receipt".into(),
        key_id: config.key_id.clone(),
        algorithm: Algorithm::Ed25519,
        public_key: secret.verifying_key().to_bytes().to_vec(),
        not_before: config.not_before,
        not_after: config.not_after,
        retired_at: None,
        invalid_from: None,
        entire_history_invalid: false,
    };
    let history = configured_history.unwrap_or_else(|| vec![expected.clone()]);
    let key = history
        .iter()
        .find(|key| {
            key.key_id == expected.key_id
                && key.issuer == expected.issuer
                && key.algorithm == expected.algorithm
                && key.public_key == expected.public_key
                && key.not_before == expected.not_before
                && key.not_after == expected.not_after
        })
        .ok_or("RECEIPT_HISTORY_MISMATCH")?
        .clone();
    let signer = LocalSigner::new(LocalSecret::Ed25519(secret), key.clone(), false)
        .map_err(|_| "RECEIPT_KEY_INVALID")?;
    Ok((Box::new(signer), key, history))
}

fn load_configuration(path: &Path) -> Result<(Configuration, Keys), &'static str> {
    let raw = secure_read(path, MAX_CONFIG)?;
    let value = veraxiv_crypto::parse(&raw).map_err(|_| "CONFIG_INVALID")?;
    let config: Configuration = serde_json::from_value(value).map_err(|_| "CONFIG_INVALID")?;
    if config.runtime_dsn.is_empty()
        || config.tenant_id.is_empty()
        || config.issuer.is_empty()
        || config.key_id.is_empty()
        || config.log_socket_path.is_empty()
        || config.log_id.is_empty()
        || config.checkpoint_issuer.is_empty()
        || config.checkpoint_key_id.is_empty()
        || config.not_before >= config.not_after
        || config.checkpoint_not_before >= config.checkpoint_not_after
        || config.max_batch < 1
        || config.max_batch > MAX_BATCH
    {
        return Err("CONFIG_INVALID");
    }
    let (receipt_signer, receipt_trust, receipt_history) = load_receipt_signing(&config)?;
    let checkpoint_trust = TrustedKey {
        tenant_id: config.tenant_id.clone(),
        issuer: config.checkpoint_issuer.clone(),
        kind: "log-checkpoint".into(),
        key_id: config.checkpoint_key_id.clone(),
        algorithm: if config.checkpoint_p256_enabled {
            Algorithm::P256
        } else {
            Algorithm::Ed25519
        },
        public_key: decode_hex(&config.checkpoint_public_key_hex)?,
        not_before: config.checkpoint_not_before,
        not_after: config.checkpoint_not_after,
        retired_at: None,
        invalid_from: None,
        entire_history_invalid: false,
    };
    if receipt_history.iter().any(|key| {
        key.key_id == checkpoint_trust.key_id || key.public_key == checkpoint_trust.public_key
    }) {
        return Err("SIGNING_KEY_REUSE");
    }
    veraxiv_crypto::signing::validate_scoped_key(&checkpoint_trust, config.checkpoint_p256_enabled)
        .map_err(|_| "CHECKPOINT_TRUST_INVALID")?;
    if config.evidence_keys.len() > 128 {
        return Err("EVIDENCE_TRUST_LIMIT");
    }
    let mut evidence_trust = Vec::new();
    for key in &config.evidence_keys {
        let algorithm = match key.algorithm.as_str() {
            "Ed25519" => Algorithm::Ed25519,
            "P-256" if config.evidence_p256_enabled => Algorithm::P256,
            _ => return Err("EVIDENCE_TRUST_INVALID"),
        };
        let public_key = decode_hex(&key.public_key_hex)?;
        if key.tenant_id != config.tenant_id
            || key.kind != "evidence-record"
            || key.issuer.is_empty()
            || key.key_id.is_empty()
            || key.not_before >= key.not_after
            || (algorithm == Algorithm::Ed25519 && public_key.len() != 32)
            || (algorithm == Algorithm::P256 && public_key.len() != 65)
            || receipt_history
                .iter()
                .any(|root| root.public_key == public_key)
            || public_key == checkpoint_trust.public_key
        {
            return Err("EVIDENCE_TRUST_INVALID");
        }
        evidence_trust.push(TrustedKey {
            tenant_id: config.tenant_id.clone(),
            issuer: key.issuer.clone(),
            kind: "evidence-record".into(),
            key_id: key.key_id.clone(),
            algorithm,
            public_key,
            not_before: key.not_before,
            not_after: key.not_after,
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        });
    }
    if config.approval_keys.len() > 128 {
        return Err("APPROVAL_TRUST_LIMIT");
    }
    let mut approval_trust = Vec::new();
    for key in &config.approval_keys {
        let public_key = decode_hex(&key.public_key_hex)?;
        if key.tenant_id != config.tenant_id
            || key.kind != "approval-record"
            || key.algorithm != "Ed25519"
            || key.issuer.is_empty()
            || key.key_id.is_empty()
            || key.not_before >= key.not_after
            || public_key.len() != 32
            || receipt_history
                .iter()
                .any(|root| root.public_key == public_key)
            || public_key == checkpoint_trust.public_key
            || evidence_trust
                .iter()
                .any(|trusted| trusted.public_key == public_key)
        {
            return Err("APPROVAL_TRUST_INVALID");
        }
        approval_trust.push(TrustedKey {
            tenant_id: config.tenant_id.clone(),
            issuer: key.issuer.clone(),
            kind: "approval-record".into(),
            key_id: key.key_id.clone(),
            algorithm: Algorithm::Ed25519,
            public_key,
            not_before: key.not_before,
            not_after: key.not_after,
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        });
    }
    let secret_configuration_trust =
        if let Some(path) = &config.application_secret_configuration_trust_path {
            let raw = secure_read(Path::new(path), 262144)?;
            let (roots, p256) =
                veraxiv_crypto::runtime_configuration_witness::parse_trust(&raw, &config.tenant_id)
                    .map_err(|_| "SECRET_CONFIGURATION_TRUST_INVALID")?;
            if roots.iter().any(|key| {
                receipt_history
                    .iter()
                    .chain(&evidence_trust)
                    .chain(&approval_trust)
                    .chain(std::iter::once(&checkpoint_trust))
                    .any(|other| other.public_key == key.public_key)
            }) {
                return Err("SECRET_CONFIGURATION_TRUST_REUSE");
            }
            Some((roots, p256))
        } else {
            None
        };
    Ok((
        config,
        Keys {
            secret_configuration_trust,
            receipt_signer,
            receipt_trust,
            receipt_history,
            checkpoint_trust,
            evidence_trust,
            approval_trust,
        },
    ))
}

fn connect(config: &Configuration) -> Result<Client, &'static str> {
    let mut client =
        Client::connect(&config.runtime_dsn, NoTls).map_err(|_| "DATABASE_UNAVAILABLE")?;
    client
        .batch_execute("SET ROLE vrx_receipt_runtime")
        .map_err(|_| "DATABASE_ROLE_UNAVAILABLE")?;
    Ok(client)
}

fn pending_rows(
    client: &mut Client,
    config: &Configuration,
) -> Result<Vec<PendingReceipt>, &'static str> {
    let mut tx = client.transaction().map_err(|_| "DATABASE_UNAVAILABLE")?;
    tx.query_one(
        "SELECT set_config('veraxiv.tenant_id',$1,true)",
        &[&config.tenant_id],
    )
    .map_err(|_| "TENANT_CONTEXT_FAILED")?;
    let rows = tx.query(
        "SELECT o.authorization_id,o.action_id,o.receipt_id,o.status,o.result,o.receipt_envelope,\
                a.intent,a.action_digest,a.decision_envelope,a.decision_digest,a.policy_bundle_digest,a.adapter_id,a.adapter_version,\
                d.status AS admission_status,d.principal_id,d.agent_id,d.instance_id,d.consumed_at,d.completed_at,d.expires_at AS dispatch_expires_at \
         FROM vrx_execution.execution_receipt_outbox o \
         JOIN vrx_execution.actions a ON a.tenant_id=o.tenant_id AND a.action_id=o.action_id \
         JOIN vrx_execution.dispatch_admissions d ON d.tenant_id=o.tenant_id AND d.authorization_id=o.authorization_id \
         WHERE o.tenant_id=$1 AND o.status<>'COMMITTED' \
           AND COALESCE(a.intent->>'schema_version','1.0')='1.0' \
         ORDER BY o.created_at,o.authorization_id LIMIT $2",
        &[&config.tenant_id, &config.max_batch],
    ).map_err(|_| "OUTBOX_READ_FAILED")?;
    let mut records = rows
        .iter()
        .map(pending_from_row)
        .collect::<Result<Vec<_>, _>>()?;
    records.retain(|record| legacy_receipt_schema_supported(&record.intent));
    for record in &mut records {
        load_secret_audit(&mut tx, &config.tenant_id, record)?;
        load_release_audit(&mut tx, &config.tenant_id, record)?;
        managed_merge_receipt::load_audit(&mut tx, &config.tenant_id, record)?;
    }
    records.retain(|record| {
        !(record.secret_wait
            && record.status == "NOT_ISSUED"
            && record.admission_status == "COMPLETED")
    });
    tx.commit().map_err(|_| "DATABASE_UNAVAILABLE")?;
    Ok(records)
}

// This worker emits the v1 execution-receipt contract. Generic v2 actions
// already share the terminal outbox, but must be handled by a v2 worker that
// uses v2 digests and disclosures; the v1 builder must never reinterpret them.
fn legacy_receipt_schema_supported(intent: &Value) -> bool {
    match intent.get("schema_version") {
        None => true,
        Some(Value::String(version)) => version == "1.0",
        Some(_) => false,
    }
}

fn pending_from_row(row: &Row) -> Result<PendingReceipt, &'static str> {
    let result: Value = row.get("result");
    if !result.is_object() {
        return Err("OUTBOX_RECORD_INVALID");
    }
    Ok(PendingReceipt {
        merge_audit: None,
        merge_context: None,
        release_audit: None,
        release_context: None,
        dispatch_consumed_at: row.get("consumed_at"),
        dispatch_completed_at: row.get("completed_at"),
        dispatch_expires_at: Some(row.get("dispatch_expires_at")),
        secret_configuration: None,
        secret_audit: None,
        secret_wait: false,
        authorization_id: row.get("authorization_id"),
        action_id: row.get("action_id"),
        receipt_id: row.get("receipt_id"),
        status: row.get("status"),
        result,
        receipt_envelope: row.get("receipt_envelope"),
        intent: row.get("intent"),
        action_digest: row.get("action_digest"),
        decision_envelope: row.get("decision_envelope"),
        decision_digest: row.get("decision_digest"),
        policy_bundle_digest: row.get("policy_bundle_digest"),
        adapter_id: row.get("adapter_id"),
        adapter_version: row.get("adapter_version"),
        admission_status: row.get("admission_status"),
        principal_id: row.get("principal_id"),
        agent_id: row.get("agent_id"),
        instance_id: row.get("instance_id"),
    })
}

fn build_payload(
    record: &PendingReceipt,
    config: &Configuration,
    now: DateTime<Utc>,
) -> Result<Value, &'static str> {
    if managed_merge_receipt::selected(record)
        && record.admission_status == "COMPLETED"
        && !managed_merge_receipt::context_bound(record)
    {
        return Err("MANAGED_MERGE_SOURCE_EVIDENCE_REQUIRED");
    }
    if record.intent["action_type"] == "code.release"
        && record.admission_status == "COMPLETED"
        && record.release_context.is_none()
    {
        return Err("RELEASE_SOURCE_EVIDENCE_REQUIRED");
    }
    if record.intent["action_type"] == "secret.read"
        && !veraxiv_execution::application_secret_observation::metadata_result_valid(
            &record.intent,
            &record.result,
        )
    {
        return Err("SECRET_RESULT_INVALID");
    }
    if record.intent["action_type"] == "secret.read"
        && record.admission_status == "COMPLETED"
        && record.secret_configuration.is_none()
    {
        return Err("SECRET_CONFIGURATION_EVIDENCE_REQUIRED");
    }
    if record.secret_wait && record.status == "NOT_ISSUED" && record.admission_status == "COMPLETED"
    {
        return Err("SECRET_RELEASE_WINDOW_OPEN");
    }
    let execution_status = execution_status(&record.admission_status)?;
    if record.intent["tenant_id"] != config.tenant_id
        || record.intent["action_id"] != record.action_id
        || record.intent["principal_id"] != record.principal_id
    {
        return Err("ACTION_IDENTITY_MISMATCH");
    }
    let intent_bytes = canonicalize_value(&record.intent).map_err(|_| "ACTION_INVALID")?;
    if object_digest("action-intent", &intent_bytes).map_err(|_| "ACTION_INVALID")?
        != record.action_digest
    {
        return Err("ACTION_DIGEST_MISMATCH");
    }
    let decision_payload = record
        .decision_envelope
        .get("payload")
        .ok_or("DECISION_INVALID")?;
    let decision_bytes =
        canonicalize_value(&record.decision_envelope).map_err(|_| "DECISION_INVALID")?;
    if raw_digest(&decision_bytes) != record.decision_digest
        || decision_payload["tenant_id"] != config.tenant_id
        || decision_payload["action_id"] != record.action_id
        || decision_payload["action_digest"] != record.action_digest
    {
        return Err("DECISION_BINDING_INVALID");
    }
    let decision_id = decision_payload["decision_id"]
        .as_str()
        .ok_or("DECISION_INVALID")?;
    let delegation_digest = decision_payload["delegation_state_digest"]
        .as_str()
        .ok_or("DELEGATION_DIGEST_MISSING")?;
    let chain = record.intent["delegation_chain"]
        .as_array()
        .ok_or("DELEGATION_CHAIN_MISSING")?;
    let refs: Vec<Value> = chain
        .iter()
        .map(|entry| {
            let id = entry
                .get("id")
                .and_then(Value::as_str)
                .ok_or("DELEGATION_REFERENCE_INVALID")?;
            let digest = entry
                .get("digest")
                .and_then(Value::as_str)
                .ok_or("DELEGATION_REFERENCE_INVALID")?;
            Ok(json!({"id":id,"digest":digest}))
        })
        .collect::<Result<_, &'static str>>()?;
    let reconciliation_status = reconciliation_status(record);
    let reconciled = reconciliation_status == "VERIFIED";
    let mut reason_codes = Vec::new();
    if record.intent["action_type"] == "secret.read" {
        reason_codes.push("SECRET_DELIVERY_NOT_ATTESTED");
        if let Some(observed) = checked_secret_observation(record) {
            reason_codes.push("SECRET_SOURCE_ACCESSED");
            if observed.release_claimed {
                reason_codes.push("SECRET_RELEASE_CLAIMED");
            }
        }
    }
    if record.admission_status == "FAILED" {
        reason_codes.push("EXECUTION_FAILED");
    }
    if matches!(
        record.result["reason_code"].as_str(),
        Some("DRIFT_DETECTED" | "RECONCILIATION_FAILED")
    ) {
        reason_codes.push(record.result["reason_code"].as_str().unwrap());
    }
    if record.intent["action_type"] == "code.release"
        && reconciliation_status == "DRIFT_DETECTED"
        && !reason_codes.contains(&"DRIFT_DETECTED")
    {
        reason_codes.push("DRIFT_DETECTED");
    }
    let result_bytes = canonicalize_value(&record.result).map_err(|_| "RESULT_INVALID")?;
    let mut payload = json!({
        "schema_version":"1.0","tenant_id":config.tenant_id,"kind":"execution-receipt",
        "issuer":config.issuer,"algorithm":"Ed25519","key_id":config.key_id,
        "issued_at":now.to_rfc3339_opts(SecondsFormat::Millis,true),"receipt_id":record.receipt_id,
        "action_id":record.action_id,"action_digest":record.action_digest,
        "decision_id":decision_id,"decision_digest":record.decision_digest,
        "adapter_id":record.adapter_id,"adapter_version":record.adapter_version,
        "actual_capability":if reconciled { "L4" } else { "L3" },
        "execution_status":execution_status,"reconciliation_status":reconciliation_status,
        "reason_codes":reason_codes,"principal_id":record.principal_id,
        "agent_id":record.agent_id,"agent_instance_id":record.instance_id,
        "delegation_refs":refs,"delegation_digest":delegation_digest,
        "policy_bundle_digest":record.policy_bundle_digest,"approval_refs":[],
        "evidence_root":decision_payload["evidence_root"],
        "assurance":if reconciled { "MANAGED_EXECUTION_WITH_RECONCILIATION" } else { "MANAGED_EXECUTION" },
        "raw_result_evidence":{"id":record.authorization_id,"digest":raw_digest(&result_bytes)}
    });
    if let Some((id, digest)) = post_state(record) {
        payload["post_state"] = json!({"id":id,"digest":digest});
    }
    veraxiv_contracts::validate("execution-receipt", &payload)
        .map_err(|_| "RECEIPT_SCHEMA_INVALID")?;
    Ok(payload)
}

fn execution_status(status: &str) -> Result<&'static str, &'static str> {
    match status {
        "COMPLETED" => Ok("EXECUTED"),
        "FAILED" => Ok("EXECUTION_FAILED"),
        "OUTCOME_UNKNOWN" => Ok("OUTCOME_UNKNOWN"),
        _ => Err("EXECUTION_NOT_TERMINAL"),
    }
}

fn release_time(v: &Value) -> Result<DateTime<Utc>, &'static str> {
    DateTime::parse_from_rfc3339(v.as_str().ok_or("RELEASE_TIME_INVALID")?)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| "RELEASE_TIME_INVALID")
}
fn load_release_audit(
    tx: &mut postgres::Transaction<'_>,
    tenant: &str,
    record: &mut PendingReceipt,
) -> Result<(), &'static str> {
    if record.intent["action_type"] != "code.release" {
        return Ok(());
    }
    record.release_audit=tx.query_opt("SELECT to_jsonb(r) FROM vrx_execution.github_release_evidence_reads r WHERE tenant_id=$1 AND authorization_id=$2",&[&tenant,&record.authorization_id]).map_err(|_|"RELEASE_CUSTODY_AUDIT_UNAVAILABLE")?.map(|row|row.get(0));
    Ok(())
}
// The evidence manifest has already passed actual signature, purpose, tenant,
// and exact decision-root validation in load_evidence_manifest. No raw source
// content or blob key is disclosed to the receipt signer.
fn verify_release_evidence_metadata(
    record: &PendingReceipt,
    profile: &ReleaseReceiptProfile,
    envelopes: &[Value],
) -> Result<ReleaseReceiptContext, &'static str> {
    const DENIED: &str = "RELEASE_SOURCE_METADATA_INVALID";
    let audit = record.release_audit.as_ref().ok_or(DENIED)?;
    let intent = &record.intent;
    let source = &profile.source;
    if record.adapter_id != "github-new-release-tag"
        || record.adapter_version != "1.0"
        || record.decision_envelope["payload"]["risk_tier"] != "R4"
        || record.decision_envelope["payload"]["outcome"] != "ALLOW"
        || profile.writer_uid == 0
        || profile.observer_uid == 0
        || profile.writer_uid == profile.observer_uid
        || !(1..=300).contains(&source.maximum_ttl_seconds)
        || audit["tenant_id"] != intent["tenant_id"]
        || audit["authorization_id"] != record.authorization_id
    {
        return Err(DENIED);
    }
    let proposal = audit["proposal_digest"]
        .as_str()
        .filter(|s| valid_digest(s))
        .ok_or(DENIED)?;
    let expected = veraxiv_execution::github_release_evidence::evidence_id(
        intent["tenant_id"].as_str().ok_or(DENIED)?,
        &record.action_id,
        proposal,
    )?;
    if audit["evidence_id"] != expected {
        return Err(DENIED);
    }
    let matching = envelopes
        .iter()
        .filter(|e| e["payload"]["evidence_id"] == expected)
        .collect::<Vec<_>>();
    if matching.len() != 1 {
        return Err(DENIED);
    };
    let payload = &matching[0]["payload"];
    let digest = object_digest(
        "evidence-record",
        &canonicalize_value(payload).map_err(|_| DENIED)?,
    )
    .map_err(|_| DENIED)?;
    let tasks = intent["task_refs"]
        .as_array()
        .ok_or(DENIED)?
        .iter()
        .map(|r| r["id"].clone())
        .collect::<Vec<_>>();
    let sent = release_time(&record.result["attempt"]["sent_at"])?;
    let confirmed = release_time(&record.result["attempt"]["confirmed_at"])?;
    let observed = release_time(&payload["observed_at"])?;
    let collected = release_time(&payload["collected_at"])?;
    let issued = release_time(&payload["issued_at"])?;
    let expiry = release_time(&payload["expires_at"])?;
    let read = release_time(&audit["read_at"])?;
    if payload["tenant_id"] != intent["tenant_id"]
        || payload["issuer"] != source.issuer
        || payload["key_id"] != source.key_id
        || payload["source_id"] != source.source_id
        || payload["collector_identity"] != source.collector_identity
        || payload["type"] != "release.readiness"
        || payload["trust_class"] != "first_party_observed"
        || audit["content_digest"] != payload["content_digest"]
        || audit["record_digest"] != digest
        || payload["related_actions"] != json!([record.action_id])
        || payload["related_tasks"] != json!(tasks)
        || payload["related_artifacts"] != intent["artifact_refs"]
        || observed > collected
        || collected > issued
        || issued > read
        || read > sent + chrono::Duration::milliseconds(1)
        || sent > confirmed
        || expiry <= confirmed
        || expiry - observed > chrono::Duration::seconds(source.maximum_ttl_seconds as i64)
    {
        return Err(DENIED);
    }
    Ok(ReleaseReceiptContext {
        writer_uid: profile.writer_uid,
        observer_uid: profile.observer_uid,
    })
}
fn checked_release_observation(record: &PendingReceipt) -> Option<Value> {
    if record.admission_status != "COMPLETED"
        || record.adapter_id != "github-new-release-tag"
        || record.adapter_version != "1.0"
    {
        return None;
    }
    let context = record.release_context?;
    let result = &record.result;
    let attempt = &result["attempt"];
    if result.as_object()?.len() != 7
        || attempt.as_object()?.len() != 4
        || attempt["writer_uid"].as_u64()? != u64::from(context.writer_uid)
        || attempt["observer_uid"].as_u64()? != u64::from(context.observer_uid)
    {
        return None;
    }
    let sent = release_time(&attempt["sent_at"]).ok()?;
    let confirmed = release_time(&attempt["confirmed_at"]).ok()?;
    let consumed = record.dispatch_consumed_at?;
    let completed = record.dispatch_completed_at?;
    let expires = record.dispatch_expires_at?;
    let read = release_time(&record.release_audit.as_ref()?["read_at"]).ok()?;
    if consumed > read
        || read > sent + chrono::Duration::milliseconds(1)
        || sent > confirmed
        || confirmed >= expires
        || completed < confirmed
        || confirmed >= release_time(&record.intent["expires_at"]).ok()?
        || confirmed >= release_time(&record.decision_envelope["payload"]["expires_at"]).ok()?
    {
        return None;
    }
    let checked = veraxiv_execution::github_release_reconciliation::reconcile(
        &record.intent,
        &result["observation"],
        veraxiv_execution::github_release_reconciliation::RecordedAttempt::ResponseConfirmed {
            confirmed_at: confirmed,
        },
        completed,
    )
    .ok()?;
    let mut projected = result.clone();
    projected.as_object_mut()?.remove("attempt");
    if projected != *checked.value() {
        return None;
    };
    Some(projected)
}

fn checked_secret_observation(
    record: &PendingReceipt,
) -> Option<veraxiv_execution::application_secret_observation::Observation> {
    if record.admission_status != "COMPLETED"
        || record.adapter_id != "native-application-secret-read"
        || record.adapter_version != "1.0"
    {
        return None;
    }
    veraxiv_execution::application_secret_observation::reconcile(
        &record.intent,
        &record.authorization_id,
        &record.result,
        record.secret_audit.as_ref()?,
        Utc::now(),
        record.secret_configuration.as_ref()?,
    )
    .ok()
}
fn load_secret_audit(
    tx: &mut postgres::Transaction<'_>,
    tenant: &str,
    record: &mut PendingReceipt,
) -> Result<(), &'static str> {
    if record.intent["action_type"] != "secret.read" {
        return Ok(());
    }
    let row=tx.query_one("SELECT jsonb_build_object('claim',to_jsonb(c),'access',to_jsonb(x),'release',to_jsonb(r),'admission_expires_at',d.expires_at), (r.authorization_id IS NULL AND d.expires_at>clock_timestamp()) AS waiting FROM vrx_execution.dispatch_admissions d LEFT JOIN vrx_execution.application_secret_claims c USING(tenant_id,authorization_id) LEFT JOIN vrx_execution.application_secret_accesses x USING(tenant_id,authorization_id) LEFT JOIN vrx_execution.application_secret_releases r USING(tenant_id,authorization_id) WHERE d.tenant_id=$1 AND d.authorization_id=$2",&[&tenant,&record.authorization_id]).map_err(|_|"SECRET_AUDIT_UNAVAILABLE")?;
    let mut audit: Value = row.get(0);
    if !audit["claim"].is_null() {
        let claim = &audit["claim"];
        let profile = claim["configuration_profile_id"]
            .as_str()
            .ok_or("SECRET_CONFIGURATION_REFERENCE_INVALID")?;
        let revision = claim["configuration_revision"]
            .as_i64()
            .ok_or("SECRET_CONFIGURATION_REFERENCE_INVALID")?;
        let digest = claim["configuration_profile_digest"]
            .as_str()
            .ok_or("SECRET_CONFIGURATION_REFERENCE_INVALID")?;
        let target = claim["configuration_target_reference"]
            .as_str()
            .ok_or("SECRET_CONFIGURATION_REFERENCE_INVALID")?;
        let witness: Option<Value> = tx
            .query_one(
                "SELECT vrx_control.application_secret_configuration_record($1,$2,$3,$4,$5)",
                &[&tenant, &profile, &revision, &digest, &target],
            )
            .map_err(|_| "SECRET_CONFIGURATION_EVIDENCE_UNAVAILABLE")?
            .get(0);
        audit["configuration_witness"] = witness.unwrap_or(Value::Null);
    }
    record.secret_audit = Some(audit);
    record.secret_wait = row.get("waiting");
    Ok(())
}

fn checked_deletion_observation(record: &PendingReceipt) -> Option<Value> {
    let raw = json!({"target":record.result["target"],"provider_result":record.result["provider_result"]});
    let checked =
        veraxiv_execution::cloudrun_deletion::reconcile(&record.intent, &raw, Utc::now()).ok()?;
    if checked == record.result {
        Some(checked)
    } else {
        None
    }
}

fn checked_creation_observation(record: &PendingReceipt) -> Option<Value> {
    let raw = json!({"target":record.result["target"],"provider_result":record.result["provider_result"]});
    let checked =
        veraxiv_execution::cloudrun_creation::reconcile(&record.intent, &raw, Utc::now()).ok()?;
    if checked == record.result {
        Some(checked)
    } else {
        None
    }
}

fn checked_azure_observation(record: &PendingReceipt) -> Option<Value> {
    if record.admission_status != "COMPLETED" {
        return None;
    }
    let raw = json!({"target":record.result["target"],"provider_result":record.result["provider_result"]});
    let checked =
        veraxiv_execution::azure_publication::reconcile(&record.intent, &raw, Utc::now()).ok()?;
    if checked != record.result {
        return None;
    }
    let observed = DateTime::parse_from_rfc3339(raw["provider_result"]["observed_at"].as_str()?)
        .ok()?
        .with_timezone(&Utc);
    let consumed = record.dispatch_consumed_at?;
    let completed = record.dispatch_completed_at?;
    let expires = record.dispatch_expires_at?;
    if consumed >= expires
        || completed < consumed
        || observed < consumed
        || observed > completed
        || observed > expires
    {
        return None;
    }
    Some(checked)
}

// Execution uncertainty and observed-state mismatch are independent facts.
// Preserve only a closed, action-bound native PostgreSQL drift observation;
// this path cannot produce VERIFIED, EXECUTED, L4 or a new execution window.
fn checked_postgres_unknown_drift(record: &PendingReceipt) -> Option<&str> {
    if record.admission_status != "OUTCOME_UNKNOWN"
        || record.adapter_id != "postgres-destructive"
        || record.adapter_version != "1.0"
        || record.intent["normalizer_id"] != "postgres-destructive-sql"
        || record.intent["normalizer_version"] != "1.0"
        || record.intent["action_id"] != record.action_id
        || record.intent["principal_id"] != record.principal_id
        || record.intent["tenant_id"] != record.decision_envelope["payload"]["tenant_id"]
        || !matches!(
            record.intent["action_type"].as_str(),
            Some("database.write" | "database.delete")
        )
        || record.intent["resource"]["provider"] != "postgres"
        || record.intent["resource"]["type"] != "database_table"
    {
        return None;
    }
    let consumed = record.dispatch_consumed_at?;
    let completed = record.dispatch_completed_at?;
    if consumed >= record.dispatch_expires_at? || completed < consumed {
        return None;
    }
    // Independently reconstruct the adapter's versioned empty-row/table-absence
    // postcondition from the immutable operation; no SQL or credential access.
    let desired = match record.intent["parameters"]["operation"].as_str()? {
        "delete_rows" => raw_digest(
            &[
                b"veraxiv:postgres:matching-rows:v1\0".as_slice(),
                &0u64.to_be_bytes(),
            ]
            .concat(),
        ),
        "drop_table" => raw_digest(b"veraxiv:postgres:table-absent:v1\0"),
        _ => return None,
    };
    let result = record.result.as_object()?;
    if result.len() != 7
        || result.get("target")? != "postgres"
        || result.get("action_id")? != &record.action_id
        || !matches!(
            result.get("execution_status")?.as_str(),
            Some("Succeeded" | "OutcomeUnknown")
        )
        || !matches!(
            result.get("reconciliation_status")?.as_str(),
            Some("DriftDetected" | "DRIFT_DETECTED")
        )
        || result.get("reason_code")? != "DRIFT_DETECTED"
        || result.get("desired_state_digest")? != &desired
    {
        return None;
    }
    let observed = result.get("observed_state_digest")?.as_str()?;
    (valid_digest(observed) && observed != desired).then_some(observed)
}

fn reconciliation_status(record: &PendingReceipt) -> &'static str {
    if checked_postgres_unknown_drift(record).is_some() {
        return "DRIFT_DETECTED";
    }
    if record.admission_status != "COMPLETED" {
        return "INDETERMINATE";
    }
    if managed_merge_receipt::selected(record) {
        return match managed_merge_receipt::checked_observation(record)
            .as_ref()
            .and_then(|v| v["reconciliation_status"].as_str())
        {
            Some("VERIFIED") => "VERIFIED",
            Some("DRIFT_DETECTED") => "DRIFT_DETECTED",
            _ => "INDETERMINATE",
        };
    }
    if record.intent["action_type"] == "code.release" {
        return match checked_release_observation(record)
            .as_ref()
            .and_then(|v| v["reconciliation_status"].as_str())
        {
            Some("VERIFIED") => "VERIFIED",
            Some("MISMATCH") => "DRIFT_DETECTED",
            _ => "INDETERMINATE",
        };
    }
    if record.intent["action_type"] == "secret.read" {
        return if checked_secret_observation(record).is_some() {
            "VERIFIED"
        } else {
            "INDETERMINATE"
        };
    }
    if record.intent["action_type"] == "artifact.publish" {
        return if checked_azure_observation(record).is_some() {
            "VERIFIED"
        } else {
            "INDETERMINATE"
        };
    }
    if record.intent["action_type"] == "deploy.create" {
        return if checked_creation_observation(record).is_some() {
            "VERIFIED"
        } else {
            "INDETERMINATE"
        };
    }
    if record.intent["action_type"] == "cloud.resource.delete" {
        return if checked_deletion_observation(record).is_some() {
            "VERIFIED"
        } else {
            "INDETERMINATE"
        };
    }
    match record.result["reconciliation_status"].as_str() {
        Some("Verified" | "VERIFIED") => "VERIFIED",
        Some("DriftDetected" | "DRIFT_DETECTED") => "DRIFT_DETECTED",
        Some("Indeterminate" | "INDETERMINATE") => "INDETERMINATE",
        Some("ReconciliationFailed" | "RECONCILIATION_FAILED") => "RECONCILIATION_FAILED",
        _ if record.result["reconciled"] == true => "VERIFIED",
        _ if record.result["target"] == "cloud-run"
            && record.result["provider_result"]["revision"].is_string()
            && record.result["provider_result"]["image_digest"].is_string() =>
        {
            "VERIFIED"
        }
        _ => "NOT_STARTED",
    }
}

fn post_state(record: &PendingReceipt) -> Option<(String, String)> {
    if record.admission_status != "COMPLETED"
        && (record.adapter_id == "postgres-destructive"
            || record.intent["normalizer_id"] == "postgres-destructive-sql"
            || record.result["target"] == "postgres")
    {
        return checked_postgres_unknown_drift(record)
            .map(|digest| (record.authorization_id.clone(), digest.to_owned()));
    }
    if managed_merge_receipt::selected(record)
        && managed_merge_receipt::checked_observation(record).is_none()
    {
        return None;
    }
    if record.intent["action_type"] == "artifact.publish"
        && checked_azure_observation(record).is_none()
    {
        return None;
    }
    if record.intent["action_type"] == "code.release"
        && checked_release_observation(record).is_none()
    {
        return None;
    }
    if record.intent["action_type"] == "secret.read" {
        let observed = checked_secret_observation(record)?;
        return Some((record.authorization_id.clone(), observed.audit_digest));
    }
    if record.intent["action_type"] == "deploy.create"
        && checked_creation_observation(record).is_none()
    {
        return None;
    }
    if record.intent["action_type"] == "cloud.resource.delete"
        && checked_deletion_observation(record).is_none()
    {
        return None;
    }
    let result = &record.result;
    for key in ["observed_state_digest", "observed_digest"] {
        if let Some(digest) = result
            .get(key)
            .and_then(Value::as_str)
            .filter(|d| valid_digest(d))
        {
            let id = result
                .get("resource_id")
                .and_then(Value::as_str)
                .unwrap_or(&record.action_id);
            return Some((id.to_owned(), digest.to_owned()));
        }
    }
    let provider = result.get("provider_result")?;
    let digest = provider
        .get("image_digest")
        .and_then(Value::as_str)
        .filter(|d| valid_digest(d))?;
    let id = provider.get("revision").and_then(Value::as_str)?;
    Some((id.to_owned(), digest.to_owned()))
}

fn valid_digest(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

fn set_status(
    client: &mut Client,
    config: &Configuration,
    record: &PendingReceipt,
    advance: StatusAdvance<'_>,
) -> Result<bool, &'static str> {
    let mut tx = client.transaction().map_err(|_| "DATABASE_UNAVAILABLE")?;
    tx.query_one(
        "SELECT set_config('veraxiv.tenant_id',$1,true)",
        &[&config.tenant_id],
    )
    .map_err(|_| "TENANT_CONTEXT_FAILED")?;
    let changed = match advance {
        StatusAdvance::Signed { envelope, at } => tx.execute(
            "UPDATE vrx_execution.execution_receipt_outbox SET status='SIGNED',receipt_envelope=$3,signed_at=$4 WHERE tenant_id=$1 AND authorization_id=$2 AND status=$5",
            &[&config.tenant_id,&record.authorization_id,envelope,&at,&record.status],
        ),
        StatusAdvance::CommitmentPending => tx.execute(
            "UPDATE vrx_execution.execution_receipt_outbox SET status='COMMITMENT_PENDING' WHERE tenant_id=$1 AND authorization_id=$2 AND status=$3",
            &[&config.tenant_id,&record.authorization_id,&record.status],
        ),
        StatusAdvance::Committed { commitment, at } => tx.execute(
            "UPDATE vrx_execution.execution_receipt_outbox SET status='COMMITTED',commitment=$3,committed_at=$4 WHERE tenant_id=$1 AND authorization_id=$2 AND status='COMMITMENT_PENDING'",
            &[&config.tenant_id,&record.authorization_id,commitment,&at],
        ),
    }.map_err(|_| "OUTBOX_TRANSITION_REJECTED")?;
    tx.commit().map_err(|_| "DATABASE_UNAVAILABLE")?;
    Ok(changed == 1)
}

fn load_record(
    client: &mut Client,
    config: &Configuration,
    auth_id: &str,
) -> Result<Option<PendingReceipt>, &'static str> {
    let mut tx = client.transaction().map_err(|_| "DATABASE_UNAVAILABLE")?;
    tx.query_one(
        "SELECT set_config('veraxiv.tenant_id',$1,true)",
        &[&config.tenant_id],
    )
    .map_err(|_| "TENANT_CONTEXT_FAILED")?;
    let row = tx.query_opt(
        "SELECT o.authorization_id,o.action_id,o.receipt_id,o.status,o.result,o.receipt_envelope,\
                a.intent,a.action_digest,a.decision_envelope,a.decision_digest,a.policy_bundle_digest,a.adapter_id,a.adapter_version,\
                d.status AS admission_status,d.principal_id,d.agent_id,d.instance_id,d.consumed_at,d.completed_at,d.expires_at AS dispatch_expires_at \
         FROM vrx_execution.execution_receipt_outbox o \
         JOIN vrx_execution.actions a ON a.tenant_id=o.tenant_id AND a.action_id=o.action_id \
         JOIN vrx_execution.dispatch_admissions d ON d.tenant_id=o.tenant_id AND d.authorization_id=o.authorization_id \
         WHERE o.tenant_id=$1 AND o.authorization_id=$2",
        &[&config.tenant_id,&auth_id],
    ).map_err(|_| "OUTBOX_READ_FAILED")?;
    let mut record = row.as_ref().map(pending_from_row).transpose()?;
    if let Some(record) = &mut record {
        load_secret_audit(&mut tx, &config.tenant_id, record)?;
        load_release_audit(&mut tx, &config.tenant_id, record)?;
    }
    tx.commit().map_err(|_| "DATABASE_UNAVAILABLE")?;
    Ok(record)
}

fn load_evidence_manifest(
    client: &mut Client,
    config: &Configuration,
    keys: &Keys,
    record: &PendingReceipt,
) -> Result<Vec<Value>, &'static str> {
    let expected = record.decision_envelope["payload"]["evidence_root"]
        .as_str()
        .ok_or("DECISION_EVIDENCE_MISSING")?;
    let mut transaction = client.transaction().map_err(|_| "DATABASE_UNAVAILABLE")?;
    transaction
        .query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&config.tenant_id],
        )
        .map_err(|_| "TENANT_CONTEXT_FAILED")?;
    let row=transaction.query_opt("SELECT evidence_root,records FROM vrx_control.action_evidence_manifests WHERE tenant_id=$1 AND action_id=$2 AND decision_digest=$3",
        &[&config.tenant_id,&record.action_id,&record.decision_digest]).map_err(|_| "EVIDENCE_MANIFEST_UNAVAILABLE")?;
    transaction.commit().map_err(|_| "DATABASE_UNAVAILABLE")?;
    let Some(row) = row else {
        if expected == raw_digest(b"") {
            return Ok(vec![]);
        }
        return Err("EVIDENCE_MANIFEST_MISSING");
    };
    let stored: String = row.get(0);
    let value: Value = row.get(1);
    let records = value
        .as_array()
        .filter(|records| records.len() <= 64)
        .ok_or("EVIDENCE_MANIFEST_INVALID")?;
    if stored != expected
        || veraxiv_crypto::evidence_envelope_root(records)
            .map_err(|_| "EVIDENCE_MANIFEST_INVALID")?
            != expected
    {
        return Err("EVIDENCE_MANIFEST_MISMATCH");
    }
    for envelope in records {
        let bytes = canonicalize_value(envelope).map_err(|_| "EVIDENCE_MANIFEST_INVALID")?;
        verify_envelope(
            &bytes,
            "evidence-record",
            &config.tenant_id,
            &keys.evidence_trust,
            config.evidence_p256_enabled,
        )
        .map_err(|_| "EVIDENCE_SIGNATURE_INVALID")?;
    }
    Ok(records.clone())
}

fn load_approval_manifest(
    client: &mut Client,
    config: &Configuration,
    keys: &Keys,
    record: &PendingReceipt,
) -> Result<Vec<Value>, &'static str> {
    let mut transaction = client.transaction().map_err(|_| "DATABASE_UNAVAILABLE")?;
    transaction
        .query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&config.tenant_id],
        )
        .map_err(|_| "TENANT_CONTEXT_FAILED")?;
    let row = transaction.query_opt(
        "SELECT r.approval_status,r.approval_evidence_digest,m.snapshot \
         FROM vrx_control.action_reevaluation_runs r \
         LEFT JOIN vrx_control.action_approval_manifests m USING(tenant_id,action_id,decision_digest) \
         WHERE r.tenant_id=$1 AND r.action_id=$2 AND r.decision_digest=$3",
        &[&config.tenant_id,&record.action_id,&record.decision_digest],
    ).map_err(|_| "APPROVAL_MANIFEST_UNAVAILABLE")?;
    transaction.commit().map_err(|_| "DATABASE_UNAVAILABLE")?;
    let Some(row) = row else {
        if record.decision_envelope["payload"]["risk_tier"] == "R4" {
            return Err("APPROVAL_MANIFEST_MISSING");
        }
        return Ok(Vec::new());
    };
    let status: String = row.get(0);
    let digest: String = row.get(1);
    let snapshot: Value = row
        .get::<_, Option<Value>>(2)
        .ok_or("APPROVAL_MANIFEST_MISSING")?;
    let bytes = canonicalize_value(&snapshot).map_err(|_| "APPROVAL_MANIFEST_INVALID")?;
    let decision = &record.decision_envelope["payload"];
    if status != "APPROVED"
        || bytes.len() > 1_048_576
        || object_digest("approval-evidence-snapshot", &bytes)
            .map_err(|_| "APPROVAL_MANIFEST_INVALID")?
            != digest
        || snapshot["bundle_digest"] != decision["policy_bundle_digest"]
        || snapshot["generation"] != decision["activation_generation"]
        || snapshot["delegation_digest"] != decision["delegation_state_digest"]
        || snapshot["evidence_root"] != decision["evidence_root"]
    {
        return Err("APPROVAL_MANIFEST_MISMATCH");
    }
    let at =
        DateTime::parse_from_rfc3339(decision["issued_at"].as_str().ok_or("DECISION_INVALID")?)
            .map_err(|_| "DECISION_INVALID")?
            .with_timezone(&Utc);
    let records = snapshot["records"]
        .as_array()
        .filter(|records| records.len() <= 1024)
        .ok_or("APPROVAL_MANIFEST_INVALID")?;
    let mut approvals = Vec::new();
    for entry in records {
        if entry["eligible"] != true {
            continue;
        }
        let envelope = &entry["envelope"];
        let payload = &envelope["payload"];
        let bytes = canonicalize_value(envelope).map_err(|_| "APPROVAL_MANIFEST_INVALID")?;
        verify_envelope(
            &bytes,
            "approval-record",
            &config.tenant_id,
            &keys.approval_trust,
            false,
        )
        .map_err(|_| "APPROVAL_SIGNATURE_INVALID")?;
        let issued =
            DateTime::parse_from_rfc3339(payload["issued_at"].as_str().ok_or("APPROVAL_INVALID")?)
                .map_err(|_| "APPROVAL_INVALID")?
                .with_timezone(&Utc);
        let expires =
            DateTime::parse_from_rfc3339(payload["expires_at"].as_str().ok_or("APPROVAL_INVALID")?)
                .map_err(|_| "APPROVAL_INVALID")?
                .with_timezone(&Utc);
        if payload["action_id"] != record.action_id
            || payload["action_digest"] != record.action_digest
            || payload["decision_context_digest"] != snapshot["context_digest"]
            || payload["reviewer_principal_id"] == record.principal_id
            || payload["disposition"] != "APPROVED"
            || issued > at
            || expires <= at
            || entry["principal_type"] != "human"
            || entry["principal_status"] != "active"
            || entry["reviewer_status"] != "active"
            || entry["tenant_status"] != "active"
        {
            return Err("APPROVAL_MANIFEST_INVALID");
        }
        approvals.push(envelope.clone());
    }
    if approvals.is_empty() {
        return Err("APPROVAL_MANIFEST_EMPTY");
    }
    Ok(approvals)
}

fn process_one(
    client: &mut Client,
    config: &Configuration,
    keys: &Keys,
    initial: PendingReceipt,
) -> Result<(), &'static str> {
    let mut record = initial;
    let evidence = load_evidence_manifest(client, config, keys, &record)?;
    let approvals = load_approval_manifest(client, config, keys, &record)?;

    for _ in 0..4 {
        if managed_merge_receipt::selected(&record) && record.admission_status == "COMPLETED" {
            record.merge_context = Some(managed_merge_receipt::verify_metadata(
                &record,
                config
                    .github_managed_merge
                    .as_ref()
                    .ok_or("MANAGED_MERGE_SOURCE_PROFILE_REQUIRED")?,
                &evidence,
            )?);
        }
        if record.intent["action_type"] == "code.release" && record.admission_status == "COMPLETED"
        {
            record.release_context = Some(verify_release_evidence_metadata(
                &record,
                config
                    .github_release
                    .as_ref()
                    .ok_or("RELEASE_SOURCE_PROFILE_REQUIRED")?,
                &evidence,
            )?);
        }

        if record.intent["action_type"] == "secret.read" && record.admission_status == "COMPLETED" {
            let (roots, p256) = keys
                .secret_configuration_trust
                .as_ref()
                .ok_or("SECRET_CONFIGURATION_TRUST_REQUIRED")?;
            let proof = veraxiv_execution::application_secret_observation::verify_configuration(
                &record.intent,
                &record.authorization_id,
                record
                    .secret_audit
                    .as_ref()
                    .ok_or("SECRET_CONFIGURATION_EVIDENCE_MISSING")?,
                roots,
                *p256,
            )
            .map_err(|_| "SECRET_CONFIGURATION_EVIDENCE_INVALID")?;
            record.secret_configuration = Some(proof);
        }
        match record.status.as_str() {
            "NOT_ISSUED" => {
                let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis())
                    .ok_or("CLOCK_INVALID")?;
                let mut payload = build_payload(&record, config, now)?;
                payload["algorithm"] = json!(keys.receipt_trust.algorithm);
                payload["approval_refs"] = Value::Array(approvals.iter().map(|envelope| {
                    let bytes = canonicalize_value(envelope).map_err(|_| "APPROVAL_MANIFEST_INVALID")?;
                    Ok(json!({"id":envelope["payload"]["approval_id"],"digest":raw_digest(&bytes)}))
                }).collect::<Result<Vec<_>, &'static str>>()?);
                let raw =
                    canonicalize_value(&payload).map_err(|_| "RECEIPT_CANONICALIZATION_FAILED")?;
                let signed = keys
                    .receipt_signer
                    .sign(&raw, now)
                    .map_err(|_| "RECEIPT_SIGNING_FAILED")?;
                let envelope: Value =
                    veraxiv_crypto::parse(&signed).map_err(|_| "RECEIPT_SIGNING_FAILED")?;
                verify_envelope(
                    &signed,
                    "execution-receipt",
                    &config.tenant_id,
                    &keys.receipt_history,
                    config.receipt_p256_enabled,
                )
                .map_err(|_| "RECEIPT_SIGNATURE_INVALID")?;
                let changed = set_status(
                    client,
                    config,
                    &record,
                    StatusAdvance::Signed {
                        envelope: &envelope,
                        at: now,
                    },
                )?;
                if changed {
                    record.status = "SIGNED".into();
                    record.receipt_envelope = Some(envelope);
                } else {
                    record = load_record(client, config, &record.authorization_id)?
                        .ok_or("OUTBOX_RECORD_MISSING")?;
                }
            }
            "SIGNED" => {
                let changed =
                    set_status(client, config, &record, StatusAdvance::CommitmentPending)?;
                if changed {
                    record.status = "COMMITMENT_PENDING".into();
                } else {
                    record = load_record(client, config, &record.authorization_id)?
                        .ok_or("OUTBOX_RECORD_MISSING")?;
                }
            }
            "COMMITMENT_PENDING" => {
                let envelope = record
                    .receipt_envelope
                    .as_ref()
                    .ok_or("SIGNED_RECEIPT_MISSING")?;
                let raw = canonicalize_value(envelope).map_err(|_| "SIGNED_RECEIPT_INVALID")?;
                verify_envelope(
                    &raw,
                    "execution-receipt",
                    &config.tenant_id,
                    &keys.receipt_history,
                    config.receipt_p256_enabled,
                )
                .map_err(|_| "RECEIPT_SIGNATURE_INVALID")?;
                if envelope["payload"]["evidence_root"]
                    != record.decision_envelope["payload"]["evidence_root"]
                {
                    return Err("RECEIPT_DECISION_EVIDENCE_MISMATCH");
                }
                let commitment = append_to_log(config, envelope)?;
                verify_commitment(&commitment, envelope, config, keys, &evidence)?;
                let changed = set_status(
                    client,
                    config,
                    &record,
                    StatusAdvance::Committed {
                        commitment: &commitment,
                        at: Utc::now(),
                    },
                )?;
                if !changed {
                    let latest = load_record(client, config, &record.authorization_id)?
                        .ok_or("OUTBOX_RECORD_MISSING")?;
                    if latest.status != "COMMITTED" {
                        return Err("OUTBOX_COMMIT_CONFLICT");
                    }
                }
                return Ok(());
            }
            "COMMITTED" => return Ok(()),
            _ => return Err("OUTBOX_STATUS_INVALID"),
        }
    }
    Err("OUTBOX_ADVANCE_LIMIT")
}

fn log_peer_is(stream: &UnixStream, owner: u32) -> bool {
    use std::os::fd::AsRawFd;
    #[cfg(target_os = "linux")]
    {
        let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        return unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut credentials as *mut libc::ucred).cast(),
                &mut length,
            )
        } == 0
            && length as usize == std::mem::size_of::<libc::ucred>()
            && credentials.uid == owner;
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        return unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } == 0
            && uid == owner;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    {
        let _ = (stream, owner);
        false
    }
}

fn append_to_log(config: &Configuration, envelope: &Value) -> Result<Value, &'static str> {
    veraxiv_crypto::local_ipc::verify(
        &config.log_socket_path,
        config
            .log_peer_uid
            .unwrap_or_else(|| unsafe { libc::geteuid() }),
        config.log_socket_gid,
    )
    .map_err(|_| "LOG_SOCKET_REJECTED")?;
    let mut stream = UnixStream::connect(&config.log_socket_path).map_err(|_| "LOG_UNAVAILABLE")?;
    if !log_peer_is(
        &stream,
        config
            .log_peer_uid
            .unwrap_or_else(|| unsafe { libc::geteuid() }),
    ) {
        return Err("LOG_PEER_REJECTED");
    }
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .map_err(|_| "LOG_UNAVAILABLE")?;
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(10)))
        .map_err(|_| "LOG_UNAVAILABLE")?;
    let body = canonicalize_value(&json!({"receipt":envelope}))
        .map_err(|_| "RECEIPT_CANONICALIZATION_FAILED")?;
    let head = format!(
        "POST /v1/receipts/append HTTP/1.1\r\nHost: local\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(&body))
        .map_err(|_| "LOG_UNAVAILABLE")?;
    let mut raw = Vec::new();
    stream
        .take((MAX_RESPONSE + 8192) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| "LOG_UNAVAILABLE")?;
    if raw.len() > MAX_RESPONSE + 8192 {
        return Err("LOG_RESPONSE_LIMIT");
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("LOG_RESPONSE_INVALID")?;
    let header = std::str::from_utf8(&raw[..split]).map_err(|_| "LOG_RESPONSE_INVALID")?;
    let mut lines = header.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split_ascii_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("LOG_RESPONSE_INVALID")?;
    let mut length = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or("LOG_RESPONSE_INVALID")?;
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err("LOG_RESPONSE_INVALID");
            }
            length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| "LOG_RESPONSE_INVALID")?,
            );
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err("LOG_RESPONSE_INVALID");
        }
    }
    let body = &raw[split + 4..];
    if length != Some(body.len()) {
        return Err("LOG_RESPONSE_INVALID");
    }
    if status != 200 {
        return Err("LOG_APPEND_FAILED");
    }
    serde_json::from_slice(body).map_err(|_| "LOG_RESPONSE_INVALID")
}

fn verify_commitment(
    commitment: &Value,
    envelope: &Value,
    config: &Configuration,
    keys: &Keys,
    evidence: &[Value],
) -> Result<(), &'static str> {
    let payload = envelope.get("payload").ok_or("RECEIPT_INVALID")?;
    let raw = canonicalize_value(envelope).map_err(|_| "RECEIPT_INVALID")?;
    if commitment["receipt_id"] != payload["receipt_id"]
        || commitment["receipt_digest"] != raw_digest(&raw)
        || commitment["checkpoint"]["payload"]["tenant_id"] != config.tenant_id
        || commitment["checkpoint"]["payload"]["log_id"] != config.log_id
    {
        return Err("LOG_COMMITMENT_BINDING_INVALID");
    }
    let bundle = json!({"schema_version":"1.0","receipt":envelope,"checkpoint":commitment["checkpoint"],
        "inclusion":commitment["inclusion"],"consistency":commitment["consistency"],"evidence":evidence});
    let bundle_bytes = canonicalize_value(&bundle).map_err(|_| "LOG_COMMITMENT_INVALID")?;
    let mut trust = keys.receipt_history.clone();
    trust.push(keys.checkpoint_trust.clone());
    trust.extend(keys.evidence_trust.iter().cloned());
    let verified = verify_bundle(
        &bundle_bytes,
        &trust,
        Options {
            tenant_id: &config.tenant_id,
            p256_enabled: config.evidence_p256_enabled
                || config.receipt_p256_enabled
                || config.checkpoint_p256_enabled,
            require_transparency: true,
        },
    )
    .map_err(|_| "LOG_COMMITMENT_INVALID")?;
    if verified.checks.schema != Check::Pass
        || verified.checks.signature != Check::Pass
        || verified.checks.issuer_at_issuance != Check::Pass
        || verified.checks.evidence_root != Check::Pass
        || verified.checks.transparency != Check::Pass
    {
        return Err("LOG_PROOF_INVALID");
    }
    Ok(())
}

fn run(config_path: &Path) -> Result<usize, &'static str> {
    let (config, keys) = load_configuration(config_path)?;
    let mut client = connect(&config)?;
    let records = pending_rows(&mut client, &config)?;
    let mut completed = 0;
    for record in records {
        process_one(&mut client, &config, &keys, record)?;
        completed += 1;
    }
    Ok(completed)
}

fn main() {
    let mut args = env::args_os().skip(1);
    let Some(path) = args.next() else {
        eprintln!("receipt worker requires a config path");
        std::process::exit(2);
    };
    let watch = match args.next() {
        None => false,
        Some(flag) if flag == "--watch" => true,
        _ => {
            eprintln!("receipt worker accepts only a config path and optional --watch");
            std::process::exit(2);
        }
    };
    if args.next().is_some() {
        eprintln!("receipt worker accepts only a config path and optional --watch");
        std::process::exit(2);
    }
    loop {
        match run(Path::new(&path)) {
            Ok(count) => {
                if count > 0 || !watch {
                    println!("Receipt drain completed: {count} processed");
                }
            }
            Err(code) => {
                eprintln!("Receipt drain failed: {code}");
                std::process::exit(1);
            }
        }
        if !watch {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_receipt_worker_does_not_consume_generic_or_unknown_action_versions() {
        assert!(legacy_receipt_schema_supported(
            &json!({"action_type":"local.conformance"})
        ));
        assert!(legacy_receipt_schema_supported(
            &json!({"schema_version":"1.0"})
        ));
        assert!(!legacy_receipt_schema_supported(
            &json!({"schema_version":"2.0"})
        ));
        assert!(!legacy_receipt_schema_supported(
            &json!({"schema_version":"3.0"})
        ));
        assert!(!legacy_receipt_schema_supported(
            &json!({"schema_version":2})
        ));
    }

    fn record(status: &str, admission: &str, result: Value) -> PendingReceipt {
        let digest = format!("sha256:{}", "a".repeat(64));
        let delegation_digest = format!("sha256:{}", "b".repeat(64));
        PendingReceipt {
            merge_audit: None,
            merge_context: None,
            release_audit: None,
            release_context: None,
            dispatch_consumed_at: None,
            dispatch_completed_at: None,
            dispatch_expires_at: None,
            secret_configuration: None,
            secret_audit: None,
            secret_wait: false,
            authorization_id: "auth-1".into(),
            action_id: "action-1".into(),
            receipt_id: "auth-1".into(),
            status: status.into(),
            result,
            intent: json!({"tenant_id":"tenant-a","action_id":"action-1","principal_id":"principal-a","agent_id":"agent-a","agent_instance_id":"instance-a","delegation_chain":[{"id":"grant-a","digest":delegation_digest}],"action_type":"local.conformance"}),
            receipt_envelope: None,
            action_digest: digest.clone(),
            decision_envelope: json!({"payload":{"tenant_id":"tenant-a","action_id":"action-1","action_digest":digest,"decision_id":"decision-a","delegation_state_digest":delegation_digest}}),
            decision_digest: String::new(),
            policy_bundle_digest: format!("sha256:{}", "c".repeat(64)),
            adapter_id: "adapter.local".into(),
            adapter_version: "1.0.0".into(),
            admission_status: admission.into(),
            principal_id: "principal-a".into(),
            agent_id: "agent-a".into(),
            instance_id: "instance-a".into(),
        }
    }

    mod secret_setting_fixture {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/application-secret-source-witness.rs"
        ));
    }
    fn secret_record(released: bool) -> PendingReceipt {
        let digest = format!("sha256:{}", "a".repeat(64));
        let version = format!("sv-{}", "b".repeat(32));
        let mut rec = valid_record(
            "COMPLETED",
            json!({"target":"application-secret","secret_access":{"status":"SOURCE_ACCESSED","secret_id":"secret-a","version_id":version,"object_digest":digest,"purpose":"ticket-context","recipient_principal_id":"principal-a"},"delivery_status":"NOT_ATTESTED"}),
        );
        rec.adapter_id = "native-application-secret-read".into();
        rec.adapter_version = "1.0".into();
        rec.intent["action_type"] = json!("secret.read");
        rec.intent["normalizer_id"] = json!("native-application-secret-read");
        rec.intent["normalizer_version"] = json!("1.0");
        rec.intent["resource"] = json!({"secret_id":"secret-a"});
        rec.intent["parameters"] = json!({"version_id":version,"object_digest":digest,"purpose":"ticket-context","recipient_principal_id":"principal-a","data_class":"APPLICATION_DATA","delivery_mode":"ORIGINAL_WORKLOAD_ONCE"});
        let stamp = |seconds: i64| {
            (Utc::now() + chrono::Duration::seconds(seconds))
                .to_rfc3339_opts(SecondsFormat::Millis, true)
        };
        let release = if released {
            json!({"tenant_id":"tenant-a","authorization_id":"auth-1","principal_id":"principal-a","agent_id":"agent-a","instance_id":"instance-a","credential_id":"credential-a","claimed_at":stamp(-1)})
        } else {
            Value::Null
        };
        rec.secret_audit = Some(
            json!({"claim":{"tenant_id":"tenant-a","authorization_id":"auth-1","secret_id":"secret-a","version_id":version,"object_digest":digest,"purpose":"ticket-context","recipient_principal_id":"principal-a","claimed_at":stamp(-3)},"access":{"tenant_id":"tenant-a","authorization_id":"auth-1","accessed_at":stamp(-2)},"release":release,"admission_expires_at":stamp(20)}),
        );
        let source:veraxiv_adapter_sdk::application_secret::Profile=serde_json::from_value(json!({"namespace":"workspace-data","environment":"sandbox","version_ref":{"secret_id":"secret-a","version_id":version,"object_digest":digest},"allowed_purposes":["ticket-context"],"allowed_principals":["principal-a"]})).unwrap();
        let setting = secret_setting_fixture::signed(&source, "source-a");
        rec.intent["parameters"]["source_configuration_reference"] =
            json!(source.configuration_target().unwrap());
        let audit = rec.secret_audit.as_mut().unwrap();
        audit["claim"]["configuration_profile_id"] = json!(setting.profile.profile_id);
        audit["claim"]["configuration_revision"] = json!(1);
        audit["claim"]["configuration_profile_digest"] = json!(setting.profile.digest().unwrap());
        audit["claim"]["configuration_target_reference"] =
            json!(source.configuration_target().unwrap());
        audit["claim"]["configuration_witness_digest"] =
            json!(raw_digest(&canonicalize_value(&setting.witness).unwrap()));
        audit["configuration_witness"] = setting.witness;
        rec.secret_configuration = Some(
            veraxiv_execution::application_secret_observation::verify_configuration(
                &rec.intent,
                &rec.authorization_id,
                audit,
                std::slice::from_ref(&setting.key),
                false,
            )
            .unwrap(),
        );
        rec.action_digest =
            object_digest("action-intent", &canonicalize_value(&rec.intent).unwrap()).unwrap();
        rec.decision_envelope["payload"]["action_digest"] = json!(rec.action_digest);
        rec.decision_digest = raw_digest(&canonicalize_value(&rec.decision_envelope).unwrap());
        rec
    }
    #[test]
    fn completed_secret_receipt_cannot_be_built_without_independently_verified_configuration() {
        let mut rec = secret_record(true);
        rec.secret_configuration = None;
        assert_eq!(
            build_payload(&rec, &config(), Utc::now()).unwrap_err(),
            "SECRET_CONFIGURATION_EVIDENCE_REQUIRED"
        );
    }
    #[test]
    fn secret_receipt_independently_attests_source_access_and_release_claim_only() {
        let rec = secret_record(true);
        let payload = build_payload(&rec, &config(), Utc::now()).unwrap();
        assert_eq!(payload["reconciliation_status"], "VERIFIED");
        for code in [
            "SECRET_SOURCE_ACCESSED",
            "SECRET_RELEASE_CLAIMED",
            "SECRET_DELIVERY_NOT_ATTESTED",
        ] {
            assert!(
                payload["reason_codes"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(code))
            );
        }
        assert_eq!(
            payload["post_state"]["digest"],
            checked_secret_observation(&rec).unwrap().audit_digest
        );
        assert!(payload.get("value").is_none());
    }
    #[test]
    fn secret_receipt_waits_for_release_window_then_can_attest_access_without_delivery() {
        let mut rec = secret_record(false);
        rec.secret_wait = true;
        assert_eq!(
            build_payload(&rec, &config(), Utc::now()).unwrap_err(),
            "SECRET_RELEASE_WINDOW_OPEN"
        );
        rec.secret_wait = false;
        let payload = build_payload(&rec, &config(), Utc::now()).unwrap();
        assert_eq!(payload["reconciliation_status"], "VERIFIED");
        assert!(
            !payload["reason_codes"]
                .as_array()
                .unwrap()
                .contains(&json!("SECRET_RELEASE_CLAIMED"))
        );
        assert!(
            payload["reason_codes"]
                .as_array()
                .unwrap()
                .contains(&json!("SECRET_DELIVERY_NOT_ATTESTED"))
        );
    }
    #[test]
    fn secret_receipt_does_not_trust_status_selected_success_without_audit() {
        let mut rec = secret_record(true);
        rec.secret_audit = None;
        rec.result["reconciled"] = json!(true);
        rec.result["reconciliation_status"] = json!("VERIFIED");
        assert_eq!(reconciliation_status(&rec), "INDETERMINATE");
        assert!(post_state(&rec).is_none());
    }
    #[test]
    fn secret_receipt_rejects_substituted_audit_metadata_and_extra_result_fields() {
        for field in [
            "object_digest",
            "version_id",
            "purpose",
            "recipient_principal_id",
        ] {
            let mut rec = secret_record(true);
            rec.secret_audit.as_mut().unwrap()["claim"][field] = json!("other");
            assert_eq!(reconciliation_status(&rec), "INDETERMINATE");
        }
        let mut rec = secret_record(true);
        rec.result["value"] = json!("SYNTHETIC_MUST_NOT_BECOME_EVIDENCE");
        assert_eq!(reconciliation_status(&rec), "INDETERMINATE");
        assert_eq!(
            build_payload(&rec, &config(), Utc::now()).unwrap_err(),
            "SECRET_RESULT_INVALID"
        );
    }
    #[test]
    fn secret_unknown_or_failed_admission_never_inherits_verified_source_result() {
        for status in ["FAILED", "OUTCOME_UNKNOWN"] {
            let mut rec = secret_record(true);
            rec.admission_status = status.into();
            assert_eq!(reconciliation_status(&rec), "INDETERMINATE");
            assert!(post_state(&rec).is_none());
            let payload = build_payload(&rec, &config(), Utc::now()).unwrap();
            assert_eq!(payload["actual_capability"], "L3");
            assert!(
                !payload["reason_codes"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("SECRET_SOURCE_ACCESSED"))
            );
        }
    }

    pub(super) fn config() -> Configuration {
        let from = |text| {
            DateTime::parse_from_rfc3339(text)
                .unwrap()
                .with_timezone(&Utc)
        };
        Configuration {
            application_secret_configuration_trust_path: None,
            github_release: None,
            github_managed_merge: None,
            runtime_dsn: "unused".into(),
            tenant_id: "tenant-a".into(),
            issuer: "receipt-issuer".into(),
            key_id: "receipt-key".into(),
            seed_file: Some("unused".into()),
            managed_signer_profile_path: None,
            receipt_key_history_file: None,
            receipt_p256_enabled: false,
            not_before: from("2026-01-01T00:00:00Z"),
            not_after: from("2030-01-01T00:00:00Z"),
            log_socket_path: "unused".into(),
            log_peer_uid: None,
            log_socket_gid: None,
            log_id: "log-a".into(),
            checkpoint_issuer: "log-issuer".into(),
            checkpoint_key_id: "log-key".into(),
            checkpoint_public_key_hex: "00".into(),
            checkpoint_p256_enabled: false,
            checkpoint_not_before: from("2026-01-01T00:00:00Z"),
            checkpoint_not_after: from("2030-01-01T00:00:00Z"),
            max_batch: 32,
            evidence_keys: vec![],
            evidence_p256_enabled: false,
            approval_keys: Vec::new(),
        }
    }

    pub(super) fn valid_record(admission: &str, result: Value) -> PendingReceipt {
        let mut record = record("NOT_ISSUED", admission, result);
        record.action_digest = object_digest(
            "action-intent",
            &canonicalize_value(&record.intent).unwrap(),
        )
        .unwrap();
        let decision = json!({
            "payload":{
                "tenant_id":"tenant-a","action_id":"action-1",
                "action_digest":record.action_digest,"decision_id":"decision-a",
                "delegation_state_digest":format!("sha256:{}","b".repeat(64)),
                "evidence_root":raw_digest(b"")
            },
            "signature":"fixture-not-verified-by-builder"
        });
        record.decision_digest = raw_digest(&canonicalize_value(&decision).unwrap());
        record.decision_envelope = decision;
        record
    }

    fn postgres_unknown_drift_record() -> PendingReceipt {
        let mut rec = valid_record(
            "OUTCOME_UNKNOWN",
            json!({
                "target":"postgres","action_id":"action-1","execution_status":"OutcomeUnknown",
                "reconciliation_status":"DriftDetected","reason_code":"DRIFT_DETECTED",
                "desired_state_digest":"sha256:8378282e33e9c785a309c86916a7c16d9de653498b3ace065340bc66989a00e7",
                "observed_state_digest":format!("sha256:{}","d".repeat(64))
            }),
        );
        rec.adapter_id = "postgres-destructive".into();
        rec.adapter_version = "1.0".into();
        rec.intent["action_type"] = json!("database.write");
        rec.intent["normalizer_id"] = json!("postgres-destructive-sql");
        rec.intent["normalizer_version"] = json!("1.0");
        rec.intent["resource"] = json!({"provider":"postgres","type":"database_table","schema":"app","table":"sessions","id":"app.sessions","database":"disposable","environment":"sandbox"});
        rec.intent["parameters"] = json!({"operation":"delete_rows"});
        let now = Utc::now();
        rec.dispatch_consumed_at = Some(now - chrono::Duration::seconds(5));
        rec.dispatch_completed_at = Some(now - chrono::Duration::seconds(1));
        rec.dispatch_expires_at = Some(now + chrono::Duration::seconds(30));
        rec.action_digest =
            object_digest("action-intent", &canonicalize_value(&rec.intent).unwrap()).unwrap();
        rec.decision_envelope["payload"]["action_digest"] = json!(rec.action_digest);
        rec.decision_digest = raw_digest(&canonicalize_value(&rec.decision_envelope).unwrap());
        rec
    }

    #[test]
    fn postgres_unknown_preserves_actual_drift_without_success_assurance() {
        let rec = postgres_unknown_drift_record();
        assert_eq!(reconciliation_status(&rec), "DRIFT_DETECTED");
        let payload = build_payload(&rec, &config(), Utc::now()).unwrap();
        assert_eq!(payload["execution_status"], "OUTCOME_UNKNOWN");
        assert_eq!(payload["actual_capability"], "L3");
        assert_eq!(payload["assurance"], "MANAGED_EXECUTION");
        assert_eq!(
            payload["post_state"]["digest"],
            rec.result["observed_state_digest"]
        );
        assert!(
            payload["reason_codes"]
                .as_array()
                .unwrap()
                .contains(&json!("DRIFT_DETECTED"))
        );
    }

    #[test]
    fn postgres_unknown_requires_original_action_and_adapter_binding() {
        for field in [
            "adapter",
            "version",
            "normalizer",
            "normalizer-version",
            "provider",
            "resource-type",
            "action",
            "principal",
        ] {
            let mut rec = postgres_unknown_drift_record();
            match field {
                "adapter" => rec.adapter_id = "other".into(),
                "version" => rec.adapter_version = "2.0".into(),
                "normalizer" => rec.intent["normalizer_id"] = json!("local-conformance"),
                "normalizer-version" => rec.intent["normalizer_version"] = json!("2.0"),
                "provider" => rec.intent["resource"]["provider"] = json!("other"),
                "resource-type" => rec.intent["resource"]["type"] = json!("other"),
                "action" => rec.intent["action_id"] = json!("other"),
                _ => rec.intent["principal_id"] = json!("other"),
            }
            assert_eq!(reconciliation_status(&rec), "INDETERMINATE", "{field}");
            assert!(post_state(&rec).is_none(), "{field}");
        }
    }

    #[test]
    fn postgres_unknown_rejects_missing_changed_or_equal_observations() {
        for field in [
            "missing",
            "wrong-desired",
            "equal",
            "malformed",
            "action",
            "extra",
            "reason",
        ] {
            let mut rec = postgres_unknown_drift_record();
            match field {
                "missing" => {
                    rec.result
                        .as_object_mut()
                        .unwrap()
                        .remove("observed_state_digest");
                }
                "wrong-desired" => {
                    rec.result["desired_state_digest"] = json!(format!("sha256:{}", "e".repeat(64)))
                }
                "equal" => {
                    rec.result["observed_state_digest"] = rec.result["desired_state_digest"].clone()
                }
                "malformed" => rec.result["observed_state_digest"] = json!("SHA256:bad"),
                "action" => rec.result["action_id"] = json!("other"),
                "extra" => rec.result["caller_claim"] = json!(true),
                _ => rec.result["reason_code"] = json!("NONE"),
            }
            assert_eq!(reconciliation_status(&rec), "INDETERMINATE", "{field}");
            assert!(post_state(&rec).is_none(), "{field}");
        }
    }

    #[test]
    fn postgres_unknown_never_promotes_selected_success_or_other_terminal_status() {
        for field in [
            "verified",
            "execution",
            "target",
            "failed",
            "consumed",
            "not-started",
        ] {
            let mut rec = postgres_unknown_drift_record();
            match field {
                "verified" => rec.result["reconciliation_status"] = json!("VERIFIED"),
                "execution" => rec.result["execution_status"] = json!("FAILED"),
                "target" => rec.result["target"] = json!("cloud-run"),
                "failed" => rec.admission_status = "FAILED".into(),
                "consumed" => rec.admission_status = "CONSUMED".into(),
                _ => rec.admission_status = "NOT_STARTED".into(),
            }
            assert_eq!(reconciliation_status(&rec), "INDETERMINATE", "{field}");
            assert!(post_state(&rec).is_none(), "{field}");
        }
    }

    #[test]
    fn postgres_unknown_requires_original_consumed_attempt_and_ordered_times() {
        for field in [
            "consumed",
            "completed",
            "expires",
            "order",
            "expired-admission",
        ] {
            let mut rec = postgres_unknown_drift_record();
            match field {
                "consumed" => rec.dispatch_consumed_at = None,
                "completed" => rec.dispatch_completed_at = None,
                "expires" => rec.dispatch_expires_at = None,
                "order" => {
                    rec.dispatch_completed_at = rec
                        .dispatch_consumed_at
                        .map(|t| t - chrono::Duration::seconds(1))
                }
                _ => rec.dispatch_expires_at = rec.dispatch_consumed_at,
            }
            assert_eq!(reconciliation_status(&rec), "INDETERMINATE", "{field}");
            assert!(post_state(&rec).is_none(), "{field}");
        }
    }

    #[test]
    fn postgres_unknown_late_observation_remains_drift_and_never_permission() {
        let mut rec = postgres_unknown_drift_record();
        rec.dispatch_expires_at = rec
            .dispatch_consumed_at
            .map(|t| t + chrono::Duration::seconds(1));
        assert_eq!(reconciliation_status(&rec), "DRIFT_DETECTED");
        let value = build_payload(&rec, &config(), Utc::now()).unwrap();
        assert_eq!(value["execution_status"], "OUTCOME_UNKNOWN");
        assert_eq!(value["actual_capability"], "L3");
        assert!(value.get("post_state").is_some());
    }

    #[test]
    fn postgres_unknown_requires_the_exact_known_operation_postcondition() {
        let mut rec = postgres_unknown_drift_record();
        rec.intent["parameters"]["operation"] = json!("drop_table");
        assert_eq!(reconciliation_status(&rec), "INDETERMINATE");
        rec.result["desired_state_digest"] =
            json!(raw_digest(b"veraxiv:postgres:table-absent:v1\0"));
        assert_eq!(reconciliation_status(&rec), "DRIFT_DETECTED");
        rec.intent["parameters"]["operation"] = json!("caller-selected-operation");
        assert_eq!(reconciliation_status(&rec), "INDETERMINATE");
        assert!(post_state(&rec).is_none());
    }

    fn azure_observation_record() -> PendingReceipt {
        let f: Value = serde_json::from_str(include_str!(
            "../../fixtures/azure-publication-observation.json"
        ))
        .unwrap();
        let projected =
            veraxiv_execution::azure_publication::reconcile(&f["action"], &f["result"], Utc::now())
                .unwrap();
        let mut rec = valid_record("COMPLETED", projected);
        rec.intent = f["action"].clone();
        let at = |text: &str| {
            DateTime::parse_from_rfc3339(text)
                .unwrap()
                .with_timezone(&Utc)
        };
        rec.dispatch_consumed_at = Some(at("2026-10-15T12:00:00.500Z"));
        rec.dispatch_completed_at = Some(at("2026-10-15T12:00:02Z"));
        rec.dispatch_expires_at = Some(at("2026-10-15T12:00:10Z"));
        rec.adapter_id = "azure-blob-publish".into();
        rec.adapter_version = "1.0".into();
        rec.action_digest =
            object_digest("action-intent", &canonicalize_value(&rec.intent).unwrap()).unwrap();
        rec.decision_envelope["payload"]["action_digest"] = json!(rec.action_digest);
        rec.decision_digest = raw_digest(&canonicalize_value(&rec.decision_envelope).unwrap());
        rec
    }
    #[test]
    fn azure_observation_receipt_uses_revalidated_native_blob_state() {
        let rec = azure_observation_record();
        assert_eq!(reconciliation_status(&rec), "VERIFIED");
        assert_eq!(
            post_state(&rec),
            Some((
                rec.result["resource_id"].as_str().unwrap().into(),
                rec.result["observed_state_digest"].as_str().unwrap().into()
            ))
        );
        let payload = build_payload(&rec, &config(), Utc::now()).unwrap();
        assert_eq!(payload["actual_capability"], "L4");
        assert_eq!(payload["reconciliation_status"], "VERIFIED");
    }
    #[test]
    fn azure_observation_receipt_refuses_generic_verified_flags_without_readback() {
        let mut rec = azure_observation_record();
        rec.result = json!({"reconciled":true,"reconciliation_status":"VERIFIED","observed_state_digest":format!("sha256:{}","a".repeat(64))});
        assert_eq!(reconciliation_status(&rec), "INDETERMINATE");
        assert!(post_state(&rec).is_none());
        assert_eq!(
            build_payload(&rec, &config(), Utc::now()).unwrap()["actual_capability"],
            "L3"
        );
    }
    #[test]
    fn azure_observation_receipt_refuses_altered_projection_or_raw_provider_target() {
        for field in [
            "observed_state_digest",
            "resource_id",
            "reconciliation_status",
        ] {
            let mut rec = azure_observation_record();
            rec.result[field] = json!("changed");
            assert_eq!(reconciliation_status(&rec), "INDETERMINATE");
            assert!(post_state(&rec).is_none());
        }
        let mut rec = azure_observation_record();
        rec.result["provider_result"]["target"]["Container"] = json!("other-artifacts");
        assert!(checked_azure_observation(&rec).is_none());
    }
    #[test]
    fn azure_observation_receipt_never_upgrades_unknown_failed_or_missing_dispatch() {
        for status in ["FAILED", "OUTCOME_UNKNOWN"] {
            let mut rec = azure_observation_record();
            rec.admission_status = status.into();
            assert_eq!(reconciliation_status(&rec), "INDETERMINATE");
            assert!(post_state(&rec).is_none());
        }
        let mut rec = azure_observation_record();
        rec.dispatch_consumed_at = None;
        assert!(checked_azure_observation(&rec).is_none());
    }
    #[test]
    fn azure_observation_receipt_requires_observation_within_consumed_dispatch_window() {
        let at = |text: &str| {
            DateTime::parse_from_rfc3339(text)
                .unwrap()
                .with_timezone(&Utc)
        };
        let mut rec = azure_observation_record();
        rec.dispatch_consumed_at = Some(at("2026-10-15T12:00:01.500Z"));
        assert!(checked_azure_observation(&rec).is_none());
        let mut rec = azure_observation_record();
        rec.dispatch_completed_at = Some(at("2026-10-15T12:00:00.750Z"));
        assert!(checked_azure_observation(&rec).is_none());
        let mut rec = azure_observation_record();
        rec.dispatch_expires_at = Some(at("2026-10-15T12:00:00.750Z"));
        assert!(checked_azure_observation(&rec).is_none());
    }

    #[test]
    fn terminal_success_is_reported_executed_and_reconciled_only_with_observation() {
        let rec = record(
            "NOT_ISSUED",
            "COMPLETED",
            json!({"reconciled":true,"observed_digest":format!("sha256:{}","d".repeat(64))}),
        );
        assert_eq!(reconciliation_status(&rec), "VERIFIED");
        assert_eq!(
            post_state(&rec).unwrap().1,
            format!("sha256:{}", "d".repeat(64))
        );
    }

    #[test]
    fn failed_and_unknown_execution_never_claim_verified_reconciliation() {
        for status in ["FAILED", "OUTCOME_UNKNOWN"] {
            let rec = record("NOT_ISSUED", status, json!({"reconciled":true}));
            assert_eq!(reconciliation_status(&rec), "INDETERMINATE");
        }
    }

    #[test]
    fn deletion_verification_cannot_be_selected_by_a_stored_status_or_digest() {
        let mut rec = record(
            "NOT_ISSUED",
            "COMPLETED",
            json!({"target":"cloud-run-delete","reconciliation_status":"VERIFIED","reconciled":true,"observed_state_digest":format!("sha256:{}","a".repeat(64))}),
        );
        rec.intent["action_type"] = json!("cloud.resource.delete");
        assert_eq!(reconciliation_status(&rec), "INDETERMINATE");
        assert!(post_state(&rec).is_none());
    }

    #[test]
    fn creation_verification_cannot_be_selected_by_a_stored_status_or_digest() {
        let mut rec = record(
            "NOT_ISSUED",
            "COMPLETED",
            json!({"target":"cloud-run-create","reconciliation_status":"VERIFIED","reconciled":true,"observed_state_digest":format!("sha256:{}","a".repeat(64))}),
        );
        rec.intent["action_type"] = json!("deploy.create");
        assert_eq!(reconciliation_status(&rec), "INDETERMINATE");
        assert!(post_state(&rec).is_none());
    }

    #[test]
    fn cloud_run_readback_requires_revision_and_digest() {
        let good = record(
            "NOT_ISSUED",
            "COMPLETED",
            json!({"target":"cloud-run","provider_result":{"revision":"api-1","image_digest":format!("sha256:{}","d".repeat(64))}}),
        );
        let bad = record(
            "NOT_ISSUED",
            "COMPLETED",
            json!({"target":"cloud-run","provider_result":{"revision":"api-1"}}),
        );
        assert_eq!(reconciliation_status(&good), "VERIFIED");
        assert_eq!(reconciliation_status(&bad), "NOT_STARTED");
    }

    #[test]
    fn unsupported_observation_digests_are_not_promoted_to_post_state() {
        let rec = record(
            "NOT_ISSUED",
            "COMPLETED",
            json!({"observed_digest":"SHA256:bad"}),
        );
        assert!(post_state(&rec).is_none());
    }

    #[test]
    fn terminal_status_mapping_fails_closed_for_in_progress_rows() {
        let rec = record("NOT_ISSUED", "CONSUMED", json!({}));
        assert_eq!(
            execution_status(&rec.admission_status),
            Err("EXECUTION_NOT_TERMINAL")
        );
        assert_eq!(execution_status("COMPLETED"), Ok("EXECUTED"));
    }

    #[test]
    fn receipt_builder_emits_a_schema_valid_record_bound_to_persisted_action_and_decision() {
        let rec = valid_record(
            "COMPLETED",
            json!({"reconciled":true,"observed_digest":format!("sha256:{}","d".repeat(64))}),
        );
        let payload = build_payload(
            &rec,
            &config(),
            DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap(),
        )
        .unwrap();
        veraxiv_contracts::validate("execution-receipt", &payload).unwrap();
        assert_eq!(payload["action_digest"], rec.action_digest);
        assert_eq!(payload["decision_digest"], rec.decision_digest);
        assert_eq!(payload["execution_status"], "EXECUTED");
        assert_eq!(payload["reconciliation_status"], "VERIFIED");
        assert_eq!(payload["actual_capability"], "L4");
    }

    #[test]
    fn receipt_builder_rejects_tenant_action_and_decision_substitution() {
        let cfg = config();
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let mut wrong_tenant = valid_record("COMPLETED", json!({}));
        wrong_tenant.intent["tenant_id"] = json!("tenant-b");
        assert_eq!(
            build_payload(&wrong_tenant, &cfg, now),
            Err("ACTION_IDENTITY_MISMATCH")
        );
        let mut wrong_action = valid_record("COMPLETED", json!({}));
        wrong_action.intent["action_id"] = json!("action-b");
        assert_eq!(
            build_payload(&wrong_action, &cfg, now),
            Err("ACTION_IDENTITY_MISMATCH")
        );
        let mut wrong_decision = valid_record("COMPLETED", json!({}));
        wrong_decision.decision_envelope["payload"]["action_id"] = json!("action-b");
        assert_eq!(
            build_payload(&wrong_decision, &cfg, now),
            Err("DECISION_BINDING_INVALID")
        );
    }

    #[test]
    fn receipt_builder_keeps_unknown_outcomes_and_lower_assurance_explicit() {
        let rec = valid_record(
            "OUTCOME_UNKNOWN",
            json!({"reason_code":"runner_restart_after_consumption"}),
        );
        let payload = build_payload(
            &rec,
            &config(),
            DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap(),
        )
        .unwrap();
        assert_eq!(payload["execution_status"], "OUTCOME_UNKNOWN");
        assert_eq!(payload["reconciliation_status"], "INDETERMINATE");
        assert_eq!(payload["actual_capability"], "L3");
        assert_eq!(payload["assurance"], "MANAGED_EXECUTION");
    }
    struct TestP256Backend(p256::ecdsa::SigningKey);
    impl veraxiv_crypto::signing::P256SigningBackend for TestP256Backend {
        fn sign_digest(&self, digest: [u8; 32]) -> veraxiv_crypto::Result<Vec<u8>> {
            use p256::ecdsa::signature::hazmat::PrehashSigner;
            let signature: p256::ecdsa::Signature = self
                .0
                .sign_prehash(&digest)
                .map_err(|_| veraxiv_crypto::Error::Signature)?;
            Ok(signature.to_der().as_bytes().to_vec())
        }
    }
    fn p256_receipt(status: &str) -> (Vec<u8>, TrustedKey) {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).unwrap();
        let secret = p256::ecdsa::SigningKey::from_bytes((&seed).into()).unwrap();
        seed.fill(0);
        let cfg = config();
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let key = TrustedKey {
            tenant_id: cfg.tenant_id.clone(),
            issuer: cfg.issuer.clone(),
            kind: "execution-receipt".into(),
            key_id: cfg.key_id.clone(),
            algorithm: Algorithm::P256,
            public_key: secret
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
            not_before: cfg.not_before,
            not_after: cfg.not_after,
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        let record = valid_record(status, json!({}));
        let mut payload = build_payload(&record, &cfg, now).unwrap();
        payload["algorithm"] = json!(key.algorithm);
        let signer = veraxiv_crypto::signing::CheckedP256Signer::new(
            TestP256Backend(secret),
            key.clone(),
            true,
        )
        .unwrap();
        (
            signer
                .sign(&canonicalize_value(&payload).unwrap(), now)
                .unwrap(),
            key,
        )
    }
    #[test]
    fn receipt_p256_backend_returns_only_independently_verifiable_catalog_receipt() {
        let (envelope, key) = p256_receipt("COMPLETED");
        assert!(
            verify_envelope(
                &envelope,
                "execution-receipt",
                "tenant-a",
                std::slice::from_ref(&key),
                true
            )
            .is_ok()
        );
        assert!(
            verify_envelope(
                &envelope,
                "execution-receipt",
                "tenant-a",
                std::slice::from_ref(&key),
                false
            )
            .is_err()
        );
        assert!(
            verify_envelope(
                &envelope,
                "execution-receipt",
                "other-tenant",
                std::slice::from_ref(&key),
                true
            )
            .is_err()
        );
    }
    #[test]
    fn receipt_retired_history_preserves_signed_pending_receipt_after_rotation() {
        let (envelope, mut old) = p256_receipt("COMPLETED");
        let (_, current) = p256_receipt("COMPLETED");
        let mut current = current;
        current.key_id = "rotated-current".into();
        let issued = DateTime::parse_from_rfc3339(
            veraxiv_crypto::parse(&envelope).unwrap()["payload"]["issued_at"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
        .with_timezone(&Utc);
        old.retired_at = Some(issued + chrono::Duration::seconds(1));
        assert!(
            verify_envelope(
                &envelope,
                "execution-receipt",
                "tenant-a",
                &[old, current.clone()],
                true
            )
            .is_ok()
        );
        assert!(
            verify_envelope(&envelope, "execution-receipt", "tenant-a", &[current], true).is_err()
        );
    }
    #[test]
    fn receipt_history_invalidation_or_tampered_observed_state_refuses() {
        let (envelope, mut key) = p256_receipt("COMPLETED");
        let mut changed = veraxiv_crypto::parse(&envelope).unwrap();
        changed["payload"]["reconciliation_status"] = json!("VERIFIED");
        changed["payload"]["actual_capability"] = json!("L4");
        assert!(
            verify_envelope(
                &canonicalize_value(&changed).unwrap(),
                "execution-receipt",
                "tenant-a",
                std::slice::from_ref(&key),
                true
            )
            .is_err()
        );
        key.entire_history_invalid = true;
        assert!(verify_envelope(&envelope, "execution-receipt", "tenant-a", &[key], true).is_err());
    }
    #[test]
    fn receipt_remote_signature_does_not_promote_unknown_execution_to_verified() {
        let (envelope, key) = p256_receipt("OUTCOME_UNKNOWN");
        let payload = veraxiv_crypto::parse(&envelope).unwrap()["payload"].clone();
        assert_eq!(payload["execution_status"], "OUTCOME_UNKNOWN");
        assert_eq!(payload["reconciliation_status"], "INDETERMINATE");
        assert_eq!(payload["actual_capability"], "L3");
        assert!(verify_envelope(&envelope, "execution-receipt", "tenant-a", &[key], true).is_ok());
    }
    #[test]
    fn receipt_custody_requires_exclusive_selection_and_explicit_history_algorithm() {
        let mut cfg = config();
        cfg.managed_signer_profile_path = Some("/not-read/profile.json".into());
        assert_eq!(
            load_receipt_signing(&cfg).err(),
            Some("RECEIPT_CUSTODY_CONFIGURATION_INVALID")
        );
        cfg.seed_file = None;
        assert_eq!(
            load_receipt_signing(&cfg).err(),
            Some("RECEIPT_CUSTODY_CONFIGURATION_INVALID")
        );
        cfg.receipt_p256_enabled = true;
        assert_eq!(
            load_receipt_signing(&cfg).err(),
            Some("RECEIPT_CUSTODY_CONFIGURATION_INVALID")
        );
        cfg.managed_signer_profile_path = None;
        assert_eq!(
            load_receipt_signing(&cfg).err(),
            Some("RECEIPT_CUSTODY_CONFIGURATION_INVALID")
        );
    }
    #[test]
    fn receipt_private_seed_read_rejects_shared_alias_and_hardlink() {
        use std::os::unix::fs::PermissionsExt;
        let root = fs::canonicalize(env::temp_dir())
            .unwrap()
            .join(format!("veraxiv-receipt-custody-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        let path = root.join("seed");
        fs::write(&path, [7u8; 32]).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(secure_read(&path, 32).unwrap(), vec![7; 32]);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(secure_read(&path, 32).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let alias = root.join("alias");
        std::os::unix::fs::symlink(&path, &alias).unwrap();
        assert!(secure_read(&alias, 32).is_err());
        fs::remove_file(&alias).unwrap();
        fs::hard_link(&path, &alias).unwrap();
        assert!(secure_read(&path, 32).is_err());
    }

    // Receipt projection fixtures use real evidence signatures. Original human
    // approval/native dispatch remains the separate full workflow qualification.
    fn release_record() -> (PendingReceipt, ReleaseReceiptProfile, Vec<Value>) {
        let at = |s: &str| DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc);
        let mut rec = valid_record("COMPLETED", json!({}));
        let mut action: Value = serde_json::from_str(include_str!(
            "../../../../tests/product/fixtures/github-new-release-intent.json"
        ))
        .unwrap();
        action["action_id"] = json!(rec.action_id);
        action["principal_id"] = json!(rec.principal_id);
        action["agent_id"] = json!(rec.agent_id);
        action["agent_instance_id"] = json!(rec.instance_id);
        rec.intent = action;
        rec.action_digest =
            object_digest("action-intent", &canonicalize_value(&rec.intent).unwrap()).unwrap();
        rec.decision_envelope["payload"]["action_digest"] = json!(rec.action_digest);
        rec.decision_envelope["payload"]["expires_at"] = json!("2026-10-15T12:00:20.000Z");
        rec.adapter_id = "github-new-release-tag".into();
        rec.adapter_version = "1.0".into();
        rec.decision_envelope["payload"]["risk_tier"] = json!("R4");
        rec.decision_envelope["payload"]["outcome"] = json!("ALLOW");
        rec.dispatch_consumed_at = Some(at("2026-10-15T12:00:00.500Z"));
        rec.dispatch_completed_at = Some(at("2026-10-15T12:00:05.000Z"));
        rec.dispatch_expires_at = Some(at("2026-10-15T12:00:20.000Z"));
        let observation = json!({"source":"github.git-ref.v2","operation":"CREATE_NEW_RELEASE_TAG","repository":"veraxiv/platform","repository_id":"12345","repository_node_id":"R_fixture12345","ref":"refs/tags/v1.2.3","commit_sha":rec.intent["parameters"]["expected_merge_commit"],"observed_at":"2026-10-15T12:00:04.000Z"});
        rec.result = veraxiv_execution::github_release_reconciliation::reconcile(
            &rec.intent,
            &observation,
            veraxiv_execution::github_release_reconciliation::RecordedAttempt::ResponseConfirmed {
                confirmed_at: at("2026-10-15T12:00:03.000Z"),
            },
            rec.dispatch_completed_at.unwrap(),
        )
        .unwrap()
        .value()
        .clone();
        rec.result["attempt"] = json!({"sent_at":"2026-10-15T12:00:02.000Z","confirmed_at":"2026-10-15T12:00:03.000Z","writer_uid":21036,"observer_uid":21038});
        let proposal = format!("sha256:{}", "f".repeat(64));
        let evidence_id = veraxiv_execution::github_release_evidence::evidence_id(
            "tenant-a",
            &rec.action_id,
            &proposal,
        )
        .unwrap();
        let payload = json!({"schema_version":"1.0","kind":"evidence-record","tenant_id":"tenant-a","issuer":"release-issuer","key_id":"release-key","algorithm":"Ed25519","issued_at":"2026-10-15T12:00:00.100Z","evidence_id":evidence_id,"type":"release.readiness","source_id":"release-source","collector_identity":"release-collector","trust_class":"first_party_observed","observed_at":"2026-10-15T12:00:00.000Z","collected_at":"2026-10-15T12:00:00.100Z","expires_at":"2026-10-15T12:00:30.000Z","content_digest":format!("sha256:{}","d".repeat(64)),"object_ref":"encrypted-owned-fixture","related_actions":[rec.action_id],"related_tasks":["VRX-814"],"related_artifacts":rec.intent["artifact_refs"]});
        let secret = SigningKey::from_bytes(&[121; 32]);
        let key = TrustedKey {
            tenant_id: "tenant-a".into(),
            issuer: "release-issuer".into(),
            kind: "evidence-record".into(),
            key_id: "release-key".into(),
            algorithm: Algorithm::Ed25519,
            public_key: secret.verifying_key().to_bytes().to_vec(),
            not_before: at("2026-10-14T00:00:00Z"),
            not_after: at("2026-10-17T00:00:00Z"),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        let signer = LocalSigner::new(LocalSecret::Ed25519(secret), key.clone(), false).unwrap();
        let bytes = signer
            .sign(
                &canonicalize_value(&payload).unwrap(),
                at("2026-10-15T12:00:00.100Z"),
            )
            .unwrap();
        verify_envelope(&bytes, "evidence-record", "tenant-a", &[key], false).unwrap();
        let envelope = veraxiv_crypto::parse(&bytes).unwrap();
        rec.release_audit = Some(
            json!({"tenant_id":"tenant-a","authorization_id":rec.authorization_id,"evidence_id":evidence_id,"proposal_digest":proposal,"content_digest":payload["content_digest"],"record_digest":object_digest("evidence-record",&canonicalize_value(&payload).unwrap()).unwrap(),"read_at":"2026-10-15T12:00:01.000Z"}),
        );
        let profile = ReleaseReceiptProfile {
            source: veraxiv_execution::github_release_evidence::Source {
                issuer: "release-issuer".into(),
                key_id: "release-key".into(),
                source_id: "release-source".into(),
                collector_identity: "release-collector".into(),
                maximum_ttl_seconds: 60,
            },
            writer_uid: 21036,
            observer_uid: 21038,
        };
        let records = vec![envelope];
        rec.decision_envelope["payload"]["evidence_root"] =
            json!(veraxiv_crypto::evidence_envelope_root(&records).unwrap());
        rec.decision_digest = raw_digest(&canonicalize_value(&rec.decision_envelope).unwrap());
        rec.release_context =
            Some(verify_release_evidence_metadata(&rec, &profile, &records).unwrap());
        (rec, profile, records)
    }
    #[test]
    fn release_receipt_requires_source_audit_signed_metadata_and_recomputed_observation() {
        let (rec, _, _) = release_record();
        assert_eq!(reconciliation_status(&rec), "VERIFIED");
        assert!(post_state(&rec).is_some());
        let payload = build_payload(&rec, &config(), Utc::now()).unwrap();
        assert_eq!(payload["actual_capability"], "L4");
    }
    #[test]
    fn release_receipt_never_promotes_unknown_or_failed_attempt_from_matching_state() {
        for status in ["OUTCOME_UNKNOWN", "FAILED"] {
            let (mut rec, _, _) = release_record();
            rec.admission_status = status.into();
            assert_eq!(reconciliation_status(&rec), "INDETERMINATE");
            assert!(post_state(&rec).is_none());
            let payload = build_payload(&rec, &config(), Utc::now()).unwrap();
            assert_eq!(payload["actual_capability"], "L3");
        }
    }
    #[test]
    fn release_receipt_verification_flag_alone_or_changed_target_cannot_qualify() {
        let (mut rec, _, _) = release_record();
        rec.result = json!({"target":"github-new-release-tag","reconciliation_status":"VERIFIED","observed_state_digest":format!("sha256:{}","a".repeat(64))});
        assert_eq!(reconciliation_status(&rec), "INDETERMINATE");
        assert!(post_state(&rec).is_none());
        for path in [
            "/observation/repository_node_id",
            "/observation/commit_sha",
            "/observed_state_digest",
            "/attempt/writer_uid",
        ] {
            let (mut rec, _, _) = release_record();
            *rec.result.pointer_mut(path).unwrap() = json!("other");
            assert_eq!(reconciliation_status(&rec), "INDETERMINATE", "{path}");
            assert!(post_state(&rec).is_none());
        }
    }
    #[test]
    fn release_receipt_source_or_custody_mismatch_cannot_satisfy_manifest() {
        for field in [
            "evidence_id",
            "content_digest",
            "record_digest",
            "proposal_digest",
            "authorization_id",
        ] {
            let (mut rec, p, records) = release_record();
            rec.release_audit.as_mut().unwrap()[field] = json!("other");
            assert!(
                verify_release_evidence_metadata(&rec, &p, &records).is_err(),
                "{field}"
            );
        }
        let (rec, mut p, records) = release_record();
        p.source.collector_identity = "other".into();
        assert!(verify_release_evidence_metadata(&rec, &p, &records).is_err());
        let (rec, p, _) = release_record();
        assert!(verify_release_evidence_metadata(&rec, &p, &[]).is_err());
    }
    #[test]
    fn release_receipt_historical_verification_does_not_renew_or_require_a_current_effect_window() {
        let (rec, _, _) = release_record();
        let later = DateTime::parse_from_rfc3339("2026-10-16T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let payload = build_payload(&rec, &config(), later).unwrap();
        assert_eq!(payload["actual_capability"], "L4");
        let (mut rec, _, _) = release_record();
        rec.dispatch_completed_at = Some(
            DateTime::parse_from_rfc3339("2026-10-15T12:01:00Z")
                .unwrap()
                .with_timezone(&Utc),
        );
        assert_eq!(reconciliation_status(&rec), "INDETERMINATE");
    }
    #[test]
    fn release_receipt_confirmation_after_admission_or_decision_expiry_is_not_verified() {
        for field in ["admission", "decision", "attempt"] {
            let (mut rec, _, _) = release_record();
            match field {
                "admission" => {
                    rec.dispatch_expires_at = Some(
                        DateTime::parse_from_rfc3339("2026-10-15T12:00:03Z")
                            .unwrap()
                            .with_timezone(&Utc),
                    )
                }
                "decision" => {
                    rec.decision_envelope["payload"]["expires_at"] =
                        json!("2026-10-15T12:00:03.000Z")
                }
                _ => rec.result["attempt"]["confirmed_at"] = json!("2026-10-15T12:00:06.000Z"),
            };
            assert_eq!(reconciliation_status(&rec), "INDETERMINATE", "{field}");
            assert!(post_state(&rec).is_none());
        }
    }

    #[test]
    fn release_receipt_source_metadata_and_independent_peer_context_are_required() {
        let (mut rec, _, _) = release_record();
        rec.release_context = None;
        assert_eq!(
            build_payload(&rec, &config(), Utc::now()).err(),
            Some("RELEASE_SOURCE_EVIDENCE_REQUIRED")
        );
        for field in ["risk", "source-class", "peer"] {
            let (mut rec, p, mut records) = release_record();
            match field {
                "risk" => rec.decision_envelope["payload"]["risk_tier"] = json!("R1"),
                "source-class" => records[0]["payload"]["trust_class"] = json!("agent_asserted"),
                _ => rec.result["attempt"]["observer_uid"] = json!(21036),
            };
            if field == "peer" {
                assert_eq!(reconciliation_status(&rec), "INDETERMINATE")
            } else {
                assert!(verify_release_evidence_metadata(&rec, &p, &records).is_err())
            }
        }
    }
    #[test]
    fn release_receipt_records_drift_as_observed_state_without_verified_assurance() {
        let (mut rec, _, _) = release_record();
        let mut observation = rec.result["observation"].clone();
        observation["commit_sha"] = json!("e".repeat(40));
        let attempt = rec.result["attempt"].clone();
        rec.result = veraxiv_execution::github_release_reconciliation::reconcile(
            &rec.intent,
            &observation,
            veraxiv_execution::github_release_reconciliation::RecordedAttempt::ResponseConfirmed {
                confirmed_at: release_time(&attempt["confirmed_at"]).unwrap(),
            },
            rec.dispatch_completed_at.unwrap(),
        )
        .unwrap()
        .value()
        .clone();
        rec.result["attempt"] = attempt;
        assert_eq!(reconciliation_status(&rec), "DRIFT_DETECTED");
        assert!(post_state(&rec).is_some());
        let payload = build_payload(&rec, &config(), Utc::now()).unwrap();
        assert_eq!(payload["actual_capability"], "L3");
        assert!(
            payload["reason_codes"]
                .as_array()
                .unwrap()
                .contains(&json!("DRIFT_DETECTED"))
        );
    }
}
