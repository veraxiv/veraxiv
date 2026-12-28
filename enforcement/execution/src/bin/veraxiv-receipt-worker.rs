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
const MAX_CONFIG: usize = 32 * 1024;
const MAX_RESPONSE: usize = 2 * 1024 * 1024;
const MAX_BATCH: i64 = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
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
                d.status AS admission_status,d.principal_id,d.agent_id,d.instance_id \
         FROM vrx_execution.execution_receipt_outbox o \
         JOIN vrx_execution.actions a ON a.tenant_id=o.tenant_id AND a.action_id=o.action_id \
         JOIN vrx_execution.dispatch_admissions d ON d.tenant_id=o.tenant_id AND d.authorization_id=o.authorization_id \
         WHERE o.tenant_id=$1 AND o.status<>'COMMITTED' \
         ORDER BY o.created_at,o.authorization_id LIMIT $2",
        &[&config.tenant_id, &config.max_batch],
    ).map_err(|_| "OUTBOX_READ_FAILED")?;
    let mut records = rows
        .iter()
        .map(pending_from_row)
        .collect::<Result<Vec<_>, _>>()?;
    for record in &mut records {
        load_secret_audit(&mut tx, &config.tenant_id, record)?;
    }
    records.retain(|record| {
        !(record.secret_wait
            && record.status == "NOT_ISSUED"
            && record.admission_status == "COMPLETED")
    });
    tx.commit().map_err(|_| "DATABASE_UNAVAILABLE")?;
    Ok(records)
}

fn pending_from_row(row: &Row) -> Result<PendingReceipt, &'static str> {
    let result: Value = row.get("result");
    if !result.is_object() {
        return Err("OUTBOX_RECORD_INVALID");
    }
    Ok(PendingReceipt {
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

fn reconciliation_status(record: &PendingReceipt) -> &'static str {
    if record.admission_status != "COMPLETED" {
        return "INDETERMINATE";
    }
    if record.intent["action_type"] == "secret.read" {
        return if checked_secret_observation(record).is_some() {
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
        _ => "NOT_STARTED",
    }
}

fn post_state(record: &PendingReceipt) -> Option<(String, String)> {
    if record.intent["action_type"] == "secret.read" {
        let observed = checked_secret_observation(record)?;
        return Some((record.authorization_id.clone(), observed.audit_digest));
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
                d.status AS admission_status,d.principal_id,d.agent_id,d.instance_id \
         FROM vrx_execution.execution_receipt_outbox o \
         JOIN vrx_execution.actions a ON a.tenant_id=o.tenant_id AND a.action_id=o.action_id \
         JOIN vrx_execution.dispatch_admissions d ON d.tenant_id=o.tenant_id AND d.authorization_id=o.authorization_id \
         WHERE o.tenant_id=$1 AND o.authorization_id=$2",
        &[&config.tenant_id,&auth_id],
    ).map_err(|_| "OUTBOX_READ_FAILED")?;
    let mut record = row.as_ref().map(pending_from_row).transpose()?;
    if let Some(record) = &mut record {
        load_secret_audit(&mut tx, &config.tenant_id, record)?;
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

    fn record(status: &str, admission: &str, result: Value) -> PendingReceipt {
        let digest = format!("sha256:{}", "a".repeat(64));
        let delegation_digest = format!("sha256:{}", "b".repeat(64));
        PendingReceipt {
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
}
