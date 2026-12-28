//! Local acceptance helper that seeds authenticated, signed action-bound evidence.
//! It is not a production collector or a substitute for an operator registry.
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{fs, io::Read, path::Path, sync::Arc};
use veraxiv_crypto::{Algorithm, LocalSecret, LocalSigner, TrustedKey, raw_digest};
use veraxiv_evidence::{
    BlobStore, CollectorProfile, EvidenceDraft, EvidenceStore, OwnerFileTenantKeyProvider,
    RelatedArtifact, SigningMetadata, TrustClass, evidence_root,
};
use veraxiv_identity::store::IdentityStore;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    runtime_dsn: String,
    profile_id: String,
    tenant_id: String,
    collector_principal: String,
    replay_key_path: String,
    signing_seed_path: String,
    object_directory: String,
    key_directory: String,
    issuer: String,
    key_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    token: String,
    action_id: String,
    task_id: String,
    request_id: String,
    #[serde(default = "default_passed")]
    passed: bool,
    #[serde(default)]
    pending: bool,
    #[serde(default)]
    requires_approval: bool,
    #[serde(default)]
    stale: bool,
    #[serde(default)]
    evidence_id: Option<String>,
    #[serde(default)]
    evidence_type: Option<String>,
}

fn default_passed() -> bool {
    true
}

fn private_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let metadata = fs::symlink_metadata(path).map_err(|_| "private input unavailable")?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("private input is not a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("private input permissions are too broad".into());
        }
    }
    fs::read(path).map_err(|_| "private input unavailable".into())
}

fn run() -> Result<(), String> {
    let config_path = std::env::args().nth(1).ok_or("config path required")?;
    let config: Config =
        serde_json::from_slice(&fs::read(config_path).map_err(|_| "config unavailable")?)
            .map_err(|_| "invalid config")?;
    let mut request_bytes = Vec::new();
    std::io::stdin()
        .take(16_384)
        .read_to_end(&mut request_bytes)
        .map_err(|_| "request unavailable")?;
    let request: Request = serde_json::from_slice(&request_bytes).map_err(|_| "invalid request")?;
    if request.token.len() > 8192
        || request.action_id.is_empty()
        || request.action_id.len() > 128
        || request.task_id.is_empty()
        || request.task_id.len() > 128
        || request.request_id.is_empty()
        || request.request_id.len() > 128
    {
        return Err("request bounds rejected".into());
    }
    let replay: [u8; 32] = private_bytes(Path::new(&config.replay_key_path))?
        .try_into()
        .map_err(|_| "invalid replay key")?;
    let seed: [u8; 32] = private_bytes(Path::new(&config.signing_seed_path))?
        .try_into()
        .map_err(|_| "invalid signing key")?;
    let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis())
        .ok_or("clock out of range")?;
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let trusted_key = TrustedKey {
        tenant_id: config.tenant_id.clone(),
        issuer: config.issuer.clone(),
        kind: "evidence-record".into(),
        key_id: config.key_id.clone(),
        algorithm: Algorithm::Ed25519,
        public_key: key.verifying_key().as_bytes().to_vec(),
        not_before: now - Duration::minutes(1),
        not_after: now + Duration::hours(1),
        retired_at: None,
        invalid_from: None,
        entire_history_invalid: false,
    };
    let signer = LocalSigner::new(LocalSecret::Ed25519(key), trusted_key.clone(), false)
        .map_err(|_| "signer configuration rejected")?;
    let mut identity = IdentityStore::connect(&config.runtime_dsn, replay, false)
        .map_err(|_| "identity store unavailable")?;
    let context = identity
        .authenticate(&config.profile_id, &request.token, &request.request_id, 0)
        .map_err(|_| "workload identity rejected")?;
    if context.tenant_hint() != config.tenant_id
        || context.principal_hint() != config.collector_principal
    {
        return Err("configured collector does not match authenticated context".into());
    }
    let profile = CollectorProfile::configured(
        "t23-local-ci".into(),
        "t23-acceptance-collector".into(),
        TrustClass::FirstPartyObserved,
        vec!["ci.result".into(), "ci.context".into()],
        vec![config.collector_principal],
        900,
    )
    .map_err(|_| "collector configuration rejected")?;
    let store = EvidenceStore::new(Arc::new(
        BlobStore::open(
            &config.object_directory,
            Arc::new(
                OwnerFileTenantKeyProvider::open(&config.key_directory)
                    .map_err(|_| "tenant key configuration rejected")?,
            ),
        )
        .map_err(|_| "object store configuration rejected")?,
    ));
    let content = serde_json::to_vec(&json!({
        "passed": request.passed,
        "pending": request.pending,
        "requires_approval": request.requires_approval,
        "source": "t23-local-acceptance"
    }))
    .map_err(|_| "fact serialization failed")?;
    let observed_at = if request.stale {
        now - Duration::minutes(2)
    } else {
        now
    };
    let evidence_id = request
        .evidence_id
        .unwrap_or_else(|| format!("t23-{}", request.action_id));
    let evidence_type = request.evidence_type.unwrap_or_else(|| "ci.result".into());
    if evidence_id.is_empty()
        || evidence_id.len() > 128
        || !evidence_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
        || !matches!(evidence_type.as_str(), "ci.result" | "ci.context")
    {
        return Err("evidence identity or type rejected".into());
    }
    let signing = SigningMetadata {
        issuer: config.issuer,
        key_id: config.key_id,
        algorithm: "Ed25519".into(),
    };
    let envelope = store
        .ingest(
            &mut identity,
            &context,
            &profile,
            &signing,
            &signer,
            EvidenceDraft {
                evidence_id: evidence_id.clone(),
                evidence_type,
                observed_at,
                expires_at: now + Duration::minutes(5),
                related_actions: vec![request.action_id.clone()],
                related_tasks: Vec::new(),
                related_artifacts: vec![RelatedArtifact {
                    id: "t23-ci-result".into(),
                    digest: raw_digest(&content),
                }],
                content: content.clone(),
            },
        )
        .map_err(|_| "evidence ingestion rejected")?;
    let candidates = store
        .related_ids(
            &mut identity,
            &context,
            &request.action_id,
            std::slice::from_ref(&request.task_id),
            &[],
            64,
        )
        .map_err(|error| format!("evidence candidate query rejected: {error}"))?;
    if !candidates.contains(&evidence_id) {
        return Err("seeded action evidence was not indexed".into());
    }
    let verified = veraxiv_evidence::VerifiedEvidence::verify(
        &envelope,
        &content,
        &config.tenant_id,
        &[trusted_key],
    )
    .map_err(|_| "evidence verification rejected")?;
    let root = evidence_root(&[verified]).map_err(|_| "evidence root rejected")?;
    let output: Value = json!({"evidence_id":evidence_id,"evidence_root":root});
    println!(
        "{}",
        serde_json::to_string(&output).map_err(|_| "output encoding failed")?
    );
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("evidence seed failed: {error}");
        std::process::exit(1);
    }
}
