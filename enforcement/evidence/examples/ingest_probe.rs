//! End-to-end local example: authenticate through the identity store, ingest,
//! then retrieve and verify one evidence record. Keys are explicit inputs.
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::json;
use std::{fs, path::Path, sync::Arc};
use veraxiv_crypto::{Algorithm, LocalSecret, LocalSigner, TrustedKey};
use veraxiv_evidence::{
    BlobStore, CollectorProfile, EvidenceDraft, EvidenceStore, RelatedArtifact, RetentionResult,
    SigningMetadata, TenantKeyProvider, TrustClass, VerifiedEvidence, evidence_root,
};
use veraxiv_identity::store::IdentityStore;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    runtime_dsn: String,
    profile_id: String,
    request_id: String,
    token: String,
    replay_key_path: String,
    signing_seed_path: String,
    tenant_key_path: String,
    object_root: String,
    tenant_id: String,
    collector_principal: String,
    issuer: String,
    key_id: String,
}
struct KeyProvider {
    tenant: String,
    key: [u8; 32],
}
impl TenantKeyProvider for KeyProvider {
    fn key_for_tenant(&self, tenant: &str) -> veraxiv_evidence::Result<[u8; 32]> {
        if tenant != self.tenant {
            return Err(veraxiv_evidence::Error::Trust);
        }
        Ok(self.key)
    }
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
fn main() {
    if let Err(error) = run() {
        eprintln!("evidence probe failed: {error}");
        std::process::exit(1);
    }
}
fn run() -> Result<(), String> {
    let config_path = std::env::args().nth(1).ok_or("config path required")?;
    let raw = fs::read(config_path).map_err(|_| "config unavailable")?;
    let config: Config = serde_json::from_slice(&raw).map_err(|_| "invalid config")?;
    let replay: [u8; 32] = private_bytes(Path::new(&config.replay_key_path))?
        .try_into()
        .map_err(|_| "invalid replay key")?;
    let seed: [u8; 32] = private_bytes(Path::new(&config.signing_seed_path))?
        .try_into()
        .map_err(|_| "invalid signing key")?;
    let tenant_key: [u8; 32] = private_bytes(Path::new(&config.tenant_key_path))?
        .try_into()
        .map_err(|_| "invalid tenant key")?;

    let mut identity = IdentityStore::connect(&config.runtime_dsn, replay, false)
        .map_err(|_| "identity store unavailable")?;
    let context = identity
        .authenticate(&config.profile_id, &config.token, &config.request_id, 0)
        .map_err(|_| "workload identity rejected")?;
    if context.tenant_hint() != config.tenant_id {
        return Err("configured tenant does not match authenticated context".into());
    }

    let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis())
        .ok_or("clock out of range")?;
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let trusted_key = TrustedKey {
        tenant_id: config.tenant_id.clone(),
        issuer: config.issuer.clone(),
        kind: "evidence-record".into(),
        key_id: config.key_id.clone(),
        algorithm: Algorithm::Ed25519,
        public_key: signing_key.verifying_key().as_bytes().to_vec(),
        not_before: now - Duration::minutes(1),
        not_after: now + Duration::hours(1),
        retired_at: None,
        invalid_from: None,
        entire_history_invalid: false,
    };
    let signer = LocalSigner::new(
        LocalSecret::Ed25519(signing_key),
        trusted_key.clone(),
        false,
    )
    .map_err(|_| "signer configuration rejected")?;
    let profile = CollectorProfile::configured(
        "local-ci".into(),
        "local-evidence-collector".into(),
        TrustClass::AgentAsserted,
        vec!["ci.result".into()],
        vec![config.collector_principal.clone()],
        900,
    )
    .map_err(|_| "collector configuration rejected")?;
    let signing = SigningMetadata {
        issuer: config.issuer,
        key_id: config.key_id,
        algorithm: "Ed25519".into(),
    };
    let blobs = Arc::new(
        BlobStore::open(
            &config.object_root,
            Arc::new(KeyProvider {
                tenant: config.tenant_id.clone(),
                key: tenant_key,
            }),
        )
        .map_err(|_| "object store configuration rejected")?,
    );
    let store = EvidenceStore::new(Arc::clone(&blobs));
    let content = b"S03 authenticated evidence integration fixture".to_vec();
    let draft = EvidenceDraft {
        evidence_id: format!("evidence-{}", config.request_id),
        evidence_type: "ci.result".into(),
        observed_at: now,
        expires_at: now + Duration::seconds(2),
        related_actions: vec![],
        related_tasks: vec![],
        related_artifacts: vec![RelatedArtifact {
            id: "fixture-artifact".into(),
            digest: veraxiv_crypto::raw_digest(&content),
        }],
        content: content.clone(),
    };
    let envelope = store
        .ingest(
            &mut identity,
            &context,
            &profile,
            &signing,
            &signer,
            draft.clone(),
        )
        .map_err(|error| format!("evidence ingestion rejected: {error}"))?;
    let evidence_id = format!("evidence-{}", config.request_id);
    let shared_evidence_id = format!("evidence-shared-{}", config.request_id);
    let mut shared_draft = draft;
    shared_draft.evidence_id = shared_evidence_id.clone();
    store
        .ingest(
            &mut identity,
            &context,
            &profile,
            &signing,
            &signer,
            shared_draft,
        )
        .map_err(|error| format!("shared evidence ingestion rejected: {error}"))?;
    let retrieved = store
        .retrieve(
            &mut identity,
            &context,
            &evidence_id,
            std::slice::from_ref(&trusted_key),
            now,
        )
        .map_err(|error| format!("evidence retrieval rejected: {error}"))?;
    let Some(retrieved_content) = retrieved.content else {
        return Err("stored evidence became unavailable".into());
    };
    if retrieved_content != content {
        return Err("retrieved content mismatch".into());
    }
    let verified = VerifiedEvidence::verify(
        &envelope,
        &retrieved_content,
        &config.tenant_id,
        std::slice::from_ref(&trusted_key),
    )
    .map_err(|_| "evidence verification rejected")?;
    let root = evidence_root(&[verified]).map_err(|_| "evidence root rejected")?;
    if store.expire(
        &mut identity,
        &context,
        &evidence_id,
        std::slice::from_ref(&trusted_key),
        now,
    ) != Err(veraxiv_evidence::Error::Conflict)
    {
        return Err("unexpired evidence was not retained".into());
    }
    // The database owns the deletion clock; passing a future timestamp from
    // the caller must not be enough to retire evidence early.
    std::thread::sleep(std::time::Duration::from_secs(3));
    let first_sweep = store
        .expire_due_batch(
            &mut identity,
            &context,
            std::slice::from_ref(&trusted_key),
            1,
        )
        .map_err(|error| format!("bounded evidence retention sweep failed: {error}"))?;
    if first_sweep.len() != 1 {
        return Err(format!(
            "bounded retention sweep selected {} records, expected 1",
            first_sweep.len()
        ));
    }
    let (first_id, retention) = &first_sweep[0];
    let remaining_id = if first_id == &evidence_id {
        &shared_evidence_id
    } else {
        &evidence_id
    };
    let retention = *retention;
    if retention != RetentionResult::SharedContentRetained {
        return Err("shared content was deleted while still referenced".into());
    }
    let shared = store
        .retrieve(
            &mut identity,
            &context,
            remaining_id,
            std::slice::from_ref(&trusted_key),
            now,
        )
        .map_err(|_| "shared evidence lookup failed")?;
    if shared.content.as_deref() != Some(content.as_slice()) {
        return Err("retiring one record removed content still referenced by another".into());
    }
    let second_sweep = store
        .expire_due_batch(
            &mut identity,
            &context,
            std::slice::from_ref(&trusted_key),
            1,
        )
        .map_err(|error| format!("final retention sweep failed: {error}"))?;
    if second_sweep.len() != 1 {
        return Err(format!(
            "final retention sweep selected {} records, expected 1",
            second_sweep.len()
        ));
    }
    let final_retention = second_sweep[0].1;
    if final_retention != RetentionResult::Deleted {
        return Err("content was not deleted after its final reference expired".into());
    }
    let unavailable = store
        .retrieve(
            &mut identity,
            &context,
            &evidence_id,
            std::slice::from_ref(&trusted_key),
            Utc::now(),
        )
        .map_err(|_| "deleted evidence lookup failed")?;
    if unavailable.content.is_some()
        || unavailable.freshness != veraxiv_evidence::Freshness::Unavailable
    {
        return Err("retention did not make content unavailable".into());
    }
    println!(
        "{}",
        json!({"evidence_id":evidence_id,"content_bytes":retrieved_content.len(),"freshness":format!("{:?}",retrieved.freshness),"retention":format!("{retention:?}"),"final_retention":format!("{final_retention:?}"),"retained_freshness":format!("{:?}",unavailable.freshness),"evidence_root":root})
    );
    Ok(())
}
