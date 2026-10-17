//! Read-only restored-history validation against an independently retained signed checkpoint.
//! Passing this audit establishes bounded historical consistency, never live action authority.
use serde_json::Value;
use veraxiv_crypto::{TrustedKey, canonicalize_value, parse, raw_digest, verify_envelope};
const MAX_ENTRIES: usize = 65536;
const MAX_BYTES: usize = 128 * 1024 * 1024;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryError {
    Limit,
    Trust,
    Entry,
    Checkpoint,
    Rollback,
    Missing,
}
pub struct RecoveredEntry {
    pub tree_size: u64,
    pub receipt_id: String,
    pub receipt_digest: String,
    pub leaf_hash: String,
    pub envelope: Vec<u8>,
}
pub struct RecoveredCheckpoint {
    pub tree_size: u64,
    pub root_hash: String,
    pub envelope: Vec<u8>,
}
pub struct RecoveryContext<'a> {
    pub tenant_id: &'a str,
    pub log_id: &'a str,
    pub keys: &'a [TrustedKey],
    pub p256_enabled: bool,
}
#[derive(Debug, PartialEq, Eq)]
pub struct RecoveryReport {
    pub entries: u64,
    pub checkpoints: u64,
    pub baseline_tree_size: u64,
    pub tree_size: u64,
}
fn checkpoint(raw: &[u8], context: &RecoveryContext<'_>) -> Result<Value, RecoveryError> {
    verify_envelope(
        raw,
        "log-checkpoint",
        context.tenant_id,
        context.keys,
        context.p256_enabled,
    )
    .map_err(|_| RecoveryError::Trust)?;
    let payload = parse(raw).map_err(|_| RecoveryError::Checkpoint)?["payload"].clone();
    if payload["log_id"] != context.log_id {
        return Err(RecoveryError::Checkpoint);
    }
    Ok(payload)
}
pub fn verify_recovered_history(
    entries: &[RecoveredEntry],
    checkpoints: &[RecoveredCheckpoint],
    independent_baseline: &[u8],
    context: RecoveryContext<'_>,
) -> Result<RecoveryReport, RecoveryError> {
    if entries.is_empty() || checkpoints.is_empty() || independent_baseline.is_empty() {
        return Err(RecoveryError::Missing);
    }
    if context.keys.len() > 512
        || entries.len() > MAX_ENTRIES
        || checkpoints.len() > MAX_ENTRIES
        || independent_baseline.len() > veraxiv_crypto::MAX_BYTES
    {
        return Err(RecoveryError::Limit);
    }
    let total = entries
        .iter()
        .map(|e| e.envelope.len())
        .chain(checkpoints.iter().map(|c| c.envelope.len()))
        .try_fold(0usize, |sum, len| sum.checked_add(len))
        .ok_or(RecoveryError::Limit)?;
    if total > MAX_BYTES {
        return Err(RecoveryError::Limit);
    }
    veraxiv_crypto::validate_history(context.keys).map_err(|_| RecoveryError::Trust)?;
    for key in context.keys {
        veraxiv_crypto::signing::validate_scoped_key(key, context.p256_enabled)
            .map_err(|_| RecoveryError::Trust)?;
        if key.tenant_id != context.tenant_id
            || !matches!(key.kind.as_str(), "execution-receipt" | "log-checkpoint")
        {
            return Err(RecoveryError::Trust);
        }
    }
    for (index, key) in context.keys.iter().enumerate() {
        if context.keys[index + 1..]
            .iter()
            .any(|other| other.kind != key.kind && other.public_key == key.public_key)
        {
            return Err(RecoveryError::Trust);
        }
    }
    let baseline = checkpoint(independent_baseline, &context)?;
    let minimum = baseline["tree_size"]
        .as_u64()
        .filter(|size| *size > 0)
        .ok_or(RecoveryError::Checkpoint)?;
    if minimum > entries.len() as u64 {
        return Err(RecoveryError::Rollback);
    }
    let mut leaves = Vec::with_capacity(entries.len());
    let mut receipt_ids = std::collections::HashSet::new();
    for (index, entry) in entries.iter().enumerate() {
        if entry.tree_size != index as u64 + 1
            || entry.envelope.is_empty()
            || entry.envelope.len() > veraxiv_crypto::MAX_BYTES
        {
            return Err(RecoveryError::Entry);
        }
        verify_envelope(
            &entry.envelope,
            "execution-receipt",
            context.tenant_id,
            context.keys,
            context.p256_enabled,
        )
        .map_err(|_| RecoveryError::Trust)?;
        let envelope = parse(&entry.envelope).map_err(|_| RecoveryError::Entry)?;
        let canonical = canonicalize_value(&envelope).map_err(|_| RecoveryError::Entry)?;
        if canonical != entry.envelope
            || raw_digest(&canonical) != entry.receipt_digest
            || envelope["payload"]["receipt_id"] != entry.receipt_id
            || !receipt_ids.insert(
                envelope["payload"]["receipt_id"]
                    .as_str()
                    .ok_or(RecoveryError::Entry)?
                    .to_owned(),
            )
        {
            return Err(RecoveryError::Entry);
        }
        let leaf = crate::leaf_hash(&canonical);
        if crate::root_hash_text(&leaf) != entry.leaf_hash {
            return Err(RecoveryError::Entry);
        }
        leaves.push(leaf);
    }
    if baseline["root_hash"]
        != crate::root_hash_text(&crate::root_hash(&leaves[..minimum as usize]))
    {
        return Err(RecoveryError::Rollback);
    }
    let mut previous = 0u64;
    for record in checkpoints {
        if record.tree_size <= previous || record.tree_size > leaves.len() as u64 {
            return Err(RecoveryError::Checkpoint);
        }
        let payload = checkpoint(&record.envelope, &context)?;
        let root = crate::root_hash_text(&crate::root_hash(&leaves[..record.tree_size as usize]));
        if payload["tree_size"] != record.tree_size
            || payload["root_hash"] != root
            || record.root_hash != root
        {
            return Err(RecoveryError::Checkpoint);
        }
        previous = record.tree_size;
    }
    if previous != entries.len() as u64 {
        return Err(RecoveryError::Missing);
    }
    Ok(RecoveryReport {
        entries: entries.len() as u64,
        checkpoints: checkpoints.len() as u64,
        baseline_tree_size: minimum,
        tree_size: previous,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};
    use serde_json::json;
    use veraxiv_crypto::{Algorithm, LocalSecret, LocalSigner};
    fn fixture() -> (
        Vec<RecoveredEntry>,
        Vec<RecoveredCheckpoint>,
        Vec<TrustedKey>,
    ) {
        let now = DateTime::parse_from_rfc3339("2026-10-13T00:00:00.000Z")
            .unwrap()
            .with_timezone(&Utc);
        let make = |kind: &str, id: &str, seed: u8| {
            let secret = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
            let key = TrustedKey {
                tenant_id: "tenant-recovery".into(),
                issuer: "recovery-test".into(),
                kind: kind.into(),
                key_id: id.into(),
                algorithm: Algorithm::Ed25519,
                public_key: secret.verifying_key().to_bytes().to_vec(),
                not_before: now - chrono::Duration::days(1),
                not_after: now + chrono::Duration::days(1),
                retired_at: None,
                invalid_from: None,
                entire_history_invalid: false,
            };
            (
                LocalSigner::new(LocalSecret::Ed25519(secret), key.clone(), false).unwrap(),
                key,
            )
        };
        let (receipt_signer, receipt_key) = make("execution-receipt", "receipt-current", 1);
        let (checkpoint_signer, checkpoint_key) = make("log-checkpoint", "checkpoint-current", 2);
        let mut entries = Vec::new();
        let mut checkpoints = Vec::new();
        let mut leaves = Vec::new();
        for i in 1..=2u64 {
            let digest = format!("sha256:{}", "a".repeat(64));
            let payload = json!({"schema_version":"1.0","kind":"execution-receipt","tenant_id":"tenant-recovery","issuer":"recovery-test","key_id":"receipt-current","algorithm":"Ed25519","issued_at":"2026-10-13T00:00:00.000Z","receipt_id":format!("receipt-{i}"),"action_id":format!("action-{i}"),"action_digest":digest,"decision_id":format!("decision-{i}"),"decision_digest":digest,"principal_id":"agent-test","delegation_digest":digest,"policy_bundle_digest":digest,"evidence_root":raw_digest(b""),"adapter_id":"adapter.local","adapter_version":"1.0.0","actual_capability":"L3","assurance":"MANAGED_EXECUTION","execution_status":"OUTCOME_UNKNOWN","reconciliation_status":"INDETERMINATE","approval_refs":[],"delegation_refs":[],"reason_codes":[]});
            let envelope = receipt_signer
                .sign(&canonicalize_value(&payload).unwrap(), now)
                .unwrap();
            let leaf = crate::leaf_hash(&envelope);
            leaves.push(leaf);
            entries.push(RecoveredEntry {
                tree_size: i,
                receipt_id: format!("receipt-{i}"),
                receipt_digest: raw_digest(&envelope),
                leaf_hash: crate::root_hash_text(&leaf),
                envelope,
            });
            let root = crate::root_hash_text(&crate::root_hash(&leaves));
            let payload = json!({"schema_version":"1.0","kind":"log-checkpoint","tenant_id":"tenant-recovery","issuer":"recovery-test","key_id":"checkpoint-current","algorithm":"Ed25519","issued_at":"2026-10-13T00:00:00.000Z","timestamp":"2026-10-13T00:00:00.000Z","log_id":"log-recovery","tree_size":i,"root_hash":root});
            checkpoints.push(RecoveredCheckpoint {
                tree_size: i,
                root_hash: root,
                envelope: checkpoint_signer
                    .sign(&canonicalize_value(&payload).unwrap(), now)
                    .unwrap(),
            });
        }
        (entries, checkpoints, vec![receipt_key, checkpoint_key])
    }
    fn verify(
        entries: &[RecoveredEntry],
        checkpoints: &[RecoveredCheckpoint],
        baseline: &[u8],
        keys: &[TrustedKey],
    ) -> Result<RecoveryReport, RecoveryError> {
        verify_recovered_history(
            entries,
            checkpoints,
            baseline,
            RecoveryContext {
                tenant_id: "tenant-recovery",
                log_id: "log-recovery",
                keys,
                p256_enabled: false,
            },
        )
    }
    #[test]
    fn actual_signed_history_matches_independent_prefix_checkpoint() {
        let (entries, checkpoints, keys) = fixture();
        let result = verify(&entries, &checkpoints, &checkpoints[0].envelope, &keys).unwrap();
        assert_eq!(
            result,
            RecoveryReport {
                entries: 2,
                checkpoints: 2,
                baseline_tree_size: 1,
                tree_size: 2
            }
        );
    }
    #[test]
    fn unsigned_receipt_index_digest_and_leaf_tampering_refuse() {
        for mode in 0..4 {
            let (mut entries, checkpoints, keys) = fixture();
            let baseline = checkpoints[0].envelope.clone();
            match mode {
                0 => entries[0].tree_size = 2,
                1 => entries[0].receipt_digest = format!("sha256:{}", "b".repeat(64)),
                2 => entries[0].leaf_hash = format!("sha256:{}", "b".repeat(64)),
                _ => entries[0].envelope[10] ^= 1,
            }
            assert!(verify(&entries, &checkpoints, &baseline, &keys).is_err());
        }
    }
    #[test]
    fn restored_snapshot_behind_signed_baseline_is_rollback() {
        let (mut entries, mut checkpoints, keys) = fixture();
        let baseline = checkpoints[1].envelope.clone();
        entries.pop();
        checkpoints.pop();
        assert_eq!(
            verify(&entries, &checkpoints, &baseline, &keys),
            Err(RecoveryError::Rollback)
        );
    }
    #[test]
    fn missing_latest_checkpoint_and_mutated_signed_root_refuse() {
        let (entries, mut checkpoints, keys) = fixture();
        let baseline = checkpoints[0].envelope.clone();
        let latest = checkpoints.pop().unwrap();
        assert_eq!(
            verify(&entries, &checkpoints, &baseline, &keys),
            Err(RecoveryError::Missing)
        );
        checkpoints.push(latest);
        checkpoints[1].root_hash = format!("sha256:{}", "b".repeat(64));
        assert!(verify(&entries, &checkpoints, &baseline, &keys).is_err());
    }
    #[test]
    fn history_invalidation_and_foreign_tenant_root_refuse() {
        for mode in 0..2 {
            let (entries, checkpoints, mut keys) = fixture();
            let baseline = checkpoints[0].envelope.clone();
            if mode == 0 {
                keys[0].entire_history_invalid = true;
            } else {
                keys[0].tenant_id = "other".into();
            }
            assert!(verify(&entries, &checkpoints, &baseline, &keys).is_err());
        }
    }
    #[test]
    fn independent_baseline_signature_or_log_substitution_refuses() {
        let (entries, checkpoints, keys) = fixture();
        let mut baseline = parse(&checkpoints[0].envelope).unwrap();
        baseline["payload"]["log_id"] = json!("other-log");
        assert!(
            verify(
                &entries,
                &checkpoints,
                &canonicalize_value(&baseline).unwrap(),
                &keys
            )
            .is_err()
        );
        baseline = parse(&checkpoints[0].envelope).unwrap();
        baseline["payload"]["root_hash"] = json!(format!("sha256:{}", "b".repeat(64)));
        assert!(
            verify(
                &entries,
                &checkpoints,
                &canonicalize_value(&baseline).unwrap(),
                &keys
            )
            .is_err()
        );
    }
}
