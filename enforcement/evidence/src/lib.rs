//! Tenant-scoped immutable evidence, encrypted content objects, and provenance.
//! This crate records facts; evidence trust never grants an action permission.
mod blob;
mod file_keys;
mod store;
#[cfg(unix)]
pub mod application_secret;
#[cfg(unix)]
pub mod application_secret_transport;

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt};
use veraxiv_crypto::{TrustedKey, canonicalize_value, object_digest, raw_digest, verify_envelope};

pub use blob::{BlobStore, TenantKeyProvider};
pub use file_keys::OwnerFileTenantKeyProvider;
pub mod worker_config;
use std::{path::Path, sync::Arc};
#[cfg(feature = "aws-kms")]
pub mod kms_keys;

/// Open an operator-selected evidence key provider. A directory selects the
/// owner-file profile; a private JSON file selects AWS KMS only in binaries
/// built with the explicit `aws-kms` feature. Symlinks and unknown types fail.
pub fn open_tenant_key_provider(path: impl AsRef<Path>) -> Result<Arc<dyn TenantKeyProvider>> {
    let metadata = std::fs::symlink_metadata(path.as_ref()).map_err(|_| Error::Configuration)?;
    if metadata.file_type().is_symlink() {
        return Err(Error::Configuration);
    }
    if std::env::var("VERAXIV_RUNTIME_MODE").as_deref() == Ok("HOSTED_MANAGED") && !metadata.is_file() {
        // Managed readers, collectors, retention and payload stores share this
        // boundary: a missing KMS profile cannot fall back to local key files.
        return Err(Error::Configuration);
    }
    if metadata.is_dir() {
        return Ok(Arc::new(OwnerFileTenantKeyProvider::open(path)?));
    }
    if metadata.is_file() {
        #[cfg(feature = "aws-kms")]
        {
            return Ok(Arc::new(kms_keys::AwsKmsTenantKeyProvider::open(path)?));
        }
        #[cfg(not(feature = "aws-kms"))]
        {
            let _ = path;
            return Err(Error::Configuration);
        }
    }
    Err(Error::Configuration)
}
pub use store::{EvidenceStore, RetentionResult, RetrievedEvidence, TenantRetentionPolicy};

const MAX_EVIDENCE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Configuration,
    Malformed,
    Schema,
    Trust,
    Signature,
    Digest,
    Tampered,
    Unavailable,
    Conflict,
    NotFound,
    Storage,
    Identity,
    Clock,
    Limit,
    Incomplete,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;
impl From<veraxiv_identity::Error> for Error {
    fn from(value: veraxiv_identity::Error) -> Self {
        match value {
            veraxiv_identity::Error::Storage => Self::Storage,
            veraxiv_identity::Error::Conflict => Self::Conflict,
            veraxiv_identity::Error::NotFound => Self::NotFound,
            veraxiv_identity::Error::Clock => Self::Clock,
            _ => Self::Identity,
        }
    }
}
impl From<postgres::Error> for Error {
    fn from(value: postgres::Error) -> Self {
        if value
            .code()
            .is_some_and(|code| ["23505", "23503", "23514"].contains(&code.code()))
        {
            Self::Conflict
        } else {
            Self::Storage
        }
    }
}

/// Server-owned collector registration. Request payloads cannot select a trust
/// class, source identity, or evidence namespace.
#[derive(Debug, Clone)]
pub struct CollectorProfile {
    pub source_id: String,
    pub collector_identity: String,
    pub trust_class: TrustClass,
    allowed_types: Vec<String>,
    authorized_principals: Vec<String>,
    maximum_ttl_seconds: u64,
}
impl CollectorProfile {
    pub fn configured(
        source_id: String,
        collector_identity: String,
        trust_class: TrustClass,
        allowed_types: Vec<String>,
        authorized_principals: Vec<String>,
        maximum_ttl_seconds: u64,
    ) -> Result<Self> {
        if !identifier(&source_id)
            || !identifier(&collector_identity)
            || allowed_types.is_empty()
            || allowed_types.iter().any(|value| !identifier(value))
            || authorized_principals.is_empty()
            || authorized_principals.iter().any(|value| !identifier(value))
            || maximum_ttl_seconds == 0
            || maximum_ttl_seconds > 31_536_000
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            source_id,
            collector_identity,
            trust_class,
            allowed_types,
            authorized_principals,
            maximum_ttl_seconds,
        })
    }
    fn allows(&self, evidence_type: &str, ttl: i64) -> Result<()> {
        if !self
            .allowed_types
            .iter()
            .any(|allowed| allowed == evidence_type)
            || ttl <= 0
            || ttl as u64 > self.maximum_ttl_seconds
        {
            return Err(Error::Trust);
        }
        Ok(())
    }
    fn authorizes(&self, principal: &str) -> bool {
        self.authorized_principals
            .iter()
            .any(|allowed| allowed == principal)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustClass {
    FirstPartyObserved,
    ThirdPartySigned,
    ThirdPartyUnsigned,
    AgentAsserted,
    HumanAsserted,
}
impl TrustClass {
    fn as_str(self) -> &'static str {
        match self {
            Self::FirstPartyObserved => "first_party_observed",
            Self::ThirdPartySigned => "third_party_signed",
            Self::ThirdPartyUnsigned => "third_party_unsigned",
            Self::AgentAsserted => "agent_asserted",
            Self::HumanAsserted => "human_asserted",
        }
    }
}

#[derive(Debug, Clone)]
pub struct EvidenceDraft {
    pub evidence_id: String,
    pub evidence_type: String,
    pub observed_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub related_actions: Vec<String>,
    pub related_tasks: Vec<String>,
    pub related_artifacts: Vec<RelatedArtifact>,
    pub content: Vec<u8>,
}
#[derive(Debug, Clone)]
pub struct RelatedArtifact {
    pub id: String,
    pub digest: String,
}

/// The public key metadata must come from server configuration. The signer
/// itself has no default key and signs only catalog-valid evidence records.
#[derive(Debug, Clone)]
pub struct SigningMetadata {
    pub issuer: String,
    pub key_id: String,
    pub algorithm: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    Fresh,
    Stale,
    NotYetObserved,
    Unavailable,
}
pub fn freshness(
    observed_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    now: DateTime<Utc>,
    available: bool,
) -> Freshness {
    if !available {
        Freshness::Unavailable
    } else if now < observed_at {
        Freshness::NotYetObserved
    } else if now >= expires_at {
        Freshness::Stale
    } else {
        Freshness::Fresh
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEvidence {
    evidence_id: String,
    tenant_id: String,
    content_digest: String,
    record_digest: String,
}
impl VerifiedEvidence {
    pub fn evidence_id(&self) -> &str {
        &self.evidence_id
    }
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }
    pub fn content_digest(&self) -> &str {
        &self.content_digest
    }
    pub fn record_digest(&self) -> &str {
        &self.record_digest
    }
}
impl VerifiedEvidence {
    /// Verify issuer/key trust, envelope schema, authenticated tenant binding,
    /// signed record digest, and the exact disclosed content bytes.
    pub fn verify(
        envelope: &[u8],
        content: &[u8],
        tenant: &str,
        keys: &[TrustedKey],
    ) -> Result<Self> {
        Self::verify_with_p256(envelope, content, tenant, keys, true)
    }

    /// Verifies an evidence envelope with the operator's explicit P-256 policy.
    pub fn verify_with_p256(
        envelope: &[u8],
        content: &[u8],
        tenant: &str,
        keys: &[TrustedKey],
        p256_enabled: bool,
    ) -> Result<Self> {
        if content.len() > MAX_EVIDENCE_BYTES {
            return Err(Error::Limit);
        }
        let facts = verify_envelope(envelope, "evidence-record", tenant, keys, p256_enabled)
            .map_err(|_| Error::Signature)?;
        let value = veraxiv_crypto::parse(envelope).map_err(|_| Error::Malformed)?;
        let payload = value.get("payload").ok_or(Error::Malformed)?;
        let tenant_id = payload["tenant_id"].as_str().ok_or(Error::Malformed)?;
        let evidence_id = payload["evidence_id"].as_str().ok_or(Error::Malformed)?;
        let content_digest = payload["content_digest"].as_str().ok_or(Error::Malformed)?;
        if tenant_id != tenant || raw_digest(content) != content_digest {
            return Err(Error::Digest);
        }
        let record_digest = object_digest(
            "evidence-record",
            &canonicalize_value(payload).map_err(|_| Error::Malformed)?,
        )
        .map_err(|_| Error::Malformed)?;
        // `facts.object_digest` independently commits to the signed canonical
        // payload; the domain-separated evidence-record digest is the root input.
        if facts.tenant_id != tenant
            || facts.object_digest != record_digest
            || !identifier(evidence_id)
        {
            return Err(Error::Trust);
        }
        Ok(Self {
            evidence_id: evidence_id.to_owned(),
            tenant_id: tenant_id.to_owned(),
            content_digest: content_digest.to_owned(),
            record_digest,
        })
    }
}

/// Domain-separated evidence root from the implementation contract. Duplicate
/// identical references dedupe; one ID committed to different bytes is rejected.
/// Commitment to verified storage identities. Receipt/decision disclosure uses
/// `veraxiv_crypto::evidence_envelope_root` over exact signed envelopes instead.
pub fn evidence_root(entries: &[VerifiedEvidence]) -> Result<String> {
    let mut unique = BTreeMap::<Vec<u8>, &VerifiedEvidence>::new();
    let mut root_tenant: Option<&str> = None;
    for entry in entries {
        if !valid_digest(&entry.content_digest)
            || !valid_digest(&entry.record_digest)
            || !identifier(&entry.evidence_id)
            || !identifier(&entry.tenant_id)
        {
            return Err(Error::Malformed);
        }
        if root_tenant.is_some_and(|tenant| tenant != entry.tenant_id) {
            return Err(Error::Trust);
        }
        root_tenant = Some(&entry.tenant_id);
        if let Some(previous) = unique.get(entry.evidence_id.as_bytes()) {
            if previous.content_digest != entry.content_digest
                || previous.record_digest != entry.record_digest
                || previous.tenant_id != entry.tenant_id
            {
                return Err(Error::Conflict);
            }
        } else {
            unique.insert(entry.evidence_id.as_bytes().to_vec(), entry);
        }
    }
    let leaves = unique
        .values()
        .map(|entry| {
            let bytes = canonicalize_value(&json!({
                "tenant_id": entry.tenant_id,
                "evidence_id": entry.evidence_id,
                "content_digest": entry.content_digest,
                "record_digest": entry.record_digest,
            }))
            .map_err(|_| Error::Malformed)?;
            Ok(hash_leaf(&bytes))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(format!("sha256:{}", hex(&tree_hash(&leaves))))
}

fn tree_hash(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => Sha256::digest([]).into(),
        1 => leaves[0],
        count => {
            let split = largest_power_of_two_less_than(count);
            let left = tree_hash(&leaves[..split]);
            let right = tree_hash(&leaves[split..]);
            let mut framed = Vec::with_capacity(65);
            framed.push(1);
            framed.extend_from_slice(&left);
            framed.extend_from_slice(&right);
            Sha256::digest(framed).into()
        }
    }
}
fn largest_power_of_two_less_than(value: usize) -> usize {
    1usize << (usize::BITS - 1 - (value - 1).leading_zeros())
}
fn hash_leaf(bytes: &[u8]) -> [u8; 32] {
    let mut framed = Vec::with_capacity(bytes.len() + 1);
    framed.push(0);
    framed.extend_from_slice(bytes);
    Sha256::digest(framed).into()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn valid_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

fn record_payload(
    tenant: &str,
    collector: &CollectorProfile,
    signing: &SigningMetadata,
    draft: &EvidenceDraft,
    content_digest: &str,
    issued_at: DateTime<Utc>,
) -> Result<Value> {
    let format = |time: DateTime<Utc>| time.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let payload = json!({
        "schema_version": "1.0", "tenant_id": tenant, "kind": "evidence-record",
        "issuer": signing.issuer, "algorithm": signing.algorithm, "key_id": signing.key_id,
        "issued_at": format(issued_at), "evidence_id": draft.evidence_id,
        "type": draft.evidence_type, "source_id": collector.source_id,
        "collector_identity": collector.collector_identity,
        "trust_class": collector.trust_class.as_str(), "observed_at": format(draft.observed_at),
        "collected_at": format(issued_at), "expires_at": format(draft.expires_at),
        "content_digest": content_digest, "object_ref": format!("evidence://{content_digest}"),
        "related_actions": draft.related_actions,
        "related_tasks": draft.related_tasks,
        "related_artifacts": draft.related_artifacts.iter().map(|item| json!({"id":item.id,"digest":item.digest})).collect::<Vec<_>>(),
    });
    veraxiv_contracts::validate("evidence-record", &payload).map_err(|_| Error::Schema)?;
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use ed25519_dalek::SigningKey;
    use sha2::{Digest, Sha256};
    use veraxiv_crypto::{Algorithm, LocalSecret, LocalSigner};

    fn entry(id: &str, digest: &str, record: &str) -> VerifiedEvidence {
        VerifiedEvidence {
            evidence_id: id.into(),
            tenant_id: "tenant-a".into(),
            content_digest: digest.into(),
            record_digest: record.into(),
        }
    }
    pub(crate) fn signed_record(content: &[u8], tenant: &str) -> (Vec<u8>, TrustedKey) {
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let signing_key = SigningKey::from_bytes(&[41; 32]);
        let key = TrustedKey {
            tenant_id: tenant.into(),
            issuer: "evidence-service".into(),
            kind: "evidence-record".into(),
            key_id: "evidence-key".into(),
            algorithm: Algorithm::Ed25519,
            public_key: signing_key.verifying_key().as_bytes().to_vec(),
            not_before: now - Duration::days(1),
            not_after: now + Duration::days(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        let signer =
            LocalSigner::new(LocalSecret::Ed25519(signing_key), key.clone(), false).unwrap();
        let profile = CollectorProfile::configured(
            "ci".into(),
            "ci-collector".into(),
            TrustClass::FirstPartyObserved,
            vec!["ci.result".into()],
            vec!["agent-1".into()],
            3600,
        )
        .unwrap();
        let draft = EvidenceDraft {
            evidence_id: "evidence-1".into(),
            evidence_type: "ci.result".into(),
            observed_at: now,
            expires_at: now + Duration::minutes(5),
            related_actions: vec![],
            related_tasks: vec![],
            related_artifacts: vec![],
            content: content.to_vec(),
        };
        let signing = SigningMetadata {
            issuer: key.issuer.clone(),
            key_id: key.key_id.clone(),
            algorithm: "Ed25519".into(),
        };
        let payload = record_payload(
            tenant,
            &profile,
            &signing,
            &draft,
            &format!("sha256:{:x}", Sha256::digest(content)),
            now,
        )
        .unwrap();
        let bytes = canonicalize_value(&payload).unwrap();
        (signer.sign(&bytes, now).unwrap(), key)
    }

    struct RecordBackend { signer: LocalSigner, mode: u8 }
    impl veraxiv_crypto::signing::ScopedSigner for RecordBackend {
        fn trusted_key(&self) -> &TrustedKey { self.signer.trusted_key() }
        fn sign(&self, bytes: &[u8], issued: DateTime<Utc>) -> veraxiv_crypto::Result<Vec<u8>> {
            if self.mode == 3 { return Err(veraxiv_crypto::Error::Key); }
            let mut payload: Value = serde_json::from_slice(bytes).unwrap();
            if self.mode == 1 { payload["evidence_id"] = json!("other-evidence"); }
            if self.mode == 2 { payload["trust_class"] = json!("agent_asserted"); }
            let mut envelope = self.signer.sign(&serde_json::to_vec(&payload).unwrap(), issued)?;
            if self.mode == 4 { envelope[0] = b'!'; }
            Ok(envelope)
        }
    }
    fn checked_record(mode: u8, expired: bool) -> Result<Vec<u8>> {
        let (envelope, key) = signed_record(b"actual evidence content", "tenant-a");
        let payload = veraxiv_crypto::parse(&envelope).unwrap()["payload"].clone();
        let backend = RecordBackend { signer: LocalSigner::new(LocalSecret::Ed25519(SigningKey::from_bytes(&[41;32])), key, false).unwrap(), mode };
        let issued = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        store::checked_record_signature(&backend, &canonicalize_value(&payload).unwrap(), issued,
            if expired { Utc::now() - Duration::seconds(1) } else { issued + Duration::minutes(5) }, false)
    }
    #[test]
    fn record_custody_exact_signature_and_content_verify() {
        let envelope = checked_record(0, false).unwrap();
        let (_, key) = signed_record(b"actual evidence content", "tenant-a");
        assert!(VerifiedEvidence::verify(&envelope, b"actual evidence content", "tenant-a", &[key]).is_ok());
    }
    #[test]
    fn record_custody_substituted_record_id_refuses() { assert!(checked_record(1, false).is_err()); }
    #[test]
    fn record_custody_substituted_provenance_refuses() { assert!(checked_record(2, false).is_err()); }
    #[test]
    fn record_custody_backend_failure_refuses() { assert!(checked_record(3, false).is_err()); }
    #[test]
    fn record_custody_corrupt_envelope_refuses() { assert!(checked_record(4, false).is_err()); }
    #[test]
    fn record_custody_expired_publication_refuses() { assert!(checked_record(0, true).is_err()); }

    #[test]
    fn empty_root_is_sha256_of_empty_bytes() {
        assert_eq!(evidence_root(&[]).unwrap(), raw_digest(b""));
    }
    #[test]
    fn root_sorts_by_utf8_id_and_deduplicates_exact_records() {
        let a = entry("evidence-a", &raw_digest(b"a"), &raw_digest(b"record-a"));
        let b = entry("evidence-b", &raw_digest(b"b"), &raw_digest(b"record-b"));
        assert_eq!(
            evidence_root(&[a.clone(), b.clone(), a.clone()]).unwrap(),
            evidence_root(&[b, a]).unwrap()
        );
    }
    #[test]
    fn conflicting_duplicate_id_is_rejected() {
        let a = entry("same", &raw_digest(b"a"), &raw_digest(b"record-a"));
        let b = entry("same", &raw_digest(b"b"), &raw_digest(b"record-b"));
        assert_eq!(evidence_root(&[a, b]), Err(Error::Conflict));
    }
    #[test]
    fn evidence_root_changes_when_either_content_or_record_changes() {
        let base = entry("evidence-a", &raw_digest(b"a"), &raw_digest(b"record-a"));
        let content = entry(
            "evidence-a",
            &raw_digest(b"other"),
            &raw_digest(b"record-a"),
        );
        let record = entry(
            "evidence-a",
            &raw_digest(b"a"),
            &raw_digest(b"record-other"),
        );
        assert_ne!(
            evidence_root(std::slice::from_ref(&base)).unwrap(),
            evidence_root(&[content]).unwrap()
        );
        assert_ne!(
            evidence_root(std::slice::from_ref(&base)).unwrap(),
            evidence_root(&[record]).unwrap()
        );
    }
    #[test]
    fn freshness_distinguishes_stale_future_and_unavailable() {
        let now = DateTime::from_timestamp(1_000, 0).unwrap();
        assert_eq!(
            freshness(now, now + chrono::Duration::seconds(1), now, true),
            Freshness::Fresh
        );
        assert_eq!(
            freshness(now - chrono::Duration::seconds(2), now, now, true),
            Freshness::Stale
        );
        assert_eq!(
            freshness(
                now + chrono::Duration::seconds(1),
                now + chrono::Duration::seconds(2),
                now,
                true
            ),
            Freshness::NotYetObserved
        );
        assert_eq!(
            freshness(now, now + chrono::Duration::seconds(1), now, false),
            Freshness::Unavailable
        );
    }
    #[test]
    fn signed_record_requires_the_trusted_tenant_and_exact_content() {
        let content = b"signed source evidence";
        let (envelope, key) = signed_record(content, "tenant-a");
        let verified =
            VerifiedEvidence::verify(&envelope, content, "tenant-a", std::slice::from_ref(&key))
                .unwrap();
        assert_eq!(verified.evidence_id(), "evidence-1");
        assert_eq!(
            VerifiedEvidence::verify(&envelope, content, "tenant-b", std::slice::from_ref(&key)),
            Err(Error::Signature)
        );
        assert_eq!(
            VerifiedEvidence::verify(&envelope, b"changed", "tenant-a", &[key]),
            Err(Error::Digest)
        );
    }
    #[test]
    fn evidence_root_rejects_mixed_tenants_and_malformed_digest() {
        let a = entry(
            "evidence-a",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        );
        let mut b = entry("evidence-b", &a.content_digest, &a.record_digest);
        b.tenant_id = "tenant-b".into();
        assert_eq!(evidence_root(&[a.clone(), b]), Err(Error::Trust));
        let mut malformed = a;
        malformed.content_digest = "sha256:nope".into();
        assert_eq!(evidence_root(&[malformed]), Err(Error::Malformed));
    }
}
