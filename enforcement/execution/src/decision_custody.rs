//! Server-owned decision signer selection. No request-selected roots or fallback.
use crate::Error;
use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use std::path::Path;
use veraxiv_crypto::signing::ScopedSigner;
use veraxiv_crypto::{Algorithm, LocalSecret, LocalSigner, TrustedKey};
#[derive(Clone, Copy)]
pub enum Purpose {
    PolicyDecision,
    SqlReviewAudit,
    ExecutionAuthorization,
    HumanApproval,
    EvidenceCollector,
}
impl Purpose {
    fn kind(self) -> &'static str {
        match self {
            Self::PolicyDecision => "policy-decision",
            Self::SqlReviewAudit => "evidence-record",
            Self::ExecutionAuthorization => "execution-authorization",
            Self::HumanApproval => "approval-record",
            Self::EvidenceCollector => "evidence-record",
        }
    }
}
#[derive(Deserialize)]
#[serde(untagged)]
pub enum AuditSignerSelection {
    Local(LocalAuditSigner),
    Managed(ManagedAuditSigner),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalAuditSigner {
    tenant_id: String,
    issuer: String,
    key_id: String,
    seed_hex: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedAuditSigner {
    tenant_id: String,
    issuer: String,
    key_id: String,
    managed_signer_profile_path: String,
}
impl AuditSignerSelection {
    pub fn tenant(&self) -> &str {
        match self {
            Self::Local(v) => &v.tenant_id,
            Self::Managed(v) => &v.tenant_id,
        }
    }
    pub fn issuer(&self) -> &str {
        match self {
            Self::Local(v) => &v.issuer,
            Self::Managed(v) => &v.issuer,
        }
    }
    pub fn key_id(&self) -> &str {
        match self {
            Self::Local(v) => &v.key_id,
            Self::Managed(v) => &v.key_id,
        }
    }
    pub fn seed(&self) -> &str {
        match self {
            Self::Local(v) => &v.seed_hex,
            Self::Managed(_) => "",
        }
    }
    pub fn managed_profile(&self) -> Option<&Path> {
        match self {
            Self::Local(_) => None,
            Self::Managed(v) => Some(Path::new(&v.managed_signer_profile_path)),
        }
    }
}

pub struct DecisionCustody<'a> {
    pub purpose: Purpose,
    pub tenant: &'a str,
    pub issuer: &'a str,
    pub key_id: &'a str,
    pub seed_hex: &'a str,
    pub managed_profile: Option<&'a Path>,
    pub roots: &'a [TrustedKey],
    pub p256_enabled: bool,
    pub hosted: bool,
}

#[cfg(feature = "aws-kms")]
struct ProfilePinnedSigner {
    path: std::path::PathBuf,
    region: String,
    arn: String,
    inner: Box<dyn ScopedSigner>,
}
#[cfg(feature = "aws-kms")]
impl ProfilePinnedSigner {
    fn current(&self) -> veraxiv_crypto::Result<()> {
        let profile =
            veraxiv_local_policy_signer::managed_profile::ManagedProfile::read(&self.path)
                .map_err(|_| veraxiv_crypto::Error::Key)?;
        let selected = profile
            .matching_key(self.inner.trusted_key(), Utc::now())
            .map_err(|_| veraxiv_crypto::Error::Key)?;
        if profile.region != self.region || selected.key_arn != self.arn {
            return Err(veraxiv_crypto::Error::Key);
        }
        Ok(())
    }
}
#[cfg(feature = "aws-kms")]
impl ScopedSigner for ProfilePinnedSigner {
    fn trusted_key(&self) -> &TrustedKey {
        self.inner.trusted_key()
    }
    fn sign(&self, payload: &[u8], issued: DateTime<Utc>) -> veraxiv_crypto::Result<Vec<u8>> {
        self.current()?;
        let signed = self.inner.sign(payload, issued)?;
        self.current()?;
        Ok(signed)
    }
    fn sign_v2(&self, payload: &[u8], issued: DateTime<Utc>) -> veraxiv_crypto::Result<Vec<u8>> {
        self.current()?;
        let signed = self.inner.sign_v2(payload, issued)?;
        self.current()?;
        Ok(signed)
    }
}

#[cfg(all(test, feature = "aws-kms"))]
mod profile_reload_tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::{Value, json};
    use std::{
        fs,
        io::Write,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };
    struct Inner {
        signer: LocalSigner,
        calls: Arc<AtomicUsize>,
        alter: Option<(std::path::PathBuf, Value)>,
    }
    impl ScopedSigner for Inner {
        fn trusted_key(&self) -> &TrustedKey {
            self.signer.trusted_key()
        }
        fn sign(&self, raw: &[u8], now: DateTime<Utc>) -> veraxiv_crypto::Result<Vec<u8>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let result = self.signer.sign(raw, now)?;
            if let Some((path, value)) = &self.alter {
                fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
            }
            Ok(result)
        }
        fn sign_v2(&self, raw: &[u8], now: DateTime<Utc>) -> veraxiv_crypto::Result<Vec<u8>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let result = self.signer.sign_v2(raw, now)?;
            if let Some((path, value)) = &self.alter {
                fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
            }
            Ok(result)
        }
    }
    struct Fixture {
        root: std::path::PathBuf,
        path: std::path::PathBuf,
        profile: Value,
        signer: ProfilePinnedSigner,
        payload: Value,
        now: DateTime<Utc>,
        calls: Arc<AtomicUsize>,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
    fn fixture(alter_after: bool) -> Fixture {
        let root = std::env::temp_dir().join(format!(
            "vrx-custody-profile-{}",
            veraxiv_identity::store::fresh_id().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let path = root.join("profile.json");
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let secret = p256::ecdsa::SigningKey::from_bytes((&[89u8; 32]).into()).unwrap();
        let key = TrustedKey {
            tenant_id: "tenant-profile".into(),
            issuer: "profile-fixture".into(),
            kind: "log-checkpoint".into(),
            key_id: "profile-key".into(),
            algorithm: Algorithm::P256,
            public_key: secret
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
            not_before: now - chrono::Duration::days(1),
            not_after: now + chrono::Duration::days(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        let arn = "arn:aws:kms:us-east-1:111122223333:key/11111111-1111-4111-8111-111111111111"
            .to_owned();
        let stamp = |time: DateTime<Utc>| time.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let profile = json!({"schema_version":"1.0","tenant_id":key.tenant_id,"issuer":key.issuer,"region":"us-east-1","p256_enabled":true,"keys":[{"kind":key.kind,"key_id":key.key_id,"key_arn":arn,"public_key":URL_SAFE_NO_PAD.encode(&key.public_key),"not_before":stamp(key.not_before),"not_after":stamp(key.not_after),"retired_at":null,"invalid_from":null,"entire_history_invalid":false}]});
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(&serde_json::to_vec(&profile).unwrap())
            .unwrap();
        drop(file);
        let mut altered = profile.clone();
        altered["keys"][0]["entire_history_invalid"] = json!(true);
        let calls = Arc::new(AtomicUsize::new(0));
        let inner = Inner {
            signer: LocalSigner::new(LocalSecret::P256(secret), key.clone(), true).unwrap(),
            calls: calls.clone(),
            alter: alter_after.then(|| (path.clone(), altered)),
        };
        let signer = ProfilePinnedSigner {
            path: path.clone(),
            region: "us-east-1".into(),
            arn,
            inner: Box::new(inner),
        };
        let payload = json!({"schema_version":"1.0","tenant_id":key.tenant_id,"issuer":key.issuer,"kind":"log-checkpoint","key_id":key.key_id,"algorithm":"P256","issued_at":stamp(now),"log_id":"profile-log","timestamp":stamp(now),"tree_size":0,"root_hash":veraxiv_crypto::raw_digest(b"")});
        Fixture {
            root,
            path,
            profile,
            signer,
            payload,
            now,
            calls,
        }
    }
    fn sign(f: &Fixture) -> veraxiv_crypto::Result<Vec<u8>> {
        f.signer
            .sign(&veraxiv_crypto::canonicalize_value(&f.payload)?, f.now)
    }
    fn sign_v2(f: &Fixture) -> veraxiv_crypto::Result<Vec<u8>> {
        let payload = json!({"schema_version":"2.0","tenant_id":"tenant-profile",
            "issuer":"profile-fixture","kind":"log-checkpoint","key_id":"profile-key",
            "algorithm":"P256","issued_at":f.now.to_rfc3339_opts(chrono::SecondsFormat::Millis,true),
            "log_id":"profile-log-v2","tree_size":1,"root_hash":veraxiv_crypto::raw_digest(b"v2")});
        veraxiv_crypto::signing::sign_exact_v2(
            &f.signer,
            &veraxiv_crypto::canonicalize_value(&payload)?,
            f.now,
            true,
        )
    }
    #[test]
    fn custody_profile_current_root_releases_actual_checked_signature() {
        let f = fixture(false);
        let signed = sign(&f).unwrap();
        veraxiv_crypto::verify_envelope(
            &signed,
            "log-checkpoint",
            "tenant-profile",
            std::slice::from_ref(f.signer.trusted_key()),
            true,
        )
        .unwrap();
        assert_eq!(f.calls.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn custody_profile_current_root_releases_actual_checked_v2_signature() {
        let f = fixture(false);
        let signed = sign_v2(&f).unwrap();
        veraxiv_crypto::v2::verify_envelope(
            &signed,
            "log-checkpoint",
            "tenant-profile",
            std::slice::from_ref(f.signer.trusted_key()),
            true,
        )
        .unwrap();
        assert_eq!(f.calls.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn custody_profile_removal_prevents_backend_operation() {
        let f = fixture(false);
        fs::remove_file(&f.path).unwrap();
        assert!(sign(&f).is_err());
        assert_eq!(f.calls.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn custody_profile_invalidation_or_retirement_prevents_backend_operation() {
        for field in ["entire_history_invalid", "retired_at", "invalid_from"] {
            let f = fixture(false);
            let mut changed = f.profile.clone();
            changed["keys"][0][field] = if field == "entire_history_invalid" {
                json!(true)
            } else {
                json!(f.now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
            };
            fs::write(&f.path, serde_json::to_vec(&changed).unwrap()).unwrap();
            assert!(sign(&f).is_err());
            assert_eq!(f.calls.load(Ordering::SeqCst), 0);
        }
    }
    #[test]
    fn custody_profile_arn_rebinding_prevents_backend_operation() {
        let f = fixture(false);
        let mut changed = f.profile.clone();
        changed["keys"][0]["key_arn"] =
            json!("arn:aws:kms:us-east-1:111122223333:key/22222222-2222-4222-8222-222222222222");
        fs::write(&f.path, serde_json::to_vec(&changed).unwrap()).unwrap();
        assert!(sign(&f).is_err());
        assert_eq!(f.calls.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn custody_profile_change_during_backend_discards_signature() {
        let f = fixture(true);
        assert!(sign(&f).is_err());
        assert_eq!(f.calls.load(Ordering::SeqCst), 1);
    }
    #[test]
    fn custody_profile_change_during_v2_backend_discards_signature() {
        let f = fixture(true);
        assert!(sign_v2(&f).is_err());
        assert_eq!(f.calls.load(Ordering::SeqCst), 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn approval_custody_distinct_scope_and_hosted_refusal() {
        let seed = seed();
        let now = Utc::now();
        let mut key = root(now);
        key.kind = "approval-record".into();
        let keys = vec![key];
        let mut cfg = selection(&seed, &keys);
        cfg.purpose = Purpose::HumanApproval;
        assert_eq!(
            cfg.signer(now).unwrap().0.trusted_key().kind,
            "approval-record"
        );
        cfg.hosted = true;
        assert!(cfg.signer(now).is_err());
    }
    #[test]
    fn approval_custody_rejects_decision_root_reuse() {
        let seed = seed();
        let now = Utc::now();
        let keys = vec![root(now)];
        let mut cfg = selection(&seed, &keys);
        cfg.purpose = Purpose::HumanApproval;
        assert!(cfg.signer(now).is_err());
    }
    #[test]
    fn collector_custody_requires_independent_evidence_root() {
        let seed = seed();
        let now = Utc::now();
        let mut cfg = selection(&seed, &[]);
        cfg.purpose = Purpose::EvidenceCollector;
        assert!(cfg.signer(now).is_err());
    }
    #[test]
    fn collector_custody_rejects_policy_root() {
        let seed = seed();
        let now = Utc::now();
        let keys = vec![root(now)];
        let mut cfg = selection(&seed, &keys);
        cfg.purpose = Purpose::EvidenceCollector;
        assert!(cfg.signer(now).is_err());
    }
    #[test]
    fn collector_custody_matches_public_root_and_rejects_hosted_local() {
        let seed = seed();
        let now = Utc::now();
        let mut key = root(now);
        key.kind = "evidence-record".into();
        let keys = vec![key];
        let mut cfg = selection(&seed, &keys);
        cfg.purpose = Purpose::EvidenceCollector;
        assert_eq!(
            cfg.signer(now).unwrap().0.trusted_key().public_key,
            keys[0].public_key
        );
        cfg.hosted = true;
        assert!(cfg.signer(now).is_err());
    }
    #[test]
    fn authorization_custody_has_distinct_root_purpose_and_hosted_seed_refusal() {
        let seed = seed();
        let now = Utc::now();
        let mut key = root(now);
        key.kind = "execution-authorization".into();
        let keys = vec![key];
        let mut cfg = selection(&seed, &keys);
        cfg.purpose = Purpose::ExecutionAuthorization;
        let (signer, _) = cfg.signer(now).unwrap();
        assert_eq!(signer.trusted_key().kind, "execution-authorization");
        cfg.hosted = true;
        assert!(cfg.signer(now).is_err());
    }
    #[test]
    fn authorization_custody_cannot_reuse_policy_decision_root() {
        let seed = seed();
        let now = Utc::now();
        let keys = vec![root(now)];
        let mut cfg = selection(&seed, &keys);
        cfg.purpose = Purpose::ExecutionAuthorization;
        assert!(cfg.signer(now).is_err());
    }
    use serde_json::json;
    #[test]
    fn audit_custody_local_and_managed_configurations_have_disjoint_closed_shapes() {
        let local:AuditSignerSelection=serde_json::from_value(json!({"tenant_id":"tenant-custody","issuer":"audit","key_id":"audit-key","seed_hex":seed()})).unwrap();
        assert!(local.managed_profile().is_none());
        assert_eq!(local.seed().len(), 64);
        let managed:AuditSignerSelection=serde_json::from_value(json!({"tenant_id":"tenant-custody","issuer":"audit","key_id":"audit-key","managed_signer_profile_path":"/private/audit.json"})).unwrap();
        assert!(managed.seed().is_empty());
        assert_eq!(
            managed.managed_profile(),
            Some(Path::new("/private/audit.json"))
        );
        assert!(serde_json::from_value::<AuditSignerSelection>(json!({"tenant_id":"tenant-custody","issuer":"audit","key_id":"audit-key","seed_hex":seed(),"managed_signer_profile_path":"/private/audit.json"})).is_err());
    }
    #[test]
    fn audit_custody_unknown_authority_fields_and_identity_coercion_refuse() {
        for extra in ["roles", "authority", "p256_enabled"] {
            let mut value = json!({"tenant_id":"tenant-custody","issuer":"audit","key_id":"audit-key","seed_hex":seed()});
            value[extra] = json!(true);
            assert!(serde_json::from_value::<AuditSignerSelection>(value).is_err());
        }
        assert!(
            serde_json::from_value::<AuditSignerSelection>(
                json!({"tenant_id":12,"issuer":"audit","key_id":"audit-key","seed_hex":seed()})
            )
            .is_err()
        );
    }
    #[test]
    fn audit_custody_requires_independent_evidence_root_and_never_derives_one() {
        let seed = seed();
        let now = Utc::now();
        let mut cfg = selection(&seed, &[]);
        cfg.purpose = Purpose::SqlReviewAudit;
        assert!(cfg.signer(now).is_err());
    }
    #[test]
    fn audit_custody_cannot_reuse_decision_key_or_hosted_local_seed() {
        let seed = seed();
        let now = Utc::now();
        let roots = vec![root(now)];
        let mut cfg = selection(&seed, &roots);
        cfg.purpose = Purpose::SqlReviewAudit;
        assert!(cfg.signer(now).is_err());
        let mut key = root(now);
        key.kind = "evidence-record".into();
        let roots = vec![key];
        cfg.roots = &roots;
        cfg.hosted = true;
        assert!(cfg.signer(now).is_err());
    }
    #[test]
    fn audit_custody_local_selection_matches_exact_independent_evidence_history() {
        let seed = seed();
        let now = Utc::now();
        let mut key = root(now);
        key.kind = "evidence-record".into();
        let roots = vec![key];
        let mut cfg = selection(&seed, &roots);
        cfg.purpose = Purpose::SqlReviewAudit;
        let (signer, history) = cfg.signer(now).unwrap();
        assert_eq!(signer.trusted_key().kind, "evidence-record");
        assert_eq!(history[0].public_key, roots[0].public_key);
    }
    fn seed() -> String {
        "5b".repeat(32)
    }
    fn root(now: DateTime<Utc>) -> TrustedKey {
        let secret = SigningKey::from_bytes(&[91u8; 32]);
        TrustedKey {
            tenant_id: "tenant-custody".into(),
            issuer: "decision-custody".into(),
            kind: "policy-decision".into(),
            key_id: "decision-key".into(),
            algorithm: Algorithm::Ed25519,
            public_key: secret.verifying_key().as_bytes().to_vec(),
            not_before: now - chrono::Duration::days(1),
            not_after: now + chrono::Duration::days(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        }
    }
    fn selection<'a>(seed: &'a str, roots: &'a [TrustedKey]) -> DecisionCustody<'a> {
        DecisionCustody {
            purpose: Purpose::PolicyDecision,
            tenant: "tenant-custody",
            issuer: "decision-custody",
            key_id: "decision-key",
            seed_hex: seed,
            managed_profile: None,
            roots,
            p256_enabled: false,
            hosted: false,
        }
    }
    #[test]
    fn decision_custody_legacy_local_selection_retains_expected_public_key() {
        let seed = seed();
        let now = Utc::now();
        let (signer, roots) = selection(&seed, &[]).signer(now).unwrap();
        assert_eq!(roots.len(), 1);
        assert_eq!(signer.trusted_key().public_key, root(now).public_key);
        assert_eq!(roots[0].kind, "policy-decision");
    }
    #[test]
    fn decision_custody_independent_history_is_preserved_and_selected_exactly() {
        let seed = seed();
        let now = Utc::now();
        let keys = vec![root(now)];
        let (signer, roots) = selection(&seed, &keys).signer(now).unwrap();
        assert_eq!(signer.trusted_key().not_after, keys[0].not_after);
        assert_eq!(roots[0].public_key, keys[0].public_key);
    }
    #[test]
    fn decision_custody_hosted_local_and_ambiguous_backend_refuse() {
        let seed = seed();
        let now = Utc::now();
        let mut cfg = selection(&seed, &[]);
        cfg.hosted = true;
        assert!(cfg.signer(now).is_err());
        cfg.hosted = false;
        cfg.managed_profile = Some(Path::new("/private/not-read.json"));
        assert!(cfg.signer(now).is_err());
    }
    #[test]
    fn decision_custody_changed_root_tenant_kind_or_key_cannot_use_local_seed() {
        let seed = seed();
        let now = Utc::now();
        for field in ["tenant", "kind", "key", "public"] {
            let mut key = root(now);
            match field {
                "tenant" => key.tenant_id = "other-tenant".into(),
                "kind" => key.kind = "evidence-record".into(),
                "key" => key.key_id = "other-key".into(),
                _ => {
                    key.public_key = SigningKey::from_bytes(&[92u8; 32])
                        .verifying_key()
                        .as_bytes()
                        .to_vec()
                }
            };
            assert!(selection(&seed, &[key]).signer(now).is_err());
        }
    }
    #[test]
    fn decision_custody_retired_invalidated_and_expired_keys_refuse() {
        let seed = seed();
        let now = Utc::now();
        for field in ["retired", "invalidated", "expired", "history"] {
            let mut key = root(now);
            match field {
                "retired" => key.retired_at = Some(now),
                "invalidated" => key.invalid_from = Some(now),
                "expired" => key.not_after = now,
                _ => key.entire_history_invalid = true,
            };
            assert!(selection(&seed, &[key]).signer(now).is_err());
        }
    }
    #[test]
    fn decision_custody_remote_requires_independent_p256_root_and_no_seed() {
        let now = Utc::now();
        let mut cfg = selection("", &[]);
        cfg.managed_profile = Some(Path::new("/private/not-read.json"));
        cfg.hosted = true;
        assert!(cfg.signer(now).is_err());
        let keys = vec![root(now)];
        cfg.roots = &keys;
        cfg.p256_enabled = true;
        assert!(cfg.signer(now).is_err());
    }
}
impl DecisionCustody<'_> {
    pub fn signer(
        &self,
        now: DateTime<Utc>,
    ) -> Result<(Box<dyn ScopedSigner>, Vec<TrustedKey>), Error> {
        if self.tenant.is_empty()
            || self.issuer.is_empty()
            || self.key_id.is_empty()
            || (matches!(
                self.purpose,
                Purpose::SqlReviewAudit | Purpose::EvidenceCollector
            ) && self.roots.is_empty())
            || (self.managed_profile.is_some() && !self.seed_hex.is_empty())
            || (self.managed_profile.is_none() && (self.hosted || self.seed_hex.len() != 64))
        {
            return Err(Error::Configuration);
        }
        veraxiv_crypto::validate_history(self.roots).map_err(|_| Error::Configuration)?;
        if self
            .roots
            .iter()
            .any(|key| key.kind != self.purpose.kind() || key.tenant_id != self.tenant)
        {
            return Err(Error::Configuration);
        }
        let matching = self
            .roots
            .iter()
            .filter(|key| key.issuer == self.issuer && key.key_id == self.key_id)
            .collect::<Vec<_>>();
        if self.managed_profile.is_some() {
            if !self.p256_enabled || matching.len() != 1 || matching[0].algorithm != Algorithm::P256
            {
                return Err(Error::Configuration);
            }
            let key = matching[0];
            veraxiv_crypto::signing::validate_signing_key(key, now, self.p256_enabled)
                .map_err(|_| Error::Configuration)?;
            #[cfg(feature = "aws-kms")]
            {
                let profile = veraxiv_local_policy_signer::managed_profile::ManagedProfile::read(
                    self.managed_profile.unwrap(),
                )
                .map_err(|_| Error::Configuration)?;
                let arn = profile
                    .matching_key(key, now)
                    .map_err(|_| Error::Configuration)?
                    .key_arn
                    .clone();
                let region = profile.region.clone();
                let signer = profile.signer(key, now).map_err(|_| Error::Configuration)?;
                return Ok((
                    Box::new(ProfilePinnedSigner {
                        path: self.managed_profile.unwrap().to_path_buf(),
                        region,
                        arn,
                        inner: Box::new(signer),
                    }),
                    self.roots.to_vec(),
                ));
            }
            #[cfg(not(feature = "aws-kms"))]
            {
                return Err(Error::Configuration);
            }
        }
        if self.seed_hex.bytes().any(|byte| !byte.is_ascii_hexdigit()) {
            return Err(Error::Configuration);
        }
        let mut seed = [0u8; 32];
        for (index, slot) in seed.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&self.seed_hex[index * 2..index * 2 + 2], 16)
                .map_err(|_| Error::Configuration)?;
        }
        let secret = SigningKey::from_bytes(&seed);
        seed.fill(0);
        let key = if self.roots.is_empty() {
            TrustedKey {
                tenant_id: self.tenant.into(),
                issuer: self.issuer.into(),
                kind: self.purpose.kind().into(),
                key_id: self.key_id.into(),
                algorithm: Algorithm::Ed25519,
                public_key: secret.verifying_key().as_bytes().to_vec(),
                not_before: now - chrono::Duration::days(365),
                not_after: now + chrono::Duration::days(365),
                retired_at: None,
                invalid_from: None,
                entire_history_invalid: false,
            }
        } else {
            if matching.len() != 1 {
                return Err(Error::Configuration);
            }
            matching[0].clone()
        };
        veraxiv_crypto::signing::validate_signing_key(&key, now, false)
            .map_err(|_| Error::Configuration)?;
        let signer = LocalSigner::new(LocalSecret::Ed25519(secret), key.clone(), false)
            .map_err(|_| Error::Configuration)?;
        let roots = if self.roots.is_empty() {
            vec![key]
        } else {
            self.roots.to_vec()
        };
        Ok((Box::new(signer), roots))
    }
}
