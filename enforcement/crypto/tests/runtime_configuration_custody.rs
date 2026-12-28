//! Actual typed P256 signatures with controlled local backends, not AWS evidence.
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use p256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};
use serde_json::json;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use veraxiv_crypto::{
    Algorithm, Error, TrustedKey,
    runtime_configuration::RuntimeProfile,
    runtime_configuration_witness::{KIND, Witness, WitnessSigner, verify},
    signing::P256SigningBackend,
};

struct Backend {
    secret: SigningKey,
    calls: Arc<AtomicUsize>,
    mode: u8,
}
impl P256SigningBackend for Backend {
    fn sign_digest(&self, mut digest: [u8; 32]) -> veraxiv_crypto::Result<Vec<u8>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.mode == 1 {
            return Err(Error::Signature);
        }
        if self.mode == 2 {
            return Ok(vec![1; 81]);
        }
        if self.mode == 3 {
            digest[0] ^= 1;
        }
        let signature: Signature = self
            .secret
            .sign_prehash(&digest)
            .map_err(|_| Error::Signature)?;
        Ok(signature.to_der().as_bytes().to_vec())
    }
}
fn fixture() -> (Witness, TrustedKey, DateTime<Utc>) {
    let now = DateTime::from_timestamp(Utc::now().timestamp(), 0).unwrap();
    let format = |at: DateTime<Utc>| at.to_rfc3339_opts(SecondsFormat::Millis, true);
    let profile:RuntimeProfile=serde_json::from_value(json!({"schema_version":"1.0","tenant_id":"tenant-a","profile_id":"postgres-a","category":"TARGET_ADAPTER","implementation":"POSTGRES_NATIVE","runtime_identity":"runner-a","managed_target_reference":"target-a","provider_id":null,"provider_model":null,"provider_version":null,"allowed_credential_references":[],"allow_no_credential":true})).unwrap();
    let profile_digest = profile.digest().unwrap();
    let configuration=serde_json::from_value(json!({"schema_version":"1.0","tenant_id":"tenant-a","profile_id":"postgres-a","expected_revision":0,"expected_profile_digest":profile_digest,"idempotency_key":"settings-a","enabled":true,"credential_reference":null,"model":null,"target":{"managed_target_reference":"target-a"}})).unwrap();
    let request_digest = veraxiv_crypto::raw_digest(
        &veraxiv_crypto::canonicalize_value(&serde_json::to_value(&configuration).unwrap())
            .unwrap(),
    );
    let key = TrustedKey {
        tenant_id: "tenant-a".into(),
        issuer: "identity-a".into(),
        kind: KIND.into(),
        key_id: "runtime-a".into(),
        algorithm: Algorithm::P256,
        public_key: SigningKey::from_bytes((&[91u8; 32]).into())
            .unwrap()
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
        not_before: now - Duration::days(1),
        not_after: now + Duration::days(1),
        retired_at: None,
        invalid_from: None,
        entire_history_invalid: false,
    };
    let witness = Witness {
        schema_version: "1.0".into(),
        kind: KIND.into(),
        tenant_id: key.tenant_id.clone(),
        issuer: key.issuer.clone(),
        key_id: key.key_id.clone(),
        algorithm: Algorithm::P256,
        issued_at: format(now),
        event_id: "00000000-0000-4000-8000-000000000001".into(),
        actor_principal_id: "operator-a".into(),
        profile,
        profile_digest,
        revision: 1,
        previous_revision: 0,
        request_digest,
        configuration,
        authentication_issuer: "https://identity.example.test".into(),
        authentication_time: format(now - Duration::seconds(1)),
        authentication_valid_until: format(now + Duration::seconds(60)),
        authentication_tag: format!("sha256:{}", "a".repeat(64)),
    };
    (witness, key, now)
}
fn backend(mode: u8, wrong_key: bool, calls: Arc<AtomicUsize>) -> Box<dyn P256SigningBackend> {
    Box::new(Backend {
        secret: SigningKey::from_bytes((&[if wrong_key { 92u8 } else { 91u8 }; 32]).into())
            .unwrap(),
        calls,
        mode,
    })
}
#[test]
fn runtime_custody_actual_p256_witness_verifies_exact_configuration() {
    let (witness, key, now) = fixture();
    let calls = Arc::new(AtomicUsize::new(0));
    let signer =
        WitnessSigner::from_backend(backend(0, false, calls.clone()), key.clone(), true).unwrap();
    let signed = signer.sign(&witness, now).unwrap();
    let checked = verify(&signed, "tenant-a", &[key], true).unwrap();
    assert_eq!(checked.request_digest, witness.request_digest);
    assert_eq!(checked.profile_digest, witness.profile_digest);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
#[test]
fn runtime_custody_outage_oversize_and_wrong_digest_have_no_fallback() {
    for mode in [1, 2, 3] {
        let (witness, key, now) = fixture();
        let calls = Arc::new(AtomicUsize::new(0));
        let signer =
            WitnessSigner::from_backend(backend(mode, false, calls.clone()), key, true).unwrap();
        assert!(signer.sign(&witness, now).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
#[test]
fn runtime_custody_wrong_backend_key_refuses() {
    let (witness, key, now) = fixture();
    let calls = Arc::new(AtomicUsize::new(0));
    let signer = WitnessSigner::from_backend(backend(0, true, calls.clone()), key, true).unwrap();
    assert!(signer.sign(&witness, now).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
#[test]
fn runtime_custody_metadata_substitution_refuses_before_backend() {
    for field in ["tenant_id", "issuer", "key_id", "kind", "request_digest"] {
        let (witness, key, now) = fixture();
        let mut value = serde_json::to_value(&witness).unwrap();
        value[field] = json!("substituted");
        let changed: Witness = serde_json::from_value(value).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let signer =
            WitnessSigner::from_backend(backend(0, false, calls.clone()), key, true).unwrap();
        assert!(signer.sign(&changed, now).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}
#[test]
fn runtime_custody_retirement_invalidation_expiry_refuse_before_backend() {
    for mode in 0..3 {
        let (witness, mut key, now) = fixture();
        match mode {
            0 => key.retired_at = Some(now),
            1 => key.invalid_from = Some(now),
            _ => key.not_after = now,
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let signer =
            WitnessSigner::from_backend(backend(0, false, calls.clone()), key, true).unwrap();
        assert!(signer.sign(&witness, now).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}
#[test]
fn runtime_custody_wrong_purpose_and_disabled_curve_refuse_construction() {
    let (_, key, _) = fixture();
    let calls = Arc::new(AtomicUsize::new(0));
    assert!(
        WitnessSigner::from_backend(backend(0, false, calls.clone()), key.clone(), false).is_err()
    );
    let mut wrong = key;
    wrong.kind = "approval-record".into();
    assert!(WitnessSigner::from_backend(backend(0, false, calls.clone()), wrong, true).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
