//! Controlled local P256 custody fixtures; signatures are not live role authority.
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use p256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};
use serde_json::json;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use veraxiv_crypto::{
    Algorithm, Error, TrustedKey,
    console_access::RequestedRole,
    console_access_witness::{Change, KIND, Witness, WitnessSigner, verify},
    signing::P256SigningBackend,
};
struct Backend {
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
        let secret =
            SigningKey::from_bytes((&[if self.mode == 4 { 96u8 } else { 95u8 }; 32]).into())
                .unwrap();
        let signature: Signature = secret.sign_prehash(&digest).map_err(|_| Error::Signature)?;
        Ok(signature.to_der().as_bytes().to_vec())
    }
}
fn fixture() -> (Witness, TrustedKey, DateTime<Utc>) {
    let now = DateTime::from_timestamp(Utc::now().timestamp(), 0).unwrap();
    let date = |at: DateTime<Utc>| at.to_rfc3339_opts(SecondsFormat::Millis, true);
    let key = TrustedKey {
        tenant_id: "tenant-a".into(),
        issuer: "identity-a".into(),
        kind: KIND.into(),
        key_id: "roles-a".into(),
        algorithm: Algorithm::P256,
        public_key: SigningKey::from_bytes((&[95u8; 32]).into())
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
        issued_at: date(now),
        event_id: "00000000-0000-4000-8000-000000000001".into(),
        actor_principal_id: "owner-a".into(),
        target_principal_id: "member-a".into(),
        role: RequestedRole::ConsoleReader,
        operation: Change::Grant,
        previous_grant: "NONE".into(),
        next_grant: "00000000-0000-4000-8000-000000000002".into(),
        grant_ordinal: 1,
        grant_expires_at: Some(date(now + Duration::hours(1))),
        request_digest: format!("sha256:{}", "a".repeat(64)),
        authentication_issuer: "https://identity.example.test".into(),
        authentication_time: date(now),
        authentication_valid_until: date(now + Duration::seconds(60)),
        authentication_tag: format!("sha256:{}", "b".repeat(64)),
    };
    (witness, key, now)
}
fn backend(calls: Arc<AtomicUsize>, mode: u8) -> Box<dyn P256SigningBackend> {
    Box::new(Backend { calls, mode })
}
#[test]
fn console_custody_actual_p256_role_witness_verifies_exact_subject_and_expiry() {
    let (witness, key, now) = fixture();
    let calls = Arc::new(AtomicUsize::new(0));
    let signer = WitnessSigner::from_backend(backend(calls.clone(), 0), key.clone(), true).unwrap();
    let signed = signer.sign(&witness, now).unwrap();
    let checked = verify(&signed, "tenant-a", &[key], true).unwrap();
    assert_eq!(checked.target_principal_id, witness.target_principal_id);
    assert_eq!(checked.grant_expires_at, witness.grant_expires_at);
    assert_eq!(checked.role, RequestedRole::ConsoleReader);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
#[test]
fn console_custody_backend_outage_bad_der_wrong_digest_and_key_refuse() {
    for mode in 1..=4 {
        let (witness, key, now) = fixture();
        let calls = Arc::new(AtomicUsize::new(0));
        let signer = WitnessSigner::from_backend(backend(calls.clone(), mode), key, true).unwrap();
        assert!(signer.sign(&witness, now).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
#[test]
fn console_custody_metadata_substitution_never_calls_backend() {
    for field in ["tenant_id", "issuer", "key_id", "kind"] {
        let (witness, key, now) = fixture();
        let mut value = serde_json::to_value(&witness).unwrap();
        value[field] = json!("substituted");
        let calls = Arc::new(AtomicUsize::new(0));
        let signer = WitnessSigner::from_backend(backend(calls.clone(), 0), key, true).unwrap();
        assert!(
            signer
                .sign(&serde_json::from_value(value).unwrap(), now)
                .is_err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}
#[test]
fn console_custody_expired_authentication_and_invalid_grant_bounds_refuse() {
    for mode in 0..2 {
        let (mut witness, key, now) = fixture();
        if mode == 0 {
            witness.authentication_valid_until = witness.issued_at.clone();
        } else {
            witness.grant_expires_at =
                Some((now + Duration::seconds(1)).to_rfc3339_opts(SecondsFormat::Millis, true));
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let signer = WitnessSigner::from_backend(backend(calls.clone(), 0), key, true).unwrap();
        assert!(signer.sign(&witness, now).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}
#[test]
fn console_custody_retired_invalidated_and_expired_root_refuse() {
    for mode in 0..3 {
        let (witness, mut key, now) = fixture();
        match mode {
            0 => key.retired_at = Some(now),
            1 => key.invalid_from = Some(now),
            _ => key.not_after = now,
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let signer = WitnessSigner::from_backend(backend(calls.clone(), 0), key, true).unwrap();
        assert!(signer.sign(&witness, now).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}
#[test]
fn console_custody_wrong_purpose_and_disabled_p256_refuse() {
    let (_, key, _) = fixture();
    let calls = Arc::new(AtomicUsize::new(0));
    assert!(WitnessSigner::from_backend(backend(calls.clone(), 0), key.clone(), false).is_err());
    let mut wrong = key;
    wrong.kind = "runtime-configuration-change".into();
    assert!(WitnessSigner::from_backend(backend(calls.clone(), 0), wrong, true).is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
