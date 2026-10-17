use chrono::{Duration, TimeZone, Utc};
use serde_json::json;
use veraxiv_crypto::{
    Algorithm, TrustedKey,
    organization_retirement_witness::{self as retirement, Witness, WitnessSigner},
};
fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 10, 12, 0, 0, 0).unwrap()
}
fn fixture(algorithm: Algorithm) -> (Witness, TrustedKey, [u8; 32]) {
    let seed = [91; 32];
    let public_key = match algorithm {
        Algorithm::Ed25519 => ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .as_bytes()
            .to_vec(),
        Algorithm::P256 => p256::ecdsa::SigningKey::from_bytes((&seed).into())
            .unwrap()
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
    };
    let key = TrustedKey {
        tenant_id: "tenant-a".into(),
        issuer: "directory-authority".into(),
        kind: retirement::KIND.into(),
        key_id: "retirement-key".into(),
        algorithm,
        public_key,
        not_before: now() - Duration::days(1),
        not_after: now() + Duration::days(1),
        retired_at: None,
        invalid_from: None,
        entire_history_invalid: false,
    };
    let request = json!({"schema_version":"1.0","tenant_id":"tenant-a","organization_id":"org-a","expected_version":2,"idempotency_key":"retire-intent"});
    let request_digest =
        veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(&request).unwrap());
    let witness=serde_json::from_value(json!({"schema_version":"1.0","kind":retirement::KIND,"tenant_id":"tenant-a","issuer":"directory-authority","key_id":"retirement-key","algorithm":algorithm,"issued_at":"2026-10-12T00:00:00.000Z","event_id":"retirement-event","actor_principal_id":"human-admin","actor_identity_issuer":"https://identity.example","actor_identity_subject":"original-human","organization_id":"org-a","operation":"RETIRE","previous_version":2,"version":3,"previous_generation":8,"identity_generation":9,"revoked_principals":4,"request_digest":request_digest,"authentication_time":"2026-10-11T23:59:50.000Z","authentication_valid_until":"2026-10-12T00:01:00.000Z","authentication_tag":format!("sha256:{}","a".repeat(64)),"request":request,"workload_authority":"NONE"})).unwrap();
    (witness, key, seed)
}
#[test]
fn both_algorithms_verify_exact_terminal_human_directory_facts() {
    for algorithm in [Algorithm::Ed25519, Algorithm::P256] {
        let (witness, key, seed) = fixture(algorithm);
        let raw = WitnessSigner::from_secret_bytes(&seed, key.clone(), true)
            .unwrap()
            .sign(&witness, now())
            .unwrap();
        let facts = retirement::verify(&raw, "tenant-a", &[key], true).unwrap();
        assert_eq!(facts.actor_identity_subject, "original-human");
        assert_eq!(facts.previous_version, 2);
        assert_eq!(facts.version, 3);
        assert_eq!(facts.identity_generation, 9);
        assert_eq!(facts.revoked_principals, 4);
        assert_eq!(facts.workload_authority, "NONE");
    }
}
#[test]
fn signature_binds_actor_org_request_version_generation_and_actual_revocation_count() {
    let (witness, key, seed) = fixture(Algorithm::Ed25519);
    let raw = WitnessSigner::from_secret_bytes(&seed, key.clone(), false)
        .unwrap()
        .sign(&witness, now())
        .unwrap();
    for (field, value) in [
        ("actor_identity_subject", json!("other-human")),
        ("organization_id", json!("other-org")),
        ("version", json!(4)),
        ("identity_generation", json!(10)),
        ("revoked_principals", json!(8)),
        (
            "authentication_tag",
            json!(format!("sha256:{}", "b".repeat(64))),
        ),
    ] {
        let mut changed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        changed["payload"][field] = value;
        assert!(
            retirement::verify(
                &serde_json::to_vec(&changed).unwrap(),
                "tenant-a",
                std::slice::from_ref(&key),
                false
            )
            .is_err()
        );
    }
}
#[test]
fn exact_closed_request_digest_and_terminal_operation_are_required() {
    let (mut witness, _, _) = fixture(Algorithm::Ed25519);
    witness.request["roles"] = json!(["identity_admin"]);
    assert!(witness.validate().is_err());
    let (mut witness, _, _) = fixture(Algorithm::Ed25519);
    witness.request["idempotency_key"] = json!("other-key");
    assert!(witness.validate().is_err());
    let (mut witness, _, _) = fixture(Algorithm::Ed25519);
    witness.operation = "REACTIVATE".into();
    assert!(witness.validate().is_err());
    witness.operation = "RETIRE".into();
    witness.workload_authority = "ALLOW".into();
    assert!(witness.validate().is_err());
}
#[test]
fn stale_or_future_authentication_and_unsafe_generation_cannot_be_signed() {
    for field in ["authentication_time", "authentication_valid_until"] {
        let (mut witness, key, seed) = fixture(Algorithm::Ed25519);
        if field == "authentication_time" {
            witness.authentication_time = "2026-10-12T00:00:01.000Z".into();
        } else {
            witness.authentication_valid_until = witness.issued_at.clone();
        }
        assert!(
            WitnessSigner::from_secret_bytes(&seed, key, false)
                .unwrap()
                .sign(&witness, now())
                .is_err()
        );
    }
    let (mut witness, _, _) = fixture(Algorithm::Ed25519);
    witness.previous_generation = 9_007_199_254_740_991;
    witness.identity_generation = witness.previous_generation + 1;
    assert!(witness.validate().is_err());
}
#[test]
fn kind_tenant_invalidated_key_and_disabled_p256_cannot_accept_a_retirement() {
    for algorithm in [Algorithm::Ed25519, Algorithm::P256] {
        let (witness, key, seed) = fixture(algorithm);
        let raw = WitnessSigner::from_secret_bytes(&seed, key.clone(), true)
            .unwrap()
            .sign(&witness, now())
            .unwrap();
        assert!(
            retirement::verify(&raw, "other-tenant", std::slice::from_ref(&key), true).is_err()
        );
        let mut bad = key.clone();
        bad.entire_history_invalid = true;
        assert!(retirement::verify(&raw, "tenant-a", &[bad], true).is_err());
        let mut wrong = key.clone();
        wrong.kind = "policy-decision".into();
        assert!(retirement::verify(&raw, "tenant-a", &[wrong], true).is_err());
        if algorithm == Algorithm::P256 {
            assert!(retirement::verify(&raw, "tenant-a", &[key], false).is_err());
        }
    }
}
#[test]
fn duplicate_extra_or_oversized_envelopes_never_return_retirement_facts() {
    let (witness, key, seed) = fixture(Algorithm::Ed25519);
    let raw = WitnessSigner::from_secret_bytes(&seed, key.clone(), false)
        .unwrap()
        .sign(&witness, now())
        .unwrap();
    let duplicate = String::from_utf8(raw.clone()).unwrap().replacen(
        "\"payload\":",
        "\"payload\":{},\"payload\":",
        1,
    );
    assert!(
        retirement::verify(
            duplicate.as_bytes(),
            "tenant-a",
            std::slice::from_ref(&key),
            false
        )
        .is_err()
    );
    let mut value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    value["payload"]["role"] = json!("access_admin");
    assert!(
        retirement::verify(
            &serde_json::to_vec(&value).unwrap(),
            "tenant-a",
            std::slice::from_ref(&key),
            false
        )
        .is_err()
    );
    assert!(retirement::verify(&vec![b' '; 16385], "tenant-a", &[key], false).is_err());
}
// Controlled remote-boundary fixtures use local keys; not AWS or active owner authority.
struct CustodyBackend {
    calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    mode: u8,
}
impl veraxiv_crypto::signing::P256SigningBackend for CustodyBackend {
    fn sign_digest(&self, mut digest: [u8; 32]) -> veraxiv_crypto::Result<Vec<u8>> {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.mode == 1 {
            return Err(veraxiv_crypto::Error::Signature);
        }
        if self.mode == 2 {
            return Ok(vec![1; 81]);
        }
        if self.mode == 3 {
            digest[0] ^= 1;
        }
        let secret = p256::ecdsa::SigningKey::from_bytes(
            (&[if self.mode == 4 { 92u8 } else { 91u8 }; 32]).into(),
        )
        .unwrap();
        let signature: p256::ecdsa::Signature = secret
            .sign_prehash(&digest)
            .map_err(|_| veraxiv_crypto::Error::Signature)?;
        Ok(signature.to_der().as_bytes().to_vec())
    }
}
fn custody_backend(
    mode: u8,
) -> (
    Box<dyn veraxiv_crypto::signing::P256SigningBackend>,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    (
        Box::new(CustodyBackend {
            calls: calls.clone(),
            mode,
        }),
        calls,
    )
}

#[test]
fn managed_retirement_signature_preserves_exact_terminal_human_and_revocation_facts() {
    let (witness, key, _) = fixture(Algorithm::P256);
    let (backend, calls) = custody_backend(0);
    let signed = WitnessSigner::from_backend(backend, key.clone(), true)
        .unwrap()
        .sign(&witness, now())
        .unwrap();
    let checked = retirement::verify(&signed, "tenant-a", &[key.clone()], true).unwrap();
    assert_eq!(checked.actor_identity_subject, "original-human");
    assert_eq!(checked.revoked_principals, 4);
    assert_eq!(checked.workload_authority, "NONE");
    for (field, changed) in [
        ("actor_identity_subject", json!("foreign-human")),
        ("revoked_principals", json!(0)),
    ] {
        let mut value: serde_json::Value = serde_json::from_slice(&signed).unwrap();
        value["payload"][field] = changed;
        assert!(
            retirement::verify(
                &serde_json::to_vec(&value).unwrap(),
                "tenant-a",
                &[key.clone()],
                true
            )
            .is_err()
        );
    }
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}
#[test]
fn managed_retirement_backend_outage_bad_der_digest_and_key_refuse() {
    for mode in 1..=4 {
        let (witness, key, _) = fixture(Algorithm::P256);
        let (backend, calls) = custody_backend(mode);
        assert!(
            WitnessSigner::from_backend(backend, key, true)
                .unwrap()
                .sign(&witness, now())
                .is_err()
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
#[test]
fn managed_retirement_metadata_and_scope_substitution_refuse_before_backend() {
    for (field, changed) in [
        ("tenant_id", json!("tenant-b")),
        ("key_id", json!("other-key")),
        ("kind", json!("console-root-bootstrap")),
        ("identity_generation", json!(10)),
    ] {
        let (witness, key, _) = fixture(Algorithm::P256);
        let mut value = serde_json::to_value(witness).unwrap();
        value[field] = changed;
        let (backend, calls) = custody_backend(0);
        assert!(
            WitnessSigner::from_backend(backend, key, true)
                .unwrap()
                .sign(&serde_json::from_value(value).unwrap(), now())
                .is_err()
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
#[test]
fn managed_retirement_expired_authentication_and_reactivation_refuse_before_backend() {
    for mode in 0..2 {
        let (mut witness, key, _) = fixture(Algorithm::P256);
        if mode == 0 {
            witness.authentication_valid_until = witness.issued_at.clone()
        } else {
            witness.operation = "REACTIVATE".into()
        }
        let (backend, calls) = custody_backend(0);
        assert!(
            WitnessSigner::from_backend(backend, key, true)
                .unwrap()
                .sign(&witness, now())
                .is_err()
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
#[test]
fn managed_retirement_retired_invalidated_and_expired_key_refuse() {
    for mode in 0..3 {
        let (witness, mut key, _) = fixture(Algorithm::P256);
        match mode {
            0 => key.retired_at = Some(now()),
            1 => key.invalid_from = Some(now()),
            _ => key.not_after = now(),
        };
        let (backend, calls) = custody_backend(0);
        assert!(
            WitnessSigner::from_backend(backend, key, true)
                .unwrap()
                .sign(&witness, now())
                .is_err()
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
#[test]
fn managed_retirement_wrong_purpose_and_disabled_curve_refuse() {
    for mode in 0..2 {
        let (_, mut key, _) = fixture(Algorithm::P256);
        if mode == 1 {
            key.kind = "console-root-bootstrap".into()
        }
        let (backend, calls) = custody_backend(0);
        assert!(WitnessSigner::from_backend(backend, key, mode == 1).is_err());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
