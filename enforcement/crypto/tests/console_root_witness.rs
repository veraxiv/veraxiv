use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{TimeZone, Utc};
use serde_json::{Value, json};
use veraxiv_crypto::{
    Algorithm, TrustedKey,
    console_root_witness::{self as roots, Request, Witness, WitnessSigner},
};
fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 10, 12, 0, 0, 0).unwrap()
}
fn fixture(algorithm: Algorithm) -> (Witness, TrustedKey, [u8; 32]) {
    let seed = [42; 32];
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
        issuer: "private-root".into(),
        kind: roots::KIND.into(),
        key_id: "root-key".into(),
        algorithm,
        public_key,
        not_before: now() - chrono::Duration::days(1),
        not_after: now() + chrono::Duration::days(1),
        retired_at: None,
        invalid_from: None,
        entire_history_invalid: false,
    };
    let request = Request {
        schema_version: "1.0".into(),
        tenant_id: "tenant-a".into(),
        principal_id: "human-a".into(),
        expected_generation: 2,
        idempotency_key: "first-root".into(),
    };
    let digest = veraxiv_crypto::raw_digest(
        &veraxiv_crypto::canonicalize_value(&serde_json::to_value(&request).unwrap()).unwrap(),
    );
    let witness = Witness {
        schema_version: "1.0".into(),
        kind: roots::KIND.into(),
        tenant_id: "tenant-a".into(),
        issuer: "private-root".into(),
        key_id: "root-key".into(),
        algorithm,
        issued_at: "2026-10-12T00:00:00.000Z".into(),
        event_id: "root-event-a".into(),
        principal_id: "human-a".into(),
        organization_id: "organization-a".into(),
        identity_issuer: "https://identity.invalid/realm".into(),
        identity_subject: "original-subject".into(),
        roles: roots::ROLES.iter().map(|role| role.to_string()).collect(),
        previous_generation: 2,
        identity_generation: 3,
        request_digest: digest,
        authentication_time: "2026-10-11T23:59:00.000Z".into(),
        authentication_valid_until: "2026-10-12T00:01:00.000Z".into(),
        authentication_tag: format!("sha256:{}", "a".repeat(64)),
        request,
    };
    (witness, key, seed)
}
fn signed() -> (Vec<u8>, TrustedKey) {
    let (witness, key, seed) = fixture(Algorithm::Ed25519);
    let raw = WitnessSigner::from_secret_bytes(&seed, key.clone(), false)
        .unwrap()
        .sign(&witness, now())
        .unwrap();
    (raw, key)
}
#[test]
fn ed25519_signature_is_bound_to_exact_tenant_principal_request_and_original_subject() {
    let (raw, key) = signed();
    let verified = roots::verify(&raw, "tenant-a", &[key.clone()], false).unwrap();
    assert_eq!(verified.identity_subject, "original-subject");
    assert_eq!(verified.request.expected_generation, 2);
    assert!(roots::verify(&raw, "tenant-b", &[key], false).is_err());
    for (field, value) in [
        ("principal_id", json!("other-human")),
        ("identity_subject", json!("other-subject")),
        ("organization_id", json!("other-org")),
        (
            "request_digest",
            json!(format!("sha256:{}", "b".repeat(64))),
        ),
    ] {
        let (_, key) = signed();
        let mut envelope: Value = serde_json::from_slice(&raw).unwrap();
        envelope["payload"][field] = value;
        assert!(
            roots::verify(
                &serde_json::to_vec(&envelope).unwrap(),
                "tenant-a",
                &[key],
                false
            )
            .is_err()
        );
    }
}
#[test]
fn signature_matches_independent_domain_prefixed_original_bytes() {
    let (raw, key) = signed();
    let value: Value = serde_json::from_slice(&raw).unwrap();
    let mut bytes = b"veraxiv:console-root-bootstrap:v1\0".to_vec();
    bytes.extend(veraxiv_crypto::canonicalize_value(&value["payload"]).unwrap());
    let public =
        ed25519_dalek::VerifyingKey::from_bytes(key.public_key.as_slice().try_into().unwrap())
            .unwrap();
    let signature = ed25519_dalek::Signature::from_slice(
        &URL_SAFE_NO_PAD
            .decode(value["signature"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    public.verify_strict(&bytes, &signature).unwrap();
    bytes[8] ^= 1;
    assert!(public.verify_strict(&bytes, &signature).is_err());
}
#[test]
fn root_statement_cannot_expand_roles_or_use_another_administrative_kind() {
    for (field, changed) in [
        (
            "roles",
            json!(["access_admin", "console_reader", "policy_publisher"]),
        ),
        ("roles", json!(["console_reader", "access_admin"])),
        ("kind", json!("console-access-change")),
        ("kind", json!("runtime-configuration-change")),
        ("identity_generation", json!(4)),
    ] {
        let (witness, key, seed) = fixture(Algorithm::Ed25519);
        let mut value = serde_json::to_value(witness).unwrap();
        value[field] = changed;
        let altered: Witness = serde_json::from_value(value).unwrap();
        assert!(
            WitnessSigner::from_secret_bytes(&seed, key, false)
                .unwrap()
                .sign(&altered, now())
                .is_err()
        );
    }
}
#[test]
fn stale_future_or_overlong_authentication_is_not_signed() {
    for (field, changed) in [
        (
            "authentication_valid_until",
            json!("2026-10-12T00:00:00.000Z"),
        ),
        ("authentication_time", json!("2026-10-12T00:00:01.000Z")),
        (
            "authentication_valid_until",
            json!("2026-10-12T00:20:00.000Z"),
        ),
        ("issued_at", json!("2026-10-12T00:00:00.001Z")),
    ] {
        let (witness, key, seed) = fixture(Algorithm::Ed25519);
        let mut value = serde_json::to_value(witness).unwrap();
        value[field] = changed;
        let altered: Witness = serde_json::from_value(value).unwrap();
        assert!(
            WitnessSigner::from_secret_bytes(&seed, key, false)
                .unwrap()
                .sign(&altered, now())
                .is_err()
        );
    }
}
#[test]
fn key_history_revocation_wrong_kind_and_secret_substitution_fail() {
    let (raw, key) = signed();
    for variant in 0..4 {
        let mut changed = key.clone();
        match variant {
            0 => changed.entire_history_invalid = true,
            1 => changed.invalid_from = Some(now()),
            2 => changed.kind = "console-access-change".into(),
            _ => changed.not_after = now(),
        };
        assert!(roots::verify(&raw, "tenant-a", &[changed], false).is_err());
    }
    assert!(WitnessSigner::from_secret_bytes(&[43; 32], key, false).is_err());
}
#[test]
fn duplicate_extra_invalid_utf8_and_noncanonical_signature_bytes_fail() {
    let (raw, key) = signed();
    let text = String::from_utf8(raw.clone()).unwrap();
    assert!(
        roots::verify(
            text.replace(
                "\"kind\":\"console-root-bootstrap\"",
                "\"kind\":\"console-root-bootstrap\",\"kind\":\"console-root-bootstrap\""
            )
            .as_bytes(),
            "tenant-a",
            &[key.clone()],
            false
        )
        .is_err()
    );
    assert!(roots::verify(&[0xff], "tenant-a", &[key.clone()], false).is_err());
    for mutate in 0..4 {
        let mut value: Value = serde_json::from_slice(&raw).unwrap();
        match mutate {
            0 => value["extra"] = json!(1),
            1 => value["payload"]["extra"] = json!(1),
            2 => value["signature"] = json!(format!("{}=", value["signature"].as_str().unwrap())),
            _ => value["signature"] = json!(URL_SAFE_NO_PAD.encode([0; 64])),
        };
        assert!(
            roots::verify(
                &serde_json::to_vec(&value).unwrap(),
                "tenant-a",
                &[key.clone()],
                false
            )
            .is_err()
        );
    }
}
#[test]
fn p256_is_explicitly_enabled_and_uses_the_same_closed_statement() {
    let (witness, key, seed) = fixture(Algorithm::P256);
    assert!(WitnessSigner::from_secret_bytes(&seed, key.clone(), false).is_err());
    let raw = WitnessSigner::from_secret_bytes(&seed, key.clone(), true)
        .unwrap()
        .sign(&witness, now())
        .unwrap();
    assert!(roots::verify(&raw, "tenant-a", &[key.clone()], false).is_err());
    assert_eq!(
        roots::verify(&raw, "tenant-a", &[key], true)
            .unwrap()
            .principal_id,
        "human-a"
    );
}
#[test]
fn request_does_not_accept_roles_subject_claims_zero_or_unsafe_generation() {
    let (witness, _, _) = fixture(Algorithm::Ed25519);
    let value = serde_json::to_value(witness.request).unwrap();
    assert!(roots::parse_request(&serde_json::to_vec(&value).unwrap()).is_ok());
    for (field, changed) in [
        ("roles", json!(["access_admin"])),
        ("identity_subject", json!("body-subject")),
        ("expected_generation", json!(0)),
        ("expected_generation", json!(9007199254740991u64)),
        ("principal_id", json!("../other")),
    ] {
        let mut altered = value.clone();
        altered[field] = changed;
        assert!(roots::parse_request(&serde_json::to_vec(&altered).unwrap()).is_err());
    }
    assert!(roots::parse_request(&vec![b' '; 8193]).is_err());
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
            (&[if self.mode == 4 { 43u8 } else { 42u8 }; 32]).into(),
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
fn managed_bootstrap_actual_signature_preserves_original_identity_and_request() {
    let (witness, key, _) = fixture(Algorithm::P256);
    let (backend, calls) = custody_backend(0);
    let signer = WitnessSigner::from_backend(backend, key.clone(), true).unwrap();
    let raw = signer.sign(&witness, now()).unwrap();
    let checked = roots::verify(&raw, "tenant-a", &[key.clone()], true).unwrap();
    assert_eq!(checked.identity_subject, witness.identity_subject);
    assert_eq!(checked.request_digest, witness.request_digest);
    assert_eq!(checked.roles, witness.roles);
    for (field, changed) in [
        ("identity_subject", json!("foreign-subject")),
        ("principal_id", json!("foreign-owner")),
    ] {
        let mut value: Value = serde_json::from_slice(&raw).unwrap();
        value["payload"][field] = changed;
        assert!(
            roots::verify(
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
fn managed_bootstrap_backend_outage_bad_der_digest_and_key_refuse() {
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
fn managed_bootstrap_metadata_and_generation_substitution_refuse_before_backend() {
    for (field, changed) in [
        ("tenant_id", json!("tenant-b")),
        ("key_id", json!("other-key")),
        ("kind", json!("console-access-change")),
        ("identity_generation", json!(4)),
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
fn managed_bootstrap_expired_authentication_and_extra_roles_refuse_before_backend() {
    for mode in 0..2 {
        let (mut witness, key, _) = fixture(Algorithm::P256);
        if mode == 0 {
            witness.authentication_valid_until = witness.issued_at.clone()
        } else {
            witness.roles.push("policy_publisher".into())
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
fn managed_bootstrap_retired_invalidated_and_expired_key_refuse() {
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
fn managed_bootstrap_wrong_purpose_and_disabled_curve_refuse() {
    for mode in 0..2 {
        let (_, mut key, _) = fixture(Algorithm::P256);
        if mode == 1 {
            key.kind = "console-access-change".into()
        }
        let (backend, calls) = custody_backend(0);
        assert!(WitnessSigner::from_backend(backend, key, mode == 1).is_err());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
