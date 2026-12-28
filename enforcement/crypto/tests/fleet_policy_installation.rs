use chrono::{Duration, TimeZone, Utc};
use serde_json::json;
use veraxiv_crypto::{
    Algorithm, TrustedKey,
    fleet_policy_installation::{self as installation, Witness, WitnessSigner},
};
fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 10, 12, 0, 0, 0).unwrap()
}
fn fixture(algorithm: Algorithm) -> (Witness, TrustedKey, [u8; 32]) {
    let seed = [73; 32];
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
        issuer: "runtime-a".into(),
        kind: installation::KIND.into(),
        key_id: "installation-key".into(),
        algorithm,
        public_key,
        not_before: now() - Duration::days(1),
        not_after: now() + Duration::days(1),
        retired_at: None,
        invalid_from: None,
        entire_history_invalid: false,
    };
    let value = json!({"schema_version":"1.0","kind":installation::KIND,"tenant_id":"tenant-a","issuer":"runtime-a","key_id":"installation-key","algorithm":algorithm,"issued_at":"2026-10-12T00:00:00.000Z","event_id":"install-event","organization_id":"org-a","principal_id":"agent-principal","agent_id":"agent-a","instance_id":"instance-a","credential_id":"credential-a","identity_generation":3,"policy_digest":format!("sha256:{}","a".repeat(64)),"policy_generation":5,"activation_digest":format!("sha256:{}","b".repeat(64)),"status":"INSTALLED","reason_code":"NONE","valid_until":"2026-10-12T00:05:00.000Z"});
    (serde_json::from_value(value).unwrap(), key, seed)
}
#[test]
fn both_algorithms_verify_exact_runtime_facts() {
    for algorithm in [Algorithm::Ed25519, Algorithm::P256] {
        let (witness, key, seed) = fixture(algorithm);
        let signer = WitnessSigner::from_secret_bytes(&seed, key.clone(), true).unwrap();
        let raw = signer.sign(&witness, now()).unwrap();
        let verified = installation::verify(&raw, "tenant-a", &[key], true).unwrap();
        assert_eq!(verified.instance_id, "instance-a");
        assert_eq!(verified.policy_generation, 5);
        assert_eq!(verified.identity_generation, 3);
        verified.current_at(now()).unwrap();
    }
}
#[test]
fn original_signature_binds_instance_credential_generations_and_bundle() {
    let (witness, key, seed) = fixture(Algorithm::Ed25519);
    let signed = WitnessSigner::from_secret_bytes(&seed, key.clone(), false)
        .unwrap()
        .sign(&witness, now())
        .unwrap();
    for (field, value) in [
        ("instance_id", json!("other-instance")),
        ("credential_id", json!("other-credential")),
        ("identity_generation", json!(4)),
        ("policy_generation", json!(6)),
        ("policy_digest", json!(format!("sha256:{}", "c".repeat(64)))),
        (
            "activation_digest",
            json!(format!("sha256:{}", "d".repeat(64))),
        ),
    ] {
        let mut changed: serde_json::Value = serde_json::from_slice(&signed).unwrap();
        changed["payload"][field] = value;
        assert!(
            installation::verify(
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
fn kind_tenant_and_configured_key_cannot_be_selected_by_envelope() {
    let (witness, key, seed) = fixture(Algorithm::Ed25519);
    let raw = WitnessSigner::from_secret_bytes(&seed, key.clone(), false)
        .unwrap()
        .sign(&witness, now())
        .unwrap();
    assert!(installation::verify(&raw, "tenant-b", std::slice::from_ref(&key), false).is_err());
    let mut wrong = key.clone();
    wrong.kind = "policy-decision".into();
    assert!(installation::verify(&raw, "tenant-a", &[wrong], false).is_err());
    let mut wrong = key.clone();
    wrong.public_key = ed25519_dalek::SigningKey::from_bytes(&[74; 32])
        .verifying_key()
        .as_bytes()
        .to_vec();
    assert!(installation::verify(&raw, "tenant-a", &[wrong], false).is_err());
    assert!(
        veraxiv_crypto::verify_envelope(&raw, "policy-decision", "tenant-a", &[key], false)
            .is_err()
    );
}
#[test]
fn future_expired_and_unbounded_observations_are_not_current() {
    let (mut witness, _, _) = fixture(Algorithm::Ed25519);
    assert!(witness.current_at(now() - Duration::seconds(1)).is_err());
    assert!(witness.current_at(now() + Duration::minutes(5)).is_err());
    witness.valid_until = "2026-10-12T00:05:01.000Z".into();
    assert!(witness.validate().is_err());
    witness.valid_until = witness.issued_at.clone();
    assert!(witness.validate().is_err());
}
#[test]
fn installed_status_cannot_hide_rejection_or_invent_permissions() {
    let (mut witness, key, seed) = fixture(Algorithm::Ed25519);
    witness.reason_code = "INSTALLATION_FAILED".into();
    assert!(witness.validate().is_err());
    witness.status = "REJECTED".into();
    let raw = WitnessSigner::from_secret_bytes(&seed, key.clone(), false)
        .unwrap()
        .sign(&witness, now())
        .unwrap();
    assert_eq!(
        installation::verify(&raw, "tenant-a", &[key], false)
            .unwrap()
            .status,
        "REJECTED"
    );
    witness.status = "ALLOW".into();
    assert!(witness.validate().is_err());
    let mut value = serde_json::to_value(witness).unwrap();
    value["roles"] = json!(["policy_operator"]);
    assert!(serde_json::from_value::<Witness>(value).is_err());
}
#[test]
fn invalidated_retired_and_p256_disabled_keys_refuse_signed_observations() {
    for algorithm in [Algorithm::Ed25519, Algorithm::P256] {
        let (witness, key, seed) = fixture(algorithm);
        let raw = WitnessSigner::from_secret_bytes(&seed, key.clone(), true)
            .unwrap()
            .sign(&witness, now())
            .unwrap();
        let mut bad = key.clone();
        bad.entire_history_invalid = true;
        assert!(installation::verify(&raw, "tenant-a", &[bad], true).is_err());
        let mut retired = key.clone();
        retired.retired_at = Some(now());
        assert!(installation::verify(&raw, "tenant-a", &[retired], true).is_err());
        if algorithm == Algorithm::P256 {
            assert!(installation::verify(&raw, "tenant-a", &[key], false).is_err());
        }
    }
}
#[test]
fn duplicate_unknown_and_oversized_envelopes_are_rejected() {
    let (witness, key, seed) = fixture(Algorithm::Ed25519);
    let raw = WitnessSigner::from_secret_bytes(&seed, key.clone(), false)
        .unwrap()
        .sign(&witness, now())
        .unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    value["authority"] = json!("ALLOW");
    assert!(
        installation::verify(
            &serde_json::to_vec(&value).unwrap(),
            "tenant-a",
            std::slice::from_ref(&key),
            false
        )
        .is_err()
    );
    let text =
        String::from_utf8(raw)
            .unwrap()
            .replacen("\"payload\":", "\"payload\":{},\"payload\":", 1);
    assert!(
        installation::verify(
            text.as_bytes(),
            "tenant-a",
            std::slice::from_ref(&key),
            false
        )
        .is_err()
    );
    assert!(installation::verify(&vec![b' '; 16385], "tenant-a", &[key], false).is_err());
}
#[test]
fn public_reader_requires_independent_configured_producer_subject() {
    let (witness, key, seed) = fixture(Algorithm::Ed25519);
    let raw = WitnessSigner::from_secret_bytes(&seed, key.clone(), false)
        .unwrap()
        .sign(&witness, now())
        .unwrap();
    use base64::Engine;
    let trust = json!({"tenant_id":"tenant-a","p256_enabled":false,"keys":[{"tenant_id":key.tenant_id,"issuer":key.issuer,"kind":key.kind,"key_id":key.key_id,"algorithm":key.algorithm,"public_key":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.public_key),"not_before":key.not_before,"not_after":key.not_after,"retired_at":null,"invalid_from":null,"entire_history_invalid":false}],"producer_bindings":[{"issuer":"runtime-a","principal_id":"agent-principal","agent_id":"agent-a"}]});
    assert_eq!(
        installation::verify_bound(&raw, "tenant-a", &serde_json::to_vec(&trust).unwrap())
            .unwrap()
            .principal_id,
        "agent-principal"
    );
    for (field, value) in [
        ("issuer", "other-producer"),
        ("principal_id", "other-principal"),
        ("agent_id", "other-agent"),
    ] {
        let mut bad = trust.clone();
        bad["producer_bindings"][0][field] = json!(value);
        assert!(
            installation::verify_bound(&raw, "tenant-a", &serde_json::to_vec(&bad).unwrap())
                .is_err()
        );
    }
    let mut duplicate = trust.clone();
    let binding = duplicate["producer_bindings"][0].clone();
    duplicate["producer_bindings"]
        .as_array_mut()
        .unwrap()
        .push(binding);
    assert!(
        installation::verify_bound(&raw, "tenant-a", &serde_json::to_vec(&duplicate).unwrap())
            .is_err()
    );
    let mut unknown = trust;
    unknown["producer_bindings"][0]["roles"] = json!(["policy_operator"]);
    assert!(
        installation::verify_bound(&raw, "tenant-a", &serde_json::to_vec(&unknown).unwrap())
            .is_err()
    );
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
            (&[if self.mode == 4 { 74u8 } else { 73u8 }; 32]).into(),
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
fn managed_fleet_signature_binds_exact_runtime_bundle_generation_and_credential() {
    let (witness, key, _) = fixture(Algorithm::P256);
    let (backend, calls) = custody_backend(0);
    let signed = WitnessSigner::from_backend(backend, key.clone(), true)
        .unwrap()
        .sign(&witness, now())
        .unwrap();
    let checked = installation::verify(&signed, "tenant-a", &[key.clone()], true).unwrap();
    assert_eq!(checked.policy_digest, witness.policy_digest);
    assert_eq!(checked.credential_id, witness.credential_id);
    for (field, changed) in [
        ("policy_generation", json!(6)),
        ("credential_id", json!("other-credential")),
    ] {
        let mut value: serde_json::Value = serde_json::from_slice(&signed).unwrap();
        value["payload"][field] = changed;
        assert!(
            installation::verify(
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
fn managed_fleet_bad_backend_der_digest_and_key_refuse() {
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
fn managed_fleet_tenant_issuer_key_and_purpose_refuse_before_backend() {
    for field in ["tenant_id", "issuer", "key_id", "kind"] {
        let (witness, key, _) = fixture(Algorithm::P256);
        let mut value = serde_json::to_value(witness).unwrap();
        value[field] = json!("foreign-scope");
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
fn managed_fleet_expired_or_overlong_report_refuses_before_backend() {
    for expiry in [0, 301] {
        let (mut witness, key, _) = fixture(Algorithm::P256);
        witness.valid_until = (now() + Duration::seconds(expiry))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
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
fn managed_fleet_retired_or_invalidated_producer_refuses_before_backend() {
    for mode in 0..2 {
        let (witness, mut key, _) = fixture(Algorithm::P256);
        if mode == 0 {
            key.retired_at = Some(now())
        } else {
            key.invalid_from = Some(now())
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
fn managed_fleet_other_administrative_purpose_and_disabled_curve_refuse() {
    for mode in 0..2 {
        let (_, mut key, _) = fixture(Algorithm::P256);
        if mode == 0 {
            key.kind = "console-access-change".into()
        }
        let (backend, calls) = custody_backend(0);
        assert!(WitnessSigner::from_backend(backend, key, mode == 0).is_err());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
