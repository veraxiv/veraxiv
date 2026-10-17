//! Actual request/signature checks; controlled signers are not hosted KMS evidence.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use p256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use veraxiv_crypto::{
    Algorithm, Error, TrustedKey,
    approval_channel_binding::{MAX_REVISION, parse_request},
    approval_channel_binding_witness::{KIND, Witness, WitnessSigner, verify},
    signing::P256SigningBackend,
};

fn request() -> Value {
    json!({"schema_version":"1.0","tenant_id":"tenant-a","provider":"slack",
        "installation_id":"T123","external_user_id":"U123","principal_id":"reviewer-a",
        "expected_revision":0,"operation":"BIND","idempotency_key":"mapping-a"})
}
fn parse(
    value: &Value,
) -> veraxiv_crypto::Result<veraxiv_crypto::approval_channel_binding::ChangeRequest> {
    parse_request(&serde_json::to_vec(value).unwrap())
}
fn fixture(algorithm: Algorithm) -> (Witness, TrustedKey, DateTime<Utc>) {
    let now = DateTime::from_timestamp(Utc::now().timestamp(), 0).unwrap();
    let date = |at: DateTime<Utc>| at.to_rfc3339_opts(SecondsFormat::Millis, true);
    let public_key = match algorithm {
        Algorithm::Ed25519 => ed25519_dalek::SigningKey::from_bytes(&[101; 32])
            .verifying_key()
            .as_bytes()
            .to_vec(),
        Algorithm::P256 => SigningKey::from_bytes((&[101; 32]).into())
            .unwrap()
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
    };
    let key = TrustedKey {
        tenant_id: "tenant-a".into(),
        issuer: "identity-a".into(),
        kind: KIND.into(),
        key_id: "channel-bindings-a".into(),
        algorithm,
        public_key,
        not_before: now - Duration::days(1),
        not_after: now + Duration::days(1),
        retired_at: None,
        invalid_from: None,
        entire_history_invalid: false,
    };
    let change = parse(&request()).unwrap();
    let witness = Witness {
        schema_version: "1.0".into(),
        kind: KIND.into(),
        tenant_id: key.tenant_id.clone(),
        issuer: key.issuer.clone(),
        key_id: key.key_id.clone(),
        algorithm,
        issued_at: date(now),
        event_id: "00000000-0000-4000-8000-000000000001".into(),
        actor_principal_id: "admin-a".into(),
        revision: 1,
        previous_revision: 0,
        request_digest: change.digest().unwrap(),
        change,
        authentication_issuer: "https://identity.example.test".into(),
        authentication_time: date(now - Duration::seconds(1)),
        authentication_valid_until: date(now + Duration::seconds(60)),
        authentication_tag: format!("sha256:{}", "b".repeat(64)),
    };
    (witness, key, now)
}

struct Backend {
    calls: Arc<AtomicUsize>,
    mode: u8,
}
impl P256SigningBackend for Backend {
    fn sign_digest(&self, mut digest: [u8; 32]) -> veraxiv_crypto::Result<Vec<u8>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match self.mode {
            1 => return Err(Error::Signature),
            2 => return Ok(vec![1; 81]),
            3 => digest[0] ^= 1,
            _ => (),
        }
        let secret =
            SigningKey::from_bytes((&[if self.mode == 4 { 102 } else { 101 }; 32]).into()).unwrap();
        let signature: Signature = secret.sign_prehash(&digest).map_err(|_| Error::Signature)?;
        Ok(signature.to_der().as_bytes().to_vec())
    }
}
fn backend(mode: u8, calls: Arc<AtomicUsize>) -> Box<dyn P256SigningBackend> {
    Box::new(Backend { mode, calls })
}

#[test]
fn closed_provider_requests_preserve_exact_case_and_mapping_key() {
    for (provider, installation, user) in [
        ("slack", "T123", "U123"),
        (
            "teams",
            "00000000-0000-4000-8000-000000000002",
            "29:opaque_User@tenant",
        ),
        ("github", "123456", "987654"),
    ] {
        let mut value = request();
        value["provider"] = json!(provider);
        value["installation_id"] = json!(installation);
        value["external_user_id"] = json!(user);
        let checked = parse(&value).unwrap();
        assert_eq!(checked.installation_id, installation);
        assert_eq!(checked.external_user_id, user);
        let mut other = value.clone();
        other["external_user_id"] = json!(format!("{user}x"));
        assert_ne!(
            checked.digest().unwrap(),
            parse(&other).unwrap().digest().unwrap()
        );
    }
}

#[test]
fn unknown_duplicate_missing_and_inline_authority_fields_refuse() {
    for field in ["role", "actor_principal_id", "bot_token", "approval", "url"] {
        let mut value = request();
        value[field] = json!("injected");
        assert!(parse(&value).is_err());
    }
    for field in request().as_object().unwrap().keys() {
        let mut value = request();
        value.as_object_mut().unwrap().remove(field);
        assert!(parse(&value).is_err());
    }
    assert!(parse_request(br#"{"schema_version":"1.0","tenant_id":"tenant-a","tenant_id":"tenant-b","provider":"slack","installation_id":"T123","external_user_id":"U123","principal_id":"reviewer-a","expected_revision":0,"operation":"BIND","idempotency_key":"a"}"#).is_err());
    assert!(parse_request(&vec![b' '; 8193]).is_err());
}

#[test]
fn identifiers_and_closed_enums_refuse_injection_and_oversize() {
    for field in ["installation_id", "external_user_id"] {
        for bad in [
            "".to_owned(),
            "a b".into(),
            "a\nb".into(),
            "https://evil.test".into(),
            "a?b=c".into(),
            "a/b".into(),
            "é".into(),
            "x".repeat(257),
        ] {
            let mut value = request();
            value[field] = json!(bad);
            assert!(parse(&value).is_err(), "{field}");
        }
    }
    for field in ["tenant_id", "principal_id", "idempotency_key"] {
        for bad in [
            "".to_owned(),
            "_leading".into(),
            "a b".into(),
            "x".repeat(129),
        ] {
            let mut value = request();
            value[field] = json!(bad);
            assert!(parse(&value).is_err());
        }
    }
    for (field, bad) in [
        ("provider", json!("other")),
        ("operation", json!("ALLOW")),
        ("schema_version", json!("1.1")),
        ("expected_revision", json!(-1)),
        ("expected_revision", json!(1.5)),
    ] {
        let mut value = request();
        value[field] = bad;
        assert!(parse(&value).is_err());
    }
}

#[test]
fn revoke_requires_existing_revision_and_all_revisions_are_bounded() {
    let mut value = request();
    value["operation"] = json!("REVOKE");
    assert!(parse(&value).is_err());
    value["expected_revision"] = json!(1);
    assert!(parse(&value).is_ok());
    value["expected_revision"] = json!(MAX_REVISION - 1);
    assert!(parse(&value).is_ok());
    for revision in [MAX_REVISION, u64::MAX] {
        value["expected_revision"] = json!(revision);
        assert!(parse(&value).is_err());
    }
}

#[test]
fn actual_local_ed25519_and_p256_bind_and_revoke_witnesses_verify() {
    for algorithm in [Algorithm::Ed25519, Algorithm::P256] {
        let (mut witness, key, now) = fixture(algorithm);
        let signer = WitnessSigner::from_secret_bytes(&[101; 32], key.clone(), true).unwrap();
        let signed = signer.sign(&witness, now).unwrap();
        let checked = verify(&signed, "tenant-a", std::slice::from_ref(&key), true).unwrap();
        assert_eq!(checked.change.external_user_id, "U123");
        assert_eq!(checked.actor_principal_id, "admin-a");
        assert_eq!(checked.request_digest, witness.change.digest().unwrap());
        witness.change.operation = veraxiv_crypto::approval_channel_binding::Operation::Revoke;
        witness.change.expected_revision = 1;
        witness.previous_revision = 1;
        witness.revision = 2;
        witness.request_digest = witness.change.digest().unwrap();
        let signed = signer.sign(&witness, now).unwrap();
        assert_eq!(
            verify(&signed, "tenant-a", &[key], true).unwrap().revision,
            2
        );
    }
}

#[test]
fn signed_metadata_and_complete_request_cannot_be_substituted() {
    let (witness, key, now) = fixture(Algorithm::Ed25519);
    let signer = WitnessSigner::from_secret_bytes(&[101; 32], key.clone(), false).unwrap();
    let signed = signer.sign(&witness, now).unwrap();
    for field in [
        "actor_principal_id",
        "event_id",
        "authentication_issuer",
        "authentication_tag",
        "revision",
        "previous_revision",
        "kind",
        "tenant_id",
    ] {
        let mut envelope: Value = serde_json::from_slice(&signed).unwrap();
        envelope["payload"][field] = match field {
            "revision" => json!(2),
            "previous_revision" => json!(1),
            "event_id" => json!("00000000-0000-4000-8000-000000000002"),
            "authentication_issuer" => json!("https://other.example.test"),
            "authentication_tag" => json!(format!("sha256:{}", "c".repeat(64))),
            _ => json!("substituted"),
        };
        assert!(
            verify(
                &serde_json::to_vec(&envelope).unwrap(),
                "tenant-a",
                std::slice::from_ref(&key),
                false
            )
            .is_err(),
            "{field}"
        );
    }
    for field in [
        "provider",
        "installation_id",
        "external_user_id",
        "principal_id",
        "idempotency_key",
    ] {
        let mut envelope: Value = serde_json::from_slice(&signed).unwrap();
        envelope["payload"]["change"][field] = json!(if field == "provider" {
            "teams"
        } else {
            "substituted"
        });
        let changed = parse(&envelope["payload"]["change"]).unwrap();
        envelope["payload"]["request_digest"] = json!(changed.digest().unwrap());
        assert!(
            verify(
                &serde_json::to_vec(&envelope).unwrap(),
                "tenant-a",
                std::slice::from_ref(&key),
                false
            )
            .is_err()
        );
    }
    assert!(verify(&signed, "tenant-b", std::slice::from_ref(&key), false).is_err());
}

#[test]
fn malformed_signature_envelope_and_omitted_optional_authority_refuse() {
    let (witness, key, now) = fixture(Algorithm::Ed25519);
    let signer = WitnessSigner::from_secret_bytes(&[101; 32], key.clone(), false).unwrap();
    let signed = signer.sign(&witness, now).unwrap();
    for signature in [
        "".into(),
        URL_SAFE_NO_PAD.encode([0; 64]),
        format!("{}=", URL_SAFE_NO_PAD.encode([0; 64])),
    ] {
        let mut value: Value = serde_json::from_slice(&signed).unwrap();
        value["signature"] = json!(signature);
        assert!(
            verify(
                &serde_json::to_vec(&value).unwrap(),
                "tenant-a",
                std::slice::from_ref(&key),
                false
            )
            .is_err()
        );
    }
    for field in ["authentication_time", "authentication_tag", "change"] {
        let mut value: Value = serde_json::from_slice(&signed).unwrap();
        value["payload"].as_object_mut().unwrap().remove(field);
        assert!(
            verify(
                &serde_json::to_vec(&value).unwrap(),
                "tenant-a",
                std::slice::from_ref(&key),
                false
            )
            .is_err()
        );
    }
    let mut value: Value = serde_json::from_slice(&signed).unwrap();
    value["authority"] = json!("ALLOW");
    assert!(
        verify(
            &serde_json::to_vec(&value).unwrap(),
            "tenant-a",
            &[key],
            false
        )
        .is_err()
    );
}

#[test]
fn managed_backend_real_p256_signature_verifies_and_failure_never_falls_back() {
    for mode in 0..=4 {
        let (witness, key, now) = fixture(Algorithm::P256);
        let calls = Arc::new(AtomicUsize::new(0));
        let signer =
            WitnessSigner::from_backend(backend(mode, calls.clone()), key.clone(), true).unwrap();
        let signed = signer.sign(&witness, now);
        if mode == 0 {
            assert_eq!(
                verify(&signed.unwrap(), "tenant-a", &[key], true)
                    .unwrap()
                    .change
                    .principal_id,
                "reviewer-a"
            );
        } else {
            assert!(signed.is_err());
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn witness_metadata_authentication_and_revision_fail_before_backend() {
    for mode in 0..8 {
        let (mut witness, key, now) = fixture(Algorithm::P256);
        match mode {
            0 => witness.kind = "runtime-configuration-change".into(),
            1 => witness.tenant_id = "tenant-b".into(),
            2 => witness.change.principal_id = "other".into(),
            3 => witness.revision = 3,
            4 => witness.authentication_valid_until = witness.issued_at.clone(),
            5 => {
                witness.authentication_time =
                    (now + Duration::seconds(1)).to_rfc3339_opts(SecondsFormat::Millis, true)
            }
            6 => {
                witness.authentication_valid_until =
                    (now + Duration::seconds(901)).to_rfc3339_opts(SecondsFormat::Millis, true)
            }
            _ => witness.request_digest = "bad".into(),
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let signer = WitnessSigner::from_backend(backend(0, calls.clone()), key, true).unwrap();
        assert!(signer.sign(&witness, now).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn purpose_curve_key_lifecycle_and_seed_substitution_refuse() {
    let (witness, key, now) = fixture(Algorithm::P256);
    let calls = Arc::new(AtomicUsize::new(0));
    assert!(WitnessSigner::from_backend(backend(0, calls.clone()), key.clone(), false).is_err());
    assert!(WitnessSigner::from_secret_bytes(&[102; 32], key.clone(), true).is_err());
    for mode in 0..5 {
        let mut changed = key.clone();
        match mode {
            0 => changed.kind = "runtime-configuration-change".into(),
            1 => changed.retired_at = Some(now),
            2 => changed.invalid_from = Some(now),
            3 => changed.not_after = now,
            _ => changed.entire_history_invalid = true,
        }
        match WitnessSigner::from_backend(backend(0, calls.clone()), changed, true) {
            Ok(signer) => assert!(signer.sign(&witness, now).is_err()),
            Err(_) => (),
        };
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let signer = WitnessSigner::from_secret_bytes(&[101; 32], key.clone(), true).unwrap();
    let signed = signer.sign(&witness, now).unwrap();
    assert!(verify(&signed, "tenant-a", std::slice::from_ref(&key), false).is_err());
    let mut wrong = key;
    wrong.kind = "approval-record".into();
    assert!(verify(&signed, "tenant-a", &[wrong], true).is_err());
}
