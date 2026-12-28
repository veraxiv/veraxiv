use chrono::{SecondsFormat, TimeZone, Utc};
use serde_json::json;
use veraxiv_crypto::{
    Algorithm, TrustedKey,
    membership_invitation::{CreateRequest, TransitionRequest},
    membership_invitation_witness::{self as invites, Change, Witness, WitnessSigner},
};
fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 10, 12, 0, 0, 0).unwrap()
}
fn date(offset: i64) -> String {
    (now() + chrono::Duration::seconds(offset)).to_rfc3339_opts(SecondsFormat::Millis, true)
}
fn fixture(algorithm: Algorithm) -> (Witness, TrustedKey, [u8; 32]) {
    let seed = [51; 32];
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
        issuer: "private-invitations".into(),
        kind: invites::KIND.into(),
        key_id: "invitation-key".into(),
        algorithm,
        public_key,
        not_before: now() - chrono::Duration::days(1),
        not_after: now() + chrono::Duration::days(1),
        retired_at: None,
        invalid_from: None,
        entire_history_invalid: false,
    };
    let invitation = CreateRequest {
        schema_version: "1.0".into(),
        tenant_id: "tenant-a".into(),
        organization_id: "org-a".into(),
        principal_id: "human-recipient".into(),
        invitation_id: "invitation-a".into(),
        recipient_issuer: "https://identity.example/realm".into(),
        recipient_subject: "original-recipient".into(),
        expected_generation: 3,
        expires_at: date(600),
        idempotency_key: "create-invitation".into(),
    };
    let request_digest = veraxiv_crypto::raw_digest(
        &veraxiv_crypto::canonicalize_value(&serde_json::to_value(&invitation).unwrap()).unwrap(),
    );
    let witness = Witness {
        schema_version: "1.0".into(),
        kind: invites::KIND.into(),
        tenant_id: "tenant-a".into(),
        issuer: "private-invitations".into(),
        key_id: "invitation-key".into(),
        algorithm,
        issued_at: date(0),
        event_id: "invitation-event".into(),
        operation: Change::Create,
        owner_principal_id: "human-owner".into(),
        owner_root_digest: format!("sha256:{}", "a".repeat(64)),
        previous_version: 0,
        version: 1,
        previous_generation: 3,
        identity_generation: 3,
        request_digest,
        authentication_issuer: "https://identity.example/realm".into(),
        authentication_subject: "original-owner".into(),
        authentication_time: date(-30),
        authentication_valid_until: date(120),
        authentication_tag: format!("sha256:{}", "b".repeat(64)),
        invitation,
        transition: None,
    };
    (witness, key, seed)
}
fn accept(witness: &mut Witness) {
    witness.operation = Change::Accept;
    witness.identity_generation = witness.previous_generation + 1;
    witness.previous_version = 1;
    witness.version = 2;
    witness.authentication_subject = witness.invitation.recipient_subject.clone();
    witness.transition = Some(TransitionRequest {
        schema_version: "1.0".into(),
        tenant_id: "tenant-a".into(),
        invitation_id: "invitation-a".into(),
        expected_version: 1,
        idempotency_key: "accept-invitation".into(),
    });
    witness.request_digest = veraxiv_crypto::raw_digest(
        &veraxiv_crypto::canonicalize_value(
            &serde_json::to_value(witness.transition.as_ref().unwrap()).unwrap(),
        )
        .unwrap(),
    );
}
#[test]
fn actual_signature_binds_exact_owner_recipient_invitation_and_separate_domain() {
    let (witness, key, seed) = fixture(Algorithm::Ed25519);
    let signer = WitnessSigner::from_secret_bytes(&seed, key.clone(), false).unwrap();
    let signed = signer.sign(&witness, now()).unwrap();
    let facts = invites::verify(&signed, "tenant-a", &[key.clone()], false).unwrap();
    assert_eq!(facts.invitation.recipient_subject, "original-recipient");
    assert_eq!(facts.owner_principal_id, "human-owner");
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use ed25519_dalek::Signer;
    let mut bytes = b"veraxiv:console-membership-invitation:v1\0".to_vec();
    bytes.extend(
        veraxiv_crypto::canonicalize_value(&serde_json::to_value(&witness).unwrap()).unwrap(),
    );
    let signature = ed25519_dalek::SigningKey::from_bytes(&seed).sign(&bytes);
    let independent = veraxiv_crypto::canonicalize_value(
        &json!({"payload":witness,"signature":URL_SAFE_NO_PAD.encode(signature.to_bytes())}),
    )
    .unwrap();
    assert_eq!(independent, signed);
    assert!(invites::verify(&signed, "other-tenant", &[key.clone()], false).is_err());
    assert!(
        veraxiv_crypto::console_root_witness::verify(&signed, "tenant-a", &[key], false).is_err()
    );
}
#[test]
fn original_recipient_acceptance_is_bound_without_any_role_or_workload_permission() {
    let (mut witness, key, seed) = fixture(Algorithm::Ed25519);
    accept(&mut witness);
    let signer = WitnessSigner::from_secret_bytes(&seed, key.clone(), false).unwrap();
    let signed = signer.sign(&witness, now()).unwrap();
    assert_eq!(
        invites::verify(&signed, "tenant-a", &[key], false)
            .unwrap()
            .operation,
        Change::Accept
    );
    witness.authentication_subject = "another-human".into();
    assert!(signer.sign(&witness, now()).is_err());
    witness.authentication_subject = "original-recipient".into();
    witness.authentication_issuer = "https://other-idp.example".into();
    assert!(signer.sign(&witness, now()).is_err());
}
#[test]
fn altered_signed_metadata_and_permission_fields_are_refused() {
    let (witness, key, seed) = fixture(Algorithm::Ed25519);
    let signed = WitnessSigner::from_secret_bytes(&seed, key.clone(), false)
        .unwrap()
        .sign(&witness, now())
        .unwrap();
    for field in [
        "tenant_id",
        "owner_principal_id",
        "owner_root_digest",
        "request_digest",
        "authentication_subject",
    ] {
        let mut value: serde_json::Value = serde_json::from_slice(&signed).unwrap();
        value["payload"][field] = json!("altered");
        assert!(
            invites::verify(
                &serde_json::to_vec(&value).unwrap(),
                "tenant-a",
                &[key.clone()],
                false
            )
            .is_err()
        );
    }
    for field in ["roles", "workload_authority", "permission"] {
        let mut value: serde_json::Value = serde_json::from_slice(&signed).unwrap();
        value["payload"][field] = json!("ALLOW");
        assert!(
            invites::verify(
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
fn pending_transition_version_invitation_identity_and_body_digest_are_exact() {
    let (mut witness, key, seed) = fixture(Algorithm::Ed25519);
    accept(&mut witness);
    let signer = WitnessSigner::from_secret_bytes(&seed, key, false).unwrap();
    witness.version = 3;
    assert!(signer.sign(&witness, now()).is_err());
    witness.version = 2;
    witness.transition.as_mut().unwrap().invitation_id = "another-invitation".into();
    assert!(signer.sign(&witness, now()).is_err());
    witness.transition.as_mut().unwrap().invitation_id = "invitation-a".into();
    witness.transition.as_mut().unwrap().idempotency_key = "altered".into();
    assert!(signer.sign(&witness, now()).is_err());
}
#[test]
fn expiry_and_fresh_authentication_intervals_cannot_be_extended_by_acceptance() {
    let (mut witness, key, seed) = fixture(Algorithm::Ed25519);
    let signer = WitnessSigner::from_secret_bytes(&seed, key, false).unwrap();
    witness.authentication_time = date(1);
    assert!(signer.sign(&witness, now()).is_err());
    witness.authentication_time = date(-30);
    witness.authentication_valid_until = date(0);
    assert!(signer.sign(&witness, now()).is_err());
    witness.authentication_valid_until = date(120);
    accept(&mut witness);
    witness.invitation.expires_at = date(0);
    assert!(signer.sign(&witness, now()).is_err());
    witness.operation = Change::Revoke;
    witness.identity_generation = witness.previous_generation;
    assert!(signer.sign(&witness, now()).is_ok());
}
#[test]
fn trust_kind_key_history_secret_and_explicit_p256_are_enforced() {
    let (witness, key, seed) = fixture(Algorithm::P256);
    assert!(WitnessSigner::from_secret_bytes(&seed, key.clone(), false).is_err());
    let signer = WitnessSigner::from_secret_bytes(&seed, key.clone(), true).unwrap();
    let signed = signer.sign(&witness, now()).unwrap();
    assert!(invites::verify(&signed, "tenant-a", &[key.clone()], false).is_err());
    assert!(invites::verify(&signed, "tenant-a", &[key.clone()], true).is_ok());
    assert!(WitnessSigner::from_secret_bytes(&[52; 32], key.clone(), true).is_err());
    let mut invalid = key.clone();
    invalid.entire_history_invalid = true;
    assert!(invites::verify(&signed, "tenant-a", &[invalid], true).is_err());
    let mut other = key;
    other.kind = "console-root-bootstrap".into();
    assert!(WitnessSigner::from_secret_bytes(&seed, other, true).is_err());
}
#[test]
fn duplicate_unknown_non_utf8_and_oversized_envelopes_are_refused() {
    let (witness, key, seed) = fixture(Algorithm::Ed25519);
    let signed = WitnessSigner::from_secret_bytes(&seed, key.clone(), false)
        .unwrap()
        .sign(&witness, now())
        .unwrap();
    let text = String::from_utf8(signed).unwrap();
    let duplicate = text.replacen('{', "{\"signature\":\"extra\",", 1);
    assert!(invites::verify(duplicate.as_bytes(), "tenant-a", &[key.clone()], false).is_err());
    assert!(invites::verify(&[0xff], "tenant-a", &[key.clone()], false).is_err());
    assert!(invites::verify(&vec![b' '; 16385], "tenant-a", &[key], false).is_err());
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
            (&[if self.mode == 4 { 52u8 } else { 51u8 }; 32]).into(),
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
fn managed_membership_create_and_accept_signatures_preserve_exact_recipient() {
    let (mut witness, key, _) = fixture(Algorithm::P256);
    let (backend, calls) = custody_backend(0);
    let signer = WitnessSigner::from_backend(backend, key.clone(), true).unwrap();
    let created = signer.sign(&witness, now()).unwrap();
    assert_eq!(
        invites::verify(&created, "tenant-a", &[key.clone()], true)
            .unwrap()
            .operation,
        Change::Create
    );
    accept(&mut witness);
    let signed = signer.sign(&witness, now()).unwrap();
    let checked = invites::verify(&signed, "tenant-a", &[key.clone()], true).unwrap();
    assert_eq!(checked.authentication_subject, "original-recipient");
    assert_eq!(checked.identity_generation, 4);
    let mut changed: serde_json::Value = serde_json::from_slice(&signed).unwrap();
    changed["payload"]["invitation"]["recipient_subject"] = json!("other-recipient");
    assert!(
        invites::verify(
            &serde_json::to_vec(&changed).unwrap(),
            "tenant-a",
            &[key],
            true
        )
        .is_err()
    );
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
}
#[test]
fn managed_membership_backend_outage_bad_der_digest_and_key_refuse() {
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
fn managed_membership_metadata_and_scope_substitution_refuse_before_backend() {
    for (field, changed) in [
        ("tenant_id", json!("tenant-b")),
        ("key_id", json!("other-key")),
        ("kind", json!("console-root-bootstrap")),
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
fn managed_membership_expired_authentication_and_wrong_original_recipient_refuse_before_backend() {
    for mode in 0..2 {
        let (mut witness, key, _) = fixture(Algorithm::P256);
        if mode == 0 {
            witness.authentication_valid_until = witness.issued_at.clone()
        } else {
            accept(&mut witness);
            witness.authentication_subject = "foreign-recipient".into()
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
fn managed_membership_retired_invalidated_and_expired_key_refuse() {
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
fn managed_membership_wrong_purpose_and_disabled_curve_refuse() {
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
