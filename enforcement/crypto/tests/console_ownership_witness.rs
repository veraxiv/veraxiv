use chrono::{SecondsFormat, TimeZone, Utc};
use serde_json::json;
use veraxiv_crypto::{
    Algorithm, TrustedKey,
    console_ownership::{Acceptance, Proposal},
    console_ownership_witness::{self as ownership, Change, Witness, WitnessSigner},
};
fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 10, 12, 0, 0, 0).unwrap()
}
fn date(offset: i64) -> String {
    (now() + chrono::Duration::seconds(offset)).to_rfc3339_opts(SecondsFormat::Millis, true)
}
fn fixture(algorithm: Algorithm) -> (Witness, TrustedKey, [u8; 32]) {
    let seed = [61; 32];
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
        issuer: "private-ownership".into(),
        kind: ownership::KIND.into(),
        key_id: "owner-key".into(),
        algorithm,
        public_key,
        not_before: now() - chrono::Duration::days(1),
        not_after: now() + chrono::Duration::days(1),
        retired_at: None,
        invalid_from: None,
        entire_history_invalid: false,
    };
    let proposal = Proposal {
        schema_version: "1.0".into(),
        tenant_id: "tenant-a".into(),
        transfer_id: "transfer-a".into(),
        target_principal_id: "human-target".into(),
        target_identity_issuer: "https://identity.example/realm".into(),
        target_identity_subject: "original-target".into(),
        expected_root_ordinal: 0,
        expected_root_digest: format!("sha256:{}", "a".repeat(64)),
        expected_generation: 3,
        idempotency_key: "propose-owner".into(),
    };
    let request_digest = veraxiv_crypto::raw_digest(
        &veraxiv_crypto::canonicalize_value(&serde_json::to_value(&proposal).unwrap()).unwrap(),
    );
    let witness = Witness {
        schema_version: "1.0".into(),
        kind: ownership::KIND.into(),
        tenant_id: "tenant-a".into(),
        issuer: "private-ownership".into(),
        key_id: "owner-key".into(),
        algorithm,
        issued_at: date(0),
        event_id: "owner-proposal-event".into(),
        operation: Change::Propose,
        owner_principal_id: "human-owner".into(),
        owner_identity_issuer: "https://identity.example/realm".into(),
        owner_identity_subject: "original-owner".into(),
        target_organization_id: "org-target".into(),
        previous_generation: 3,
        identity_generation: 3,
        previous_ordinal: 0,
        ordinal: 0,
        request_digest,
        authentication_issuer: "https://identity.example/realm".into(),
        authentication_subject: "original-owner".into(),
        authentication_time: date(-10),
        authentication_valid_until: date(120),
        authentication_tag: format!("sha256:{}", "b".repeat(64)),
        proposal,
        acceptance: None,
        approval: None,
    };
    (witness, key, seed)
}
fn accept(witness: &mut Witness, approval: Vec<u8>) {
    witness.operation = Change::Accept;
    witness.issued_at = date(30);
    witness.event_id = "owner-accept-event".into();
    witness.ordinal = 1;
    witness.identity_generation = 4;
    witness.authentication_subject = "original-target".into();
    witness.authentication_time = date(20);
    witness.authentication_valid_until = date(140);
    witness.acceptance = Some(Acceptance {
        schema_version: "1.0".into(),
        tenant_id: "tenant-a".into(),
        transfer_id: "transfer-a".into(),
        expected_version: 1,
        idempotency_key: "accept-owner".into(),
    });
    witness.request_digest = veraxiv_crypto::raw_digest(
        &veraxiv_crypto::canonicalize_value(
            &serde_json::to_value(witness.acceptance.as_ref().unwrap()).unwrap(),
        )
        .unwrap(),
    );
    witness.approval = Some(serde_json::from_slice(&approval).unwrap());
}
#[test]
fn two_actual_signatures_bind_original_outgoing_and_incoming_identity_and_root_reference() {
    let (mut witness, key, seed) = fixture(Algorithm::Ed25519);
    let signer = WitnessSigner::from_secret_bytes(&seed, key.clone(), false).unwrap();
    let approval = signer.sign(&witness, now()).unwrap();
    accept(&mut witness, approval);
    let signed = signer
        .sign(&witness, now() + chrono::Duration::seconds(30))
        .unwrap();
    let fact = ownership::verify(&signed, "tenant-a", &[key.clone()], false).unwrap();
    assert_eq!(fact.owner_identity_subject, "original-owner");
    assert_eq!(fact.authentication_subject, "original-target");
    assert_eq!(fact.ordinal, 1);
    assert_eq!(fact.identity_generation, 4);
    assert!(ownership::verify(&signed, "another-tenant", &[key], false).is_err());
    assert!(
        !serde_json::to_value(fact)
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("roles")
    );
}
#[test]
fn accepted_statement_with_a_valid_signature_still_rejects_missing_or_forged_outgoing_approval() {
    let (mut witness, key, seed) = fixture(Algorithm::Ed25519);
    let signer = WitnessSigner::from_secret_bytes(&seed, key.clone(), false).unwrap();
    let approval = signer.sign(&witness, now()).unwrap();
    accept(&mut witness, approval);
    witness.approval.as_mut().unwrap()["signature"] = json!("A".repeat(86));
    let signed = signer
        .sign(&witness, now() + chrono::Duration::seconds(30))
        .unwrap();
    assert!(ownership::verify(&signed, "tenant-a", &[key], false).is_err());
    witness.approval = None;
    assert!(
        signer
            .sign(&witness, now() + chrono::Duration::seconds(30))
            .is_err()
    );
}
#[test]
fn independently_valid_approval_for_another_target_cannot_authorize_this_acceptance() {
    let (mut witness, key, seed) = fixture(Algorithm::Ed25519);
    let signer = WitnessSigner::from_secret_bytes(&seed, key.clone(), false).unwrap();
    let mut other = serde_json::to_value(&witness).unwrap();
    other["proposal"]["target_identity_subject"] = json!("another-target");
    let mut other: Witness = serde_json::from_value(other).unwrap();
    other.request_digest = veraxiv_crypto::raw_digest(
        &veraxiv_crypto::canonicalize_value(&serde_json::to_value(&other.proposal).unwrap())
            .unwrap(),
    );
    let approval = signer.sign(&other, now()).unwrap();
    accept(&mut witness, approval);
    let signed = signer
        .sign(&witness, now() + chrono::Duration::seconds(30))
        .unwrap();
    assert!(ownership::verify(&signed, "tenant-a", &[key], false).is_err());
}
#[test]
fn original_owner_authentication_must_still_be_fresh_at_incoming_acceptance() {
    let (mut witness, key, seed) = fixture(Algorithm::Ed25519);
    let signer = WitnessSigner::from_secret_bytes(&seed, key.clone(), false).unwrap();
    let approval = signer.sign(&witness, now()).unwrap();
    accept(&mut witness, approval);
    witness.issued_at = date(120);
    witness.authentication_time = date(110);
    witness.authentication_valid_until = date(220);
    let signed = signer
        .sign(&witness, now() + chrono::Duration::seconds(120))
        .unwrap();
    assert!(ownership::verify(&signed, "tenant-a", &[key], false).is_err());
}
#[test]
fn owner_self_transfer_claimed_acceptance_identity_and_counter_changes_are_refused() {
    let (mut witness, key, seed) = fixture(Algorithm::Ed25519);
    let signer = WitnessSigner::from_secret_bytes(&seed, key, false).unwrap();
    witness.owner_principal_id = "human-target".into();
    assert!(signer.sign(&witness, now()).is_err());
    witness.owner_principal_id = "human-owner".into();
    let approval = signer.sign(&witness, now()).unwrap();
    accept(&mut witness, approval);
    witness.authentication_subject = "original-owner".into();
    assert!(
        signer
            .sign(&witness, now() + chrono::Duration::seconds(30))
            .is_err()
    );
    witness.authentication_subject = "original-target".into();
    witness.ordinal = 0;
    assert!(
        signer
            .sign(&witness, now() + chrono::Duration::seconds(30))
            .is_err()
    );
    witness.ordinal = 1;
    witness.identity_generation = 3;
    assert!(
        signer
            .sign(&witness, now() + chrono::Duration::seconds(30))
            .is_err()
    );
}
#[test]
fn domain_bytes_key_history_kind_secret_and_explicit_p256_are_enforced() {
    let (witness, key, seed) = fixture(Algorithm::Ed25519);
    let signer = WitnessSigner::from_secret_bytes(&seed, key.clone(), false).unwrap();
    let signed = signer.sign(&witness, now()).unwrap();
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use ed25519_dalek::Signer;
    let mut bytes = b"veraxiv:console-ownership-transfer:v1\0".to_vec();
    bytes.extend(
        veraxiv_crypto::canonicalize_value(&serde_json::to_value(&witness).unwrap()).unwrap(),
    );
    let signature = ed25519_dalek::SigningKey::from_bytes(&seed).sign(&bytes);
    assert_eq!(
        signed,
        veraxiv_crypto::canonicalize_value(
            &json!({"payload":witness,"signature":URL_SAFE_NO_PAD.encode(signature.to_bytes())})
        )
        .unwrap()
    );
    let mut revoked = key.clone();
    revoked.entire_history_invalid = true;
    assert!(ownership::verify(&signed, "tenant-a", &[revoked], false).is_err());
    assert!(WitnessSigner::from_secret_bytes(&[62; 32], key, false).is_err());
    let (witness, mut key, seed) = fixture(Algorithm::P256);
    assert!(WitnessSigner::from_secret_bytes(&seed, key.clone(), false).is_err());
    let signed = WitnessSigner::from_secret_bytes(&seed, key.clone(), true)
        .unwrap()
        .sign(&witness, now())
        .unwrap();
    assert!(ownership::verify(&signed, "tenant-a", &[key.clone()], true).is_ok());
    key.kind = "console-root-bootstrap".into();
    assert!(ownership::verify(&signed, "tenant-a", &[key], true).is_err());
}
#[test]
fn duplicate_extra_non_utf8_oversized_and_recursive_accepted_approval_are_refused() {
    let (mut witness, key, seed) = fixture(Algorithm::Ed25519);
    let signer = WitnessSigner::from_secret_bytes(&seed, key.clone(), false).unwrap();
    let raw = signer.sign(&witness, now()).unwrap();
    let duplicate =
        String::from_utf8(raw.clone())
            .unwrap()
            .replacen('{', "{\"signature\":\"extra\",", 1);
    assert!(ownership::verify(duplicate.as_bytes(), "tenant-a", &[key.clone()], false).is_err());
    let mut extra: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    extra["payload"]["roles"] = json!(["access_admin"]);
    assert!(
        ownership::verify(
            &serde_json::to_vec(&extra).unwrap(),
            "tenant-a",
            &[key.clone()],
            false
        )
        .is_err()
    );
    accept(&mut witness, raw);
    let accepted = signer
        .sign(&witness, now() + chrono::Duration::seconds(30))
        .unwrap();
    witness.approval = Some(serde_json::from_slice(&accepted).unwrap());
    let recursively_signed = signer
        .sign(&witness, now() + chrono::Duration::seconds(30))
        .unwrap();
    assert!(ownership::verify(&recursively_signed, "tenant-a", &[key.clone()], false).is_err());
    assert!(ownership::verify(&[0xff], "tenant-a", &[key.clone()], false).is_err());
    assert!(ownership::verify(&vec![b' '; 65537], "tenant-a", &[key], false).is_err());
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
            (&[if self.mode == 4 { 62u8 } else { 61u8 }; 32]).into(),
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
fn managed_ownership_two_actual_signatures_preserve_both_parties_and_lineage() {
    let (mut witness, key, _) = fixture(Algorithm::P256);
    let (backend, calls) = custody_backend(0);
    let signer = WitnessSigner::from_backend(backend, key.clone(), true).unwrap();
    let proposal = signer.sign(&witness, now()).unwrap();
    accept(&mut witness, proposal);
    let signed = signer
        .sign(&witness, now() + chrono::Duration::seconds(30))
        .unwrap();
    let checked = ownership::verify(&signed, "tenant-a", &[key.clone()], true).unwrap();
    assert_eq!(checked.owner_identity_subject, "original-owner");
    assert_eq!(checked.authentication_subject, "original-target");
    assert_eq!(checked.ordinal, 1);
    for (field, changed) in [
        ("owner_identity_subject", json!("other-owner")),
        ("authentication_subject", json!("other-target")),
        ("ordinal", json!(2)),
    ] {
        let mut value: serde_json::Value = serde_json::from_slice(&signed).unwrap();
        value["payload"][field] = changed;
        assert!(
            ownership::verify(
                &serde_json::to_vec(&value).unwrap(),
                "tenant-a",
                &[key.clone()],
                true
            )
            .is_err()
        );
    }
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
}
#[test]
fn managed_ownership_backend_outage_bad_der_digest_and_key_refuse() {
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
fn managed_ownership_metadata_and_scope_substitution_refuse_before_backend() {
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
fn managed_ownership_expired_authentication_and_self_transfer_refuse_before_backend() {
    for mode in 0..2 {
        let (mut witness, key, _) = fixture(Algorithm::P256);
        if mode == 0 {
            witness.authentication_valid_until = witness.issued_at.clone()
        } else {
            witness.owner_principal_id = witness.proposal.target_principal_id.clone()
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
fn managed_ownership_retired_invalidated_and_expired_key_refuse() {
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
fn managed_ownership_wrong_purpose_and_disabled_curve_refuse() {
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
