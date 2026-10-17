use serde_json::{Value, json};
use veraxiv_crypto::console_ownership::{parse_acceptance, parse_proposal};
fn proposal() -> Value {
    json!({"schema_version":"1.0","tenant_id":"tenant-a","transfer_id":"transfer-a","target_principal_id":"human-target","target_identity_issuer":"https://identity.example/realm","target_identity_subject":"original-target","expected_root_ordinal":0,"expected_root_digest":format!("sha256:{}","a".repeat(64)),"expected_generation":3,"idempotency_key":"transfer-proposal"})
}
fn accept() -> Value {
    json!({"schema_version":"1.0","tenant_id":"tenant-a","transfer_id":"transfer-a","expected_version":1,"idempotency_key":"transfer-accept"})
}
fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}
#[test]
fn proposal_binds_the_current_reference_and_existing_target_identity_without_roles() {
    let value = proposal();
    let request = parse_proposal(&bytes(&value)).unwrap();
    assert_eq!(request.expected_root_ordinal, 0);
    assert_eq!(request.target_identity_subject, "original-target");
    assert_eq!(serde_json::to_value(request).unwrap(), value);
}
#[test]
fn proposal_cannot_supply_owner_mfa_roles_workload_or_signing_credentials() {
    for field in [
        "owner_principal_id",
        "owner_signature",
        "roles",
        "access_admin",
        "signing_key",
        "workload_authority",
        "approval",
    ] {
        let mut value = proposal();
        value[field] = json!("claimed");
        assert!(parse_proposal(&bytes(&value)).is_err());
    }
}
#[test]
fn identity_scope_fields_and_reference_are_mandatory_and_typed() {
    for field in [
        "tenant_id",
        "transfer_id",
        "target_principal_id",
        "target_identity_issuer",
        "target_identity_subject",
        "expected_root_ordinal",
        "expected_root_digest",
        "expected_generation",
        "idempotency_key",
    ] {
        let mut value = proposal();
        value.as_object_mut().unwrap().remove(field);
        assert!(parse_proposal(&bytes(&value)).is_err());
        let mut value = proposal();
        value[field] = Value::Null;
        assert!(parse_proposal(&bytes(&value)).is_err());
    }
}
#[test]
fn generation_reference_and_ordinal_cannot_overflow_or_refer_to_an_unbound_root() {
    for field in ["expected_generation", "expected_root_ordinal"] {
        for value in [9_007_199_254_740_991, u64::MAX] {
            let mut request = proposal();
            request[field] = json!(value);
            assert!(parse_proposal(&bytes(&request)).is_err());
        }
    }
    let mut value = proposal();
    value["expected_generation"] = json!(0);
    assert!(parse_proposal(&bytes(&value)).is_err());
    for digest in [
        "".into(),
        "sha256:a".into(),
        format!("sha256:{}", "A".repeat(64)),
        "unverified-root".into(),
    ] {
        let mut value = proposal();
        value["expected_root_digest"] = json!(digest);
        assert!(parse_proposal(&bytes(&value)).is_err());
    }
}
#[test]
fn target_identity_cannot_use_ambiguous_issuer_or_control_character_subject() {
    for issuer in [
        "http://identity.example",
        "https:///no-host",
        "https://user@identity.example",
        "https://identity.example?other=x",
        "https://identity.example/#fragment",
    ] {
        let mut value = proposal();
        value["target_identity_issuer"] = json!(issuer);
        assert!(parse_proposal(&bytes(&value)).is_err());
    }
    for subject in ["".to_string(), "x".repeat(513), "a\0b".into()] {
        let mut value = proposal();
        value["target_identity_subject"] = json!(subject);
        assert!(parse_proposal(&bytes(&value)).is_err());
    }
}
#[test]
fn acceptance_is_only_an_exact_pending_transfer_and_cannot_reassign_its_target() {
    let value = accept();
    let request = parse_acceptance(&bytes(&value)).unwrap();
    assert_eq!(request.expected_version, 1);
    for field in [
        "target_principal_id",
        "target_identity_subject",
        "roles",
        "expected_root_digest",
    ] {
        let mut value = accept();
        value[field] = json!("replacement");
        assert!(parse_acceptance(&bytes(&value)).is_err());
    }
    for version in [0, 2, u64::MAX] {
        let mut value = accept();
        value["expected_version"] = json!(version);
        assert!(parse_acceptance(&bytes(&value)).is_err());
    }
}
#[test]
fn malformed_duplicate_non_utf8_and_oversized_frames_are_refused() {
    let raw = String::from_utf8(bytes(&accept())).unwrap().replacen(
        '{',
        "{\"tenant_id\":\"another\",",
        1,
    );
    assert!(parse_acceptance(raw.as_bytes()).is_err());
    assert!(parse_proposal(b"[]").is_err());
    assert!(parse_proposal(&[0xff]).is_err());
    assert!(parse_proposal(&vec![b' '; 8193]).is_err());
    assert!(parse_acceptance(&vec![b' '; 4097]).is_err());
}
