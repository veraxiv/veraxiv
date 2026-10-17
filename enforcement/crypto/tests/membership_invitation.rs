use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use veraxiv_crypto::membership_invitation::{Operation, parse_create, parse_transition};
fn now() -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).unwrap()
}
fn create() -> Value {
    json!({"schema_version":"1.0","tenant_id":"tenant-a","organization_id":"org-a","principal_id":"human-a","invitation_id":"invite-a","recipient_issuer":"https://identity.example/realms/local","recipient_subject":"original-subject","expected_generation":3,"expires_at":"2027-01-15T08:10:00.000Z","idempotency_key":"create-invite"})
}
fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}
fn transition() -> Value {
    json!({"schema_version":"1.0","tenant_id":"tenant-a","invitation_id":"invite-a","expected_version":1,"idempotency_key":"accept-invite"})
}
#[test]
fn creation_is_exact_bound_intent_and_historical_shape_does_not_renew_expiry() {
    let mut value = create();
    value["expires_at"] = json!(
        chrono::DateTime::from_timestamp(now().timestamp() + 600, 0)
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    );
    let request = parse_create(&bytes(&value), now()).unwrap();
    assert_eq!(request.recipient_subject, "original-subject");
    assert_eq!(request.organization_id, "org-a");
    assert_eq!(
        bytes(&serde_json::to_value(&request).unwrap()),
        bytes(&value)
    );
    assert!(request.validate_shape().is_ok());
    assert!(
        request
            .validate_creation(now() + chrono::Duration::seconds(601))
            .is_err()
    );
}
#[test]
fn request_cannot_carry_roles_principal_type_token_or_workload_fields() {
    for field in [
        "roles",
        "role",
        "principal_type",
        "token",
        "agent_id",
        "workload_authority",
        "authenticated_owner",
    ] {
        let mut value = create();
        value[field] = json!("asserted");
        assert!(parse_create(&bytes(&value), now()).is_err());
    }
}
#[test]
fn creation_requires_all_recipient_and_scope_fields_and_correct_types() {
    for field in [
        "tenant_id",
        "organization_id",
        "principal_id",
        "invitation_id",
        "recipient_issuer",
        "recipient_subject",
        "expected_generation",
        "expires_at",
        "idempotency_key",
    ] {
        let mut value = create();
        value.as_object_mut().unwrap().remove(field);
        assert!(parse_create(&bytes(&value), now()).is_err());
        let mut value = create();
        value[field] = Value::Null;
        assert!(parse_create(&bytes(&value), now()).is_err());
    }
}
#[test]
fn creation_refuses_expired_overlong_or_fractional_invitation_lifetimes() {
    for seconds in [-1, 0, 29, 604801] {
        let mut value = create();
        value["expires_at"] = json!(
            (now() + chrono::Duration::seconds(seconds))
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        );
        assert!(parse_create(&bytes(&value), now()).is_err());
    }
    for seconds in [30, 600, 604800] {
        let mut value = create();
        value["expires_at"] = json!(
            (now() + chrono::Duration::seconds(seconds))
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        );
        assert!(parse_create(&bytes(&value), now()).is_ok());
    }
    let mut value = create();
    value["expires_at"] = json!(
        (now() + chrono::Duration::seconds(600) + chrono::Duration::milliseconds(1))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    );
    assert!(parse_create(&bytes(&value), now()).is_err());
}
#[test]
fn issuer_and_subject_cannot_be_empty_ambiguous_or_injected() {
    for issuer in [
        "http://idp.example",
        "https:///missing-host",
        "https://a..b",
        "https://user@idp.example",
        "https://idp.example?claim=x",
        "https://idp.example/#x",
        "https://idp.example:0",
        "https://idp.example:65536",
        "https://idp.example\n",
        "https://-bad.example",
    ] {
        let mut value = create();
        value["recipient_issuer"] = json!(issuer);
        assert!(parse_create(&bytes(&value), now()).is_err());
    }
    for subject in ["".to_string(), "a".repeat(513), "subject\0other".into()] {
        let mut value = create();
        value["recipient_subject"] = json!(subject);
        assert!(parse_create(&bytes(&value), now()).is_err());
    }
}
#[test]
fn unsafe_generation_and_directory_identifiers_are_rejected() {
    for generation in [0, 9_007_199_254_740_991, u64::MAX] {
        let mut value = create();
        value["expected_generation"] = json!(generation);
        assert!(parse_create(&bytes(&value), now()).is_err());
    }
    for field in [
        "tenant_id",
        "organization_id",
        "principal_id",
        "invitation_id",
        "idempotency_key",
    ] {
        for identifier in [
            "".to_string(),
            "../tenant".into(),
            "_not-initial".into(),
            "id\0suffix".into(),
            "a".repeat(129),
        ] {
            let mut value = create();
            value[field] = json!(identifier);
            assert!(parse_create(&bytes(&value), now()).is_err());
        }
    }
}
#[test]
fn transition_is_pending_version_only_and_cannot_reassign_recipient_or_permissions() {
    let request = parse_transition(&bytes(&transition())).unwrap();
    assert_eq!(request.expected_version, 1);
    for field in [
        "recipient_subject",
        "principal_id",
        "roles",
        "organization_id",
        "expires_at",
    ] {
        let mut value = transition();
        value[field] = json!("altered");
        assert!(parse_transition(&bytes(&value)).is_err());
    }
    for version in [0, 2, u64::MAX] {
        let mut value = transition();
        value["expected_version"] = json!(version);
        assert!(parse_transition(&bytes(&value)).is_err());
    }
    assert_eq!(
        Operation::parse("accept-membership-invitation").unwrap(),
        Operation::Accept
    );
    assert!(Operation::parse("grant-role").is_err());
}
#[test]
fn duplicate_non_utf8_oversized_and_array_frames_are_refused() {
    let value = String::from_utf8(bytes(&transition())).unwrap();
    let duplicate = value.replacen('{', "{\"tenant_id\":\"other\",", 1);
    assert!(parse_transition(duplicate.as_bytes()).is_err());
    assert!(parse_transition(b"[]").is_err());
    assert!(parse_transition(&[0xff]).is_err());
    assert!(parse_transition(&vec![b' '; 4097]).is_err());
    assert!(parse_create(&vec![b' '; 8193], now()).is_err());
}
