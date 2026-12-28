use serde_json::json;
use veraxiv_crypto::{console_root_witness::Request, workspace_provisioning::parse_catalog};
fn catalog() -> serde_json::Value {
    json!({"schema_version":"1.0","catalog_id":"local-cloud-slots","slots":[{"tenant_id":"fresh-a","organization_id":"org-a","principal_id":"human-a","expected_generation":2},{"tenant_id":"fresh-b","organization_id":"org-b","principal_id":"human-b","expected_generation":2}]})
}
fn request() -> Request {
    Request {
        schema_version: "1.0".into(),
        tenant_id: "fresh-a".into(),
        principal_id: "human-a".into(),
        expected_generation: 2,
        idempotency_key: "first-owner".into(),
    }
}
#[test]
fn admits_only_exact_operator_staged_target_and_generation() {
    let parsed = parse_catalog(&serde_json::to_vec(&catalog()).unwrap()).unwrap();
    let admitted = parsed.admit(&request()).unwrap();
    assert_eq!(admitted.organization_id, "org-a");
    let mut wrong = request();
    wrong.tenant_id = "existing-tenant".into();
    assert!(parsed.admit(&wrong).is_err());
    wrong = request();
    wrong.principal_id = "another-human".into();
    assert!(parsed.admit(&wrong).is_err());
    wrong = request();
    wrong.expected_generation = 3;
    assert!(parsed.admit(&wrong).is_err());
}
#[test]
fn duplicate_tenants_and_aliasing_slots_are_rejected() {
    let mut value = catalog();
    value["slots"][1]["tenant_id"] = json!("fresh-a");
    assert!(parse_catalog(&serde_json::to_vec(&value).unwrap()).is_err());
    let mut value = catalog();
    value["slots"][0]["tenant_id"] = json!("../../tenant");
    assert!(parse_catalog(&serde_json::to_vec(&value).unwrap()).is_err());
}
#[test]
fn closed_catalog_cannot_introduce_credentials_model_roles_or_caller_identity() {
    for (field, value) in [
        ("roles", json!(["access_admin"])),
        ("identity_subject", json!("claimed")),
        ("signing_key", json!("secret")),
        ("provider", json!("model")),
    ] {
        let mut catalog = catalog();
        catalog["slots"][0][field] = value;
        assert!(parse_catalog(&serde_json::to_vec(&catalog).unwrap()).is_err());
    }
}
#[test]
fn empty_over_capacity_unsafe_generation_and_wrong_version_catalogs_fail() {
    for generation in [json!(0), json!(2.5), json!("2"), json!(9007199254740992u64)] {
        let mut value = catalog();
        value["slots"][0]["expected_generation"] = generation;
        assert!(parse_catalog(&serde_json::to_vec(&value).unwrap()).is_err());
    }
    for value in [
        json!({"schema_version":"1.0","catalog_id":"slots","slots":[]}),
        json!({"schema_version":"1.0","catalog_id":"slots","slots":vec![catalog()["slots"][0].clone();101]}),
    ] {
        assert!(parse_catalog(&serde_json::to_vec(&value).unwrap()).is_err());
    }
    let mut value = catalog();
    value["slots"][0]["expected_generation"] = json!(9007199254740991u64);
    assert!(parse_catalog(&serde_json::to_vec(&value).unwrap()).is_err());
    value = catalog();
    value["schema_version"] = json!("2.0");
    assert!(parse_catalog(&serde_json::to_vec(&value).unwrap()).is_err());
}
#[test]
fn duplicate_escaped_keys_invalid_utf8_and_oversized_catalogs_fail() {
    let value = serde_json::to_string(&catalog()).unwrap().replace(
        "\"schema_version\":\"1.0\"",
        "\"schema_version\":\"1.0\",\"\\u0073chema_version\":\"1.0\"",
    );
    assert!(parse_catalog(value.as_bytes()).is_err());
    assert!(parse_catalog(&[0xff]).is_err());
    assert!(parse_catalog(&vec![b' '; 65537]).is_err());
}
