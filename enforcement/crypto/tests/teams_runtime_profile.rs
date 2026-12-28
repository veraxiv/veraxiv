use serde_json::{Value, json};
use veraxiv_crypto::runtime_configuration::{
    Category, Implementation, parse_profile, parse_request, parse_request_shape,
};
fn profile() -> Value {
    json!({"schema_version":"1.0","tenant_id":"tenant-a","profile_id":"teams-review","category":"APPROVAL_CHANNEL","implementation":"TEAMS_APPROVAL_DELIVERY","runtime_identity":"teams-worker","managed_target_reference":format!("teams-review-{}","a".repeat(64)),"provider_id":null,"provider_model":null,"provider_version":null,"allowed_credential_references":["teams-token-v1"],"allow_no_credential":false})
}
fn parse(
    v: &Value,
) -> veraxiv_crypto::Result<veraxiv_crypto::runtime_configuration::RuntimeProfile> {
    parse_profile(&serde_json::to_vec(v).unwrap())
}
fn draft(p: &veraxiv_crypto::runtime_configuration::RuntimeProfile) -> Value {
    json!({"schema_version":"1.0","tenant_id":"tenant-a","profile_id":"teams-review","expected_revision":0,"expected_profile_digest":p.digest().unwrap(),"idempotency_key":"owned-enable","enabled":true,"credential_reference":"teams-token-v1","model":null,"target":{"managed_target_reference":p.managed_target_reference}})
}
#[test]
fn teams_profile_is_a_distinct_credential_bound_approval_channel() {
    let p = parse(&profile()).unwrap();
    assert!(matches!(p.category, Category::ApprovalChannel));
    assert!(matches!(
        p.implementation,
        Implementation::TeamsApprovalDelivery
    ));
    assert!(parse_request(&serde_json::to_vec(&draft(&p)).unwrap(), &p).is_ok());
}
#[test]
fn teams_profile_refuses_slack_or_malformed_destination_references() {
    for reference in [
        format!("slack-review-{}", "a".repeat(64)),
        format!("teams-review-{}", "A".repeat(64)),
        "teams-review-short".into(),
        format!("teams-review-{}x", "a".repeat(64)),
    ] {
        let mut p = profile();
        p["managed_target_reference"] = json!(reference);
        assert!(parse(&p).is_err());
    }
}
#[test]
fn teams_requires_finite_credentials_and_exact_category() {
    for (field, value) in [
        ("allow_no_credential", json!(true)),
        ("allowed_credential_references", json!([])),
        (
            "allowed_credential_references",
            json!(["teams-token-v1", "teams-token-v1"]),
        ),
        ("category", json!("TARGET_ADAPTER")),
    ] {
        let mut p = profile();
        p[field] = value;
        assert!(parse(&p).is_err());
    }
}
#[test]
fn teams_request_cannot_substitute_tenant_profile_credential_or_destination() {
    let p = parse(&profile()).unwrap();
    for (field, value) in [
        ("tenant_id", json!("tenant-b")),
        ("profile_id", json!("slack-review")),
        ("credential_reference", json!("other")),
        (
            "target",
            json!({"managed_target_reference":format!("teams-review-{}","b".repeat(64))}),
        ),
    ] {
        let mut d = draft(&p);
        d[field] = value;
        assert!(parse_request(&serde_json::to_vec(&d).unwrap(), &p).is_err());
    }
}
#[test]
fn teams_profile_and_request_reject_inline_secret_authority_and_duplicate_fields() {
    let p = parse(&profile()).unwrap();
    for field in ["access_token", "action_secret", "actor", "permission"] {
        let mut v = profile();
        v[field] = json!("injected");
        assert!(parse(&v).is_err());
        let mut d = draft(&p);
        d[field] = json!("injected");
        assert!(parse_request(&serde_json::to_vec(&d).unwrap(), &p).is_err());
    }
    let raw = serde_json::to_string(&profile())
        .unwrap()
        .replace("\"tenant_id\":", "\"tenant_id\":\"other\",\"tenant_id\":");
    assert!(parse_profile(raw.as_bytes()).is_err());
}
#[test]
fn teams_configuration_rejects_model_settings_and_exhausted_revision() {
    let p = parse(&profile()).unwrap();
    let mut d = draft(&p);
    d["model"] = json!({"mode":"APPROVAL_CHANNEL","contract_id":null,"contract_version":null,"provider_id":"model","provider_version":"v1","maximum_context_bytes":1024,"timeout_ms":100,"privacy_mode":"FULL_CLOUD","failure_behavior":"ERROR_FAIL_CLOSED"});
    assert!(parse_request_shape(&serde_json::to_vec(&d).unwrap()).is_err());
    let mut d = draft(&p);
    d["expected_revision"] = json!(9_007_199_254_740_990u64);
    assert!(parse_request(&serde_json::to_vec(&d).unwrap(), &p).is_err());
}
