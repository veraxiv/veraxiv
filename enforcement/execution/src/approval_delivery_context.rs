//! Private notification preparation only. Gateway callers must first verify
//! the current signed evaluation and active policy; this module grants nothing.
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde_json::{Value, json};
use veraxiv_approval::ApprovalContext;
type Result<T> = std::result::Result<T, &'static str>;
fn id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}
pub fn valid_readers(readers: &[String]) -> bool {
    readers.len() <= 64
        && readers.iter().all(|v| id(v))
        && readers
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            == readers.len()
}
pub fn reviewer_request(raw: &[u8]) -> Result<String> {
    if raw.len() > 4096 {
        return Err("NOTIFICATION_CONTEXT_REQUEST_INVALID");
    }
    let value = veraxiv_crypto::parse(raw).map_err(|_| "NOTIFICATION_CONTEXT_REQUEST_INVALID")?;
    if value.as_object().is_none_or(|v| v.len() != 2) || value["schema_version"] != "1.0" {
        return Err("NOTIFICATION_CONTEXT_REQUEST_INVALID");
    }
    value["reviewer_principal_id"]
        .as_str()
        .filter(|v| id(v))
        .map(str::to_owned)
        .ok_or("NOTIFICATION_CONTEXT_REQUEST_INVALID")
}
pub fn reader_allowed(
    readers: &[String],
    tenant: &str,
    organization: &str,
    authenticated_tenant: &str,
    authenticated_principal: &str,
    projection: &Value,
) -> bool {
    valid_readers(readers)
        && tenant == authenticated_tenant
        && projection["tenant_id"] == tenant
        && projection["organization_id"] == organization
        && projection["principal_id"] == authenticated_principal
        && readers.iter().any(|p| p == authenticated_principal)
        && projection["agent_id"]
            .as_str()
            .is_some_and(|v| !v.is_empty())
        && projection["instance_id"]
            .as_str()
            .is_some_and(|v| !v.is_empty())
}
pub struct Reviewer {
    pub principal_id: String,
    pub principal_type: String,
    pub principal_status: String,
    pub reviewer_status: String,
    pub tenant_status: String,
    pub roles: Vec<String>,
    pub scope: Value,
    pub version: i64,
}
/// Result is for the checked private IPC channel, not a portable signed proof.
pub fn summary(
    context: &ApprovalContext,
    reviewer: &Reviewer,
    now: DateTime<Utc>,
    deadlines: &[DateTime<Utc>],
) -> Result<Value> {
    if reviewer.version < 1
        || reviewer.principal_type != "human"
        || reviewer.principal_status != "active"
        || reviewer.reviewer_status != "active"
        || reviewer.tenant_status != "active"
        || !veraxiv_approval::reviewer_authorized_for_context(
            &reviewer.principal_id,
            &reviewer.roles,
            &reviewer.scope,
            context,
        )
    {
        return Err("NOTIFICATION_REVIEWER_REFUSED");
    }
    if deadlines.len() < 3 {
        return Err("NOTIFICATION_CONTEXT_EXPIRED");
    }
    let until = deadlines
        .iter()
        .copied()
        .min()
        .unwrap()
        .min(now + Duration::seconds(30));
    if until <= now + Duration::seconds(1) {
        return Err("NOTIFICATION_CONTEXT_EXPIRED");
    }
    Ok(
        json!({"schema_version":"1.0","tenant_id":context.tenant_id,"action_id":context.action_id,"reviewer_principal_id":reviewer.principal_id,
  "reviewer_version":reviewer.version,"action_digest":context.action_digest,"decision_context_digest":context.decision_context_digest,"basis_decision_digest":context.basis_decision_digest,
  "policy_bundle_digest":context.policy_bundle_digest,"activation_generation":context.activation_generation,
  "prepared_at":now.to_rfc3339_opts(SecondsFormat::Millis,true),"valid_until":until.to_rfc3339_opts(SecondsFormat::Millis,true),
  "verification":"NATIVE_CURRENT_REVIEW_CONTEXT_VERIFIED","authorization":"NONE"}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (ApprovalContext, Reviewer, DateTime<Utc>, Vec<DateTime<Utc>>) {
        let now = DateTime::parse_from_rfc3339("2026-10-16T00:00:00.000Z")
            .unwrap()
            .with_timezone(&Utc);
        // Pure boundary fixture, never a signed evaluation or live authority proof.
        let context = ApprovalContext {
            tenant_id: "tenant".into(),
            action_id: "action".into(),
            action_digest: format!("sha256:{}", "a".repeat(64)),
            decision_context_digest: format!("sha256:{}", "b".repeat(64)),
            basis_decision_digest: format!("sha256:{}", "c".repeat(64)),
            decision_context: json!({}),
            policy_decision_envelope: vec![],
            policy_bundle_digest: format!("sha256:{}", "d".repeat(64)),
            activation_generation: 1,
            action_type: "artifact.publish".into(),
            resource_id: "resource".into(),
            environment: "sandbox".into(),
            task_ids: vec!["task".into()],
            initiating_principal_id: "initiator".into(),
            additional_prohibited_reviewers: ["agent".into()].into(),
            required_roles: ["reviewer-role".into()].into(),
            step_up_required: true,
            ttl_ms: 300000,
            max_ttl_ms: 7200000,
        };
        let reviewer = Reviewer {
            principal_id: "reviewer".into(),
            principal_type: "human".into(),
            principal_status: "active".into(),
            reviewer_status: "active".into(),
            tenant_status: "active".into(),
            roles: vec!["reviewer-role".into()],
            scope: json!({"actions":["artifact.publish"],"resources":["resource"],"tasks":["task"],"environments":["sandbox"],"constraints":[]}),
            version: 1,
        };
        (
            context,
            reviewer,
            now,
            vec![now + Duration::seconds(100); 3],
        )
    }
    #[test]
    fn notification_summary_has_exact_bindings_no_raw_context_or_authority() {
        let (c, r, n, d) = fixture();
        let v = summary(&c, &r, n, &d).unwrap();
        assert_eq!(v["authorization"], "NONE");
        assert_eq!(v["decision_context_digest"], c.decision_context_digest);
        assert_eq!(v["basis_decision_digest"], c.basis_decision_digest);
        assert_eq!(v["reviewer_principal_id"], "reviewer");
        assert!(v.get("decision_context").is_none());
        assert!(v.get("policy_decision_envelope").is_none());
        assert_eq!(v["valid_until"], "2026-10-16T00:00:30.000Z");
    }
    #[test]
    fn notification_reviewer_must_be_active_human_and_versioned() {
        for field in ["type", "principal", "reviewer", "tenant", "version"] {
            let (c, mut r, n, d) = fixture();
            match field {
                "type" => r.principal_type = "agent".into(),
                "principal" => r.principal_status = "revoked".into(),
                "reviewer" => r.reviewer_status = "revoked".into(),
                "tenant" => r.tenant_status = "suspended".into(),
                _ => r.version = 0,
            };
            assert!(summary(&c, &r, n, &d).is_err(), "{field}");
        }
    }
    #[test]
    fn notification_self_agent_and_wrong_role_reviewers_refuse() {
        for name in ["initiator", "agent"] {
            let (c, mut r, n, d) = fixture();
            r.principal_id = name.into();
            assert!(summary(&c, &r, n, &d).is_err());
        }
        let (c, mut r, n, d) = fixture();
        r.roles = vec!["other-role".into()];
        assert!(summary(&c, &r, n, &d).is_err());
    }
    #[test]
    fn notification_reviewer_scope_must_cover_exact_action_resource_task_environment() {
        for field in ["actions", "resources", "tasks", "environments"] {
            let (c, mut r, n, d) = fixture();
            r.scope[field] = json!(["other"]);
            assert!(summary(&c, &r, n, &d).is_err(), "{field}");
        }
    }
    #[test]
    fn notification_expiry_narrows_every_native_deadline_and_rejects_missing_or_expired() {
        let (c, r, n, mut d) = fixture();
        d[1] = n + Duration::seconds(5);
        assert_eq!(
            summary(&c, &r, n, &d).unwrap()["valid_until"],
            "2026-10-16T00:00:05.000Z"
        );
        for at in [n, n - Duration::seconds(1), n + Duration::seconds(1)] {
            d[1] = at;
            assert!(summary(&c, &r, n, &d).is_err());
        }
        assert!(summary(&c, &r, n, &d[..2]).is_err());
    }
    #[test]
    fn notification_reader_configuration_is_finite_and_unique() {
        assert!(valid_readers(&[]));
        assert!(valid_readers(&["worker".into()]));
        assert!(!valid_readers(&["worker".into(), "worker".into()]));
        assert!(!valid_readers(&["*".into()]));
        assert!(!valid_readers(
            &(0..65).map(|v| format!("worker-{v}")).collect::<Vec<_>>()
        ));
    }
    #[test]
    fn notification_request_is_closed_and_has_no_tenant_or_actor_authority() {
        assert_eq!(
            reviewer_request(br#"{"schema_version":"1.0","reviewer_principal_id":"reviewer"}"#)
                .unwrap(),
            "reviewer"
        );
        for raw in [br#"{"schema_version":"1.0","reviewer_principal_id":"reviewer","tenant_id":"other"}"#.as_slice(),br#"{"schema_version":"1.0","reviewer_principal_id":"reviewer","principal_id":"worker"}"#.as_slice(),br#"{"schema_version":"1.0","reviewer_principal_id":"*"}"#.as_slice()]{assert!(reviewer_request(raw).is_err());}
    }
    #[test]
    fn notification_duplicate_unknown_and_oversized_requests_refuse() {
        for raw in [br#"{"schema_version":"1.0","reviewer_principal_id":"reviewer","reviewer_principal_id":"other"}"#.to_vec(),vec![b'x';4097],b"[]".to_vec(),b"{}".to_vec()]{assert!(reviewer_request(&raw).is_err());}
    }
    #[test]
    fn notification_reader_requires_original_pinned_subject_and_registry_projection() {
        let p = json!({"tenant_id":"tenant","organization_id":"org","principal_id":"worker","agent_id":"agent","instance_id":"run"});
        assert!(reader_allowed(
            &["worker".into()],
            "tenant",
            "org",
            "tenant",
            "worker",
            &p
        ));
        for (t, o, a) in [
            ("other", "org", "worker"),
            ("tenant", "other", "worker"),
            ("tenant", "org", "other"),
        ] {
            assert!(!reader_allowed(&["worker".into()], t, o, "tenant", a, &p));
        }
        assert!(!reader_allowed(
            &[],
            "tenant",
            "org",
            "tenant",
            "worker",
            &p
        ));
    }
    #[test]
    fn notification_body_cannot_supply_missing_native_workload_projection() {
        let p = json!({"tenant_id":"tenant","organization_id":"org","principal_id":"worker"});
        assert!(!reader_allowed(
            &["worker".into()],
            "tenant",
            "org",
            "tenant",
            "worker",
            &p
        ));
    }
}
