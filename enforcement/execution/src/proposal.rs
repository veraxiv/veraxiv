//! Turns an immutable public proposal into the exact normalized-intent shape.
//! Identity and time authority are supplied by the Rust-authenticated caller;
//! proposal fields remain untrusted action input.
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde_json::{Map, Value, json};

use crate::Error;

#[derive(Debug, Clone)]
pub struct AuthenticatedActor<'a> {
    pub tenant_id: &'a str,
    pub organization_id: &'a str,
    pub principal_id: &'a str,
    pub agent_id: Option<&'a str>,
    pub agent_instance_id: Option<&'a str>,
    pub valid_until: DateTime<Utc>,
}

/// Construct an action-intent from a schema-valid, immutable proposal. Any
/// identity hints must agree with the live authenticated registry projection;
/// tenant/principal/agent authority is always overwritten from that projection.
pub fn normalize_proposal(
    proposal: &Value,
    action_id: &str,
    actor: &AuthenticatedActor<'_>,
    now: DateTime<Utc>,
) -> Result<Value, Error> {
    veraxiv_contracts::validate("action-proposal", proposal).map_err(|_| Error::Request)?;
    if proposal["action_type"] == "artifact.publish"
        && (proposal["artifact_refs"]
            .as_array()
            .is_none_or(|references| {
                references.len() != 1
                    || references[0]["digest"] != proposal["parameters"]["content_digest"]
            }))
    {
        return Err(Error::Request);
    }
    for (field, authoritative) in [
        ("principal_id", Some(actor.principal_id)),
        ("agent_id", actor.agent_id),
        ("agent_instance_id", actor.agent_instance_id),
    ] {
        if proposal
            .get(field)
            .is_some_and(|value| value.as_str() != authoritative)
        {
            return Err(Error::Forbidden);
        }
    }
    if actor.agent_id.is_some() != actor.agent_instance_id.is_some()
        || actor.tenant_id.is_empty()
        || actor.organization_id.is_empty()
        || actor.principal_id.is_empty()
        || action_id.is_empty()
    {
        return Err(Error::Authentication);
    }
    let created_at =
        DateTime::from_timestamp_millis(now.timestamp_millis()).ok_or(Error::Request)?;
    let expires_at = (created_at + Duration::minutes(5)).min(actor.valid_until);
    if expires_at <= created_at {
        return Err(Error::Expired);
    }
    let format = |time: DateTime<Utc>| time.to_rfc3339_opts(SecondsFormat::Millis, true);
    let mut intent = Map::new();
    for field in [
        "action_type",
        "artifact_refs",
        "context_refs",
        "delegation_chain",
        "idempotency_key",
        "normalizer_id",
        "normalizer_version",
        "parameters",
        "reason",
        "resource",
        "task_refs",
    ] {
        if let Some(value) = proposal.get(field) {
            intent.insert(field.to_owned(), value.clone());
        }
    }
    intent.insert("action_id".into(), json!(action_id));
    intent.insert("created_at".into(), json!(format(created_at)));
    intent.insert("expires_at".into(), json!(format(expires_at)));
    intent.insert("kind".into(), json!("action-intent"));
    intent.insert("organization_id".into(), json!(actor.organization_id));
    intent.insert("principal_id".into(), json!(actor.principal_id));
    intent.insert("schema_version".into(), json!("1.0"));
    intent.insert("tenant_id".into(), json!(actor.tenant_id));
    if let Some(agent) = actor.agent_id {
        intent.insert("agent_id".into(), json!(agent));
    }
    if let Some(instance) = actor.agent_instance_id {
        intent.insert("agent_instance_id".into(), json!(instance));
    }
    let intent = Value::Object(intent);
    veraxiv_contracts::validate("action-intent", &intent).map_err(|_| Error::Request)?;
    Ok(intent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn proposal() -> Value {
        json!({
            "schema_version":"1.0", "action_type":"local.conformance",
            "normalizer_id":"local-conformance", "normalizer_version":"1.0",
            "idempotency_key":"proposal-1", "parameters":{"content_digest":format!("sha256:{}", "a".repeat(64))},
            "resource":{"provider":"local","type":"conformance","id":"suite-1","environment":"sandbox"},
            "delegation_chain":[{"id":"grant-1","digest":format!("sha256:{}", "b".repeat(64))}],
            "task_refs":[], "artifact_refs":[], "context_refs":[]
        })
    }

    fn artifact_proposal() -> Value {
        let digest = format!("sha256:{}", "d".repeat(64));
        json!({
            "schema_version":"1.0", "action_type":"artifact.publish",
            "normalizer_id":"azure-blob-publish", "normalizer_version":"1.0",
            "idempotency_key":"artifact-proposal-1", "parameters":{"content_digest":digest},
            "resource":{"provider":"azure","type":"blob_container","account":"veraxivtest",
                "container":"releases","environment":"staging"},
            "delegation_chain":[{"id":"grant-1","digest":format!("sha256:{}", "b".repeat(64))}],
            "task_refs":[{"id":"release-1","digest":format!("sha256:{}", "c".repeat(64))}],
            "artifact_refs":[{"id":"artifact-1","digest":digest}], "context_refs":[]
        })
    }

    fn actor<'a>(tenant: &'a str, principal: &'a str) -> AuthenticatedActor<'a> {
        AuthenticatedActor {
            tenant_id: tenant,
            organization_id: "org-1",
            principal_id: principal,
            agent_id: Some("agent-1"),
            agent_instance_id: Some("instance-1"),
            valid_until: Utc.with_ymd_and_hms(2026, 10, 8, 1, 0, 0).unwrap(),
        }
    }

    #[test]
    fn cloud_run_proposals_preserve_observed_preconditions_and_separate_rollback() {
        let now = Utc.with_ymd_and_hms(2026, 10, 8, 0, 0, 0).unwrap();
        let mut source = proposal();
        source["action_type"] = json!("deploy.rollback");
        source["normalizer_id"] = json!("gcp-cloud-run");
        source["resource"] = json!({"provider":"gcp","type":"cloud_run_service","project":"project-a","region":"us-central1","service":"api","environment":"staging"});
        source["parameters"] = json!({"image_digest":format!("sha256:{}", "a".repeat(64)),"revision":"api-00001","traffic":[{"revision":"api-00001","percent":100}],"expected_current_image":format!("us-docker.pkg.dev/project-a/app/api@sha256:{}", "b".repeat(64)),"expected_generation":"5","expected_etag":"etag-5","expected_serving_revision":"api-00005"});
        let intent = normalize_proposal(
            &source,
            "rollback-1",
            &actor("tenant-1", "principal-1"),
            now,
        )
        .unwrap();
        assert_eq!(intent["action_type"], "deploy.rollback");
        assert_eq!(intent["parameters"], source["parameters"]);
        assert_eq!(intent["principal_id"], "principal-1");
        for field in [
            "expected_current_image",
            "expected_generation",
            "expected_etag",
            "expected_serving_revision",
        ] {
            let mut missing = source.clone();
            missing["parameters"].as_object_mut().unwrap().remove(field);
            assert!(
                normalize_proposal(
                    &missing,
                    "rollback-1",
                    &actor("tenant-1", "principal-1"),
                    now
                )
                .is_err()
            );
        }
        let mut promote = source;
        promote["action_type"] = json!("deploy.promote");
        let promoted = normalize_proposal(
            &promote,
            "promotion-1",
            &actor("tenant-1", "principal-1"),
            now,
        )
        .unwrap();
        assert_eq!(promoted["action_type"], "deploy.promote");
    }
    #[test]
    fn proposal_normalization_uses_authenticated_identity_and_server_time() {
        let now = Utc.with_ymd_and_hms(2026, 10, 8, 0, 0, 0).unwrap();
        let intent = normalize_proposal(
            &proposal(),
            "action-1",
            &actor("tenant-1", "principal-1"),
            now,
        )
        .unwrap();
        assert_eq!(intent["tenant_id"], "tenant-1");
        assert_eq!(intent["organization_id"], "org-1");
        assert_eq!(intent["principal_id"], "principal-1");
        assert_eq!(intent["agent_id"], "agent-1");
        assert_eq!(intent["action_id"], "action-1");
        assert_eq!(intent["kind"], "action-intent");
        assert_eq!(intent["created_at"], "2026-10-08T00:00:00.000Z");
        assert_eq!(intent["expires_at"], "2026-10-08T00:05:00.000Z");
    }

    #[test]
    fn forged_identity_hints_and_mismatched_agent_context_are_rejected() {
        let now = Utc.with_ymd_and_hms(2026, 10, 8, 0, 0, 0).unwrap();
        let mut forged = proposal();
        forged["principal_id"] = json!("attacker");
        assert_eq!(
            normalize_proposal(&forged, "action-1", &actor("tenant-1", "principal-1"), now),
            Err(Error::Forbidden)
        );
        let mut forged = proposal();
        forged["agent_id"] = json!("attacker-agent");
        forged["agent_instance_id"] = json!("instance-1");
        assert_eq!(
            normalize_proposal(&forged, "action-1", &actor("tenant-1", "principal-1"), now),
            Err(Error::Forbidden)
        );
    }

    #[test]
    fn expired_identity_context_cannot_create_a_fresh_action_intent() {
        let now = Utc.with_ymd_and_hms(2026, 10, 8, 0, 0, 0).unwrap();
        let mut expired = actor("tenant-1", "principal-1");
        expired.valid_until = now;
        assert_eq!(
            normalize_proposal(&proposal(), "action-1", &expired, now),
            Err(Error::Expired)
        );
    }

    #[test]
    fn unsupported_fields_and_malformed_proposals_do_not_become_action_intents() {
        let now = Utc.with_ymd_and_hms(2026, 10, 8, 0, 0, 0).unwrap();
        let mut malformed = proposal();
        malformed["decision"] = json!({"outcome":"ALLOW"});
        assert_eq!(
            normalize_proposal(
                &malformed,
                "action-1",
                &actor("tenant-1", "principal-1"),
                now
            ),
            Err(Error::Request)
        );
    }

    #[test]
    fn artifact_publication_requires_one_reference_matching_the_approved_digest() {
        let now = Utc.with_ymd_and_hms(2026, 10, 8, 0, 0, 0).unwrap();
        let mut valid = artifact_proposal();
        veraxiv_contracts::validate("action-proposal", &valid).unwrap();
        assert_eq!(
            valid["artifact_refs"][0]["digest"],
            valid["parameters"]["content_digest"]
        );
        let intent = normalize_proposal(
            &valid,
            "action-artifact-1",
            &actor("tenant-1", "principal-1"),
            now,
        )
        .unwrap();
        assert_eq!(intent["action_type"], "artifact.publish");
        assert_eq!(
            intent["artifact_refs"][0]["digest"],
            intent["parameters"]["content_digest"]
        );

        valid["parameters"]["content_digest"] = json!(format!("sha256:{}", "e".repeat(64)));
        assert_eq!(
            normalize_proposal(
                &valid,
                "action-artifact-2",
                &actor("tenant-1", "principal-1"),
                now,
            ),
            Err(Error::Request)
        );
    }
}
