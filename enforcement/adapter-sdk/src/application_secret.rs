//! Original-recipient/purpose/version normalization. No plaintext or permission.
use super::{Error, NormalizationContext, Result, build_intent, exact_object, text_field};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VersionRef {
    pub secret_id: String,
    pub version_id: String,
    pub object_digest: String,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub namespace: String,
    pub environment: String,
    pub version_ref: VersionRef,
    pub allowed_purposes: Vec<String>,
    pub allowed_principals: Vec<String>,
}
fn id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}
fn finite(values: &[String]) -> bool {
    !values.is_empty()
        && values.len() <= 128
        && values.iter().all(|v| id(v))
        && values.iter().collect::<BTreeSet<_>>().len() == values.len()
}
impl Profile {
    /// Public protected-setting target. Commits only exact source metadata,
    /// never private paths, source keys, salt or a raw-value digest.
    pub fn configuration_target(&self) -> Result<String> {
        self.validate()?;
        let raw =
            veraxiv_crypto::canonicalize_value(&json!(self)).map_err(|_| Error::InvalidAction)?;
        let mut framed = b"veraxiv:application-secret-configuration:v1\0".to_vec();
        framed.extend(raw);
        Ok(format!(
            "application-secret-{}",
            &veraxiv_crypto::raw_digest(&framed)[7..]
        ))
    }
    pub fn validate(&self) -> Result<()> {
        if !id(&self.namespace)
            || !id(&self.environment)
            || !finite(&self.allowed_purposes)
            || !finite(&self.allowed_principals)
        {
            return Err(Error::InvalidAction);
        }
        veraxiv_contracts::validate("application-secret-version-ref", &json!(self.version_ref))
            .map_err(|_| Error::InvalidAction)
    }
    fn resource(&self) -> Value {
        json!({"provider":"veraxiv_private","type":"application_secret","namespace":self.namespace,"secret_id":self.version_ref.secret_id,"environment":self.environment})
    }
}
pub fn check_action(action: &Value, profile: &Profile) -> Result<()> {
    veraxiv_contracts::validate("action-intent", action).map_err(|_| Error::InvalidAction)?;
    check_metadata(action, profile, text_field(action, "principal_id")?)
}
/// Proposal validation is bound to an authenticated server principal supplied
/// by the caller. It does not manufacture action identity or authorize effects.
pub fn check_proposal(proposal: &Value, profile: &Profile, trusted_principal: &str) -> Result<()> {
    veraxiv_contracts::validate("action-proposal", proposal).map_err(|_| Error::InvalidAction)?;
    if proposal.get("principal_id").is_some_and(|claim| claim.as_str()!=Some(trusted_principal)) {
        return Err(Error::InvalidAction);
    }
    check_metadata(proposal, profile, trusted_principal)
}
fn check_metadata(action: &Value, profile: &Profile, recipient: &str) -> Result<()> {
    profile.validate()?;
    if action["action_type"] != "secret.read"
        || action["normalizer_id"] != "native-application-secret-read"
        || action["normalizer_version"] != "1.0"
        || action["resource"] != profile.resource()
    {
        return Err(Error::InvalidAction);
    }
    let parameters = &action["parameters"];
    if parameters["version_id"] != profile.version_ref.version_id
        || parameters["source_configuration_reference"] != profile.configuration_target()?
        || parameters["object_digest"] != profile.version_ref.object_digest
        || parameters["recipient_principal_id"] != recipient
        || !profile.allowed_principals.iter().any(|p| p == recipient)
        || !profile
            .allowed_purposes
            .iter()
            .any(|p| Some(p.as_str()) == parameters["purpose"].as_str())
    {
        return Err(Error::InvalidAction);
    }
    Ok(())
}
pub fn normalize(
    native: &Value,
    profile: &Profile,
    context: &NormalizationContext<'_>,
) -> Result<Value> {
    exact_object(native, &["secret_id", "purpose"])?;
    profile.validate()?;
    let purpose = text_field(native, "purpose")?;
    if native["secret_id"] != profile.version_ref.secret_id
        || !profile.allowed_purposes.iter().any(|p| p == purpose)
        || !profile
            .allowed_principals
            .iter()
            .any(|p| p == context.principal_id)
    {
        return Err(Error::InvalidAction);
    }
    let action = build_intent(
        "secret.read",
        "native-application-secret-read",
        context,
        profile.resource(),
        json!({"version_id":profile.version_ref.version_id,"object_digest":profile.version_ref.object_digest,"purpose":purpose,"recipient_principal_id":context.principal_id,"data_class":"APPLICATION_DATA","delivery_mode":"ORIGINAL_WORKLOAD_ONCE","source_configuration_reference":profile.configuration_target()?}),
    )?;
    check_action(&action, profile)?;
    Ok(action)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    fn profile() -> Profile {
        Profile {
            namespace: "workspace-data".into(),
            environment: "sandbox".into(),
            version_ref: VersionRef {
                secret_id: "secret-a".into(),
                version_id: format!("sv-{}", "a".repeat(32)),
                object_digest: format!("sha256:{}", "b".repeat(64)),
            },
            allowed_purposes: vec!["ticket-context".into()],
            allowed_principals: vec!["agent-server".into()],
        }
    }
    #[test]
    fn source_configuration_target_binds_every_exact_metadata_profile_field() {
        let original = profile();
        let first = original.configuration_target().unwrap();
        assert_eq!(first.len(), 83);
        assert!(first.starts_with("application-secret-"));
        for field in [
            "namespace",
            "environment",
            "secret_id",
            "version",
            "digest",
            "purpose",
            "recipient",
        ] {
            let mut changed = profile();
            match field {
                "namespace" => changed.namespace = "other-space".into(),
                "environment" => changed.environment = "production".into(),
                "secret_id" => changed.version_ref.secret_id = "other-secret".into(),
                "version" => changed.version_ref.version_id = format!("sv-{}", "c".repeat(32)),
                "digest" => {
                    changed.version_ref.object_digest = format!("sha256:{}", "c".repeat(64))
                }
                "purpose" => changed.allowed_purposes = vec!["other-purpose".into()],
                _ => changed.allowed_principals = vec!["other-recipient".into()],
            };
            assert_ne!(changed.configuration_target().unwrap(), first, "{field}");
        }
    }
    #[test]
    fn source_configuration_target_is_reproducible_from_closed_metadata_only() {
        let p = profile();
        let raw = serde_json::to_vec(&p).unwrap();
        let decoded: Profile = serde_json::from_slice(&raw).unwrap();
        assert_eq!(
            p.configuration_target().unwrap(),
            decoded.configuration_target().unwrap()
        );
        let mut value = json!(p);
        value["key_provider_path"] = json!("/private/key");
        assert!(serde_json::from_value::<Profile>(value).is_err());
    }
    #[test]
    fn invalid_source_metadata_cannot_create_a_configuration_reference() {
        let mut p = profile();
        p.version_ref.version_id = "latest".into();
        assert!(p.configuration_target().is_err());
        let mut p = profile();
        p.allowed_purposes.clear();
        assert!(p.configuration_target().is_err());
    }
    fn native() -> Value {
        json!({"secret_id":"secret-a","purpose":"ticket-context"})
    }
    fn apply(n: &Value, p: &Profile, tasks: Value, agent: bool) -> Result<Value> {
        let chain = json!([{"id":"secret-grant","digest":format!("sha256:{}","c".repeat(64))}]);
        let empty = json!([]);
        let context = NormalizationContext {
            action_id: "read-a",
            tenant_id: "tenant-server",
            organization_id: "org-server",
            principal_id: "agent-server",
            agent_id: if agent { Some("agent-a") } else { None },
            agent_instance_id: if agent {
                Some("instance-original")
            } else {
                None
            },
            idempotency_key: "read-a",
            created_at: Utc.with_ymd_and_hms(2026, 10, 15, 0, 0, 0).unwrap(),
            expires_at: Utc.with_ymd_and_hms(2026, 10, 15, 0, 1, 0).unwrap(),
            delegation_chain: &chain,
            task_refs: &tasks,
            artifact_refs: &empty,
            context_refs: &empty,
        };
        normalize(n, p, &context)
    }
    fn tasks() -> Value {
        json!([{"id":"ticket-a","digest":format!("sha256:{}","d".repeat(64))}])
    }
    fn proposal() -> Value {
        let mut p = apply(&native(), &profile(), tasks(), true).unwrap();
        p.as_object_mut().unwrap().retain(|key, _| {
            [
                "schema_version",
                "action_type",
                "resource",
                "parameters",
                "delegation_chain",
                "task_refs",
                "artifact_refs",
                "context_refs",
                "normalizer_id",
                "normalizer_version",
                "idempotency_key",
                "agent_id",
                "agent_instance_id",
            ]
            .contains(&key.as_str())
        });
        p
    }
    #[test]
    fn exact_proposal_uses_original_server_principal_without_inventing_action_identity() {
        let p = proposal();
        check_proposal(&p, &profile(), "agent-server").unwrap();
        assert!(check_action(&p, &profile()).is_err());
        assert!(p.get("principal_id").is_none());
    }
    #[test]
    fn proposal_cannot_choose_a_different_authenticated_recipient() {
        assert!(check_proposal(&proposal(), &profile(), "other-server").is_err());
    }
    #[test]
    fn proposal_cannot_inject_tenant_principal_or_action_identity() {
        for field in ["tenant_id", "principal_id", "action_id"] {
            let mut p = proposal();
            p[field] = json!("injected");
            assert!(check_proposal(&p, &profile(), "agent-server").is_err());
        }
    }
    #[test]
    fn proposal_pins_source_version_purpose_digest_and_configuration() {
        for field in [
            "version_id",
            "purpose",
            "object_digest",
            "source_configuration_reference",
        ] {
            let mut p = proposal();
            p["parameters"][field] = json!("other");
            assert!(check_proposal(&p, &profile(), "agent-server").is_err());
        }
    }
    #[test]
    fn proposal_rejects_plaintext_and_other_action_domains() {
        let mut p = proposal();
        p["parameters"]["plaintext"] = json!("SYNTHETIC_FORBIDDEN");
        assert!(check_proposal(&p, &profile(), "agent-server").is_err());
        let mut p = proposal();
        p["action_type"] = json!("code.merge");
        assert!(check_proposal(&p, &profile(), "agent-server").is_err());
    }
    #[test]
    fn exact_purpose_version_and_original_workload_recipient_are_frozen() {
        let p = profile();
        let a = apply(&native(), &p, tasks(), true).unwrap();
        assert_eq!(a["action_type"], "secret.read");
        assert_eq!(a["tenant_id"], "tenant-server");
        assert_eq!(a["parameters"]["recipient_principal_id"], "agent-server");
        assert_eq!(a["agent_instance_id"], "instance-original");
        assert_eq!(
            a["parameters"]["object_digest"],
            p.version_ref.object_digest
        );
        assert!(a["artifact_refs"].as_array().unwrap().is_empty());
        check_action(&a, &p).unwrap();
    }
    #[test]
    fn caller_cannot_select_source_paths_credentials_actor_recipient_or_version() {
        for field in [
            "path",
            "key_provider_path",
            "tenant_id",
            "recipient_principal_id",
            "version_id",
            "object_digest",
            "namespace",
            "environment",
            "value",
            "callback_url",
        ] {
            let mut n = native();
            n[field] = json!("injected");
            assert!(apply(&n, &profile(), tasks(), true).is_err(), "{field}");
        }
    }
    #[test]
    fn unlisted_purpose_source_or_principal_refuses() {
        let mut n = native();
        n["purpose"] = json!("other-purpose");
        assert!(apply(&n, &profile(), tasks(), true).is_err());
        n = native();
        n["secret_id"] = json!("other-secret");
        assert!(apply(&n, &profile(), tasks(), true).is_err());
        let mut p = profile();
        p.allowed_principals = vec!["other-principal".into()];
        assert!(apply(&native(), &p, tasks(), true).is_err());
    }
    #[test]
    fn malformed_private_version_digest_and_duplicate_allowlists_refuse() {
        for field in ["version", "digest", "purposes", "principals"] {
            let mut p = profile();
            match field {
                "version" => p.version_ref.version_id = "latest".into(),
                "digest" => p.version_ref.object_digest = "raw-secret-hash".into(),
                "purposes" => p.allowed_purposes.push("ticket-context".into()),
                _ => p.allowed_principals.clear(),
            };
            assert!(apply(&native(), &p, tasks(), true).is_err(), "{field}");
        }
    }
    #[test]
    fn actorless_actions_and_empty_tasks_do_not_become_secret_reads() {
        assert!(apply(&native(), &profile(), tasks(), false).is_err());
        assert!(apply(&native(), &profile(), json!([]), true).is_err());
    }
    #[test]
    fn changed_recipient_class_mode_or_reference_cannot_reuse_approved_action() {
        let p = profile();
        let original = apply(&native(), &p, tasks(), true).unwrap();
        for (field, v) in [
            ("recipient_principal_id", json!("other")),
            ("data_class", json!("MANAGED_CREDENTIAL")),
            ("delivery_mode", json!("CALLBACK")),
            ("version_id", json!(format!("sv-{}", "e".repeat(32)))),
            ("object_digest", json!(format!("sha256:{}", "e".repeat(64)))),
        ] {
            let mut a = original.clone();
            a["parameters"][field] = v;
            assert!(check_action(&a, &p).is_err(), "{field}");
        }
    }
    #[test]
    fn resource_identity_binds_namespace_environment_and_secret_without_aliases() {
        let p = profile();
        let original = apply(&native(), &p, tasks(), true).unwrap();
        let id =
            veraxiv_action_domains::delegation_resource_id("secret.read", &original["resource"])
                .unwrap();
        for (field, v) in [
            ("namespace", "other-space"),
            ("environment", "production"),
            ("secret_id", "other-secret"),
        ] {
            let mut r = original["resource"].clone();
            r[field] = json!(v);
            assert_ne!(
                veraxiv_action_domains::delegation_resource_id("secret.read", &r).unwrap(),
                id
            );
        }
        let mut r = original["resource"].clone();
        r["id"] = json!("caller-alias");
        assert!(veraxiv_action_domains::delegation_resource_id("secret.read", &r).is_err());
    }
}
