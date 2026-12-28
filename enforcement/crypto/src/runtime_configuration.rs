//! Closed desired runtime configuration. Valid data does not grant authority,
//! install a worker, qualify a model or prove provider availability.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Category {
    TargetAdapter,
    ApprovalChannel,
    DecisionModel,
    AdvisorySummary,
}
#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Implementation {
    SlackApprovalDelivery,
    TeamsApprovalDelivery,
    GithubApprovalDelivery,
    Github,
    CloudRun,
    AzureBlob,
    AwsIamReadOnly,
    PostgresNative,
    ApplicationSecretNative,
    TypesafeJev,
    CloudflareClef,
    CloudflareClefFlash,
    OpenaiDecisions,
    LocalDecisionModel,
    GeneralLlmSummary,
}
impl Implementation {
    fn category(self) -> Category {
        match self {
            Self::SlackApprovalDelivery
            | Self::TeamsApprovalDelivery
            | Self::GithubApprovalDelivery => Category::ApprovalChannel,
            Self::Github
            | Self::CloudRun
            | Self::AzureBlob
            | Self::AwsIamReadOnly
            | Self::PostgresNative
            | Self::ApplicationSecretNative => Category::TargetAdapter,
            Self::GeneralLlmSummary => Category::AdvisorySummary,
            _ => Category::DecisionModel,
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Privacy {
    LocalOnly,
    RedactedCloud,
    FullCloud,
}
#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Failure {
    Defer,
    RequireVerification,
    ErrorFailClosed,
}

#[cfg(test)]
mod approval_channel_tests {
    use super::*;
    use serde_json::{Value, json};
    fn profile() -> Value {
        json!({"schema_version":"1.0","tenant_id":"tenant-a","profile_id":"slack-review","category":"APPROVAL_CHANNEL","implementation":"SLACK_APPROVAL_DELIVERY","runtime_identity":"slack-worker","managed_target_reference":format!("slack-review-{}","a".repeat(64)),"provider_id":null,"provider_model":null,"provider_version":null,"allowed_credential_references":["slack-bot-v1"],"allow_no_credential":false})
    }
    fn draft(p: &RuntimeProfile) -> Value {
        json!({"schema_version":"1.0","tenant_id":"tenant-a","profile_id":"slack-review","expected_revision":0,"expected_profile_digest":p.digest().unwrap(),"idempotency_key":"channel-enable","enabled":true,"credential_reference":"slack-bot-v1","model":null,"target":{"managed_target_reference":p.managed_target_reference}})
    }
    fn parse(value: &Value) -> Result<RuntimeProfile> {
        parse_profile(&serde_json::to_vec(value).unwrap())
    }
    #[test]
    fn approval_channel_is_a_distinct_profile_and_accepts_exact_enabled_settings() {
        let p = parse(&profile()).unwrap();
        assert!(p.category == Category::ApprovalChannel);
        assert!(p.implementation == Implementation::SlackApprovalDelivery);
        assert!(parse_request(&serde_json::to_vec(&draft(&p)).unwrap(), &p).is_ok());
    }
    #[test]
    fn approval_channel_cannot_be_a_target_or_decision_model() {
        for category in ["TARGET_ADAPTER", "DECISION_MODEL", "ADVISORY_SUMMARY"] {
            let mut p = profile();
            p["category"] = json!(category);
            assert!(parse(&p).is_err());
        }
    }
    #[test]
    fn approval_channel_requires_exact_hashed_destination_reference() {
        for target in [
            "https://slack.com/api/chat.postMessage".to_owned(),
            format!("azure-blob-{}", "a".repeat(64)),
            format!("slack-review-{}", "A".repeat(64)),
            format!("slack-review-{}", "g".repeat(64)),
            "slack-review-short".to_owned(),
        ] {
            let mut p = profile();
            p["managed_target_reference"] = json!(target);
            assert!(parse(&p).is_err());
        }
    }
    #[test]
    fn approval_channel_requires_finite_explicit_credential_selection() {
        for (key, value) in [
            ("allow_no_credential", json!(true)),
            ("allowed_credential_references", json!([])),
            (
                "allowed_credential_references",
                json!(["slack-bot-v1", "slack-bot-v1"]),
            ),
        ] {
            let mut p = profile();
            p[key] = value;
            assert!(parse(&p).is_err());
        }
        let p = parse(&profile()).unwrap();
        for credential in [json!(null), json!("other-credential")] {
            let mut d = draft(&p);
            d["credential_reference"] = credential;
            assert!(parse_request(&serde_json::to_vec(&d).unwrap(), &p).is_err());
        }
    }
    #[test]
    fn approval_channel_cannot_carry_model_settings_or_inline_secret_fields() {
        let p = parse(&profile()).unwrap();
        let mut d = draft(&p);
        d["model"] = json!({"mode":"APPROVAL_CHANNEL","contract_id":null,"contract_version":null,"provider_id":"provider","provider_version":"v1","maximum_context_bytes":1024,"timeout_ms":100,"privacy_mode":"FULL_CLOUD","failure_behavior":"ERROR_FAIL_CLOSED"});
        d["target"] = json!(null);
        assert!(parse_request_shape(&serde_json::to_vec(&d).unwrap()).is_err());
        for field in ["bot_token", "action_secret", "conversation_id"] {
            let mut d = draft(&p);
            d[field] = json!("injected");
            assert!(parse_request(&serde_json::to_vec(&d).unwrap(), &p).is_err());
        }
    }
    #[test]
    fn approval_channel_configuration_refuses_target_tenant_and_profile_substitution() {
        let p = parse(&profile()).unwrap();
        for (key, value) in [
            ("tenant_id", json!("other")),
            ("profile_id", json!("other")),
            ("expected_revision", json!(9_007_199_254_740_990u64)),
            (
                "target",
                json!({"managed_target_reference":format!("slack-review-{}","b".repeat(64))}),
            ),
        ] {
            let mut d = draft(&p);
            d[key] = value;
            assert!(parse_request(&serde_json::to_vec(&d).unwrap(), &p).is_err());
        }
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeProfile {
    pub schema_version: String,
    pub tenant_id: String,
    pub profile_id: String,
    pub category: Category,
    pub implementation: Implementation,
    pub runtime_identity: String,
    pub managed_target_reference: Option<String>,
    pub provider_id: Option<String>,
    pub provider_model: Option<String>,
    pub provider_version: Option<String>,
    pub allowed_credential_references: Vec<String>,
    pub allow_no_credential: bool,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelSettings {
    pub mode: Category,
    pub contract_id: Option<String>,
    pub contract_version: Option<u64>,
    pub provider_id: String,
    pub provider_version: String,
    pub maximum_context_bytes: u32,
    pub timeout_ms: u32,
    pub privacy_mode: Privacy,
    pub failure_behavior: Failure,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetSettings {
    pub managed_target_reference: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigurationRequest {
    pub schema_version: String,
    pub tenant_id: String,
    pub profile_id: String,
    pub expected_revision: u64,
    pub expected_profile_digest: String,
    pub idempotency_key: String,
    pub enabled: bool,
    pub credential_reference: Option<String>,
    pub model: Option<ModelSettings>,
    pub target: Option<TargetSettings>,
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}
impl RuntimeProfile {
    pub fn validate(&self) -> Result<()> {
        let approval_prefix = match self.implementation {
            Implementation::SlackApprovalDelivery => Some("slack-review-"),
            Implementation::TeamsApprovalDelivery => Some("teams-review-"),
            Implementation::GithubApprovalDelivery => Some("github-review-"),
            _ => None,
        };
        if let Some(prefix) = approval_prefix {
            if self.allow_no_credential
                || self.allowed_credential_references.is_empty()
                || self
                    .managed_target_reference
                    .as_deref()
                    .is_none_or(|reference| {
                        reference.strip_prefix(prefix).is_none_or(|digest| {
                            digest.len() != 64
                                || !digest
                                    .bytes()
                                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                        })
                    })
            {
                return Err(Error::Schema);
            }
        }
        if self.implementation == Implementation::ApplicationSecretNative
            && (!self.allow_no_credential
                || !self.allowed_credential_references.is_empty()
                || self
                    .managed_target_reference
                    .as_deref()
                    .is_none_or(|target| {
                        target
                            .strip_prefix("application-secret-")
                            .is_none_or(|digest| {
                                digest.len() != 64
                                    || !digest
                                        .bytes()
                                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                            })
                    }))
        {
            return Err(Error::Schema);
        }
        if self.schema_version != "1.0"
            || !identifier(&self.tenant_id)
            || !identifier(&self.profile_id)
            || !identifier(&self.runtime_identity)
            || self.category != self.implementation.category()
            || self.allowed_credential_references.len() > 32
            || (!self.allow_no_credential && self.allowed_credential_references.is_empty())
            || self
                .allowed_credential_references
                .iter()
                .any(|value| !identifier(value))
            || self
                .allowed_credential_references
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != self.allowed_credential_references.len()
        {
            return Err(Error::Schema);
        }
        match self.category {
            Category::TargetAdapter | Category::ApprovalChannel => {
                if !self
                    .managed_target_reference
                    .as_ref()
                    .is_some_and(|value| identifier(value))
                    || self.provider_id.is_some()
                    || self.provider_model.is_some()
                    || self.provider_version.is_some()
                {
                    return Err(Error::Schema);
                }
            }
            Category::DecisionModel | Category::AdvisorySummary => {
                if self.managed_target_reference.is_some()
                    || !self
                        .provider_id
                        .as_ref()
                        .is_some_and(|value| identifier(value))
                    || !self
                        .provider_version
                        .as_ref()
                        .is_some_and(|value| identifier(value))
                    || !self.provider_model.as_ref().is_some_and(|value| {
                        !value.is_empty()
                            && value.len() <= 256
                            && value.bytes().all(|byte| byte.is_ascii_graphic())
                    })
                {
                    return Err(Error::Schema);
                }
            }
        }
        Ok(())
    }
    pub fn digest(&self) -> Result<String> {
        self.validate()?;
        Ok(crate::raw_digest(&crate::canonicalize_value(
            &serde_json::to_value(self).map_err(|_| Error::Schema)?,
        )?))
    }
}
impl ConfigurationRequest {
    pub fn validate(&self, profile: &RuntimeProfile) -> Result<()> {
        profile.validate()?;
        if self.schema_version != "1.0"
            || self.tenant_id != profile.tenant_id
            || self.profile_id != profile.profile_id
            || self.expected_profile_digest != profile.digest()?
            || self.expected_revision >= 9_007_199_254_740_991
            || !identifier(&self.idempotency_key)
            || match &self.credential_reference {
                Some(reference) => {
                    !identifier(reference)
                        || !profile.allowed_credential_references.contains(reference)
                }
                None => !profile.allow_no_credential,
            }
        {
            return Err(Error::Schema);
        }
        match profile.category {
            Category::TargetAdapter | Category::ApprovalChannel => {
                if (profile.category == Category::ApprovalChannel
                    && self.expected_revision >= 9_007_199_254_740_990)
                    || self.model.is_some()
                    || self
                        .target
                        .as_ref()
                        .map(|value| &value.managed_target_reference)
                        != profile.managed_target_reference.as_ref()
                {
                    return Err(Error::Schema);
                }
            }
            Category::DecisionModel | Category::AdvisorySummary => {
                let model = self.model.as_ref().ok_or(Error::Schema)?;
                if self.target.is_some()
                    || model.mode != profile.category
                    || Some(&model.provider_id) != profile.provider_id.as_ref()
                    || Some(&model.provider_version) != profile.provider_version.as_ref()
                    || !(1..=65_536).contains(&model.maximum_context_bytes)
                    || !(1..=30_000).contains(&model.timeout_ms)
                {
                    return Err(Error::Schema);
                }
                if profile.category == Category::DecisionModel {
                    if !model
                        .contract_id
                        .as_ref()
                        .is_some_and(|value| identifier(value))
                        || !model
                            .contract_version
                            .is_some_and(|version| (1..=9_007_199_254_740_991).contains(&version))
                    {
                        return Err(Error::Schema);
                    }
                } else if model.contract_id.is_some() || model.contract_version.is_some() {
                    return Err(Error::Schema);
                }
                if profile.implementation == Implementation::LocalDecisionModel
                    && model.privacy_mode != Privacy::LocalOnly
                {
                    return Err(Error::Schema);
                }
            }
        }
        Ok(())
    }
}
pub fn parse_profile(raw: &[u8]) -> Result<RuntimeProfile> {
    if raw.len() > 16_384 {
        return Err(Error::Limit);
    }
    let value = crate::parse(raw)?;
    let fields = value.as_object().ok_or(Error::Schema)?;
    if fields.len() != 12
        || [
            "managed_target_reference",
            "provider_id",
            "provider_model",
            "provider_version",
        ]
        .iter()
        .any(|key| !fields.contains_key(*key))
    {
        return Err(Error::Schema);
    }
    let profile: RuntimeProfile = serde_json::from_value(value).map_err(|_| Error::Schema)?;
    profile.validate()?;
    Ok(profile)
}
pub fn parse_catalog(raw: &[u8], tenant: &str) -> Result<Vec<RuntimeProfile>> {
    if raw.len() > 1_048_576 || !identifier(tenant) {
        return Err(Error::Limit);
    }
    let value = crate::parse(raw)?;
    if value.as_object().is_none_or(|fields| fields.len() != 2) || value["tenant_id"] != tenant {
        return Err(Error::Schema);
    }
    let rows = value["profiles"]
        .as_array()
        .filter(|rows| !rows.is_empty() && rows.len() <= 100)
        .ok_or(Error::Schema)?;
    let mut profiles = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for row in rows {
        let profile = parse_profile(&crate::canonicalize_value(row)?)?;
        if profile.tenant_id != tenant || !seen.insert(profile.profile_id.clone()) {
            return Err(Error::Schema);
        }
        profiles.push(profile);
    }
    Ok(profiles)
}
pub fn parse_request_shape(raw: &[u8]) -> Result<ConfigurationRequest> {
    if raw.len() > 8192 {
        return Err(Error::Limit);
    }
    let value = crate::parse(raw)?;
    let fields = value.as_object().ok_or(Error::Schema)?;
    if fields.len() != 10
        || ["credential_reference", "model", "target"]
            .iter()
            .any(|key| !fields.contains_key(*key))
    {
        return Err(Error::Schema);
    }
    if !value["model"].is_null() {
        let model = value["model"].as_object().ok_or(Error::Schema)?;
        if model.len() != 9
            || !model.contains_key("contract_id")
            || !model.contains_key("contract_version")
        {
            return Err(Error::Schema);
        }
    }
    let request: ConfigurationRequest = serde_json::from_value(value).map_err(|_| Error::Schema)?;
    let digest = request
        .expected_profile_digest
        .strip_prefix("sha256:")
        .ok_or(Error::Schema)?;
    if request.schema_version != "1.0"
        || !identifier(&request.tenant_id)
        || !identifier(&request.profile_id)
        || !identifier(&request.idempotency_key)
        || request.expected_revision >= 9_007_199_254_740_991
        || digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || request
            .credential_reference
            .as_ref()
            .is_some_and(|value| !identifier(value))
        || request.target.is_some() == request.model.is_some()
    {
        return Err(Error::Schema);
    }
    if let Some(target) = &request.target {
        if !identifier(&target.managed_target_reference) {
            return Err(Error::Schema);
        }
    }
    if let Some(model) = &request.model {
        if matches!(
            model.mode,
            Category::TargetAdapter | Category::ApprovalChannel
        ) || !identifier(&model.provider_id)
            || !identifier(&model.provider_version)
            || !(1..=65_536).contains(&model.maximum_context_bytes)
            || !(1..=30_000).contains(&model.timeout_ms)
        {
            return Err(Error::Schema);
        }
        if model.mode == Category::DecisionModel {
            if !model
                .contract_id
                .as_ref()
                .is_some_and(|value| identifier(value))
                || !model
                    .contract_version
                    .is_some_and(|value| (1..=9_007_199_254_740_991).contains(&value))
            {
                return Err(Error::Schema);
            }
        } else if model.contract_id.is_some() || model.contract_version.is_some() {
            return Err(Error::Schema);
        }
    }
    Ok(request)
}
pub fn parse_request(raw: &[u8], profile: &RuntimeProfile) -> Result<ConfigurationRequest> {
    let request = parse_request_shape(raw)?;
    request.validate(profile)?;
    Ok(request)
}

#[cfg(test)]
mod application_secret_configuration_tests {
    use super::*;
    use serde_json::{Value, json};
    fn profile() -> Value {
        json!({"schema_version":"1.0","tenant_id":"tenant-a","profile_id":"secret-source-a","category":"TARGET_ADAPTER","implementation":"APPLICATION_SECRET_NATIVE","runtime_identity":"secret-custodian-a","managed_target_reference":format!("application-secret-{}","a".repeat(64)),"provider_id":null,"provider_model":null,"provider_version":null,"allowed_credential_references":[],"allow_no_credential":true})
    }
    #[test]
    fn exact_private_source_target_profile_parses_and_hashes_without_credentials() {
        let p = parse_profile(&serde_json::to_vec(&profile()).unwrap()).unwrap();
        assert!(p.category == Category::TargetAdapter);
        assert!(p.implementation == Implementation::ApplicationSecretNative);
        assert_eq!(p.digest().unwrap().len(), 71);
    }
    #[test]
    fn private_source_cannot_select_a_runtime_managed_credential() {
        for (field, value) in [
            ("allow_no_credential", json!(false)),
            (
                "allowed_credential_references",
                json!(["adapter-credential-a"]),
            ),
        ] {
            let mut p = profile();
            p[field] = value;
            assert!(parse_profile(&serde_json::to_vec(&p).unwrap()).is_err());
        }
    }
    #[test]
    fn source_target_reference_rejects_mutable_aliases_other_domains_and_malformed_hashes() {
        for target in [
            "source-a".to_string(),
            format!("postgres-native-{}", "a".repeat(64)),
            format!("application-secret-{}", "A".repeat(64)),
            format!("application-secret-{}", "a".repeat(63)),
        ] {
            let mut p = profile();
            p["managed_target_reference"] = json!(target);
            assert!(parse_profile(&serde_json::to_vec(&p).unwrap()).is_err());
        }
    }
    #[test]
    fn source_profile_cannot_be_a_model_or_hold_paths_values_or_provider_configuration() {
        for (field, value) in [
            ("category", json!("DECISION_MODEL")),
            ("provider_id", json!("typesafe")),
            ("provider_model", json!("model-a")),
            ("provider_version", json!("v1")),
            ("value", json!("SYNTHETIC_FORBIDDEN_VALUE")),
            ("key_provider_path", json!("/private/key")),
        ] {
            let mut p = profile();
            p[field] = value;
            assert!(
                parse_profile(&serde_json::to_vec(&p).unwrap()).is_err(),
                "{field}"
            );
        }
    }
    #[test]
    fn desired_source_setting_binds_exact_profile_target_revision_and_no_model_fields() {
        let p = parse_profile(&serde_json::to_vec(&profile()).unwrap()).unwrap();
        let base = json!({"schema_version":"1.0","tenant_id":"tenant-a","profile_id":"secret-source-a","expected_revision":0,"expected_profile_digest":p.digest().unwrap(),"idempotency_key":"enable-source-a","enabled":true,"credential_reference":null,"model":null,"target":{"managed_target_reference":p.managed_target_reference}});
        assert!(parse_request(&serde_json::to_vec(&base).unwrap(), &p).is_ok());
        for (field, value) in [
            ("tenant_id", json!("tenant-b")),
            ("profile_id", json!("other-source")),
            (
                "expected_profile_digest",
                json!(format!("sha256:{}", "b".repeat(64))),
            ),
            ("credential_reference", json!("adapter-credential-a")),
            (
                "target",
                json!({"managed_target_reference":format!("application-secret-{}","b".repeat(64))}),
            ),
            (
                "model",
                json!({"mode":"ADVISORY_SUMMARY","contract_id":null,"contract_version":null,"provider_id":"provider-a","provider_version":"v1","maximum_context_bytes":1024,"timeout_ms":100,"privacy_mode":"LOCAL_ONLY","failure_behavior":"ERROR_FAIL_CLOSED"}),
            ),
        ] {
            let mut request = base.clone();
            request[field] = value;
            assert!(
                parse_request(&serde_json::to_vec(&request).unwrap(), &p).is_err(),
                "{field}"
            );
        }
    }
}
