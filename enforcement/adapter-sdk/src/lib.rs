//! Veraxiv's typed contract for constrained managed adapters.
//!
//! This crate does not grant authorization. Only the trusted runner can
//! construct `AuthorizedAction`; adapters receive the persisted canonical
//! action and a one-use authorization from that runner.
#[cfg(feature="generic-runtime")]
pub mod generic_admission;
#[cfg(all(feature="generic-runtime",any(feature="manifest-bound-runtime",feature="acceptance-diagnostics")))]
pub mod signing_trust;
#[cfg(all(feature="generic-runtime",feature="acceptance-diagnostics"))]
pub mod signing_trust_stage;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::HashSet, fmt};
use zeroize::Zeroize;

pub mod kubernetes;
pub mod cloudrun_deletion;
pub mod cloudrun_creation;
pub mod application_secret;
pub mod oci_manifest;
pub mod github_release;
pub mod github_merge;
pub mod github_merge_profile;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AssuranceLevel {
    L0ObserveOnly,
    L1Advisory,
    L2PreExecutionGate,
    L3ManagedExecution,
    L4ManagedExecutionWithReconciliation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionVersion {
    pub action_type: String,
    pub schema_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetScope {
    pub provider: String,
    pub resource_type: String,
    pub environment: String,
}

/// Cloud Run state returned by the trusted, configured observer before action
/// evaluation. These facts are pinned into the canonical action and rebound by
/// the runner's action digest; they are not evidence of permission by themselves.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudRunPreconditions {
    pub current_image: String,
    pub generation: String,
    pub etag: String,
    pub serving_revision: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    pub normalize: bool,
    pub observe_before: bool,
    pub execute: bool,
    pub observe_after: bool,
    pub reconcile: bool,
    pub conditional_write: bool,
    pub idempotent_write: bool,
    pub target_readback: bool,
    pub credential_isolation: bool,
    pub internal_authentication: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterManifest {
    pub schema_version: String,
    pub adapter_id: String,
    pub adapter_version: String,
    pub audience: String,
    pub assurance_level: AssuranceLevel,
    pub actions: Vec<ActionVersion>,
    pub targets: Vec<TargetScope>,
    pub capabilities: Capabilities,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Manifest,
    UnsupportedAction,
    UnsupportedTarget,
    CapabilityInsufficient,
    InvalidAction,
    InvalidObservation,
    Reconciliation,
    CredentialUnavailable,
    ExecutionDenied,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
}

impl AdapterManifest {
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != "1.0"
            || !identifier(&self.adapter_id)
            || !identifier(&self.adapter_version)
            || !identifier(&self.audience)
            || self.actions.is_empty()
            || self.targets.is_empty()
        {
            return Err(Error::Manifest);
        }
        let actions: HashSet<_> = self
            .actions
            .iter()
            .map(|a| (a.action_type.as_str(), a.schema_version.as_str()))
            .collect();
        if actions.len() != self.actions.len()
            || self.actions.iter().any(|a| {
                !identifier(&a.action_type)
                    || a.action_type.contains('*')
                    || !valid_version(&a.schema_version)
            })
        {
            return Err(Error::Manifest);
        }
        let targets: HashSet<_> = self
            .targets
            .iter()
            .map(|t| (&t.provider, &t.resource_type, &t.environment))
            .collect();
        if targets.len() != self.targets.len()
            || self.targets.iter().any(|t| {
                !identifier(&t.provider)
                    || !identifier(&t.resource_type)
                    || !identifier(&t.environment)
                    || [
                        t.provider.as_str(),
                        t.resource_type.as_str(),
                        t.environment.as_str(),
                    ]
                    .contains(&"*")
            })
        {
            return Err(Error::Manifest);
        }
        let c = &self.capabilities;
        let minimum = match self.assurance_level {
            AssuranceLevel::L0ObserveOnly => c.target_readback,
            AssuranceLevel::L1Advisory => c.normalize,
            AssuranceLevel::L2PreExecutionGate => c.normalize && c.observe_before,
            AssuranceLevel::L3ManagedExecution => {
                c.normalize
                    && c.observe_before
                    && c.execute
                    && c.credential_isolation
                    && c.internal_authentication
            }
            AssuranceLevel::L4ManagedExecutionWithReconciliation => {
                c.normalize
                    && c.observe_before
                    && c.execute
                    && c.observe_after
                    && c.reconcile
                    && c.target_readback
                    && c.credential_isolation
                    && c.internal_authentication
            }
        };
        if !minimum {
            return Err(Error::Manifest);
        }
        Ok(())
    }

    pub fn supports_action(&self, action: &Value) -> Result<()> {
        self.validate()?;
        veraxiv_contracts::validate("action-intent", action).map_err(|_| Error::InvalidAction)?;
        let action_type = action["action_type"].as_str().ok_or(Error::InvalidAction)?;
        let version = action["schema_version"]
            .as_str()
            .ok_or(Error::InvalidAction)?;
        if !self.actions.iter().any(|candidate| {
            candidate.action_type == action_type && candidate.schema_version == version
        }) {
            return Err(Error::UnsupportedAction);
        }
        let resource = &action["resource"];
        let provider = resource["provider"].as_str().ok_or(Error::InvalidAction)?;
        let resource_type = resource["type"].as_str().ok_or(Error::InvalidAction)?;
        let environment = resource["environment"]
            .as_str()
            .ok_or(Error::InvalidAction)?;
        if !self.targets.iter().any(|target| {
            target.provider == provider
                && target.resource_type == resource_type
                && target.environment == environment
        }) {
            return Err(Error::UnsupportedTarget);
        }
        Ok(())
    }

    pub fn negotiate(&self, required: &Requirements) -> Result<NegotiatedCapabilities> {
        self.validate()?;
        if self.assurance_level < required.minimum_assurance
            || (required.execute && !self.capabilities.execute)
            || (required.read_back && !self.capabilities.target_readback)
            || (required.conditional_write && !self.capabilities.conditional_write)
            || (required.idempotent_write && !self.capabilities.idempotent_write)
            || (required.reconcile && !self.capabilities.reconcile)
        {
            return Err(Error::CapabilityInsufficient);
        }
        Ok(NegotiatedCapabilities {
            adapter_id: self.adapter_id.clone(),
            adapter_version: self.adapter_version.clone(),
            audience: self.audience.clone(),
            assurance_level: self.assurance_level,
            actions: self.actions.clone(),
            capabilities: self.capabilities.clone(),
        })
    }
}

fn valid_version(version: &str) -> bool {
    let mut parts = version.split('.');
    matches!((parts.next(), parts.next(), parts.next()), (Some(major), Some(minor), None)
        if !major.is_empty() && !minor.is_empty()
            && major.bytes().all(|c| c.is_ascii_digit())
            && minor.bytes().all(|c| c.is_ascii_digit()))
}

#[derive(Debug, Clone)]
pub struct Requirements {
    pub minimum_assurance: AssuranceLevel,
    pub execute: bool,
    pub read_back: bool,
    pub conditional_write: bool,
    pub idempotent_write: bool,
    pub reconcile: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedCapabilities {
    pub adapter_id: String,
    pub adapter_version: String,
    pub audience: String,
    pub assurance_level: AssuranceLevel,
    pub actions: Vec<ActionVersion>,
    pub capabilities: Capabilities,
}

/// Credential identifiers are server configuration handles, not action fields
/// or native request values. A provider resolves them only inside the runner.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialHandle(String);
impl CredentialHandle {
    pub fn from_server_config(value: String) -> Result<Self> {
        if value.len() < 8
            || value.len() > 256
            || value.contains("://")
            || value.contains('/')
            || value.contains('\n')
            || value.contains('\r')
        {
            return Err(Error::CredentialUnavailable);
        }
        Ok(Self(value))
    }
}
impl fmt::Debug for CredentialHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredentialHandle([REDACTED])")
    }
}

/// Secret bytes are acquired from the runner's configured provider only after
/// the permit/current-claim checks. They are neither serializable nor cloneable
/// and are wiped when dropped.
pub struct SecretMaterial(Vec<u8>);
impl SecretMaterial {
    pub fn from_provider(value: Vec<u8>) -> Result<Self> {
        if value.is_empty() || value.len() > 65_536 {
            return Err(Error::CredentialUnavailable);
        }
        Ok(Self(value))
    }
    pub fn with_bytes<T>(&self, operation: impl for<'a> FnOnce(&'a [u8]) -> T) -> T {
        operation(&self.0)
    }
}
impl fmt::Debug for SecretMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretMaterial([REDACTED])")
    }
}
impl Drop for SecretMaterial {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
pub trait CredentialResolver: Send + Sync {
    fn resolve(&self, handle: &CredentialHandle) -> Result<SecretMaterial>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub action_id: String,
    pub desired_state_digest: String,
    pub observed_state_digest: String,
    pub observed_at: DateTime<Utc>,
    pub resource_version: String,
    pub evidence_reference: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Reconciliation {
    pub action_id: String,
    pub status: ReconciliationStatus,
    pub desired_state_digest: String,
    pub observed_state_digest: String,
    pub reason_code: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReconciliationStatus {
    Verified,
    DriftDetected,
    Indeterminate,
}

pub fn reconcile(before: &Observation, after: &Observation) -> Result<Reconciliation> {
    if before.action_id != after.action_id
        || before.desired_state_digest != after.desired_state_digest
        || after.observed_at < before.observed_at
        || after.resource_version.is_empty()
        || after.evidence_reference.is_empty()
    {
        return Err(Error::Reconciliation);
    }
    let status = if after.observed_state_digest == after.desired_state_digest {
        ReconciliationStatus::Verified
    } else {
        ReconciliationStatus::DriftDetected
    };
    Ok(Reconciliation {
        action_id: after.action_id.clone(),
        status,
        desired_state_digest: after.desired_state_digest.clone(),
        observed_state_digest: after.observed_state_digest.clone(),
        reason_code: (status == ReconciliationStatus::DriftDetected)
            .then(|| "DRIFT_DETECTED".to_owned()),
    })
}

/// Signature- and scope-verified authorization facts. This object is not a
/// durable replay check or a current-claim check; the isolated runner must do
/// those checks atomically immediately before credential access.
pub struct VerifiedExecutionAuthorization {
    payload: Value,
}
pub struct AuthorizationExpectation<'a> {
    pub adapter_id: &'a str,
    pub adapter_version: &'a str,
    pub audience: &'a str,
    pub trusted_tenant: &'a str,
    pub trusted_keys: &'a [veraxiv_crypto::TrustedKey],
    pub p256_enabled: bool,
    pub now: DateTime<Utc>,
}
impl VerifiedExecutionAuthorization {
    pub fn verify(
        raw_envelope: &[u8],
        action: &Value,
        expected: &AuthorizationExpectation<'_>,
    ) -> Result<Self> {
        veraxiv_contracts::validate(
            "execution-authorization-envelope",
            &serde_json::from_slice::<Value>(raw_envelope).map_err(|_| Error::ExecutionDenied)?,
        )
        .map_err(|_| Error::ExecutionDenied)?;
        veraxiv_contracts::validate("action-intent", action).map_err(|_| Error::InvalidAction)?;
        let facts = veraxiv_crypto::verify_envelope(
            raw_envelope,
            "execution-authorization",
            expected.trusted_tenant,
            expected.trusted_keys,
            expected.p256_enabled,
        )
        .map_err(|_| Error::ExecutionDenied)?;
        let envelope: Value =
            serde_json::from_slice(raw_envelope).map_err(|_| Error::ExecutionDenied)?;
        let payload = envelope
            .get("payload")
            .cloned()
            .ok_or(Error::ExecutionDenied)?;
        let action_digest = action_digest(action)?;
        let target_digest = digest_value(&action["resource"])?;
        let precondition_digest = digest_value(&action["parameters"])?;
        let issued = parse_time(&payload["issued_at"])?;
        let expires = parse_time(&payload["expires_at"])?;
        if facts.tenant_id != expected.trusted_tenant
            || payload["tenant_id"] != expected.trusted_tenant
            || payload["action_id"] != action["action_id"]
            || payload["action_digest"] != action_digest
            || payload["allowed_target_digest"] != target_digest
            || payload["precondition_digest"] != precondition_digest
            || payload["adapter_id"] != expected.adapter_id
            || payload["adapter_version"] != expected.adapter_version
            || payload["audience"] != expected.audience
            || payload["allowed_uses"] != 1
            || issued > expected.now
            || expires <= expected.now
            || expires <= issued
            || facts.kind != "execution-authorization"
        {
            return Err(Error::ExecutionDenied);
        }
        Ok(Self { payload })
    }

    pub fn authorization_id(&self) -> &str {
        self.payload["authorization_id"]
            .as_str()
            .unwrap_or_default()
    }
    pub fn nonce(&self) -> &str {
        self.payload["nonce"].as_str().unwrap_or_default()
    }
    pub fn expires_at(&self) -> &str {
        self.payload["expires_at"].as_str().unwrap_or_default()
    }
    pub fn adapter_id(&self) -> &str {
        self.payload["adapter_id"].as_str().unwrap_or_default()
    }
    pub fn adapter_version(&self) -> &str {
        self.payload["adapter_version"].as_str().unwrap_or_default()
    }
    pub fn audience(&self) -> &str {
        self.payload["audience"].as_str().unwrap_or_default()
    }
    pub fn action_digest(&self) -> &str {
        self.payload["action_digest"].as_str().unwrap_or_default()
    }
    pub fn decision_id(&self) -> &str {
        self.payload["decision_id"].as_str().unwrap_or_default()
    }
    pub fn decision_digest(&self) -> &str {
        self.payload["decision_digest"].as_str().unwrap_or_default()
    }
    pub fn target_digest(&self) -> &str {
        self.payload["allowed_target_digest"]
            .as_str()
            .unwrap_or_default()
    }
    pub fn precondition_digest(&self) -> &str {
        self.payload["precondition_digest"]
            .as_str()
            .unwrap_or_default()
    }
    pub fn dispatch_generation(&self) -> u64 {
        self.payload["dispatch_generation"]
            .as_u64()
            .unwrap_or_default()
    }
    pub fn fence(&self) -> u64 {
        self.payload["fence"].as_u64().unwrap_or_default()
    }
}

fn parse_time(value: &Value) -> Result<DateTime<Utc>> {
    value
        .as_str()
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .map(|time| time.with_timezone(&Utc))
        .ok_or(Error::ExecutionDenied)
}
fn digest_value(value: &Value) -> Result<String> {
    let canonical =
        veraxiv_crypto::canonicalize_value(value).map_err(|_| Error::ExecutionDenied)?;
    Ok(veraxiv_crypto::raw_digest(&canonical))
}
fn action_digest(action: &Value) -> Result<String> {
    let canonical = veraxiv_crypto::canonicalize_value(action).map_err(|_| Error::InvalidAction)?;
    let mut digest = Sha256::new();
    digest.update(b"veraxiv:action-intent:v1\0");
    digest.update(canonical);
    Ok(format!("sha256:{:x}", digest.finalize()))
}

/// Canonical action plus an opaque verified permit, assembled by the runner
/// only. Adapter input contains no user-selectable target or credential URL.
pub struct AuthorizedAction {
    action: Value,
    authorization: VerifiedExecutionAuthorization,
}
impl AuthorizedAction {
    pub fn new(action: Value, authorization: VerifiedExecutionAuthorization) -> Result<Self> {
        veraxiv_contracts::validate("action-intent", &action).map_err(|_| Error::InvalidAction)?;
        if action_digest(&action)? != authorization.payload["action_digest"] {
            return Err(Error::ExecutionDenied);
        }
        Ok(Self {
            action,
            authorization,
        })
    }
    pub fn action(&self) -> &Value {
        &self.action
    }
    pub fn authorization(&self) -> &VerifiedExecutionAuthorization {
        &self.authorization
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterExecutionResult {
    pub status: AdapterExecutionStatus,
    pub target_operation_id: Option<String>,
    pub result_digest: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedExecution {
    pub before: Observation,
    pub execution: AdapterExecutionResult,
    pub after: Observation,
    pub reconciliation: Reconciliation,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterExecutionStatus {
    Succeeded,
    Failed,
    OutcomeUnknown,
}

/// Implementations are trusted code hosted by the isolated runner. A manifest
/// is revalidated when registered and again when capabilities are negotiated.
pub struct NormalizationContext<'a> {
    pub action_id: &'a str,
    pub tenant_id: &'a str,
    pub organization_id: &'a str,
    pub principal_id: &'a str,
    pub agent_id: Option<&'a str>,
    pub agent_instance_id: Option<&'a str>,
    pub idempotency_key: &'a str,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub delegation_chain: &'a Value,
    pub task_refs: &'a Value,
    pub artifact_refs: &'a Value,
    pub context_refs: &'a Value,
}

fn exact_object(value: &Value, keys: &[&str]) -> Result<()> {
    let object = value.as_object().ok_or(Error::InvalidAction)?;
    if object.len() != keys.len() || keys.iter().any(|key| !object.contains_key(*key)) {
        return Err(Error::InvalidAction);
    }
    Ok(())
}
fn text_field<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value[field].as_str().ok_or(Error::InvalidAction)
}
fn build_intent(
    action_type: &str,
    normalizer_id: &str,
    context: &NormalizationContext<'_>,
    resource: Value,
    parameters: Value,
) -> Result<Value> {
    build_intent_version(action_type, normalizer_id, "1.0", context, resource, parameters)
}
fn build_intent_version(
    action_type: &str,
    normalizer_id: &str,
    normalizer_version: &str,
    context: &NormalizationContext<'_>,
    resource: Value,
    parameters: Value,
) -> Result<Value> {
    if context.expires_at <= context.created_at
        || context.action_id.is_empty()
        || context.idempotency_key.is_empty()
        || context.agent_id.is_some() != context.agent_instance_id.is_some()
    {
        return Err(Error::InvalidAction);
    }
    let mut action = serde_json::json!({
        "schema_version":"1.0", "kind":"action-intent", "action_id":context.action_id,
        "tenant_id":context.tenant_id, "organization_id":context.organization_id,
        "principal_id":context.principal_id, "action_type":action_type,
        "normalizer_id":normalizer_id, "normalizer_version":normalizer_version,
        "resource":resource, "parameters":parameters,
        "task_refs":context.task_refs, "artifact_refs":context.artifact_refs,
        "context_refs":context.context_refs, "delegation_chain":context.delegation_chain,
        "idempotency_key":context.idempotency_key,
        "created_at":context.created_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "expires_at":context.expires_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    });
    if let (Some(agent), Some(instance)) = (context.agent_id, context.agent_instance_id) {
        action["agent_id"] = Value::String(agent.to_owned());
        action["agent_instance_id"] = Value::String(instance.to_owned());
    }
    veraxiv_contracts::validate("action-intent", &action).map_err(|_| Error::InvalidAction)?;
    Ok(action)
}

/// Normalize a strict native GitHub merge proposal. The input contains target
/// proposal facts only; actor, tenant, delegation, idempotency and validity are
/// supplied from the authenticated gateway context.
pub fn normalize_github_merge(native: &Value, context: &NormalizationContext<'_>) -> Result<Value> {
    exact_object(
        native,
        &[
            "owner",
            "repository",
            "pr_number",
            "base_branch",
            "expected_head_commit",
            "merge_method",
        ],
    )?;
    let owner = text_field(native, "owner")?;
    let repository = text_field(native, "repository")?;
    let base_branch = text_field(native, "base_branch")?;
    let head_commit = text_field(native, "expected_head_commit")?;
    let merge_method = text_field(native, "merge_method")?;
    let pr_number = native["pr_number"].as_u64().ok_or(Error::InvalidAction)?;
    build_intent(
        "code.merge",
        "github-merge",
        context,
        serde_json::json!({
            "provider":"github", "type":"pull_request", "owner":owner,
            "repository":repository, "pr_number":pr_number, "base_branch":base_branch
        }),
        serde_json::json!({"head_commit":head_commit,"merge_method":merge_method}),
    )
}

/// Normalize a strict Cloud Run traffic-promotion proposal. The project and
/// environment are retained in the signed intent; no CLI command or credential
/// path can enter through this shape.
pub fn normalize_cloud_run_promote(
    native: &Value,
    preconditions: &CloudRunPreconditions,
    context: &NormalizationContext<'_>,
) -> Result<Value> {
    normalize_cloud_run_change("deploy.promote", native, preconditions, context)
}

/// Rollback is an independently authorized exact deployment of a pinned image
/// by routing traffic to an existing ready revision, never a privileged "undo last" operation.
pub fn normalize_cloud_run_rollback(
    native: &Value,
    preconditions: &CloudRunPreconditions,
    context: &NormalizationContext<'_>,
) -> Result<Value> {
    normalize_cloud_run_change("deploy.rollback", native, preconditions, context)
}
fn normalize_cloud_run_change(
    action_type: &str,
    native: &Value,
    preconditions: &CloudRunPreconditions,
    context: &NormalizationContext<'_>,
) -> Result<Value> {
    exact_object(
        native,
        &[
            "project",
            "region",
            "service",
            "environment",
            "revision",
            "image_digest",
            "traffic",
        ],
    )?;
    let project = text_field(native, "project")?;
    let region = text_field(native, "region")?;
    let service = text_field(native, "service")?;
    let environment = text_field(native, "environment")?;
    let revision = text_field(native, "revision")?;
    let image_digest = text_field(native, "image_digest")?;
    let traffic = native["traffic"].as_array().ok_or(Error::InvalidAction)?;
    let (repository, digest) = preconditions
        .current_image
        .rsplit_once("@sha256:")
        .ok_or(Error::InvalidAction)?;
    if repository.is_empty()
        || digest.len() != 64
        || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !identifier(&preconditions.generation)
        || preconditions.etag.is_empty()
        || preconditions.etag.len() > 256
        || preconditions
            .etag
            .bytes()
            .any(|byte| !(b'!'..=b'~').contains(&byte))
        || !identifier(&preconditions.serving_revision)
    {
        return Err(Error::InvalidAction);
    }
    build_intent(
        action_type,
        "gcp-cloud-run",
        context,
        serde_json::json!({
            "provider":"gcp", "type":"cloud_run_service", "project":project,
            "region":region, "service":service, "environment":environment
        }),
        serde_json::json!({
            "revision":revision,"image_digest":image_digest,"traffic":traffic,
            "expected_current_image":preconditions.current_image,
            "expected_generation":preconditions.generation,
            "expected_etag":preconditions.etag,
            "expected_serving_revision":preconditions.serving_revision
        }),
    )
}

/// Builds the canonical database action from the adapter's protected pre-observation. The
/// caller must source `database`, `environment`, and `target_state_digest` from trusted adapter
/// configuration/observation; SQL remains only in the protected payload store, bound by digest.
pub fn normalize_postgres_mutation(
    raw_sql: &str,
    database: &str,
    environment: &str,
    target_state_digest: &str,
    context: &NormalizationContext<'_>,
) -> Result<Value> {
    let compiled = veraxiv_action_domains::compile_postgres_sql(
        raw_sql,
        database,
        environment,
        target_state_digest,
    )
    .map_err(|_| Error::InvalidAction)?;
    let (schema, table) = compiled.table.split_once('.').ok_or(Error::InvalidAction)?;
    let resource = serde_json::json!({
        "provider":"postgres", "type":"database_table", "id":compiled.table,
        "database":database, "schema":schema, "table":table, "environment":environment
    });
    let mut parameters = serde_json::json!({
        "operation":compiled.normalized.operation,
        "request_digest":compiled.normalized.request_digest,
        "target_state_digest":compiled.normalized.target_state_digest
    });
    if let Some(predicate_digest) = compiled.normalized.predicate_digest {
        parameters["predicate_digest"] = Value::String(predicate_digest);
    }
    build_intent(
        &compiled.normalized.action_type,
        "postgres-destructive-sql",
        context,
        resource,
        parameters,
    )
}

/// Builds an IAM role-grant action only after a server-owned adapter has freshly observed the
/// role's current policy state. The caller supplies that digest from trusted provider context;
/// request bodies cannot choose target identity, environment, actor, or the observed digest.
pub fn normalize_iam_role_grant(
    native: &Value,
    environment: &str,
    target_state_digest: &str,
    context: &NormalizationContext<'_>,
) -> Result<Value> {
    exact_object(
        native,
        &["principal_arn", "role_arn", "permissions", "resource_arns"],
    )?;
    let request: veraxiv_action_domains::IamRoleGrant =
        serde_json::from_value(native.clone()).map_err(|_| Error::InvalidAction)?;
    let raw_request =
        veraxiv_crypto::canonicalize_value(native).map_err(|_| Error::InvalidAction)?;
    let normalized = request
        .normalize_with_precondition(&raw_request, target_state_digest)
        .map_err(|_| Error::InvalidAction)?;
    let role_name = request
        .role_arn
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .ok_or(Error::InvalidAction)?;
    build_intent(
        "iam.role.grant",
        "aws-iam-role-grant",
        context,
        serde_json::json!({
            "provider":"aws", "type":"iam_role", "id":role_name,
            "role_arn":request.role_arn, "environment":environment
        }),
        serde_json::json!({
            "principal_arn":request.principal_arn,
            "permissions":request.permissions,
            "resource_arns":request.resource_arns,
            "request_digest":normalized.request_digest,
            "target_state_digest":normalized.target_state_digest
        }),
    )
}

pub trait ManagedAdapter: Send + Sync {
    fn manifest(&self) -> &AdapterManifest;
    fn normalize(
        &self,
        native_request: &Value,
        context: &NormalizationContext<'_>,
    ) -> Result<Value>;
    fn observe_before(&self, action: &AuthorizedAction) -> Result<Observation>;
    fn execute(
        &self,
        action: &AuthorizedAction,
        credential: Option<&SecretMaterial>,
    ) -> Result<AdapterExecutionResult>;
    fn observe_after(&self, action: &AuthorizedAction) -> Result<Observation>;
    fn reconcile(&self, before: &Observation, after: &Observation) -> Result<Reconciliation>;
}

#[derive(Default)]
pub struct AdapterRegistry {
    adapters: std::collections::BTreeMap<String, Box<dyn ManagedAdapter>>,
}

// Adapter observations are timestamped after this method's trusted entry time;
// permit a small transport/clock scheduling skew while rejecting timestamps
// that are implausibly ahead of the execution context.
const MAX_OBSERVATION_FUTURE_SKEW_SECONDS: i64 = 5;
impl AdapterRegistry {
    pub fn register(&mut self, adapter: Box<dyn ManagedAdapter>) -> Result<()> {
        adapter.manifest().validate()?;
        let id = adapter.manifest().adapter_id.clone();
        if self.adapters.contains_key(&id) {
            return Err(Error::Manifest);
        }
        self.adapters.insert(id, adapter);
        Ok(())
    }
    pub fn manifest(&self, adapter_id: &str) -> Result<&AdapterManifest> {
        self.adapters
            .get(adapter_id)
            .map(|adapter| adapter.manifest())
            .ok_or(Error::UnsupportedAction)
    }
    pub fn normalize(
        &self,
        adapter_id: &str,
        native_request: &Value,
        context: &NormalizationContext<'_>,
    ) -> Result<Value> {
        let adapter = self
            .adapters
            .get(adapter_id)
            .ok_or(Error::UnsupportedAction)?;
        let action = adapter.normalize(native_request, context)?;
        adapter.manifest().supports_action(&action)?;
        Ok(action)
    }
    /// Called only after the isolated runner has durably consumed the nonce and
    /// rechecked the current persisted action/claim. This method binds the
    /// verified permit to the registered implementation before target effects.
    pub fn execute(
        &self,
        authorized: &AuthorizedAction,
        credential: Option<&SecretMaterial>,
    ) -> Result<AdapterExecutionResult> {
        let permit = authorized.authorization();
        let adapter = self
            .adapters
            .get(permit.adapter_id())
            .ok_or(Error::UnsupportedAction)?;
        let manifest = adapter.manifest();
        manifest.validate()?;
        if manifest.adapter_version != permit.adapter_version() {
            return Err(Error::ExecutionDenied);
        }
        if manifest.audience != permit.audience() {
            return Err(Error::ExecutionDenied);
        }
        manifest.supports_action(authorized.action())?;
        adapter.execute(authorized, credential)
    }

    /// Run the complete L4 lifecycle without exposing a managed side effect to
    /// the caller until pre-observation, execution, post-observation and
    /// reconciliation have all produced structured results. The durable
    /// one-use/current-claim admission must already be committed by the runner.
    pub fn execute_l4(
        &self,
        authorized: &AuthorizedAction,
        credential: Option<&SecretMaterial>,
        now: DateTime<Utc>,
    ) -> Result<ManagedExecution> {
        let permit = authorized.authorization();
        if DateTime::parse_from_rfc3339(permit.expires_at())
            .map(|time| time.with_timezone(&Utc) <= now)
            .unwrap_or(true)
        {
            return Err(Error::ExecutionDenied);
        }
        let adapter = self
            .adapters
            .get(permit.adapter_id())
            .ok_or(Error::UnsupportedAction)?;
        let manifest = adapter.manifest();
        manifest.validate()?;
        if manifest.assurance_level != AssuranceLevel::L4ManagedExecutionWithReconciliation
            || manifest.adapter_version != permit.adapter_version()
            || manifest.audience != permit.audience()
        {
            return Err(Error::CapabilityInsufficient);
        }
        manifest.supports_action(authorized.action())?;
        let before = adapter.observe_before(authorized)?;
        let expires_at = DateTime::parse_from_rfc3339(permit.expires_at())
            .map(|time| time.with_timezone(&Utc))
            .map_err(|_| Error::ExecutionDenied)?;
        if before.action_id != authorized.action()["action_id"]
            || before.desired_state_digest.is_empty()
            || before.observed_at
                > now + chrono::Duration::seconds(MAX_OBSERVATION_FUTURE_SKEW_SECONDS)
            || before.observed_at >= expires_at
        {
            return Err(Error::InvalidObservation);
        }
        // An adapter transport error has an unknown side-effect outcome. Do not
        // retry it; perform read-back and expose the indeterminate execution.
        let execution = adapter
            .execute(authorized, credential)
            .unwrap_or(AdapterExecutionResult {
                status: AdapterExecutionStatus::OutcomeUnknown,
                target_operation_id: None,
                result_digest: None,
            });
        let after = adapter.observe_after(authorized)?;
        if after.action_id != before.action_id
            || after.desired_state_digest != before.desired_state_digest
            || after.observed_at < before.observed_at
        {
            return Err(Error::InvalidObservation);
        }
        let reconciliation = adapter.reconcile(&before, &after)?;
        Ok(ManagedExecution {
            before,
            execution,
            after,
            reconciliation,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use std::sync::{Arc, Mutex};
    use veraxiv_crypto::{Algorithm, LocalSecret, LocalSigner, TrustedKey};

    fn manifest(level: AssuranceLevel, capabilities: Capabilities) -> AdapterManifest {
        AdapterManifest {
            schema_version: "1.0".into(),
            adapter_id: "gcp-cloud-run".into(),
            adapter_version: "1.0.0".into(),
            audience: "adapter:local".into(),
            assurance_level: level,
            actions: vec![ActionVersion {
                action_type: "deploy.promote".into(),
                schema_version: "1.0".into(),
            }],
            targets: vec![TargetScope {
                provider: "gcp".into(),
                resource_type: "cloud_run_service".into(),
                environment: "staging".into(),
            }],
            capabilities,
        }
    }
    fn l4() -> Capabilities {
        Capabilities {
            normalize: true,
            observe_before: true,
            execute: true,
            observe_after: true,
            reconcile: true,
            target_readback: true,
            credential_isolation: true,
            internal_authentication: true,
            conditional_write: false,
            idempotent_write: true,
        }
    }
    fn context_values() -> (Value, Value, Value, Value) {
        let delegation = json!([{"id":"grant-a","digest":format!("sha256:{}", "c".repeat(64))}]);
        let task = json!([{"id":"TASK-17","digest":format!("sha256:{}", "d".repeat(64))}]);
        let artifacts = json!([]);
        let references = json!([]);
        (delegation, task, artifacts, references)
    }

    #[test]
    fn l4_requires_post_observation_reconciliation_and_internal_authentication() {
        let mut capabilities = l4();
        capabilities.reconcile = false;
        assert_eq!(
            manifest(
                AssuranceLevel::L4ManagedExecutionWithReconciliation,
                capabilities
            )
            .validate(),
            Err(Error::Manifest)
        );
    }

    #[test]
    fn negotiation_never_upgrades_l2_to_requested_l4() {
        let m = manifest(
            AssuranceLevel::L2PreExecutionGate,
            Capabilities {
                normalize: true,
                observe_before: true,
                ..Default::default()
            },
        );
        let required = Requirements {
            minimum_assurance: AssuranceLevel::L4ManagedExecutionWithReconciliation,
            execute: true,
            read_back: true,
            conditional_write: false,
            idempotent_write: false,
            reconcile: true,
        };
        assert_eq!(m.negotiate(&required), Err(Error::CapabilityInsufficient));
    }

    #[test]
    fn manifest_rejects_wildcard_actions_and_targets() {
        let mut m = manifest(AssuranceLevel::L4ManagedExecutionWithReconciliation, l4());
        m.actions[0].action_type = "*".into();
        assert_eq!(m.validate(), Err(Error::Manifest));
        m.actions[0].action_type = "deploy.promote".into();
        m.targets[0].environment = "*".into();
        assert_eq!(m.validate(), Err(Error::Manifest));
    }

    #[test]
    fn reconciliation_distinguishes_verified_state_from_drift() {
        let time = Utc
            .timestamp_millis_opt(1_800_000_000_000)
            .single()
            .unwrap();
        let before = Observation {
            action_id: "a".into(),
            desired_state_digest: "sha256:desired".into(),
            observed_state_digest: "sha256:old".into(),
            observed_at: time,
            resource_version: "v1".into(),
            evidence_reference: "e-before".into(),
        };
        let mut after = before.clone();
        after.observed_at = time + chrono::Duration::seconds(1);
        after.observed_state_digest = "sha256:desired".into();
        after.resource_version = "v2".into();
        assert_eq!(
            reconcile(&before, &after).unwrap().status,
            ReconciliationStatus::Verified
        );
        after.observed_state_digest = "sha256:other".into();
        assert_eq!(
            reconcile(&before, &after).unwrap().status,
            ReconciliationStatus::DriftDetected
        );
    }

    #[test]
    fn credential_handles_reject_native_urls_and_redact_debug_output() {
        assert_eq!(
            CredentialHandle::from_server_config("https://user:secret".into()),
            Err(Error::CredentialUnavailable)
        );
        let handle = CredentialHandle::from_server_config("secret-ref-123".into()).unwrap();
        assert!(!format!("{handle:?}").contains("secret-ref-123"));
        let secret = SecretMaterial::from_provider(b"top-secret-material".to_vec()).unwrap();
        assert!(!format!("{secret:?}").contains("top-secret-material"));
        assert!(secret.with_bytes(|bytes| bytes == b"top-secret-material"));
    }

    #[test]
    fn github_normalizer_derives_actor_and_scope_from_server_context() {
        let now = DateTime::from_timestamp_millis(1_800_000_000_000).unwrap();
        let (delegation, task, artifacts, references) = context_values();
        let context = NormalizationContext {
            action_id: "action-normalized",
            tenant_id: "tenant-a",
            organization_id: "org-a",
            principal_id: "agent-a",
            agent_id: Some("agent-runtime"),
            agent_instance_id: Some("run-a"),
            idempotency_key: "idem-a",
            created_at: now,
            expires_at: now + chrono::Duration::minutes(5),
            delegation_chain: &delegation,
            task_refs: &task,
            artifact_refs: &artifacts,
            context_refs: &references,
        };
        let native = json!({"owner":"acme","repository":"service","pr_number":42,
            "base_branch":"main","expected_head_commit":"a".repeat(40),"merge_method":"squash"});
        let action = normalize_github_merge(&native, &context).unwrap();
        assert_eq!(action["tenant_id"], "tenant-a");
        assert_eq!(action["principal_id"], "agent-a");
        assert_eq!(action["resource"]["pr_number"], 42);
        assert_eq!(action["parameters"]["head_commit"], "a".repeat(40));
        let forged = json!({"owner":"acme","repository":"service","pr_number":42,
            "base_branch":"main","expected_head_commit":"a".repeat(40),"merge_method":"squash","tenant_id":"tenant-b"});
        assert_eq!(
            normalize_github_merge(&forged, &context).err(),
            Some(Error::InvalidAction)
        );
    }

    #[test]
    fn cloud_run_normalizer_rejects_invalid_traffic_and_preserves_digest() {
        let now = DateTime::from_timestamp_millis(1_800_000_000_000).unwrap();
        let (delegation, task, artifacts, references) = context_values();
        let context = NormalizationContext {
            action_id: "action-normalized",
            tenant_id: "tenant-a",
            organization_id: "org-a",
            principal_id: "agent-a",
            agent_id: Some("agent-runtime"),
            agent_instance_id: Some("run-a"),
            idempotency_key: "idem-a",
            created_at: now,
            expires_at: now + chrono::Duration::minutes(5),
            delegation_chain: &delegation,
            task_refs: &task,
            artifact_refs: &artifacts,
            context_refs: &references,
        };
        let native = json!({"project":"project-a","region":"us-central1","service":"api",
            "environment":"staging","revision":"api-00042","image_digest":format!("sha256:{}", "e".repeat(64)),
            "traffic":[{"revision":"api-00042","percent":100}]});
        let preconditions = CloudRunPreconditions {
            current_image: format!(
                "us-docker.pkg.dev/project-a/app/api@sha256:{}",
                "f".repeat(64)
            ),
            generation: "42".into(),
            etag: "etag-42".into(),
            serving_revision: "api-00041".into(),
        };
        let action = normalize_cloud_run_promote(&native, &preconditions, &context).unwrap();
        assert_eq!(action["action_type"], "deploy.promote");
        let rollback = normalize_cloud_run_rollback(&native, &preconditions, &context).unwrap();
        assert_eq!(rollback["action_type"], "deploy.rollback");
        assert_eq!(rollback["parameters"], action["parameters"]);
        assert_eq!(rollback["tenant_id"], "tenant-a");
        assert_ne!(veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(&rollback).unwrap()),
                   veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(&action).unwrap()));
        assert_eq!(veraxiv_action_domains::delegation_resource_id("deploy.rollback", &rollback["resource"]).unwrap(),
                   veraxiv_action_domains::delegation_resource_id("deploy.promote", &action["resource"]).unwrap());

        assert_eq!(action["resource"]["provider"], "gcp");
        assert_eq!(action["parameters"]["image_digest"], native["image_digest"]);
        assert_eq!(
            action["parameters"]["expected_current_image"],
            preconditions.current_image
        );
        assert_eq!(
            action["parameters"]["expected_generation"],
            preconditions.generation
        );
        assert_eq!(action["parameters"]["expected_etag"], preconditions.etag);
        assert_eq!(
            action["parameters"]["expected_serving_revision"],
            preconditions.serving_revision
        );
        let mut bad = native;
        bad["traffic"][0]["percent"] = json!(101);
        assert_eq!(
            normalize_cloud_run_promote(&bad, &preconditions, &context).err(),
            Some(Error::InvalidAction)
        );
        let mut forged = preconditions;
        forged.current_image = "api:latest".into();
        assert_eq!(
            normalize_cloud_run_promote(&json!({"project":"project-a","region":"us-central1","service":"api","environment":"staging","revision":"api-00042","image_digest":format!("sha256:{}", "e".repeat(64)),"traffic":[{"revision":"api-00042","percent":100}]}), &forged, &context).err(),
            Some(Error::InvalidAction)
        );
    }

    #[test]
    fn postgres_action_binds_request_predicate_and_pre_observed_target_without_raw_sql() {
        let now = DateTime::from_timestamp_millis(1_800_000_000_000).unwrap();
        let (delegation, task, artifacts, references) = context_values();
        let context = NormalizationContext {
            action_id: "database-action",
            tenant_id: "tenant-a",
            organization_id: "org-a",
            principal_id: "agent-a",
            agent_id: Some("agent-runtime"),
            agent_instance_id: Some("run-a"),
            idempotency_key: "idem-db",
            created_at: now,
            expires_at: now + chrono::Duration::minutes(5),
            delegation_chain: &delegation,
            task_refs: &task,
            artifact_refs: &artifacts,
            context_refs: &references,
        };
        let sql = "DELETE FROM app.sessions WHERE tenant_id = 'tenant-secret'";
        let state_digest = format!("sha256:{}", "a".repeat(64));
        let action =
            normalize_postgres_mutation(sql, "prod", "staging", &state_digest, &context).unwrap();
        assert_eq!(action["action_type"], "database.write");
        assert_eq!(action["resource"]["schema"], "app");
        assert_eq!(action["resource"]["table"], "sessions");
        assert_eq!(action["parameters"]["target_state_digest"], state_digest);
        assert_eq!(
            action["parameters"]["request_digest"]
                .as_str()
                .unwrap()
                .len(),
            71
        );
        assert_eq!(
            action["parameters"]["predicate_digest"]
                .as_str()
                .unwrap()
                .len(),
            71
        );
        assert!(
            !serde_json::to_string(&action)
                .unwrap()
                .contains("tenant-secret")
        );
        assert!(veraxiv_contracts::validate("action-intent", &action).is_ok());
    }

    #[test]
    fn iam_action_binds_preobserved_role_state_and_server_identity() {
        let now = DateTime::from_timestamp_millis(1_800_000_000_000).unwrap();
        let (delegation, task, artifacts, references) = context_values();
        let context = NormalizationContext {
            action_id: "iam-grant-action",
            tenant_id: "tenant-a",
            organization_id: "org-a",
            principal_id: "agent-a",
            agent_id: Some("agent-runtime"),
            agent_instance_id: Some("run-a"),
            idempotency_key: "idem-iam",
            created_at: now,
            expires_at: now + chrono::Duration::minutes(5),
            delegation_chain: &delegation,
            task_refs: &task,
            artifact_refs: &artifacts,
            context_refs: &references,
        };
        let target_state = format!("sha256:{}", "f".repeat(64));
        let native = json!({
            "principal_arn":"arn:aws:iam::123456789012:user/agent",
            "role_arn":"arn:aws:iam::123456789012:role/platform/deployer",
            "permissions":["cloudrun:UpdateService"],
            "resource_arns":["arn:aws:cloudrun:us-central1:123456789012:service/prod"]
        });
        let action =
            normalize_iam_role_grant(&native, "production", &target_state, &context).unwrap();
        assert_eq!(action["action_type"], "iam.role.grant");
        assert_eq!(action["tenant_id"], "tenant-a");
        assert_eq!(action["principal_id"], "agent-a");
        assert_eq!(action["resource"]["id"], "deployer");
        assert_eq!(action["parameters"]["target_state_digest"], target_state);
        assert_eq!(
            action["parameters"]["request_digest"]
                .as_str()
                .unwrap()
                .len(),
            71
        );
        assert!(veraxiv_contracts::validate("action-intent", &action).is_ok());
        assert_eq!(
            normalize_iam_role_grant(&native, "production", "unchecked", &context).err(),
            Some(Error::InvalidAction)
        );
        let mut forged = native;
        forged["tenant_id"] = json!("tenant-b");
        assert_eq!(
            normalize_iam_role_grant(&forged, "production", &target_state, &context).err(),
            Some(Error::InvalidAction)
        );
    }

    fn signed_authorization() -> (Value, Vec<u8>, TrustedKey, DateTime<Utc>) {
        let now = Utc::now();
        let now = DateTime::from_timestamp_millis(now.timestamp_millis()).unwrap();
        let key = SigningKey::from_bytes(&[27; 32]);
        let trust = TrustedKey {
            tenant_id: "tenant-a".into(),
            issuer: "veraxiv-gateway".into(),
            kind: "execution-authorization".into(),
            key_id: "execution-key".into(),
            algorithm: Algorithm::Ed25519,
            public_key: key.verifying_key().to_bytes().to_vec(),
            not_before: now - chrono::Duration::minutes(1),
            not_after: now + chrono::Duration::hours(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        let signer = LocalSigner::new(LocalSecret::Ed25519(key), trust.clone(), false).unwrap();
        let action = json!({
            "schema_version":"1.0", "kind":"action-intent", "action_id":"action-a",
            "tenant_id":"tenant-a", "organization_id":"org-a", "principal_id":"agent-a",
            "action_type":"local.conformance", "normalizer_id":"local-conformance", "normalizer_version":"1.0",
            "resource":{"provider":"local","type":"conformance","id":"resource-a","environment":"sandbox"},
            "parameters":{"content_digest":format!("sha256:{}", "a".repeat(64))},
            "task_refs":[{"id":"task-a","digest":format!("sha256:{}", "b".repeat(64))}],
            "artifact_refs":[], "context_refs":[], "delegation_chain":[{"id":"grant-a","digest":format!("sha256:{}", "c".repeat(64))}],
            "idempotency_key":"proposal-a",
            "created_at":now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "expires_at":(now + chrono::Duration::minutes(5)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        });
        let payload = json!({
            "schema_version":"1.0", "kind":"execution-authorization", "tenant_id":"tenant-a",
            "issuer":"veraxiv-gateway", "algorithm":"Ed25519", "key_id":"execution-key",
            "issued_at":now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "expires_at":(now + chrono::Duration::seconds(20)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "authorization_id":"auth-a", "nonce":"A".repeat(43), "allowed_uses":1,
            "action_id":"action-a", "action_digest":action_digest(&action).unwrap(),
            "allowed_target_digest":digest_value(&action["resource"]).unwrap(),
            "precondition_digest":digest_value(&action["parameters"]).unwrap(),
            "decision_id":"decision-a", "decision_digest":format!("sha256:{}", "d".repeat(64)),
            "adapter_id":"local-conformance", "adapter_version":"1.0", "audience":"adapter:local",
            "dispatch_generation":1, "fence":1
        });
        let envelope = signer
            .sign(&serde_json::to_vec(&payload).unwrap(), now)
            .unwrap();
        (action, envelope, trust, now)
    }
    fn p256_authorization()->(Value,Vec<u8>,TrustedKey,DateTime<Utc>){
        let(action,envelope,mut trust,now)=signed_authorization();let secret=p256::ecdsa::SigningKey::from_bytes((&[89u8;32]).into()).unwrap();trust.algorithm=Algorithm::P256;trust.public_key=secret.verifying_key().to_encoded_point(false).as_bytes().to_vec();
        let signer=LocalSigner::new(LocalSecret::P256(secret),trust.clone(),true).unwrap();let mut payload=veraxiv_crypto::parse(&envelope).unwrap()["payload"].clone();payload["algorithm"]=json!("P256");
        let signed=veraxiv_crypto::signing::sign_exact(&signer,&veraxiv_crypto::canonicalize_value(&payload).unwrap(),now,true).unwrap();(action,signed,trust,now)
    }
    fn p256_expectation<'a>(keys:&'a [TrustedKey],now:DateTime<Utc>)->AuthorizationExpectation<'a>{AuthorizationExpectation{adapter_id:"local-conformance",adapter_version:"1.0",audience:"adapter:local",trusted_tenant:"tenant-a",trusted_keys:keys,p256_enabled:true,now}}
    #[test]
    fn p256_authorization_actual_signature_requires_explicit_gate(){let(action,envelope,key,now)=p256_authorization();let keys=[key];let mut expected=p256_expectation(&keys,now);assert!(VerifiedExecutionAuthorization::verify(&envelope,&action,&expected).is_ok());expected.p256_enabled=false;assert!(VerifiedExecutionAuthorization::verify(&envelope,&action,&expected).is_err());}
    #[test]
    fn p256_authorization_exact_action_target_and_parameters_cannot_change(){let(action,envelope,key,now)=p256_authorization();let keys=[key];let expected=p256_expectation(&keys,now);for field in ["target","parameters"]{let mut changed=action.clone();if field=="target"{changed["resource"]["id"]=json!("other-target");}else{changed["parameters"]["content_digest"]=json!(format!("sha256:{}","e".repeat(64)));}assert!(VerifiedExecutionAuthorization::verify(&envelope,&changed,&expected).is_err());}}
    #[test]
    fn p256_authorization_wrong_adapter_or_audience_refuses(){let(action,envelope,key,now)=p256_authorization();let keys=[key];let mut expected=p256_expectation(&keys,now);expected.adapter_id="other-adapter";assert!(VerifiedExecutionAuthorization::verify(&envelope,&action,&expected).is_err());expected.adapter_id="local-conformance";expected.audience="adapter:other";assert!(VerifiedExecutionAuthorization::verify(&envelope,&action,&expected).is_err());}
    #[test]
    fn p256_authorization_invalidated_retired_or_foreign_roots_refuse(){let(action,envelope,key,now)=p256_authorization();for field in ["history","retired","tenant"]{let mut changed=key.clone();match field{"history"=>changed.entire_history_invalid=true,"retired"=>changed.retired_at=Some(now),_=>changed.tenant_id="other-tenant".into()};let keys=[changed];assert!(VerifiedExecutionAuthorization::verify(&envelope,&action,&p256_expectation(&keys,now)).is_err());}}
    #[test]
    fn p256_authorization_tampered_use_count_expiry_or_signature_refuses(){let(action,envelope,key,now)=p256_authorization();let keys=[key];let expected=p256_expectation(&keys,now);for field in ["uses","expiry","signature"]{let mut changed=veraxiv_crypto::parse(&envelope).unwrap();match field{"uses"=>changed["payload"]["allowed_uses"]=json!(2),"expiry"=>changed["payload"]["expires_at"]=json!((now+chrono::Duration::hours(1)).to_rfc3339_opts(chrono::SecondsFormat::Millis,true)),_=>changed["signature"]=json!("AA")};assert!(VerifiedExecutionAuthorization::verify(&veraxiv_crypto::canonicalize_value(&changed).unwrap(),&action,&expected).is_err());}}

    #[derive(Clone)]
    struct FaultAdapter {
        manifest: AdapterManifest,
        before: Observation,
        after: Observation,
        calls: Arc<Mutex<Vec<&'static str>>>,
    }
    impl ManagedAdapter for FaultAdapter {
        fn manifest(&self) -> &AdapterManifest {
            &self.manifest
        }
        fn normalize(&self, _: &Value, _: &NormalizationContext<'_>) -> Result<Value> {
            Err(Error::UnsupportedAction)
        }
        fn observe_before(&self, _: &AuthorizedAction) -> Result<Observation> {
            self.calls.lock().unwrap().push("before");
            Ok(self.before.clone())
        }
        fn execute(
            &self,
            _: &AuthorizedAction,
            _: Option<&SecretMaterial>,
        ) -> Result<AdapterExecutionResult> {
            self.calls.lock().unwrap().push("execute");
            Err(Error::ExecutionDenied)
        }
        fn observe_after(&self, _: &AuthorizedAction) -> Result<Observation> {
            self.calls.lock().unwrap().push("after");
            Ok(self.after.clone())
        }
        fn reconcile(&self, before: &Observation, after: &Observation) -> Result<Reconciliation> {
            self.calls.lock().unwrap().push("reconcile");
            reconcile(before, after)
        }
    }

    #[test]
    fn signed_authorization_binds_action_adapter_audience_and_target() {
        let (action, envelope, trust, now) = signed_authorization();
        let keys = std::slice::from_ref(&trust);
        let expected = AuthorizationExpectation {
            adapter_id: "local-conformance",
            adapter_version: "1.0",
            audience: "adapter:local",
            trusted_tenant: "tenant-a",
            trusted_keys: keys,
            p256_enabled: false,
            now,
        };
        assert!(VerifiedExecutionAuthorization::verify(&envelope, &action, &expected).is_ok());
        let verified = VerifiedExecutionAuthorization::verify(&envelope, &action, &expected)
            .expect("valid signature and action binding");
        let mut substituted = action.clone();
        substituted["resource"]["id"] = Value::String("other-target".into());
        assert_eq!(
            AuthorizedAction::new(substituted, verified).err(),
            Some(Error::ExecutionDenied)
        );
        let wrong_audience = AuthorizationExpectation {
            adapter_id: expected.adapter_id,
            adapter_version: expected.adapter_version,
            audience: "adapter:other",
            trusted_tenant: expected.trusted_tenant,
            trusted_keys: expected.trusted_keys,
            p256_enabled: expected.p256_enabled,
            now: expected.now,
        };
        assert_eq!(
            VerifiedExecutionAuthorization::verify(&envelope, &action, &wrong_audience).err(),
            Some(Error::ExecutionDenied)
        );
        let mut changed = action.clone();
        changed["resource"]["id"] = Value::String("attacker-resource".into());
        assert_eq!(
            VerifiedExecutionAuthorization::verify(&envelope, &changed, &expected).err(),
            Some(Error::ExecutionDenied)
        );
    }

    #[test]
    fn l4_execution_reads_back_after_uncertain_target_response_without_retry() {
        let (action, envelope, trust, now) = signed_authorization();
        let expectation = AuthorizationExpectation {
            adapter_id: "local-conformance",
            adapter_version: "1.0",
            audience: "adapter:local",
            trusted_tenant: "tenant-a",
            trusted_keys: std::slice::from_ref(&trust),
            p256_enabled: false,
            now,
        };
        let verified =
            VerifiedExecutionAuthorization::verify(&envelope, &action, &expectation).unwrap();
        let authorized = AuthorizedAction::new(action, verified).unwrap();
        let desired = "sha256:desired".to_owned();
        let before = Observation {
            action_id: "action-a".into(),
            desired_state_digest: desired.clone(),
            observed_state_digest: "sha256:old".into(),
            observed_at: now + chrono::Duration::seconds(1),
            resource_version: "v1".into(),
            evidence_reference: "e-before".into(),
        };
        let after = Observation {
            action_id: "action-a".into(),
            desired_state_digest: desired.clone(),
            observed_state_digest: desired,
            observed_at: now + chrono::Duration::seconds(2),
            resource_version: "v2".into(),
            evidence_reference: "e-after".into(),
        };
        let calls = Arc::new(Mutex::new(Vec::new()));
        let adapter = FaultAdapter {
            manifest: AdapterManifest {
                schema_version: "1.0".into(),
                adapter_id: "local-conformance".into(),
                adapter_version: "1.0".into(),
                audience: "adapter:local".into(),
                assurance_level: AssuranceLevel::L4ManagedExecutionWithReconciliation,
                actions: vec![ActionVersion {
                    action_type: "local.conformance".into(),
                    schema_version: "1.0".into(),
                }],
                targets: vec![TargetScope {
                    provider: "local".into(),
                    resource_type: "conformance".into(),
                    environment: "sandbox".into(),
                }],
                capabilities: l4(),
            },
            before,
            after,
            calls: Arc::clone(&calls),
        };
        let mut registry = AdapterRegistry::default();
        registry.register(Box::new(adapter.clone())).unwrap();
        let result = registry.execute_l4(&authorized, None, now).unwrap();
        assert_eq!(
            result.execution.status,
            AdapterExecutionStatus::OutcomeUnknown
        );
        assert_eq!(result.reconciliation.status, ReconciliationStatus::Verified);
        assert_eq!(
            *calls.lock().unwrap(),
            ["before", "execute", "after", "reconcile"]
        );

        let mut invalid_observation_adapter = adapter;
        invalid_observation_adapter.before.observed_at =
            now + chrono::Duration::seconds(MAX_OBSERVATION_FUTURE_SKEW_SECONDS + 1);
        let invalid_calls = Arc::new(Mutex::new(Vec::new()));
        invalid_observation_adapter.calls = Arc::clone(&invalid_calls);
        let mut invalid_registry = AdapterRegistry::default();
        invalid_registry
            .register(Box::new(invalid_observation_adapter))
            .unwrap();
        assert_eq!(
            invalid_registry.execute_l4(&authorized, None, now).err(),
            Some(Error::InvalidObservation)
        );
        assert_eq!(*invalid_calls.lock().unwrap(), ["before"]);
    }
}

pub mod generic;
