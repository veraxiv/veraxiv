use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use cedar_policy::{
    Authorizer, Context, Decision, Entities, PolicySet, Request, Schema, ValidationMode, Validator,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs,
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::{Component, Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
use veraxiv_crypto::{TrustedKey, canonicalize_value, raw_digest, verify_envelope};
use veraxiv_crypto::signing::ScopedSigner;

const OUTCOMES: &[&str] = &[
    "ALLOW",
    "DENY",
    "REQUIRE_APPROVAL",
    "REQUIRE_VERIFICATION",
    "DEFER",
    "ERROR_FAIL_CLOSED",
];
const REASONS: &[&str] = &[
    "IDENTITY_UNVERIFIED",
    "AGENT_REVOKED",
    "DELEGATION_MISSING",
    "DELEGATION_EXPIRED",
    "DELEGATION_SCOPE_VIOLATION",
    "DELEGATION_DEPTH_EXCEEDED",
    "POLICY_DENIED",
    "POLICY_UNAVAILABLE",
    "POLICY_INVALID",
    "EVIDENCE_MISSING",
    "EVIDENCE_STALE",
    "SIGNAL_REQUIRED",
    "SIGNAL_UNAVAILABLE",
    "SIGNAL_DISAGREEMENT",
    "APPROVAL_REQUIRED",
    "APPROVAL_EXPIRED",
    "APPROVAL_DENIED",
    "ACTION_CHANGED",
    "ARTIFACT_MISMATCH",
    "RESOURCE_CHANGED",
    "EXECUTION_FAILED",
    "RECONCILIATION_FAILED",
    "DRIFT_DETECTED",
    "SIGNATURE_INVALID",
    "REPLAY_DETECTED",
];
const CEDAR_VERSION: &str = "4.13.0";
const CEDAR_LANGUAGE_VERSION: &str = "4.5";
const CEDAR_SCHEMA: &str = r#"
namespace Veraxiv {
  entity Principal;
  entity Resource;
  action "authorize" appliesTo {
    principal: [Principal],
    resource: [Resource],
    context: {
      valid: Bool,
      scope_allowed: Bool,
      signals_available: Bool,
      evidence_ready: Bool,
      approval_required: Bool,
      approval_satisfied: Bool,
      approval_denied: Bool,
      pending: Bool
    }
  };
}
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    Bundle,
    Rule,
    Engine,
    Protocol,
    Output,
    Decision,
    StaleActivation,
    Signal,
    Storage,
    Io,
}
pub type Result<T> = std::result::Result<T, PolicyError>;

pub mod repository;
pub mod generic;
pub mod generic_decision;
mod deadline_io;
pub mod fleet_installation;
pub use repository::{
    ActiveDecisionProvider, ShadowDecisionProvider, EvaluationPublication, LeasedActionProposal, ReevaluationPublication,
    VerifiedActivePolicy, fail_action_proposal_evaluation, lease_action_proposal,
    load_active_decision_provider, load_active_decision_provider_with_runtime_configuration, load_pinned_active_decision_provider, load_pinned_shadow_decision_provider, load_active_policy, publish_evaluation, publish_reevaluation,
    read_action_state_projection, read_published_evaluation, release_action_proposal_lease,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyEngineKind {
    Opa,
    Cedar,
}

/// Immutable contract reference selected by a signed policy bundle. An ID can
/// appear only once in a bundle, even if an author supplies conflicting digests.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredSignalRef {
    pub id: String,
    pub digest: String,
}

/// Rust-checked signal bytes bound to the current action input and trusted
/// deployment/provider context. The model value remains a bounded, untrusted
/// policy input; this type does not establish that the value is true.
#[derive(Debug, Clone, PartialEq)]
pub struct BoundDecisionSignal {
    signal_id: String,
    contract_id: String,
    contract_digest: String,
    digest: String,
    action_digest: String,
    input_digest: String,
    lifecycle_evidence_digest: String,
    lifecycle_evidence: Value,
    evidence: Value,
    value: Value,
}

/// Public receipt reference for one internally evaluated decision signal.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSignalRef {
    pub id: String,
    pub digest: String,
}

impl BoundDecisionSignal {
    pub fn signal_id(&self) -> &str {
        &self.signal_id
    }
    pub fn contract_id(&self) -> &str {
        &self.contract_id
    }
    pub fn contract_digest(&self) -> &str {
        &self.contract_digest
    }
    pub fn digest(&self) -> &str {
        &self.digest
    }
    pub fn value(&self) -> &Value {
        &self.value
    }

    pub fn action_digest(&self) -> &str {
        &self.action_digest
    }

    pub fn input_digest(&self) -> &str {
        &self.input_digest
    }

    pub fn lifecycle_evidence_digest(&self) -> &str {
        &self.lifecycle_evidence_digest
    }

    pub fn evidence(&self) -> &Value {
        &self.evidence
    }

    pub fn attestation(&self, tenant_id: &str, action_id: &str, issued_at: &str) -> Result<Value> {
        if tenant_id.is_empty() || action_id.is_empty() || !valid_digest(&self.action_digest) {
            return Err(PolicyError::Signal);
        }
        let evidence = &self.evidence;
        let provider_id = evidence["provider_id"]
            .as_str()
            .ok_or(PolicyError::Signal)?;
        let provider_model = evidence["provider_model"]
            .as_str()
            .ok_or(PolicyError::Signal)?;
        let provider_version = evidence["provider_version"]
            .as_str()
            .ok_or(PolicyError::Signal)?;
        let expires_at = evidence["expires_at"].as_str().ok_or(PolicyError::Signal)?;
        let mut lifecycle_evidence = self.lifecycle_evidence.clone();
        lifecycle_evidence["transition"] = json!({
            "from_lifecycle":"CANARY", "to_lifecycle":"ACTIVE"
        });
        Ok(json!({
            "schema_version":"1.1", "tenant_id":tenant_id, "action_id":action_id,
            "action_digest":self.action_digest, "signal_id":self.signal_id,
            "signal_digest":self.digest, "contract_id":self.contract_id,
            "contract_package_digest":self.contract_digest, "provider_id":provider_id,
            "provider_model":provider_model, "provider_version":provider_version,
            "lifecycle_evidence_digest":self.lifecycle_evidence_digest,
            "lifecycle_evidence":lifecycle_evidence,
            "input_digest":self.input_digest, "issued_at":issued_at,
            "expires_at":expires_at, "signal":self.evidence
        }))
    }

    pub fn receipt_ref(
        &self,
        tenant_id: &str,
        action_id: &str,
        issued_at: &str,
    ) -> Result<DecisionSignalRef> {
        let attestation = self.attestation(tenant_id, action_id, issued_at)?;
        let digest =
            raw_digest(&canonicalize_value(&attestation).map_err(|_| PolicyError::Signal)?);
        Ok(DecisionSignalRef {
            id: self.signal_id.clone(),
            digest,
        })
    }
}

pub struct SignalExpectation<'a> {
    pub tenant_id: &'a str,
    pub action_digest: String,
    pub required: &'a RequiredSignalRef,
    pub contract_version: u64,
    pub provider_id: &'a str,
    pub provider_model: &'a str,
    pub provider_version: &'a str,
    pub lifecycle_evidence_digest: String,
    pub lifecycle_evidence: &'a Value,
    pub input_digest: &'a str,
    pub output_schema: &'a Value,
    pub now: DateTime<Utc>,
    pub maximum_ttl_ms: i64,
}

/// Strictly parse and bind an internal evaluator result. Callers must obtain
/// provider identity/lifecycle and the expected input digest from trusted Rust
/// state; none of those fields is accepted from the action request as authority.
pub fn bind_decision_signal(
    raw: &[u8],
    expectation: SignalExpectation<'_>,
) -> Result<BoundDecisionSignal> {
    if raw.is_empty()
        || raw.len() > 1_048_576
        || expectation.maximum_ttl_ms <= 0
        || !valid_digest(&expectation.action_digest)
        || !valid_digest(expectation.input_digest)
        || !valid_digest(&expectation.lifecycle_evidence_digest)
    {
        return Err(PolicyError::Signal);
    }
    let value = veraxiv_crypto::parse(raw).map_err(|_| PolicyError::Signal)?;
    veraxiv_contracts::validate("decision-signal-v1-1", &value).map_err(|_| PolicyError::Signal)?;
    let contract = value.get("contract").ok_or(PolicyError::Signal)?;
    let attempts = value
        .get("attempts")
        .and_then(Value::as_array)
        .ok_or(PolicyError::Signal)?;
    let created = value
        .get("created_at")
        .and_then(Value::as_str)
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .ok_or(PolicyError::Signal)?
        .with_timezone(&Utc);
    let expires = value
        .get("expires_at")
        .and_then(Value::as_str)
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .ok_or(PolicyError::Signal)?
        .with_timezone(&Utc);
    let first_attempt = attempts.first().ok_or(PolicyError::Signal)?;
    let attempt_started = first_attempt
        .get("started_at")
        .and_then(Value::as_str)
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .ok_or(PolicyError::Signal)?
        .with_timezone(&Utc);
    let attempt_completed = attempts
        .last()
        .and_then(|attempt| attempt.get("completed_at"))
        .and_then(Value::as_str)
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .ok_or(PolicyError::Signal)?
        .with_timezone(&Utc);
    let ttl = expires.signed_duration_since(created).num_milliseconds();
    if value["tenant_id"].as_str() != Some(expectation.tenant_id)
        || contract["id"].as_str() != Some(expectation.required.id.as_str())
        || contract["digest"].as_str() != Some(expectation.required.digest.as_str())
        || value["provider_id"].as_str() != Some(expectation.provider_id)
        || value["provider_model"].as_str() != Some(expectation.provider_model)
        || value["provider_version"].as_str() != Some(expectation.provider_version)
        || value["input_digest"].as_str() != Some(expectation.input_digest)
        || value["contract_version"].as_u64() != Some(expectation.contract_version)
        || expectation.contract_version == 0
        || attempts
            .last()
            .and_then(|attempt| attempt.get("outcome"))
            .and_then(Value::as_str)
            != Some("received")
        || created > expectation.now
        || attempt_started < created
        || attempt_completed < attempt_started
        || attempt_completed > expectation.now
        || expires <= expectation.now
        || ttl <= 0
        || ttl > expectation.maximum_ttl_ms
    {
        return Err(PolicyError::Signal);
    }
    let signal_id = value["signal_id"]
        .as_str()
        .ok_or(PolicyError::Signal)?
        .to_owned();
    let contract_id = contract["id"]
        .as_str()
        .ok_or(PolicyError::Signal)?
        .to_owned();
    let contract_digest = contract["digest"]
        .as_str()
        .ok_or(PolicyError::Signal)?
        .to_owned();
    let digest = veraxiv_crypto::raw_digest(
        &veraxiv_crypto::canonicalize(raw).map_err(|_| PolicyError::Signal)?,
    );
    let signal_value = value["value"].clone();
    let value_schema = expectation.output_schema["properties"]["value"]
        .as_object()
        .map(|_| &expectation.output_schema["properties"]["value"])
        .ok_or(PolicyError::Signal)?;
    veraxiv_contracts::validate_against_schema(value_schema, &signal_value)
        .map_err(|_| PolicyError::Signal)?;
    if let Some(confidence) = value.get("confidence") {
        let confidence_schema = expectation.output_schema["properties"]["confidence"]
            .as_object()
            .map(|_| &expectation.output_schema["properties"]["confidence"])
            .ok_or(PolicyError::Signal)?;
        veraxiv_contracts::validate_against_schema(confidence_schema, confidence)
            .map_err(|_| PolicyError::Signal)?;
    }
    Ok(BoundDecisionSignal {
        signal_id,
        contract_id,
        contract_digest,
        digest,
        action_digest: expectation.action_digest,
        input_digest: expectation.input_digest.to_owned(),
        lifecycle_evidence_digest: expectation.lifecycle_evidence_digest,
        lifecycle_evidence: expectation.lifecycle_evidence.clone(),
        evidence: value,
        value: signal_value,
    })
}

/// Calls the deployment-owned local decision evaluator over a bounded,
/// length-prefixed Unix socket. This carries only projected contract input;
/// transport output remains untrusted until `bind_decision_signal` validates
/// tenant, contract, provider, input digest, attempt history and freshness.
pub fn evaluate_decision_signal_over_unix(
    socket_path: &Path,
    request: &Value,
    timeout: Duration,
) -> Result<Vec<u8>> {
    if !socket_path.is_absolute()
        || socket_path.as_os_str().len() > 100
        || timeout.is_zero()
        || timeout > Duration::from_secs(60)
    {
        return Err(PolicyError::Signal);
    }
    let request_bytes = canonicalize_value(request).map_err(|_| PolicyError::Signal)?;
    if request_bytes.is_empty() || request_bytes.len() > 1_048_576 {
        return Err(PolicyError::Signal);
    }
    let owner = unsafe { libc::geteuid() };
    if owner == 0 {
        return Err(PolicyError::Signal);
    }
    let socket_name = socket_path.to_str().ok_or(PolicyError::Signal)?;
    let deadline=std::time::Instant::now().checked_add(timeout).ok_or(PolicyError::Signal)?;
    let mut stream = veraxiv_crypto::local_ipc::connect_verified(socket_name, owner, None)
        .map_err(|_| PolicyError::Signal)?;
    let write_all=|stream:&mut UnixStream,bytes:&[u8]|deadline_io::write_all(stream,bytes,deadline).map_err(|_|PolicyError::Signal);
    let read_all=|stream:&mut UnixStream,bytes:&mut[u8]|deadline_io::read_exact(stream,bytes,deadline).map_err(|_|PolicyError::Signal);
    let request_length = u32::try_from(request_bytes.len()).map_err(|_| PolicyError::Signal)?;
    write_all(&mut stream,&request_length.to_be_bytes())?;
    write_all(&mut stream,&request_bytes)?;
    let mut response_header = [0u8; 4];
    read_all(&mut stream,&mut response_header)?;
    let response_length =
        usize::try_from(u32::from_be_bytes(response_header)).map_err(|_| PolicyError::Signal)?;
    if response_length == 0 || response_length > 1_048_576 {
        return Err(PolicyError::Signal);
    }
    let mut response = vec![0; response_length];
    read_all(&mut stream,&mut response)?;
    if std::time::Instant::now()>=deadline{return Err(PolicyError::Signal);}
    veraxiv_crypto::parse(&response).map_err(|_| PolicyError::Signal)?;
    Ok(response)
}

/// Projects only contract-declared fields from the normalized action and
/// already-verified evidence. Identity and credential-like values are removed
/// before projection; a contract requiring them is rejected rather than
/// silently broadening model context.
pub fn project_decision_input(
    schema: &Value,
    normalized_action: &Value,
    verified_facts: &Value,
    maximum_context_bytes: usize,
) -> Result<(Value, String)> {
    if maximum_context_bytes == 0 || maximum_context_bytes > 1_048_576 {
        return Err(PolicyError::Signal);
    }
    let source = json!({
        "action": strip_private_context(normalized_action, 0)?,
        "facts": strip_private_context(verified_facts, 0)?,
    });
    let projected = project_to_schema(schema, &source, 0)?;
    veraxiv_contracts::validate_against_schema(schema, &projected)
        .map_err(|_| PolicyError::Signal)?;
    let canonical =
        veraxiv_crypto::canonicalize_value(&projected).map_err(|_| PolicyError::Signal)?;
    if canonical.len() > maximum_context_bytes {
        return Err(PolicyError::Signal);
    }
    Ok((projected, raw_digest(&canonical)))
}

fn strip_private_context(value: &Value, depth: usize) -> Result<Value> {
    if depth > 32 {
        return Err(PolicyError::Signal);
    }
    match value {
        Value::Object(object) => {
            let mut clean = serde_json::Map::new();
            for (key, value) in object {
                let normalized = key.to_ascii_lowercase().replace(['-', '_'], "");
                if matches!(
                    normalized.as_str(),
                    "tenantid"
                        | "organizationid"
                        | "principalid"
                        | "agentid"
                        | "agentinstanceid"
                        | "authorization"
                        | "cookie"
                        | "email"
                        | "phone"
                        | "ssn"
                ) || [
                    "token",
                    "secret",
                    "password",
                    "credential",
                    "privatekey",
                    "accesskey",
                ]
                .iter()
                .any(|fragment| normalized.contains(fragment))
                {
                    continue;
                }
                clean.insert(key.clone(), strip_private_context(value, depth + 1)?);
            }
            Ok(Value::Object(clean))
        }
        Value::Array(values) => values
            .iter()
            .map(|value| strip_private_context(value, depth + 1))
            .collect::<Result<Vec<_>>>()
            .map(Value::Array),
        _ => Ok(value.clone()),
    }
}

fn project_to_schema(schema: &Value, value: &Value, depth: usize) -> Result<Value> {
    if depth > 32 {
        return Err(PolicyError::Signal);
    }
    if schema["type"] == "object" {
        let source = value.as_object().ok_or(PolicyError::Signal)?;
        let properties = schema["properties"]
            .as_object()
            .ok_or(PolicyError::Signal)?;
        let mut projected = serde_json::Map::new();
        for (key, child) in source {
            if let Some(child_schema) = properties.get(key) {
                projected.insert(
                    key.clone(),
                    project_to_schema(child_schema, child, depth + 1)?,
                );
            }
        }
        Ok(Value::Object(projected))
    } else if schema["type"] == "array" {
        let items = schema.get("items").ok_or(PolicyError::Signal)?;
        value
            .as_array()
            .ok_or(PolicyError::Signal)?
            .iter()
            .map(|child| project_to_schema(items, child, depth + 1))
            .collect::<Result<Vec<_>>>()
            .map(Value::Array)
    } else {
        Ok(value.clone())
    }
}

fn parse_required_signals(payload: &Value) -> Result<Vec<RequiredSignalRef>> {
    let listed = payload
        .get("required_signals")
        .and_then(Value::as_array)
        .ok_or(PolicyError::Bundle)?;
    let mut seen = HashSet::with_capacity(listed.len());
    let mut output = Vec::with_capacity(listed.len());
    for entry in listed {
        let reference: RequiredSignalRef =
            serde_json::from_value(entry.clone()).map_err(|_| PolicyError::Bundle)?;
        if !valid_contract_id(&reference.id)
            || !reference.digest.starts_with("sha256:")
            || reference.digest.len() != 71
            || !reference.digest[7..]
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            || !seen.insert(reference.id.clone())
        {
            return Err(PolicyError::Bundle);
        }
        output.push(reference);
    }
    Ok(output)
}

fn verify_bundle_signature(envelope:&[u8],tenant_id:&str,keys:&[TrustedKey],p256_enabled:bool)->Result<veraxiv_crypto::SignatureFacts>{
 let value=veraxiv_crypto::parse(envelope).map_err(|_|PolicyError::Bundle)?;
 (if value["payload"]["schema_version"]=="2.0"{
  veraxiv_crypto::v2::verify_envelope(envelope,"policy-bundle",tenant_id,keys,p256_enabled)
 }else{verify_envelope(envelope,"policy-bundle",tenant_id,keys,p256_enabled)}).map_err(|_|PolicyError::Bundle)
}

/// Verifies signed catalog payload and each exact Rego byte sequence before OPA sees it.
pub struct VerifiedBundle {
    tenant_id: String,
    contract_version: String,
    bundle_digest: String,
    engine_version: String,
    engine: PolicyEngineKind,
    activation_generation: u64,
    decision_ttl_ms: i64,
    signal_ttl_ms: i64,
    approval_ttl_ms: i64,
    evidence_ttl_ms: i64,
    required_facts: Vec<Value>,
    required_signals: Vec<RequiredSignalRef>,
    required_approvals: Vec<Value>,
    rules: Vec<(String, Vec<u8>)>,
}

impl VerifiedBundle {
    pub fn contract_version(&self)->&str{&self.contract_version}
    pub fn decision_ttl_ms(&self)->i64{self.decision_ttl_ms}
    /// Read-only typed policy reconstructed from the exact verified compiler
    /// source. This is not a live eligibility or scenario signing API.
    pub fn generic_policy(&self)->Result<generic::GenericPolicy>{
        if self.contract_version!="2.0"||self.rules.len()!=1||self.rules[0].0!=generic::RULE_PATH{return Err(PolicyError::Bundle);}
        generic::GenericPolicy::from_verified_source(&self.rules[0].1)
    }
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }
    pub fn digest(&self) -> &str {
        &self.bundle_digest
    }
    pub fn engine_version(&self) -> &str {
        &self.engine_version
    }
    pub fn engine(&self) -> PolicyEngineKind {
        self.engine
    }
    pub fn activation_generation(&self) -> u64 {
        self.activation_generation
    }
    pub fn evidence_ttl_ms(&self) -> i64 {
        self.evidence_ttl_ms
    }
    pub fn signal_ttl_ms(&self) -> i64 {
        self.signal_ttl_ms
    }
    pub fn approval_ttl_ms(&self) -> i64 {
        self.approval_ttl_ms
    }
    pub fn required_facts(&self) -> &[Value] {
        &self.required_facts
    }
    pub fn required_signals(&self) -> &[RequiredSignalRef] {
        &self.required_signals
    }
    pub fn required_approvals(&self) -> &[Value] {
        &self.required_approvals
    }

    pub fn load(
        envelope: &[u8],
        directory: &Path,
        tenant_id: &str,
        keys: &[TrustedKey],
        activation_generation: u64,
    ) -> Result<Self> {
        let facts = verify_bundle_signature(envelope, tenant_id, keys, false)?;
        let value: Value = serde_json::from_slice(envelope).map_err(|_| PolicyError::Bundle)?;
        let payload = value.get("payload").ok_or(PolicyError::Bundle)?;
        let engine = match payload.get("engine").and_then(Value::as_str) {
            Some("OPA")
                if payload
                    .get("engine_version")
                    .and_then(Value::as_str)
                    .is_some()
                    && payload.get("language_version").and_then(Value::as_str) == Some("v1") =>
            {
                PolicyEngineKind::Opa
            }
            Some("Cedar")
                if payload.get("engine_version").and_then(Value::as_str) == Some(CEDAR_VERSION)
                    && payload.get("language_version").and_then(Value::as_str)
                        == Some(CEDAR_LANGUAGE_VERSION) =>
            {
                PolicyEngineKind::Cedar
            }
            _ => return Err(PolicyError::Bundle),
        };
        if activation_generation == 0 {
            return Err(PolicyError::Bundle);
        }
        let listed = payload
            .get("rules")
            .and_then(Value::as_array)
            .ok_or(PolicyError::Bundle)?;
        let mut rules = Vec::with_capacity(listed.len());
        let root = directory.canonicalize().map_err(|_| PolicyError::Rule)?;
        let mut paths = std::collections::HashSet::new();
        for rule in listed {
            let path_text = rule
                .get("path")
                .and_then(Value::as_str)
                .ok_or(PolicyError::Rule)?;
            let relative = Path::new(path_text);
            if relative.as_os_str().is_empty()
                || relative
                    .components()
                    .any(|c| !matches!(c, Component::Normal(_)))
                || relative.extension().and_then(|s| s.to_str())
                    != Some(match engine {
                        PolicyEngineKind::Opa => "rego",
                        PolicyEngineKind::Cedar => "cedar",
                    })
            {
                return Err(PolicyError::Rule);
            }
            if !paths.insert(path_text) {
                return Err(PolicyError::Rule);
            }
            let resolved = directory
                .join(relative)
                .canonicalize()
                .map_err(|_| PolicyError::Rule)?;
            if !resolved.starts_with(&root) || !resolved.is_file() {
                return Err(PolicyError::Rule);
            }
            let metadata = fs::metadata(&resolved).map_err(|_| PolicyError::Rule)?;
            if metadata.len() > 1_048_576 {
                return Err(PolicyError::Rule);
            }
            let bytes = fs::read(resolved).map_err(|_| PolicyError::Rule)?;
            let expected = rule
                .get("content_digest")
                .and_then(Value::as_str)
                .ok_or(PolicyError::Rule)?;
            if raw_digest(&bytes) != expected {
                return Err(PolicyError::Rule);
            }
            rules.push((path_text.to_owned(), bytes));
        }
        if rules.is_empty() {
            return Err(PolicyError::Rule);
        }
        if payload["schema_version"]=="2.0"{generic::GenericPolicy::verify_bundle(payload,&rules)?;}
        Ok(Self {
            tenant_id: tenant_id.to_owned(),
            contract_version: facts.schema_version,
            bundle_digest: facts.object_digest,
            engine_version: payload["engine_version"]
                .as_str()
                .ok_or(PolicyError::Bundle)?
                .to_owned(),
            engine,
            activation_generation,
            decision_ttl_ms: payload["budgets"]["decision_ttl_ms"]
                .as_u64()
                .filter(|v| (1..=300_000).contains(v))
                .ok_or(PolicyError::Bundle)? as i64,
            signal_ttl_ms: payload["budgets"]["signal_ttl_ms"]
                .as_u64()
                .filter(|v| *v <= i64::MAX as u64 && *v > 0)
                .ok_or(PolicyError::Bundle)? as i64,
            approval_ttl_ms: payload["budgets"]["approval_ttl_ms"]
                .as_u64()
                .filter(|v| (1..=7_200_000).contains(v))
                .ok_or(PolicyError::Bundle)? as i64,
            evidence_ttl_ms: payload["budgets"]["evidence_ttl_ms"]
                .as_u64()
                .filter(|v| (1..=31_536_000_000).contains(v))
                .ok_or(PolicyError::Bundle)? as i64,
            required_facts: payload["required_facts"]
                .as_array()
                .ok_or(PolicyError::Bundle)?
                .clone(),
            required_signals: parse_required_signals(payload)?,
            required_approvals: payload["required_approvals"]
                .as_array()
                .ok_or(PolicyError::Bundle)?
                .clone(),
            rules,
        })
    }

    /// Verifies a signed bundle against rule sources retrieved from trusted storage.
    /// This keeps the same signature, tenant, path, engine, size and content-digest
    /// checks as `load`, while allowing database-backed policy distribution/evaluation
    /// without writing policy source to a shared filesystem first.
    pub fn load_from_sources(
        envelope: &[u8],
        sources: &[(String, Vec<u8>)],
        tenant_id: &str,
        keys: &[TrustedKey],
        activation_generation: u64,
        p256_enabled: bool,
    ) -> Result<Self> {
        let facts = verify_bundle_signature(envelope, tenant_id, keys, p256_enabled)?;
        let value: Value = serde_json::from_slice(envelope).map_err(|_| PolicyError::Bundle)?;
        let payload = value.get("payload").ok_or(PolicyError::Bundle)?;
        let engine = match payload.get("engine").and_then(Value::as_str) {
            Some("OPA")
                if payload
                    .get("engine_version")
                    .and_then(Value::as_str)
                    .is_some()
                    && payload.get("language_version").and_then(Value::as_str) == Some("v1") =>
            {
                PolicyEngineKind::Opa
            }
            Some("Cedar")
                if payload.get("engine_version").and_then(Value::as_str) == Some(CEDAR_VERSION)
                    && payload.get("language_version").and_then(Value::as_str)
                        == Some(CEDAR_LANGUAGE_VERSION) =>
            {
                PolicyEngineKind::Cedar
            }
            _ => return Err(PolicyError::Bundle),
        };
        if activation_generation == 0 {
            return Err(PolicyError::Bundle);
        }
        let listed = payload
            .get("rules")
            .and_then(Value::as_array)
            .ok_or(PolicyError::Bundle)?;
        let mut source_map = std::collections::HashMap::with_capacity(sources.len());
        for (path, bytes) in sources {
            if source_map.insert(path.as_str(), bytes.as_slice()).is_some() {
                return Err(PolicyError::Rule);
            }
        }
        if source_map.len() != listed.len() {
            return Err(PolicyError::Rule);
        }
        let mut paths = std::collections::HashSet::new();
        let mut rules = Vec::with_capacity(listed.len());
        for rule in listed {
            let path_text = rule
                .get("path")
                .and_then(Value::as_str)
                .ok_or(PolicyError::Rule)?;
            let relative = Path::new(path_text);
            if relative.as_os_str().is_empty()
                || relative
                    .components()
                    .any(|component| !matches!(component, Component::Normal(_)))
                || relative.extension().and_then(|suffix| suffix.to_str())
                    != Some(match engine {
                        PolicyEngineKind::Opa => "rego",
                        PolicyEngineKind::Cedar => "cedar",
                    })
                || !paths.insert(path_text)
            {
                return Err(PolicyError::Rule);
            }
            let bytes = source_map.get(path_text).ok_or(PolicyError::Rule)?;
            if bytes.len() > 1_048_576
                || raw_digest(bytes)
                    != rule
                        .get("content_digest")
                        .and_then(Value::as_str)
                        .ok_or(PolicyError::Rule)?
            {
                return Err(PolicyError::Rule);
            }
            rules.push((path_text.to_owned(), bytes.to_vec()));
        }
        if rules.is_empty() {
            return Err(PolicyError::Rule);
        }
        if payload["schema_version"]=="2.0"{generic::GenericPolicy::verify_bundle(payload,&rules)?;}
        Ok(Self {
            tenant_id: tenant_id.to_owned(),
            contract_version: facts.schema_version,
            bundle_digest: facts.object_digest,
            engine_version: payload["engine_version"]
                .as_str()
                .ok_or(PolicyError::Bundle)?
                .to_owned(),
            engine,
            activation_generation,
            decision_ttl_ms: payload["budgets"]["decision_ttl_ms"]
                .as_u64()
                .filter(|value| (1..=300_000).contains(value))
                .ok_or(PolicyError::Bundle)? as i64,
            signal_ttl_ms: payload["budgets"]["signal_ttl_ms"]
                .as_u64()
                .filter(|value| *value <= i64::MAX as u64 && *value > 0)
                .ok_or(PolicyError::Bundle)? as i64,
            approval_ttl_ms: payload["budgets"]["approval_ttl_ms"]
                .as_u64()
                .filter(|value| (1..=7_200_000).contains(value))
                .ok_or(PolicyError::Bundle)? as i64,
            evidence_ttl_ms: payload["budgets"]["evidence_ttl_ms"]
                .as_u64()
                .filter(|value| (1..=31_536_000_000).contains(value))
                .ok_or(PolicyError::Bundle)? as i64,
            required_facts: payload["required_facts"]
                .as_array()
                .ok_or(PolicyError::Bundle)?
                .clone(),
            required_signals: parse_required_signals(payload)?,
            required_approvals: payload["required_approvals"]
                .as_array()
                .ok_or(PolicyError::Bundle)?
                .clone(),
            rules,
        })
    }
}

/// A per-evaluator, private UDS sidecar. Dropping it terminates OPA; callers never use a shared
/// unauthenticated TCP listener. Policy files are copied from verified in-memory bytes.
pub struct OpaSidecar {
    child: Child,
    socket: PathBuf,
    directory: PathBuf,
}

impl OpaSidecar {
    /// Stop only this owned sidecar. Subsequent evaluations remain fail-closed.
    pub fn shutdown(&mut self)->Result<()>{
        if self.child.try_wait().map_err(|_|PolicyError::Engine)?.is_none(){self.child.kill().map_err(|_|PolicyError::Engine)?;}
        self.child.wait().map_err(|_|PolicyError::Engine)?;Ok(())
    }
    pub fn start(opa: &Path, bundle: &VerifiedBundle, private_dir: &Path) -> Result<Self> {
        if bundle.engine != PolicyEngineKind::Opa {
            return Err(PolicyError::Bundle);
        }
        let version = Command::new(opa)
            .arg("version")
            .output()
            .map_err(|_| PolicyError::Engine)?;
        if !version.status.success() {
            return Err(PolicyError::Engine);
        }
        let version_text = String::from_utf8_lossy(&version.stdout);
        let actual = version_text
            .lines()
            .find_map(|line| line.strip_prefix("Version: "))
            .ok_or(PolicyError::Engine)?;
        if actual != bundle.engine_version {
            return Err(PolicyError::Bundle);
        }
        fs::create_dir_all(private_dir).map_err(|_| PolicyError::Io)?;
        let directory = private_dir.join(format!("opa-{}", random_token()?));
        fs::create_dir(&directory).map_err(|_| PolicyError::Io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
                .map_err(|_| PolicyError::Io)?;
        }
        for (name, bytes) in &bundle.rules {
            let path = directory.join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|_| PolicyError::Io)?;
            }
            fs::write(path, bytes).map_err(|_| PolicyError::Io)?;
        }
        // macOS sockaddr_un.sun_path is short; keep the socket in /tmp rather than
        // nesting it under the (intentionally long/randomized) private bundle path.
        let socket = PathBuf::from("/tmp").join(format!("vrx-{}.sock", random_token()?));
        let child = Command::new(opa)
            .arg("run")
            .arg("--server")
            .arg("--addr")
            .arg(format!("unix://{}", socket.display()))
            .arg("--unix-socket-perm")
            .arg("600")
            .arg("--disable-telemetry")
            .arg(&directory)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| PolicyError::Engine)?;
        let mut instance = Self {
            child,
            socket,
            directory,
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if instance
                .child
                .try_wait()
                .map_err(|_| PolicyError::Engine)?
                .is_some()
            {
                return Err(PolicyError::Engine);
            }
            if instance.socket.exists() {
                let probe = instance.query(&json!({"valid": false}));
                if probe.is_ok() {
                    return Ok(instance);
                }
            }
            if std::time::Instant::now() >= deadline {
                return Err(PolicyError::Engine);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn evaluate(&self, input: &Value) -> Result<PolicyResult> {
        let response = self.query(input)?;
        let decision = response
            .get("result")
            .and_then(|v| v.get("decision"))
            .ok_or(PolicyError::Output)?;
        let outcome = decision
            .get("outcome")
            .and_then(Value::as_str)
            .ok_or(PolicyError::Output)?;
        if !OUTCOMES.contains(&outcome) {
            return Err(PolicyError::Output);
        }
        let strings = |field: &str| -> Result<Vec<String>> {
            let values = decision
                .get(field)
                .and_then(Value::as_array)
                .ok_or(PolicyError::Output)?;
            let mut output = Vec::new();
            for value in values {
                let item = value.as_str().ok_or(PolicyError::Output)?;
                if field == "reason_codes" && !REASONS.contains(&item) {
                    return Err(PolicyError::Output);
                }
                if output.iter().any(|old| old == item) {
                    return Err(PolicyError::Output);
                }
                output.push(item.to_owned());
            }
            Ok(output)
        };
        let result = PolicyResult {
            outcome: outcome.to_owned(),
            reason_codes: strings("reason_codes")?,
            matched_rules: strings("matched_rules")?,
            required_obligations: decision
                .get("required_obligations")
                .and_then(Value::as_array)
                .ok_or(PolicyError::Output)?
                .clone(),
        };
        if result.outcome == "ALLOW" && !result.reason_codes.is_empty() {
            return Err(PolicyError::Output);
        }
        Ok(result)
    }

    /// Converts engine outages and malformed/undefined policy output into explicit signed-safe
    /// data. Callers must sign and persist this result just like other policy outcomes.
    pub fn evaluate_fail_closed(&self, input: &Value) -> PolicyResult {
        match self.evaluate(input) {
            Ok(result) => result,
            Err(PolicyError::Engine | PolicyError::Protocol | PolicyError::Io) => PolicyResult {
                outcome: "ERROR_FAIL_CLOSED".into(),
                reason_codes: vec!["POLICY_UNAVAILABLE".into()],
                matched_rules: vec!["opa_unavailable".into()],
                required_obligations: vec![],
            },
            Err(_) => PolicyResult {
                outcome: "ERROR_FAIL_CLOSED".into(),
                reason_codes: vec!["POLICY_INVALID".into()],
                matched_rules: vec!["opa_output_invalid".into()],
                required_obligations: vec![],
            },
        }
    }

    fn query(&self, input: &Value) -> Result<Value> {
        let body =
            serde_json::to_vec(&json!({"input": input})).map_err(|_| PolicyError::Protocol)?;
        let mut stream = UnixStream::connect(&self.socket).map_err(|_| PolicyError::Engine)?;
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .map_err(|_| PolicyError::Io)?;
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .map_err(|_| PolicyError::Io)?;
        write!(stream, "POST /v1/data/veraxiv HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len()).map_err(|_| PolicyError::Protocol)?;
        stream.write_all(&body).map_err(|_| PolicyError::Protocol)?;
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .map_err(|_| PolicyError::Protocol)?;
        let split = response
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(PolicyError::Protocol)?;
        let header = std::str::from_utf8(&response[..split]).map_err(|_| PolicyError::Protocol)?;
        if !header
            .lines()
            .next()
            .is_some_and(|line| line.contains(" 200 "))
        {
            return Err(PolicyError::Output);
        }
        let body = &response[split + 4..];
        let body = if header
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            decode_chunked(body)?
        } else {
            body.to_vec()
        };
        serde_json::from_slice(&body).map_err(|_| PolicyError::Output)
    }

}

impl Drop for OpaSidecar {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.socket);
        let _ = fs::remove_dir_all(&self.directory);
    }
}

/// In-process Cedar evaluator for an explicitly Cedar-typed signed bundle. Cedar's binary
/// permit/deny result is translated only through a single contributing signed policy annotation;
/// missing or overlapping policy results are errors and never become ALLOW.
pub struct CedarEngine {
    schema: Schema,
    policies: PolicySet,
}

impl CedarEngine {
    pub fn start(bundle: &VerifiedBundle) -> Result<Self> {
        if bundle.engine != PolicyEngineKind::Cedar
            || bundle.engine_version != CEDAR_VERSION
            || bundle.rules.iter().any(|(path, _)| {
                Path::new(path).extension().and_then(|part| part.to_str()) != Some("cedar")
            })
        {
            return Err(PolicyError::Bundle);
        }

        let (schema, warnings) =
            Schema::from_cedarschema_str(CEDAR_SCHEMA).map_err(|_| PolicyError::Rule)?;
        if warnings.into_iter().next().is_some() {
            return Err(PolicyError::Rule);
        }
        let mut source = String::new();
        for (_, bytes) in &bundle.rules {
            let text = std::str::from_utf8(bytes).map_err(|_| PolicyError::Rule)?;
            source.push('\n');
            source.push_str(text);
            source.push('\n');
        }
        let policies = source.parse::<PolicySet>().map_err(|_| PolicyError::Rule)?;
        if policies.is_empty() {
            return Err(PolicyError::Rule);
        }
        let validation = Validator::new(schema.clone()).validate(&policies, ValidationMode::Strict);
        if !validation.validation_passed_without_warnings() {
            return Err(PolicyError::Rule);
        }
        Ok(Self { schema, policies })
    }

    pub fn evaluate(&self, input: &Value) -> Result<PolicyResult> {
        let valid = input.get("valid").ok_or(PolicyError::Output)?.as_bool() == Some(true);
        let boolean = |pointer: &str| {
            input
                .pointer(pointer)
                .and_then(Value::as_bool)
                .ok_or(PolicyError::Output)
        };
        let context_json = json!({
            "valid": valid,
            "scope_allowed": if valid { boolean("/scope/allowed")? } else { false },
            "signals_available": if valid { boolean("/signals/mandatory_available")? } else { false },
            "evidence_ready": if valid { boolean("/evidence/ready")? } else { false },
            "approval_required": if valid { boolean("/approval/required")? } else { false },
            "approval_satisfied": if valid { boolean("/approval/satisfied")? } else { false },
            "approval_denied": if valid { boolean("/approval/denied")? } else { false },
            "pending": if valid { input.get("pending").and_then(Value::as_bool).ok_or(PolicyError::Output)? } else { false }
        });
        self.authorize_context(&context_json)
    }

    pub fn evaluate_fail_closed(&self, input: &Value) -> PolicyResult {
        match self.evaluate(input) {
            Ok(result) => result,
            Err(_) => policy_result("ERROR_FAIL_CLOSED", "POLICY_INVALID", "default_fail_closed"),
        }
    }

    fn authorize_context(&self, context_value: &Value) -> Result<PolicyResult> {
        let principal = r#"Veraxiv::Principal::"policy-runtime""#
            .parse()
            .map_err(|_| PolicyError::Rule)?;
        let action = r#"Veraxiv::Action::"authorize""#
            .parse()
            .map_err(|_| PolicyError::Rule)?;
        let resource = r#"Veraxiv::Resource::"action""#
            .parse()
            .map_err(|_| PolicyError::Rule)?;
        let context_json = context_value.to_string();
        let context = Context::from_json_str(&context_json, Some((&self.schema, &action)))
            .map_err(|_| PolicyError::Output)?;
        let request = Request::new(principal, action, resource, context, Some(&self.schema))
            .map_err(|_| PolicyError::Output)?;
        let response =
            Authorizer::new().is_authorized(&request, &self.policies, &Entities::empty());
        if response.diagnostics().errors().next().is_some() {
            return Err(PolicyError::Output);
        }
        let mut contributing = response.diagnostics().reason();
        let policy_id = contributing.next().ok_or(PolicyError::Output)?;
        if contributing.next().is_some() {
            return Err(PolicyError::Output);
        }
        let outcome = self
            .policies
            .annotation(policy_id, "veraxiv_outcome")
            .ok_or(PolicyError::Output)?;
        let reason = self
            .policies
            .annotation(policy_id, "veraxiv_reason")
            .ok_or(PolicyError::Output)?;
        let matched_rule = self
            .policies
            .annotation(policy_id, "veraxiv_rule")
            .ok_or(PolicyError::Output)?;
        if !OUTCOMES.contains(&outcome)
            || (outcome == "ALLOW" && !reason.is_empty())
            || (outcome != "ALLOW" && !REASONS.contains(&reason))
            || !valid_contract_id(matched_rule)
            || (response.decision() == Decision::Allow) != (outcome == "ALLOW")
        {
            return Err(PolicyError::Output);
        }
        let reason_codes = if outcome == "ALLOW" {
            Vec::new()
        } else {
            vec![reason.to_owned()]
        };
        Ok(PolicyResult {
            outcome: outcome.to_owned(),
            reason_codes,
            matched_rules: vec![matched_rule.to_owned()],
            required_obligations: Vec::new(),
        })
    }
}

/// A runtime is constructed only for the engine declared by the already verified bundle.
/// OPA startup requirements are mandatory for OPA bundles; they are never used as a Cedar
/// fallback and Cedar is never substituted when OPA startup fails.
enum RuntimeEngine {
    Opa(OpaSidecar),
    Cedar(Box<CedarEngine>),
}

/// Runs the engine selected by a verified bundle and enforces bundle-level
/// obligations that policy source is not allowed to weaken.
pub struct PolicyRuntime {
    engine: RuntimeEngine,
    requires_signals: bool,
    required_signals: Vec<RequiredSignalRef>,
}

impl PolicyRuntime {
    pub fn start(
        bundle: &VerifiedBundle,
        opa_binary: Option<&Path>,
        private_dir: Option<&Path>,
    ) -> Result<Self> {
        // v2 generic inputs must never become legacy Boolean policy decisions.
        if bundle.contract_version!="1.0"{return Err(PolicyError::Bundle);}
        match bundle.engine {
            PolicyEngineKind::Opa => Ok(Self {
                engine: RuntimeEngine::Opa(OpaSidecar::start(
                    opa_binary.ok_or(PolicyError::Engine)?,
                    bundle,
                    private_dir.ok_or(PolicyError::Engine)?,
                )?),
                requires_signals: !bundle.required_signals.is_empty(),
                required_signals: bundle.required_signals.clone(),
            }),
            PolicyEngineKind::Cedar => Ok(Self {
                engine: RuntimeEngine::Cedar(Box::new(CedarEngine::start(bundle)?)),
                requires_signals: !bundle.required_signals.is_empty(),
                required_signals: bundle.required_signals.clone(),
            }),
        }
    }

    pub fn engine(&self) -> PolicyEngineKind {
        match &self.engine {
            RuntimeEngine::Opa(_) => PolicyEngineKind::Opa,
            RuntimeEngine::Cedar(_) => PolicyEngineKind::Cedar,
        }
    }

    pub fn evaluate(&self, input: &Value) -> Result<PolicyResult> {
        // The signal-producing/verifying handoff is not wired into the Rust
        // proposal worker yet. A policy author cannot satisfy this signed
        // bundle obligation by setting a JSON flag or omitting a Rego/Cedar
        // condition; keep it explicitly non-authorizing until Rust receives
        // a typed, validated signal set.
        if self.requires_signals {
            return Ok(policy_result(
                "REQUIRE_VERIFICATION",
                "SIGNAL_UNAVAILABLE",
                "mandatory_signal_unavailable",
            ));
        }
        match &self.engine {
            RuntimeEngine::Opa(engine) => engine.evaluate(input),
            RuntimeEngine::Cedar(engine) => engine.evaluate(input),
        }
    }

    /// Evaluates a policy with only Rust-bound signals. The exact signed contract
    /// reference set must be present once each; arbitrary caller JSON cannot satisfy
    /// this API. Cedar currently has no dynamic signal-value input contract, so it
    /// remains fail-closed for signal-bearing bundles until that contract is added.
    pub fn evaluate_with_signals(
        &self,
        input: &Value,
        signals: &[BoundDecisionSignal],
    ) -> Result<PolicyResult> {
        if signals.len() != self.required_signals.len() {
            return Err(PolicyError::Signal);
        }
        let mut values = serde_json::Map::new();
        let mut seen = HashSet::with_capacity(signals.len());
        for required in &self.required_signals {
            let matches = signals
                .iter()
                .filter(|signal| {
                    signal.contract_id == required.id && signal.contract_digest == required.digest
                })
                .collect::<Vec<_>>();
            if matches.len() != 1 {
                return Err(PolicyError::Signal);
            }
            let signal = matches[0];
            if !seen.insert(signal.signal_id.clone())
                || values
                    .insert(signal.contract_id.clone(), signal.value.clone())
                    .is_some()
            {
                return Err(PolicyError::Signal);
            }
        }
        let RuntimeEngine::Opa(engine) = &self.engine else {
            return Err(PolicyError::Signal);
        };
        let mut trusted_input = input.clone();
        if !trusted_input.is_object() {
            return Err(PolicyError::Decision);
        }
        trusted_input["signals"] = json!({
            "mandatory_available": true,
            "values": values,
        });
        engine.evaluate(&trusted_input)
    }

    pub fn evaluate_fail_closed(&self, input: &Value) -> PolicyResult {
        if self.requires_signals {
            return policy_result(
                "REQUIRE_VERIFICATION",
                "SIGNAL_UNAVAILABLE",
                "mandatory_signal_unavailable",
            );
        }
        match &self.engine {
            RuntimeEngine::Opa(engine) => engine.evaluate_fail_closed(input),
            RuntimeEngine::Cedar(engine) => engine.evaluate_fail_closed(input),
        }
    }

    /// Native disagreement can only veto. It cannot become ALLOW or a model
    /// selected policy result, and is distinct from a missing signal.
    pub fn evaluate_provider_disagreement(&self) -> PolicyResult {
        policy_result("REQUIRE_VERIFICATION", "PROVIDER_DISAGREEMENT", "provider_disagreement")
    }
}

fn policy_result(outcome: &str, reason: &str, matched_rule: &str) -> PolicyResult {
    PolicyResult {
        outcome: outcome.to_owned(),
        reason_codes: vec![reason.to_owned()],
        matched_rules: vec![matched_rule.to_owned()],
        required_obligations: Vec::new(),
    }
}

fn valid_contract_id(value: &str) -> bool {
    value.len() <= 128
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
}

fn valid_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn decode_chunked(mut bytes: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let end = bytes
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or(PolicyError::Protocol)?;
        let size_text = std::str::from_utf8(&bytes[..end]).map_err(|_| PolicyError::Protocol)?;
        let size = usize::from_str_radix(
            size_text.split(';').next().ok_or(PolicyError::Protocol)?,
            16,
        )
        .map_err(|_| PolicyError::Protocol)?;
        bytes = &bytes[end + 2..];
        if size == 0 {
            break;
        }
        if bytes.len() < size + 2 || &bytes[size..size + 2] != b"\r\n" {
            return Err(PolicyError::Protocol);
        }
        out.extend_from_slice(&bytes[..size]);
        bytes = &bytes[size + 2..];
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq)]
pub struct PolicyResult {
    outcome: String,
    reason_codes: Vec<String>,
    matched_rules: Vec<String>,
    required_obligations: Vec<Value>,
}

impl PolicyResult {
    pub fn outcome(&self) -> &str {
        &self.outcome
    }
    pub fn reason_codes(&self) -> &[String] {
        &self.reason_codes
    }
    pub fn matched_rules(&self) -> &[String] {
        &self.matched_rules
    }
}

/// The policy engine supplies only bounded outcome fields; authority bindings come from the
/// caller's trusted Rust context and are signed after catalog validation.
#[derive(Debug, Clone)]
pub struct DecisionContext {
    pub tenant_id: String,
    pub action_id: String,
    pub action_digest: String,
    pub principal_id: String,
    pub agent_id: Option<String>,
    pub agent_instance_id: Option<String>,
    pub delegation_state_digest: String,
    pub delegation_generation: u64,
    pub evidence_root: String,
    pub signals: Vec<BoundDecisionSignal>,
    pub risk_tier: String,
    pub issuer: String,
    pub key_id: String,
    pub algorithm: String,
}

#[derive(Debug, Clone)]
pub struct DecisionExpectation<'a> {
    pub tenant_id: &'a str,
    pub action_id: &'a str,
    pub action_digest: &'a str,
    pub policy_bundle_digest: &'a str,
    pub activation_generation: u64,
}

#[derive(Debug, Clone)]
pub struct VerifiedPolicyActivation {
    tenant_id: String,
    bundle_digest: String,
    generation: u64,
    activation_id: String,
}

impl VerifiedPolicyActivation {
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn bundle_digest(&self) -> &str {
        &self.bundle_digest
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn activation_id(&self) -> &str {
        &self.activation_id
    }
}

/// Verifies an activation envelope and binds it to the exact tenant, active bundle,
/// and monotonic generation selected by the execution authority.
pub fn verify_policy_activation(
    raw: &[u8],
    expected_tenant: &str,
    expected_bundle_digest: &str,
    expected_generation: u64,
    trusted_keys: &[TrustedKey],
    p256_enabled: bool,
) -> Result<VerifiedPolicyActivation> {
    veraxiv_crypto::verify_envelope(
        raw,
        "policy-activation",
        expected_tenant,
        trusted_keys,
        p256_enabled,
    )
    .map_err(|_| PolicyError::Bundle)?;
    let envelope: Value = serde_json::from_slice(raw).map_err(|_| PolicyError::Bundle)?;
    let payload = envelope.get("payload").ok_or(PolicyError::Bundle)?;
    let tenant_id = payload["tenant_id"].as_str().ok_or(PolicyError::Bundle)?;
    let bundle_digest = payload["bundle_digest"]
        .as_str()
        .ok_or(PolicyError::Bundle)?;
    let generation = payload["generation"].as_u64().ok_or(PolicyError::Bundle)?;
    let activation_id = payload["activation_id"]
        .as_str()
        .ok_or(PolicyError::Bundle)?;
    if tenant_id != expected_tenant
        || bundle_digest != expected_bundle_digest
        || generation != expected_generation
        || generation == 0
    {
        return Err(PolicyError::Bundle);
    }
    Ok(VerifiedPolicyActivation {
        tenant_id: tenant_id.to_owned(),
        bundle_digest: bundle_digest.to_owned(),
        generation,
        activation_id: activation_id.to_owned(),
    })
}

#[derive(Debug, Clone)]
pub struct VerifiedPolicyDecision {
    payload: Value,
}

impl VerifiedPolicyDecision {
    pub fn outcome(&self) -> &str {
        self.payload["outcome"]
            .as_str()
            .expect("catalog-validated outcome")
    }
    pub fn expires_at(&self) -> &str {
        self.payload["expires_at"]
            .as_str()
            .expect("catalog-validated expiry")
    }

    pub fn payload(&self) -> &Value {
        &self.payload
    }
}

/// Verifies the immutable envelope and confirms it remains current for this exact action and
/// policy activation. Signature validity by itself never implies authorization.
pub fn verify_policy_decision(
    raw: &[u8],
    expected: &DecisionExpectation<'_>,
    trusted_keys: &[TrustedKey],
    now: DateTime<Utc>,
    p256_enabled: bool,
) -> Result<VerifiedPolicyDecision> {
    let verified = verify_policy_decision_record(raw, expected, trusted_keys, p256_enabled)?;
    let issued = DateTime::parse_from_rfc3339(verified.payload["issued_at"].as_str().unwrap())
        .map_err(|_| PolicyError::Decision)?
        .with_timezone(&Utc);
    let expires = DateTime::parse_from_rfc3339(verified.payload["expires_at"].as_str().unwrap())
        .map_err(|_| PolicyError::Decision)?
        .with_timezone(&Utc);
    if issued > now || expires <= now {
        return Err(PolicyError::Decision);
    }
    Ok(verified)
}

/// Verifies the signed historical record and its action/policy bindings without
/// treating the record as a currently usable authorization.
pub(crate) fn verify_policy_decision_record(
    raw: &[u8],
    expected: &DecisionExpectation<'_>,
    trusted_keys: &[TrustedKey],
    p256_enabled: bool,
) -> Result<VerifiedPolicyDecision> {
    veraxiv_crypto::verify_envelope(
        raw,
        "policy-decision",
        expected.tenant_id,
        trusted_keys,
        p256_enabled,
    )
    .map_err(|_| PolicyError::Decision)?;
    let envelope: Value = serde_json::from_slice(raw).map_err(|_| PolicyError::Decision)?;
    let payload = envelope.get("payload").ok_or(PolicyError::Decision)?;
    if payload["action_id"].as_str() != Some(expected.action_id)
        || payload["action_digest"].as_str() != Some(expected.action_digest)
        || payload["policy_bundle_digest"].as_str() != Some(expected.policy_bundle_digest)
        || payload["activation_generation"].as_u64() != Some(expected.activation_generation)
    {
        return Err(PolicyError::Decision);
    }
    let issued = payload["issued_at"]
        .as_str()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .ok_or(PolicyError::Decision)?
        .with_timezone(&Utc);
    let expires = payload["expires_at"]
        .as_str()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .ok_or(PolicyError::Decision)?
        .with_timezone(&Utc);
    if expires <= issued {
        return Err(PolicyError::Decision);
    }
    Ok(VerifiedPolicyDecision {
        payload: payload.clone(),
    })
}

pub fn signed_decision(
    result: &PolicyResult,
    context: &DecisionContext,
    bundle: &VerifiedBundle,
    signer: &dyn ScopedSigner,
    now: DateTime<Utc>,
) -> Result<Vec<u8>> {
    signed_decision_until(result,context,bundle,signer,now,None)
}

/// Additional native evidence can only shorten the signed decision lifetime.
/// It cannot refresh or rewrite any model signal's immutable timestamps.
pub fn signed_decision_until(
    result: &PolicyResult,
    context: &DecisionContext,
    bundle: &VerifiedBundle,
    signer: &dyn ScopedSigner,
    now: DateTime<Utc>,
    deadline:Option<DateTime<Utc>>,
) -> Result<Vec<u8>> {
    signed_decision_until_with_p256(result,context,bundle,signer,now,deadline,false)
}

/// Independently checks a scoped backend's exact output. P256 requires explicit
/// caller configuration; legacy wrappers retain their Ed25519-only behavior.
pub fn signed_decision_until_with_p256(
    result:&PolicyResult, context:&DecisionContext, bundle:&VerifiedBundle,
    signer:&dyn ScopedSigner, now:DateTime<Utc>, deadline:Option<DateTime<Utc>>, p256_enabled:bool,
)->Result<Vec<u8>> {
    if bundle.contract_version!="1.0"{return Err(PolicyError::Decision);}
    veraxiv_crypto::signing::validate_scoped_key(signer.trusted_key(),p256_enabled).map_err(|_|PolicyError::Decision)?;
    let signed_signal_unavailable = result.outcome == "REQUIRE_VERIFICATION"
        && result
            .reason_codes
            .iter()
            .any(|reason| reason == "SIGNAL_UNAVAILABLE")
        && context.signals.is_empty();
    if !OUTCOMES.contains(&result.outcome.as_str())
        || !["R0", "R1", "R2", "R3", "R4"].contains(&context.risk_tier.as_str())
        || context.agent_id.is_some() != context.agent_instance_id.is_some()
        || context.tenant_id != bundle.tenant_id
        || (!signed_signal_unavailable && context.signals.len() != bundle.required_signals.len())
        || context
            .signals
            .iter()
            .any(|signal| signal.action_digest != context.action_digest)
        || (!signed_signal_unavailable
            && bundle.required_signals.iter().any(|required| {
                context
                    .signals
                    .iter()
                    .filter(|signal| {
                        signal.contract_id == required.id
                            && signal.contract_digest == required.digest
                    })
                    .count()
                    != 1
            }))
        || context.signals.iter().enumerate().any(|(index, signal)| {
            context.signals[..index]
                .iter()
                .any(|prior| prior.signal_id == signal.signal_id || prior.digest == signal.digest)
        })
    {
        return Err(PolicyError::Decision);
    }
    let mut nonce_bytes = [0u8; 32];
    getrandom::getrandom(&mut nonce_bytes).map_err(|_| PolicyError::Io)?;
    let issued_at = now.to_rfc3339_opts(SecondsFormat::Millis, true);
    let expiry=now.checked_add_signed(chrono::Duration::milliseconds(bundle.decision_ttl_ms)).ok_or(PolicyError::Decision)?;
    let expiry=deadline.map_or(expiry,|deadline|deadline.min(expiry));
    if expiry<=now{return Err(PolicyError::Decision);}
    let expires_at=expiry.to_rfc3339_opts(SecondsFormat::Millis, true);
    let mut payload = json!({
        "schema_version":"1.0", "tenant_id":context.tenant_id, "kind":"policy-decision",
        "issuer":context.issuer, "algorithm":context.algorithm, "key_id":context.key_id,
        "issued_at":issued_at, "decision_id":format!("dec-{}", random_token()?),
        "action_id":context.action_id, "action_digest":context.action_digest,
        "principal_id":context.principal_id, "policy_bundle_digest":bundle.bundle_digest,
        "activation_generation":bundle.activation_generation, "delegation_state_digest":context.delegation_state_digest,
        "delegation_generation":context.delegation_generation, "evidence_root":context.evidence_root,
        "signal_refs":context.signals.iter().map(|signal| signal.receipt_ref(&context.tenant_id, &context.action_id, &issued_at)).collect::<Result<Vec<_>>>()?,
        "outcome":result.outcome, "reason_codes":result.reason_codes,
        "matched_rules":result.matched_rules, "required_obligations":result.required_obligations,
        "risk_tier":context.risk_tier, "expires_at":expires_at,
        "nonce":URL_SAFE_NO_PAD.encode(nonce_bytes)
    });
    if let Some(agent) = &context.agent_id {
        payload["agent_id"] = json!(agent);
    }
    if let Some(instance) = &context.agent_instance_id {
        payload["agent_instance_id"] = json!(instance);
    }
    let bytes = canonicalize_value(&payload).map_err(|_| PolicyError::Decision)?;
    veraxiv_crypto::signing::sign_exact(signer,&bytes,now,p256_enabled).map_err(|_|PolicyError::Decision)
}

fn random_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|_| PolicyError::Io)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use veraxiv_crypto::{Algorithm, LocalSecret, LocalSigner};
    use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};
    struct CustodyFixture {bundle:VerifiedBundle, signer:LocalSigner, context:DecisionContext, now:DateTime<Utc>, directory:PathBuf}
    impl Drop for CustodyFixture {fn drop(&mut self){let _=fs::remove_dir_all(&self.directory);}}
    fn custody_fixture()->CustodyFixture {
        let (bundle,directory)=setup_cedar();
        let now=DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let secret=SigningKey::from_bytes(&[91u8;32]);
        let key=TrustedKey{tenant_id:"tenant-a".into(),issuer:"decision-custody".into(),kind:"policy-decision".into(),key_id:"decision-custody-key".into(),algorithm:Algorithm::Ed25519,public_key:secret.verifying_key().to_bytes().to_vec(),not_before:now-chrono::Duration::days(1),not_after:now+chrono::Duration::days(1),retired_at:None,invalid_from:None,entire_history_invalid:false};
        let context=DecisionContext{tenant_id:key.tenant_id.clone(),action_id:"custody-action".into(),action_digest:format!("sha256:{}","a".repeat(64)),principal_id:"custody-principal".into(),agent_id:None,agent_instance_id:None,delegation_state_digest:format!("sha256:{}","b".repeat(64)),delegation_generation:1,evidence_root:format!("sha256:{}","c".repeat(64)),signals:vec![],risk_tier:"R1".into(),issuer:key.issuer.clone(),key_id:key.key_id.clone(),algorithm:"Ed25519".into()};
        CustodyFixture{bundle,signer:LocalSigner::new(LocalSecret::Ed25519(secret),key,false).unwrap(),context,now,directory}
    }
    fn custody_result()->PolicyResult {PolicyResult{outcome:"ALLOW".into(),reason_codes:vec![],matched_rules:vec![],required_obligations:vec![]}}
    struct P256CustodyBackend {secret:p256::ecdsa::SigningKey,calls:Arc<AtomicUsize>}
    impl veraxiv_crypto::signing::P256SigningBackend for P256CustodyBackend {
        fn sign_digest(&self,digest:[u8;32])->veraxiv_crypto::Result<Vec<u8>>{
            use p256::ecdsa::signature::hazmat::PrehashSigner;
            self.calls.fetch_add(1,Ordering::SeqCst);
            let signature:p256::ecdsa::Signature=self.secret.sign_prehash(&digest).map_err(|_|veraxiv_crypto::Error::Signature)?;
            Ok(signature.to_der().as_bytes().to_vec())
        }
    }
    fn p256_custody(f:&mut CustodyFixture,wrong:bool)->(veraxiv_crypto::signing::CheckedP256Signer<P256CustodyBackend>,Arc<AtomicUsize>){
        let secret=p256::ecdsa::SigningKey::from_bytes((&[89u8;32]).into()).unwrap();let calls=Arc::new(AtomicUsize::new(0));let mut key=f.signer.trusted_key().clone();key.algorithm=Algorithm::P256;key.public_key=secret.verifying_key().to_encoded_point(false).as_bytes().to_vec();
        f.context.algorithm="P256".into();let signing=if wrong{p256::ecdsa::SigningKey::from_bytes((&[90u8;32]).into()).unwrap()}else{secret};
        (veraxiv_crypto::signing::CheckedP256Signer::new(P256CustodyBackend{secret:signing,calls:calls.clone()},key,true).unwrap(),calls)
    }
    #[test]
    fn policy_custody_p256_requires_explicit_gate_and_independently_verifies_actual_signature(){let mut f=custody_fixture();let(signer,calls)=p256_custody(&mut f,false);assert!(signed_decision(&custody_result(),&f.context,&f.bundle,&signer,f.now).is_err());assert_eq!(calls.load(Ordering::SeqCst),0);let raw=signed_decision_until_with_p256(&custody_result(),&f.context,&f.bundle,&signer,f.now,None,true).unwrap();let facts=verify_envelope(&raw,"policy-decision",&f.context.tenant_id,std::slice::from_ref(signer.trusted_key()),true).unwrap();assert_eq!(facts.algorithm,Algorithm::P256);assert_eq!(calls.load(Ordering::SeqCst),1);}
    #[test]
    fn policy_custody_p256_wrong_backend_key_cannot_fall_back_to_software(){let mut f=custody_fixture();let(signer,calls)=p256_custody(&mut f,true);assert!(signed_decision_until_with_p256(&custody_result(),&f.context,&f.bundle,&signer,f.now,None,true).is_err());assert_eq!(calls.load(Ordering::SeqCst),1);}
    struct CustodyBackend<'a>{signer:&'a LocalSigner,calls:Arc<AtomicUsize>,mode:&'static str}
    impl ScopedSigner for CustodyBackend<'_>{
        fn trusted_key(&self)->&TrustedKey {self.signer.trusted_key()}
        fn sign(&self,raw:&[u8],now:DateTime<Utc>)->veraxiv_crypto::Result<Vec<u8>>{
            self.calls.fetch_add(1,Ordering::SeqCst);
            if self.mode=="fail" {return Err(veraxiv_crypto::Error::Signature);}
            let mut payload=veraxiv_crypto::parse(raw)?;
            if self.mode=="alter" {payload["action_id"]=json!("substituted-action");}
            let envelope=self.signer.sign(&canonicalize_value(&payload)?,now)?;
            if self.mode=="damage" {let mut parsed=veraxiv_crypto::parse(&envelope)?;parsed["signature"]=json!("AA");return canonicalize_value(&parsed);}
            Ok(envelope)
        }
    }
    #[test]
    fn policy_custody_accepts_checked_scoped_backend_and_exact_action(){let f=custody_fixture();let calls=Arc::new(AtomicUsize::new(0));let backend=CustodyBackend{signer:&f.signer,calls:calls.clone(),mode:"exact"};let raw=signed_decision(&custody_result(),&f.context,&f.bundle,&backend,f.now).unwrap();let value=veraxiv_crypto::parse(&raw).unwrap();assert_eq!(value["payload"]["action_id"],f.context.action_id);assert_eq!(calls.load(Ordering::SeqCst),1);}
    #[test]
    fn policy_custody_rejects_valid_signature_on_substituted_action(){let f=custody_fixture();let backend=CustodyBackend{signer:&f.signer,calls:Arc::new(AtomicUsize::new(0)),mode:"alter"};assert!(signed_decision(&custody_result(),&f.context,&f.bundle,&backend,f.now).is_err());assert_eq!(backend.calls.load(Ordering::SeqCst),1);}
    #[test]
    fn policy_custody_rejects_backend_failure_and_damaged_signature_without_fallback(){let f=custody_fixture();for mode in ["fail","damage"]{let backend=CustodyBackend{signer:&f.signer,calls:Arc::new(AtomicUsize::new(0)),mode};assert!(signed_decision(&custody_result(),&f.context,&f.bundle,&backend,f.now).is_err());assert_eq!(backend.calls.load(Ordering::SeqCst),1);}}
    #[test]
    fn policy_custody_wrong_issuer_key_and_algorithm_refuse_before_backend(){let f=custody_fixture();for field in ["issuer","key","algorithm"]{let backend=CustodyBackend{signer:&f.signer,calls:Arc::new(AtomicUsize::new(0)),mode:"exact"};let mut context=f.context.clone();match field{"issuer"=>context.issuer="wrong-issuer".into(),"key"=>context.key_id="wrong-key".into(),_=>context.algorithm="P256".into()};assert!(signed_decision(&custody_result(),&context,&f.bundle,&backend,f.now).is_err());assert_eq!(backend.calls.load(Ordering::SeqCst),0);}}
    #[test]
    fn policy_custody_deadline_can_only_narrow_and_expired_refuses(){let f=custody_fixture();let backend=CustodyBackend{signer:&f.signer,calls:Arc::new(AtomicUsize::new(0)),mode:"exact"};assert!(signed_decision_until(&custody_result(),&f.context,&f.bundle,&backend,f.now,Some(f.now)).is_err());assert_eq!(backend.calls.load(Ordering::SeqCst),0);let deadline=f.now+chrono::Duration::milliseconds(100);let raw=signed_decision_until(&custody_result(),&f.context,&f.bundle,&backend,f.now,Some(deadline)).unwrap();let value=veraxiv_crypto::parse(&raw).unwrap();assert_eq!(value["payload"]["expires_at"],deadline.to_rfc3339_opts(SecondsFormat::Millis,true));}

    pub(super) fn setup_with_policy(
        engine: &str,
        engine_version: &str,
        language_version: &str,
        rule_name: &str,
        policy: &[u8],
    ) -> (VerifiedBundle, LocalSigner, TrustedKey, PathBuf, Vec<u8>) {
        let now = Utc::now().timestamp_millis();
        let now = DateTime::from_timestamp_millis(now).unwrap();
        let key = SigningKey::from_bytes(&[17u8; 32]);
        let trusted = TrustedKey {
            tenant_id: "tenant-a".into(),
            issuer: "issuer-a".into(),
            kind: "policy-bundle".into(),
            key_id: "bundle-key".into(),
            algorithm: Algorithm::Ed25519,
            public_key: key.verifying_key().to_bytes().to_vec(),
            not_before: now - chrono::Duration::days(1),
            not_after: now + chrono::Duration::days(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        let signer = LocalSigner::new(LocalSecret::Ed25519(key), trusted.clone(), false).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "vrx-policy-test-{}-{}",
            std::process::id(),
            random_token().unwrap()
        ));
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join(rule_name), policy).unwrap();
        let payload = json!({
            "schema_version":"1.0", "tenant_id":"tenant-a", "kind":"policy-bundle",
            "issuer":"issuer-a", "algorithm":"Ed25519", "key_id":"bundle-key",
            "issued_at":now.to_rfc3339_opts(SecondsFormat::Millis, true), "bundle_id":"bundle-a",
            "bundle_version":1, "engine":engine, "engine_version":engine_version, "language_version":language_version,
            "schema_versions":["1.0"], "rules":[{"path":rule_name, "content_digest":raw_digest(policy)}],
            "required_facts":[], "required_signals":[], "required_approvals":[],
            "budgets":{"allowed_clock_skew_ms":1000,"approval_ttl_ms":60000,"convergence_deadline_ms":10000,
                "decision_ttl_ms":5000,"evidence_ttl_ms":60000,"max_attempts":3,"provider_deadline_ms":1000,"signal_ttl_ms":60000}
        });
        let envelope = signer
            .sign(&serde_json::to_vec(&payload).unwrap(), now)
            .unwrap();
        let bundle = VerifiedBundle::load(
            &envelope,
            &directory,
            "tenant-a",
            std::slice::from_ref(&trusted),
            1,
        )
        .unwrap();
        (bundle, signer, trusted, directory, envelope)
    }

    fn setup() -> (VerifiedBundle, LocalSigner, TrustedKey, PathBuf, Vec<u8>) {
        let policy = fs::read("policy/veraxiv.rego").unwrap();
        setup_with_policy("OPA", "1.12.2", "v1", "veraxiv.rego", &policy)
    }

    pub(super) fn setup_cedar() -> (VerifiedBundle, PathBuf) {
        let policy = fs::read("policy/veraxiv.cedar").unwrap();
        let (bundle, _signer, _trusted, directory, _envelope) = setup_with_policy(
            "Cedar",
            CEDAR_VERSION,
            CEDAR_LANGUAGE_VERSION,
            "veraxiv.cedar",
            &policy,
        );
        (bundle, directory)
    }

    fn input() -> Value {
        json!({"valid":true,"scope":{"allowed":true},"signals":{"mandatory_available":true},
            "evidence":{"ready":true},"approval":{"required":false,"satisfied":false,"denied":false},"pending":false})
    }

    fn signal_value() -> Value {
        json!({
            "schema_version":"1.1",
            "signal_id":"sig_fixture_01",
            "tenant_id":"tenant-a",
            "contract":{"id":"risk.score","digest":format!("sha256:{}", "a".repeat(64))},
            "contract_version":1,
            "provider_id":"provider-a",
            "provider_model":"model-a",
            "provider_version":"version-a",
            "input_digest":format!("sha256:{}", "b".repeat(64)),
            "value":{"type":"binary","value":true},
            "verification_state":"unverified",
            "attempts":[{"attempt":1,"started_at":"2026-10-08T00:00:00.000Z",
                "completed_at":"2026-10-08T00:00:01.000Z","outcome":"received"}],
            "created_at":"2026-10-08T00:00:00.000Z",
            "expires_at":"2026-10-08T00:01:00.000Z"
        })
    }

    fn signal_expectation<'a>(
        required: &'a RequiredSignalRef,
        input_digest: &'a str,
        lifecycle_evidence: &'a Value,
        output_schema: &'a Value,
    ) -> SignalExpectation<'a> {
        SignalExpectation {
            tenant_id: "tenant-a",
            action_digest: format!("sha256:{}", "d".repeat(64)),
            required,
            contract_version: 1,
            provider_id: "provider-a",
            provider_model: "model-a",
            provider_version: "version-a",
            lifecycle_evidence_digest: format!("sha256:{}", "e".repeat(64)),
            lifecycle_evidence,
            input_digest,
            output_schema,
            now: DateTime::parse_from_rfc3339("2026-10-08T00:00:30.000Z")
                .unwrap()
                .with_timezone(&Utc),
            maximum_ttl_ms: 60_000,
        }
    }

    fn add_required_signal(
        mut payload: Value,
        signer: &LocalSigner,
        trusted: &TrustedKey,
        directory: &Path,
    ) -> VerifiedBundle {
        payload["required_signals"] = json!([{
            "id":"risk.score",
            "digest":format!("sha256:{}", "a".repeat(64))
        }]);
        let now = DateTime::parse_from_rfc3339(payload["issued_at"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc);
        let signed = signer
            .sign(&serde_json::to_vec(&payload).unwrap(), now)
            .unwrap();
        VerifiedBundle::load(
            &signed,
            directory,
            "tenant-a",
            std::slice::from_ref(trusted),
            1,
        )
        .unwrap()
    }

    #[test]
    fn decision_signal_binding_checks_schema_tenant_contract_provider_input_and_freshness() {
        let required = RequiredSignalRef {
            id: "risk.score".into(),
            digest: format!("sha256:{}", "a".repeat(64)),
        };
        let input_digest = format!("sha256:{}", "b".repeat(64));
        let lifecycle_evidence = json!({
            "envelope":{"payload":{},"signature":"fixture"},
            "report":{},"report_digest":format!("sha256:{}", "e".repeat(64))
        });
        let output_schema = json!({
            "type":"object","additionalProperties":false,
            "properties":{"value":{"type":"object","additionalProperties":false,"required":["type","value"],"properties":{"type":{"const":"binary"},"value":{"type":"boolean"}}},"confidence":{"type":"number","minimum":0,"maximum":1}},
            "required":["value"]
        });
        let raw = serde_json::to_vec(&signal_value()).unwrap();
        let bound = bind_decision_signal(
            &raw,
            signal_expectation(
                &required,
                &input_digest,
                &lifecycle_evidence,
                &output_schema,
            ),
        )
        .unwrap();
        assert_eq!(bound.signal_id(), "sig_fixture_01");
        assert_eq!(bound.contract_id(), "risk.score");
        assert_eq!(bound.contract_digest(), required.digest);
        assert_eq!(bound.value(), &json!({"type":"binary","value":true}));
        assert!(bound.digest().starts_with("sha256:"));

        for (field, value) in [
            ("tenant_id", json!("tenant-b")),
            ("provider_id", json!("provider-b")),
            ("provider_model", json!("model-b")),
            ("provider_version", json!("version-b")),
            ("input_digest", json!(format!("sha256:{}", "c".repeat(64)))),
            ("contract_version", json!(2)),
        ] {
            let mut changed = signal_value();
            changed[field] = value;
            assert!(
                matches!(
                    bind_decision_signal(
                        &serde_json::to_vec(&changed).unwrap(),
                        signal_expectation(
                            &required,
                            &input_digest,
                            &lifecycle_evidence,
                            &output_schema
                        )
                    ),
                    Err(PolicyError::Signal)
                ),
                "field {field} must remain bound"
            );
        }

        let mut expired = signal_value();
        expired["expires_at"] = json!("2026-10-08T00:00:29.999Z");
        assert!(matches!(
            bind_decision_signal(
                &serde_json::to_vec(&expired).unwrap(),
                signal_expectation(
                    &required,
                    &input_digest,
                    &lifecycle_evidence,
                    &output_schema
                )
            ),
            Err(PolicyError::Signal)
        ));

        let mut over_ttl = signal_value();
        over_ttl["expires_at"] = json!("2026-10-08T00:02:00.000Z");
        assert!(matches!(
            bind_decision_signal(
                &serde_json::to_vec(&over_ttl).unwrap(),
                signal_expectation(
                    &required,
                    &input_digest,
                    &lifecycle_evidence,
                    &output_schema
                )
            ),
            Err(PolicyError::Signal)
        ));

        let mut future_completion = signal_value();
        future_completion["attempts"][0]["completed_at"] = json!("2026-10-08T00:00:31.000Z");
        assert!(matches!(
            bind_decision_signal(
                &serde_json::to_vec(&future_completion).unwrap(),
                signal_expectation(
                    &required,
                    &input_digest,
                    &lifecycle_evidence,
                    &output_schema
                )
            ),
            Err(PolicyError::Signal)
        ));

        let duplicate_member =
            br#"{"schema_version":"1.1","tenant_id":"tenant-a","tenant_id":"tenant-b"}"#;
        assert!(matches!(
            bind_decision_signal(
                duplicate_member,
                signal_expectation(
                    &required,
                    &input_digest,
                    &lifecycle_evidence,
                    &output_schema
                )
            ),
            Err(PolicyError::Signal)
        ));
    }

    #[test]
    fn signal_input_projection_is_contract_limited_and_removes_authority_and_secret_fields() {
        let schema = json!({
            "type":"object","additionalProperties":false,
            "properties":{
                "action":{"type":"object","additionalProperties":false,
                    "properties":{"kind":{"type":"string"}},"required":["kind"]},
                "facts":{"type":"object","additionalProperties":false,
                    "properties":{"risk_flag":{"type":"boolean"}},"required":["risk_flag"]}
            },"required":["action","facts"]
        });
        let action = json!({"kind":"deploy","tenant_id":"tenant-a","api_token":"never-send"});
        let facts = json!({"risk_flag":true,"principal_id":"principal-a","other":"not-declared"});
        let (projected, digest) = project_decision_input(&schema, &action, &facts, 4096).unwrap();
        assert_eq!(
            projected,
            json!({"action":{"kind":"deploy"},"facts":{"risk_flag":true}})
        );
        assert!(digest.starts_with("sha256:"));
        assert!(project_decision_input(&schema, &action, &json!({}), 4096).is_err());
        assert!(project_decision_input(&schema, &action, &facts, 1).is_err());
    }

    #[test]
    fn local_signal_transport_is_bounded_and_sends_only_projected_contract_input() {
        use std::os::unix::{net::UnixListener,fs::PermissionsExt};

        // Match the current IPC boundary: canonical owner-private directory
        // and 0600 socket, rather than a world-writable /tmp socket fixture.
        let directory=Path::new("/tmp").join(format!("vrx-sig-{}",random_token().unwrap()));
        fs::create_dir(&directory).unwrap();fs::set_permissions(&directory,fs::Permissions::from_mode(0o700)).unwrap();
        let directory=directory.canonicalize().unwrap();
        struct SignalFixture(PathBuf);
        impl Drop for SignalFixture{fn drop(&mut self){let _=fs::remove_file(self.0.join("peer.sock"));let _=fs::remove_dir(&self.0);}}
        let _cleanup=SignalFixture(directory.clone());let socket_path=directory.join("peer.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        fs::set_permissions(&socket_path,fs::Permissions::from_mode(0o600)).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut header = [0; 4];
            stream.read_exact(&mut header).unwrap();
            let mut request = vec![0; u32::from_be_bytes(header) as usize];
            stream.read_exact(&mut request).unwrap();
            let value: Value = serde_json::from_slice(&request).unwrap();
            assert_eq!(value["input"], json!({"action":{"kind":"deploy"}}));
            assert!(value.get("api_token").is_none());
            let response = serde_json::to_vec(&signal_value()).unwrap();
            stream
                .write_all(&(response.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&response).unwrap();
        });
        veraxiv_crypto::local_ipc::verify(socket_path.to_str().unwrap(),unsafe{libc::geteuid()},None).unwrap();
        veraxiv_crypto::parse(&serde_json::to_vec(&signal_value()).unwrap()).unwrap();
        let request = json!({"schema_version":"1.1","input":{"action":{"kind":"deploy"}}});
        let response =
            evaluate_decision_signal_over_unix(&socket_path, &request, Duration::from_secs(1))
                .unwrap();
        assert_eq!(
            veraxiv_crypto::parse(&response).unwrap()["signal_id"],
            "sig_fixture_01"
        );
        server.join().unwrap();
        fs::remove_file(socket_path).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn policy_runtime_requires_exact_rust_bound_signals_and_injects_values_into_opa() {
        let policy = br#"package veraxiv
import rego.v1
decision := {"outcome":"ALLOW","reason_codes":[],"matched_rules":["bound_signal"],"required_obligations":[]} if {
  input.signals.values["risk.score"].value == true
}
default decision := {"outcome":"REQUIRE_VERIFICATION","reason_codes":["SIGNAL_REQUIRED"],"matched_rules":["missing_signal"],"required_obligations":[]}
"#;
        let (_base, signer, trusted, directory, envelope) =
            setup_with_policy("OPA", "1.12.2", "v1", "signal.rego", policy);
        let bundle = add_required_signal(
            serde_json::from_slice::<Value>(&envelope).unwrap()["payload"].clone(),
            &signer,
            &trusted,
            &directory,
        );
        let runtime = PolicyRuntime::start(
            &bundle,
            Some(Path::new("../../.tools/opa/opa")),
            Some(&directory.join("runtime-signals")),
        )
        .unwrap();
        let required = &bundle.required_signals()[0];
        let bound = BoundDecisionSignal {
            signal_id: "sig_fixture_01".into(),
            contract_id: required.id.clone(),
            contract_digest: required.digest.clone(),
            digest: format!("sha256:{}", "c".repeat(64)),
            action_digest: format!("sha256:{}", "d".repeat(64)),
            input_digest: format!("sha256:{}", "b".repeat(64)),
            lifecycle_evidence_digest: format!("sha256:{}", "e".repeat(64)),
            lifecycle_evidence: json!({
                "envelope":{"payload":{},"signature":"fixture"},
                "report":{},"report_digest":format!("sha256:{}", "e".repeat(64))
            }),
            evidence: signal_value(),
            value: json!({"type":"binary","value":true}),
        };
        assert_eq!(
            runtime.evaluate_with_signals(&input(), &[]),
            Err(PolicyError::Signal)
        );
        let result = runtime
            .evaluate_with_signals(&input(), std::slice::from_ref(&bound))
            .unwrap();
        assert_eq!(result.outcome(), "ALLOW");
        let mut wrong = bound.clone();
        wrong.contract_digest = format!("sha256:{}", "d".repeat(64));
        assert_eq!(
            runtime.evaluate_with_signals(&input(), &[wrong]),
            Err(PolicyError::Signal)
        );
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let context = DecisionContext {
            tenant_id: "tenant-a".into(),
            action_id: "action-1".into(),
            action_digest: format!("sha256:{}", "d".repeat(64)),
            principal_id: "principal-1".into(),
            agent_id: None,
            agent_instance_id: None,
            delegation_state_digest: format!("sha256:{}", "b".repeat(64)),
            delegation_generation: 1,
            evidence_root: format!("sha256:{}", "e".repeat(64)),
            signals: vec![bound],
            risk_tier: "R1".into(),
            issuer: "issuer-a".into(),
            key_id: "decision-key".into(),
            algorithm: "Ed25519".into(),
        };
        let decision_key = SigningKey::from_bytes(&[18u8; 32]);
        let decision_trust = TrustedKey {
            tenant_id: "tenant-a".into(),
            issuer: "issuer-a".into(),
            kind: "policy-decision".into(),
            key_id: "decision-key".into(),
            algorithm: Algorithm::Ed25519,
            public_key: decision_key.verifying_key().to_bytes().to_vec(),
            not_before: now - chrono::Duration::days(1),
            not_after: now + chrono::Duration::days(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        let decision_signer =
            LocalSigner::new(LocalSecret::Ed25519(decision_key), decision_trust, false).unwrap();
        let decision = signed_decision(&result, &context, &bundle, &decision_signer, now).unwrap();
        let envelope: Value = serde_json::from_slice(&decision).unwrap();
        assert_eq!(
            envelope["payload"]["signal_refs"][0]["id"],
            "sig_fixture_01"
        );
        assert_eq!(
            envelope["payload"]["signal_refs"][0]["digest"],
            context.signals[0]
                .receipt_ref(
                    "tenant-a",
                    "action-1",
                    envelope["payload"]["issued_at"].as_str().unwrap(),
                )
                .unwrap()
                .digest
        );
        let missing_signals = DecisionContext {
            signals: vec![],
            ..context
        };
        assert!(
            signed_decision(&result, &missing_signals, &bundle, &decision_signer, now).is_err()
        );
        let unavailable = policy_result(
            "REQUIRE_VERIFICATION",
            "SIGNAL_UNAVAILABLE",
            "mandatory_signal_unavailable",
        );
        let fail_closed = signed_decision(
            &unavailable,
            &missing_signals,
            &bundle,
            &decision_signer,
            now,
        )
        .unwrap();
        let fail_closed: Value = serde_json::from_slice(&fail_closed).unwrap();
        assert_eq!(fail_closed["payload"]["signal_refs"], json!([]));
        assert_eq!(fail_closed["payload"]["outcome"], "REQUIRE_VERIFICATION");
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn required_signal_metadata_overrides_signed_opa_policy_that_ignores_signal_state() {
        let policy = br#"package veraxiv
import rego.v1
decision := {"outcome":"ALLOW","reason_codes":[],"matched_rules":["unconditional_allow"],"required_obligations":[]} if {
  input.valid == true
}
"#;
        let (_initial, signer, trusted, directory, envelope) =
            setup_with_policy("OPA", "1.12.2", "v1", "veraxiv.rego", policy);
        let envelope: Value = serde_json::from_slice(&envelope).unwrap();
        let bundle =
            add_required_signal(envelope["payload"].clone(), &signer, &trusted, &directory);
        let runtime = PolicyRuntime::start(
            &bundle,
            Some(Path::new("../../.tools/opa/opa")),
            Some(&directory.join("runtime")),
        )
        .unwrap();
        let result = runtime.evaluate(&input()).unwrap();
        assert_eq!(result.outcome, "REQUIRE_VERIFICATION");
        assert_eq!(result.reason_codes, ["SIGNAL_UNAVAILABLE"]);
        assert_eq!(result.matched_rules, ["mandatory_signal_unavailable"]);
        drop(runtime);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn required_signal_metadata_overrides_signed_cedar_policy_that_ignores_signal_state() {
        let policy = br#"@veraxiv_outcome("ALLOW")
@veraxiv_reason("")
@veraxiv_rule("unconditional_allow")
permit(principal == Veraxiv::Principal::"policy-runtime",
       action == Veraxiv::Action::"authorize",
       resource == Veraxiv::Resource::"action")
when { context.valid == true };
"#;
        let (_initial, signer, trusted, directory, envelope) = setup_with_policy(
            "Cedar",
            CEDAR_VERSION,
            CEDAR_LANGUAGE_VERSION,
            "veraxiv.cedar",
            policy,
        );
        let envelope: Value = serde_json::from_slice(&envelope).unwrap();
        let bundle =
            add_required_signal(envelope["payload"].clone(), &signer, &trusted, &directory);
        let runtime = PolicyRuntime::start(&bundle, None, None).unwrap();
        let result = runtime.evaluate(&input()).unwrap();
        assert_eq!(result.outcome, "REQUIRE_VERIFICATION");
        assert_eq!(result.reason_codes, ["SIGNAL_UNAVAILABLE"]);
        assert_eq!(result.matched_rules, ["mandatory_signal_unavailable"]);
        drop(runtime);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn actual_pinned_opa_returns_each_of_the_six_structured_outcomes() {
        let (bundle, _signer, _key, directory, _envelope) = setup();
        let opa = Path::new("../../.tools/opa/opa");
        let sidecar = OpaSidecar::start(opa, &bundle, &directory.join("runtime")).unwrap();
        let cases = [
            (input(), "ALLOW"),
            (
                {
                    let mut v = input();
                    v["pending"] = json!(true);
                    v
                },
                "DEFER",
            ),
            (
                {
                    let mut v = input();
                    v["approval"]["required"] = json!(true);
                    v
                },
                "REQUIRE_APPROVAL",
            ),
            (
                {
                    let mut v = input();
                    v["evidence"]["ready"] = json!(false);
                    v
                },
                "REQUIRE_VERIFICATION",
            ),
            (
                {
                    let mut v = input();
                    v["scope"]["allowed"] = json!(false);
                    v["model_score"] = json!(0.9999);
                    v
                },
                "DENY",
            ),
            (
                {
                    let mut v = input();
                    v["signals"]["mandatory_available"] = json!(false);
                    v
                },
                "ERROR_FAIL_CLOSED",
            ),
        ];
        for (policy_input, expected) in cases {
            assert_eq!(sidecar.evaluate(&policy_input).unwrap().outcome, expected);
        }
        let missing = sidecar.evaluate(&json!({})).unwrap();
        assert_eq!(missing.outcome, "ERROR_FAIL_CLOSED");
        drop(sidecar);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn pinned_cedar_bundle_matches_opa_six_outcome_contract() {
        let (bundle, directory) = setup_cedar();
        assert_eq!(bundle.engine(), PolicyEngineKind::Cedar);
        assert_eq!(bundle.engine_version(), CEDAR_VERSION);
        assert!(
            OpaSidecar::start(
                Path::new("../../.tools/opa/opa"),
                &bundle,
                &directory.join("opa")
            )
            .is_err()
        );
        let cedar = PolicyRuntime::start(&bundle, None, None).unwrap();
        assert_eq!(cedar.engine(), PolicyEngineKind::Cedar);
        let (opa_bundle, _signer, _key, opa_directory, _envelope) = setup();
        assert!(PolicyRuntime::start(&opa_bundle, None, None).is_err());
        let opa = OpaSidecar::start(
            Path::new("../../.tools/opa/opa"),
            &opa_bundle,
            &opa_directory.join("runtime"),
        )
        .unwrap();
        let cases = [
            (input(), "ALLOW", None, "all_mandatory_checks_passed"),
            (
                json!({"valid":false}),
                "ERROR_FAIL_CLOSED",
                Some("POLICY_INVALID"),
                "invalid_input",
            ),
            (
                {
                    let mut v = input();
                    v["pending"] = json!(true);
                    v
                },
                "DEFER",
                Some("SIGNAL_REQUIRED"),
                "pending_fact",
            ),
            (
                {
                    let mut v = input();
                    v["approval"]["required"] = json!(true);
                    v
                },
                "REQUIRE_APPROVAL",
                Some("APPROVAL_REQUIRED"),
                "approval_required",
            ),
            (
                {
                    let mut v = input();
                    v["approval"]["denied"] = json!(true);
                    v
                },
                "DENY",
                Some("APPROVAL_DENIED"),
                "approval_denied",
            ),
            (
                {
                    let mut v = input();
                    v["approval"]["required"] = json!(true);
                    v["approval"]["satisfied"] = json!(true);
                    v
                },
                "ALLOW",
                None,
                "all_mandatory_checks_passed",
            ),
            (
                {
                    let mut v = input();
                    v["evidence"]["ready"] = json!(false);
                    v
                },
                "REQUIRE_VERIFICATION",
                Some("EVIDENCE_MISSING"),
                "evidence_required",
            ),
            (
                {
                    let mut v = input();
                    v["scope"]["allowed"] = json!(false);
                    v["model_score"] = json!(0.9999);
                    v
                },
                "DENY",
                Some("DELEGATION_SCOPE_VIOLATION"),
                "scope_denied",
            ),
            (
                {
                    let mut v = input();
                    v["signals"]["mandatory_available"] = json!(false);
                    v
                },
                "ERROR_FAIL_CLOSED",
                Some("SIGNAL_UNAVAILABLE"),
                "mandatory_signal_unavailable",
            ),
        ];
        for (policy_input, outcome, reason, matched) in cases {
            let reference = opa.evaluate(&policy_input).unwrap();
            let result = cedar.evaluate(&policy_input).unwrap();
            assert_eq!(result.outcome(), outcome);
            assert_eq!(result.reason_codes().first().map(String::as_str), reason);
            assert_eq!(result.matched_rules(), &[matched.to_owned()]);
            assert_eq!(result.outcome, reference.outcome);
            assert_eq!(result.reason_codes, reference.reason_codes);
            assert_eq!(result.matched_rules, reference.matched_rules);
            assert_eq!(result.required_obligations, reference.required_obligations);
        }
        let opa_missing = opa.evaluate(&json!({})).unwrap();
        let cedar_missing = cedar.evaluate_fail_closed(&json!({}));
        assert_eq!(cedar_missing.outcome, opa_missing.outcome);
        assert_eq!(cedar_missing.reason_codes, opa_missing.reason_codes);
        assert_eq!(cedar_missing.matched_rules, opa_missing.matched_rules);
        drop(opa);
        let _ = fs::remove_dir_all(directory);
        let _ = fs::remove_dir_all(opa_directory);
    }

    #[test]
    fn cedar_bundle_requires_the_exact_pinned_engine_and_language() {
        let policy = fs::read("policy/veraxiv.cedar").unwrap();
        let (_bundle, signer, trusted, directory, envelope) = setup_with_policy(
            "Cedar",
            CEDAR_VERSION,
            CEDAR_LANGUAGE_VERSION,
            "veraxiv.cedar",
            &policy,
        );
        let envelope_value: Value = serde_json::from_slice(&envelope).unwrap();
        let mut payload = envelope_value["payload"].clone();
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        payload["engine_version"] = json!("4.12.0");
        payload["issued_at"] = json!(now.to_rfc3339_opts(SecondsFormat::Millis, true));
        let unsupported = signer
            .sign(&serde_json::to_vec(&payload).unwrap(), now)
            .unwrap();
        assert!(
            VerifiedBundle::load(
                &unsupported,
                &directory,
                "tenant-a",
                std::slice::from_ref(&trusted),
                2
            )
            .is_err()
        );
        let mut unsupported_language = payload;
        unsupported_language["engine_version"] = json!(CEDAR_VERSION);
        unsupported_language["language_version"] = json!("4.4");
        let unsupported_language = signer
            .sign(&serde_json::to_vec(&unsupported_language).unwrap(), now)
            .unwrap();
        assert!(
            VerifiedBundle::load(
                &unsupported_language,
                &directory,
                "tenant-a",
                std::slice::from_ref(&trusted),
                2
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn signed_decision_binds_trusted_context_and_bundle_generation() {
        let (bundle, _signer, _trusted, directory, _envelope) = setup();
        let sidecar = OpaSidecar::start(
            Path::new("../../.tools/opa/opa"),
            &bundle,
            &directory.join("runtime"),
        )
        .unwrap();
        let result = sidecar.evaluate(&input()).unwrap();
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let context = DecisionContext {
            tenant_id: "tenant-a".into(),
            action_id: "action-1".into(),
            action_digest: format!("sha256:{}", "a".repeat(64)),
            principal_id: "principal-1".into(),
            agent_id: None,
            agent_instance_id: None,
            delegation_state_digest: format!("sha256:{}", "b".repeat(64)),
            delegation_generation: 0,
            evidence_root: format!("sha256:{}", "c".repeat(64)),
            signals: vec![],
            risk_tier: "R1".into(),
            issuer: "issuer-a".into(),
            key_id: "decision-key".into(),
            algorithm: "Ed25519".into(),
        };
        // Bundle and decision keys are purpose-separated by the crypto verifier.
        let decision_key = SigningKey::from_bytes(&[18u8; 32]);
        let decision_trust = TrustedKey {
            tenant_id: "tenant-a".into(),
            issuer: "issuer-a".into(),
            kind: "policy-decision".into(),
            key_id: "decision-key".into(),
            algorithm: Algorithm::Ed25519,
            public_key: decision_key.verifying_key().to_bytes().to_vec(),
            not_before: now - chrono::Duration::days(1),
            not_after: now + chrono::Duration::days(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        let decision_signer = LocalSigner::new(
            LocalSecret::Ed25519(decision_key),
            decision_trust.clone(),
            false,
        )
        .unwrap();
        let signed = signed_decision(&result, &context, &bundle, &decision_signer, now).unwrap();
        let expectation = DecisionExpectation {
            tenant_id: "tenant-a",
            action_id: "action-1",
            action_digest: &context.action_digest,
            policy_bundle_digest: bundle.digest(),
            activation_generation: bundle.activation_generation(),
        };
        let verified = verify_policy_decision(
            &signed,
            &expectation,
            std::slice::from_ref(&decision_trust),
            now,
            false,
        )
        .unwrap();
        assert_eq!(verified.outcome(), "ALLOW");
        let expiry = DateTime::parse_from_rfc3339(verified.expires_at())
            .unwrap()
            .with_timezone(&Utc);
        assert!(
            verify_policy_decision(
                &signed,
                &expectation,
                std::slice::from_ref(&decision_trust),
                expiry,
                false
            )
            .is_err()
        );
        let wrong_action = DecisionExpectation {
            action_digest: "sha256:wrong",
            ..expectation.clone()
        };
        assert!(
            verify_policy_decision(
                &signed,
                &wrong_action,
                std::slice::from_ref(&decision_trust),
                now,
                false
            )
            .is_err()
        );
        let mut changed: Value = serde_json::from_slice(&signed).unwrap();
        changed["payload"]["action_digest"] = json!(format!("sha256:{}", "d".repeat(64)));
        assert!(
            veraxiv_crypto::verify_envelope(
                &serde_json::to_vec(&changed).unwrap(),
                "policy-decision",
                "tenant-a",
                std::slice::from_ref(&decision_trust),
                false
            )
            .is_err()
        );
        drop(sidecar);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn outage_is_an_explicit_fail_closed_result() {
        let (bundle, _signer, _key, directory, _envelope) = setup();
        let mut sidecar = OpaSidecar::start(
            Path::new("../../.tools/opa/opa"),
            &bundle,
            &directory.join("runtime"),
        )
        .unwrap();
        sidecar.child.kill().unwrap();
        sidecar.child.wait().unwrap();
        let result = sidecar.evaluate_fail_closed(&input());
        assert_eq!(result.outcome, "ERROR_FAIL_CLOSED");
        assert_eq!(result.reason_codes, ["POLICY_UNAVAILABLE"]);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn tampered_rule_and_wrong_tenant_cannot_load_as_a_verified_bundle() {
        let (bundle, _signer, trusted, directory, envelope) = setup();
        fs::write(directory.join("veraxiv.rego"), b"package attacker\n").unwrap();
        assert!(matches!(
            VerifiedBundle::load(
                &envelope,
                &directory,
                "tenant-a",
                std::slice::from_ref(&trusted),
                2
            ),
            Err(PolicyError::Rule)
        ));
        assert!(VerifiedBundle::load(&envelope, &directory, "tenant-b", &[trusted], 2).is_err());
        assert_eq!(bundle.activation_generation, 1);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn verified_bundle_preserves_signed_fact_signal_and_approval_requirements() {
        let (_bundle, signer, trusted, directory, envelope) = setup();
        let envelope: Value = serde_json::from_slice(&envelope).unwrap();
        let mut payload = envelope["payload"].clone();
        payload["required_facts"] = json!(["deployment.change_record"]);
        payload["required_signals"] =
            json!([{"id":"risk.score","digest":format!("sha256:{}", "a".repeat(64))}]);
        payload["required_approvals"] = json!(["security-review"]);
        let now = DateTime::parse_from_rfc3339(payload["issued_at"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc);
        let signed = signer
            .sign(&serde_json::to_vec(&payload).unwrap(), now)
            .unwrap();
        let verified = VerifiedBundle::load(
            &signed,
            &directory,
            "tenant-a",
            std::slice::from_ref(&trusted),
            2,
        )
        .unwrap();
        assert_eq!(
            verified.required_facts(),
            &[json!("deployment.change_record")]
        );
        assert_eq!(
            verified.required_signals(),
            &[RequiredSignalRef {
                id: "risk.score".into(),
                digest: format!("sha256:{}", "a".repeat(64)),
            }]
        );
        assert_eq!(verified.required_approvals(), &[json!("security-review")]);
        assert_eq!(verified.approval_ttl_ms(), 60_000);
        assert_eq!(verified.signal_ttl_ms(), 60_000);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn required_signal_contract_ids_cannot_be_ambiguous_within_a_signed_bundle() {
        let refs = json!({"required_signals": [
            {"id":"risk.score","digest":format!("sha256:{}", "a".repeat(64))},
            {"id":"risk.score","digest":format!("sha256:{}", "b".repeat(64))}
        ]});
        assert!(matches!(
            parse_required_signals(&refs),
            Err(PolicyError::Bundle)
        ));
    }

    #[test]
    fn database_rule_sources_require_exact_signed_path_set_and_digests() {
        let (_bundle, _signer, trusted, directory, envelope) = setup();
        let bytes = fs::read(directory.join("veraxiv.rego")).unwrap();
        let sources = vec![("veraxiv.rego".to_owned(), bytes.clone())];
        let verified = VerifiedBundle::load_from_sources(
            &envelope,
            &sources,
            "tenant-a",
            std::slice::from_ref(&trusted),
            7,
            false,
        )
        .unwrap();
        assert_eq!(verified.digest(), _bundle.digest());
        assert_eq!(verified.activation_generation(), 7);

        let changed = vec![("veraxiv.rego".to_owned(), b"package attacker\n".to_vec())];
        assert!(matches!(
            VerifiedBundle::load_from_sources(
                &envelope,
                &changed,
                "tenant-a",
                std::slice::from_ref(&trusted),
                7,
                false,
            ),
            Err(PolicyError::Rule)
        ));
        let extra = vec![
            ("veraxiv.rego".to_owned(), bytes.clone()),
            ("extra.rego".to_owned(), b"package extra\n".to_vec()),
        ];
        assert!(matches!(
            VerifiedBundle::load_from_sources(
                &envelope,
                &extra,
                "tenant-a",
                std::slice::from_ref(&trusted),
                7,
                false,
            ),
            Err(PolicyError::Rule)
        ));
        let duplicate = vec![
            ("veraxiv.rego".to_owned(), b"first".to_vec()),
            ("veraxiv.rego".to_owned(), b"second".to_vec()),
        ];
        assert!(
            VerifiedBundle::load_from_sources(
                &envelope,
                &duplicate,
                "tenant-a",
                std::slice::from_ref(&trusted),
                7,
                false,
            )
            .is_err()
        );
        let traversal = vec![("../veraxiv.rego".to_owned(), bytes)];
        assert!(
            VerifiedBundle::load_from_sources(
                &envelope,
                &traversal,
                "tenant-a",
                &[trusted],
                7,
                false,
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn policy_activation_must_bind_tenant_bundle_and_exact_generation() {
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let signing_key = SigningKey::from_bytes(&[22u8; 32]);
        let trusted = TrustedKey {
            tenant_id: "tenant-a".into(),
            issuer: "policy-operator".into(),
            kind: "policy-activation".into(),
            key_id: "activation-key".into(),
            algorithm: Algorithm::Ed25519,
            public_key: signing_key.verifying_key().to_bytes().to_vec(),
            not_before: now - chrono::Duration::days(1),
            not_after: now + chrono::Duration::days(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        let signer =
            LocalSigner::new(LocalSecret::Ed25519(signing_key), trusted.clone(), false).unwrap();
        let bundle_digest = format!("sha256:{}", "b".repeat(64));
        let payload = json!({
            "schema_version":"1.0", "tenant_id":"tenant-a", "kind":"policy-activation",
            "issuer":"policy-operator", "algorithm":"Ed25519", "key_id":"activation-key",
            "issued_at":now.to_rfc3339_opts(SecondsFormat::Millis, true), "activation_id":"act-1",
            "bundle_digest":bundle_digest, "generation":9, "actor_principal_id":"operator-a",
            "review_evidence":[{"id":"review-1","digest":format!("sha256:{}", "c".repeat(64))}]
        });
        let envelope = signer
            .sign(&serde_json::to_vec(&payload).unwrap(), now)
            .unwrap();
        let verified = verify_policy_activation(
            &envelope,
            "tenant-a",
            &bundle_digest,
            9,
            std::slice::from_ref(&trusted),
            false,
        )
        .unwrap();
        assert_eq!(verified.tenant_id(), "tenant-a");
        assert_eq!(verified.bundle_digest(), bundle_digest);
        assert_eq!(verified.generation(), 9);
        assert_eq!(verified.activation_id(), "act-1");
        assert!(
            verify_policy_activation(
                &envelope,
                "tenant-a",
                &bundle_digest,
                10,
                std::slice::from_ref(&trusted),
                false,
            )
            .is_err()
        );
        assert!(
            verify_policy_activation(
                &envelope,
                "tenant-a",
                &format!("sha256:{}", "d".repeat(64)),
                9,
                std::slice::from_ref(&trusted),
                false,
            )
            .is_err()
        );
        assert!(
            verify_policy_activation(&envelope, "tenant-b", &bundle_digest, 9, &[trusted], false,)
                .is_err()
        );
    }

    #[test]
    fn invalid_outcomes_and_cross_tenant_context_are_not_signed() {
        let (bundle, _bundle_signer, _key, directory, _envelope) = setup();
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let decision_key = SigningKey::from_bytes(&[19u8; 32]);
        let trust = TrustedKey {
            tenant_id: "tenant-a".into(),
            issuer: "issuer-a".into(),
            kind: "policy-decision".into(),
            key_id: "decision-key".into(),
            algorithm: Algorithm::Ed25519,
            public_key: decision_key.verifying_key().to_bytes().to_vec(),
            not_before: now - chrono::Duration::days(1),
            not_after: now + chrono::Duration::days(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        let signer = LocalSigner::new(LocalSecret::Ed25519(decision_key), trust, false).unwrap();
        let mut context = DecisionContext {
            tenant_id: "tenant-b".into(),
            action_id: "action-1".into(),
            action_digest: format!("sha256:{}", "a".repeat(64)),
            principal_id: "principal-1".into(),
            agent_id: None,
            agent_instance_id: None,
            delegation_state_digest: format!("sha256:{}", "b".repeat(64)),
            delegation_generation: 0,
            evidence_root: format!("sha256:{}", "c".repeat(64)),
            signals: vec![],
            risk_tier: "R1".into(),
            issuer: "issuer-a".into(),
            key_id: "decision-key".into(),
            algorithm: "Ed25519".into(),
        };
        assert!(
            signed_decision(
                &PolicyResult {
                    outcome: "ALLOW".into(),
                    reason_codes: vec![],
                    matched_rules: vec![],
                    required_obligations: vec![]
                },
                &context,
                &bundle,
                &signer,
                now
            )
            .is_err()
        );
        context.tenant_id = "tenant-a".into();
        assert!(
            signed_decision(
                &PolicyResult {
                    outcome: "UNRECOGNIZED".into(),
                    reason_codes: vec![],
                    matched_rules: vec![],
                    required_obligations: vec![]
                },
                &context,
                &bundle,
                &signer,
                now
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(directory);
    }
}
