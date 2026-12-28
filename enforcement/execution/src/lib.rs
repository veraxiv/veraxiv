//! Durable execution claim reservation. Claiming never calls a target; the later
//! credential-holding adapter must obtain a separately committed Rust admission.
pub mod application_secret_admission;
pub mod application_secret_configuration;
pub mod application_secret_dispatch;
pub mod application_secret_observation;
pub mod approval_delivery_context;
pub mod azure_publication;
pub mod cloudrun_creation;
pub mod cloudrun_deletion;
pub mod collection_worker;
pub mod decision_custody;
pub mod gateway_telemetry;
mod generic;
pub mod github_release_admission;
pub mod github_release_configuration;
pub mod github_release_dispatch;
pub mod github_release_evidence;
pub mod github_release_observation;
pub mod github_release_reconciliation;
pub mod github_review_context;
mod kubernetes_admission;
pub mod kubernetes_dispatch;
pub mod kubernetes_gate;
pub mod kubernetes_manifest;
pub mod kubernetes_observation;
pub mod kubernetes_reconciliation;
pub mod kubernetes_review;
pub mod model_attempt;
pub mod model_configuration;
pub mod model_orchestration;
pub mod proposal;
pub mod runtime_target_configuration;
pub use generic::Evaluation as GenericEvaluation;
#[cfg(feature = "acceptance")]
pub use generic::acceptance_backdate_next_decision;
#[cfg(feature = "acceptance")]
pub use generic::Fault as GenericAdmissionFault;
pub use generic::Preparation as GenericPreparation;
pub use generic::Signing as GenericAdmissionSigning;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fmt;
use veraxiv_action_domains::delegation_resource_id;
use veraxiv_crypto::signing::ScopedSigner;
use veraxiv_crypto::{TrustedKey, raw_digest};
use veraxiv_delegation::store::{Authority, ClaimTransaction};
use veraxiv_identity::store::{AuthenticatedContext, IdentityStore};
use veraxiv_policy::{DecisionExpectation, verify_policy_decision};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Configuration,
    ArchitecturalConflict,
    Request,
    Authentication,
    Forbidden,
    NotFound,
    InvalidDecision,
    Expired,
    Stale,
    Conflict,
    Replay,
    Storage,
    Random,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if *self == Self::ArchitecturalConflict {
            return write!(f, "ARCHITECTURAL_CONFLICT");
        }
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

fn storage_error(_: postgres::Error) -> Error {
    Error::Storage
}

impl From<veraxiv_identity::Error> for Error {
    fn from(_: veraxiv_identity::Error) -> Self {
        Self::Authentication
    }
}
impl From<veraxiv_delegation::Error> for Error {
    fn from(error: veraxiv_delegation::Error) -> Self {
        match error {
            veraxiv_delegation::Error::Conflict | veraxiv_delegation::Error::Scope => {
                Self::Conflict
            }
            veraxiv_delegation::Error::Replay => Self::Replay,
            veraxiv_delegation::Error::Expired => Self::Expired,
            veraxiv_delegation::Error::Malformed => Self::Request,
            _ => Self::Forbidden,
        }
    }
}

/// Trusted service configuration. A claim reserves capacity but cannot authorize
/// an adapter call; final admission is a separate operation in a later slice.
pub struct ClaimAuthority {
    authority: Authority,
    decision_keys: Vec<TrustedKey>,
    decision_p256_enabled: bool,
    claim_ttl_ms: u64,
}

/// Resolved from the trusted adapter registry, never accepted from an action body.
#[derive(Clone)]
pub struct AdapterBinding {
    pub adapter_id: String,
    pub version: String,
    pub audience: String,
}

impl ClaimAuthority {
    pub fn new(
        authority: Authority,
        decision_keys: Vec<TrustedKey>,
        decision_p256_enabled: bool,
        claim_ttl_ms: u64,
    ) -> Result<Self> {
        if claim_ttl_ms == 0 || claim_ttl_ms > 30_000 || decision_keys.is_empty() {
            return Err(Error::Configuration);
        }
        Ok(Self {
            authority,
            decision_keys,
            decision_p256_enabled,
            claim_ttl_ms,
        })
    }

    /// Persists an exact action only after the authenticated workload identity,
    /// signed ALLOW decision, and active policy generation agree. Adapter routing
    /// comes from trusted server configuration; action fields cannot select it.
    pub fn record_evaluated_action(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        intent: &Value,
        decision_envelope: &Value,
        adapter: &AdapterBinding,
    ) -> Result<String> {
        veraxiv_contracts::validate("action-intent", intent).map_err(|_| Error::Request)?;
        veraxiv_contracts::validate("policy-decision-envelope", decision_envelope)
            .map_err(|_| Error::InvalidDecision)?;
        let mut domain_error = None;
        let result = self.authority.with_claim(identity, context, |claim| {
            match store_evaluated_action(
                claim,
                intent,
                decision_envelope,
                adapter,
                &self.decision_keys,
                self.decision_p256_enabled,
            ) {
                Ok(value) => Ok(value),
                Err(error) => {
                    domain_error = Some(error);
                    Err(veraxiv_delegation::Error::Forbidden)
                }
            }
        });
        match result {
            Ok(value) => Ok(value),
            Err(error) => Err(domain_error.unwrap_or_else(|| Error::from(error))),
        }
    }

    /// Authenticate and atomically reserve the exact server-stored action under
    /// current identity and delegation locks. The return is a one-use reservation,
    /// not permission to contact the target.
    pub fn execute(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        action_id: &str,
        request: &Value,
    ) -> Result<ClaimResult> {
        veraxiv_contracts::validate("execute-request", request).map_err(|_| Error::Request)?;
        if !valid_id(action_id) {
            return Err(Error::Request);
        }
        let mut domain_error = None;
        let result = self.authority.with_claim(identity, context, |claim| {
            let verifier = DecisionVerifier {
                keys: &self.decision_keys,
                p256_enabled: self.decision_p256_enabled,
            };
            match reserve_claim(claim, action_id, request, &verifier, self.claim_ttl_ms) {
                Ok(value) => Ok(value),
                Err(error) => {
                    domain_error = Some(error);
                    Err(veraxiv_delegation::Error::Forbidden)
                }
            }
        });
        match result {
            Ok(value) => Ok(value),
            Err(error) => Err(domain_error.unwrap_or_else(|| Error::from(error))),
        }
    }
}

fn store_evaluated_action(
    claim: &mut ClaimTransaction<'_, '_>,
    intent: &Value,
    decision_envelope: &Value,
    adapter: &AdapterBinding,
    decision_keys: &[TrustedKey],
    p256_enabled: bool,
) -> Result<String> {
    let actor = claim.identity();
    let tenant = actor.tenant().to_owned();
    let principal = actor.principal().to_owned();
    let action_id = intent["action_id"].as_str().ok_or(Error::Request)?;
    if intent["tenant_id"] != tenant || intent["principal_id"] != principal {
        return Err(Error::Forbidden);
    }
    if let Some(agent_id) = intent.get("agent_id").and_then(Value::as_str)
        && (agent_id != actor.agent() || intent["agent_instance_id"] != actor.instance())
    {
        return Err(Error::Forbidden);
    }
    let action_digest = digest_action(intent)?;
    let decision_bytes = veraxiv_crypto::canonicalize_value(decision_envelope)
        .map_err(|_| Error::InvalidDecision)?;
    let policy_bundle_digest = decision_envelope["payload"]["policy_bundle_digest"]
        .as_str()
        .ok_or(Error::InvalidDecision)?;
    let activation_generation = decision_envelope["payload"]["activation_generation"]
        .as_u64()
        .ok_or(Error::InvalidDecision)?;
    let expectation = DecisionExpectation {
        tenant_id: &tenant,
        action_id,
        action_digest: &action_digest,
        policy_bundle_digest,
        activation_generation,
    };
    let decision = verify_policy_decision(
        &decision_bytes,
        &expectation,
        decision_keys,
        Utc::now(),
        p256_enabled,
    )
    .map_err(|_| Error::InvalidDecision)?;
    let (delegation_leaf, delegation_facts) = delegation_action_facts(intent, &action_digest)?;
    let current_delegation = claim
        .validate_delegation(&delegation_leaf, &delegation_facts)
        .map_err(Error::from)?;
    if decision_envelope["payload"]["delegation_generation"].as_i64()
        != current_delegation["delegation_generation"].as_i64()
        || decision_envelope["payload"]["delegation_state_digest"].as_str()
            != Some(policy_state_digest(&current_delegation)?.as_str())
    {
        return Err(Error::InvalidDecision);
    }
    if !github_release_admission::decision_matches(intent, decision_envelope)
        || !kubernetes_admission::decision_matches(intent, decision_envelope)
        || decision.outcome() != "ALLOW"
        || decision_envelope["payload"]["principal_id"] != principal
        || decision_envelope["payload"]
            .get("agent_id")
            .and_then(Value::as_str)
            != intent.get("agent_id").and_then(Value::as_str)
        || decision_envelope["payload"]
            .get("agent_instance_id")
            .and_then(Value::as_str)
            != intent.get("agent_instance_id").and_then(Value::as_str)
    {
        return Err(Error::InvalidDecision);
    }
    let action_created = parse_time(&intent["created_at"])?;
    let action_expires = parse_time(&intent["expires_at"])?;
    let now = Utc::now();
    if action_created > now || action_expires <= now {
        return Err(Error::Expired);
    }
    let decision_id = decision_envelope["payload"]["decision_id"]
        .as_str()
        .ok_or(Error::InvalidDecision)?;
    let decision_digest = raw_digest(&decision_bytes);
    let resource_digest = raw_digest(
        &veraxiv_crypto::canonicalize_value(&intent["resource"]).map_err(|_| Error::Request)?,
    );
    let parameters_digest = raw_digest(
        &veraxiv_crypto::canonicalize_value(&intent["parameters"]).map_err(|_| Error::Request)?,
    );
    let task_ids: Vec<String> = intent["task_refs"]
        .as_array()
        .ok_or(Error::Request)?
        .iter()
        .map(|task| task["id"].as_str().map(str::to_owned).ok_or(Error::Request))
        .collect::<Result<_>>()?;
    if task_ids.is_empty()
        || adapter.adapter_id.is_empty()
        || adapter.version.is_empty()
        || adapter.audience.is_empty()
    {
        return Err(Error::Request);
    }
    let tx = claim.transaction();
    let activation = tx
        .query_opt(
            "SELECT bundle_digest,generation,status FROM vrx_execution_private.lock_activation($1)",
            &[&tenant],
        )
        .map_err(storage_error)?
        .ok_or(Error::Stale)?;
    if activation.get::<_, &str>("bundle_digest") != policy_bundle_digest
        || activation.get::<_, i64>("generation") != activation_generation as i64
        || activation.get::<_, &str>("status") != "active"
    {
        return Err(Error::Stale);
    }
    let existing = tx
        .query_opt(
            "SELECT action_id,action_digest,decision_digest,adapter_id,adapter_version,audience FROM vrx_execution.actions WHERE tenant_id=$1 AND principal_id=$2 AND intent->>'idempotency_key'=$3",
            &[&tenant,&principal,&intent["idempotency_key"].as_str().ok_or(Error::Request)?],
        )
        .map_err(storage_error)?;
    if let Some(row) = existing {
        if row.get::<_, &str>("action_id") == action_id
            && row.get::<_, &str>("action_digest") == action_digest
            && row.get::<_, &str>("decision_digest") == decision_digest
            && row.get::<_, &str>("adapter_id") == adapter.adapter_id
            && row.get::<_, &str>("adapter_version") == adapter.version
            && row.get::<_, &str>("audience") == adapter.audience
        {
            return Ok(action_id.to_owned());
        }
        return Err(Error::Conflict);
    }
    tx.execute(
        "INSERT INTO vrx_execution.actions(tenant_id,action_id,principal_id,intent,action_digest,decision_envelope,decision_digest,policy_bundle_digest,activation_generation,adapter_id,adapter_version,audience,target_digest,precondition_digest,required_task_ids,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)",
        &[&tenant,&action_id,&principal,intent, &action_digest,decision_envelope,&decision_digest,&policy_bundle_digest,&(activation_generation as i64),&adapter.adapter_id,&adapter.version,&adapter.audience,&resource_digest,&parameters_digest,&task_ids,&action_created,&action_expires],
    )
    .map_err(|error| if error.code().is_some_and(|code| code.code() == "23505") { Error::Conflict } else { storage_error(error) })?;
    let event_id = fresh_id()?;
    tx.execute(
        "INSERT INTO vrx_execution.events(tenant_id,event_id,action_id,action_version,event_type,occurred_at,payload) VALUES($1,$2,$3,1,'action.evaluated',$4,$5)",
        &[&tenant,&event_id,&action_id,&now,&json!({"decision_id":decision_id,"decision_digest":decision_digest})],
    )
    .map_err(storage_error)?;
    Ok(action_id.to_owned())
}

fn parse_time(value: &Value) -> Result<DateTime<Utc>> {
    value
        .as_str()
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
        .map(|value| value.with_timezone(&Utc))
        .ok_or(Error::Request)
}

fn delegation_action_facts(intent: &Value, action_digest: &str) -> Result<(String, Value)> {
    let delegation = intent
        .get("delegation_chain")
        .and_then(Value::as_array)
        .ok_or(Error::Request)?;
    let leaf = delegation
        .last()
        .and_then(|reference| reference.get("id"))
        .and_then(Value::as_str)
        .ok_or(Error::Request)?
        .to_owned();
    let task_ids: Vec<String> = intent["task_refs"]
        .as_array()
        .ok_or(Error::Request)?
        .iter()
        .map(|task| task["id"].as_str().map(str::to_owned).ok_or(Error::Request))
        .collect::<Result<_>>()?;
    let resource_id = delegation_resource_id(
        intent["action_type"].as_str().ok_or(Error::Request)?,
        &intent["resource"],
    )
    .map_err(|_| Error::Request)?;
    let mut facts = json!({
        "schema_version":"1.0",
        "action_id":intent["action_id"],
        "action_digest":action_digest,
        "action_type":intent["action_type"],
        "resource_id":resource_id,
        "environment":intent["resource"]["environment"],
        "task_ids":task_ids
    });
    if intent["action_type"] == "iam.role.grant" {
        facts["iam_role_arn"] = intent["resource"]["role_arn"].clone();
        facts["iam_principal_arn"] = intent["parameters"]["principal_arn"].clone();
        facts["iam_permissions"] = intent["parameters"]["permissions"].clone();
        facts["iam_resource_arns"] = intent["parameters"]["resource_arns"].clone();
    }
    if intent["action_type"] == "secret.read" {
        add_secret_facts(intent, &mut facts)?;
    }
    veraxiv_contracts::validate("delegation-action-facts", &facts).map_err(|_| Error::Request)?;
    Ok((leaf, facts))
}

fn add_secret_facts(intent: &Value, facts: &mut Value) -> Result<()> {
    if intent["parameters"]["recipient_principal_id"]
        .as_str()
        .is_none()
        || intent["parameters"]["recipient_principal_id"] != intent["principal_id"]
    {
        return Err(Error::Forbidden);
    }
    facts["secret_purpose"] = intent["parameters"]["purpose"].clone();
    facts["secret_version"] = intent["parameters"]["version_id"].clone();
    facts["secret_recipient"] = intent["parameters"]["recipient_principal_id"].clone();
    Ok(())
}

#[derive(Clone, Copy)]
enum AdmissionDelivery {
    Metadata,
    OriginalWorkloadSecret,
}
impl AdmissionDelivery {
    fn check(self, intent: &Value) -> Result<()> {
        let action = intent["action_type"].as_str().ok_or(Error::Request)?;
        if (action == "secret.read") != matches!(self, Self::OriginalWorkloadSecret) {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ClaimResult {
    pub claim_id: String,
    pub action_id: String,
    pub action_digest: String,
    pub execution_status: String,
    pub dispatch_generation: u64,
    pub fence: u64,
    pub idempotency_key: String,
    pub replayed: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DispatchAdmission {
    pub authorization_id: String,
    pub claim_id: String,
    pub action_id: String,
    pub status: String,
    pub authorization_envelope: Value,
}

pub struct AdmissionSigning<'a> {
    pub signer: &'a dyn ScopedSigner,
    pub issuer: &'a str,
    pub key_id: &'a str,
    pub ttl_ms: u64,
    pub p256_enabled: bool,
}

impl ClaimAuthority {
    /// Consumes reserved delegation capacity and persists the exact signed
    /// one-use authorization in the same identity/delegation/database
    /// transaction. This creates no target-side effect; only the private runner
    /// may consume the persisted admission.
    pub fn admit(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        action_id: &str,
        request: &Value,
        signing: AdmissionSigning<'_>,
    ) -> Result<DispatchAdmission> {
        self.admit_for_delivery(
            identity,
            context,
            action_id,
            request,
            signing,
            AdmissionDelivery::Metadata,
        )
    }

    /// Only the native original-workload binary response path may use this.
    /// Admission itself never reads a source or returns a secret value.
    pub fn admit_application_secret(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        action_id: &str,
        request: &Value,
        signing: AdmissionSigning<'_>,
    ) -> Result<DispatchAdmission> {
        self.admit_for_delivery(
            identity,
            context,
            action_id,
            request,
            signing,
            AdmissionDelivery::OriginalWorkloadSecret,
        )
    }

    fn admit_for_delivery(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        action_id: &str,
        request: &Value,
        signing: AdmissionSigning<'_>,
        delivery: AdmissionDelivery,
    ) -> Result<DispatchAdmission> {
        if signing.ttl_ms == 0 || signing.ttl_ms > 30_000 {
            return Err(Error::Configuration);
        }
        veraxiv_contracts::validate("execute-request", request).map_err(|_| Error::Request)?;
        if !valid_id(action_id) {
            return Err(Error::Request);
        }
        let mut domain_error = None;
        let result = self.authority.with_claim(identity, context, |claim| {
            let verifier = DecisionVerifier {
                keys: &self.decision_keys,
                p256_enabled: self.decision_p256_enabled,
            };
            let admission = (|| {
                let reserved =
                    reserve_claim(claim, action_id, request, &verifier, self.claim_ttl_ms)?;
                persist_admission(claim, &reserved, signing, delivery)
            })();
            match admission {
                Ok(value) => Ok(value),
                Err(error) => {
                    domain_error = Some(error);
                    Err(veraxiv_delegation::Error::Forbidden)
                }
            }
        });
        match result {
            Ok(value) => Ok(value),
            Err(error) => Err(domain_error.unwrap_or_else(|| Error::from(error))),
        }
    }
}

fn persist_admission(
    claim: &mut ClaimTransaction<'_, '_>,
    reserved: &ClaimResult,
    signing: AdmissionSigning<'_>,
    delivery: AdmissionDelivery,
) -> Result<DispatchAdmission> {
    let identity = claim.identity();
    let tenant = identity.tenant().to_owned();
    let identity_generation = identity.generation();
    let binding_id = identity.binding().to_owned();
    let principal_id = identity.principal().to_owned();
    let agent_id = identity.agent().to_owned();
    let instance_id = identity.instance().to_owned();
    let (
        intent,
        adapter_id,
        adapter_version,
        audience,
        target_digest,
        precondition_digest,
        decision_id,
        decision_digest,
        claim_expires,
        leaf,
        facts,
    ) = {
        let tx = claim.transaction();
        let row = tx.query_one(
            "SELECT a.intent,a.adapter_id,a.adapter_version,a.audience,a.target_digest,a.precondition_digest,c.decision_id,c.decision_digest,c.expires_at FROM vrx_execution.actions a JOIN vrx_execution.claims c USING(tenant_id,action_id) WHERE a.tenant_id=$1 AND a.action_id=$2 AND c.claim_id=$3",
            &[&tenant,&reserved.action_id,&reserved.claim_id],
        ).map_err(storage_error)?;
        let intent: Value = row.get("intent");
        // Inside the claim transaction: a wrong response channel rolls back the
        // reservation instead of spending an action or minting an admission.
        delivery.check(&intent)?;
        let leaf = intent["delegation_chain"]
            .as_array()
            .and_then(|chain| chain.last())
            .and_then(|value| value["id"].as_str())
            .ok_or(Error::Request)?
            .to_owned();
        let task_ids: Vec<String> = intent["task_refs"]
            .as_array()
            .ok_or(Error::Request)?
            .iter()
            .map(|task| task["id"].as_str().map(str::to_owned).ok_or(Error::Request))
            .collect::<Result<_>>()?;
        let resource_id = delegation_resource_id(
            intent["action_type"].as_str().ok_or(Error::Request)?,
            &intent["resource"],
        )
        .map_err(|_| Error::Request)?;
        let mut facts = json!({"schema_version":"1.0","action_id":reserved.action_id,
            "action_digest":reserved.action_digest,"action_type":intent["action_type"],
            "resource_id":resource_id,"environment":intent["resource"]["environment"],
            "task_ids":task_ids});
        if intent["action_type"] == "iam.role.grant" {
            facts["iam_role_arn"] = intent["resource"]["role_arn"].clone();
            facts["iam_principal_arn"] = intent["parameters"]["principal_arn"].clone();
            facts["iam_permissions"] = intent["parameters"]["permissions"].clone();
            facts["iam_resource_arns"] = intent["parameters"]["resource_arns"].clone();
        }
        if intent["action_type"] == "secret.read" {
            add_secret_facts(&intent, &mut facts)?;
        }
        (
            intent,
            row.get::<_, String>("adapter_id"),
            row.get::<_, String>("adapter_version"),
            row.get::<_, String>("audience"),
            row.get::<_, String>("target_digest"),
            row.get::<_, String>("precondition_digest"),
            row.get::<_, String>("decision_id"),
            row.get::<_, String>("decision_digest"),
            row.get::<_, DateTime<Utc>>("expires_at"),
            leaf,
            facts,
        )
    };
    let fence = i64::try_from(reserved.fence).map_err(|_| Error::Storage)?;
    claim.consume(&leaf, &facts, fence).map_err(Error::from)?;

    let tx = claim.transaction();
    let delegation_generation: i64 = tx
        .query_one(
            "SELECT vrx_delegation.lock_generation($1,$2,$3,$4)",
            &[
                &tenant,
                &reserved.action_id,
                &reserved.action_digest,
                &fence,
            ],
        )
        .map_err(storage_error)?
        .get(0);
    if let Some(row) = tx.query_opt(
        "SELECT authorization_id,status,authorization_envelope FROM vrx_execution.dispatch_admissions WHERE tenant_id=$1 AND claim_id=$2",
        &[&tenant,&reserved.claim_id],
    ).map_err(|e| {eprintln!("admission replay lookup failed");storage_error(e)})? {
        let status: String = row.get("status");
        if status != "READY" { return Err(Error::Replay); }
        return Ok(DispatchAdmission {
            authorization_id: row.get("authorization_id"),
            claim_id: reserved.claim_id.clone(), action_id: reserved.action_id.clone(), status,
            authorization_envelope: row.get("authorization_envelope"),
        });
    }

    let now =
        DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or(Error::Expired)?;
    let expires = (now
        + chrono::Duration::milliseconds(
            i64::try_from(signing.ttl_ms).map_err(|_| Error::Configuration)?,
        ))
    .min(claim_expires)
    .min(parse_time(&intent["expires_at"])?);
    if expires <= now {
        return Err(Error::Expired);
    }
    let authorization_id = fresh_id()?;
    let mut nonce_bytes = [0u8; 32];
    getrandom::getrandom(&mut nonce_bytes).map_err(|_| Error::Random)?;
    let nonce = URL_SAFE_NO_PAD.encode(nonce_bytes);
    let payload = json!({
        "schema_version":"1.0","kind":"execution-authorization","tenant_id":tenant,
        "authorization_id":authorization_id,"action_id":reserved.action_id,
        "action_digest":reserved.action_digest,"decision_id":decision_id,"decision_digest":decision_digest,
        "adapter_id":adapter_id,"adapter_version":adapter_version,"audience":audience,
        "allowed_target_digest":target_digest,"precondition_digest":precondition_digest,
        "allowed_uses":1,"dispatch_generation":reserved.dispatch_generation,"fence":reserved.fence,
        "nonce":nonce,"issuer":signing.issuer,"key_id":signing.key_id,"algorithm":match signing.signer.trusted_key().algorithm {veraxiv_crypto::Algorithm::Ed25519=>"Ed25519",veraxiv_crypto::Algorithm::P256=>"P256"},
        "issued_at":now.to_rfc3339_opts(chrono::SecondsFormat::Millis,true),
        "expires_at":expires.to_rfc3339_opts(chrono::SecondsFormat::Millis,true)
    });
    veraxiv_contracts::validate("execution-authorization", &payload).map_err(|_| Error::Request)?;
    let raw = veraxiv_crypto::canonicalize_value(&payload).map_err(|_| Error::Request)?;
    let signed =
        veraxiv_crypto::signing::sign_exact(signing.signer, &raw, now, signing.p256_enabled)
            .map_err(|_| Error::Configuration)?;
    // Remote custody cannot make an expired admission READY or extend the
    // original claim/action deadline while signing completes.
    if expires <= Utc::now() {
        return Err(Error::Expired);
    }
    let envelope: Value = serde_json::from_slice(&signed).map_err(|_| Error::Configuration)?;
    veraxiv_contracts::validate("execution-authorization-envelope", &envelope)
        .map_err(|_| Error::Configuration)?;
    tx.execute(
        "INSERT INTO vrx_execution.dispatch_admissions(tenant_id,authorization_id,claim_id,action_id,nonce,authorization_envelope,decision_id,decision_digest,identity_generation,delegation_generation,binding_id,principal_id,agent_id,instance_id,action_digest,target_digest,precondition_digest,adapter_id,adapter_version,audience,dispatch_generation,fence,issued_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24)",
        &[&tenant,&authorization_id,&reserved.claim_id,&reserved.action_id,&nonce,&envelope,&decision_id,&decision_digest,&identity_generation,&delegation_generation,&binding_id,&principal_id,&agent_id,&instance_id,&reserved.action_digest,&target_digest,&precondition_digest,&adapter_id,&adapter_version,&audience,&(reserved.dispatch_generation as i64),&fence,&now,&expires],
    ).map_err(|e| {eprintln!("admission row insert failed");storage_error(e)})?;
    tx.execute(
        "INSERT INTO vrx_execution.events(tenant_id,event_id,action_id,claim_id,action_version,event_type,occurred_at,payload) VALUES($1,$2,$3,$4,2,'execution.admitted',$5,$6)",
        &[&tenant,&format!("{authorization_id}:admitted"),&reserved.action_id,&reserved.claim_id,&now,&json!({"authorization_id":authorization_id,"authorization_digest":raw_digest(&signed)})],
    ).map_err(storage_error)?;
    Ok(DispatchAdmission {
        authorization_id,
        claim_id: reserved.claim_id.clone(),
        action_id: reserved.action_id.clone(),
        status: "READY".into(),
        authorization_envelope: envelope,
    })
}

struct DecisionVerifier<'a> {
    keys: &'a [TrustedKey],
    p256_enabled: bool,
}

fn reserve_claim(
    claim: &mut ClaimTransaction<'_, '_>,
    action_id: &str,
    request: &Value,
    verifier: &DecisionVerifier<'_>,
    claim_ttl_ms: u64,
) -> Result<ClaimResult> {
    let actor = claim.identity();
    let tenant = actor.tenant().to_owned();
    let principal = actor.principal().to_owned();
    let agent = actor.agent().to_owned();
    let instance = actor.instance().to_owned();
    let idempotency_key = request["idempotency_key"]
        .as_str()
        .ok_or(Error::Request)?
        .to_owned();
    let request_digest = raw_digest(
        &veraxiv_crypto::canonicalize_value(&json!({
            "tenant_id":tenant,"principal_id":principal,"operation":"executeManaged",
            "action_id":action_id,"request":request
        }))
        .map_err(|_| Error::Request)?,
    );
    // All database reads happen in a short borrow scope so the composed
    // delegation reservation can use the same transaction afterward.
    let (action_digest, decision_id, decision_digest, generation, leaf, facts, existing_claim) = {
        let tx = claim.transaction();
        // Serialize by exact tenant/action. Hash collisions only serialize unrelated
        // actions; durable unique constraints remain the correctness boundary.
        let lock_key = format!("{}:{tenant}:{}:{action_id}", tenant.len(), action_id.len());
        tx.query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
            &[&lock_key],
        )
        .map_err(storage_error)?;
        let existing = tx.query_opt(
            "SELECT action_id,claim_id,action_digest,decision_id,decision_digest,dispatch_generation,fence,idempotency_key,request_digest FROM vrx_execution.claims WHERE tenant_id=$1 AND action_id=$2",
            &[&tenant,&action_id],
        ).map_err(storage_error)?;
        if let Some(ref row) = existing
            && (row.get::<_, &str>("idempotency_key") != idempotency_key
                || row.get::<_, &str>("request_digest") != request_digest)
        {
            return Err(Error::Conflict);
        }
        let row = tx.query_opt(
            "SELECT intent,action_digest,decision_envelope,decision_digest,policy_bundle_digest,activation_generation,required_task_ids FROM vrx_execution.actions WHERE tenant_id=$1 AND action_id=$2",
            &[&tenant,&action_id],
        ).map_err(storage_error)?.ok_or(Error::Forbidden)?;
        let intent: Value = row.get("intent");
        veraxiv_contracts::validate("action-intent", &intent).map_err(|_| Error::Request)?;
        if intent["tenant_id"] != tenant
            || intent["action_id"] != action_id
            || intent["principal_id"] != principal
        {
            return Err(Error::Forbidden);
        }
        if let Some(action_agent) = intent.get("agent_id").and_then(Value::as_str)
            && (action_agent != agent || intent["agent_instance_id"] != instance)
        {
            return Err(Error::Forbidden);
        }
        let action_digest: String = row.get("action_digest");
        if action_digest != digest_action(&intent)? {
            return Err(Error::InvalidDecision);
        }
        let now = Utc::now();
        let action_expires = intent["expires_at"]
            .as_str()
            .and_then(|v| DateTime::parse_from_rfc3339(v).ok())
            .ok_or(Error::Request)?
            .with_timezone(&Utc);
        let action_created = intent["created_at"]
            .as_str()
            .and_then(|v| DateTime::parse_from_rfc3339(v).ok())
            .ok_or(Error::Request)?
            .with_timezone(&Utc);
        if action_created > now || action_expires <= now {
            return Err(Error::Expired);
        }
        let envelope: Value = row.get("decision_envelope");
        let decision_bytes =
            veraxiv_crypto::canonicalize_value(&envelope).map_err(|_| Error::InvalidDecision)?;
        let policy_bundle_digest: String = row.get("policy_bundle_digest");
        let activation_generation: i64 = row.get("activation_generation");
        if activation_generation <= 0 {
            return Err(Error::InvalidDecision);
        }
        let expectation = DecisionExpectation {
            tenant_id: &tenant,
            action_id,
            action_digest: &action_digest,
            policy_bundle_digest: &policy_bundle_digest,
            activation_generation: activation_generation as u64,
        };
        let decision = verify_policy_decision(
            &decision_bytes,
            &expectation,
            verifier.keys,
            Utc::now(),
            verifier.p256_enabled,
        )
        .map_err(|_| Error::InvalidDecision)?;
        if !github_release_admission::decision_matches(&intent, &envelope)
            || !kubernetes_admission::decision_matches(&intent, &envelope)
            || decision.outcome() != "ALLOW"
            || envelope["payload"]["principal_id"] != principal
        {
            return Err(Error::InvalidDecision);
        }
        if envelope["payload"].get("agent_id").and_then(Value::as_str)
            != intent.get("agent_id").and_then(Value::as_str)
            || envelope["payload"]
                .get("agent_instance_id")
                .and_then(Value::as_str)
                != intent.get("agent_instance_id").and_then(Value::as_str)
        {
            return Err(Error::InvalidDecision);
        }
        let activation=tx.query_opt("SELECT bundle_digest,generation,status FROM vrx_execution_private.lock_activation($1)",&[&tenant])
            .map_err(storage_error)?.ok_or(Error::Stale)?;
        if activation.get::<_, &str>("bundle_digest") != policy_bundle_digest
            || activation.get::<_, i64>("generation") != activation_generation
            || activation.get::<_, &str>("status") != "active"
        {
            return Err(Error::Stale);
        }
        let decision_id = envelope["payload"]["decision_id"]
            .as_str()
            .ok_or(Error::InvalidDecision)?
            .to_owned();
        let decision_digest: String = row.get("decision_digest");
        if raw_digest(&decision_bytes) != decision_digest {
            return Err(Error::InvalidDecision);
        }
        let generation: i64 = 1; // One claim per action; replacement requires a separate reviewed recovery protocol.
        let (leaf, facts) = delegation_action_facts(&intent, &action_digest)?;
        let task_ids: Vec<String> = facts["task_ids"]
            .as_array()
            .ok_or(Error::Request)?
            .iter()
            .map(|task| task.as_str().map(str::to_owned).ok_or(Error::Request))
            .collect::<Result<_>>()?;
        let required_task_ids: Vec<String> = row.get("required_task_ids");
        if task_ids.is_empty() || task_ids != required_task_ids {
            return Err(Error::Request);
        }
        (
            action_digest,
            decision_id,
            decision_digest,
            generation,
            leaf,
            facts,
            existing,
        )
    };
    let fence = generation;
    // This re-reads every ancestor/revocation and reserves one-use capacity while
    // the identity and delegation generations are locked in this same transaction.
    let snapshot = claim.reserve(&leaf, &facts, fence).map_err(Error::from)?;
    let delegation_snapshot = snapshot.get("snapshot").ok_or(Error::InvalidDecision)?;
    let snapshot_digest = policy_state_digest(delegation_snapshot)?;
    // The signed decision copied below must commit the exact current delegation snapshot.
    {
        let tx = claim.transaction();
        let row=tx.query_one("SELECT decision_envelope FROM vrx_execution.actions WHERE tenant_id=$1 AND action_id=$2",&[&tenant,&action_id]).map_err(storage_error)?;
        let envelope: Value = row.get("decision_envelope");
        if envelope["payload"]["delegation_generation"].as_i64()
            != delegation_snapshot["delegation_generation"].as_i64()
            || envelope["payload"]["delegation_state_digest"].as_str()
                != Some(snapshot_digest.as_str())
        {
            return Err(Error::InvalidDecision);
        }
    }
    // Idempotent delivery is still subject to all current validity checks above;
    // replay returns the durable record only after identity, delegation, decision,
    // action expiry and activation are current under this transaction's locks.
    if let Some(row) = existing_claim {
        return result_from_row(&row, true);
    }

    let now =
        DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or(Error::Expired)?;
    let expires = now
        + chrono::Duration::milliseconds(
            i64::try_from(claim_ttl_ms).map_err(|_| Error::Configuration)?,
        );
    let claim_id = fresh_id()?;
    let tx = claim.transaction();
    tx.execute(
        "INSERT INTO vrx_execution.claims(tenant_id,action_id,claim_id,action_digest,decision_id,decision_digest,dispatch_generation,fence,principal_id,idempotency_key,request_digest,status,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'CLAIMED',$12,$13)",
        &[&tenant,&action_id,&claim_id,&action_digest,&decision_id,&decision_digest,&generation,&fence,&principal,&idempotency_key,&request_digest,&now,&expires],
    ).map_err(|e| if e.code().is_some_and(|c| c.code()=="23505") { Error::Conflict } else { storage_error(e) })?;
    let event_id = fresh_id()?;
    tx.execute("INSERT INTO vrx_execution.events(tenant_id,event_id,action_id,claim_id,action_version,event_type,occurred_at,payload) VALUES($1,$2,$3,$4,1,'execution.claimed',$5,$6)",
        &[&tenant,&event_id,&action_id,&claim_id,&now,&json!({"decision_id":decision_id,"fence":fence})]).map_err(storage_error)?;
    tx.execute(
        "INSERT INTO vrx_execution.outbox(tenant_id,event_id,claim_id) VALUES($1,$2,$3)",
        &[&tenant, &event_id, &claim_id],
    )
    .map_err(storage_error)?;
    Ok(ClaimResult {
        claim_id,
        action_id: action_id.into(),
        action_digest,
        execution_status: "CLAIMED".into(),
        dispatch_generation: generation as u64,
        fence: fence as u64,
        idempotency_key,
        replayed: false,
    })
}

fn result_from_row(row: &postgres::Row, replayed: bool) -> Result<ClaimResult> {
    Ok(ClaimResult {
        claim_id: row.get("claim_id"),
        action_id: row.get("action_id"),
        action_digest: row.get("action_digest"),
        execution_status: "CLAIMED".into(),
        dispatch_generation: row
            .get::<_, i64>("dispatch_generation")
            .try_into()
            .map_err(|_| Error::Storage)?,
        fence: row
            .get::<_, i64>("fence")
            .try_into()
            .map_err(|_| Error::Storage)?,
        idempotency_key: row.get("idempotency_key"),
        replayed,
    })
}

fn digest_action(intent: &Value) -> Result<String> {
    let canonical = veraxiv_crypto::canonicalize_value(intent).map_err(|_| Error::Request)?;
    let mut digest = Sha256::new();
    digest.update(b"veraxiv:action-intent:v1\0");
    digest.update(canonical);
    Ok(format!("sha256:{:x}", digest.finalize()))
}

/// Stable policy binding for delegation facts. `valid_until` is checked live in
/// the claim transaction but is request-token-dependent and therefore is not a
/// stable grant/trust state member across authentication refreshes.
pub fn policy_state_digest(snapshot: &Value) -> Result<String> {
    let fields = [
        "schema_version",
        "tenant_id",
        "organization_id",
        "principal_id",
        "agent_id",
        "instance_id",
        "identity_generation",
        "delegation_generation",
        "trust_refs",
        "root_ref",
        "ceiling_ref",
        "chain",
        "effective_scope",
        "obligations",
    ];
    if fields.iter().any(|field| snapshot.get(*field).is_none())
        || snapshot
            .get("valid_until")
            .and_then(Value::as_str)
            .is_none()
        || !snapshot.is_object()
    {
        return Err(Error::InvalidDecision);
    }
    let mut stable = snapshot.clone();
    stable
        .as_object_mut()
        .ok_or(Error::InvalidDecision)?
        .remove("valid_until");
    veraxiv_crypto::object_digest(
        "delegation-state",
        &serde_json::to_vec(&stable).map_err(|_| Error::Request)?,
    )
    .map_err(|_| Error::InvalidDecision)
}
fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}
fn fresh_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| Error::Random)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_digest_is_domain_separated_and_covers_the_complete_intent() {
        let intent = json!({"schema_version":"1.0","kind":"action-intent","tenant_id":"tenant-a",
            "action_id":"act-1","principal_id":"agent-a","action_type":"local.conformance",
            "resource":{"provider":"local","type":"conformance","id":"target-a","environment":"sandbox"},
            "parameters":{"content_digest":format!("sha256:{}","a".repeat(64))},"task_refs":[{"id":"T1","digest":format!("sha256:{}","b".repeat(64))}],
            "artifact_refs":[],"context_refs":[],"delegation_chain":[{"id":"grant-1","digest":format!("sha256:{}","c".repeat(64))}],
            "organization_id":"org-a","normalizer_id":"local-conformance","normalizer_version":"1.0",
            "idempotency_key":"propose-1","created_at":"2026-10-07T00:00:00.000Z","expires_at":"2026-10-08T00:00:00.000Z"});
        veraxiv_contracts::validate("action-intent", &intent).unwrap();
        let first = digest_action(&intent).unwrap();
        assert_eq!(first.len(), 71);
        let mut changed = intent.clone();
        changed["parameters"]["content_digest"] = json!(format!("sha256:{}", "d".repeat(64)));
        assert_ne!(first, digest_action(&changed).unwrap());
        let canonical = veraxiv_crypto::canonicalize_value(&intent).unwrap();
        let mut framed = b"veraxiv:action-intent:v1\0".to_vec();
        framed.extend(canonical);
        assert_eq!(first, raw_digest(&framed));
    }

    #[test]
    fn stable_delegation_digest_ignores_assertion_deadline_but_binds_authority() {
        let snapshot = json!({"schema_version":"1.0","tenant_id":"tenant-a","organization_id":"org-a",
            "principal_id":"principal-a","agent_id":"agent-a","instance_id":"instance-a",
            "identity_generation":7,"delegation_generation":9,"trust_refs":[{"profile_id":"trust-a","revision":3}],
            "root_ref":{"id":"root-a","digest":format!("sha256:{}","a".repeat(64))},
            "ceiling_ref":{"id":"ceiling-a","digest":format!("sha256:{}","b".repeat(64))},
            "chain":[{"id":"grant-a","digest":format!("sha256:{}","c".repeat(64))}],
            "effective_scope":{"actions":["local.conformance"]},"obligations":[],
            "valid_until":"2026-10-07T01:00:00.000Z"});
        let first = policy_state_digest(&snapshot).unwrap();
        let mut refreshed = snapshot.clone();
        refreshed["valid_until"] = json!("2026-10-07T02:00:00.000Z");
        assert_eq!(first, policy_state_digest(&refreshed).unwrap());
        refreshed["delegation_generation"] = json!(10);
        assert_ne!(first, policy_state_digest(&refreshed).unwrap());
        refreshed["delegation_generation"] = json!(9);
        refreshed.as_object_mut().unwrap().remove("valid_until");
        assert_eq!(policy_state_digest(&refreshed), Err(Error::InvalidDecision));
    }
}

#[cfg(all(test, feature = "acceptance"))]
mod acceptance {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use chrono::SecondsFormat;
    use ed25519_dalek::SigningKey;
    use postgres::{Client, NoTls};
    use std::{
        fs,
        io::{Read, Write},
        os::unix::{fs::PermissionsExt, net::UnixStream},
        process::{Command, Stdio},
        sync::{Arc, Barrier},
        thread,
        time::Duration,
    };
    use veraxiv_crypto::{Algorithm, LocalSecret, LocalSigner};

    // A failed assertion must not leave a native service running after this
    // disposable fixture's PostgreSQL and socket directory are removed.
    struct TestProcess(std::process::Child);
    impl std::ops::Deref for TestProcess {
        type Target = std::process::Child;
        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }
    impl std::ops::DerefMut for TestProcess {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.0
        }
    }
    impl Drop for TestProcess {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn key(
        tenant: &str,
        issuer: &str,
        kind: &str,
        key_id: &str,
        secret: &SigningKey,
        now: DateTime<Utc>,
    ) -> TrustedKey {
        TrustedKey {
            tenant_id: tenant.into(),
            issuer: issuer.into(),
            kind: kind.into(),
            key_id: key_id.into(),
            algorithm: Algorithm::Ed25519,
            public_key: secret.verifying_key().to_bytes().to_vec(),
            not_before: now - chrono::Duration::minutes(5),
            not_after: now + chrono::Duration::hours(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        }
    }

    fn hex_bytes(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn lost_response_and_one_hundred_concurrent_retries_recover_one_durable_claim() {
        let runtime_dsn =
            std::env::var("VERAXIV_S06_RUNTIME_DSN").expect("S06 fixture sets runtime DSN");
        let migrator_dsn =
            std::env::var("VERAXIV_S06_MIGRATOR_DSN").expect("S06 fixture sets migration DSN");
        let replay: [u8; 32] = URL_SAFE_NO_PAD
            .decode(std::env::var("VERAXIV_S06_REPLAY_KEY").unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let tokens: Vec<String> =
            serde_json::from_str(&std::env::var("VERAXIV_S06_TOKENS").unwrap()).unwrap();
        assert_eq!(tokens.len(), 104);
        let intent: Value =
            serde_json::from_str(&std::env::var("VERAXIV_S06_INTENT").unwrap()).unwrap();
        let stable_delegation_digest = std::env::var("VERAXIV_S06_DELEGATION_DIGEST").unwrap();
        let delegation_generation: u64 = std::env::var("VERAXIV_S06_DELEGATION_GENERATION")
            .unwrap()
            .parse()
            .unwrap();
        let action_id = intent["action_id"].as_str().unwrap().to_owned();
        let tenant = intent["tenant_id"].as_str().unwrap().to_owned();
        let action_digest = digest_action(&intent).unwrap();
        let bundle_digest = format!("sha256:{}", "d".repeat(64));
        let activation_generation = 1i64;
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let policy_secret = SigningKey::from_bytes(&[31u8; 32]);
        let policy_key = key(
            &tenant,
            "policy-issuer",
            "policy-decision",
            "policy-key",
            &policy_secret,
            now,
        );
        let policy_signer = LocalSigner::new(
            LocalSecret::Ed25519(policy_secret),
            policy_key.clone(),
            false,
        )
        .unwrap();
        let decision_payload = json!({
            "schema_version":"1.0","tenant_id":tenant,"kind":"policy-decision","issuer":"policy-issuer",
            "algorithm":"Ed25519","key_id":"policy-key","issued_at":now.to_rfc3339_opts(SecondsFormat::Millis,true),
            "decision_id":"decision-s06","action_id":action_id,"action_digest":action_digest,
            "principal_id":intent["principal_id"],"agent_id":intent["agent_id"],"agent_instance_id":intent["agent_instance_id"],
            "policy_bundle_digest":bundle_digest,"activation_generation":activation_generation,
            "delegation_state_digest":stable_delegation_digest,"delegation_generation":delegation_generation,
            // This local-conformance fixture has no observed evidence records.
            // Commit the real empty set; invented digest bytes are not proof.
            "evidence_root":veraxiv_crypto::raw_digest(b""),"signal_refs":[],"outcome":"ALLOW",
            "reason_codes":[],"matched_rules":["s06-acceptance"],"required_obligations":[],"risk_tier":"R1",
            "expires_at":(now+chrono::Duration::minutes(2)).to_rfc3339_opts(SecondsFormat::Millis,true),
            "nonce":URL_SAFE_NO_PAD.encode([41u8;32])
        });
        veraxiv_contracts::validate("policy-decision", &decision_payload).unwrap();
        let decision_envelope: Value = serde_json::from_slice(
            &policy_signer
                .sign(&serde_json::to_vec(&decision_payload).unwrap(), now)
                .unwrap(),
        )
        .unwrap();
        let mut migrator = Client::connect(&migrator_dsn, NoTls).unwrap();
        migrator.execute("INSERT INTO vrx_execution.policy_activation(tenant_id,bundle_digest,generation,status) VALUES($1,$2,1,'active') ON CONFLICT(tenant_id) DO UPDATE SET bundle_digest=EXCLUDED.bundle_digest,generation=EXCLUDED.generation,status='active'",&[&tenant,&bundle_digest]).unwrap();
        drop(migrator);

        let authority = Authority::new(
            tenant.clone(),
            intent["organization_id"].as_str().unwrap().to_owned(),
            "delegation-local".into(),
            0,
            0,
        )
        .unwrap();
        let service = Arc::new(
            ClaimAuthority::new(authority, vec![policy_key.clone()], false, 20_000).unwrap(),
        );
        let adapter = AdapterBinding {
            adapter_id: "conformance".to_owned(),
            version: intent["normalizer_version"].as_str().unwrap().to_owned(),
            audience: "adapter:local".into(),
        };
        let mut stage_identity = IdentityStore::connect(&runtime_dsn, replay, false).unwrap();
        let stage_context = stage_identity
            .authenticate("local", &tokens[100], "s06-stage-request", 0)
            .unwrap();
        let mut stale_decision_payload = decision_payload.clone();
        stale_decision_payload["decision_id"] = json!("decision-s06-stale-delegation");
        stale_decision_payload["delegation_state_digest"] =
            json!(format!("sha256:{}", "f".repeat(64)));
        let stale_decision: Value = serde_json::from_slice(
            &policy_signer
                .sign(&serde_json::to_vec(&stale_decision_payload).unwrap(), now)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            service
                .record_evaluated_action(
                    &mut stage_identity,
                    &stage_context,
                    &intent,
                    &stale_decision,
                    &adapter,
                )
                .unwrap_err(),
            Error::InvalidDecision,
            "a cryptographically valid ALLOW with a stale delegation snapshot must not be stored"
        );
        assert_eq!(
            service
                .record_evaluated_action(
                    &mut stage_identity,
                    &stage_context,
                    &intent,
                    &decision_envelope,
                    &adapter,
                )
                .unwrap(),
            action_id
        );
        assert_eq!(
            service
                .record_evaluated_action(
                    &mut stage_identity,
                    &stage_context,
                    &intent,
                    &decision_envelope,
                    &adapter,
                )
                .unwrap(),
            action_id,
            "identical action proposal must replay its durable action ID"
        );
        let mut substituted_adapter = adapter.clone();
        substituted_adapter.audience = "adapter:other".into();
        assert_eq!(
            service
                .record_evaluated_action(
                    &mut stage_identity,
                    &stage_context,
                    &intent,
                    &decision_envelope,
                    &substituted_adapter,
                )
                .unwrap_err(),
            Error::Conflict,
            "proposal replay cannot silently change its trusted adapter binding"
        );
        drop(stage_identity);
        // Simulate the caller losing the successful response after commit, then
        // discard all service memory as if the claim process had restarted.
        let mut first_identity = IdentityStore::connect(&runtime_dsn, replay, false).unwrap();
        let first_context = first_identity
            .authenticate("local", &tokens[102], "s06-lost-response", 0)
            .unwrap();
        drop(
            service
                .execute(
                    &mut first_identity,
                    &first_context,
                    &action_id,
                    &json!({"schema_version":"1.0","idempotency_key":"same-operation"}),
                )
                .unwrap(),
        );
        drop(first_identity);
        drop(service);
        let authority = Authority::new(
            tenant.clone(),
            intent["organization_id"].as_str().unwrap().to_owned(),
            "delegation-local".into(),
            0,
            0,
        )
        .unwrap();
        let service =
            Arc::new(ClaimAuthority::new(authority, vec![policy_key], false, 20_000).unwrap());
        let barrier = Arc::new(Barrier::new(100));
        let mut workers = Vec::with_capacity(100);
        for (index, token) in tokens.iter().take(100).cloned().enumerate() {
            let service = Arc::clone(&service);
            let barrier = Arc::clone(&barrier);
            let dsn = runtime_dsn.clone();
            let replay = replay;
            let action_id = action_id.clone();
            workers.push(thread::spawn(move || {
                let mut identity = IdentityStore::connect(&dsn, replay, false).unwrap();
                let context = identity
                    .authenticate("local", &token, &format!("s06-request-{index}"), 0)
                    .unwrap();
                barrier.wait();
                service
                    .execute(
                        &mut identity,
                        &context,
                        &action_id,
                        &json!({"schema_version":"1.0","idempotency_key":"same-operation"}),
                    )
                    .unwrap()
            }));
        }
        let mut results = Vec::with_capacity(100);
        for worker in workers {
            results.push(worker.join().expect("execute worker panicked"));
        }
        let first = &results[0];
        assert!(
            results
                .iter()
                .all(|result| result.claim_id == first.claim_id)
        );
        assert!(results.iter().all(|result| result.fence == first.fence));
        assert!(results.iter().all(|result| result.replayed));
        assert_eq!(first.execution_status, "CLAIMED");
        let mut verify = Client::connect(&migrator_dsn, NoTls).unwrap();
        let counts=verify.query_one("SELECT (SELECT count(*) FROM vrx_execution.claims WHERE tenant_id=$1 AND action_id=$2),(SELECT count(*) FROM vrx_execution.events WHERE tenant_id=$1 AND action_id=$2),(SELECT count(*) FROM vrx_execution.outbox WHERE tenant_id=$1 AND claim_id=$3)",&[&tenant,&action_id,&first.claim_id]).unwrap();
        assert_eq!(counts.get::<_, i64>(0), 1);
        assert_eq!(counts.get::<_, i64>(1), 2); // one action.evaluated and one execution.claimed
        assert_eq!(counts.get::<_, i64>(2), 1);
        let mut identity = IdentityStore::connect(&runtime_dsn, replay, false).unwrap();
        let context = identity
            .authenticate("local", &tokens[101], "s06-conflict-request", 0)
            .unwrap();
        assert_eq!(
            service
                .execute(
                    &mut identity,
                    &context,
                    &action_id,
                    &json!({"schema_version":"1.0","idempotency_key":"different-operation"})
                )
                .unwrap_err(),
            Error::Conflict
        );

        // A second action exercises S07's atomic one-use authorization,
        // signature binding, local target write and terminal reconciliation.
        let mut admission_intent = intent.clone();
        let admission_action_id = format!("act-{}", fresh_id().unwrap());
        admission_intent["action_id"] = json!(admission_action_id);
        admission_intent["idempotency_key"] = json!(format!("proposal-{}", fresh_id().unwrap()));
        let admission_digest = digest_action(&admission_intent).unwrap();
        let mut admission_decision = decision_payload.clone();
        admission_decision["decision_id"] = json!("decision-s07-admission");
        admission_decision["action_id"] = json!(admission_action_id);
        admission_decision["action_digest"] = json!(admission_digest);
        admission_decision["nonce"] = json!(URL_SAFE_NO_PAD.encode([42u8; 32]));
        let admission_envelope: Value = serde_json::from_slice(
            &policy_signer
                .sign(&serde_json::to_vec(&admission_decision).unwrap(), now)
                .unwrap(),
        )
        .unwrap();
        let mut admission_identity = IdentityStore::connect(&runtime_dsn, replay, false).unwrap();
        let admission_context = admission_identity
            .authenticate("local", &tokens[103], "s07-admit", 0)
            .unwrap();
        service
            .record_evaluated_action(
                &mut admission_identity,
                &admission_context,
                &admission_intent,
                &admission_envelope,
                &adapter,
            )
            .unwrap();
        let execution_secret = SigningKey::from_bytes(&[32u8; 32]);
        let execution_key = key(
            &tenant,
            "execution-issuer",
            "execution-authorization",
            "execution-key",
            &execution_secret,
            now,
        );
        let execution_public_hex = execution_secret
            .verifying_key()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let execution_signer = LocalSigner::new(
            LocalSecret::Ed25519(execution_secret.clone()),
            execution_key,
            false,
        )
        .unwrap();
        let request = json!({"schema_version":"1.0","idempotency_key":"execute-s07-admission"});
        let admitted = service
            .admit(
                &mut admission_identity,
                &admission_context,
                &admission_action_id,
                &request,
                AdmissionSigning {
                    signer: &execution_signer,
                    issuer: "execution-issuer",
                    key_id: "execution-key",
                    ttl_ms: 10_000,
                    p256_enabled: false,
                },
            )
            .unwrap();
        assert_eq!(admitted.status, "READY");
        let replayed = service
            .admit(
                &mut admission_identity,
                &admission_context,
                &admission_action_id,
                &request,
                AdmissionSigning {
                    signer: &execution_signer,
                    issuer: "execution-issuer",
                    key_id: "execution-key",
                    ttl_ms: 10_000,
                    p256_enabled: false,
                },
            )
            .unwrap();
        assert_eq!(replayed.authorization_id, admitted.authorization_id);
        assert_eq!(
            replayed.authorization_envelope,
            admitted.authorization_envelope
        );
        let payload = &admitted.authorization_envelope["payload"];
        let mut runner_db = Client::connect(&runtime_dsn, NoTls).unwrap();
        let mut runner_tx = runner_db.transaction().unwrap();
        runner_tx
            .query_one("SELECT set_config('veraxiv.tenant_id',$1,true)", &[&tenant])
            .unwrap();
        let consumed:Value=runner_tx.query_one("SELECT vrx_execution_private.consume_dispatch_admission($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",&[
            &tenant,&admitted.authorization_id,&payload["nonce"].as_str().unwrap(),&payload["action_digest"].as_str().unwrap(),
            &payload["decision_id"].as_str().unwrap(),&payload["decision_digest"].as_str().unwrap(),&payload["allowed_target_digest"].as_str().unwrap(),
            &payload["precondition_digest"].as_str().unwrap(),&payload["adapter_id"].as_str().unwrap(),&payload["adapter_version"].as_str().unwrap(),
            &payload["audience"].as_str().unwrap(),&(payload["dispatch_generation"].as_i64().unwrap()),&(payload["fence"].as_i64().unwrap())
        ]).unwrap().get(0);
        assert_eq!(consumed["intent"], admission_intent);
        let resource = admission_intent["resource"]["id"].as_str().unwrap();
        let digest = admission_intent["parameters"]["content_digest"]
            .as_str()
            .unwrap();
        runner_tx.execute("INSERT INTO vrx_execution.local_conformance_state(tenant_id,resource_id,content_digest,last_action_id,updated_at) VALUES($1,$2,$3,$4,clock_timestamp()) ON CONFLICT(tenant_id,resource_id) DO UPDATE SET content_digest=EXCLUDED.content_digest,last_action_id=EXCLUDED.last_action_id,updated_at=EXCLUDED.updated_at",&[&tenant,&resource,&digest,&admission_action_id]).unwrap();
        let result = json!({"target":"local-conformance","resource_id":resource,"desired_digest":digest,"observed_digest":digest,"action_id":admission_action_id,"reconciled":true});
        runner_tx
            .query_one(
                "SELECT vrx_execution_private.complete_dispatch_admission($1,$2,$3,'COMPLETED',$4)",
                &[
                    &tenant,
                    &admitted.authorization_id,
                    &payload["nonce"].as_str().unwrap(),
                    &result,
                ],
            )
            .unwrap();
        runner_tx.commit().unwrap();
        let mut retry_tx = runner_db.transaction().unwrap();
        retry_tx
            .query_one("SELECT set_config('veraxiv.tenant_id',$1,true)", &[&tenant])
            .unwrap();
        assert!(retry_tx.query_one("SELECT vrx_execution_private.consume_dispatch_admission($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",&[
            &tenant,&admitted.authorization_id,&payload["nonce"].as_str().unwrap(),&payload["action_digest"].as_str().unwrap(),&payload["decision_id"].as_str().unwrap(),&payload["decision_digest"].as_str().unwrap(),&payload["allowed_target_digest"].as_str().unwrap(),&payload["precondition_digest"].as_str().unwrap(),&payload["adapter_id"].as_str().unwrap(),&payload["adapter_version"].as_str().unwrap(),&payload["audience"].as_str().unwrap(),&(payload["dispatch_generation"].as_i64().unwrap()),&(payload["fence"].as_i64().unwrap())
        ]).is_err());
        drop(retry_tx);

        let mut runner_intent = admission_intent.clone();
        let runner_action_id = format!("act-{}", fresh_id().unwrap());
        runner_intent["action_id"] = json!(runner_action_id);
        runner_intent["idempotency_key"] = json!(format!("proposal-{}", fresh_id().unwrap()));
        let cloudrun_sidecar_bin = std::env::var("VERAXIV_S06_T32_CLOUDRUN_SIDECAR_BIN").ok();
        let cloudrun_enabled = cloudrun_sidecar_bin.is_some();
        if cloudrun_enabled {
            runner_intent["action_type"] = json!("deploy.promote");
            runner_intent["normalizer_id"] = json!("gcp-cloud-run");
            runner_intent["resource"] = json!({
                "provider":"gcp","type":"cloud_run_service","project":"veraxiv-test",
                "region":"us-central1","service":"api-staging","environment":"staging"
            });
            runner_intent["parameters"] = json!({
                "image_digest":format!("sha256:{}","b".repeat(64)),
                "revision":"api-staging-00005-def",
                "traffic":[{"revision":"api-staging-00005-def","percent":100}],
                "expected_current_image":format!("us-docker.pkg.dev/veraxiv-test/app/api@sha256:{}","a".repeat(64)),
                "expected_generation":"4","expected_etag":"etag-4",
                "expected_serving_revision":"api-staging-00004-abc"
            });
        }
        let runner_action_digest = digest_action(&runner_intent).unwrap();
        let mut runner_decision = admission_decision.clone();
        runner_decision["decision_id"] = json!("decision-s07-runner");
        runner_decision["action_id"] = json!(runner_action_id);
        runner_decision["action_digest"] = json!(runner_action_digest);
        runner_decision["nonce"] = json!(URL_SAFE_NO_PAD.encode([43u8; 32]));
        if cloudrun_enabled {
            runner_decision["delegation_state_digest"] =
                json!(std::env::var("VERAXIV_S06_T32_CLOUDRUN_DELEGATION_DIGEST").unwrap());
            runner_decision["delegation_generation"] = json!(
                std::env::var("VERAXIV_S06_T32_CLOUDRUN_DELEGATION_GENERATION")
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
            );
        }
        let runner_decision_envelope: Value = serde_json::from_slice(
            &policy_signer
                .sign(&serde_json::to_vec(&runner_decision).unwrap(), now)
                .unwrap(),
        )
        .unwrap();
        if cloudrun_enabled {
            veraxiv_contracts::validate("action-intent", &runner_intent)
                .unwrap_or_else(|error| panic!("T32 Cloud Run intent schema failed: {error:?}"));
        }
        let runner_adapter = if cloudrun_enabled {
            AdapterBinding {
                adapter_id: "gcp-cloud-run".into(),
                version: "1.0".into(),
                audience: "veraxiv-cloudrun-adapter".into(),
            }
        } else {
            adapter.clone()
        };
        service
            .record_evaluated_action(
                &mut admission_identity,
                &admission_context,
                &runner_intent,
                &runner_decision_envelope,
                &runner_adapter,
            )
            .unwrap_or_else(|error| panic!("T32 runner action staging failed: {error:?}"));
        let runner_admission = service
            .admit(
                &mut admission_identity,
                &admission_context,
                &runner_action_id,
                &json!({"schema_version":"1.0","idempotency_key":"execute-s07-runner"}),
                AdmissionSigning {
                    signer: &execution_signer,
                    issuer: "execution-issuer",
                    key_id: "execution-key",
                    ttl_ms: 10_000,
                    p256_enabled: false,
                },
            )
            .unwrap();
        let temp_id = fresh_id().unwrap();
        let runner_dir = std::env::temp_dir().join(format!("v7-{}", &temp_id[..8]));
        fs::create_dir(&runner_dir).unwrap();
        fs::set_permissions(&runner_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let runner_socket = runner_dir.join("runner.sock");
        let runner_config = runner_dir.join("runner.json");
        let cloudrun_socket = runner_dir.join("cloudrun.sock");
        let cloudrun_result = runner_dir.join("cloudrun-result.json");
        let mut cloudrun_sidecar = if let Some(binary) = cloudrun_sidecar_bin.as_deref() {
            let mut child = Command::new(binary)
                .arg("-test.run=^TestT32CloudRunSidecarProcess$")
                .env("VERAXIV_T32_CLOUDRUN_SIDECAR_SOCKET", &cloudrun_socket)
                .env("VERAXIV_T32_CLOUDRUN_SIDECAR_RESULT", &cloudrun_result)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .map(TestProcess)
                .unwrap();
            for _ in 0..500 {
                if cloudrun_socket.exists() {
                    break;
                }
                if let Some(status) = child.try_wait().unwrap() {
                    let mut diagnostics = String::new();
                    if let Some(mut stderr) = child.stderr.take() {
                        let _ = stderr.read_to_string(&mut diagnostics);
                    }
                    panic!("Cloud Run sidecar exited before binding: {status}: {diagnostics}");
                }
                thread::sleep(Duration::from_millis(20));
            }
            assert!(
                cloudrun_socket.exists(),
                "private Cloud Run sidecar socket did not appear"
            );
            Some(child)
        } else {
            None
        };
        let mut runner_config_value = json!({"socket_path":runner_socket,"runtime_dsn":runtime_dsn,"tenant_id":tenant,"allowed_uids":[unsafe{libc::geteuid()}],"issuer":"execution-issuer","key_id":"execution-key","public_key_hex":execution_public_hex,"not_before":(now-chrono::Duration::minutes(5)).to_rfc3339(),"not_after":(now+chrono::Duration::hours(1)).to_rfc3339()});
        if cloudrun_enabled {
            runner_config_value["cloudrun_socket_path"] = json!(cloudrun_socket);
            runner_config_value["cloudrun"] = json!({"project":"veraxiv-test","region":"us-central1","service":"api-staging","environment":"staging","image_repository":"us-docker.pkg.dev/veraxiv-test/app/api"});
        }
        fs::write(
            &runner_config,
            serde_json::to_vec(&runner_config_value).unwrap(),
        )
        .unwrap();
        fs::set_permissions(&runner_config, fs::Permissions::from_mode(0o600)).unwrap();
        let runner_bin = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("veraxiv-runner");
        let mut runner = Command::new(&runner_bin)
            .arg(&runner_config)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map(TestProcess)
            .unwrap();
        for _ in 0..100 {
            if runner_socket.exists() {
                break;
            }
            if let Some(status) = runner.try_wait().unwrap() {
                let mut diagnostics = String::new();
                if let Some(mut stderr) = runner.stderr.take() {
                    let _ = stderr.read_to_string(&mut diagnostics);
                }
                panic!("runner exited before binding: {status}: {diagnostics}");
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            runner_socket.exists(),
            "private runner socket did not appear"
        );
        let dispatch_body =
            json!({"authorization_id":runner_admission.authorization_id}).to_string();
        let dispatch_request = format!(
            "POST /v1/dispatch HTTP/1.1\r\nHost: local\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{dispatch_body}",
            dispatch_body.len()
        );
        let mut dispatch_stream = UnixStream::connect(&runner_socket).unwrap();
        dispatch_stream
            .write_all(dispatch_request.as_bytes())
            .unwrap();
        dispatch_stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut dispatch_response = Vec::new();
        dispatch_stream.read_to_end(&mut dispatch_response).unwrap();
        let mut replay_stream = UnixStream::connect(&runner_socket).unwrap();
        replay_stream
            .write_all(dispatch_request.as_bytes())
            .unwrap();
        replay_stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut replay_response = Vec::new();
        replay_stream.read_to_end(&mut replay_response).unwrap();
        runner.kill().unwrap();
        runner.wait().unwrap();
        if let Some(mut sidecar) = cloudrun_sidecar.take() {
            let status = sidecar.wait().unwrap();
            assert!(
                status.success(),
                "private Cloud Run sidecar failed: {status}"
            );
        }
        let mut runner_diagnostics = String::new();
        if let Some(mut stderr) = runner.stderr.take() {
            let _ = stderr.read_to_string(&mut runner_diagnostics);
        }
        assert!(
            dispatch_response.starts_with(b"HTTP/1.1 200 OK"),
            "runner dispatch failed: {} {}",
            String::from_utf8_lossy(&dispatch_response),
            runner_diagnostics
        );
        assert!(
            replay_response.starts_with(b"HTTP/1.1 409 Conflict"),
            "runner must refuse consumed authorization replay"
        );
        let completed=Client::connect(&migrator_dsn,NoTls).unwrap().query_one("SELECT status,result FROM vrx_execution.dispatch_admissions WHERE tenant_id=$1 AND authorization_id=$2",&[&tenant,&runner_admission.authorization_id]).unwrap();
        assert_eq!(completed.get::<_, &str>(0), "COMPLETED");
        let result: Value = completed.get(1);
        if cloudrun_enabled {
            assert_eq!(result["target"], "cloud-run");
            assert_eq!(
                result["provider_result"]["revision"],
                "api-staging-00005-def"
            );
            let sidecar_result: Value =
                serde_json::from_slice(&fs::read(&cloudrun_result).unwrap()).unwrap();
            assert_eq!(sidecar_result["patches"], 1);
            assert_eq!(sidecar_result["service_reads"], 2);
            assert_eq!(sidecar_result["revision_reads"], 2);
            assert_eq!(sidecar_result["target"], "api-staging");
        } else {
            assert_eq!(result["target"], "local-conformance");
            let completed_local=Client::connect(&migrator_dsn,NoTls).unwrap().query_one("SELECT content_digest,last_action_id FROM vrx_execution.local_conformance_state WHERE tenant_id=$1 AND resource_id=$2",&[&tenant,&runner_intent["resource"]["id"].as_str().unwrap()]).unwrap();
            assert_eq!(
                completed_local.get::<_, &str>(0),
                runner_intent["parameters"]["content_digest"]
                    .as_str()
                    .unwrap()
            );
            assert_eq!(completed_local.get::<_, &str>(1), runner_action_id);
        }
        let receipt_state: String = Client::connect(&migrator_dsn, NoTls)
            .unwrap()
            .query_one(
                "SELECT status FROM vrx_execution.execution_receipt_outbox WHERE tenant_id=$1 AND authorization_id=$2",
                &[&tenant, &runner_admission.authorization_id],
            )
            .unwrap()
            .get(0);
        assert_eq!(
            receipt_state, "NOT_ISSUED",
            "terminal execution must create durable receipt work without fabricating signature or commitment"
        );
        let outbox_mutation = Client::connect(&migrator_dsn, NoTls)
            .unwrap()
            .execute(
                "UPDATE vrx_execution.execution_receipt_outbox SET status='COMMITTED',receipt_envelope='{}'::jsonb,commitment='{}'::jsonb,signed_at=clock_timestamp(),committed_at=clock_timestamp() WHERE tenant_id=$1 AND authorization_id=$2",
                &[&tenant, &runner_admission.authorization_id],
            );
        assert!(
            outbox_mutation.is_err(),
            "outbox must reject skipping signature and pending-commit states"
        );

        // Simulate process loss after durable admission consumption but before
        // target execution/terminal recording. The successor owns the tenant
        // advisory lease and must close the stale operation as unknown rather
        // than redispatching it.
        let mut crash_intent = runner_intent.clone();
        let crash_action_id = format!("act-{}", fresh_id().unwrap());
        crash_intent["action_id"] = json!(crash_action_id);
        crash_intent["idempotency_key"] = json!(format!("proposal-{}", fresh_id().unwrap()));
        let crash_action_digest = digest_action(&crash_intent).unwrap();
        let mut crash_decision = runner_decision.clone();
        crash_decision["decision_id"] = json!("decision-s07-crash-recovery");
        crash_decision["action_id"] = json!(crash_action_id);
        crash_decision["action_digest"] = json!(crash_action_digest);
        crash_decision["nonce"] = json!(URL_SAFE_NO_PAD.encode([44u8; 32]));
        let crash_envelope: Value = serde_json::from_slice(
            &policy_signer
                .sign(&serde_json::to_vec(&crash_decision).unwrap(), now)
                .unwrap(),
        )
        .unwrap();
        service
            .record_evaluated_action(
                &mut admission_identity,
                &admission_context,
                &crash_intent,
                &crash_envelope,
                &runner_adapter,
            )
            .unwrap();
        let crash_admission = service
            .admit(
                &mut admission_identity,
                &admission_context,
                &crash_action_id,
                &json!({"schema_version":"1.0","idempotency_key":"execute-s07-crash-recovery"}),
                AdmissionSigning {
                    signer: &execution_signer,
                    issuer: "execution-issuer",
                    key_id: "execution-key",
                    ttl_ms: 10_000,
                    p256_enabled: false,
                },
            )
            .unwrap();
        let crash_payload = &crash_admission.authorization_envelope["payload"];
        let mut crash_tx = runner_db.transaction().unwrap();
        crash_tx
            .query_one("SELECT set_config('veraxiv.tenant_id',$1,true)", &[&tenant])
            .unwrap();
        crash_tx
            .query_one("SELECT vrx_execution_private.consume_dispatch_admission($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)", &[&tenant,&crash_admission.authorization_id,&crash_payload["nonce"].as_str().unwrap(),&crash_payload["action_digest"].as_str().unwrap(),&crash_payload["decision_id"].as_str().unwrap(),&crash_payload["decision_digest"].as_str().unwrap(),&crash_payload["allowed_target_digest"].as_str().unwrap(),&crash_payload["precondition_digest"].as_str().unwrap(),&crash_payload["adapter_id"].as_str().unwrap(),&crash_payload["adapter_version"].as_str().unwrap(),&crash_payload["audience"].as_str().unwrap(),&crash_payload["dispatch_generation"].as_i64().unwrap(),&crash_payload["fence"].as_i64().unwrap()])
            .unwrap();
        crash_tx.commit().unwrap();

        let recovery_socket = runner_dir.join("recovery.sock");
        let recovery_config = runner_dir.join("recovery.json");
        let mut recovery: Value =
            serde_json::from_slice(&fs::read(&runner_config).unwrap()).unwrap();
        recovery["socket_path"] = json!(recovery_socket);
        fs::write(&recovery_config, serde_json::to_vec(&recovery).unwrap()).unwrap();
        fs::set_permissions(&recovery_config, fs::Permissions::from_mode(0o600)).unwrap();
        let mut successor = Command::new(&runner_bin)
            .arg(&recovery_config)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map(TestProcess)
            .unwrap();
        for _ in 0..100 {
            if recovery_socket.exists() {
                break;
            }
            if let Some(status) = successor.try_wait().unwrap() {
                let mut diagnostics = String::new();
                if let Some(mut stderr) = successor.stderr.take() {
                    let _ = stderr.read_to_string(&mut diagnostics);
                }
                panic!("successor runner exited before binding: {status}: {diagnostics}");
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            recovery_socket.exists(),
            "successor runner did not acquire its lease"
        );
        successor.kill().unwrap();
        successor.wait().unwrap();
        let recovered = Client::connect(&migrator_dsn, NoTls)
            .unwrap()
            .query_one(
                "SELECT d.status,d.result,e.event_type FROM vrx_execution.dispatch_admissions d JOIN vrx_execution.events e ON e.tenant_id=d.tenant_id AND e.event_id=d.authorization_id || ':terminal' WHERE d.tenant_id=$1 AND d.authorization_id=$2",
                &[&tenant, &crash_admission.authorization_id],
            )
            .unwrap();
        assert_eq!(recovered.get::<_, &str>("status"), "OUTCOME_UNKNOWN");
        assert_eq!(
            recovered.get::<_, &str>("event_type"),
            "execution.outcome_unknown"
        );
        assert_eq!(
            recovered.get::<_, Value>("result")["reason_code"],
            "runner_restart_after_consumption"
        );
        assert!(recovered.get::<_, Value>("result")["reconciled"].is_null());
        let recovered_receipt_state: String = Client::connect(&migrator_dsn, NoTls)
            .unwrap()
            .query_one(
                "SELECT status FROM vrx_execution.execution_receipt_outbox WHERE tenant_id=$1 AND authorization_id=$2",
                &[&tenant, &crash_admission.authorization_id],
            )
            .unwrap()
            .get(0);
        assert_eq!(
            recovered_receipt_state, "NOT_ISSUED",
            "restart recovery must preserve receipt work marked as outcome unknown"
        );

        // Exercise the durable receipt worker against the same disposable DB
        // and the actual private-socket transparency service. First point the
        // worker at a missing socket to prove the signed bytes survive an
        // outage as COMMITMENT_PENDING; then retry through logd and verify the
        // checkpoint/inclusion independently before COMMITTED.
        let receipt_worker = std::env::var("VERAXIV_S07_RECEIPT_WORKER_BIN").unwrap();
        let logd_bin = std::env::var("VERAXIV_S11_LOGD_BIN").unwrap();
        // The worker deliberately refuses aliased private paths. On macOS the
        // system temp directory may be /var while its canonical parent is
        // /private/var; provide the real path rather than relaxing that guard.
        let receipt_dir = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("receipt-{}", &fresh_id().unwrap()[..8]));
        fs::create_dir(&receipt_dir).unwrap();
        fs::set_permissions(&receipt_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let log_socket = receipt_dir.join("logd.sock");
        let log_config_path = receipt_dir.join("logd.json");
        let worker_config_path = receipt_dir.join("worker.json");
        let checkpoint_seed_path = receipt_dir.join("checkpoint.seed");
        let receipt_seed_path = receipt_dir.join("receipt.seed");
        let checkpoint_secret = SigningKey::from_bytes(&[61_u8; 32]);
        let receipt_secret = SigningKey::from_bytes(&[62_u8; 32]);
        fs::write(&checkpoint_seed_path, [61_u8; 32]).unwrap();
        fs::write(&receipt_seed_path, [62_u8; 32]).unwrap();
        fs::set_permissions(&checkpoint_seed_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&receipt_seed_path, fs::Permissions::from_mode(0o600)).unwrap();
        let key_start = now - chrono::Duration::minutes(5);
        let key_end = now + chrono::Duration::hours(1);
        let key_time = |value: DateTime<Utc>| value.to_rfc3339_opts(SecondsFormat::Millis, true);
        let receipt_public_hex = hex_bytes(receipt_secret.verifying_key().as_bytes());
        let checkpoint_public_hex = hex_bytes(checkpoint_secret.verifying_key().as_bytes());
        let log_config = json!({
            "socket_path":log_socket,"runtime_dsn":migrator_dsn,"tenant_id":tenant,"log_id":"s07-receipt-log",
            "issuer":"s07-log-issuer","checkpoint_key_id":"s07-log-key","checkpoint_seed_file":checkpoint_seed_path,
            "not_before":key_time(key_start),"not_after":key_time(key_end),
            "receipt_keys":[{"issuer":"s07-receipt-issuer","key_id":"s07-receipt-key","algorithm":"Ed25519",
                "public_key_hex":receipt_public_hex,"not_before":key_time(key_start),"not_after":key_time(key_end)}]
        });
        fs::write(&log_config_path, serde_json::to_vec(&log_config).unwrap()).unwrap();
        fs::set_permissions(&log_config_path, fs::Permissions::from_mode(0o600)).unwrap();
        let worker_config = json!({
            "runtime_dsn":migrator_dsn,"tenant_id":tenant,"issuer":"s07-receipt-issuer","key_id":"s07-receipt-key",
            "seed_file":receipt_seed_path,"not_before":key_time(key_start),"not_after":key_time(key_end),
            "log_socket_path":receipt_dir.join("not-running.sock"),"log_id":"s07-receipt-log",
            "checkpoint_issuer":"s07-log-issuer","checkpoint_key_id":"s07-log-key",
            "checkpoint_public_key_hex":checkpoint_public_hex,"checkpoint_not_before":key_time(key_start),"checkpoint_not_after":key_time(key_end),
            "max_batch":16
        });
        fs::write(
            &worker_config_path,
            serde_json::to_vec(&worker_config).unwrap(),
        )
        .unwrap();
        fs::set_permissions(&worker_config_path, fs::Permissions::from_mode(0o600)).unwrap();
        let outage = Command::new(&receipt_worker)
            .arg(&worker_config_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert!(
            !outage.status.success(),
            "worker must report a log outage rather than claim commitment: {}",
            String::from_utf8_lossy(&outage.stderr)
        );
        let pending = Client::connect(&migrator_dsn, NoTls).unwrap().query_one(
            "SELECT status,receipt_envelope IS NOT NULL FROM vrx_execution.execution_receipt_outbox WHERE tenant_id=$1 ORDER BY created_at,authorization_id LIMIT 1",
            &[&tenant],
        ).unwrap();
        assert_eq!(
            pending.get::<_, &str>(0),
            "COMMITMENT_PENDING",
            "receipt worker did not persist its signed/retryable stage: {}",
            String::from_utf8_lossy(&outage.stderr)
        );
        assert!(
            pending.get::<_, bool>(1),
            "receipt signature must be durable before the network append attempt"
        );

        let mut logd = Command::new(&logd_bin)
            .arg(&log_config_path)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map(TestProcess)
            .unwrap();
        for _ in 0..100 {
            if log_socket.exists() {
                break;
            }
            if let Some(status) = logd.try_wait().unwrap() {
                let mut diagnostic = String::new();
                if let Some(mut stderr) = logd.stderr.take() {
                    let _ = stderr.read_to_string(&mut diagnostic);
                }
                panic!("logd exited before binding: {status}: {diagnostic}");
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            log_socket.exists(),
            "private receipt log socket did not appear"
        );
        let mut worker_config: Value =
            serde_json::from_slice(&fs::read(&worker_config_path).unwrap()).unwrap();
        worker_config["log_socket_path"] = json!(log_socket);
        fs::write(
            &worker_config_path,
            serde_json::to_vec(&worker_config).unwrap(),
        )
        .unwrap();
        fs::set_permissions(&worker_config_path, fs::Permissions::from_mode(0o600)).unwrap();
        let committed = Command::new(&receipt_worker)
            .arg(&worker_config_path)
            .output()
            .unwrap();
        assert!(
            committed.status.success(),
            "receipt worker failed: {}",
            String::from_utf8_lossy(&committed.stderr)
        );
        // Assert the exact completed and restart-unknown authorizations created
        // by this scenario, including their one-to-one log commitments.
        let receipt_counts=Client::connect(&migrator_dsn,NoTls).unwrap().query_one(
            "SELECT (SELECT count(*) FROM vrx_execution.execution_receipt_outbox WHERE tenant_id=$1 AND authorization_id IN ($2,$3,$4) AND status='COMMITTED'),(SELECT count(*) FROM vrx_log.entries WHERE tenant_id=$1 AND log_id='s07-receipt-log' AND receipt_id IN ($2,$3,$4))",
            &[&tenant,&admitted.authorization_id,&runner_admission.authorization_id,&crash_admission.authorization_id],
        ).unwrap();
        assert_eq!(
            receipt_counts.get::<_, i64>(0),
            3,
            "each completed or restart-unknown action created by this scenario must receive a commitment"
        );
        assert_eq!(
            receipt_counts.get::<_, i64>(1),
            3,
            "each signed receipt created by this scenario must be appended exactly once"
        );
        let idempotent = Command::new(&receipt_worker)
            .arg(&worker_config_path)
            .output()
            .unwrap();
        assert!(idempotent.status.success());
        let after_retry=Client::connect(&migrator_dsn,NoTls).unwrap().query_one(
            "SELECT (SELECT count(*) FROM vrx_execution.execution_receipt_outbox WHERE tenant_id=$1 AND authorization_id IN ($2,$3,$4) AND status='COMMITTED'),(SELECT count(*) FROM vrx_log.entries WHERE tenant_id=$1 AND log_id='s07-receipt-log' AND receipt_id IN ($2,$3,$4))",
            &[&tenant,&admitted.authorization_id,&runner_admission.authorization_id,&crash_admission.authorization_id],
        ).unwrap();
        assert_eq!(after_retry.get::<_, i64>(0), 3);
        assert_eq!(
            after_retry.get::<_, i64>(1),
            3,
            "draining committed work again must not append another receipt"
        );
        logd.kill().unwrap();
        logd.wait().unwrap();
        fs::remove_dir_all(receipt_dir).unwrap();
        assert!(fs::read_to_string(&recovery_config).is_ok());
        fs::remove_file(recovery_socket).unwrap();
        fs::remove_file(recovery_config).unwrap();
        fs::remove_file(runner_socket).unwrap();
        fs::remove_file(runner_config).unwrap();
        if cloudrun_enabled {
            if cloudrun_socket.exists() {
                fs::remove_file(cloudrun_socket).unwrap();
            }
            fs::remove_file(cloudrun_result).unwrap();
        }
        fs::remove_dir(runner_dir).unwrap();
    }
}

#[cfg(test)]
mod application_secret_admission_tests {
    use super::*;
    fn intent() -> Value {
        json!({"action_id":"read-a","action_type":"secret.read","principal_id":"principal-a",
        "resource":{"provider":"veraxiv_private","type":"application_secret","namespace":"workspace-data","secret_id":"secret-a","environment":"sandbox"},
        "parameters":{"purpose":"ticket-context","version_id":format!("sv-{}","a".repeat(32)),"recipient_principal_id":"principal-a"},
        "task_refs":[{"id":"ticket-a"}],"delegation_chain":[{"id":"grant-a"}]})
    }
    #[test]
    fn ordinary_metadata_admission_refuses_secret_reads() {
        assert_eq!(
            AdmissionDelivery::Metadata.check(&intent()),
            Err(Error::Forbidden)
        );
        assert!(
            AdmissionDelivery::Metadata
                .check(&json!({"action_type":"local.conformance"}))
                .is_ok()
        );
    }
    #[test]
    fn original_secret_channel_refuses_every_other_action_class() {
        for kind in [
            "deploy.create",
            "database.write",
            "artifact.publish",
            "local.conformance",
            "",
        ] {
            assert_eq!(
                AdmissionDelivery::OriginalWorkloadSecret.check(&json!({"action_type":kind})),
                Err(Error::Forbidden)
            );
        }
        assert!(
            AdmissionDelivery::OriginalWorkloadSecret
                .check(&intent())
                .is_ok()
        );
        assert_eq!(
            AdmissionDelivery::OriginalWorkloadSecret.check(&json!({})),
            Err(Error::Request)
        );
    }
    #[test]
    fn secret_admission_facts_bind_all_exact_constraint_fields_and_resource() {
        let a = intent();
        let (leaf, facts) =
            delegation_action_facts(&a, &format!("sha256:{}", "b".repeat(64))).unwrap();
        assert_eq!(leaf, "grant-a");
        assert_eq!(facts["secret_purpose"], "ticket-context");
        assert_eq!(facts["secret_version"], a["parameters"]["version_id"]);
        assert_eq!(facts["secret_recipient"], "principal-a");
        veraxiv_contracts::validate("delegation-action-facts", &facts).unwrap();
        let mut changed = a.clone();
        changed["resource"]["secret_id"] = json!("secret-b");
        assert_ne!(
            facts["resource_id"],
            delegation_action_facts(&changed, &format!("sha256:{}", "b".repeat(64)))
                .unwrap()
                .1["resource_id"]
        );
    }
    #[test]
    fn secret_admission_cannot_delegate_delivery_to_a_body_recipient() {
        for value in [json!("other-principal"), Value::Null, json!(7)] {
            let mut a = intent();
            a["parameters"]["recipient_principal_id"] = value;
            assert_eq!(
                delegation_action_facts(&a, &format!("sha256:{}", "b".repeat(64))),
                Err(Error::Forbidden)
            );
        }
    }
    #[test]
    fn missing_purpose_or_version_cannot_become_valid_admission_facts() {
        for field in ["purpose", "version_id"] {
            let mut a = intent();
            a["parameters"].as_object_mut().unwrap().remove(field);
            assert!(delegation_action_facts(&a, &format!("sha256:{}", "b".repeat(64))).is_err());
        }
    }
}

pub mod github_merge_admission;
pub mod github_merge_configuration;
pub mod github_merge_dispatch;
pub mod github_merge_evidence;
pub mod github_merge_history;
pub mod github_merge_observation;
pub mod github_merge_reconciliation;
