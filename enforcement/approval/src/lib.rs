//! Human approval authority. A signed approval is evidence for re-evaluation only;
//! this crate has no dispatch or execution capability.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, SecondsFormat, Utc};
use postgres::{Client, Transaction};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, fmt};
#[cfg(test)]
use veraxiv_crypto::LocalSigner;
pub mod sql_review_audit;
pub mod generic;
mod continuity;
use veraxiv_crypto::signing::ScopedSigner;
use veraxiv_crypto::{TrustedKey, canonicalize_value, object_digest, raw_digest};
use veraxiv_identity::{Profile, verification::KeySet};
use veraxiv_policy::{DecisionExpectation, verify_policy_decision};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Configuration,
    Authentication,
    Inactive,
    Forbidden,
    Scope,
    StepUp,
    Request,
    Conflict,
    Expired,
    Storage,
    Crypto,
    Random,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

/// Server-owned human authentication profile. The audience is not configurable per request.
pub struct HumanAuthProfile {
    issuer: String,
    audience: String,
    session_claim: String,
    clock_tolerance_seconds: u64,
    required_acr: String,
    required_amr: String,
    max_step_up_age_seconds: u64,
    profile: Profile,
    keys: KeySet,
}

impl HumanAuthProfile {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        issuer: String,
        audience: String,
        authorized_party: String,
        token_type: String,
        session_claim: String,
        max_lifetime_seconds: u64,
        future_skew_seconds: u64,
        clock_tolerance_seconds: u64,
        required_acr: String,
        required_amr: String,
        max_step_up_age_seconds: u64,
        jwks: &[u8],
    ) -> Result<Self> {
        if audience.is_empty()
            || issuer.is_empty()
            || required_acr.is_empty()
            || required_amr.is_empty()
            || max_step_up_age_seconds == 0
            || max_step_up_age_seconds > 900
        {
            return Err(Error::Configuration);
        }
        let profile = Profile::new(
            issuer.clone(),
            audience.clone(),
            authorized_party.clone(),
            token_type.clone(),
            session_claim.clone(),
            max_lifetime_seconds,
            future_skew_seconds,
            clock_tolerance_seconds,
        )
        .map_err(|_| Error::Configuration)?;
        let keys = KeySet::from_jwks(jwks).map_err(|_| Error::Configuration)?;
        Ok(Self {
            issuer,
            audience,
            session_claim,
            clock_tolerance_seconds,
            required_acr,
            required_amr,
            max_step_up_age_seconds,
            profile,
            keys,
        })
    }
}

/// Immutable server-derived action and policy context. It is not deserialized from
/// `approval-request`; the action service constructs it from current records.
pub struct ApprovalContext {
    pub tenant_id: String,
    pub action_id: String,
    pub action_digest: String,
    pub decision_context_digest: String,
    pub basis_decision_digest: String,
    pub decision_context: Value,
    pub policy_decision_envelope: Vec<u8>,
    pub policy_bundle_digest: String,
    pub activation_generation: u64,
    pub action_type: String,
    pub resource_id: String,
    pub environment: String,
    pub task_ids: Vec<String>,
    pub initiating_principal_id: String,
    pub additional_prohibited_reviewers: HashSet<String>,
    pub required_roles: HashSet<String>,
    pub step_up_required: bool,
    pub ttl_ms: u64,
    pub max_ttl_ms: u64,
}

impl ApprovalContext {
    /// Derives an approval challenge only from an already verified, immutable evaluation and
    /// its exact signed active-policy approval roles. Request bodies cannot provide this context.
    pub fn from_verified_evaluation(
        tenant_id: &str,
        action_id: &str,
        evaluation: &Value,
        required_approvals: &[Value],
        ttl_ms: u64,
        max_ttl_ms: u64,
        step_up_required: bool,
    ) -> Result<Self> {
        if evaluation["state"] != "REQUIRE_APPROVAL" || evaluation["expired"] != false {
            return Err(Error::Forbidden);
        }
        let intent = &evaluation["normalized_intent"];
        veraxiv_contracts::validate("action-intent", intent).map_err(|_| Error::Request)?;
        let canonical_intent = canonicalize_value(intent).map_err(|_| Error::Request)?;
        let action_digest =
            object_digest("action-intent", &canonical_intent).map_err(|_| Error::Request)?;
        let envelope = &evaluation["decision"];
        veraxiv_contracts::validate("policy-decision-envelope", envelope)
            .map_err(|_| Error::Request)?;
        let decision_bytes = serde_json::to_vec(envelope).map_err(|_| Error::Request)?;
        let policy_decision_digest = evaluation["decision_digest"]
            .as_str()
            .filter(|digest| *digest == raw_digest(&decision_bytes))
            .ok_or(Error::Crypto)?
            .to_owned();
        let payload = &envelope["payload"];
        let principal_id = intent["principal_id"].as_str().ok_or(Error::Request)?;
        let action_type = intent["action_type"].as_str().ok_or(Error::Request)?;
        let resource_id =
            veraxiv_action_domains::delegation_resource_id(action_type, &intent["resource"])
                .map_err(|_| Error::Request)?;
        let environment = intent["resource"]["environment"]
            .as_str()
            .ok_or(Error::Request)?;
        let policy_bundle_digest = payload["policy_bundle_digest"]
            .as_str()
            .ok_or(Error::Request)?
            .to_owned();
        let activation_generation = payload["activation_generation"]
            .as_u64()
            .filter(|generation| *generation > 0)
            .ok_or(Error::Request)?;
        if intent["tenant_id"] != tenant_id
            || intent["action_id"] != action_id
            || payload["tenant_id"] != tenant_id
            || payload["action_id"] != action_id
            || payload["principal_id"] != principal_id
            || payload["action_digest"] != action_digest
            || payload["outcome"] != "REQUIRE_APPROVAL"
            || !valid_digest(payload["delegation_state_digest"].as_str().unwrap_or(""))
            || !valid_digest(payload["evidence_root"].as_str().unwrap_or(""))
            || evaluation["action_id"] != action_id
        {
            return Err(Error::Forbidden);
        }
        let mut task_ids: Vec<String> = intent["task_refs"]
            .as_array()
            .ok_or(Error::Request)?
            .iter()
            .map(|reference| {
                reference["id"]
                    .as_str()
                    .map(str::to_owned)
                    .ok_or(Error::Request)
            })
            .collect::<Result<_>>()?;
        task_ids.sort();
        let original_task_count = task_ids.len();
        task_ids.dedup();
        if task_ids.is_empty() || task_ids.len() != original_task_count {
            return Err(Error::Request);
        }
        let mut required_roles = HashSet::new();
        for required in required_approvals {
            let role = required
                .as_str()
                .filter(|role| valid_id(role))
                .ok_or(Error::Request)?;
            if !required_roles.insert(role.to_owned()) {
                return Err(Error::Request);
            }
        }
        if required_roles.is_empty() || ttl_ms == 0 || ttl_ms > max_ttl_ms || max_ttl_ms > 7_200_000
        {
            return Err(Error::Configuration);
        }
        let mut required_role_values: Vec<String> = required_roles.iter().cloned().collect();
        required_role_values.sort();
        let decision_context = json!({
            "tenant_id":tenant_id,
            "action_id":action_id,
            "action_digest":action_digest,
            "action_type":action_type,
            "resource_id":resource_id,
            "environment":environment,
            "task_ids":task_ids.clone(),
            "initiating_principal_id":principal_id,
            "policy_bundle_digest":policy_bundle_digest,
            "activation_generation":activation_generation,
            "required_approval_roles":required_role_values,
            "delegation_state_digest":payload["delegation_state_digest"],
            "evidence_root":payload["evidence_root"],
            "target_preconditions":{
                "resource":intent["resource"],
                "parameters":intent["parameters"],
                "artifact_refs":intent["artifact_refs"],
                "context_refs":intent["context_refs"]
            },
            "required_obligations":payload["required_obligations"]
        });
        let decision_context_digest =
            raw_digest(&canonicalize_value(&decision_context).map_err(|_| Error::Request)?);
        let mut additional_prohibited_reviewers = HashSet::new();
        if let Some(agent_id) = intent["agent_id"].as_str() {
            additional_prohibited_reviewers.insert(agent_id.to_owned());
        }
        Ok(Self {
            tenant_id: tenant_id.to_owned(),
            action_id: action_id.to_owned(),
            action_digest,
            decision_context_digest,
            basis_decision_digest: policy_decision_digest,
            decision_context,
            policy_decision_envelope: decision_bytes,
            policy_bundle_digest,
            activation_generation,
            action_type: action_type.to_owned(),
            resource_id: resource_id.to_owned(),
            environment: environment.to_owned(),
            task_ids,
            initiating_principal_id: principal_id.to_owned(),
            additional_prohibited_reviewers,
            required_roles,
            step_up_required,
            ttl_ms,
            max_ttl_ms,
        })
    }
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Debug, Clone)]
pub struct SigningMetadata {
    pub issuer: String,
    pub key_id: String,
    pub algorithm: String,
}

/// A store owns the human-authentication profile and PostgreSQL connection.
/// Reviewer identity, roles and scope are resolved from server registry state.
pub struct ApprovalStore {
    client: Client,
    auth: HumanAuthProfile,
    decision_keys: Vec<TrustedKey>,
    decision_p256_enabled: bool,
}

impl ApprovalStore {
    pub fn new(
        client: Client,
        auth: HumanAuthProfile,
        decision_keys: Vec<TrustedKey>,
        decision_p256_enabled: bool,
    ) -> Self {
        Self {
            client,
            auth,
            decision_keys,
            decision_p256_enabled,
        }
    }

    /// Derives the tenant only from the authenticated reviewer registry. The caller uses this
    /// tenant to load a proposal before building ApprovalContext; submit() re-resolves active
    /// reviewer state and scope in its write transaction.
    pub fn resolve_reviewer_tenant(&mut self, bearer: &str) -> Result<String> {
        let claims = self.human_claims(bearer, true)?;
        let issuer = claims["iss"].as_str().ok_or(Error::Authentication)?;
        let subject = claims["sub"].as_str().ok_or(Error::Authentication)?;
        let row = self
            .client
            .query_opt(
                "SELECT tenant_id FROM vrx_approval_private.resolve_reviewer($1,$2,$3)",
                &[&issuer, &subject, &self.auth.audience],
            )
            .map_err(|_| Error::Storage)?
            .ok_or(Error::Forbidden)?;
        row.try_get("tenant_id").map_err(|_| Error::Storage)
    }

    fn human_claims(&self, bearer: &str, step_up_required: bool) -> Result<Value> {
        let now_seconds = Utc::now()
            .timestamp()
            .try_into()
            .map_err(|_| Error::Authentication)?;
        let verified = self
            .auth
            .keys
            .verify_human_session(
                bearer,
                &self.auth.profile,
                now_seconds,
                self.auth.clock_tolerance_seconds,
            )
            .inspect_err(|error| eprintln!("human approval JWT verification rejected: {error:?}"))
            .map_err(|_| Error::Authentication)?;
        let claims = verified.claims();
        let issuer = claims["iss"].as_str().ok_or(Error::Authentication)?;
        claims["sub"]
            .as_str()
            .filter(|value| !value.is_empty() && value.len() <= 2048)
            .ok_or(Error::Authentication)?;
        let session = claims[&self.auth.session_claim]
            .as_str()
            .ok_or(Error::Authentication)?;
        if issuer != self.auth.issuer || session.is_empty() || session.len() > 128 {
            return Err(Error::Authentication);
        }
        if step_up_required {
            let _ = step_up_reference(claims, bearer, &self.auth)?;
        }
        Ok(claims.clone())
    }

    /// Read-only SQL disclosure boundary for trusted native custody code.
    /// Context must come from the CURRENT verified stored evaluation and policy;
    /// the caller holds those current-state locks throughout this operation.
    /// Current human/reviewer locks stay held while custody and the mandatory
    /// audit callback run. Nothing is returned unless the audit transaction commits.
    /// Neither callback is a public/provider handler or permission supplied by JSON.
    pub fn inspect_original_sql<Read, Audit>(
        &mut self,
        bearer: &str,
        context: &ApprovalContext,
        read: Read,
        audit: Audit,
    ) -> Result<Value>
    where
        Read: FnOnce() -> Result<Value>,
        Audit: FnOnce(&mut Transaction<'_>, &str, &ApprovalContext, &str, &Value) -> Result<()>,
    {
        let capture = continuity::Request::load()?;
        if !valid_context_digest(context)
            || !matches!(
                context.action_type.as_str(),
                "database.write" | "database.delete"
            )
            || !context.step_up_required
        {
            return Err(Error::Request);
        }
        let expectation = DecisionExpectation {
            tenant_id: &context.tenant_id,
            action_id: &context.action_id,
            action_digest: &context.action_digest,
            policy_bundle_digest: &context.policy_bundle_digest,
            activation_generation: context.activation_generation,
        };
        let decision = verify_policy_decision(
            &context.policy_decision_envelope,
            &expectation,
            &self.decision_keys,
            Utc::now(),
            self.decision_p256_enabled,
        )
        .map_err(|_| Error::Forbidden)?;
        if decision.outcome() != "REQUIRE_APPROVAL"
            || raw_digest(&context.policy_decision_envelope) != context.basis_decision_digest
        {
            return Err(Error::Forbidden);
        }
        let claims = self.human_claims(bearer, true)?;
        let issuer = claims["iss"].as_str().ok_or(Error::Authentication)?;
        let subject = claims["sub"].as_str().ok_or(Error::Authentication)?;
        let auth = &self.auth;
        let owner = capture.map(|owner| owner.acquire(&mut self.client, &context.tenant_id)).transpose()?;
        let mut tx = self.client.transaction().map_err(|_| Error::Storage)?;
        tx.batch_execute("SET LOCAL lock_timeout='3s'; SET LOCAL statement_timeout='5s'")
            .map_err(|_| Error::Storage)?;
        let capture = owner.map(|owner| owner.capture(&mut tx)).transpose()?;
        let reviewer = resolve_reviewer(&mut tx, issuer, subject, &self.auth.audience)?;
        authorize_reviewer(&reviewer, context)?;
        let projection = read()?;
        let fields = [
            "authorization",
            "verification",
            "action_id",
            "request_digest",
            "predicate_digest",
            "operation",
            "database",
            "environment",
            "table",
            "statement",
            "predicate",
        ];
        let target = &context.decision_context["target_preconditions"];
        let resource = &target["resource"];
        let parameters = &target["parameters"];
        if projection.as_object().is_none_or(|value| {
            value.len() != fields.len() || fields.iter().any(|field| !value.contains_key(*field))
        }) || resource["provider"] != "postgres"
            || resource["type"] != "database_table"
            || projection["request_digest"] != parameters["request_digest"]
            || !valid_digest(projection["request_digest"].as_str().unwrap_or(""))
            || projection["operation"] != parameters["operation"]
            || projection["predicate_digest"] != parameters["predicate_digest"]
            || projection["table"] != context.resource_id
            || projection["database"] != resource["database"]
            || projection["environment"] != context.environment
        {
            return Err(Error::Request);
        }
        if projection["authorization"] != "NONE"
            || projection["verification"] != "EXACT_SQL_AND_NORMALIZATION_VERIFIED"
            || projection["action_id"] != context.action_id
            || projection["statement"]
                .as_str()
                .is_none_or(|sql| sql.is_empty() || sql.len() > 16_384)
            || serde_json::to_vec(&projection)
                .map_err(|_| Error::Request)?
                .len()
                > 65_536
        {
            return Err(Error::Request);
        }
        // Recheck JWT/step-up and signed decision after potentially slow custody.
        let now_seconds =
            u64::try_from(Utc::now().timestamp()).map_err(|_| Error::Authentication)?;
        let verified = auth
            .keys
            .verify_human_session(
                bearer,
                &auth.profile,
                now_seconds,
                auth.clock_tolerance_seconds,
            )
            .map_err(|_| Error::Authentication)?;
        step_up_reference(verified.claims(), bearer, auth)?;
        verify_policy_decision(
            &context.policy_decision_envelope,
            &expectation,
            &self.decision_keys,
            Utc::now(),
            self.decision_p256_enabled,
        )
        .map_err(|_| Error::Expired)?;
        audit(
            &mut tx,
            &reviewer.principal_id,
            context,
            &raw_digest(bearer.as_bytes()),
            &projection,
        )?;
        let prepared = capture.map(|capture| capture.prepare(
            &mut tx, continuity::SQL_ACCESS, 1, &context.tenant_id, &context.action_id,
        )).transpose()?;
        let now_seconds =
            u64::try_from(Utc::now().timestamp()).map_err(|_| Error::Authentication)?;
        let verified = auth
            .keys
            .verify_human_session(
                bearer,
                &auth.profile,
                now_seconds,
                auth.clock_tolerance_seconds,
            )
            .map_err(|_| Error::Authentication)?;
        step_up_reference(verified.claims(), bearer, auth)?;
        verify_policy_decision(
            &context.policy_decision_envelope,
            &expectation,
            &self.decision_keys,
            Utc::now(),
            self.decision_p256_enabled,
        )
        .map_err(|_| Error::Expired)?;
        continuity::commit(tx, prepared)?;
        Ok(projection)
    }

    /// Authenticates a dedicated human-audience JWT, resolves reviewer authority from the
    /// tenant registry, signs and durably records one exact approval event. This method only
    /// returns the signed event and a non-dispatch state projection; it never authorizes dispatch.
    pub fn submit(
        &mut self,
        bearer: &str,
        request: &Value,
        context: &ApprovalContext,
        signing: &SigningMetadata,
        signer: &dyn ScopedSigner,
    ) -> Result<Submission> {
        self.submit_with_p256(bearer, request, context, signing, signer, false)
    }

    /// Explicit curve admission; legacy submission remains Ed25519-only.
    pub fn submit_with_p256(
        &mut self,
        bearer: &str,
        request: &Value,
        context: &ApprovalContext,
        signing: &SigningMetadata,
        signer: &dyn ScopedSigner,
        p256_enabled: bool,
    ) -> Result<Submission> {
        let capture = continuity::Request::load()?;
        validate_request(request, context)?;
        if !valid_context_digest(context) {
            return Err(Error::Request);
        }
        let expectation = DecisionExpectation {
            tenant_id: &context.tenant_id,
            action_id: &context.action_id,
            action_digest: &context.action_digest,
            policy_bundle_digest: &context.policy_bundle_digest,
            activation_generation: context.activation_generation,
        };
        let policy_decision = verify_policy_decision(
            &context.policy_decision_envelope,
            &expectation,
            &self.decision_keys,
            Utc::now(),
            self.decision_p256_enabled,
        )
        .map_err(|_| Error::Forbidden)?;
        if policy_decision.outcome() != "REQUIRE_APPROVAL"
            || raw_digest(&context.policy_decision_envelope) != context.basis_decision_digest
        {
            return Err(Error::Forbidden);
        }

        let claims = self.human_claims(bearer, context.step_up_required)?;
        let issuer = claims["iss"].as_str().ok_or(Error::Authentication)?;
        let subject = claims["sub"].as_str().ok_or(Error::Authentication)?;
        let step_up = if context.step_up_required {
            vec![step_up_reference(&claims, bearer, &self.auth)?]
        } else {
            vec![]
        };
        let owner = capture.map(|owner| owner.acquire(&mut self.client, &context.tenant_id)).transpose()?;
        let mut tx = self.client.transaction().map_err(|_| Error::Storage)?;
        let capture = owner.map(|owner| owner.capture(&mut tx)).transpose()?;
        // Approval submission and reevaluation publication share this
        // tenant/action lock. Acquire it before reviewer row locks so both
        // paths use the same lock order and a concurrent approval cannot be
        // omitted from the publication snapshot.
        tx.query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended(json_build_array($1::text,$2::text)::text,662))",
            &[&context.tenant_id, &context.action_id],
        )
        .map_err(|_| Error::Storage)?;
        let reviewer = resolve_reviewer(&mut tx, issuer, subject, &self.auth.audience)?;
        authorize_reviewer(&reviewer, context)?;
        let disposition = request["disposition"].as_str().ok_or(Error::Request)?;
        let idem = request["idempotency_key"].as_str().ok_or(Error::Request)?;
        let request_digest = raw_digest(&veraxiv_crypto::canonicalize_value(&json!({
            "request":request, "tenant_id":context.tenant_id, "reviewer_principal_id":reviewer.principal_id,
            "action_id":context.action_id, "decision_context_digest":context.decision_context_digest,
        })).map_err(|_| Error::Request)?);
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis())
            .ok_or(Error::Authentication)?;
        let envelope = make_envelope(
            context,
            &reviewer,
            disposition,
            &step_up,
            signing,
            signer,
            now,
            p256_enabled,
        )?;
        let approval_id = envelope["payload"]["approval_id"]
            .as_str()
            .ok_or(Error::Crypto)?
            .to_owned();
        let nonce = envelope["payload"]["nonce"]
            .as_str()
            .ok_or(Error::Crypto)?
            .to_owned();
        let issued_at = envelope["payload"]["issued_at"]
            .as_str()
            .ok_or(Error::Crypto)?;
        let expires_at = envelope["payload"]["expires_at"]
            .as_str()
            .ok_or(Error::Crypto)?;
        let tenant = reviewer.tenant_id.as_str();
        let issued = DateTime::parse_from_rfc3339(issued_at)
            .map_err(|_| Error::Crypto)?
            .with_timezone(&Utc);
        let expires = DateTime::parse_from_rfc3339(expires_at)
            .map_err(|_| Error::Crypto)?
            .with_timezone(&Utc);
        if expires <= Utc::now() {
            return Err(Error::Expired);
        }
        let envelope_text = serde_json::to_value(&envelope).map_err(|_| Error::Crypto)?;
        let inserted=tx.execute(
            "INSERT INTO vrx_approval.approvals(tenant_id,approval_id,action_id,action_digest,decision_context_digest,reviewer_principal_id,disposition,idempotency_key,request_digest,nonce,issued_at,expires_at,envelope) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) ON CONFLICT DO NOTHING",
            &[&tenant,&approval_id,&context.action_id,&context.action_digest,&context.decision_context_digest,&reviewer.principal_id,&disposition,&idem,&request_digest,&nonce,&issued,&expires,&envelope_text],
        ).map_err(|_|Error::Storage)?;
        if inserted == 0 {
            if let Some(existing)=tx.query_opt(
                "SELECT request_digest,envelope FROM vrx_approval.approvals WHERE tenant_id=$1 AND reviewer_principal_id=$2 AND idempotency_key=$3",
                &[&tenant,&reviewer.principal_id,&idem],
            ).map_err(|_|Error::Storage)? {
                if existing.get::<_,&str>("request_digest")!=request_digest { return Err(Error::Conflict); }
                let prior:Value=existing.get("envelope");
                let state=state_for_disposition(prior["payload"]["disposition"].as_str().ok_or(Error::Storage)?);
                let prepared = capture.map(|capture| capture.prepare(
                    &mut tx, continuity::APPROVALS, 0, &context.tenant_id, &context.action_id,
                )).transpose()?;
                continuity::commit(tx, prepared)?;
                return Ok(Submission{envelope:prior,state,replayed:true});
            }
            return Err(Error::Conflict);
        }
        let prepared = capture.map(|capture| capture.prepare(
            &mut tx, continuity::APPROVALS, inserted, &context.tenant_id, &context.action_id,
        )).transpose()?;
        if prepared.is_some() && expires <= Utc::now() {
            return Err(Error::Expired);
        }
        continuity::commit(tx, prepared)?;
        let state = state_for_disposition(disposition);
        Ok(Submission {
            envelope,
            state,
            replayed: false,
        })
    }
}

#[derive(Debug)]
pub struct Submission {
    pub envelope: Value,
    pub state: String,
    pub replayed: bool,
}

fn state_for_disposition(disposition: &str) -> String {
    if disposition == "DENIED" {
        "APPROVAL_DENIED"
    } else {
        "REEVALUATION_REQUIRED"
    }
    .into()
}

struct Reviewer {
    tenant_id: String,
    principal_id: String,
    roles: HashSet<String>,
    scope: Value,
}

fn validate_request(request: &Value, context: &ApprovalContext) -> Result<()> {
    veraxiv_contracts::validate("approval-request", request).map_err(|_| Error::Request)?;
    if context.ttl_ms == 0
        || context.ttl_ms > context.max_ttl_ms
        || context.max_ttl_ms > 7_200_000
        || ![
            "local.conformance",
            "deploy.promote",
            "deploy.create",
            "secret.read",
            "deploy.rollback",
            "cloud.resource.delete",
            "code.merge",
            "artifact.publish",
            "iam.role.grant",
            "database.delete",
            "database.write",
            "kubernetes.deployment.image.update",
        ]
        .contains(&context.action_type.as_str())
    {
        return Err(Error::Request);
    }
    Ok(())
}

fn valid_context_digest(context: &ApprovalContext) -> bool {
    let fields = &context.decision_context;
    let matches = |key: &str, expected: &str| fields[key].as_str() == Some(expected);
    let digest = veraxiv_crypto::canonicalize_value(fields)
        .ok()
        .map(|bytes| raw_digest(&bytes));
    matches("tenant_id", &context.tenant_id)
        && matches("action_id", &context.action_id)
        && matches("action_digest", &context.action_digest)
        && matches("action_type", &context.action_type)
        && matches("resource_id", &context.resource_id)
        && matches("environment", &context.environment)
        && fields["task_ids"].as_array().is_some_and(|values| {
            let actual: Vec<&str> = values.iter().filter_map(Value::as_str).collect();
            actual.len() == values.len()
                && actual
                    == context
                        .task_ids
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                && !actual.is_empty()
        })
        && matches("initiating_principal_id", &context.initiating_principal_id)
        && matches("policy_bundle_digest", &context.policy_bundle_digest)
        && fields["activation_generation"].as_u64() == Some(context.activation_generation)
        && fields["required_approval_roles"]
            .as_array()
            .is_some_and(|values| {
                let actual: HashSet<&str> = values.iter().filter_map(Value::as_str).collect();
                actual.len() == values.len()
                    && actual == context.required_roles.iter().map(String::as_str).collect()
            })
        && ["delegation_state_digest", "evidence_root"]
            .iter()
            .all(|key| {
                fields[*key].as_str().is_some_and(|value| {
                    value.len() == 71
                        && value.starts_with("sha256:")
                        && value[7..]
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                })
            })
        && fields.get("target_preconditions").is_some()
        && fields.get("required_obligations").is_some()
        && digest.as_deref() == Some(context.decision_context_digest.as_str())
}

fn authorize_reviewer(reviewer: &Reviewer, context: &ApprovalContext) -> Result<()> {
    if reviewer.tenant_id != context.tenant_id
        || reviewer.principal_id == context.initiating_principal_id
        || context
            .additional_prohibited_reviewers
            .contains(&reviewer.principal_id)
        || context.required_roles.is_disjoint(&reviewer.roles)
    {
        return Err(Error::Forbidden);
    }
    if !scope_covers(&reviewer.scope, context) {
        return Err(Error::Scope);
    }
    Ok(())
}

/// Match required roles to distinct already-eligible reviewer identities. This
/// helper does not authenticate reviewers or validate approval envelopes.
pub fn distinct_reviewers_cover_roles(
    required: &[String],
    approvals: &[(String, Vec<String>)],
) -> bool {
    if required.len() > 128
        || approvals.len() > 1024
        || required
            .iter()
            .any(|role| role.is_empty() || role.len() > 128)
        || required.iter().collect::<HashSet<_>>().len() != required.len()
    {
        return false;
    }
    let mut reviewers = std::collections::BTreeMap::<String, HashSet<String>>::new();
    for (principal, roles) in approvals {
        if principal.is_empty()
            || principal.len() > 128
            || roles.len() > 128
            || roles.iter().any(|role| role.is_empty() || role.len() > 128)
        {
            return false;
        }
        reviewers
            .entry(principal.clone())
            .or_default()
            .extend(roles.iter().cloned());
        if reviewers.len() > 128 {
            return false;
        }
    }
    let reviewers = reviewers.into_values().collect::<Vec<_>>();
    if reviewers.len() < required.len() {
        return false;
    }
    let edges = required
        .iter()
        .map(|role| {
            reviewers
                .iter()
                .enumerate()
                .filter_map(|(index, roles)| roles.contains(role).then_some(index))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    fn augment(
        role: usize,
        edges: &[Vec<usize>],
        seen: &mut [bool],
        assigned: &mut [Option<usize>],
        budget: &mut usize,
    ) -> bool {
        for &reviewer in &edges[role] {
            if *budget == 0 {
                return false;
            }
            *budget -= 1;
            if seen[reviewer] {
                continue;
            }
            seen[reviewer] = true;
            let previous = assigned[reviewer];
            if previous.is_none() || augment(previous.unwrap(), edges, seen, assigned, budget) {
                assigned[reviewer] = Some(role);
                return true;
            }
        }
        false
    }
    let mut assigned = vec![None; reviewers.len()];
    let mut budget = 1_000_000;
    for role in 0..required.len() {
        if !augment(
            role,
            &edges,
            &mut vec![false; reviewers.len()],
            &mut assigned,
            &mut budget,
        ) {
            return false;
        }
    }
    true
}

/// Re-checks an approval's reviewer against live server-owned role/scope facts.
/// It deliberately requires at least one currently required role, allowing
/// distinct reviewers to discharge separate roles in a multi-party workflow.
pub fn reviewer_authorized_for_context(
    reviewer_principal_id: &str,
    roles: &[String],
    scope: &Value,
    context: &ApprovalContext,
) -> bool {
    reviewer_principal_id != context.initiating_principal_id
        && !context
            .additional_prohibited_reviewers
            .contains(reviewer_principal_id)
        && roles
            .iter()
            .any(|role| context.required_roles.contains(role))
        && scope_covers(scope, context)
}

fn resolve_reviewer(
    tx: &mut Transaction<'_>,
    issuer: &str,
    subject: &str,
    audience: &str,
) -> Result<Reviewer> {
    let row = tx
        .query_opt(
            "SELECT tenant_id,principal_id,roles,scope,principal_type,principal_status,tenant_status,reviewer_status FROM vrx_approval_private.authorize_reviewer($1,$2,$3)",
            &[&issuer, &subject, &audience],
        )
        .map_err(|e| { eprintln!("generic_review_storage:resolve:{}",e.code().map_or("CLIENT",|c|c.code()));Error::Storage })?
        .ok_or(Error::Forbidden)?;
    if row.get::<_, &str>("principal_type") != "human"
        || row.get::<_, &str>("principal_status") != "active"
        || row.get::<_, &str>("tenant_status") != "active"
        || row.get::<_, &str>("reviewer_status") != "active"
    {
        return Err(Error::Inactive);
    }
    let mut roles: Vec<String> = row.get("roles");
    roles.sort();
    Ok(Reviewer {
        tenant_id: row.get("tenant_id"),
        principal_id: row.get("principal_id"),
        roles: roles.into_iter().collect(),
        scope: row.get("scope"),
    })
}

fn scope_covers(scope: &Value, context: &ApprovalContext) -> bool {
    let contains = |key: &str, expected: &str| {
        scope[key]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(expected)))
    };
    if !(contains("actions", &context.action_type)
        && contains("resources", &context.resource_id)
        && contains("environments", &context.environment)
        && context
            .task_ids
            .iter()
            .all(|task_id| contains("tasks", task_id)))
    {
        return false;
    }
    let Some(constraints) = scope["constraints"].as_array() else {
        return false;
    };
    if context.action_type=="secret.read" && !constraints.iter().any(|constraint|constraint["type"]=="secret_read") {
        return false;
    }
    if context.action_type=="code.release" && !constraints.iter().any(|constraint|constraint["type"]=="release_tag") {return false;}
    constraints.iter().all(|constraint| {
        if constraint["type"]=="release_tag" {
            use veraxiv_action_domains::github_release::{ReleaseTagScope,ReleaseTagTarget,NewReleaseTagRequest};
            if context.action_type!="code.release"||constraint.as_object().is_none_or(|fields|fields.len()!=4){return false;}
            let Ok(limits)=serde_json::from_value::<ReleaseTagScope>(json!({"tags":constraint["tags"],"commit_shas":constraint["commit_shas"],"artifact_digests":constraint["artifact_digests"]})) else{return false;};
            let preconditions=&context.decision_context["target_preconditions"];
            let Ok(target)=ReleaseTagTarget::from_resource(&preconditions["resource"]) else{return false;};
            if target.resource_id().ok().as_deref()!=Some(context.resource_id.as_str())||target.environment!=context.environment{return false;}
            let parameters=&preconditions["parameters"];
            if parameters.as_object().is_none_or(|fields|fields.len()!=5)||parameters["operation"]!="CREATE_NEW_RELEASE_TAG"{return false;}
            let Some(reference)=parameters["source_configuration_reference"].as_str().and_then(|value|value.strip_prefix("github-release-")) else{return false;};
            if !valid_digest(&format!("sha256:{reference}")){return false;}
            let Ok(request)=serde_json::from_value::<NewReleaseTagRequest>(json!({"target":target,"expected_merge_commit":parameters["expected_merge_commit"],"expected_pr_head_commit":parameters["expected_pr_head_commit"],"artifact_digest":parameters["artifact_digest"]})) else{return false;};
            let Some(artifacts)=preconditions["artifact_refs"].as_array().filter(|values|values.len()==1) else{return false;};
            if artifacts[0]["digest"]!=request.artifact_digest||artifacts[0]["id"].as_str().is_none_or(|value|!valid_id(value)){return false;}
            return limits.covers(&request).unwrap_or(false);
        }
        if constraint["type"]=="secret_read" {
            if context.action_type!="secret.read" || constraint.as_object().is_none_or(|fields|fields.len()!=4) {return false;}
            let parameters=&context.decision_context["target_preconditions"]["parameters"];
            if parameters["recipient_principal_id"]!=context.initiating_principal_id
                || parameters["data_class"]!="APPLICATION_DATA" || parameters["delivery_mode"]!="ORIGINAL_WORKLOAD_ONCE" {return false;}
            let finite_contains=|field:&str,expected:&Value| {
                let Some(expected)=expected.as_str().filter(|value|valid_id(value)) else{return false;};
                let Some(values)=constraint[field].as_array().filter(|values|!values.is_empty()&&values.len()<=128) else{return false;};
                let mut seen=HashSet::new();
                values.iter().all(|value|value.as_str().is_some_and(|value|valid_id(value)&&seen.insert(value))) && seen.contains(expected)
            };
            return finite_contains("purposes",&parameters["purpose"])
                && finite_contains("version_ids",&parameters["version_id"])
                && finite_contains("recipient_principal_ids",&parameters["recipient_principal_id"]);
        }
        if constraint["type"] != "set" {
            return false;
        }
        let allowed = constraint["values"].as_array();
        let contains_allowed = |value: &str| {
            allowed.is_some_and(|values| values.iter().any(|item| item.as_str() == Some(value)))
        };
        match constraint["field"].as_str() {
            Some("action_type") => contains_allowed(&context.action_type),
            Some("resource_id") => contains_allowed(&context.resource_id),
            Some("environment") => contains_allowed(&context.environment),
            Some("task_id") => context.task_ids.iter().all(|value| contains_allowed(value)),
            _ => false,
        }
    })
}

fn step_up_reference(claims: &Value, bearer: &str, auth: &HumanAuthProfile) -> Result<Value> {
    validate_step_up_claims(
        claims,
        &auth.required_acr,
        &auth.required_amr,
        auth.max_step_up_age_seconds,
        u64::try_from(Utc::now().timestamp()).map_err(|_| Error::StepUp)?,
    )?;
    let jti = claims["jti"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or(Error::StepUp)?;
    let digest = raw_digest(bearer.as_bytes());
    let id = format!(
        "stepup-{}",
        Sha256::digest(jti.as_bytes())[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    Ok(json!({"id":id,"digest":digest}))
}

fn validate_step_up_claims(
    claims: &Value,
    required_acr: &str,
    required_amr: &str,
    max_age: u64,
    now: u64,
) -> Result<()> {
    if claims["acr"].as_str() != Some(required_acr) {
        return Err(Error::StepUp);
    }
    let amr = claims["amr"].as_array().ok_or(Error::StepUp)?;
    if !amr.iter().any(|v| v.as_str() == Some(required_amr)) {
        return Err(Error::StepUp);
    }
    let auth_time = claims["auth_time"].as_u64().ok_or(Error::StepUp)?;
    if auth_time > now || now - auth_time > max_age {
        return Err(Error::StepUp);
    }
    Ok(())
}

fn make_envelope(
    context: &ApprovalContext,
    reviewer: &Reviewer,
    disposition: &str,
    step_up: &[Value],
    metadata: &SigningMetadata,
    signer: &dyn ScopedSigner,
    now: DateTime<Utc>,
    p256_enabled: bool,
) -> Result<Value> {
    // The signed wire format uses milliseconds; custody validates that exact issuance instant.
    let now = DateTime::from_timestamp_millis(now.timestamp_millis()).ok_or(Error::Crypto)?;
    let mut nonce = [0u8; 32];
    getrandom::getrandom(&mut nonce).map_err(|_| Error::Random)?;
    let nonce = URL_SAFE_NO_PAD.encode(nonce);
    let expires_at = (now + chrono::Duration::milliseconds(context.ttl_ms as i64))
        .to_rfc3339_opts(SecondsFormat::Millis, true);
    let approved_at = now.to_rfc3339_opts(SecondsFormat::Millis, true);
    let payload = json!({
        "schema_version":"1.0", "tenant_id":context.tenant_id, "kind":"approval-record",
        "issuer":metadata.issuer, "algorithm":metadata.algorithm, "key_id":metadata.key_id,
        "issued_at":approved_at, "approval_id":format!("apr-{}", URL_SAFE_NO_PAD.encode({let mut id=[0u8;18];getrandom::getrandom(&mut id).map_err(|_|Error::Random)?;id})),
        "reviewer_principal_id":reviewer.principal_id, "action_id":context.action_id,
        "action_digest":context.action_digest, "decision_context_digest":context.decision_context_digest,
        "basis_decision_digest":context.basis_decision_digest,
        "disposition":disposition, "approved_at":approved_at, "expires_at":expires_at,
        "nonce":nonce, "roles":reviewer.roles.iter().cloned().collect::<Vec<_>>(),
        "scope":{"actions":[context.action_type],"constraints":[],"environments":[context.environment],"resources":[context.resource_id],"tasks":context.task_ids.clone()},
        "step_up_evidence":step_up
    });
    veraxiv_contracts::validate("approval-record", &payload).map_err(|_| Error::Crypto)?;
    let signed = veraxiv_crypto::signing::sign_exact(
            signer,
            &serde_json::to_vec(&payload).map_err(|_| Error::Crypto)?,
            now,
            p256_enabled,
        )
        .map_err(|_| Error::Crypto)?;
    serde_json::from_slice(&signed).map_err(|_| Error::Crypto)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use veraxiv_crypto::{Algorithm, LocalSecret};

    struct CheckedApprovalBackend {
        signer: LocalSigner,
        mode: u8,
    }
    impl ScopedSigner for CheckedApprovalBackend {
        fn trusted_key(&self) -> &TrustedKey { self.signer.trusted_key() }
        fn sign(&self, raw: &[u8], now: DateTime<Utc>) -> veraxiv_crypto::Result<Vec<u8>> {
            if self.mode == 3 { return Err(veraxiv_crypto::Error::Key); }
            let mut body: Value = serde_json::from_slice(raw).unwrap();
            if self.mode == 1 { body["action_id"] = json!("substituted-action"); }
            if self.mode == 2 { body["disposition"] = json!("DENIED"); }
            let mut signed = self.signer.sign(&serde_json::to_vec(&body).unwrap(), now)?;
            if self.mode == 4 { signed[0] = b'!'; }
            Ok(signed)
        }
    }
    fn checked_approval(mode: u8, wrong_scope: bool) -> Result<Value> {
        let now = Utc::now();
        let secret = SigningKey::from_bytes(&[73;32]);
        let key = TrustedKey {
            tenant_id: if wrong_scope { "tenant-b" } else { "tenant-a" }.into(),
            issuer: "approval-issuer".into(), kind: "approval-record".into(),
            key_id: "approval-key".into(), algorithm: Algorithm::Ed25519,
            public_key: secret.verifying_key().to_bytes().to_vec(),
            not_before: now - chrono::Duration::days(1), not_after: now + chrono::Duration::days(1),
            retired_at: None, invalid_from: None, entire_history_invalid: false,
        };
        let backend = CheckedApprovalBackend { signer: LocalSigner::new(LocalSecret::Ed25519(secret), key, false).unwrap(), mode };
        let reviewer = Reviewer { tenant_id: "tenant-a".into(), principal_id: "reviewer-1".into(), roles: ["release-manager".to_owned()].into_iter().collect(), scope: scope() };
        make_envelope(&context(), &reviewer, "APPROVED", &[], &SigningMetadata { issuer: "approval-issuer".into(), key_id: "approval-key".into(), algorithm: "Ed25519".into() }, &backend, now, false)
    }
    #[test]
    fn approval_custody_verifies_exact_valid_envelope() {
        let envelope = checked_approval(0, false).unwrap();
        assert_eq!(envelope["payload"]["action_id"], "act-1");
        assert_eq!(envelope["payload"]["disposition"], "APPROVED");
        assert_eq!(envelope["payload"]["reviewer_principal_id"], "reviewer-1");
    }
    #[test]
    fn approval_custody_rejects_signed_substituted_action() { assert!(checked_approval(1, false).is_err()); }
    #[test]
    fn approval_custody_rejects_signed_substituted_disposition() { assert!(checked_approval(2, false).is_err()); }
    #[test]
    fn approval_custody_backend_failure_has_no_fallback() { assert!(checked_approval(3, false).is_err()); }
    #[test]
    fn approval_custody_rejects_corrupt_envelope() { assert!(checked_approval(4, false).is_err()); }
    #[test]
    fn approval_custody_rejects_other_tenant_key() { assert!(checked_approval(0, true).is_err()); }
    fn p256_approval(enabled: bool, retired: bool) -> Result<Value> {
        let now = Utc::now();
        let secret = p256::ecdsa::SigningKey::from_bytes((&[74u8;32]).into()).unwrap();
        let key = TrustedKey {
            tenant_id: "tenant-a".into(), issuer: "approval-issuer".into(), kind: "approval-record".into(),
            key_id: "approval-key".into(), algorithm: Algorithm::P256,
            public_key: secret.verifying_key().to_encoded_point(false).as_bytes().to_vec(),
            not_before: now - chrono::Duration::days(1), not_after: now + chrono::Duration::days(1),
            retired_at: retired.then_some(now - chrono::Duration::seconds(1)), invalid_from: None, entire_history_invalid: false,
        };
        let signer = LocalSigner::new(LocalSecret::P256(secret), key.clone(), true).unwrap();
        let reviewer = Reviewer { tenant_id: "tenant-a".into(), principal_id: "reviewer-1".into(), roles: ["release-manager".to_owned()].into_iter().collect(), scope: scope() };
        let envelope = make_envelope(&context(), &reviewer, "APPROVED", &[], &SigningMetadata { issuer: "approval-issuer".into(), key_id: "approval-key".into(), algorithm: "P256".into() }, &signer, now, enabled)?;
        veraxiv_crypto::verify_envelope(&serde_json::to_vec(&envelope).unwrap(), "approval-record", "tenant-a", &[key], true).map_err(|_| Error::Crypto)?;
        Ok(envelope)
    }
    #[test]
    fn approval_custody_p256_requires_explicit_flag() { assert!(p256_approval(false, false).is_err()); }
    #[test]
    fn approval_custody_p256_exact_signature_verifies() { assert_eq!(p256_approval(true, false).unwrap()["payload"]["algorithm"], "P256"); }
    #[test]
    fn approval_custody_p256_retired_key_refuses_issuance() { assert!(p256_approval(true, true).is_err()); }

    fn scope() -> Value {
        json!({"actions":["deploy.promote"],"constraints":[],"resources":["api-prod"],"environments":["production"],"tasks":["task-1"]})
    }
    fn context() -> ApprovalContext {
        let policy_decision_envelope = b"signed policy decision fixture".to_vec();
        let policy_bundle_digest = format!("sha256:{}", "d".repeat(64));
        let activation_generation = 3;
        let required_roles: [String; 1] = ["release-manager".into()];
        let decision_context = json!({
            "tenant_id":"tenant-a","action_id":"act-1","action_digest":format!("sha256:{}","a".repeat(64)),
            "action_type":"deploy.promote","resource_id":"api-prod","environment":"production","task_ids":["task-1"],
            "initiating_principal_id":"human-initiator",
            "policy_bundle_digest":policy_bundle_digest,"activation_generation":activation_generation,
            "required_approval_roles":required_roles,"delegation_state_digest":format!("sha256:{}","e".repeat(64)),
            "evidence_root":format!("sha256:{}","f".repeat(64)),"target_preconditions":{"revision":"r1"},
            "required_obligations":[]
        });
        let digest = raw_digest(&veraxiv_crypto::canonicalize_value(&decision_context).unwrap());
        ApprovalContext {
            tenant_id: "tenant-a".into(),
            action_id: "act-1".into(),
            action_digest: format!("sha256:{}", "a".repeat(64)),
            decision_context_digest: digest,
            basis_decision_digest: raw_digest(&policy_decision_envelope),
            decision_context,
            policy_decision_envelope,
            policy_bundle_digest,
            activation_generation,
            action_type: "deploy.promote".into(),
            resource_id: "api-prod".into(),
            environment: "production".into(),
            task_ids: vec!["task-1".into()],
            initiating_principal_id: "human-initiator".into(),
            additional_prohibited_reviewers: HashSet::new(),
            required_roles: ["release-manager".to_owned()].into_iter().collect(),
            step_up_required: true,
            ttl_ms: 60_000,
            max_ttl_ms: 120_000,
        }
    }

    // Pure reviewer-constraint fixtures; full original MFA is exercised by the
    // isolated S33 workflow, not manufactured by these contexts.
    fn release_review_fixture()->(ApprovalContext,Value){
        let intent:Value=serde_json::from_str(include_str!("../../../tests/product/fixtures/github-new-release-intent.json")).unwrap();
        let mut c=context();c.action_type="code.release".into();c.resource_id=veraxiv_action_domains::delegation_resource_id("code.release",&intent["resource"]).unwrap();c.environment="release".into();c.task_ids=vec!["VRX-814".into()];
        c.decision_context["action_type"]=json!(c.action_type);c.decision_context["resource_id"]=json!(c.resource_id);c.decision_context["environment"]=json!(c.environment);c.decision_context["task_ids"]=json!(c.task_ids);
        c.decision_context["target_preconditions"]=json!({"resource":intent["resource"],"parameters":intent["parameters"],"artifact_refs":intent["artifact_refs"],"context_refs":[]});
        c.decision_context_digest=raw_digest(&veraxiv_crypto::canonicalize_value(&c.decision_context).unwrap());
        let s=json!({"actions":["code.release"],"resources":[c.resource_id],"environments":[c.environment],"tasks":c.task_ids,"constraints":[{"type":"release_tag","tags":["v1.2.3"],"commit_shas":["b".repeat(40)],"artifact_digests":[format!("sha256:{}","d".repeat(64))]}]});(c,s)
    }
    #[test]
    fn release_tag_review_scope_covers_exact_tag_commit_artifact_and_target() {
        let(c,s)=release_review_fixture();assert!(scope_covers(&s,&c));
    }
    #[test]
    fn release_tag_review_scope_refuses_each_changed_action_dimension() {
        for field in ["tag","commit","artifact","target"] {
            let(mut c,s)=release_review_fixture();match field {"tag"=>c.decision_context["target_preconditions"]["resource"]["tag"]=json!("v1.2.4"),"commit"=>c.decision_context["target_preconditions"]["parameters"]["expected_merge_commit"]=json!("e".repeat(40)),"artifact"=>c.decision_context["target_preconditions"]["parameters"]["artifact_digest"]=json!(format!("sha256:{}","e".repeat(64))),_=>c.decision_context["target_preconditions"]["resource"]["repository"]=json!("other")};assert!(!scope_covers(&s,&c),"{field}");
        }
    }
    #[test]
    fn release_tag_review_scope_requires_finite_unique_limits() {
        let(c,s)=release_review_fixture();let mut absent=s.clone();absent["constraints"]=json!([]);assert!(!scope_covers(&absent,&c));
        for field in ["tags","commit_shas","artifact_digests"] {for value in [json!([]),json!(["*"]),json!([s["constraints"][0][field][0],s["constraints"][0][field][0]])] {let mut changed=s.clone();changed["constraints"][0][field]=value;assert!(!scope_covers(&changed,&c),"{field}");}}
    }
    #[test]
    fn release_tag_review_scope_refuses_update_modes_and_unbound_artifact_refs() {
        for field in ["operation","artifact-ref","source-reference"] {
            let(mut c,s)=release_review_fixture();match field {"operation"=>c.decision_context["target_preconditions"]["parameters"]["operation"]=json!("UPDATE_EXISTING_TAG"),"artifact-ref"=>c.decision_context["target_preconditions"]["artifact_refs"][0]["digest"]=json!(format!("sha256:{}","e".repeat(64))),_=>c.decision_context["target_preconditions"]["parameters"]["source_configuration_reference"]=json!("caller-alias")};assert!(!scope_covers(&s,&c),"{field}");
        }
    }
    #[test]
    fn release_tag_review_scope_does_not_apply_to_other_domains_or_unknown_fields() {
        let(c,s)=release_review_fixture();let mut changed=s.clone();changed["constraints"][0]["force"]=json!(true);assert!(!scope_covers(&changed,&c));
        let mut other=c;other.action_type="code.merge".into();changed=s;changed["actions"]=json!(["code.merge"]);assert!(!scope_covers(&changed,&other));
    }
    fn secret_review_fixture()->(ApprovalContext,Value){
        let mut context=context();context.action_type="secret.read".into();context.resource_id="application-secret:sha256:exact-source".into();context.environment="sandbox".into();context.initiating_principal_id="agent-original".into();
        context.decision_context["target_preconditions"]=json!({"parameters":{"purpose":"ticket-context","version_id":"sv-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","recipient_principal_id":"agent-original","data_class":"APPLICATION_DATA","delivery_mode":"ORIGINAL_WORKLOAD_ONCE"}});
        let scope=json!({"actions":[context.action_type],"resources":[context.resource_id],"environments":[context.environment],"tasks":context.task_ids,"constraints":[{"type":"secret_read","purposes":["ticket-context"],"version_ids":["sv-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],"recipient_principal_ids":["agent-original"]}]});(context,scope)
    }
    #[test]fn secret_read_approval_scope_covers_exact_original_purpose_version_and_recipient(){let(c,s)=secret_review_fixture();assert!(scope_covers(&s,&c));}
    #[test]fn secret_read_approval_scope_refuses_each_changed_action_dimension(){let(c,s)=secret_review_fixture();for field in ["purpose","version_id","recipient_principal_id"]{let mut changed=secret_review_fixture().0;changed.decision_context["target_preconditions"]["parameters"][field]=json!("other");assert!(!scope_covers(&s,&changed));}assert_eq!(c.action_type,"secret.read");}
    #[test]fn secret_read_approval_scope_requires_all_finite_limits(){let(c,s)=secret_review_fixture();let mut empty=s.clone();empty["constraints"]=json!([]);assert!(!scope_covers(&empty,&c));for field in ["purposes","version_ids","recipient_principal_ids"]{for value in [json!([]),json!(["*"]),json!(["ticket-context","ticket-context"]),Value::Null]{let mut changed=s.clone();changed["constraints"][0][field]=value;assert!(!scope_covers(&changed,&c));}}}
    #[test]fn secret_read_approval_scope_cannot_take_recipient_authority_from_parameters(){let(mut c,mut s)=secret_review_fixture();c.decision_context["target_preconditions"]["parameters"]["recipient_principal_id"]=json!("injected");s["constraints"][0]["recipient_principal_ids"]=json!(["injected"]);assert!(!scope_covers(&s,&c));}
    #[test]fn secret_read_approval_scope_rejects_unknown_fields_nondata_and_other_domains(){let(c,s)=secret_review_fixture();let mut unknown=s.clone();unknown["constraints"][0]["all_versions"]=json!(true);assert!(!scope_covers(&unknown,&c));for field in ["data_class","delivery_mode"]{let mut changed=secret_review_fixture().0;changed.decision_context["target_preconditions"]["parameters"][field]=json!("other");assert!(!scope_covers(&s,&changed));}let mut other=secret_review_fixture().0;other.action_type="code.merge".into();let mut changed=s;changed["actions"]=json!(["code.merge"]);assert!(!scope_covers(&changed,&other));}
    #[test]
    fn reviewer_scope_must_cover_the_exact_action_dimensions() {
        let ctx = context();
        let reviewer = Reviewer {
            tenant_id: "tenant-a".into(),
            principal_id: "reviewer-1".into(),
            roles: ["release-manager".to_owned()].into_iter().collect(),
            scope: scope(),
        };
        assert!(authorize_reviewer(&reviewer, &ctx).is_ok());
        assert!(scope_covers(&reviewer.scope, &ctx));
        let mut wrong = scope();
        wrong["resources"] = json!(["api-staging"]);
        assert!(!scope_covers(&wrong, &ctx));
        let mut wrong = scope();
        wrong["environments"] = json!(["staging"]);
        assert!(!scope_covers(&wrong, &ctx));
        let mut multi_task = ctx;
        multi_task.task_ids.push("task-2".into());
        assert!(!scope_covers(&reviewer.scope, &multi_task));
        let mut both_tasks = scope();
        both_tasks["tasks"] = json!(["task-1", "task-2"]);
        assert!(scope_covers(&both_tasks, &multi_task));
    }

    #[test]
    fn a_reviewer_may_discharge_one_of_multiple_roles() {
        let mut ctx = context();
        ctx.required_roles.insert("security-review".into());
        let reviewer = Reviewer {
            tenant_id: "tenant-a".into(),
            principal_id: "reviewer-security".into(),
            roles: ["security-review".to_owned()].into_iter().collect(),
            scope: scope(),
        };
        assert!(authorize_reviewer(&reviewer, &ctx).is_ok());
        let unrelated = Reviewer {
            roles: ["auditor".to_owned()].into_iter().collect(),
            ..reviewer
        };
        assert_eq!(
            authorize_reviewer(&unrelated, &ctx).unwrap_err(),
            Error::Forbidden
        );
    }

    #[test]
    fn approval_context_is_stable_but_basis_decision_is_separately_bound() {
        let original = context();
        let mut later = context();
        later.policy_decision_envelope = b"fresh REQUIRE_APPROVAL reevaluation".to_vec();
        later.basis_decision_digest = raw_digest(&later.policy_decision_envelope);
        assert_eq!(
            original.decision_context_digest,
            later.decision_context_digest
        );
        assert_ne!(original.basis_decision_digest, later.basis_decision_digest);
        assert!(valid_context_digest(&original));
        assert!(valid_context_digest(&later));
    }

    #[test]
    fn signed_approval_is_exact_context_bound_and_never_an_execution_permission() {
        let ctx = context();
        assert!(valid_context_digest(&ctx));
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let secret = SigningKey::from_bytes(&[29u8; 32]);
        let trust = TrustedKey {
            tenant_id: "tenant-a".into(),
            issuer: "approval-issuer".into(),
            kind: "approval-record".into(),
            key_id: "approval-key".into(),
            algorithm: Algorithm::Ed25519,
            public_key: secret.verifying_key().to_bytes().to_vec(),
            not_before: now - chrono::Duration::days(1),
            not_after: now + chrono::Duration::days(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        let signer = LocalSigner::new(LocalSecret::Ed25519(secret), trust.clone(), false).unwrap();
        let reviewer = Reviewer {
            tenant_id: "tenant-a".into(),
            principal_id: "reviewer-1".into(),
            roles: ["release-manager".to_owned()].into_iter().collect(),
            scope: scope(),
        };
        let step_up = vec![json!({"id":"stepup-1","digest":format!("sha256:{}","1".repeat(64))})];
        let envelope = make_envelope(
            &ctx,
            &reviewer,
            "APPROVED",
            &step_up,
            &SigningMetadata {
                issuer: "approval-issuer".into(),
                key_id: "approval-key".into(),
                algorithm: "Ed25519".into(),
            },
            &signer,
            now,
            false,
        )
        .unwrap();
        let bytes = serde_json::to_vec(&envelope).unwrap();
        assert!(
            veraxiv_crypto::verify_envelope(
                &bytes,
                "approval-record",
                "tenant-a",
                std::slice::from_ref(&trust),
                false
            )
            .is_ok()
        );
        assert_eq!(envelope["payload"]["action_digest"], ctx.action_digest);
        assert_eq!(
            envelope["payload"]["decision_context_digest"],
            ctx.decision_context_digest
        );
        assert_eq!(envelope["payload"]["step_up_evidence"][0]["id"], "stepup-1");
        let mut tampered = envelope;
        tampered["payload"]["action_digest"] = json!(format!("sha256:{}", "2".repeat(64)));
        assert!(
            veraxiv_crypto::verify_envelope(
                &serde_json::to_vec(&tampered).unwrap(),
                "approval-record",
                "tenant-a",
                &[trust],
                false
            )
            .is_err()
        );
    }

    #[test]
    fn self_approval_and_required_roles_are_decidable_from_server_facts() {
        let c = context();
        let reviewer = Reviewer {
            tenant_id: "tenant-a".into(),
            principal_id: "human-initiator".into(),
            roles: ["release-manager".to_owned()].into_iter().collect(),
            scope: scope(),
        };
        assert_eq!(
            authorize_reviewer(&reviewer, &c).unwrap_err(),
            Error::Forbidden
        );
        let reviewer = Reviewer {
            tenant_id: "tenant-a".into(),
            principal_id: "other-human".into(),
            roles: ["viewer".to_owned()].into_iter().collect(),
            scope: scope(),
        };
        assert_eq!(
            authorize_reviewer(&reviewer, &c).unwrap_err(),
            Error::Forbidden
        );
        let mut c = context();
        c.additional_prohibited_reviewers
            .insert("other-human".into());
        let reviewer = Reviewer {
            tenant_id: "tenant-a".into(),
            principal_id: "other-human".into(),
            roles: ["release-manager".to_owned()].into_iter().collect(),
            scope: scope(),
        };
        assert_eq!(
            authorize_reviewer(&reviewer, &c).unwrap_err(),
            Error::Forbidden
        );
    }

    #[test]
    fn approval_ttl_is_bounded_by_the_policy_and_global_ceiling() {
        let c = context();
        assert!(
            validate_request(
                &json!({"schema_version":"1.0","idempotency_key":"idem-1",
            "disposition":"APPROVED"}),
                &c
            )
            .is_ok()
        );
        let mut expired = context();
        expired.ttl_ms = 0;
        assert_eq!(
            validate_request(
                &json!({"schema_version":"1.0","idempotency_key":"idem-1",
            "disposition":"APPROVED"}),
                &expired
            )
            .unwrap_err(),
            Error::Request
        );
        let mut too_long = context();
        too_long.ttl_ms = 7_200_001;
        assert_eq!(
            validate_request(
                &json!({"schema_version":"1.0","idempotency_key":"idem-1",
            "disposition":"APPROVED"}),
                &too_long
            )
            .unwrap_err(),
            Error::Request
        );
    }

    // Signed offline decision fixture only; not original MFA/approval evidence.
    fn kube_evaluation(change: fn(&mut Value)) -> Value {
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let wire: Value = serde_json::from_str(include_str!(
            "../../../packages/sdk-go/testdata/kubernetes-normalization.json"
        ))
        .unwrap();
        let mut intent = wire["response"]["proposal"].clone();
        intent["kind"] = json!("action-intent");
        intent["action_id"] = json!("act-1");
        intent["tenant_id"] = json!("tenant-a");
        intent["organization_id"] = json!("org-a");
        intent["principal_id"] = json!("human-initiator");
        intent["created_at"] = json!(now.to_rfc3339_opts(SecondsFormat::Millis, true));
        intent["expires_at"] = json!(
            (now + chrono::Duration::minutes(5)).to_rfc3339_opts(SecondsFormat::Millis, true)
        );
        change(&mut intent);
        let action_digest =
            object_digest("action-intent", &canonicalize_value(&intent).unwrap()).unwrap();
        let decision_key = SigningKey::from_bytes(&[61u8; 32]);
        let decision_trust = TrustedKey {
            tenant_id: "tenant-a".into(),
            issuer: "policy-issuer".into(),
            kind: "policy-decision".into(),
            key_id: "decision-key".into(),
            algorithm: Algorithm::Ed25519,
            public_key: decision_key.verifying_key().to_bytes().to_vec(),
            not_before: now - chrono::Duration::minutes(5),
            not_after: now + chrono::Duration::hours(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        let decision_signer =
            LocalSigner::new(LocalSecret::Ed25519(decision_key), decision_trust, false).unwrap();
        let decision_payload = json!({
            "schema_version":"1.0","tenant_id":"tenant-a","kind":"policy-decision","issuer":"policy-issuer",
            "algorithm":"Ed25519","key_id":"decision-key","issued_at":now.to_rfc3339_opts(SecondsFormat::Millis,true),
            "decision_id":"decision-1","action_id":"act-1","action_digest":action_digest,"principal_id":"human-initiator",
            "policy_bundle_digest":format!("sha256:{}","5".repeat(64)),"activation_generation":7,
            "delegation_state_digest":format!("sha256:{}","6".repeat(64)),"delegation_generation":4,
            "evidence_root":format!("sha256:{}","7".repeat(64)),"signal_refs":[],"outcome":"REQUIRE_APPROVAL",
            "reason_codes":["APPROVAL_REQUIRED"],"matched_rules":["approval_required"],"required_obligations":[],"risk_tier":"R4",
            "expires_at":(now+chrono::Duration::minutes(2)).to_rfc3339_opts(SecondsFormat::Millis,true),"nonce":URL_SAFE_NO_PAD.encode([62u8;32])
        });
        let decision_bytes = decision_signer
            .sign(&serde_json::to_vec(&decision_payload).unwrap(), now)
            .unwrap();
        let decision: Value = serde_json::from_slice(&decision_bytes).unwrap();
        let evaluation = json!({"action_id":"act-1","state":"REQUIRE_APPROVAL","expired":false,
            "normalized_intent":intent,"decision_digest":raw_digest(&decision_bytes),"decision":decision});
        evaluation
    }
    fn kube_context(value: &Value) -> Result<ApprovalContext> {
        ApprovalContext::from_verified_evaluation(
            "tenant-a",
            "act-1",
            value,
            &[json!("release-manager")],
            60000,
            120000,
            true,
        )
    }
    #[test]
    fn kubernetes_approval_uses_exact_native_domain_resource_id() {
        let value = kube_evaluation(|_| {});
        let context = kube_context(&value).unwrap();
        assert_eq!(
            context.resource_id,
            veraxiv_action_domains::delegation_resource_id(
                "kubernetes.deployment.image.update",
                &value["normalized_intent"]["resource"]
            )
            .unwrap()
        );
        assert!(valid_context_digest(&context));
        assert_eq!(
            context.decision_context["target_preconditions"]["resource"],
            value["normalized_intent"]["resource"]
        );
    }
    #[test]
    fn kubernetes_approval_scope_changes_for_every_target_identity_dimension() {
        let baseline = kube_context(&kube_evaluation(|_| {})).unwrap();
        for change in [
            |v: &mut Value| v["resource"]["cluster_id"] = json!("other-cluster"),
            |v: &mut Value| v["resource"]["namespace"] = json!("other-sandbox"),
            |v: &mut Value| v["resource"]["deployment"] = json!("other-api"),
            |v: &mut Value| v["resource"]["uid"] = json!("different-incarnation"),
            |v: &mut Value| v["resource"]["environment"] = json!("other-environment"),
        ] {
            let changed = kube_context(&kube_evaluation(change)).unwrap();
            assert_ne!(baseline.resource_id, changed.resource_id);
            assert_ne!(
                baseline.decision_context_digest,
                changed.decision_context_digest
            );
        }
    }
    #[test]
    fn kubernetes_reviewer_scope_does_not_cover_a_recreated_deployment() {
        let original = kube_context(&kube_evaluation(|_| {})).unwrap();
        let next = kube_context(&kube_evaluation(|v| {
            v["resource"]["uid"] = json!("different-incarnation")
        }))
        .unwrap();
        let scope = json!({"actions":[original.action_type],"resources":[original.resource_id],"tasks":original.task_ids,"environments":[original.environment],"constraints":[]});
        assert!(scope_covers(&scope, &original));
        assert!(!scope_covers(&scope, &next));
    }
    #[test]
    fn kubernetes_approval_rejects_caller_supplied_resource_alias() {
        let value = kube_evaluation(|v| v["resource"]["id"] = json!("target-alias"));
        assert!(matches!(kube_context(&value), Err(Error::Request)));
    }
    #[test]
    fn kubernetes_approval_rejects_missing_deployment_uid() {
        let value = kube_evaluation(|v| {
            v["resource"].as_object_mut().unwrap().remove("uid");
        });
        assert!(matches!(kube_context(&value), Err(Error::Request)));
    }
    #[test]
    fn kubernetes_registered_approval_request_reaches_original_mfa_boundary() {
        let context = kube_context(&kube_evaluation(|_| {})).unwrap();
        assert!(context.step_up_required);
        assert!(validate_request(&json!({"schema_version":"1.0","idempotency_key":"original-kube-approval","disposition":"APPROVED"}),&context).is_ok());
        assert!(validate_request(&json!({"schema_version":"1.0","idempotency_key":"original-kube-approval","disposition":"APPROVED","mfa_satisfied":true}),&context).is_err());
        let mut unsupported = context;
        unsupported.action_type = "kubernetes.unregistered.write".into();
        assert!(validate_request(&json!({"schema_version":"1.0","idempotency_key":"original-kube-approval","disposition":"APPROVED"}),&unsupported).is_err());
    }

    #[test]
    fn approval_context_is_derived_from_exact_verified_action_and_decision() {
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let intent = json!({
            "action_id":"act-1","action_type":"local.conformance","artifact_refs":[],"context_refs":[],
            "created_at":now.to_rfc3339_opts(SecondsFormat::Millis,true),
            "delegation_chain":[{"id":"grant-1","digest":format!("sha256:{}","1".repeat(64))}],
            "expires_at":(now+chrono::Duration::minutes(5)).to_rfc3339_opts(SecondsFormat::Millis,true),
            "idempotency_key":"proposal-1","kind":"action-intent","normalizer_id":"local-conformance",
            "normalizer_version":"1.0","organization_id":"org-a","parameters":{"content_digest":format!("sha256:{}","2".repeat(64))},
            "principal_id":"human-initiator","resource":{"environment":"sandbox","id":"target-a","provider":"local","type":"conformance"},
            "schema_version":"1.0","task_refs":[{"id":"task-b","digest":format!("sha256:{}","3".repeat(64))},{"id":"task-a","digest":format!("sha256:{}","4".repeat(64))}],
            "tenant_id":"tenant-a"
        });
        let action_digest =
            object_digest("action-intent", &canonicalize_value(&intent).unwrap()).unwrap();
        let decision_key = SigningKey::from_bytes(&[61u8; 32]);
        let decision_trust = TrustedKey {
            tenant_id: "tenant-a".into(),
            issuer: "policy-issuer".into(),
            kind: "policy-decision".into(),
            key_id: "decision-key".into(),
            algorithm: Algorithm::Ed25519,
            public_key: decision_key.verifying_key().to_bytes().to_vec(),
            not_before: now - chrono::Duration::minutes(5),
            not_after: now + chrono::Duration::hours(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        let decision_signer =
            LocalSigner::new(LocalSecret::Ed25519(decision_key), decision_trust, false).unwrap();
        let decision_payload = json!({
            "schema_version":"1.0","tenant_id":"tenant-a","kind":"policy-decision","issuer":"policy-issuer",
            "algorithm":"Ed25519","key_id":"decision-key","issued_at":now.to_rfc3339_opts(SecondsFormat::Millis,true),
            "decision_id":"decision-1","action_id":"act-1","action_digest":action_digest,"principal_id":"human-initiator",
            "policy_bundle_digest":format!("sha256:{}","5".repeat(64)),"activation_generation":7,
            "delegation_state_digest":format!("sha256:{}","6".repeat(64)),"delegation_generation":4,
            "evidence_root":format!("sha256:{}","7".repeat(64)),"signal_refs":[],"outcome":"REQUIRE_APPROVAL",
            "reason_codes":["APPROVAL_REQUIRED"],"matched_rules":["approval_required"],"required_obligations":[],"risk_tier":"R3",
            "expires_at":(now+chrono::Duration::minutes(2)).to_rfc3339_opts(SecondsFormat::Millis,true),"nonce":URL_SAFE_NO_PAD.encode([62u8;32])
        });
        let decision_bytes = decision_signer
            .sign(&serde_json::to_vec(&decision_payload).unwrap(), now)
            .unwrap();
        let decision: Value = serde_json::from_slice(&decision_bytes).unwrap();
        let evaluation = json!({"action_id":"act-1","state":"REQUIRE_APPROVAL","expired":false,
            "normalized_intent":intent,"decision_digest":raw_digest(&decision_bytes),"decision":decision});
        let context = ApprovalContext::from_verified_evaluation(
            "tenant-a",
            "act-1",
            &evaluation,
            &[json!("release-manager")],
            60_000,
            120_000,
            true,
        )
        .unwrap();
        assert!(valid_context_digest(&context));
        assert_eq!(context.task_ids, ["task-a", "task-b"]);
        assert_eq!(
            context.required_roles,
            ["release-manager".to_owned()].into_iter().collect()
        );
        assert_eq!(
            context.decision_context["target_preconditions"]["resource"]["id"],
            "target-a"
        );
        assert_eq!(context.basis_decision_digest, raw_digest(&decision_bytes));
        let mut allow = evaluation.clone();
        allow["state"] = json!("ALLOW");
        assert!(matches!(
            ApprovalContext::from_verified_evaluation(
                "tenant-a",
                "act-1",
                &allow,
                &[json!("release-manager")],
                60_000,
                120_000,
                true,
            ),
            Err(Error::Forbidden)
        ));
        assert!(
            ApprovalContext::from_verified_evaluation(
                "tenant-a",
                "act-1",
                &evaluation,
                &[],
                60_000,
                120_000,
                true,
            )
            .is_err()
        );
    }

    #[test]
    fn step_up_reference_rejects_missing_or_old_authentication() {
        assert!(validate_step_up_claims(&json!({}), "mfa", "otp", 300, 1000).is_err());
        assert!(
            validate_step_up_claims(
                &json!({"acr":"mfa","amr":["otp"],"auth_time":600}),
                "mfa",
                "otp",
                300,
                1000
            )
            .is_err()
        );
        assert!(
            validate_step_up_claims(
                &json!({"acr":"mfa","amr":["otp"],"auth_time":1001}),
                "mfa",
                "otp",
                300,
                1000
            )
            .is_err()
        );
        assert!(
            validate_step_up_claims(
                &json!({"acr":"mfa","amr":["otp"],"auth_time":900}),
                "mfa",
                "otp",
                300,
                1000
            )
            .is_ok()
        );
    }

    #[test]
    fn approval_context_digest_covers_policy_evidence_target_and_obligations() {
        let mut ctx = context();
        assert!(valid_context_digest(&ctx));
        ctx.decision_context["target_preconditions"]["revision"] = json!("r2");
        assert!(!valid_context_digest(&ctx));
        let mut ctx = context();
        ctx.decision_context["evidence_root"] = json!(format!("sha256:{}", "0".repeat(64)));
        assert!(!valid_context_digest(&ctx));
    }

    #[cfg(feature = "acceptance")]
    mod integration {
        use super::*;
        use rsa::{RsaPrivateKey, pkcs1v15::SigningKey as RsaSigningKey, traits::PublicKeyParts};
        use sha2::Sha256;
        use signature::{SignatureEncoding as _, Signer as _};
        use veraxiv_crypto::{Algorithm, LocalSecret};

        fn trusted(
            tenant: &str,
            issuer: &str,
            kind: &str,
            key_id: &str,
            public_key: Vec<u8>,
            now: DateTime<Utc>,
        ) -> TrustedKey {
            TrustedKey {
                tenant_id: tenant.into(),
                issuer: issuer.into(),
                kind: kind.into(),
                key_id: key_id.into(),
                algorithm: Algorithm::Ed25519,
                public_key,
                not_before: now - chrono::Duration::minutes(5),
                not_after: now + chrono::Duration::hours(1),
                retired_at: None,
                invalid_from: None,
                entire_history_invalid: false,
            }
        }

        fn signed_decision(
            outcome: &str,
            now: DateTime<Utc>,
        ) -> (Vec<u8>, TrustedKey, String, u64) {
            let key = SigningKey::from_bytes(&[51u8; 32]);
            let bundle_digest = format!("sha256:{}", "d".repeat(64));
            let trust = trusted(
                "tenant-a",
                "policy-issuer",
                "policy-decision",
                "decision-key",
                key.verifying_key().to_bytes().to_vec(),
                now,
            );
            let signer = LocalSigner::new(LocalSecret::Ed25519(key), trust.clone(), false).unwrap();
            let payload = json!({
                "schema_version":"1.0","tenant_id":"tenant-a","kind":"policy-decision","issuer":"policy-issuer",
                "algorithm":"Ed25519","key_id":"decision-key","issued_at":now.to_rfc3339_opts(SecondsFormat::Millis,true),
                "decision_id":"decision-1","action_id":"act-1","action_digest":format!("sha256:{}","a".repeat(64)),
                "principal_id":"agent-principal","policy_bundle_digest":bundle_digest,"activation_generation":3,
                "delegation_state_digest":format!("sha256:{}","e".repeat(64)),"delegation_generation":1,
                "evidence_root":format!("sha256:{}","f".repeat(64)),"signal_refs":[],"outcome":outcome,
                "reason_codes":if outcome=="REQUIRE_APPROVAL" {json!(["APPROVAL_REQUIRED"])} else {json!([])},
                "matched_rules":if outcome=="REQUIRE_APPROVAL" {json!(["approval_required"])} else {json!(["all_mandatory_checks_passed"])},
                "required_obligations":[],"risk_tier":"R3",
                "expires_at":(now+chrono::Duration::minutes(2)).to_rfc3339_opts(SecondsFormat::Millis,true),
                "nonce":URL_SAFE_NO_PAD.encode([52u8;32])
            });
            (
                signer
                    .sign(&serde_json::to_vec(&payload).unwrap(), now)
                    .unwrap(),
                trust,
                bundle_digest,
                3,
            )
        }

        fn human_token(audience: &str, with_step_up: bool) -> (String, Value, RsaPrivateKey) {
            let private = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
            let public = private.to_public_key();
            let jwks = json!({"keys":[{"kty":"RSA","alg":"RS256","use":"sig","kid":"human-key",
                "n":URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),"e":URL_SAFE_NO_PAD.encode(public.e().to_bytes_be())}]});
            let token = human_token_signed(&private, audience, with_step_up);
            (token, jwks, private)
        }

        fn human_token_signed(
            private: &RsaPrivateKey,
            audience: &str,
            with_step_up: bool,
        ) -> String {
            let now = Utc::now().timestamp() as u64;
            // Controlled signed test input only; never reads a real human token.
            let session = std::env::var("VERAXIV_S58_TEST_HUMAN_SESSION")
                .unwrap_or_else(|_| "session-a".into());
            assert!(["session-a", "-human-session", "_human-session"].contains(&session.as_str()));
            let mut claims = json!({"iss":"https://human-issuer.invalid","sub":"sub-a","aud":audience,"azp":"veraxiv-console-client",
                "sid":session,"jti":format!("jti-{}",URL_SAFE_NO_PAD.encode([53u8;12])),"iat":now,"exp":now+300});
            if with_step_up {
                claims["acr"] = json!("urn:veraxiv:mfa");
                claims["amr"] = json!(["otp"]);
                claims["auth_time"] = json!(now);
            }
            let header =
                URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"human-key","typ":"JWT"}"#);
            let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
            let signed = format!("{header}.{body}");
            let signature = RsaSigningKey::<Sha256>::new(private.clone()).sign(signed.as_bytes());
            format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
        }

        fn context(policy: Vec<u8>, bundle_digest: String, generation: u64) -> ApprovalContext {
            let policy_decision_digest = raw_digest(&policy);
            let action_digest = format!("sha256:{}", "a".repeat(64));
            let facts = json!({"tenant_id":"tenant-a","action_id":"act-1","action_digest":action_digest,
                "action_type":"deploy.promote","resource_id":"api-prod","environment":"production","task_ids":["task-a"],
                "initiating_principal_id":"initiator-a",
                "policy_bundle_digest":bundle_digest,"activation_generation":generation,
                "required_approval_roles":["release-manager"],"delegation_state_digest":format!("sha256:{}","e".repeat(64)),
                "evidence_root":format!("sha256:{}","f".repeat(64)),"target_preconditions":{"revision":"r1"},"required_obligations":[]});
            let digest = raw_digest(&veraxiv_crypto::canonicalize_value(&facts).unwrap());
            ApprovalContext {
                tenant_id: "tenant-a".into(),
                action_id: "act-1".into(),
                action_digest,
                decision_context_digest: digest,
                basis_decision_digest: policy_decision_digest,
                decision_context: facts,
                policy_decision_envelope: policy,
                policy_bundle_digest: bundle_digest,
                activation_generation: generation,
                action_type: "deploy.promote".into(),
                resource_id: "api-prod".into(),
                environment: "production".into(),
                task_ids: vec!["task-a".into()],
                initiating_principal_id: "initiator-a".into(),
                additional_prohibited_reviewers: ["agent-principal".into()].into_iter().collect(),
                required_roles: ["release-manager".into()].into_iter().collect(),
                step_up_required: true,
                ttl_ms: 60_000,
                max_ttl_ms: 120_000,
            }
        }

        #[test]
        fn original_sql_review_requires_current_human_scope_and_committed_audit() {
            let dsn = std::env::var("VERAXIV_S05_DSN").expect("owned S35 fixture");
            let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
            let (decision, key, bundle, generation) = signed_decision("REQUIRE_APPROVAL", now);
            let mut ctx = context(decision, bundle, generation);
            ctx.action_type = "database.write".into();
            ctx.resource_id = "app.sessions".into();
            ctx.decision_context["action_type"] = json!(ctx.action_type);
            ctx.decision_context["resource_id"] = json!(ctx.resource_id);
            ctx.decision_context["target_preconditions"] = json!({"resource":{"provider":"postgres","type":"database_table","database":"owned","environment":"production"},"parameters":{"request_digest":format!("sha256:{}","b".repeat(64)),"predicate_digest":format!("sha256:{}","c".repeat(64)),"operation":"delete_rows"}});
            ctx.decision_context_digest =
                raw_digest(&canonicalize_value(&ctx.decision_context).unwrap());
            let (token, jwks, private) = human_token("veraxiv-console", true);
            let auth = HumanAuthProfile::new(
                "https://human-issuer.invalid".into(),
                "veraxiv-console".into(),
                "veraxiv-console-client".into(),
                "JWT".into(),
                "sid".into(),
                600,
                2,
                1,
                "urn:veraxiv:mfa".into(),
                "otp".into(),
                300,
                &serde_json::to_vec(&jwks).unwrap(),
            )
            .unwrap();
            let mut store = ApprovalStore::new(
                Client::connect(&dsn, postgres::NoTls).unwrap(),
                auth,
                vec![key],
                false,
            );
            let projection = || {
                Ok(
                    json!({"authorization":"NONE","verification":"EXACT_SQL_AND_NORMALIZATION_VERIFIED","action_id":"act-1","statement":"DELETE FROM app.sessions WHERE id = 731","request_digest":format!("sha256:{}","b".repeat(64)),"predicate_digest":format!("sha256:{}","c".repeat(64)),"operation":"delete_rows","database":"owned","environment":"production","table":"app.sessions","predicate":"id = 731"}),
                )
            };
            let signing_key=SigningKey::from_bytes(&[57;32]);
            let access_trust=trusted("tenant-a","sql-review-issuer","evidence-record","sql-review-key",signing_key.verifying_key().to_bytes().to_vec(),now);
            let access_signer=LocalSigner::new(LocalSecret::Ed25519(signing_key),access_trust.clone(),false).unwrap();
            let audit = |tx: &mut Transaction<'_>, principal: &str, context: &ApprovalContext, token_digest: &str, projection: &Value| {
                assert_eq!(principal,"reviewer-a");assert_eq!(token_digest,raw_digest(token.as_bytes()));
                sql_review_audit::record_access(tx,context,principal,token_digest,projection,&access_signer)
            };
            let result = store
                .inspect_original_sql(&token, &ctx, projection, audit)
                .unwrap();
            assert_eq!(result["authorization"], "NONE");
            println!(
                "SQL reviewer case: original MFA/current human scope and committed access audit passed"
            );
            let count = |store: &mut ApprovalStore| {
                let mut tx = store.client.transaction().unwrap();
                tx.query_one(
                    "SELECT set_config('veraxiv.tenant_id','tenant-a',true)",
                    &[],
                )
                .unwrap();
                let count = tx
                    .query_one(
                        "SELECT count(*) FROM vrx_approval.sql_review_access",
                        &[],
                    )
                    .unwrap()
                    .get::<_, i64>(0);
                tx.rollback().unwrap();
                count
            };
            assert_eq!(count(&mut store), 1);
            let mut tx=store.client.transaction().unwrap();
            tx.query_one("SELECT set_config('veraxiv.tenant_id','tenant-a',true)",&[]).unwrap();
            let record=tx.query_one("SELECT envelope,content FROM vrx_approval.sql_review_access",&[]).unwrap();
            let envelope:Value=record.get(0);let content:Value=record.get(1);tx.rollback().unwrap();
            veraxiv_crypto::verify_envelope(&canonicalize_value(&envelope).unwrap(),"evidence-record","tenant-a",std::slice::from_ref(&access_trust),false).unwrap();
            assert_eq!(envelope["payload"]["content_digest"],raw_digest(&canonicalize_value(&content).unwrap()));
            assert_eq!(content["authorization"],"NONE");assert_eq!(content["reviewer_principal_id"],"reviewer-a");
            let mut tampered=content.clone();tampered["reviewer_principal_id"]=json!("other-reviewer");
            assert_ne!(envelope["payload"]["content_digest"],raw_digest(&canonicalize_value(&tampered).unwrap()));
            let serialized=canonicalize_value(&content).unwrap();
            assert!(!serialized.windows(token.len()).any(|bytes|bytes==token.as_bytes()));
            assert!(!String::from_utf8(serialized).unwrap().contains("DELETE FROM"));
            println!("SQL reviewer case: public signature/content commitment verifies actor without SQL or JWT");
            let mut tx=store.client.transaction().unwrap();
            tx.query_one("SELECT set_config('veraxiv.tenant_id','tenant-b',true)",&[]).unwrap();
            assert_eq!(tx.query_one("SELECT count(*) FROM vrx_approval.sql_review_access",&[]).unwrap().get::<_,i64>(0),0);tx.rollback().unwrap();
            let mut migrator=Client::connect(&std::env::var("VERAXIV_S35_MIGRATOR_DSN").unwrap(),postgres::NoTls).unwrap();
            for mutation in ["UPDATE vrx_approval.sql_review_access SET principal_id='changed'", "DELETE FROM vrx_approval.sql_review_access"] {
                let mut tx=migrator.transaction().unwrap();let error=tx.execute(mutation,&[]).unwrap_err();
                assert_eq!(error.code().unwrap().code(),"23514");tx.rollback().unwrap();
            }
            for mode in ["missing", "null", "plaintext"] {
                let mut modified=content.clone();
                match mode {
                    "missing"=>{modified.as_object_mut().unwrap().remove("action_digest");},
                    "null"=>modified["action_digest"]=Value::Null,
                    _=>modified["sql"]=json!("DELETE FROM must_not_enter_audit"),
                }
                let access=format!("negative-{mode}");let mut changed_envelope=envelope.clone();changed_envelope["payload"]["evidence_id"]=json!(access);
                let mut tx=migrator.transaction().unwrap();
                let error=tx.execute("INSERT INTO vrx_approval.sql_review_access SELECT tenant_id,$1,principal_id,action_id,action_digest,decision_digest,request_digest,original_proof_digest,reviewer_version,occurred_at,$2,$3 FROM vrx_approval.sql_review_access",
                    &[&access,&changed_envelope,&modified]).unwrap_err();
                assert_eq!(error.code().unwrap().code(),"23514");tx.rollback().unwrap();
            }
            println!("SQL reviewer case: actual access rows enforce tenant isolation, append-only mutation and closed non-plaintext bindings");
            let approval_key=SigningKey::from_bytes(&[58;32]);
            let wrong_scope=trusted("tenant-a","approval-issuer","approval-record","approval-key",approval_key.verifying_key().to_bytes().to_vec(),now);
            let approval_signer=LocalSigner::new(LocalSecret::Ed25519(approval_key),wrong_scope,false).unwrap();
            assert!(matches!(sql_review_audit::sign_access(&approval_signer,&ctx,"reviewer-a",2,&raw_digest(token.as_bytes()),projection().unwrap()["request_digest"].as_str().unwrap(),"access-test",now),Err(Error::Request)));
            assert!(matches!(sql_review_audit::sign_access(&access_signer,&ctx,"reviewer-a",0,&raw_digest(token.as_bytes()),projection().unwrap()["request_digest"].as_str().unwrap(),"access-test",now),Err(Error::Request)));
            println!("SQL reviewer case: approval signing scope and invalid reviewer version cannot create access evidence");
            let failed_audit = |tx: &mut Transaction<'_>,
                                principal: &str,
                                context: &ApprovalContext,
                                proof: &str,
                                projection: &Value| {
                audit(tx, principal, context, proof, projection)?;
                Err(Error::Storage)
            };
            assert_eq!(
                store
                    .inspect_original_sql(&token, &ctx, projection, failed_audit)
                    .unwrap_err(),
                Error::Storage
            );
            assert_eq!(count(&mut store), 1);
            println!("SQL reviewer case: audit failure rolls back and releases no projection");
            let no_read = || -> Result<Value> { panic!("unauthorized custody callback invoked") };
            let no_audit =
                |_: &mut Transaction<'_>,
                 _: &str,
                 _: &ApprovalContext,
                 _: &str,
                 _: &Value|
                 -> Result<()> { panic!("unauthorized audit callback invoked") };
            assert_eq!(
                store
                    .inspect_original_sql(&token, &ctx, || Err(Error::Storage), no_audit)
                    .unwrap_err(),
                Error::Storage
            );
            println!("SQL reviewer case: unavailable custody refuses without access audit");
            for field in ["request_digest", "table", "authorization"] {
                let malformed = || {
                    let mut value = projection()?;
                    value[field] = json!("changed");
                    Ok(value)
                };
                assert_eq!(
                    store
                        .inspect_original_sql(&token, &ctx, malformed, no_audit)
                        .unwrap_err(),
                    Error::Request
                );
            }
            let unexpected = || {
                let mut value = projection()?;
                value["credential"] = json!("must never be returned");
                Ok(value)
            };
            assert_eq!(
                store
                    .inspect_original_sql(&token, &ctx, unexpected, no_audit)
                    .unwrap_err(),
                Error::Request
            );
            println!(
                "SQL reviewer case: altered binding/permission and unknown credential field refuse"
            );
            let locked_read = || {
                let mut admin = Client::connect(
                    &std::env::var("VERAXIV_S35_ADMIN_DSN").unwrap(),
                    postgres::NoTls,
                )
                .unwrap();
                let mut tx = admin.transaction().unwrap();
                tx.query_one(
                    "SELECT set_config('veraxiv.tenant_id','tenant-a',true)",
                    &[],
                )
                .unwrap();
                tx.batch_execute(
                    "SET LOCAL lock_timeout='250ms'; SET LOCAL statement_timeout='2s'",
                )
                .unwrap();
                let error=tx.execute("UPDATE vrx_approval.reviewers SET version=version+1 WHERE tenant_id='tenant-a' AND principal_id='reviewer-a'",&[]).unwrap_err();
                assert_eq!(error.code().unwrap().code(), "55P03");
                tx.rollback().unwrap();
                projection()
            };
            store
                .inspect_original_sql(&token, &ctx, locked_read, audit)
                .unwrap();
            assert_eq!(count(&mut store), 2);
            println!(
                "SQL reviewer case: live reviewer authority stays locked through custody and audit"
            );
            let no_mfa = human_token_signed(&private, "veraxiv-console", false);
            assert_eq!(
                store
                    .inspect_original_sql(&no_mfa, &ctx, no_read, no_audit)
                    .unwrap_err(),
                Error::StepUp
            );
            println!("SQL reviewer case: missing original MFA refuses before custody");
            let workload = human_token_signed(&private, "veraxiv-workload", true);
            assert_eq!(
                store
                    .inspect_original_sql(&workload, &ctx, no_read, no_audit)
                    .unwrap_err(),
                Error::Authentication
            );
            println!("SQL reviewer case: workload audience refuses before custody");
            for (label, field, value) in [
                ("resource", "resource_id", "other.table"),
                ("task", "task_ids", "other-task"),
                ("role", "required_approval_roles", "other-role"),
                ("initiator", "initiating_principal_id", "reviewer-a"),
            ] {
                let mut changed = ApprovalContext {
                    ..context(
                        ctx.policy_decision_envelope.clone(),
                        ctx.policy_bundle_digest.clone(),
                        ctx.activation_generation,
                    )
                };
                changed.action_type = ctx.action_type.clone();
                changed.resource_id = ctx.resource_id.clone();
                changed.decision_context = ctx.decision_context.clone();
                match field {
                    "resource_id" => changed.resource_id = value.into(),
                    "task_ids" => changed.task_ids = vec![value.into()],
                    "required_approval_roles" => {
                        changed.required_roles = [value.into()].into_iter().collect()
                    }
                    _ => changed.initiating_principal_id = value.into(),
                }
                changed.decision_context[field] =
                    if field == "task_ids" || field == "required_approval_roles" {
                        json!([value])
                    } else {
                        json!(value)
                    };
                changed.decision_context_digest =
                    raw_digest(&canonicalize_value(&changed.decision_context).unwrap());
                assert!(matches!(
                    store.inspect_original_sql(&token, &changed, no_read, no_audit),
                    Err(Error::Forbidden | Error::Scope)
                ));
                println!("SQL reviewer case: changed {label} refuses before custody");
            }
            let mut changed = context(
                ctx.policy_decision_envelope.clone(),
                ctx.policy_bundle_digest.clone(),
                ctx.activation_generation,
            );
            changed.tenant_id = "tenant-b".into();
            assert!(
                store
                    .inspect_original_sql(&token, &changed, no_read, no_audit)
                    .is_err()
            );
            println!("SQL reviewer case: mismatched tenant/context refuses before custody");
            let update = "UPDATE vrx_approval.reviewers SET version=version+1,status='revoked' WHERE tenant_id='tenant-a' AND principal_id='reviewer-a'";
            let mut admin = Client::connect(
                &std::env::var("VERAXIV_S35_ADMIN_DSN").unwrap(),
                postgres::NoTls,
            )
            .unwrap();
            admin
                .batch_execute("BEGIN; SELECT set_config('veraxiv.tenant_id','tenant-a',true)")
                .unwrap();
            admin.execute(update, &[]).unwrap();
            admin.batch_execute("COMMIT").unwrap();
            assert_eq!(
                store
                    .inspect_original_sql(&token, &ctx, no_read, no_audit)
                    .unwrap_err(),
                Error::Inactive
            );
            println!("SQL reviewer case: committed reviewer revocation refuses before custody");
        }

        #[test]
        fn real_human_jwt_to_signed_approval_rechecks_authority_and_is_idempotent() {
            let dsn = std::env::var("VERAXIV_S05_DSN")
                .expect("acceptance suite supplies a disposable PostgreSQL DSN");
            let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
            let (decision, decision_trust, bundle, generation) =
                signed_decision("REQUIRE_APPROVAL", now);
            let approval_context = context(decision, bundle, generation);
            let (token, jwks, human_private) = human_token("veraxiv-console", true);
            let auth = HumanAuthProfile::new(
                "https://human-issuer.invalid".into(),
                "veraxiv-console".into(),
                "veraxiv-console-client".into(),
                "JWT".into(),
                "sid".into(),
                600,
                2,
                1,
                "urn:veraxiv:mfa".into(),
                "otp".into(),
                300,
                &serde_json::to_vec(&jwks).unwrap(),
            )
            .unwrap();
            let runtime = Client::connect(&dsn, postgres::NoTls).unwrap();
            let mut store = ApprovalStore::new(runtime, auth, vec![decision_trust], false);
            let approval_key = SigningKey::from_bytes(&[54u8; 32]);
            let approval_trust = trusted(
                "tenant-a",
                "approval-issuer",
                "approval-record",
                "approval-key",
                approval_key.verifying_key().to_bytes().to_vec(),
                now,
            );
            let signer = LocalSigner::new(
                LocalSecret::Ed25519(approval_key),
                approval_trust.clone(),
                false,
            )
            .unwrap();
            let signing = SigningMetadata {
                issuer: "approval-issuer".into(),
                key_id: "approval-key".into(),
                algorithm: "Ed25519".into(),
            };
            let request = json!({"schema_version":"1.0","idempotency_key":"idem-service-1","disposition":"APPROVED"});
            let expectation = DecisionExpectation {
                tenant_id: &approval_context.tenant_id,
                action_id: &approval_context.action_id,
                action_digest: &approval_context.action_digest,
                policy_bundle_digest: &approval_context.policy_bundle_digest,
                activation_generation: approval_context.activation_generation,
            };
            verify_policy_decision(
                &approval_context.policy_decision_envelope,
                &expectation,
                &store.decision_keys,
                Utc::now(),
                false,
            )
            .unwrap();
            assert_eq!(
                raw_digest(&approval_context.policy_decision_envelope),
                approval_context.basis_decision_digest
            );
            let first = store
                .submit(&token, &request, &approval_context, &signing, &signer)
                .unwrap();
            assert_eq!(first.state, "REEVALUATION_REQUIRED");
            assert!(!first.replayed);
            let raw = serde_json::to_vec(&first.envelope).unwrap();
            veraxiv_crypto::verify_envelope(
                &raw,
                "approval-record",
                "tenant-a",
                &[approval_trust.clone()],
                false,
            )
            .unwrap();
            assert_eq!(
                first.envelope["payload"]["action_digest"],
                approval_context.action_digest
            );
            let replay = store
                .submit(&token, &request, &approval_context, &signing, &signer)
                .unwrap();
            assert!(replay.replayed);
            assert_eq!(replay.envelope, first.envelope);
            let mut conflict = request.clone();
            conflict["disposition"] = json!("DENIED");
            assert_eq!(
                store
                    .submit(&token, &conflict, &approval_context, &signing, &signer)
                    .unwrap_err(),
                Error::Conflict
            );

            let (wrong_audience, _, _) = human_token("veraxiv-workload", true);
            let mut new_request = request.clone();
            new_request["idempotency_key"] = json!("idem-wrong-audience");
            assert_eq!(
                store
                    .submit(
                        &wrong_audience,
                        &new_request,
                        &approval_context,
                        &signing,
                        &signer
                    )
                    .unwrap_err(),
                Error::Authentication
            );
            let no_step_up = human_token_signed(&human_private, "veraxiv-console", false);
            new_request["idempotency_key"] = json!("idem-no-step-up");
            assert_eq!(
                store
                    .submit(
                        &no_step_up,
                        &new_request,
                        &approval_context,
                        &signing,
                        &signer
                    )
                    .unwrap_err(),
                Error::StepUp
            );
            let allow_now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
            let (allow, _, bundle, generation) = signed_decision("ALLOW", allow_now);
            let denied_context = context(allow, bundle, generation);
            new_request["idempotency_key"] = json!("idem-no-required-approval");
            assert_eq!(
                store
                    .submit(&token, &new_request, &denied_context, &signing, &signer)
                    .unwrap_err(),
                Error::Forbidden
            );
        }
    }
}
