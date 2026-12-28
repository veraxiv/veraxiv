use postgres::{Client, IsolationLevel};
use serde_json::Value;
use veraxiv_crypto::{TrustedKey, canonicalize_value, object_digest, raw_digest, verify_envelope};

use crate::{
    BoundDecisionSignal, DecisionExpectation, PolicyError, RequiredSignalRef, Result,
    VerifiedBundle, VerifiedPolicyActivation, random_token, verify_policy_activation,
    verify_policy_decision, verify_policy_decision_record,
};
use chrono::{DateTime, Utc};
use serde_json::json;

/// A policy bundle selected from the tenant's ACTIVE control-plane row and matched
/// against the execution-plane activation head. Neither database status nor a
/// signature alone is sufficient to construct this value.
pub struct VerifiedActivePolicy {
    bundle: VerifiedBundle,
    activation: VerifiedPolicyActivation,
}

/// Tenant-bound immutable contract/provider binding whose latest lifecycle
/// evidence has been verified against deployment-owned evaluation trust keys.
#[derive(Debug, Clone)]
pub struct ActiveDecisionProvider {
    pub tenant_id: String,
    pub contract_id: String,
    pub contract_version: u64,
    pub contract_digest: String,
    pub contract: Value,
    pub input_schema: Value,
    pub output_schema: Value,
    pub provider_id: String,
    pub model: String,
    pub version: String,
    pub supported_output_types: Vec<String>,
    pub local_deployment: bool,
    pub hosted_deployment: bool,
    pub max_context_bytes: usize,
    pub redaction_profile: Option<String>,
    pub lifecycle_evidence_digest: String,
    pub lifecycle_envelope: Value,
    pub lifecycle_report: Value,
    pub lifecycle_report_digest: String,
}

/// Independently verified SHADOW lifecycle. Never publish its result as the
/// required enforcement signal; projection data carries no ACTIVE authority.
pub struct ShadowDecisionProvider(ActiveDecisionProvider);
impl ShadowDecisionProvider {
    pub fn projection(&self)->&ActiveDecisionProvider { &self.0 }
}

impl VerifiedActivePolicy {
    pub fn bundle(&self) -> &VerifiedBundle {
        &self.bundle
    }

    pub fn activation(&self) -> &VerifiedPolicyActivation {
        &self.activation
    }
}

/// A lease-fenced result publication request. The caller must have freshly
/// authenticated the workload and rechecked current identity, delegation, and
/// evidence before constructing this value; this transaction independently
/// fences the outbox, action, signed decision, and policy activation head.
pub struct EvaluationPublication<'a> {
    pub tenant_id: &'a str,
    pub action_id: &'a str,
    pub event_id: &'a str,
    pub lease_owner: &'a str,
    pub lease_token: &'a str,
    pub request_digest: &'a str,
    pub normalized_intent: &'a Value,
    pub decision_envelope: &'a [u8],
    pub signals: &'a [BoundDecisionSignal],
    pub evidence_records: &'a [Value],
}

/// A fresh signed policy result derived from a current approval-evidence snapshot.
/// The original action evaluation remains immutable; this publication appends a
/// numbered run and advances only the action authorization projection.
pub struct ReevaluationPublication<'a> {
    pub signals: &'a [BoundDecisionSignal],
    pub tenant_id: &'a str,
    pub action_id: &'a str,
    pub principal_id: &'a str,
    pub action_digest: &'a str,
    pub predecessor_digest: &'a str,
    pub approval_evidence_digest: &'a str,
    pub approval_context_digest: Option<&'a str>,
    pub approval_status: &'a str,
    pub expected_reviewer_authority: &'a Value,
    pub approval_snapshot: &'a Value,
    pub decision_envelope: &'a [u8],
    pub evidence_records: &'a [Value],
}

/// Immutable proposal data plus the freshly claimed outbox fence. The caller
/// must still authenticate the workload and compare its principal before
/// using `intent` for any normalization or policy work.
#[derive(Debug, Clone)]
pub struct LeasedActionProposal {
    pub tenant_id: String,
    pub action_id: String,
    pub event_id: String,
    pub principal_id: String,
    pub request_digest: String,
    pub lease_owner: String,
    pub lease_token: String,
    pub lease_until: DateTime<Utc>,
    pub attempt: i32,
    pub intent: Value,
}

/// Claims one proposal for an already authenticated tenant/principal. The
/// outbox row is locked and the request digest is recomputed from immutable
/// bytes before the fenced lease becomes visible to another worker.
pub fn lease_action_proposal(
    client: &mut Client,
    tenant_id: &str,
    action_id: &str,
    authenticated_principal_id: &str,
    lease_owner: &str,
    now: DateTime<Utc>,
    lease_ttl: chrono::Duration,
) -> Result<LeasedActionProposal> {
    if !valid_id(tenant_id)
        || !valid_id(action_id)
        || !valid_id(authenticated_principal_id)
        || !valid_id(lease_owner)
        || lease_ttl <= chrono::Duration::zero()
        || lease_ttl > chrono::Duration::seconds(60)
    {
        return Err(PolicyError::Decision);
    }
    let mut transaction = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .map_err(|_| PolicyError::Storage)?;
    transaction
        .query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&tenant_id],
        )
        .map_err(|_| PolicyError::Storage)?;
    let row = transaction
        .query_opt(
            "SELECT p.principal_id,p.request_digest,p.intent,o.event_id,o.attempts \
             FROM vrx_control.action_proposals p \
             JOIN vrx_control.action_proposal_state s USING(tenant_id,action_id) \
             JOIN vrx_control.action_proposal_outbox o ON o.tenant_id=p.tenant_id AND o.action_id=p.action_id \
             WHERE p.tenant_id=$1 AND p.action_id=$2 AND p.principal_id=$3 \
               AND s.authorization_outcome='EVALUATING' AND s.lifecycle IN ('PROPOSED','NORMALIZING','EVALUATING') \
               AND ((o.status='pending' AND o.available_at<=$4) OR (o.status='leased' AND o.lease_until<=$4)) \
             FOR UPDATE OF s,o SKIP LOCKED",
            &[&tenant_id, &action_id, &authenticated_principal_id, &now],
        )
        .map_err(|_| PolicyError::Storage)?
        .ok_or(PolicyError::Decision)?;
    let principal_id: String = row
        .try_get("principal_id")
        .map_err(|_| PolicyError::Decision)?;
    let request_digest: String = row
        .try_get("request_digest")
        .map_err(|_| PolicyError::Decision)?;
    let intent: Value = row.try_get("intent").map_err(|_| PolicyError::Decision)?;
    let event_id: String = row.try_get("event_id").map_err(|_| PolicyError::Decision)?;
    let attempts: i32 = row.try_get("attempts").map_err(|_| PolicyError::Decision)?;
    if principal_id != authenticated_principal_id
        || raw_digest(
            &veraxiv_crypto::canonicalize_value(&intent).map_err(|_| PolicyError::Decision)?,
        ) != request_digest
    {
        return Err(PolicyError::Decision);
    }
    let token = uuid_token()?;
    let lease_until = now + lease_ttl;
    let changed = transaction
        .execute(
            "UPDATE vrx_control.action_proposal_outbox \
             SET status='leased',attempts=attempts+1,lease_owner=$4,lease_until=$5,lease_token=$6 \
             WHERE tenant_id=$1 AND event_id=$2 AND action_id=$3 \
               AND ((status='pending' AND available_at<=$7) OR (status='leased' AND lease_until<=$7))",
            &[&tenant_id, &event_id, &action_id, &lease_owner, &lease_until, &token, &now],
        )
        .map_err(|_| PolicyError::Storage)?;
    if changed != 1 {
        return Err(PolicyError::Decision);
    }
    transaction.commit().map_err(|_| PolicyError::Storage)?;
    Ok(LeasedActionProposal {
        tenant_id: tenant_id.to_owned(),
        action_id: action_id.to_owned(),
        event_id,
        principal_id,
        request_digest,
        lease_owner: lease_owner.to_owned(),
        lease_token: token,
        lease_until,
        attempt: attempts + 1,
        intent,
    })
}

/// Relinquishes only the exact still-live lease. Retryable failures receive a
/// capped exponential delay; permanent failures or the twelfth attempt become
/// terminal without manufacturing an authorization result.
pub fn release_action_proposal_lease(
    client: &mut Client,
    lease: &LeasedActionProposal,
    retryable: bool,
    now: DateTime<Utc>,
) -> Result<bool> {
    let mut transaction = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .map_err(|_| PolicyError::Storage)?;
    transaction
        .query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&lease.tenant_id],
        )
        .map_err(|_| PolicyError::Storage)?;
    let changed = transaction
        .execute(
            "UPDATE vrx_control.action_proposal_outbox \
             SET status=CASE WHEN $7 AND attempts<12 THEN 'pending' ELSE 'failed' END, \
                 available_at=CASE WHEN $7 THEN $6 + \
                   (LEAST(30000,250*(2^LEAST(attempts,7)))::int * interval '1 millisecond') \
                   ELSE available_at END, \
                 lease_owner=NULL,lease_until=NULL,lease_token=NULL \
             WHERE tenant_id=$1 AND event_id=$2 AND action_id=$3 AND status='leased' \
               AND lease_owner=$4 AND lease_token=$5 AND lease_until>$6",
            &[
                &lease.tenant_id,
                &lease.event_id,
                &lease.action_id,
                &lease.lease_owner,
                &lease.lease_token,
                &now,
                &retryable,
            ],
        )
        .map_err(|_| PolicyError::Storage)?;
    transaction.commit().map_err(|_| PolicyError::Storage)?;
    Ok(changed == 1)
}

/// Records a permanent evaluation failure as an explicit non-authorizing state
/// and event while closing the exact lease in the same transaction.
pub fn fail_action_proposal_evaluation(
    client: &mut Client,
    lease: &LeasedActionProposal,
    reason_code: &str,
    now: DateTime<Utc>,
) -> Result<bool> {
    const REASONS: &[&str] = &[
        "IDENTITY_UNVERIFIED",
        "DELEGATION_SCOPE_VIOLATION",
        "POLICY_INVALID",
        "POLICY_UNAVAILABLE",
        "ACTION_CHANGED",
    ];
    if !REASONS.contains(&reason_code) {
        return Err(PolicyError::Decision);
    }
    let mut transaction = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .map_err(|_| PolicyError::Storage)?;
    transaction
        .query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&lease.tenant_id],
        )
        .map_err(|_| PolicyError::Storage)?;
    let current = transaction
        .query_opt(
            "SELECT s.version,o.attempts \
             FROM vrx_control.action_proposal_state s \
             JOIN vrx_control.action_proposal_outbox o USING(tenant_id,action_id) \
             WHERE s.tenant_id=$1 AND s.action_id=$2 AND s.authorization_outcome='EVALUATING' \
               AND o.event_id=$3 AND o.status='leased' AND o.lease_owner=$4 \
               AND o.lease_token=$5 AND o.lease_until>$6 \
             FOR UPDATE OF s,o",
            &[
                &lease.tenant_id,
                &lease.action_id,
                &lease.event_id,
                &lease.lease_owner,
                &lease.lease_token,
                &now,
            ],
        )
        .map_err(|_| PolicyError::Storage)?;
    let Some(current) = current else {
        transaction.commit().map_err(|_| PolicyError::Storage)?;
        return Ok(false);
    };
    let version: i64 = current
        .try_get("version")
        .map_err(|_| PolicyError::Decision)?;
    let attempts: i32 = current
        .try_get("attempts")
        .map_err(|_| PolicyError::Decision)?;
    let event_id = format!("ev-{}", random_token()?);
    let changed_state = transaction
        .execute(
            "UPDATE vrx_control.action_proposal_state \
             SET version=version+1,lifecycle='REJECTED',authorization_outcome='ERROR_FAIL_CLOSED',updated_at=$3 \
             WHERE tenant_id=$1 AND action_id=$2 AND version=$4 AND authorization_outcome='EVALUATING'",
            &[&lease.tenant_id, &lease.action_id, &now, &version],
        )
        .map_err(|_| PolicyError::Storage)?;
    if changed_state != 1 {
        return Err(PolicyError::Decision);
    }
    let changed_outbox = transaction
        .execute(
            "UPDATE vrx_control.action_proposal_outbox \
             SET status='failed',lease_owner=NULL,lease_until=NULL,lease_token=NULL \
             WHERE tenant_id=$1 AND event_id=$2 AND action_id=$3 AND status='leased' \
               AND lease_owner=$4 AND lease_token=$5 AND lease_until>$6",
            &[
                &lease.tenant_id,
                &lease.event_id,
                &lease.action_id,
                &lease.lease_owner,
                &lease.lease_token,
                &now,
            ],
        )
        .map_err(|_| PolicyError::Storage)?;
    if changed_outbox != 1 {
        return Err(PolicyError::Decision);
    }
    transaction
        .execute(
            "INSERT INTO vrx_control.action_proposal_events(tenant_id,event_id,action_id,action_version,event_type,payload) \
             VALUES($1,$2,$3,$4,'action.rejected',$5)",
            &[
                &lease.tenant_id,
                &event_id,
                &lease.action_id,
                &(version + 1),
                &json!({"reason_code":reason_code,"attempt":attempts}),
            ],
        )
        .map_err(|_| PolicyError::Storage)?;
    transaction.commit().map_err(|_| PolicyError::Storage)?;
    Ok(true)
}

fn uuid_token() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| PolicyError::Io)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

/// Verifies and atomically publishes a Rust-produced evaluation result. This
/// method deliberately has no access to `vrx_execution.actions`: ALLOW advances
/// authorization state only and never creates an execution row or claim.
fn validate_evidence_manifest(tenant:&str,records:&[Value],decision:&Value)->Result<()> {
    if records.len()>64 || records.iter().any(|record| record["payload"]["tenant_id"]!=tenant) { return Err(PolicyError::Decision); }
    let root=veraxiv_crypto::evidence_envelope_root(records).map_err(|_| PolicyError::Decision)?;
    if decision["payload"]["evidence_root"]!=root { return Err(PolicyError::Decision); }
    Ok(())
}

fn persist_evidence_manifest(transaction:&mut postgres::Transaction<'_>,tenant:&str,action_id:&str,decision_digest:&str,records:&[Value],decision:&Value)->Result<()> {
    let manifest=Value::Array(records.to_vec());
    let root=decision["payload"]["evidence_root"].as_str().ok_or(PolicyError::Decision)?;
    transaction.execute("INSERT INTO vrx_control.action_evidence_manifests(tenant_id,action_id,decision_digest,evidence_root,records) VALUES($1,$2,$3,$4,$5)",
        &[&tenant,&action_id,&decision_digest,&root,&manifest]).map_err(|_| PolicyError::Storage)?;
    Ok(())
}

pub fn publish_evaluation(
    client: &mut Client,
    publication: EvaluationPublication<'_>,
    policy: &VerifiedActivePolicy,
    decision_keys: &[TrustedKey],
    p256_enabled: bool,
    now: DateTime<Utc>,
) -> Result<String> {
    if publication.tenant_id.is_empty()
        || publication.tenant_id.len() > 128
        || !valid_id(publication.action_id)
        || !valid_id(publication.event_id)
        || !valid_id(publication.lease_owner)
        || publication.lease_token.is_empty()
        || publication.lease_token.len() > 128
        || !valid_digest(publication.request_digest)
    {
        return Err(PolicyError::Decision);
    }
    veraxiv_contracts::validate("action-intent", publication.normalized_intent)
        .map_err(|_| PolicyError::Decision)?;
    let intent_bytes = veraxiv_crypto::canonicalize_value(publication.normalized_intent)
        .map_err(|_| PolicyError::Decision)?;
    let action_digest = veraxiv_crypto::object_digest("action-intent", &intent_bytes)
        .map_err(|_| PolicyError::Decision)?;
    let payload = &publication.normalized_intent;
    if payload["tenant_id"].as_str() != Some(publication.tenant_id)
        || payload["action_id"].as_str() != Some(publication.action_id)
    {
        return Err(PolicyError::Decision);
    }
    let envelope: Value =
        serde_json::from_slice(publication.decision_envelope).map_err(|_| PolicyError::Decision)?;
    validate_evidence_manifest(publication.tenant_id,publication.evidence_records,&envelope)?;
    veraxiv_contracts::validate("policy-decision-envelope", &envelope)
        .map_err(|_| PolicyError::Decision)?;
    let signed_bundle_digest = envelope["payload"]["policy_bundle_digest"]
        .as_str()
        .ok_or(PolicyError::Decision)?;
    let signed_generation = envelope["payload"]["activation_generation"]
        .as_u64()
        .ok_or(PolicyError::Decision)?;
    let decision = verify_policy_decision(
        publication.decision_envelope,
        &DecisionExpectation {
            tenant_id: publication.tenant_id,
            action_id: publication.action_id,
            action_digest: &action_digest,
            policy_bundle_digest: signed_bundle_digest,
            activation_generation: signed_generation,
        },
        decision_keys,
        now,
        p256_enabled,
    )?;
    if decision.payload()["principal_id"].as_str() != payload["principal_id"].as_str()
        || decision.payload()["tenant_id"].as_str() != Some(publication.tenant_id)
        || !matches!(
            decision.outcome(),
            "ALLOW"
                | "DENY"
                | "REQUIRE_APPROVAL"
                | "REQUIRE_VERIFICATION"
                | "DEFER"
                | "ERROR_FAIL_CLOSED"
        )
    {
        return Err(PolicyError::Decision);
    }
    validate_signal_manifest(publication.signals, publication.tenant_id, publication.action_id, &action_digest, decision.payload(), now)?;
    let decision_digest = raw_digest(publication.decision_envelope);

    let mut transaction = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .map_err(|_| PolicyError::Storage)?;
    transaction
        .query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&publication.tenant_id],
        )
        .map_err(|_| PolicyError::Storage)?;

    // A retry after a committed write may arrive after lease completion or a
    // later policy rotation. Return only the exact immutable result; a different
    // signed envelope for the same action is always a conflict.
    if let Some(existing) = transaction
        .query_opt(
            "SELECT p.principal_id,e.action_digest,e.decision_digest,e.outcome FROM vrx_control.action_proposals p JOIN vrx_control.action_evaluations e USING(tenant_id,action_id) WHERE p.tenant_id=$1 AND p.action_id=$2",
            &[&publication.tenant_id, &publication.action_id],
        )
        .map_err(|_| PolicyError::Storage)?
    {
        let principal: String = existing
            .try_get("principal_id")
            .map_err(|_| PolicyError::Decision)?;
        let stored_action_digest: String = existing
            .try_get("action_digest")
            .map_err(|_| PolicyError::Decision)?;
        let stored_decision_digest: String = existing
            .try_get("decision_digest")
            .map_err(|_| PolicyError::Decision)?;
        let stored_outcome: String = existing
            .try_get("outcome")
            .map_err(|_| PolicyError::Decision)?;
        if payload["principal_id"].as_str() != Some(principal.as_str())
            || decision.payload()["principal_id"].as_str() != Some(principal.as_str())
            || stored_action_digest != action_digest
            || stored_decision_digest != decision_digest
            || stored_outcome != decision.outcome()
        {
            return Err(PolicyError::Decision);
        }
        transaction.commit().map_err(|_| PolicyError::Storage)?;
        return Ok(stored_outcome);
    }
    if signed_bundle_digest != policy.bundle.digest()
        || signed_generation != policy.activation.generation()
    {
        return Err(PolicyError::Bundle);
    }

    // Use the same control-policy -> execution-activation lock order as policy
    // activation writers to avoid a cross-schema deadlock during rollout.
    let active_record = transaction
        .query_opt(
            "SELECT bundle_digest,activation_generation FROM vrx_control_private.lock_active_evaluation_policy($1)",
            &[&publication.tenant_id],
        )
        .map_err(|_| PolicyError::Storage)?
        .ok_or(PolicyError::Bundle)?;
    let record_digest: String = active_record
        .try_get("bundle_digest")
        .map_err(|_| PolicyError::Bundle)?;
    let record_generation: i64 = active_record
        .try_get("activation_generation")
        .map_err(|_| PolicyError::Bundle)?;
    if record_digest != policy.bundle.digest()
        || record_generation != policy.activation.generation() as i64
    {
        return Err(PolicyError::Bundle);
    }
    let activation = transaction
        .query_opt(
            "SELECT bundle_digest,generation,status FROM vrx_execution_private.lock_evaluation_activation($1)",
            &[&publication.tenant_id],
        )
        .map_err(|_| PolicyError::Storage)?
        .ok_or(PolicyError::Bundle)?;
    let current_digest: String = activation
        .try_get("bundle_digest")
        .map_err(|_| PolicyError::Bundle)?;
    let current_generation: i64 = activation
        .try_get("generation")
        .map_err(|_| PolicyError::Bundle)?;
    let current_status: String = activation
        .try_get("status")
        .map_err(|_| PolicyError::Bundle)?;
    if current_digest != policy.bundle.digest()
        || current_generation != policy.activation.generation() as i64
        || current_status != "active"
    {
        return Err(PolicyError::Bundle);
    }

    let proposal = transaction
        .query_opt(
            "SELECT p.principal_id,p.request_digest,s.version,s.authorization_outcome,o.status,o.lease_owner,o.lease_token,o.lease_until \
             FROM vrx_control.action_proposals p \
             JOIN vrx_control.action_proposal_state s USING(tenant_id,action_id) \
             JOIN vrx_control.action_proposal_outbox o ON o.tenant_id=p.tenant_id AND o.action_id=p.action_id AND o.event_id=$3 \
             WHERE p.tenant_id=$1 AND p.action_id=$2 FOR UPDATE OF s,o",
            &[&publication.tenant_id, &publication.action_id, &publication.event_id],
        )
        .map_err(|_| PolicyError::Storage)?
        .ok_or(PolicyError::Decision)?;
    let principal: String = proposal
        .try_get("principal_id")
        .map_err(|_| PolicyError::Decision)?;
    let request_digest: String = proposal
        .try_get("request_digest")
        .map_err(|_| PolicyError::Decision)?;
    let version: i64 = proposal
        .try_get("version")
        .map_err(|_| PolicyError::Decision)?;
    let state_outcome: String = proposal
        .try_get("authorization_outcome")
        .map_err(|_| PolicyError::Decision)?;
    let outbox_status: String = proposal
        .try_get("status")
        .map_err(|_| PolicyError::Decision)?;
    let lease_owner: Option<String> = proposal
        .try_get("lease_owner")
        .map_err(|_| PolicyError::Decision)?;
    let lease_token: Option<String> = proposal
        .try_get("lease_token")
        .map_err(|_| PolicyError::Decision)?;
    let lease_until: Option<DateTime<Utc>> = proposal
        .try_get("lease_until")
        .map_err(|_| PolicyError::Decision)?;
    if payload["principal_id"].as_str() != Some(principal.as_str())
        || decision.payload()["principal_id"].as_str() != Some(principal.as_str())
        || request_digest != publication.request_digest
        || state_outcome != "EVALUATING"
        || outbox_status != "leased"
        || lease_owner.as_deref() != Some(publication.lease_owner)
        || lease_token.as_deref() != Some(publication.lease_token)
        || lease_until.is_none_or(|until| until <= now)
        || version <= 0
    {
        return Err(PolicyError::Decision);
    }

    // A conflicting envelope for the same action is never accepted. The worker
    // should use the authenticated result-read path after a lost response; it
    // must not attempt to republish against a reclaimed or completed lease.
    if let Some(existing) = transaction
        .query_opt(
            "SELECT decision_digest,outcome FROM vrx_control.action_evaluations WHERE tenant_id=$1 AND action_id=$2",
            &[&publication.tenant_id, &publication.action_id],
        )
        .map_err(|_| PolicyError::Storage)?
    {
        let digest: String = existing.try_get("decision_digest").map_err(|_| PolicyError::Decision)?;
        let outcome: String = existing.try_get("outcome").map_err(|_| PolicyError::Decision)?;
        if digest != decision_digest || outcome != decision.outcome() {
            return Err(PolicyError::Decision);
        }
        transaction.commit().map_err(|_| PolicyError::Storage)?;
        return Ok(outcome);
    }

    let outcome = decision.outcome();
    let generation =
        i64::try_from(policy.activation.generation()).map_err(|_| PolicyError::Bundle)?;
    let event_id = format!("ev-{}", random_token()?);
    let updated_state = transaction
        .execute(
            "INSERT INTO vrx_control.action_evaluations(tenant_id,action_id,action_digest,normalized_intent,decision_envelope,decision_digest,outcome,policy_bundle_digest,activation_generation,principal_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            &[&publication.tenant_id,&publication.action_id,&action_digest,publication.normalized_intent,&publication.decision_envelope,&decision_digest,&outcome,&policy.bundle.digest(),&generation,&principal],
        )
        .map_err(|_| PolicyError::Storage)?;
    if updated_state != 1 {
        return Err(PolicyError::Decision);
    }
    persist_evidence_manifest(&mut transaction,publication.tenant_id,publication.action_id,&decision_digest,publication.evidence_records,&envelope)?;
    persist_signal_manifest(&mut transaction, publication.signals, publication.tenant_id, publication.action_id, &action_digest)?;
    transaction
        .execute(
            "UPDATE vrx_control.action_proposal_state SET version=version+1,authorization_outcome=$3,approval_status=CASE WHEN $3='REQUIRE_APPROVAL' THEN 'WAITING_APPROVAL' ELSE 'NOT_REQUIRED' END,normalization_complete=true,updated_at=clock_timestamp() WHERE tenant_id=$1 AND action_id=$2 AND authorization_outcome='EVALUATING'",
            &[&publication.tenant_id,&publication.action_id,&outcome],
        )
        .map_err(|_| PolicyError::Storage)?;
    transaction
        .execute(
            "INSERT INTO vrx_control.action_proposal_events(tenant_id,event_id,action_id,action_version,event_type,payload) VALUES($1,$2,$3,$4,'action.decided',$5)",
            &[&publication.tenant_id,&event_id,&publication.action_id,&(version+1),&json!({"action_digest":action_digest,"decision_digest":decision_digest,"outcome":outcome})],
        )
        .map_err(|_| PolicyError::Storage)?;
    let changed = transaction
        .execute(
            "UPDATE vrx_control.action_proposal_outbox SET status='published',published_at=$7,evaluation_result_digest=$6,lease_owner=NULL,lease_until=NULL,lease_token=NULL WHERE tenant_id=$1 AND event_id=$2 AND action_id=$3 AND status='leased' AND lease_owner=$4 AND lease_token=$5 AND lease_until>$7",
            &[&publication.tenant_id,&publication.event_id,&publication.action_id,&publication.lease_owner,&publication.lease_token,&decision_digest,&now],
        )
        .map_err(|_| PolicyError::Storage)?;
    if changed != 1 {
        return Err(PolicyError::Decision);
    }
    transaction.commit().map_err(|_| PolicyError::Storage)?;
    Ok(outcome.to_owned())
}

/// Atomically appends a fresh signed evaluation after an approval-state change.
/// This does not reopen the original proposal outbox or create execution work.
fn validate_signal_manifest(signals: &[BoundDecisionSignal], tenant: &str, action: &str, action_digest: &str, payload: &Value, now: DateTime<Utc>) -> Result<()> {
    let issued_at = payload["issued_at"]
        .as_str()
        .ok_or(PolicyError::Signal)?;
    let expected_signal_refs = signals
        .iter()
        .map(|signal| signal.receipt_ref(tenant, action, issued_at))
        .collect::<Result<Vec<_>>>()?;
    if payload["signal_refs"]
        != serde_json::to_value(&expected_signal_refs).map_err(|_| PolicyError::Signal)?
    {
        return Err(PolicyError::Signal);
    }
    for signal in signals {
        let evidence = signal.evidence();
        let canonical = canonicalize_value(evidence).map_err(|_| PolicyError::Signal)?;
        let lifecycle_evidence = &signal.lifecycle_evidence;
        let lifecycle_envelope = &lifecycle_evidence["envelope"];
        let lifecycle_report = &lifecycle_evidence["report"];
        let lifecycle_report_digest = lifecycle_evidence["report_digest"]
            .as_str()
            .ok_or(PolicyError::Signal)?;
        let calculated_lifecycle_digest =
            raw_digest(&canonicalize_value(lifecycle_envelope).map_err(|_| PolicyError::Signal)?);
        let calculated_report_digest = raw_digest(
            &canonicalize_value(&json!({
                "report":lifecycle_report,
                "contract_package_digest":signal.contract_digest()
            }))
            .map_err(|_| PolicyError::Signal)?,
        );
        let expires = evidence["expires_at"]
            .as_str()
            .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
            .ok_or(PolicyError::Signal)?
            .with_timezone(&Utc);
        if signal.action_digest() != action_digest
            || evidence["tenant_id"].as_str() != Some(tenant)
            || evidence["signal_id"].as_str() != Some(signal.signal_id())
            || evidence["contract"]["id"].as_str() != Some(signal.contract_id())
            || evidence["contract"]["digest"].as_str() != Some(signal.contract_digest())
            || evidence["provider_id"].as_str().is_none()
            || evidence["provider_model"].as_str().is_none()
            || evidence["provider_version"].as_str().is_none()
            || evidence["input_digest"].as_str() != Some(signal.input_digest())
            || raw_digest(&canonical) != signal.digest()
            || calculated_lifecycle_digest != signal.lifecycle_evidence_digest()
            || calculated_report_digest != lifecycle_report_digest
            || lifecycle_evidence["report_digest"].as_str() != Some(lifecycle_report_digest)
            || expires <= now
        {
            return Err(PolicyError::Signal);
        }
    }
    Ok(())
}

fn persist_signal_manifest(transaction: &mut postgres::Transaction<'_>, signals: &[BoundDecisionSignal], tenant: &str, action: &str, action_digest: &str) -> Result<()> {
    for signal in signals {
        let evidence = signal.evidence();
        let provider_id = evidence["provider_id"]
            .as_str()
            .ok_or(PolicyError::Signal)?;
        let provider_model = evidence["provider_model"]
            .as_str()
            .ok_or(PolicyError::Signal)?;
        let provider_version = evidence["provider_version"]
            .as_str()
            .ok_or(PolicyError::Signal)?;
        let lifecycle_envelope = &signal.lifecycle_evidence["envelope"];
        let lifecycle_report = &signal.lifecycle_evidence["report"];
        let provider_report_digest = signal.lifecycle_evidence["report_digest"]
            .as_str()
            .ok_or(PolicyError::Signal)?;
        let expires_at = evidence["expires_at"]
            .as_str()
            .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
            .ok_or(PolicyError::Signal)?
            .with_timezone(&Utc);
        transaction
            .execute(
                "INSERT INTO vrx_control.decision_signal_evidence(tenant_id,action_id,action_digest,signal_id,signal_digest,contract_id,contract_digest,provider_id,provider_model,provider_version,input_digest,lifecycle_evidence_digest,signal_payload,expires_at,lifecycle_envelope,lifecycle_report,provider_report_digest) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)",
                &[
                    &tenant,
                    &action,
                    &action_digest,
                    &signal.signal_id(),
                    &signal.digest(),
                    &signal.contract_id(),
                    &signal.contract_digest(),
                    &provider_id,
                    &provider_model,
                    &provider_version,
                    &signal.input_digest(),
                    &signal.lifecycle_evidence_digest(),
                    &evidence,
                    &expires_at,
                    lifecycle_envelope,
                    lifecycle_report,
                    &provider_report_digest,
                ],
            )
            .map_err(|_| PolicyError::Storage)?;
    }
    Ok(())
}

pub fn publish_reevaluation(
    client: &mut Client,
    publication: ReevaluationPublication<'_>,
    policy: &VerifiedActivePolicy,
    decision_keys: &[TrustedKey],
    p256_enabled: bool,
    now: DateTime<Utc>,
) -> Result<String> {
    if !valid_id(publication.tenant_id)
        || !valid_id(publication.action_id)
        || !valid_id(publication.principal_id)
        || !valid_digest(publication.action_digest)
        || !valid_digest(publication.predecessor_digest)
        || !valid_digest(publication.approval_evidence_digest)
        || publication
            .approval_context_digest
            .is_some_and(|digest| !valid_digest(digest))
        || !["WAITING_APPROVAL", "APPROVED", "APPROVAL_DENIED"]
            .contains(&publication.approval_status)
    {
        return Err(PolicyError::Decision);
    }
    let envelope: Value =
        serde_json::from_slice(publication.decision_envelope).map_err(|_| PolicyError::Decision)?;
    validate_evidence_manifest(publication.tenant_id,publication.evidence_records,&envelope)?;
    veraxiv_contracts::validate("policy-decision-envelope", &envelope)
        .map_err(|_| PolicyError::Decision)?;
    let payload = &envelope["payload"];
    let action_digest = publication.action_digest;
    if payload["tenant_id"] != publication.tenant_id
        || payload["action_id"] != publication.action_id
        || payload["principal_id"] != publication.principal_id
        || payload["action_digest"] != action_digest
        || payload["policy_bundle_digest"] != policy.bundle.digest()
        || payload["activation_generation"] != policy.activation.generation()
    {
        return Err(PolicyError::Decision);
    }
    let decision = verify_policy_decision(
        publication.decision_envelope,
        &DecisionExpectation {
            tenant_id: publication.tenant_id,
            action_id: publication.action_id,
            action_digest,
            policy_bundle_digest: policy.bundle.digest(),
            activation_generation: policy.activation.generation(),
        },
        decision_keys,
        now,
        p256_enabled,
    )?;
    validate_signal_manifest(publication.signals, publication.tenant_id, publication.action_id, &action_digest, decision.payload(), now)?;
    let decision_digest = raw_digest(publication.decision_envelope);
    let outcome = decision.outcome();
    let approval_status =
        if publication.approval_status == "APPROVED" && outcome == "REQUIRE_APPROVAL" {
            "WAITING_APPROVAL"
        } else {
            publication.approval_status
        };
    let approval_transition_valid = match approval_status {
        "WAITING_APPROVAL" => outcome == "REQUIRE_APPROVAL",
        "APPROVAL_DENIED" => {
            outcome == "DENY"
                && decision.payload()["reason_codes"]
                    .as_array()
                    .is_some_and(|reasons| reasons.iter().any(|reason| reason == "APPROVAL_DENIED"))
        }
        "APPROVED" => outcome != "REQUIRE_APPROVAL",
        _ => false,
    };
    if !approval_transition_valid {
        return Err(PolicyError::Decision);
    }
    let mut transaction = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .map_err(|_| PolicyError::Storage)?;
    transaction
        .query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&publication.tenant_id],
        )
        .map_err(|_| PolicyError::Storage)?;

    // This SECURITY DEFINER snapshot function takes the action-scoped advisory
    // fence shared with approval inserts and holds FOR SHARE locks on all
    // current reviewer/principal/tenant rows until this publication commits.
    // Compare the authority state used during evaluation with the locked state
    // so a role/status change between evaluation and publication cannot race an
    // ALLOW into the durable ledger.
    let locked_reviewers = transaction
        .query(
            "SELECT reviewer_principal_id,reviewer_version,reviewer_status,reviewer_roles,reviewer_scope,principal_type,principal_status,tenant_status \
             FROM vrx_approval_private.lock_context_reviewer_snapshot($1,$2,$3) ORDER BY reviewer_principal_id",
            &[&publication.tenant_id, &publication.action_id, &publication.approval_context_digest],
        )
        .map_err(|_| PolicyError::Storage)?;
    let locked_authority = Value::Array(
        locked_reviewers
            .iter()
            .map(|row| {
                Ok(json!({
                    "reviewer_principal_id": row.try_get::<_, String>("reviewer_principal_id").map_err(|_| PolicyError::Decision)?,
                    "reviewer_version": row.try_get::<_, i64>("reviewer_version").map_err(|_| PolicyError::Decision)?,
                    "reviewer_status": row.try_get::<_, String>("reviewer_status").map_err(|_| PolicyError::Decision)?,
                    "reviewer_roles": row.try_get::<_, Vec<String>>("reviewer_roles").map_err(|_| PolicyError::Decision)?,
                    "reviewer_scope": row.try_get::<_, Value>("reviewer_scope").map_err(|_| PolicyError::Decision)?,
                    "principal_type": row.try_get::<_, String>("principal_type").map_err(|_| PolicyError::Decision)?,
                    "principal_status": row.try_get::<_, String>("principal_status").map_err(|_| PolicyError::Decision)?,
                    "tenant_status": row.try_get::<_, String>("tenant_status").map_err(|_| PolicyError::Decision)?,
                }))
            })
            .collect::<Result<Vec<_>>>()?,
    );
    if locked_authority != *publication.expected_reviewer_authority {
        return Err(PolicyError::Decision);
    }
    let snapshot_bytes = veraxiv_crypto::canonicalize_value(publication.approval_snapshot)
        .map_err(|_| PolicyError::Decision)?;
    if snapshot_bytes.len() > 1_048_576
        || veraxiv_crypto::object_digest("approval-evidence-snapshot", &snapshot_bytes)
            .map_err(|_| PolicyError::Decision)? != publication.approval_evidence_digest
        || publication.approval_snapshot["bundle_digest"] != policy.bundle.digest()
        || publication.approval_snapshot["generation"] != policy.activation.generation()
        || publication.approval_snapshot["delegation_digest"] != decision.payload()["delegation_state_digest"]
        || publication.approval_snapshot["evidence_root"] != decision.payload()["evidence_root"]
        || publication.approval_snapshot["context_digest"].as_str() != publication.approval_context_digest
    {
        return Err(PolicyError::Decision);
    }

    // Keep the same lock order as policy activation writers and initial publication.
    let active_record = transaction
        .query_opt(
            "SELECT bundle_digest,activation_generation FROM vrx_control_private.lock_active_evaluation_policy($1)",
            &[&publication.tenant_id],
        )
        .map_err(|_| PolicyError::Storage)?
        .ok_or(PolicyError::Bundle)?;
    let record_digest: String = active_record
        .try_get("bundle_digest")
        .map_err(|_| PolicyError::Bundle)?;
    let record_generation: i64 = active_record
        .try_get("activation_generation")
        .map_err(|_| PolicyError::Bundle)?;
    let activation = transaction
        .query_opt(
            "SELECT bundle_digest,generation,status FROM vrx_execution_private.lock_evaluation_activation($1)",
            &[&publication.tenant_id],
        )
        .map_err(|_| PolicyError::Storage)?
        .ok_or(PolicyError::Bundle)?;
    let activation_digest: String = activation
        .try_get("bundle_digest")
        .map_err(|_| PolicyError::Bundle)?;
    let activation_generation: i64 = activation
        .try_get("generation")
        .map_err(|_| PolicyError::Bundle)?;
    let activation_status: String = activation
        .try_get("status")
        .map_err(|_| PolicyError::Bundle)?;
    if record_digest != policy.bundle.digest()
        || record_generation != policy.activation.generation() as i64
        || activation_digest != policy.bundle.digest()
        || activation_generation != policy.activation.generation() as i64
        || activation_status != "active"
    {
        return Err(PolicyError::Bundle);
    }

    let row = transaction
        .query_opt(
            "SELECT p.principal_id,e.action_digest,e.decision_digest AS initial_digest,e.outcome AS initial_outcome, \
                    s.version,s.execution,COALESCE(r.run_number,0) AS run_number, \
                    COALESCE(r.decision_digest,e.decision_digest) AS latest_digest, \
                    COALESCE(r.outcome,e.outcome) AS latest_outcome \
             FROM vrx_control.action_proposals p \
             JOIN vrx_control.action_evaluations e USING(tenant_id,action_id) \
             JOIN vrx_control.action_proposal_state s USING(tenant_id,action_id) \
             LEFT JOIN LATERAL (SELECT run_number,decision_digest,outcome FROM vrx_control.action_reevaluation_runs x \
               WHERE x.tenant_id=p.tenant_id AND x.action_id=p.action_id ORDER BY run_number DESC LIMIT 1) r ON true \
             WHERE p.tenant_id=$1 AND p.action_id=$2 FOR UPDATE OF s",
            &[&publication.tenant_id, &publication.action_id],
        )
        .map_err(|_| PolicyError::Storage)?
        .ok_or(PolicyError::Decision)?;
    let principal: String = row
        .try_get("principal_id")
        .map_err(|_| PolicyError::Decision)?;
    let stored_action_digest: String = row
        .try_get("action_digest")
        .map_err(|_| PolicyError::Decision)?;
    let latest_digest: String = row
        .try_get("latest_digest")
        .map_err(|_| PolicyError::Decision)?;
    let latest_outcome: String = row
        .try_get("latest_outcome")
        .map_err(|_| PolicyError::Decision)?;
    let execution: String = row
        .try_get("execution")
        .map_err(|_| PolicyError::Decision)?;
    let version: i64 = row.try_get("version").map_err(|_| PolicyError::Decision)?;
    let run_number: i64 = row
        .try_get("run_number")
        .map_err(|_| PolicyError::Decision)?;
    if principal != publication.principal_id
        || stored_action_digest != action_digest
        || latest_digest != publication.predecessor_digest
        || latest_outcome != "REQUIRE_APPROVAL"
        || execution != "NOT_STARTED"
        || version <= 0
    {
        return Err(PolicyError::Decision);
    }
    let next_run = run_number.checked_add(1).ok_or(PolicyError::Decision)?;
    let inserted = transaction.execute(
        "INSERT INTO vrx_control.action_reevaluation_runs(tenant_id,action_id,run_number,action_digest,decision_envelope,decision_digest,outcome,policy_bundle_digest,activation_generation,predecessor_digest,approval_evidence_digest,approval_status) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
        &[&publication.tenant_id,&publication.action_id,&next_run,&action_digest,&publication.decision_envelope,&decision_digest,&outcome,&policy.bundle.digest(),&(policy.activation.generation() as i64),&publication.predecessor_digest,&publication.approval_evidence_digest,&approval_status],
    ).map_err(|_| PolicyError::Storage)?;
    if inserted != 1 {
        return Err(PolicyError::Decision);
    }
    persist_signal_manifest(&mut transaction, publication.signals, publication.tenant_id, publication.action_id, &action_digest)?;
    persist_evidence_manifest(&mut transaction,publication.tenant_id,publication.action_id,&decision_digest,publication.evidence_records,&envelope)?;
    transaction.execute(
        "INSERT INTO vrx_control.action_approval_manifests(tenant_id,action_id,decision_digest,approval_evidence_digest,snapshot) VALUES($1,$2,$3,$4,$5)",
        &[&publication.tenant_id,&publication.action_id,&decision_digest,&publication.approval_evidence_digest,&publication.approval_snapshot],
    ).map_err(|_| PolicyError::Storage)?;
    let event_id = format!("ev-{}", random_token()?);
    let updated = transaction.execute(
        "UPDATE vrx_control.action_proposal_state SET version=version+1,authorization_outcome=$3,approval_status=$4,updated_at=clock_timestamp() WHERE tenant_id=$1 AND action_id=$2 AND version=$5 AND authorization_outcome='REQUIRE_APPROVAL' AND execution='NOT_STARTED'",
        &[&publication.tenant_id,&publication.action_id,&outcome,&approval_status,&version],
    ).map_err(|_| PolicyError::Storage)?;
    if updated != 1 {
        return Err(PolicyError::Decision);
    }
    transaction.execute(
        "INSERT INTO vrx_control.action_proposal_events(tenant_id,event_id,action_id,action_version,event_type,payload) VALUES($1,$2,$3,$4,'action.reevaluated',$5)",
        &[&publication.tenant_id,&event_id,&publication.action_id,&(version+1),&json!({"run_number":next_run,"predecessor_digest":publication.predecessor_digest,"decision_digest":decision_digest,"approval_evidence_digest":publication.approval_evidence_digest,"approval_status":approval_status,"outcome":outcome})],
    ).map_err(|_| PolicyError::Storage)?;
    transaction.commit().map_err(|_| PolicyError::Storage)?;
    Ok(outcome.to_owned())
}

/// Returns the already committed immutable decision for the same authenticated
/// principal. This is deliberately a read-only path: it does not lease work,
/// refresh authority, or reinterpret an old decision under a newer policy.
pub fn read_published_evaluation(
    client: &mut Client,
    tenant_id: &str,
    action_id: &str,
    principal_id: &str,
    decision_keys: &[TrustedKey],
    p256_enabled: bool,
    now: DateTime<Utc>,
) -> Result<Option<Value>> {
    if !valid_id(tenant_id) || !valid_id(action_id) || !valid_id(principal_id) {
        return Err(PolicyError::Decision);
    }
    let mut transaction = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .map_err(|_| PolicyError::Storage)?;
    transaction
        .query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&tenant_id],
        )
        .map_err(|_| PolicyError::Storage)?;
    let row = transaction
        .query_opt(
            "SELECT p.principal_id,e.action_digest,COALESCE(r.decision_envelope,e.decision_envelope) AS decision_envelope, \
                    COALESCE(r.decision_digest,e.decision_digest) AS decision_digest,e.normalized_intent, \
                    COALESCE(r.outcome,e.outcome) AS outcome,COALESCE(r.run_number,0) AS run_number, \
                    s.approval_status,r.approval_evidence_digest \
             FROM vrx_control.action_proposals p \
             JOIN vrx_control.action_evaluations e USING(tenant_id,action_id) \
             JOIN vrx_control.action_proposal_state s USING(tenant_id,action_id) \
             LEFT JOIN LATERAL (SELECT run_number,decision_envelope,decision_digest,outcome,approval_evidence_digest \
               FROM vrx_control.action_reevaluation_runs x WHERE x.tenant_id=p.tenant_id AND x.action_id=p.action_id \
               ORDER BY run_number DESC LIMIT 1) r ON true \
             WHERE p.tenant_id=$1 AND p.action_id=$2 AND p.principal_id=$3",
            &[&tenant_id, &action_id, &principal_id],
        )
        .map_err(|_| PolicyError::Storage)?;
    let Some(row) = row else {
        transaction.commit().map_err(|_| PolicyError::Storage)?;
        return Ok(None);
    };
    let stored_principal: String = row
        .try_get("principal_id")
        .map_err(|_| PolicyError::Decision)?;
    let action_digest: String = row
        .try_get("action_digest")
        .map_err(|_| PolicyError::Decision)?;
    let normalized_intent: Value = row
        .try_get("normalized_intent")
        .map_err(|_| PolicyError::Decision)?;
    let decision_envelope: Vec<u8> = row
        .try_get("decision_envelope")
        .map_err(|_| PolicyError::Decision)?;
    let decision_digest: String = row
        .try_get("decision_digest")
        .map_err(|_| PolicyError::Decision)?;
    let stored_outcome: String = row.try_get("outcome").map_err(|_| PolicyError::Decision)?;
    let run_number: i64 = row
        .try_get("run_number")
        .map_err(|_| PolicyError::Decision)?;
    let approval_status: String = row
        .try_get("approval_status")
        .map_err(|_| PolicyError::Decision)?;
    veraxiv_contracts::validate("action-intent", &normalized_intent)
        .map_err(|_| PolicyError::Decision)?;
    let canonical = veraxiv_crypto::canonicalize_value(&normalized_intent)
        .map_err(|_| PolicyError::Decision)?;
    let recomputed_digest =
        object_digest("action-intent", &canonical).map_err(|_| PolicyError::Decision)?;
    if stored_principal != principal_id
        || normalized_intent["tenant_id"] != tenant_id
        || normalized_intent["action_id"] != action_id
        || normalized_intent["principal_id"] != principal_id
        || action_digest != recomputed_digest
        || decision_digest != raw_digest(&decision_envelope)
    {
        return Err(PolicyError::Decision);
    }
    let envelope: Value =
        serde_json::from_slice(&decision_envelope).map_err(|_| PolicyError::Decision)?;
    veraxiv_contracts::validate("policy-decision-envelope", &envelope)
        .map_err(|_| PolicyError::Decision)?;
    let payload = &envelope["payload"];
    let bundle_digest = payload["policy_bundle_digest"]
        .as_str()
        .ok_or(PolicyError::Decision)?;
    let generation = payload["activation_generation"]
        .as_u64()
        .ok_or(PolicyError::Decision)?;
    let verified = verify_policy_decision_record(
        &decision_envelope,
        &DecisionExpectation {
            tenant_id,
            action_id,
            action_digest: &action_digest,
            policy_bundle_digest: bundle_digest,
            activation_generation: generation,
        },
        decision_keys,
        p256_enabled,
    )?;
    let issued = DateTime::parse_from_rfc3339(verified.payload()["issued_at"].as_str().unwrap())
        .map_err(|_| PolicyError::Decision)?
        .with_timezone(&Utc);
    let issued_at = verified.payload()["issued_at"].as_str().ok_or(PolicyError::Signal)?;
    let expires = DateTime::parse_from_rfc3339(verified.expires_at())
        .map_err(|_| PolicyError::Decision)?
        .with_timezone(&Utc);
    if verified.payload()["principal_id"] != principal_id
        || verified.outcome() != stored_outcome
        || issued > now
    {
        return Err(PolicyError::Decision);
    }
    let signed_refs = verified.payload()["signal_refs"].as_array().ok_or(PolicyError::Decision)?;
    let signal_ids: Vec<&str> = signed_refs.iter().map(|reference| reference["id"].as_str().ok_or(PolicyError::Signal)).collect::<Result<_>>()?;
    let signal_rows = transaction.query(
        "SELECT action_digest,signal_id,signal_digest,contract_id,contract_digest,provider_id,provider_model,provider_version,input_digest,lifecycle_evidence_digest,signal_payload,expires_at,lifecycle_envelope,lifecycle_report,provider_report_digest FROM vrx_control.decision_signal_evidence WHERE tenant_id=$1 AND action_id=$2 AND signal_id=ANY($3) ORDER BY signal_id",
        &[&tenant_id, &action_id, &signal_ids],
    ).map_err(|_| PolicyError::Storage)?;
    if signed_refs.len() != signal_rows.len() {
        return Err(PolicyError::Signal);
    }
    let mut signal_evidence = Vec::with_capacity(signal_rows.len());
    for row in signal_rows {
        let action_signal_digest: String = row
            .try_get("action_digest")
            .map_err(|_| PolicyError::Signal)?;
        let signal_id: String = row.try_get("signal_id").map_err(|_| PolicyError::Signal)?;
        let signal_digest: String = row
            .try_get("signal_digest")
            .map_err(|_| PolicyError::Signal)?;
        let contract_id: String = row
            .try_get("contract_id")
            .map_err(|_| PolicyError::Signal)?;
        let contract_digest: String = row
            .try_get("contract_digest")
            .map_err(|_| PolicyError::Signal)?;
        let provider_id: String = row
            .try_get("provider_id")
            .map_err(|_| PolicyError::Signal)?;
        let provider_model: String = row
            .try_get("provider_model")
            .map_err(|_| PolicyError::Signal)?;
        let provider_version: String = row
            .try_get("provider_version")
            .map_err(|_| PolicyError::Signal)?;
        let input_digest: String = row
            .try_get("input_digest")
            .map_err(|_| PolicyError::Signal)?;
        let lifecycle_digest: String = row
            .try_get("lifecycle_evidence_digest")
            .map_err(|_| PolicyError::Signal)?;
        let signal_payload: Value = row
            .try_get("signal_payload")
            .map_err(|_| PolicyError::Signal)?;
        let signal_expires: DateTime<Utc> =
            row.try_get("expires_at").map_err(|_| PolicyError::Signal)?;
        let lifecycle_envelope: Value = row
            .try_get("lifecycle_envelope")
            .map_err(|_| PolicyError::Signal)?;
        let lifecycle_report: Value = row
            .try_get("lifecycle_report")
            .map_err(|_| PolicyError::Signal)?;
        let provider_report_digest: String = row
            .try_get("provider_report_digest")
            .map_err(|_| PolicyError::Signal)?;
        let lifecycle = json!({
            "envelope":lifecycle_envelope,"report":lifecycle_report,
            "report_digest":provider_report_digest,
            "transition":{"from_lifecycle":"CANARY","to_lifecycle":"ACTIVE"}
        });
        let lifecycle_digest_actual =
            raw_digest(&canonicalize_value(&lifecycle_envelope).map_err(|_| PolicyError::Signal)?);
        let report_digest_actual = raw_digest(
            &canonicalize_value(&json!({
                "report":lifecycle_report,
                "contract_package_digest":contract_digest
            }))
            .map_err(|_| PolicyError::Signal)?,
        );
        let attestation = json!({
            "schema_version":"1.1", "tenant_id":tenant_id, "action_id":action_id,
            "action_digest":action_digest, "signal_id":signal_id,
            "signal_digest":signal_digest, "contract_id":contract_id,
            "contract_package_digest":contract_digest, "provider_id":provider_id,
            "provider_model":provider_model, "provider_version":provider_version,
            "lifecycle_evidence_digest":lifecycle_digest, "input_digest":input_digest,
            "issued_at":issued_at,
            "expires_at":signal_expires.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "lifecycle_evidence":lifecycle,
            "signal":signal_payload
        });
        let attestation_digest =
            raw_digest(&canonicalize_value(&attestation).map_err(|_| PolicyError::Signal)?);
        if action_signal_digest != action_digest
            || lifecycle_digest_actual != lifecycle_digest
            || report_digest_actual != provider_report_digest
            || raw_digest(&canonicalize_value(&signal_payload).map_err(|_| PolicyError::Signal)?)
                != signal_digest
            || signal_payload["tenant_id"].as_str() != Some(tenant_id)
            || signal_payload["signal_id"].as_str() != Some(signal_id.as_str())
            || signal_payload["contract"]["id"].as_str() != Some(contract_id.as_str())
            || signal_payload["contract"]["digest"].as_str() != Some(contract_digest.as_str())
            || signal_payload["provider_id"].as_str() != Some(provider_id.as_str())
            || signal_payload["provider_model"].as_str() != Some(provider_model.as_str())
            || signal_payload["provider_version"].as_str() != Some(provider_version.as_str())
            || signal_payload["input_digest"].as_str() != Some(input_digest.as_str())
            || signal_payload["expires_at"]
                .as_str()
                .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
                .is_none_or(|expires| {
                    expires.with_timezone(&Utc) != signal_expires
                        || expires.with_timezone(&Utc) < issued
                })
            || !signed_refs.iter().any(|reference| {
                reference["id"] == signal_id && reference["digest"] == attestation_digest
            })
        {
            return Err(PolicyError::Signal);
        }
        signal_evidence.push(attestation);
    }
    transaction.commit().map_err(|_| PolicyError::Storage)?;
    Ok(Some(json!({
        "action_id":action_id,
        "state":stored_outcome,
        "normalized_intent":normalized_intent,
        "decision_digest":decision_digest,
        "decision":envelope,
        "signal_evidence":signal_evidence,
        "run_number":run_number,
        "approval_status":approval_status,
        "approval_evidence_digest":row.try_get::<_, Option<String>>("approval_evidence_digest").map_err(|_| PolicyError::Decision)?,
        "replayed":true,
        "expired":expires <= now
    })))
}

/// Read the current authenticated action-state projection for the decision API.
/// This deliberately returns only lifecycle fields; signed material is loaded
/// separately by `read_published_evaluation`, which verifies its full binding.
pub fn read_action_state_projection(
    client: &mut Client,
    tenant_id: &str,
    action_id: &str,
    principal_id: &str,
) -> Result<Option<Value>> {
    if !valid_id(tenant_id) || !valid_id(action_id) || !valid_id(principal_id) {
        return Err(PolicyError::Decision);
    }
    let mut transaction = client
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()
        .map_err(|_| PolicyError::Storage)?;
    transaction
        .query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&tenant_id],
        )
        .map_err(|_| PolicyError::Storage)?;
    let row = transaction
        .query_opt(
            "SELECT p.action_id,s.version,s.lifecycle,s.authorization_outcome,s.approval_status,s.execution, \
                    s.reconciliation,s.normalization_complete,s.receipt \
             FROM vrx_control.action_proposals p \
             JOIN vrx_control.action_proposal_state s USING(tenant_id,action_id) \
             WHERE p.tenant_id=$1 AND p.action_id=$2 AND p.principal_id=$3",
            &[&tenant_id, &action_id, &principal_id],
        )
        .map_err(|_| PolicyError::Storage)?;
    let Some(row) = row else {
        transaction.commit().map_err(|_| PolicyError::Storage)?;
        return Ok(None);
    };
    let state = json!({
        "schema_version":"1.0",
        "tenant_id":tenant_id,
        "action_id":row.try_get::<_, String>("action_id").map_err(|_| PolicyError::Decision)?,
        "action_version":row.try_get::<_, i64>("version").map_err(|_| PolicyError::Decision)?,
        "lifecycle":row.try_get::<_, String>("lifecycle").map_err(|_| PolicyError::Decision)?,
        "authorization":row.try_get::<_, String>("authorization_outcome").map_err(|_| PolicyError::Decision)?,
        "approval_status":row.try_get::<_, String>("approval_status").map_err(|_| PolicyError::Decision)?,
        "execution":row.try_get::<_, String>("execution").map_err(|_| PolicyError::Decision)?,
        "reconciliation":row.try_get::<_, String>("reconciliation").map_err(|_| PolicyError::Decision)?,
        "normalization_complete":row.try_get::<_, bool>("normalization_complete").map_err(|_| PolicyError::Decision)?,
        "receipt":row.try_get::<_, String>("receipt").map_err(|_| PolicyError::Decision)?,
    });
    veraxiv_contracts::validate("action-state", &state).map_err(|_| PolicyError::Decision)?;
    transaction.commit().map_err(|_| PolicyError::Storage)?;
    Ok(Some(state))
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
        && value.as_bytes()[0].is_ascii_alphanumeric()
}

fn valid_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Loads the highest-generation ACTIVE control-plane policy under tenant RLS,
/// requires the execution-plane activation row to match it, then verifies the
/// exact signed activation, bundle envelope, and stored policy source bytes.
/// The supplied PostgreSQL client must use a restricted runtime role with only
/// the documented control-policy and execution-activation grants.
pub fn load_active_policy(
    client: &mut Client,
    tenant_id: &str,
    bundle_keys: &[TrustedKey],
    activation_keys: &[TrustedKey],
    p256_enabled: bool,
) -> Result<VerifiedActivePolicy> {
    if tenant_id.is_empty() || tenant_id.len() > 128 {
        return Err(PolicyError::Bundle);
    }
    let mut transaction = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .map_err(|_| PolicyError::Storage)?;
    transaction
        .query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&tenant_id],
        )
        .map_err(|_| PolicyError::Storage)?;
    let policy = transaction
        .query_opt(
            "SELECT bundle_bytes,bundle_digest,bundle_envelope_digest,activation_bytes,activation_digest,activation_generation,files \
             FROM vrx_control.policy_records WHERE tenant_id=$1 AND stage='ACTIVE' \
             ORDER BY activation_generation DESC,policy_id LIMIT 1",
            &[&tenant_id],
        )
        .map_err(|_| PolicyError::Storage)?
        .ok_or(PolicyError::Bundle)?;
    let activation_head = transaction
        .query_opt(
            "SELECT bundle_digest,generation,status FROM vrx_execution.policy_activation WHERE tenant_id=$1",
            &[&tenant_id],
        )
        .map_err(|_| PolicyError::Storage)?
        .ok_or(PolicyError::Bundle)?;

    let bundle_bytes: Vec<u8> = policy
        .try_get("bundle_bytes")
        .map_err(|_| PolicyError::Bundle)?;
    let bundle_digest: String = policy
        .try_get("bundle_digest")
        .map_err(|_| PolicyError::Bundle)?;
    let bundle_envelope_digest: String = policy
        .try_get("bundle_envelope_digest")
        .map_err(|_| PolicyError::Bundle)?;
    let activation_bytes: Vec<u8> = policy
        .try_get("activation_bytes")
        .map_err(|_| PolicyError::Bundle)?;
    let activation_digest: String = policy
        .try_get("activation_digest")
        .map_err(|_| PolicyError::Bundle)?;
    let generation_i64: i64 = policy
        .try_get("activation_generation")
        .map_err(|_| PolicyError::Bundle)?;
    let files: Value = policy.try_get("files").map_err(|_| PolicyError::Bundle)?;
    let head_bundle: String = activation_head
        .try_get("bundle_digest")
        .map_err(|_| PolicyError::Bundle)?;
    let head_generation: i64 = activation_head
        .try_get("generation")
        .map_err(|_| PolicyError::Bundle)?;
    let head_status: String = activation_head
        .try_get("status")
        .map_err(|_| PolicyError::Bundle)?;
    transaction.commit().map_err(|_| PolicyError::Storage)?;

    let generation = u64::try_from(generation_i64).map_err(|_| PolicyError::Bundle)?;
    if generation == 0
        || head_generation != generation_i64
        || head_bundle != bundle_digest
        || head_status != "active"
    {
        return Err(PolicyError::StaleActivation);
    }
    if raw_digest(&bundle_bytes) != bundle_envelope_digest
        || raw_digest(&activation_bytes) != activation_digest
    {
        return Err(PolicyError::Bundle);
    }

    let files = files.as_array().ok_or(PolicyError::Rule)?;
    let mut sources = Vec::with_capacity(files.len());
    for file in files {
        let object = file.as_object().ok_or(PolicyError::Rule)?;
        if object.len() != 2 {
            return Err(PolicyError::Rule);
        }
        let path = object
            .get("path")
            .and_then(Value::as_str)
            .ok_or(PolicyError::Rule)?;
        let source = object
            .get("source")
            .and_then(Value::as_str)
            .ok_or(PolicyError::Rule)?;
        sources.push((path.to_owned(), source.as_bytes().to_vec()));
    }

    let bundle = VerifiedBundle::load_from_sources(
        &bundle_bytes,
        &sources,
        tenant_id,
        bundle_keys,
        generation,
        p256_enabled,
    )?;
    if bundle.digest() != bundle_digest {
        return Err(PolicyError::Bundle);
    }
    let activation = verify_policy_activation(
        &activation_bytes,
        tenant_id,
        &bundle_digest,
        generation,
        activation_keys,
        p256_enabled,
    )?;
    Ok(VerifiedActivePolicy { bundle, activation })
}

/// Resolve exactly one tenant-owned provider that is currently ACTIVE for the
/// signed immutable contract reference. Inventory rows are only selectors: the
/// latest transition and evaluation envelope are checked again in Rust.
struct ProviderEventBinding<'a> {
    tenant_id: &'a str,
    contract_id: &'a str,
    contract_version: u64,
    contract_digest: &'a str,
    contract_semantic_digest: &'a str,
    provider_id: &'a str,
    model: &'a str,
    version: &'a str,
    from_lifecycle: &'a str,
    to_lifecycle: &'a str,
    evaluation_kind: &'a str,
}

struct ProviderEventRecord<'a> {
    envelope: &'a Value,
    report: &'a Value,
    report_digest: &'a str,
}

fn supports_provider_privacy(
    privacy_mode: Option<&str>,
    local_deployment: bool,
    _hosted_deployment: bool,
    _redaction_profile: Option<&str>,
) -> bool {
    match privacy_mode {
        Some("LOCAL_ONLY") => local_deployment,
        // Redacted-cloud execution is disabled until the gateway has an
        // independently validated redaction report and consent snapshot.
        Some("REDACTED_CLOUD") | Some("FULL_CLOUD") | None => false,
        _ => false,
    }
}

fn verify_active_provider_evidence(
    binding: ProviderEventBinding<'_>,
    record: ProviderEventRecord<'_>,
    evaluation_keys: &[TrustedKey],
    p256_enabled: bool,
) -> Result<String> {
    verify_provider_evidence(binding,record,evaluation_keys,p256_enabled,false)
}
fn verify_provider_evidence(
    binding: ProviderEventBinding<'_>,
    record: ProviderEventRecord<'_>,
    evaluation_keys: &[TrustedKey],
    p256_enabled: bool,
    shadow:bool,
) -> Result<String> {
    let ProviderEventBinding {
        tenant_id,
        contract_id,
        contract_version,
        contract_digest,
        contract_semantic_digest,
        provider_id,
        model,
        version,
        from_lifecycle,
        to_lifecycle,
        evaluation_kind,
    } = binding;
    let ProviderEventRecord {
        envelope,
        report,
        report_digest,
    } = record;
    let expected_kind=if shadow {"SHADOW"}else{"CANARY"};
    let expected_from=if shadow {"ADVISORY_ONLY"}else{"CANARY"};
    let expected_to=if shadow {"SHADOW"}else{"ACTIVE"};
    let envelope_bytes = serde_json::to_vec(envelope).map_err(|_| PolicyError::Signal)?;
    let facts = verify_envelope(
        &envelope_bytes,
        "decision-evaluation",
        tenant_id,
        evaluation_keys,
        p256_enabled,
    )
    .map_err(|_| PolicyError::Signal)?;
    let payload = envelope.get("payload").ok_or(PolicyError::Signal)?;
    let provider_report = report.get("provider").ok_or(PolicyError::Signal)?;
    let report_package_digest = payload
        .get("contract_digest")
        .and_then(Value::as_str)
        .ok_or(PolicyError::Signal)?;
    let expected_report_digest = raw_digest(
        &canonicalize_value(
            &json!({"report":report,"contract_package_digest":report_package_digest}),
        )
        .map_err(|_| PolicyError::Signal)?,
    );
    if facts.tenant_id != tenant_id
        || facts.kind != "decision-evaluation"
        || payload.get("kind").and_then(Value::as_str) != Some("decision-evaluation")
        || payload.get("tenant_id").and_then(Value::as_str) != Some(tenant_id)
        || payload.get("evaluation_kind").and_then(Value::as_str) != Some(expected_kind)
        || payload.get("qualification_pass").and_then(Value::as_bool) != Some(true)
        || payload.get("contract_id").and_then(Value::as_str) != Some(contract_id)
        || payload.get("contract_version").and_then(Value::as_u64) != Some(contract_version)
        || payload.get("contract_digest").and_then(Value::as_str) != Some(contract_digest)
        || payload
            .get("contract_semantic_digest")
            .and_then(Value::as_str)
            != Some(contract_semantic_digest)
        || payload.get("provider_id").and_then(Value::as_str) != Some(provider_id)
        || payload.get("provider_model").and_then(Value::as_str) != Some(model)
        || payload.get("provider_version").and_then(Value::as_str) != Some(version)
        || payload.get("report_digest").and_then(Value::as_str) != Some(report_digest)
        || report_digest != expected_report_digest
        || payload.get("dataset_id") != report.get("dataset_id")
        || payload.get("dataset_version") != report.get("dataset_version")
        || payload.get("dataset_manifest_digest") != report.get("dataset_manifest_digest")
        || payload.get("dataset_digest") != report.get("dataset_digest")
        || payload.get("sample_count") != report.get("sample_count")
        || report.get("contract_id").and_then(Value::as_str) != Some(contract_id)
        || report.get("contract_version").and_then(Value::as_u64) != Some(contract_version)
        || report.get("contract_digest").and_then(Value::as_str) != Some(contract_semantic_digest)
        || report.get("evaluation_kind").and_then(Value::as_str) != Some(expected_kind)
        || report.get("qualification_pass").and_then(Value::as_bool) != Some(true)
        || report
            .get("metric_thresholds_pass")
            .and_then(Value::as_bool)
            != Some(true)
        || report
            .get("qualification_reasons")
            .and_then(Value::as_array)
            .is_none_or(|items| !items.is_empty())
        || provider_report.get("provider_id").and_then(Value::as_str) != Some(provider_id)
        || provider_report.get("model").and_then(Value::as_str) != Some(model)
        || provider_report.get("version").and_then(Value::as_str) != Some(version)
        || provider_report.get("lifecycle").and_then(Value::as_str) != Some(expected_from)
        || from_lifecycle != expected_from
        || to_lifecycle != expected_to
        || evaluation_kind != expected_kind
    {
        return Err(PolicyError::Signal);
    }
    Ok(raw_digest(
        &canonicalize_value(envelope).map_err(|_| PolicyError::Signal)?,
    ))
}

pub fn load_active_decision_provider(
    client: &mut Client,
    tenant_id: &str,
    required: &RequiredSignalRef,
    evaluation_keys: &[TrustedKey],
    p256_enabled: bool,
) -> Result<Option<ActiveDecisionProvider>> {
    load_active_decision_provider_with_runtime_configuration(client,tenant_id,required,evaluation_keys,p256_enabled,false)
}

/// Only callers that subsequently require independently verified current
/// runtime configuration and tenant consent may request hosted candidates.
/// This flag alone is not egress authority or provider activation.
pub fn load_active_decision_provider_with_runtime_configuration(
    client: &mut Client,
    tenant_id: &str,
    required: &RequiredSignalRef,
    evaluation_keys: &[TrustedKey],
    p256_enabled: bool,
    require_runtime_configuration: bool,
) -> Result<Option<ActiveDecisionProvider>> {
    load_pinned_active_decision_provider(client,tenant_id,required,evaluation_keys,p256_enabled,require_runtime_configuration,None)
}

/// Exact deployment-owned selector; never supplied by an action or model.
/// The selected row still needs current independently signed ACTIVE evidence.
pub fn load_pinned_active_decision_provider(
    client: &mut Client,
    tenant_id: &str,
    required: &RequiredSignalRef,
    evaluation_keys: &[TrustedKey],
    p256_enabled: bool,
    require_runtime_configuration: bool,
    pin: Option<(&str,&str,&str)>,
) -> Result<Option<ActiveDecisionProvider>> {
    load_pinned_provider(client,tenant_id,required,evaluation_keys,p256_enabled,require_runtime_configuration,pin,false)
}
pub fn load_pinned_shadow_decision_provider(
    client:&mut Client,tenant_id:&str,required:&RequiredSignalRef,evaluation_keys:&[TrustedKey],p256_enabled:bool,
    require_runtime_configuration:bool,pin:(&str,&str,&str),
) -> Result<Option<ShadowDecisionProvider>> {
    Ok(load_pinned_provider(client,tenant_id,required,evaluation_keys,p256_enabled,require_runtime_configuration,Some(pin),true)?.map(ShadowDecisionProvider))
}
fn load_pinned_provider(
    client: &mut Client,
    tenant_id: &str,
    required: &RequiredSignalRef,
    evaluation_keys: &[TrustedKey],
    p256_enabled: bool,
    require_runtime_configuration: bool,
    pin: Option<(&str,&str,&str)>,
    shadow:bool,
) -> Result<Option<ActiveDecisionProvider>> {
    if !valid_id(tenant_id) || !valid_id(&required.id) || !valid_digest(&required.digest) {
        return Err(PolicyError::Signal);
    }
    let (provider_pin,model_pin,version_pin)=pin.map_or((None,None,None),|(provider,model,version)|(Some(provider),Some(model),Some(version)));
    if pin.is_some_and(|(provider,model,version)|!valid_id(provider)||model.is_empty()||model.len()>256||version.is_empty()||version.len()>128){
        return Err(PolicyError::Signal);
    }
    let mut transaction = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .map_err(|_| PolicyError::Storage)?;
    transaction
        .query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&tenant_id],
        )
        .map_err(|_| PolicyError::Storage)?;
    let rows = transaction
        .query(
            "SELECT c.contract_id,c.contract_version,c.content_digest,c.contract_payload,c.input_schema,c.output_schema,\
                    p.provider_id,p.model,p.version,p.supported_output_types,p.local_deployment,p.hosted_deployment,\
                    p.max_context_bytes,p.redaction_profile,e.from_lifecycle,e.to_lifecycle,e.evaluation_kind,\
                    e.envelope,e.report,e.report_digest \
             FROM vrx_control.decision_contract_inventory c \
             JOIN vrx_control.decision_provider_contracts pc \
               ON pc.tenant_id=c.tenant_id AND pc.contract_id=c.contract_id AND pc.contract_version=c.contract_version \
             JOIN vrx_control.decision_provider_inventory p \
               ON p.tenant_id=pc.tenant_id AND p.provider_id=pc.provider_id AND p.model=pc.model AND p.version=pc.version \
             JOIN LATERAL (SELECT x.from_lifecycle,x.to_lifecycle,x.evaluation_kind,x.envelope,x.report,x.report_digest \
                           FROM vrx_control.decision_provider_evaluation_events x \
                           WHERE x.tenant_id=p.tenant_id AND x.provider_id=p.provider_id AND x.model=p.model AND x.version=p.version \
                           ORDER BY x.event_id DESC LIMIT 1) e ON TRUE \
             WHERE c.tenant_id=$1 AND c.contract_id=$2 AND c.content_digest=$3 \
               AND ((NOT $7::boolean AND e.from_lifecycle='CANARY' AND e.to_lifecycle='ACTIVE' AND e.evaluation_kind='CANARY') \
                    OR ($7::boolean AND e.from_lifecycle='ADVISORY_ONLY' AND e.to_lifecycle='SHADOW' AND e.evaluation_kind='SHADOW')) \
               AND ($4::text IS NULL OR (p.provider_id=$4 AND p.model=$5 AND p.version=$6)) \
             ORDER BY p.provider_id,p.model,p.version LIMIT 2",
            &[&tenant_id, &required.id, &required.digest,&provider_pin,&model_pin,&version_pin,&shadow],
        )
        .map_err(|_| PolicyError::Storage)?;
    transaction.commit().map_err(|_| PolicyError::Storage)?;
    if rows.is_empty() {
        return Ok(None);
    }
    if rows.len() != 1 {
        return Err(PolicyError::Signal);
    }
    let row = &rows[0];
    let contract_id: String = row
        .try_get("contract_id")
        .map_err(|_| PolicyError::Signal)?;
    let contract_version_i64: i64 = row
        .try_get("contract_version")
        .map_err(|_| PolicyError::Signal)?;
    let contract_version = u64::try_from(contract_version_i64).map_err(|_| PolicyError::Signal)?;
    let contract_digest: String = row
        .try_get("content_digest")
        .map_err(|_| PolicyError::Signal)?;
    let contract: Value = row
        .try_get("contract_payload")
        .map_err(|_| PolicyError::Signal)?;
    let input_schema: Value = row
        .try_get("input_schema")
        .map_err(|_| PolicyError::Signal)?;
    let output_schema: Value = row
        .try_get("output_schema")
        .map_err(|_| PolicyError::Signal)?;
    let contract_semantic_digest =
        raw_digest(&canonicalize_value(&contract).map_err(|_| PolicyError::Signal)?);
    let input_schema_digest =
        raw_digest(&canonicalize_value(&input_schema).map_err(|_| PolicyError::Signal)?);
    let output_schema_digest =
        raw_digest(&canonicalize_value(&output_schema).map_err(|_| PolicyError::Signal)?);
    if contract_id != required.id
        || contract_digest != required.digest
        || contract_version == 0
        || veraxiv_contracts::validate("decision-contract-v1-1", &contract).is_err()
        || contract.get("tenant_id").and_then(Value::as_str) != Some(tenant_id)
        || contract.get("contract_id").and_then(Value::as_str) != Some(contract_id.as_str())
        || contract.get("contract_version").and_then(Value::as_u64) != Some(contract_version)
        || contract.get("input_schema_digest").and_then(Value::as_str)
            != Some(input_schema_digest.as_str())
        || contract.get("output_schema_digest").and_then(Value::as_str)
            != Some(output_schema_digest.as_str())
    {
        return Err(PolicyError::Signal);
    }
    let package =
        json!({"contract":contract,"input_schema":input_schema,"output_schema":output_schema});
    if raw_digest(&canonicalize_value(&package).map_err(|_| PolicyError::Signal)?)
        != contract_digest
    {
        return Err(PolicyError::Signal);
    }

    let provider_id: String = row
        .try_get("provider_id")
        .map_err(|_| PolicyError::Signal)?;
    let model: String = row.try_get("model").map_err(|_| PolicyError::Signal)?;
    let version: String = row.try_get("version").map_err(|_| PolicyError::Signal)?;
    let envelope: Value = row.try_get("envelope").map_err(|_| PolicyError::Signal)?;
    let report: Value = row.try_get("report").map_err(|_| PolicyError::Signal)?;
    let report_digest: String = row
        .try_get("report_digest")
        .map_err(|_| PolicyError::Signal)?;
    let from_lifecycle: String = row
        .try_get("from_lifecycle")
        .map_err(|_| PolicyError::Signal)?;
    let to_lifecycle: String = row
        .try_get("to_lifecycle")
        .map_err(|_| PolicyError::Signal)?;
    let evaluation_kind: String = row
        .try_get("evaluation_kind")
        .map_err(|_| PolicyError::Signal)?;
    let lifecycle_evidence_digest = verify_provider_evidence(
        ProviderEventBinding {
            tenant_id,
            contract_id: &contract_id,
            contract_version,
            contract_digest: &contract_digest,
            contract_semantic_digest: &contract_semantic_digest,
            provider_id: &provider_id,
            model: &model,
            version: &version,
            from_lifecycle: &from_lifecycle,
            to_lifecycle: &to_lifecycle,
            evaluation_kind: &evaluation_kind,
        },
        ProviderEventRecord {
            envelope: &envelope,
            report: &report,
            report_digest: &report_digest,
        },
        evaluation_keys,
        p256_enabled,
        shadow,
    )?;

    let supported_output_types: Vec<String> = row
        .try_get("supported_output_types")
        .map_err(|_| PolicyError::Signal)?;
    let answer_space = contract["answer_space"]
        .as_array()
        .ok_or(PolicyError::Signal)?;
    if answer_space.is_empty()
        || answer_space.iter().any(|answer| {
            answer
                .as_str()
                .is_none_or(|answer| !supported_output_types.iter().any(|kind| kind == answer))
        })
    {
        return Err(PolicyError::Signal);
    }
    let local_deployment: bool = row
        .try_get("local_deployment")
        .map_err(|_| PolicyError::Signal)?;
    let hosted_deployment: bool = row
        .try_get("hosted_deployment")
        .map_err(|_| PolicyError::Signal)?;
    let max_context_bytes_i32: i32 = row
        .try_get("max_context_bytes")
        .map_err(|_| PolicyError::Signal)?;
    let redaction_profile: Option<String> = row
        .try_get("redaction_profile")
        .map_err(|_| PolicyError::Signal)?;
    let configured_hosted = require_runtime_configuration && hosted_deployment &&
        (contract["privacy_mode"] == "FULL_CLOUD" || (contract["privacy_mode"] == "REDACTED_CLOUD" && redaction_profile.as_deref() == Some(veraxiv_crypto::model_redaction::PROFILE)));
    if !(configured_hosted || supports_provider_privacy(
        contract["privacy_mode"].as_str(),
        local_deployment,
        hosted_deployment,
        redaction_profile.as_deref(),
    )) || (!local_deployment && !hosted_deployment)
    {
        return Err(PolicyError::Signal);
    }
    Ok(Some(ActiveDecisionProvider {
        tenant_id: tenant_id.to_owned(),
        contract_id,
        contract_version,
        contract_digest,
        contract,
        input_schema,
        output_schema,
        provider_id,
        model,
        version,
        supported_output_types,
        local_deployment,
        hosted_deployment,
        max_context_bytes: usize::try_from(max_context_bytes_i32)
            .map_err(|_| PolicyError::Signal)?,
        redaction_profile,
        lifecycle_evidence_digest,
        lifecycle_envelope: envelope,
        lifecycle_report: report,
        lifecycle_report_digest: report_digest,
    }))
}

#[cfg(test)]
mod provider_evidence_tests {
    use super::*;
    use chrono::SecondsFormat;
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use veraxiv_crypto::{Algorithm, LocalSecret, LocalSigner};

    fn manifest_fixture() -> (BoundDecisionSignal, Value, DateTime<Utc>) {
        let now = DateTime::from_timestamp_millis(1_792_000_000_000).unwrap();
        let contract = format!("sha256:{}", "a".repeat(64));
        let envelope = json!({"payload":{"lifecycle":"ACTIVE"},"signature":"fixture"});
        let report = json!({"qualified":true});
        let report_digest = raw_digest(&canonicalize_value(&json!({"report":report,"contract_package_digest":contract})).unwrap());
        let evidence = json!({"tenant_id":"tenant-a","signal_id":"signal-a","contract":{"id":"scope-match","digest":contract},
            "provider_id":"typesafe","provider_model":"jev-1.13.0","provider_version":"jev-1.13.0",
            "input_digest":format!("sha256:{}", "b".repeat(64)),"expires_at":(now+chrono::Duration::seconds(30)).to_rfc3339()});
        let signal = BoundDecisionSignal {
            signal_id:"signal-a".into(),contract_id:"scope-match".into(),contract_digest:contract,
            digest:raw_digest(&canonicalize_value(&evidence).unwrap()),action_digest:format!("sha256:{}", "c".repeat(64)),
            input_digest:format!("sha256:{}", "b".repeat(64)),
            lifecycle_evidence_digest:raw_digest(&canonicalize_value(&envelope).unwrap()),
            lifecycle_evidence:json!({"envelope":envelope,"report":report,"report_digest":report_digest}),
            evidence,value:json!({"type":"probability","value":0.9})
        };
        let mut payload=json!({"issued_at":now.to_rfc3339()});
        payload["signal_refs"]=serde_json::to_value(vec![signal.receipt_ref("tenant-a","action-a",payload["issued_at"].as_str().unwrap()).unwrap()]).unwrap();
        (signal,payload,now)
    }

    #[test]
    fn current_signal_manifest_accepts_exact_binding() {
        let (s,p,n)=manifest_fixture();
        assert!(validate_signal_manifest(std::slice::from_ref(&s),"tenant-a","action-a",s.action_digest(),&p,n).is_ok());
    }
    #[test]
    fn signal_manifest_rejects_other_tenant_or_action() {
        let (s,p,n)=manifest_fixture();
        for (tenant,action) in [("tenant-b","action-a"),("tenant-a","action-b")] {
            assert!(validate_signal_manifest(std::slice::from_ref(&s),tenant,action,s.action_digest(),&p,n).is_err());
        }
    }
    #[test]
    fn signal_manifest_rejects_stale_decision_reference() {
        let (s,mut p,n)=manifest_fixture();p["issued_at"]=json!((n+chrono::Duration::seconds(1)).to_rfc3339());
        assert!(validate_signal_manifest(std::slice::from_ref(&s),"tenant-a","action-a",s.action_digest(),&p,n).is_err());
    }
    #[test]
    fn signal_manifest_rejects_expiry_boundary() {
        let (s,p,n)=manifest_fixture();
        assert!(validate_signal_manifest(std::slice::from_ref(&s),"tenant-a","action-a",s.action_digest(),&p,n+chrono::Duration::seconds(30)).is_err());
    }
    #[test]
    fn signal_manifest_rejects_changed_raw_signal_and_lifecycle_report() {
        let (s,p,n)=manifest_fixture();
        for lifecycle in [false,true] {
            let mut altered=s.clone();
            if lifecycle { altered.lifecycle_evidence["report"]["qualified"]=json!(false); }
            else { altered.evidence["provider_model"]=json!("another-model"); }
            let mut refs=p.clone();refs["signal_refs"]=serde_json::to_value(vec![altered.receipt_ref("tenant-a","action-a",p["issued_at"].as_str().unwrap()).unwrap()]).unwrap();
            assert!(validate_signal_manifest(&[altered],"tenant-a","action-a",s.action_digest(),&refs,n).is_err());
        }
    }
    #[test]
    fn signal_manifest_rejects_missing_or_substituted_signal() {
        let (s,p,n)=manifest_fixture();
        assert!(validate_signal_manifest(&[],"tenant-a","action-a",s.action_digest(),&p,n).is_err());
        assert!(validate_signal_manifest(std::slice::from_ref(&s),"tenant-a","action-a",&format!("sha256:{}","d".repeat(64)),&p,n).is_err());
    }

    #[test]
    fn provider_resolution_never_inferrs_full_cloud_consent() {
        assert!(supports_provider_privacy(
            Some("LOCAL_ONLY"),
            true,
            false,
            None
        ));
        assert!(!supports_provider_privacy(
            Some("LOCAL_ONLY"),
            false,
            true,
            None
        ));
        assert!(!supports_provider_privacy(
            Some("REDACTED_CLOUD"),
            false,
            true,
            Some("veraxiv-minimal-v1")
        ));
        assert!(!supports_provider_privacy(
            Some("REDACTED_CLOUD"),
            false,
            true,
            Some("other-profile")
        ));
        assert!(!supports_provider_privacy(
            Some("FULL_CLOUD"),
            false,
            true,
            Some("veraxiv-minimal-v1")
        ));
    }

    fn signed_active_event() -> (TrustedKey, Value, Value, String) {
        let now = DateTime::from_timestamp_millis(1_792_000_000_000).unwrap();
        let key = SigningKey::from_bytes(&[29_u8; 32]);
        let trusted = TrustedKey {
            tenant_id: "tenant-eval-fixture".into(),
            issuer: "evaluator-a".into(),
            kind: "decision-evaluation".into(),
            key_id: "evaluation-key".into(),
            algorithm: Algorithm::Ed25519,
            public_key: key.verifying_key().to_bytes().to_vec(),
            not_before: now - chrono::Duration::days(1),
            not_after: now + chrono::Duration::days(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        let signer = LocalSigner::new(LocalSecret::Ed25519(key), trusted.clone(), false).unwrap();
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../ml/evaluation/contracts/scope-match-v1.json"
        ))
        .unwrap();
        let contract = &fixture["contract"];
        let contract_id = contract["contract_id"].as_str().unwrap();
        let contract_version = contract["contract_version"].as_u64().unwrap();
        let contract_semantic_digest = raw_digest(&canonicalize_value(contract).unwrap());
        let contract_package_digest = raw_digest(
            &canonicalize_value(&json!({
                "contract": contract,
                "input_schema": fixture["input_schema"],
                "output_schema": fixture["output_schema"]
            }))
            .unwrap(),
        );
        let provider_id = "provider-a";
        let model = "model-a";
        let version = "version-a";
        let report = json!({
            "contract_id":contract_id,
            "contract_version":contract_version,
            "contract_digest":contract_semantic_digest,
            "dataset_id":"scope-match",
            "dataset_version":1,
            "dataset_manifest_digest":contract["dataset_digest"],
            "dataset_digest":format!("sha256:{}", "d".repeat(64)),
            "evaluation_kind":"CANARY",
            "provider":{"provider_id":provider_id,"model":model,"version":version,"lifecycle":"CANARY"},
            "sample_count":20,
            "qualification_pass":true,
            "metric_thresholds_pass":true,
            "qualification_reasons":[],
            "false_allow_rate":0.0,
            "latency_ms":{"p95":42},
            "provider_disagreement_rate":0.0,
            "provider_error_rate":0.0
        });
        let report_digest = raw_digest(
            &canonicalize_value(&json!({
                "report":report,
                "contract_package_digest":contract_package_digest
            }))
            .unwrap(),
        );
        let payload = json!({
            "schema_version":"1.0",
            "tenant_id":"tenant-eval-fixture",
            "kind":"decision-evaluation",
            "issuer":"evaluator-a",
            "algorithm":"Ed25519",
            "key_id":"evaluation-key",
            "issued_at":now.to_rfc3339_opts(SecondsFormat::Millis, true),
            "evaluation_kind":"CANARY",
            "contract_id":contract_id,
            "contract_version":contract_version,
            "contract_digest":contract_package_digest,
            "contract_semantic_digest":contract_semantic_digest,
            "dataset_id":"scope-match",
            "dataset_version":1,
            "dataset_manifest_digest":contract["dataset_digest"],
            "dataset_digest":report["dataset_digest"],
            "provider_id":provider_id,
            "provider_model":model,
            "provider_version":version,
            "report_digest":report_digest,
            "sample_count":20,
            "qualification_pass":true
        });
        let envelope: Value = serde_json::from_slice(
            &signer
                .sign(&serde_json::to_vec(&payload).unwrap(), now)
                .unwrap(),
        )
        .unwrap();
        (trusted, envelope, report, report_digest)
    }

    fn verify_fixture_event(
        trusted: &TrustedKey,
        envelope: &Value,
        report: &Value,
        report_digest: &str,
        to_lifecycle: &str,
    ) -> Result<String> {
        let payload = &envelope["payload"];
        verify_active_provider_evidence(
            ProviderEventBinding {
                tenant_id: "tenant-eval-fixture",
                contract_id: "proposed_action_scope_match",
                contract_version: 1,
                contract_digest: payload["contract_digest"].as_str().unwrap(),
                contract_semantic_digest: payload["contract_semantic_digest"].as_str().unwrap(),
                provider_id: "provider-a",
                model: "model-a",
                version: "version-a",
                from_lifecycle: "CANARY",
                to_lifecycle,
                evaluation_kind: "CANARY",
            },
            ProviderEventRecord {
                envelope,
                report,
                report_digest,
            },
            std::slice::from_ref(trusted),
            false,
        )
    }

    #[test]
    fn active_provider_resolution_requires_signed_canary_binding_and_matching_report() {
        let (trusted, envelope, report, report_digest) = signed_active_event();
        let mut wrong_digest_envelope = envelope.clone();
        wrong_digest_envelope["payload"]["contract_digest"] =
            json!(format!("sha256:{}", "0".repeat(64)));
        let actual = verify_fixture_event(
            &trusted,
            &wrong_digest_envelope,
            &report,
            &report_digest,
            "ACTIVE",
        );
        assert!(
            actual.is_err(),
            "a substituted contract digest must not qualify"
        );
        assert!(
            verify_fixture_event(&trusted, &envelope, &report, &report_digest, "ACTIVE").is_ok()
        );
        assert!(
            verify_fixture_event(&trusted, &envelope, &report, &report_digest, "DEPRECATED")
                .is_err(),
            "non-ACTIVE latest lifecycle must fail closed"
        );
        let mut tampered = report.clone();
        tampered["qualification_pass"] = json!(false);
        assert!(
            verify_fixture_event(&trusted, &envelope, &tampered, &report_digest, "ACTIVE").is_err(),
            "report data is digest-bound to its signed event"
        );
    }
}
