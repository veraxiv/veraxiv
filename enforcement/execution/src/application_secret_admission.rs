//! Independent signed metadata checks shared by private secret delivery hops.
//! This does not consume admission, authenticate a peer or read a source.
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::time::{Duration, Instant};
use veraxiv_adapter_sdk::{AuthorizationExpectation, VerifiedExecutionAuthorization};
use veraxiv_crypto::{TrustedKey, canonicalize_value, raw_digest};
use veraxiv_policy::{DecisionExpectation, verify_policy_decision};
const DENIED: &str = "APPLICATION_SECRET_READ_DENIED";
fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, &'static str> {
    v[key].as_str().ok_or(DENIED)
}
fn number(v: &Value, key: &str) -> Result<u64, &'static str> {
    v[key].as_u64().filter(|n| *n > 0).ok_or(DENIED)
}
pub fn verify(
    row: &Value,
    id: &str,
    tenant: &str,
    profile: &veraxiv_adapter_sdk::application_secret::Profile,
    p256_enabled: bool,
    authorization: &[TrustedKey],
    decisions: &[TrustedKey],
) -> Result<Instant, &'static str> {
    let action = &row["intent"];
    veraxiv_adapter_sdk::application_secret::check_action(action, profile).map_err(|_| DENIED)?;
    if action["tenant_id"] != tenant
        || action["principal_id"] != row["principal_id"]
        || action["agent_id"] != row["agent_id"]
        || action["agent_instance_id"] != row["instance_id"]
    {
        return Err(DENIED);
    }
    let raw = canonicalize_value(&row["authorization_envelope"]).map_err(|_| DENIED)?;
    let now = Utc::now();
    let monotonic = Instant::now();
    let auth = VerifiedExecutionAuthorization::verify(
        &raw,
        action,
        &AuthorizationExpectation {
            adapter_id: "native-application-secret-read",
            adapter_version: "1.0",
            audience: "veraxiv-application-secret-adapter",
            trusted_tenant: tenant,
            trusted_keys: authorization,
            p256_enabled: p256_enabled,
            now,
        },
    )
    .map_err(|_| DENIED)?;
    if auth.authorization_id() != id
        || auth.nonce() != text(row, "nonce")?
        || auth.action_digest() != text(row, "action_digest")?
        || auth.decision_id() != text(row, "decision_id")?
        || auth.decision_digest() != text(row, "decision_digest")?
        || auth.target_digest() != text(row, "target_digest")?
        || auth.precondition_digest() != text(row, "precondition_digest")?
        || auth.dispatch_generation() != number(row, "dispatch_generation")?
        || auth.fence() != number(row, "fence")?
    {
        return Err(DENIED);
    }
    let decision_raw = canonicalize_value(&row["decision_envelope"]).map_err(|_| DENIED)?;
    let decision = verify_policy_decision(
        &decision_raw,
        &DecisionExpectation {
            tenant_id: tenant,
            action_id: text(row, "action_id")?,
            action_digest: text(row, "action_digest")?,
            policy_bundle_digest: text(row, "policy_bundle_digest")?,
            activation_generation: number(row, "activation_generation")?,
        },
        decisions,
        now,
        p256_enabled,
    )
    .map_err(|_| DENIED)?;
    if decision.outcome() != "ALLOW"
        || decision.payload()["risk_tier"] != "R4"
        || raw_digest(&decision_raw) != auth.decision_digest()
        || decision.payload()["decision_id"] != auth.decision_id()
        || decision.payload()["principal_id"] != row["principal_id"]
        || decision.payload()["agent_id"] != row["agent_id"]
        || decision.payload()["agent_instance_id"] != row["instance_id"]
    {
        return Err(DENIED);
    }
    let expires = DateTime::parse_from_rfc3339(auth.expires_at())
        .map_err(|_| DENIED)?
        .with_timezone(&Utc)
        .min(
            DateTime::parse_from_rfc3339(decision.expires_at())
                .map_err(|_| DENIED)?
                .with_timezone(&Utc),
        )
        .min(
            DateTime::parse_from_rfc3339(text(row, "expires_at")?)
                .map_err(|_| DENIED)?
                .with_timezone(&Utc),
        );
    let remaining = (expires - now).to_std().map_err(|_| DENIED)?;
    if remaining.is_zero() || remaining > Duration::from_secs(30) {
        return Err(DENIED);
    }
    monotonic.checked_add(remaining).ok_or(DENIED)
}
