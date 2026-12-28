//! Advisory-only summary input. This module cannot create policy signals,
//! approval, source facts, reconciliation truth or execution evidence.
use crate::runtime_configuration::{Category, Failure, Implementation, Privacy, RuntimeProfile};
use crate::{Error, Result};
use serde_json::{Value, json};
pub fn project(
    profile: &RuntimeProfile,
    witness: &crate::runtime_configuration_witness::Witness,
    request: &Value,
) -> Result<Value> {
    profile.validate()?;
    let model = witness.configuration.model.as_ref().ok_or(Error::Schema)?;
    if profile.category != Category::AdvisorySummary
        || profile.implementation != Implementation::GeneralLlmSummary
        || witness.profile_digest != profile.digest()?
        || witness.profile.profile_id != profile.profile_id
        || !witness.configuration.enabled
        || !((matches!(
            model.privacy_mode,
            Privacy::FullCloud | Privacy::RedactedCloud
        ) && profile
            .provider_model
            .as_deref()
            .is_some_and(|name| name.starts_with("gpt-"))
            && witness.configuration.credential_reference.is_some())
            || (model.privacy_mode == Privacy::LocalOnly
                && profile
                    .provider_model
                    .as_deref()
                    .is_some_and(|name| name.starts_with("ollama/"))
                && witness.configuration.credential_reference.is_none()
                && profile.provider_version.as_deref().is_some_and(|value| {
                    value.len() == 71
                        && value.starts_with("sha256:")
                        && value.as_bytes()[7..]
                            .iter()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
                })))
        || model.failure_behavior != Failure::ErrorFailClosed
        || request.as_object().ok_or(Error::Schema)?.len() != 5
        || request["schema_version"] != "1.0"
        || request["tenant_id"] != profile.tenant_id
    {
        return Err(Error::Schema);
    }
    let source = request["source"].as_object().ok_or(Error::Schema)?;
    if source.len() != 9
        || !source.keys().all(|key| {
            [
                "action_id",
                "action_digest",
                "decision",
                "execution",
                "reconciliation",
                "assurance",
                "receipt_status",
                "log_status",
                "reason_codes",
            ]
            .contains(&key.as_str())
        })
    {
        return Err(Error::Schema);
    }
    let id = source["action_id"].as_str().ok_or(Error::Schema)?;
    if id.is_empty()
        || id.len() > 128
        || !id.as_bytes()[0].is_ascii_alphanumeric()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
    {
        return Err(Error::Schema);
    }
    let digest = source["action_digest"].as_str().ok_or(Error::Schema)?;
    if digest.len() != 71
        || !digest.starts_with("sha256:")
        || !digest.as_bytes()[7..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return Err(Error::Schema);
    }
    for (field, allowed) in [
        (
            "decision",
            &[
                "ALLOW",
                "DENY",
                "REQUIRE_APPROVAL",
                "REQUIRE_VERIFICATION",
                "DEFER",
                "ERROR_FAIL_CLOSED",
            ][..],
        ),
        (
            "execution",
            &[
                "NOT_STARTED",
                "CLAIMED",
                "EXECUTING",
                "EXECUTED",
                "EXECUTION_FAILED",
                "OUTCOME_UNKNOWN",
            ][..],
        ),
        (
            "reconciliation",
            &[
                "NOT_STARTED",
                "IN_PROGRESS",
                "VERIFIED",
                "DRIFT_DETECTED",
                "RECONCILIATION_FAILED",
                "INDETERMINATE",
            ][..],
        ),
        ("receipt_status", &["NOT_ISSUED", "ISSUED", "INVALID"][..]),
        (
            "log_status",
            &["NOT_COMMITTED", "COMMITTED", "WITNESSED", "FAILED"][..],
        ),
    ] {
        if !source[field]
            .as_str()
            .is_some_and(|value| allowed.contains(&value))
        {
            return Err(Error::Schema);
        }
    }
    let assurance = source["assurance"].as_str().ok_or(Error::Schema)?;
    if assurance.len() > 64
        || assurance.is_empty()
        || !assurance
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return Err(Error::Schema);
    }
    let reasons = source["reason_codes"].as_array().ok_or(Error::Schema)?;
    if reasons.len() > 64
        || reasons.iter().any(|reason| {
            reason.as_str().is_none_or(|value| {
                value.is_empty()
                    || value.len() > 128
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            })
        })
    {
        return Err(Error::Schema);
    }
    let bytes = crate::canonicalize_value(&request["source"])?;
    let deadline = request["deadline_ms"].as_u64().ok_or(Error::Schema)?;
    if bytes.len() > model.maximum_context_bytes as usize
        || request["source_digest"] != crate::raw_digest(&bytes)
        || deadline == 0
        || deadline > 30000
    {
        return Err(Error::Schema);
    }
    // The redacted cloud projection has no unrestricted values: only the five
    // closed status enums checked above. Identifiers, digests, arbitrary
    // assurance labels and reason codes never cross that provider boundary.
    let projected_source = if model.privacy_mode == Privacy::RedactedCloud {
        json!({"decision":source["decision"],"execution":source["execution"],
            "reconciliation":source["reconciliation"],"receipt_status":source["receipt_status"],"log_status":source["log_status"]})
    } else {
        request["source"].clone()
    };
    let egress_bytes = crate::canonicalize_value(&projected_source)?;
    Ok(
        json!({"schema_version":"1.0","source":projected_source,"source_digest":request["source_digest"],
  "egress_digest":crate::raw_digest(&egress_bytes),"privacy_mode":model.privacy_mode,
  "redaction_profile":if model.privacy_mode==Privacy::RedactedCloud {Some("veraxiv-advisory-status-redaction-v1")} else {None},
  "deadline_ms":deadline.min(u64::from(model.timeout_ms)),
  "provider_id":profile.provider_id,"provider_model":profile.provider_model,"provider_version":profile.provider_version,"maximum_output_bytes":8192}),
    )
}
