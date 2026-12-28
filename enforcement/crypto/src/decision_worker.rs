//! Closed hosted decision input projection. Independent administration roots
//! bind runtime settings; native policy remains final execution authority.
use crate::runtime_configuration::{Category, Failure, Implementation, Privacy, RuntimeProfile};
use crate::{Error, Result};
use serde_json::{Value, json};
pub fn project(
    profile: &RuntimeProfile,
    witness: &crate::runtime_configuration_witness::Witness,
    request: &Value,
) -> Result<Value> {
    profile.validate()?;
    if profile.category != Category::DecisionModel
        || witness.profile_digest != profile.digest()?
        || witness.profile.profile_id != profile.profile_id
        || !witness.configuration.enabled
        || !matches!(
            profile.implementation,
            Implementation::TypesafeJev
                | Implementation::CloudflareClef
                | Implementation::CloudflareClefFlash
                | Implementation::OpenaiDecisions
        )
    {
        return Err(Error::Schema);
    }
    let settings = witness.configuration.model.as_ref().ok_or(Error::Schema)?;
    if settings.privacy_mode == Privacy::LocalOnly
        || settings.failure_behavior != Failure::ErrorFailClosed
    {
        return Err(Error::Schema);
    }
    let fields = request.as_object().ok_or(Error::Schema)?;
    let package = request["contract"].as_object().ok_or(Error::Schema)?;
    let provider = request["provider"].as_object().ok_or(Error::Schema)?;
    let definition = &request["contract"]["definition"];
    let input_schema = &request["contract"]["input_schema"];
    let output_schema = &request["contract"]["output_schema"];
    let contract_id = settings.contract_id.as_deref().ok_or(Error::Schema)?;
    let contract_version = settings.contract_version.ok_or(Error::Schema)?;
    if fields.len() != 7
        || package.len() != 6
        || provider.len() != 3
        || request["schema_version"] != "1.1"
        || request["tenant_id"] != profile.tenant_id
        || request["provider"]["provider_id"].as_str() != profile.provider_id.as_deref()
        || request["provider"]["model"].as_str() != profile.provider_model.as_deref()
        || request["provider"]["version"].as_str() != profile.provider_version.as_deref()
        || request["contract"]["id"] != contract_id
        || request["contract"]["version"] != contract_version
        || definition["tenant_id"] != profile.tenant_id
        || definition["contract_id"] != contract_id
        || definition["contract_version"] != contract_version
        || (definition["answer_space"] != json!(["binary"])
            && definition["answer_space"] != json!(["choice"])
            && definition["answer_space"] != json!(["score"]))
        || !request["input"].is_object()
    {
        return Err(Error::Schema);
    }
    veraxiv_contracts::validate("decision-contract-v1-1", definition).map_err(|_| Error::Schema)?;
    let contract_privacy = definition["privacy_mode"].as_str().ok_or(Error::Schema)?;
    if contract_privacy == "LOCAL_ONLY"
        || (settings.privacy_mode == Privacy::FullCloud && contract_privacy != "FULL_CLOUD")
    {
        return Err(Error::Schema);
    }
    let bytes = |value: &Value| crate::canonicalize_value(value);
    let digest = |value: &Value| bytes(value).map(|raw| crate::raw_digest(&raw));
    if definition["input_schema_digest"] != digest(input_schema)?
        || definition["output_schema_digest"] != digest(output_schema)?
        || request["contract"]["package_digest"]
            != digest(
                &json!({"contract":definition,"input_schema":input_schema,"output_schema":output_schema}),
            )?
        || request["input_digest"] != digest(&request["input"])?
        || bytes(&request["input"])?.len() > settings.maximum_context_bytes as usize
    {
        return Err(Error::Schema);
    }
    veraxiv_contracts::validate_against_schema(input_schema, &request["input"])
        .map_err(|_| Error::Schema)?;
    if settings.privacy_mode == Privacy::RedactedCloud
        && crate::model_redaction::redact_for_decision(input_schema, &request["input"])?
            != request["input"]
    {
        // The gateway must bind its input digest to the exact redacted egress.
        // Do not silently alter context and return a signal for another input.
        return Err(Error::Schema);
    }
    let choice = if definition["answer_space"] == json!(["choice"]) {
        if profile.implementation != Implementation::TypesafeJev {
            return Err(Error::Schema);
        }
        Some(crate::choice_decision::ChoiceRubric::from_schema(
            output_schema,
        )?)
    } else if definition["answer_space"] == json!(["score"]) {
        None
    } else {
        veraxiv_contracts::validate_against_schema(
            output_schema,
            &json!({"value":{"type":"binary","value":false},"confidence":0.5}),
        )
        .map_err(|_| Error::Schema)?;
        None
    };
    let score = if definition["answer_space"] == json!(["score"]) {
        if profile.implementation != Implementation::TypesafeJev {
            return Err(Error::Schema);
        }
        Some(crate::score_decision::ScoreRubric::from_contract(
            output_schema,
            definition["semantics"].as_str().ok_or(Error::Schema)?,
        )?)
    } else {
        None
    };
    let semantics = definition["semantics"].as_str().ok_or(Error::Schema)?;
    if semantics.is_empty() || semantics.len() > 4096 {
        return Err(Error::Schema);
    }
    let deadline = request["deadline_ms"].as_u64().ok_or(Error::Schema)?;
    let contract_deadline = definition["budgets"]["provider_deadline_ms"]
        .as_u64()
        .ok_or(Error::Schema)?;
    let ttl = definition["budgets"]["signal_ttl_ms"]
        .as_u64()
        .ok_or(Error::Schema)?;
    if deadline == 0 || deadline > 60_000 || contract_deadline == 0 || ttl == 0 || ttl > 86_400_000
    {
        return Err(Error::Schema);
    }
    let mut output = json!({"schema_version":"1.1","tenant_id":profile.tenant_id,"provider_id":profile.provider_id,"provider_model":profile.provider_model,"provider_version":profile.provider_version,
  "contract_id":contract_id,"contract_version":contract_version,"contract_package_digest":request["contract"]["package_digest"],"input":request["input"],"input_digest":request["input_digest"],
  "semantics":semantics,"deadline_ms":deadline.min(contract_deadline).min(u64::from(settings.timeout_ms)),"signal_ttl_ms":ttl,"output_schema":output_schema});
    output["output_type"] = json!(if choice.is_some() {
        "choice"
    } else if score.is_some() {
        "score"
    } else {
        "binary"
    });
    if let Some(choice) = choice {
        output["choice_rubric"] = choice.projection();
    }
    if let Some(score) = score {
        output["semantics"] = json!(score.instructions());
        output["score_rubric"] = score.projection();
    }
    Ok(output)
}
