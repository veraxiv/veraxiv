//! Bounded advisory review validation. No DecisionSignal or permission output.
use crate::{Error, Result};
use serde_json::Value;
pub fn validate_projection(projected: &Value) -> Result<()> {
    if projected["contract_id"] != "advisory_evidence_support"
        || projected["contract_version"] != 1
        || projected["semantics"] != "VERAXIV_ADVISORY_EVIDENCE_SUPPORT_V1"
    {
        return Err(Error::Schema);
    }
    let input = projected["input"].as_object().ok_or(Error::Schema)?;
    let claim = input
        .get("claim")
        .and_then(Value::as_str)
        .ok_or(Error::Schema)?;
    let evidence = input
        .get("evidence")
        .and_then(Value::as_array)
        .ok_or(Error::Schema)?;
    if input.len() != 2
        || claim.trim().is_empty()
        || claim.chars().count() > 2048
        || claim.chars().any(char::is_control)
        || evidence.is_empty()
        || evidence.len() > 66
    {
        return Err(Error::Schema);
    }
    for item in evidence {
        let text = item.as_str().ok_or(Error::Schema)?;
        if text.len() > 4096 {
            return Err(Error::Schema);
        }
    }
    if crate::canonicalize_value(&projected["input"])?.len() > 32768 {
        return Err(Error::Schema);
    }
    Ok(())
}
pub fn validate_probabilities(value: &Value) -> Result<()> {
    let object = value.as_object().ok_or(Error::Schema)?;
    if object.len() != 3 {
        return Err(Error::Schema);
    }
    for key in ["supported", "contradicted", "sufficient"] {
        let p = object
            .get(key)
            .and_then(Value::as_f64)
            .ok_or(Error::Schema)?;
        if !p.is_finite() || !(0.0..=1.0).contains(&p) {
            return Err(Error::Schema);
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn projection() -> Value {
        json!({"contract_id":"advisory_evidence_support","contract_version":1,"semantics":"VERAXIV_ADVISORY_EVIDENCE_SUPPORT_V1","input":{"claim":"A claim","evidence":["An observation"]}})
    }
    #[test]
    fn admits_bounded_projection() {
        assert!(validate_projection(&projection()).is_ok());
    }
    #[test]
    fn rejects_other_contract_or_semantics() {
        for (key, value) in [
            ("contract_id", json!("another")),
            ("contract_version", json!(2)),
            ("semantics", json!("authorize")),
        ] {
            let mut p = projection();
            p[key] = value;
            assert!(validate_projection(&p).is_err());
        }
    }
    #[test]
    fn rejects_extra_input_and_empty_claim() {
        let mut p = projection();
        p["input"]["secret"] = json!("not permitted");
        assert!(validate_projection(&p).is_err());
        let mut p = projection();
        p["input"]["claim"] = json!(" ");
        assert!(validate_projection(&p).is_err());
    }
    #[test]
    fn rejects_oversized_evidence_without_truncation() {
        let mut p = projection();
        p["input"]["evidence"] = json!(["a".repeat(4097)]);
        assert!(validate_projection(&p).is_err());
    }
    #[test]
    fn rejects_missing_extra_and_out_of_range_probabilities() {
        for p in [
            json!({"supported":0.5}),
            json!({"supported":0.5,"contradicted":0.1,"sufficient":0.2,"permission":true}),
            json!({"supported":1.1,"contradicted":0.1,"sufficient":0.2}),
        ] {
            assert!(validate_probabilities(&p).is_err());
        }
    }
    #[test]
    fn admits_only_three_finite_probability_values() {
        assert!(
            validate_probabilities(&json!({"supported":0.5,"contradicted":0.1,"sufficient":1}))
                .is_ok()
        );
        assert!(
            validate_probabilities(&json!({"supported":"0.5","contradicted":0.1,"sufficient":1}))
                .is_err()
        );
    }
}
