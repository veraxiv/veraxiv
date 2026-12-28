//! Closed immutable Choice output. An observation is not an authorization.
use crate::{Error, Result};
use serde_json::{Value, json};
use std::collections::BTreeMap;
fn label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}
#[derive(Debug, Clone)]
pub struct ChoiceRubric {
    criteria: BTreeMap<String, String>,
    digest: String,
}
impl ChoiceRubric {
    pub fn from_schema(schema: &Value) -> Result<Self> {
        let value = &schema["properties"]["value"];
        if schema["type"] != "object"
            || schema["additionalProperties"] != false
            || value["type"] != "object"
            || value["additionalProperties"] != false
            || value["properties"]["type"]["const"] != "choice"
            || value["properties"]["value"]["type"] != "string"
            || value["properties"]["answer_space_digest"]["type"] != "string"
        {
            return Err(Error::Schema);
        }
        let choices = value["properties"]["value"]["enum"]
            .as_array()
            .ok_or(Error::Schema)?;
        if !(2..=255).contains(&choices.len()) {
            return Err(Error::Schema);
        }
        let mut criteria = BTreeMap::new();
        for choice in choices {
            let name = choice.as_str().ok_or(Error::Schema)?;
            if !label(name) || criteria.insert(name.into(), name.into()).is_some() {
                return Err(Error::Schema);
            }
        }
        if !criteria.contains_key("unknown") {
            return Err(Error::Schema);
        }
        let rubric = json!({"type":"choice","criteria":criteria,"unknown_choice":"unknown"});
        let digest = crate::raw_digest(&crate::canonicalize_value(&rubric)?);
        if value["properties"]["answer_space_digest"]["const"] != digest {
            return Err(Error::Schema);
        }
        let sample = json!({"value":{"type":"choice","value":"unknown","answer_space_digest":digest},"confidence":0.5});
        veraxiv_contracts::validate_against_schema(schema, &sample).map_err(|_| Error::Schema)?;
        Ok(Self { criteria, digest })
    }
    pub fn projection(&self) -> Value {
        json!({"type":"choice","criteria":self.criteria,"unknown_choice":"unknown","answer_space_digest":self.digest})
    }
    pub fn finish(&self, observation: &Value) -> Result<Value> {
        let body = observation.as_object().ok_or(Error::Schema)?;
        if body.len() != 8
            || observation["type"] != "choice"
            || observation["answer_space_digest"] != self.digest
            || observation["score"].as_f64() != Some(0.0)
            || observation["raw_score"].as_f64() != Some(0.0)
        {
            return Err(Error::Schema);
        }
        let choice = observation["choice"].as_str().ok_or(Error::Schema)?;
        if !self.criteria.contains_key(choice)
            || choice == "unknown"
            || observation["abstained"] != false
        {
            return Err(Error::Schema);
        }
        let confidence = observation["confidence"].as_f64().ok_or(Error::Schema)?;
        if !confidence.is_finite() || !(0.0..=1.0).contains(&confidence) {
            return Err(Error::Schema);
        }
        let probabilities = observation["probabilities"]
            .as_object()
            .ok_or(Error::Schema)?;
        if probabilities.len() != self.criteria.len() {
            return Err(Error::Schema);
        }
        let mut sum = 0.0;
        let chosen = probabilities[choice].as_f64().ok_or(Error::Schema)?;
        for (name, value) in probabilities {
            let probability = value.as_f64().ok_or(Error::Schema)?;
            if !self.criteria.contains_key(name)
                || !probability.is_finite()
                || !(0.0..=1.0).contains(&probability)
                || probability > chosen + 0.000000001
            {
                return Err(Error::Schema);
            }
            sum += probability;
        }
        if (sum - 1.0).abs() > 0.000001 {
            return Err(Error::Schema);
        }
        Ok(
            json!({"value":{"type":"choice","value":choice,"answer_space_digest":self.digest},"confidence":confidence}),
        )
    }
}
