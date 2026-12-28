//! Immutable descriptive Score rubric. The normalized observation is not permission.
use crate::{Error, Result};
use serde_json::{Value, json};

#[derive(Debug, Clone)]
pub struct ScoreRubric {
    levels: Vec<String>,
    digest: String,
    instructions: String,
}
impl ScoreRubric {
    pub fn from_contract(schema: &Value, semantics: &str) -> Result<Self> {
        if semantics.len() > 4096 {
            return Err(Error::Schema);
        }
        let definition = crate::parse(semantics.as_bytes())?;
        let object = definition.as_object().ok_or(Error::Schema)?;
        let instructions = definition["instructions"].as_str().ok_or(Error::Schema)?;
        if object.len() != 3
            || object
                .keys()
                .any(|key| !matches!(key.as_str(), "kind" | "instructions" | "levels"))
            || definition["kind"] != "VERAXIV_SCORE_V1"
            || instructions.trim().is_empty()
            || instructions.chars().any(char::is_control)
        {
            return Err(Error::Schema);
        }
        let value = &schema["properties"]["value"];
        if schema["type"] != "object"
            || schema["additionalProperties"] != false
            || value["type"] != "object"
            || value["additionalProperties"] != false
            || value["properties"]["type"]["const"] != "score"
            || value["properties"]["value"]["type"] != "number"
            || value["properties"]["value"]["minimum"].as_f64() != Some(0.0)
            || value["properties"]["value"]["maximum"].as_f64() != Some(1.0)
        {
            return Err(Error::Schema);
        }
        let items = definition["levels"].as_array().ok_or(Error::Schema)?;
        if !(2..=10).contains(&items.len()) {
            return Err(Error::Schema);
        }
        let mut levels = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for item in items {
            let text = item.as_str().ok_or(Error::Schema)?;
            if text.trim().is_empty()
                || text.len() > 4096
                || text.chars().any(char::is_control)
                || !seen.insert(text)
            {
                return Err(Error::Schema);
            }
            levels.push(text.to_owned());
        }
        let rubric = json!({"type":"score","criteria":levels,"unknown_choice":""});
        let digest = crate::raw_digest(&crate::canonicalize_value(&rubric)?);
        for sample in [0.0, 0.5, 1.0] {
            veraxiv_contracts::validate_against_schema(
                schema,
                &json!({"value":{"type":"score","value":sample},"confidence":0.5}),
            )
            .map_err(|_| Error::Schema)?;
        }
        Ok(Self {
            levels,
            digest,
            instructions: instructions.to_owned(),
        })
    }
    pub fn instructions(&self) -> &str {
        &self.instructions
    }
    pub fn projection(&self) -> Value {
        json!({"type":"score","criteria":self.levels,"unknown_choice":"","answer_space_digest":self.digest})
    }
    pub fn finish(&self, observation: &Value) -> Result<Value> {
        let object = observation.as_object().ok_or(Error::Schema)?;
        if object.len() != 8
            || object.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "type"
                        | "choice"
                        | "score"
                        | "raw_score"
                        | "confidence"
                        | "probabilities"
                        | "answer_space_digest"
                        | "abstained"
                )
            })
            || observation["type"] != "score"
            || observation["choice"] != ""
            || observation["abstained"] != false
            || observation["answer_space_digest"] != self.digest
        {
            return Err(Error::Schema);
        }
        let probabilities = observation["probabilities"]
            .as_object()
            .ok_or(Error::Schema)?;
        if probabilities.len() != self.levels.len() {
            return Err(Error::Schema);
        }
        let mut sum = 0.0;
        let mut mean = 0.0;
        for index in 0..self.levels.len() {
            let probability = probabilities
                .get(&index.to_string())
                .and_then(Value::as_f64)
                .ok_or(Error::Schema)?;
            if !probability.is_finite() || !(0.0..=1.0).contains(&probability) {
                return Err(Error::Schema);
            }
            sum += probability;
            mean += index as f64 * probability;
        }
        let raw = observation["raw_score"].as_f64().ok_or(Error::Schema)?;
        let score = observation["score"].as_f64().ok_or(Error::Schema)?;
        let confidence = observation["confidence"].as_f64().ok_or(Error::Schema)?;
        if !raw.is_finite()
            || !(0.0..=(self.levels.len() - 1) as f64).contains(&raw)
            || !score.is_finite()
            || !confidence.is_finite()
            || !(0.0..=1.0).contains(&score)
            || !(0.0..=1.0).contains(&confidence)
            || (sum - 1.0).abs() > 0.000001
            || (raw - mean).abs() > 0.000001
            || (score - raw / (self.levels.len() - 1) as f64).abs() > 0.000001
        {
            return Err(Error::Schema);
        }
        Ok(json!({"value":{"type":"score","value":score},"confidence":confidence}))
    }
}
