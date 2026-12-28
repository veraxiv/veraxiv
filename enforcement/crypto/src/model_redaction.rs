//! Closed schema-aware redaction. Keep only reviewed enum/constant strings;
//! remove free text and sensitive-key values before hosted disclosure. This is
//! not a general PII classifier and never expands an immutable input schema.
use crate::{Error, Result};
use serde_json::{Map, Value};
pub const PROFILE: &str = "veraxiv-schema-redaction-v1";
fn sensitive(key: &str) -> bool {
    let name: String = key
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    name == "auth"
        || [
            "authorization",
            "token",
            "secret",
            "password",
            "credential",
            "privatekey",
            "apikey",
            "accesskey",
            "cookie",
            "session",
            "email",
            "phone",
            "ssn",
            "socialsecurity",
            "tenantid",
            "principalid",
            "organizationid",
            "agentid",
            "instanceid",
        ]
        .iter()
        .any(|part| name.contains(part))
}
fn visit(schema: &Value, value: &Value, depth: usize) -> Result<Value> {
    if depth > 32 {
        return Err(Error::Schema);
    }
    match value {
        Value::Object(fields) => {
            if schema["type"] != "object" {
                return Err(Error::Schema);
            }
            let properties = schema["properties"].as_object().ok_or(Error::Schema)?;
            let mut out = Map::new();
            for (key, child) in fields {
                if sensitive(key) {
                    continue;
                }
                let child_schema = properties.get(key).ok_or(Error::Schema)?;
                out.insert(key.clone(), visit(child_schema, child, depth + 1)?);
            }
            Ok(Value::Object(out))
        }
        Value::Array(items) => {
            if schema["type"] != "array" || !schema["items"].is_object() {
                return Err(Error::Schema);
            }
            Ok(Value::Array(
                items
                    .iter()
                    .map(|item| visit(&schema["items"], item, depth + 1))
                    .collect::<Result<Vec<_>>>()?,
            ))
        }
        // Numeric values can contain identifiers or financial/person data too.
        // Redacted-cloud contracts must explicitly enumerate safe scalar signals;
        // schema bounds alone never classify arbitrary numbers/free text as safe.
        Value::String(_) | Value::Number(_) => {
            if schema.get("const") == Some(value)
                || schema["enum"]
                    .as_array()
                    .is_some_and(|allowed| allowed.contains(value))
            {
                Ok(value.clone())
            } else {
                Ok(Value::String("[REDACTED]".into()))
            }
        }
        Value::Bool(_) | Value::Null => Ok(value.clone()),
    }
}
pub fn redact(schema: &Value, input: &Value) -> Result<Value> {
    veraxiv_contracts::validate_against_schema(schema, input).map_err(|_| Error::Schema)?;
    let output = visit(schema, input, 0)?;
    veraxiv_contracts::validate_against_schema(schema, &output).map_err(|_| Error::Schema)?;
    Ok(output)
}

// Additional decision admission postcondition, separate from the v1 privacy
// projection. Required semantic context cannot be a redaction placeholder.
fn required_context(schema: &Value, value: &Value, required: bool, depth: usize) -> Result<()> {
    if depth > 32 {
        return Err(Error::Schema);
    }
    match value {
        Value::Object(fields) => {
            let properties = schema["properties"].as_object().ok_or(Error::Schema)?;
            let names = schema["required"].as_array();
            for (name, child) in fields {
                let child_required = required
                    && names.is_some_and(|names| {
                        names.iter().any(|value| value.as_str() == Some(name))
                    });
                if child_required {
                    required_context(
                        properties.get(name).ok_or(Error::Schema)?,
                        child,
                        true,
                        depth + 1,
                    )?;
                }
            }
        }
        Value::Array(values) if required => {
            for child in values {
                required_context(&schema["items"], child, true, depth + 1)?;
            }
        }
        Value::String(text) if required && text == "[REDACTED]" => {
            if schema.get("const") != Some(value)
                && !schema["enum"]
                    .as_array()
                    .is_some_and(|values| values.contains(value))
            {
                return Err(Error::Schema);
            }
        }
        _ => {}
    }
    Ok(())
}
/// Preserve the reviewed v1 projection and refuse unavailable required context.
/// This never expands disclosure or generates a model signal/permission.
pub fn redact_for_decision(schema: &Value, input: &Value) -> Result<Value> {
    let output = redact(schema, input)?;
    required_context(schema, &output, true, 0)?;
    Ok(output)
}
