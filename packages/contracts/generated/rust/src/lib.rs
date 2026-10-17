//! Local catalog validation. No remote schemas, coercion, mutation or authority.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::collections::HashSet;
mod catalog;
pub mod models;
mod roundtrip;
mod semantics;
pub use roundtrip::roundtrip;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Schema,
    Semantic,
}
pub type Result<T> = std::result::Result<T, Error>;

fn schema(name: &str) -> Result<Value> {
    let raw = catalog::schema(name).ok_or(Error::Unsupported)?;
    serde_json::from_str(raw).map_err(|_| Error::Unsupported)
}

/// Validates a native value that has already passed the strict raw parser.
/// The selected name is trusted configuration, never a request's schema URL.
pub fn validate(name: &str, value: &Value) -> Result<()> {
    check(&schema(name)?, value)?;
    semantics(name, value)
}

/// Validates an already-authenticated, database-pinned JSON Schema value.
/// Unsupported schema features fail closed; callers must bind the schema's
/// content digest to an immutable contract before using this entry point.
pub fn validate_against_schema(schema: &Value, value: &Value) -> Result<()> {
    check(schema, value)
}

fn check(s: &Value, v: &Value) -> Result<()> {
    let supported = [
        "$schema",
        "$id",
        "title",
        "$ref",
        "type",
        "const",
        "enum",
        "oneOf",
        "allOf",
        "if",
        "then",
        "else",
        "required",
        "properties",
        "additionalProperties",
        "maxProperties",
        "items",
        "minItems",
        "maxItems",
        "uniqueItems",
        "minLength",
        "maxLength",
        "pattern",
        "format",
        "minimum",
        "maximum",
    ];
    if s.as_object()
        .is_none_or(|m| m.keys().any(|k| !supported.contains(&k.as_str())))
    {
        return Err(Error::Unsupported);
    }
    let fail = || Err(Error::Schema);
    if let Some(r) = s.get("$ref").and_then(Value::as_str) {
        let reference = r
            .strip_prefix("veraxiv://schemas/")
            .ok_or(Error::Unsupported)?;
        let (name, version) = reference.rsplit_once('/').ok_or(Error::Unsupported)?;
        let internal_name = match version {
            "1.0" => name.to_owned(),
            "1.1" => format!("{name}-v1-1"),
            _ => return Err(Error::Unsupported),
        };
        return validate(&internal_name, v);
    }
    if let Some(items) = s.get("oneOf").and_then(Value::as_array)
        && items.iter().filter(|s| check(s, v).is_ok()).count() != 1
    {
        return fail();
    }
    if let Some(items) = s.get("allOf").and_then(Value::as_array) {
        for s in items {
            check(s, v)?;
        }
    }
    if let Some(condition) = s.get("if") {
        if check(condition, v).is_ok() {
            if let Some(then) = s.get("then") {
                check(then, v)?;
            }
        } else if let Some(other) = s.get("else") {
            check(other, v)?;
        }
    }
    if s.get("const").is_some_and(|c| c != v) {
        return fail();
    }
    if s.get("enum")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.contains(v))
    {
        return fail();
    }
    if let Some(t) = s.get("type").and_then(Value::as_str) {
        let valid = match t {
            "object" => v.is_object(),
            "array" => v.is_array(),
            "string" => v.is_string(),
            "boolean" => v.is_boolean(),
            "null" => v.is_null(),
            "number" => v.as_f64().is_some_and(|n| n.is_finite()),
            "integer" => v.as_f64().is_some_and(|n| {
                n.is_finite() && n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0
            }),
            _ => return Err(Error::Unsupported),
        };
        if !valid {
            return fail();
        }
    }
    if let Some(m) = v.as_object() {
        if let Some(required) = s.get("required").and_then(Value::as_array) {
            for k in required {
                if !m.contains_key(k.as_str().ok_or(Error::Unsupported)?) {
                    return fail();
                }
            }
        }
        if s.get("maxProperties")
            .and_then(Value::as_u64)
            .is_some_and(|n| m.len() as u64 > n)
        {
            return fail();
        }
        if let Some(props) = s.get("properties").and_then(Value::as_object) {
            for (key, value) in m {
                if let Some(property) = props.get(key) {
                    check(property, value)?;
                } else if s.get("additionalProperties") == Some(&Value::Bool(false)) {
                    return fail();
                }
            }
        }
    }
    if let Some(a) = v.as_array() {
        if s.get("minItems")
            .and_then(Value::as_u64)
            .is_some_and(|n| (a.len() as u64) < n)
            || s.get("maxItems")
                .and_then(Value::as_u64)
                .is_some_and(|n| a.len() as u64 > n)
        {
            return fail();
        }
        if s.get("uniqueItems") == Some(&Value::Bool(true)) {
            for (i, value) in a.iter().enumerate() {
                if a[..i].contains(value) {
                    return fail();
                }
            }
        }
        if let Some(item) = s.get("items") {
            for value in a {
                check(item, value)?;
            }
        }
    }
    if let Some(text) = v.as_str() {
        let length = text.chars().count() as u64;
        if s.get("minLength")
            .and_then(Value::as_u64)
            .is_some_and(|n| length < n)
            || s.get("maxLength")
                .and_then(Value::as_u64)
                .is_some_and(|n| length > n)
        {
            return fail();
        }
        if let Some(pattern) = s.get("pattern").and_then(Value::as_str)
            && !matches_pattern(pattern, text)?
        {
            return fail();
        }
        if s.get("format").and_then(Value::as_str) == Some("date-time") {
            timestamp(text)?;
        }
    }
    if let Some(n) = v.as_f64()
        && (!n.is_finite()
            || s.get("minimum")
                .and_then(Value::as_f64)
                .is_some_and(|m| n < m)
            || s.get("maximum")
                .and_then(Value::as_f64)
                .is_some_and(|m| n > m))
    {
        return fail();
    }
    Ok(())
}

// Exact catalog patterns. Unsupported patterns fail closed; this is not a
// general regex interpreter and cannot silently ignore a new schema keyword.
fn matches_pattern(pattern: &str, text: &str) -> Result<bool> {
    let ascii = |b: u8| b.is_ascii_alphanumeric();
    let url = |b: u8| ascii(b) || b == b'_' || b == b'-';
    Ok(match pattern {
        "^[A-Za-z0-9][A-Za-z0-9-]{0,38}$" => {
            (1..=39).contains(&text.len()) && text.as_bytes().first().is_some_and(|byte| ascii(*byte))
                && text.bytes().all(|byte|ascii(byte)||byte==b'-')
        }
        "^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$" => {
            (1..=100).contains(&text.len()) && text.as_bytes().first().is_some_and(|byte|ascii(*byte)||*byte==b'_')
                && text.bytes().all(|byte|ascii(byte)||b"._-".contains(&byte))
        }
        "^v[0-9][A-Za-z0-9._-]{0,125}$" => {
            let bytes=text.as_bytes();(2..=127).contains(&bytes.len()) && bytes[0]==b'v' && bytes[1].is_ascii_digit()
                && bytes[2..].iter().all(|byte|ascii(*byte)||b"._-".contains(byte))
        }
        "^[1-9][0-9]{0,19}$" => {(1..=20).contains(&text.len())&&!text.starts_with('0')&&text.bytes().all(|b|b.is_ascii_digit())}
        "^[A-Za-z0-9_+/=-]{1,256}$" => {(1..=256).contains(&text.len())&&text.bytes().all(|b|ascii(b)||b"_+/=-".contains(&b))}
        "^github-release-[0-9a-f]{64}$" => {
            text.strip_prefix("github-release-").is_some_and(|digest|digest.len()==64&&digest.bytes().all(|byte|byte.is_ascii_digit()||(b'a'..=b'f').contains(&byte)))
        }
        "^[A-Za-z0-9][A-Za-z0-9._:-]*$" => {
            text.as_bytes().first().is_some_and(|b| ascii(*b))
                && text.bytes().all(|b| ascii(b) || b"._:-".contains(&b))
        }
        "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$" => {
            let bytes = text.as_bytes();
            bytes.len() == 36 && bytes[14] == b'4' && b"89ab".contains(&bytes[19])
                && bytes.iter().enumerate().all(|(index, byte)| {
                    if [8,13,18,23].contains(&index) { *byte == b'-' }
                    else { byte.is_ascii_digit() || (b'a'..=b'f').contains(byte) }
                })
        }
        "^[1-9][0-9]{0,18}$" => {
            (1..=19).contains(&text.len()) && text.as_bytes().first().is_some_and(|byte| (b'1'..=b'9').contains(byte))
                && text.bytes().all(|byte| byte.is_ascii_digit())
        }
        "^application-secret-[0-9a-f]{64}$" => {
            text.strip_prefix("application-secret-").is_some_and(|digest|digest.len()==64 && digest.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)))
        }
        "^sv-[0-9a-f]{32}$" => {
            text.len() == 35 && text.starts_with("sv-")
                && text[3..].bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        }
        "^[a-z0-9.-]+/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$" => valid_image_reference(text),
        "^[!-~]{1,256}$" => {
            (1..=256).contains(&text.len())
                && text.bytes().all(|byte| (b'!'..=b'~').contains(&byte))
        }
        "^sha256:[0-9a-f]{64}$" => text.strip_prefix("sha256:").is_some_and(|t| {
            t.len() == 64
                && t.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }),
        "^[0-9a-f]{40}$" => {
            text.len() == 40
                && text
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        "^[a-z0-9]{3,24}$" => (3..=24).contains(&text.len())
            && text
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit()),
        "^[a-z0-9](?:[a-z0-9-]{1,61}[a-z0-9])$" => {
            (3..=63).contains(&text.len())
                && text.as_bytes().first().is_some_and(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit()
                })
                && text.as_bytes().last().is_some_and(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit()
                })
                && text.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                })
        }
        "^[A-Za-z0-9_-]+$" => !text.is_empty() && text.bytes().all(url),
        "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$" => canonical_base64(text, 32),
        "^[A-Za-z0-9_-]{85}[AQgw]$" => canonical_base64(text, 64),
        "^[A-Za-z0-9-]+:[A-Za-z0-9*?]+$" => valid_permission(text),
        "^arn:(aws|aws-us-gov|aws-cn):[a-z0-9-]+:[a-z0-9-]*:([0-9]{12})?:[-A-Za-z0-9._:/*?]+$" => {
            valid_aws_arn(text)
        }
        "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z$" => {
            timestamp(text).is_ok()
        }
        "^[a-z0-9][a-z0-9.-]*(:[0-9]{1,5})?/[a-z0-9][a-z0-9._/-]*$" => valid_kubernetes_repository(text),
        "^[a-z0-9][a-z0-9.-]*(:[0-9]{1,5})?/[a-z0-9][a-z0-9._/-]*@sha256:[0-9a-f]{64}$" => {
            text.rsplit_once("@sha256:").is_some_and(|(repository,digest)| valid_kubernetes_repository(repository)
                && digest.len()==64 && digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        }
        _ => return Err(Error::Unsupported),
    })
}

fn valid_kubernetes_repository(value:&str)->bool{
    let Some((registry,path))=value.split_once('/')else{return false};
    let(host,port)=registry.split_once(':').map_or((registry,None),|(host,port)|(host,Some(port)));
    let starts=|value:&str|value.as_bytes().first().is_some_and(|b|b.is_ascii_lowercase()||b.is_ascii_digit());
    starts(host)&&starts(path)&&host.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b".-".contains(&b))
        &&path.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b"._/-".contains(&b))
        &&port.is_none_or(|port| !port.is_empty()&&port.len()<=5&&port.bytes().all(|b|b.is_ascii_digit()))
}

fn valid_image_reference(value: &str) -> bool {
    let Some((repository, digest)) = value.rsplit_once("@sha256:") else {
        return false;
    };
    let Some((registry, image_path)) = repository.split_once('/') else {
        return false;
    };
    !registry.is_empty()
        && !image_path.is_empty()
        && registry
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-".contains(&byte))
        && image_path.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._/-".contains(&byte)
        })
        && digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn valid_permission(text: &str) -> bool {
    let Some((service, action)) = text.split_once(':') else {
        return false;
    };
    !service.is_empty()
        && !action.is_empty()
        && service
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && action
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"*?".contains(&b))
}
fn valid_aws_arn(text: &str) -> bool {
    let mut parts = text.splitn(6, ':');
    let (Some(prefix), Some(partition), Some(service), Some(region), Some(account), Some(resource)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    prefix == "arn"
        && matches!(partition, "aws" | "aws-us-gov" | "aws-cn")
        && !service.is_empty()
        && service
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && (account.is_empty()
            || (account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit())))
        && !resource.is_empty()
        && resource
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:/*?".contains(&b))
}
fn canonical_base64(text: &str, length: usize) -> bool {
    URL_SAFE_NO_PAD
        .decode(text)
        .is_ok_and(|b| b.len() == length && URL_SAFE_NO_PAD.encode(b) == text)
}
fn timestamp(text: &str) -> Result<DateTime<Utc>> {
    let b = text.as_bytes();
    if b.len() != 24
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'.'
        || b[23] != b'Z'
        || b.iter()
            .enumerate()
            .any(|(i, b)| ![4, 7, 10, 13, 16, 19, 23].contains(&i) && !b.is_ascii_digit())
        || &b[17..19] == b"60"
    {
        return Err(Error::Schema);
    }
    DateTime::parse_from_rfc3339(text)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| Error::Schema)
}
fn ordered(v: &Value, earlier: &str, later: &str, strict: bool) -> Result<()> {
    if let (Some(a), Some(b)) = (
        v.get(earlier).and_then(Value::as_str),
        v.get(later).and_then(Value::as_str),
    ) {
        let a = timestamp(a)?;
        let b = timestamp(b)?;
        if a > b || (strict && a == b) {
            return Err(Error::Semantic);
        }
    }
    Ok(())
}
fn semantics(name: &str, v: &Value) -> Result<()> {
    for &(a, b, strict) in semantics::TIMESTAMP_ORDERS {
        ordered(v, a, b, strict)?;
    }
    semantics::validate_predicates(name, v)?;
    if name=="github-release-normalization-request" {
        let native=&v["native_request"];
        let tag=native["tag"].as_str().ok_or(Error::Semantic)?;
        if ["expected_merge_commit","expected_pr_head_commit"].iter().any(|key|native[key]=="0000000000000000000000000000000000000000")||tag.contains("..")||tag.ends_with('.')||tag.ends_with(".lock")||native["artifact_digest"]!=v["artifact_refs"][0]["digest"] {return Err(Error::Semantic)}
    }
    if matches!(name,"action-intent"|"action-proposal") && v["action_type"]=="code.release" {
        let tag=v["resource"]["tag"].as_str().ok_or(Error::Semantic)?;
        if ["expected_merge_commit","expected_pr_head_commit"].iter().any(|key|v["parameters"][key]=="0000000000000000000000000000000000000000")||tag.contains("..")||tag.ends_with('.')||tag.ends_with(".lock")||v["parameters"]["artifact_digest"]!=v["artifact_refs"][0]["digest"] {return Err(Error::Semantic)}
    }
    if v.get("type").and_then(Value::as_str) == Some("integer_range")
        && v["minimum"].as_f64() > v["maximum"].as_f64()
    {
        return Err(Error::Semantic);
    }
    if matches!(name, "action-intent" | "action-proposal") && matches!(v["action_type"].as_str(), Some("deploy.promote" | "deploy.rollback")) {
        let mut seen = HashSet::new();
        let mut sum = 0.0;
        for entry in v["parameters"]["traffic"]
            .as_array()
            .ok_or(Error::Semantic)?
        {
            if !seen.insert(entry["revision"].as_str().ok_or(Error::Semantic)?) {
                return Err(Error::Semantic);
            }
            sum += entry["percent"].as_f64().ok_or(Error::Semantic)?;
        }
        if sum != 100.0
            || !seen.contains(
                v["parameters"]["revision"]
                    .as_str()
                    .ok_or(Error::Semantic)?,
            )
        {
            return Err(Error::Semantic);
        }
    }
    if name == "key-history" {
        let mut seen = HashSet::new();
        for k in v["keys"].as_array().ok_or(Error::Semantic)? {
            if !seen.insert(k["key_id"].as_str().ok_or(Error::Semantic)?) {
                return Err(Error::Semantic);
            }
            ordered(k, "not_before", "not_after", true)?;
            let key = URL_SAFE_NO_PAD
                .decode(k["public_key"].as_str().ok_or(Error::Semantic)?)
                .map_err(|_| Error::Semantic)?;
            if URL_SAFE_NO_PAD.encode(&key) != k["public_key"]
                || (k["algorithm"] == "Ed25519" && key.len() != 32)
                || (k["algorithm"] == "P256" && (key.len() != 65 || key[0] != 4))
            {
                return Err(Error::Semantic);
            }
        }
    }
    // Apply local semantics to nested constraints/attempts as well as records.
    match v {
        Value::Object(m) => {
            for value in m.values() {
                semantics("", value)?;
            }
        }
        Value::Array(a) => {
            let mut references = std::collections::HashMap::new();
            for value in a {
                if let (Some(id), Some(digest)) = (
                    value.get("id").and_then(Value::as_str),
                    value.get("digest").and_then(Value::as_str),
                ) && references
                    .insert(id, digest)
                    .is_some_and(|previous| previous != digest)
                {
                    return Err(Error::Semantic);
                }
            }
            for value in a {
                semantics("", value)?;
            }
        }
        _ => {}
    }
    Ok(())
}
