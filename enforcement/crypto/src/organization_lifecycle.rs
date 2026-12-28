//! Internal private operator contract, deliberately absent from human APIs.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Retirement {
    pub schema_version: String,
    pub tenant_id: String,
    pub organization_id: String,
    pub expected_version: u64,
    pub idempotency_key: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bootstrap {
    pub schema_version: String,
    pub tenant_id: String,
    pub organization_id: String,
    pub principal_id: String,
    pub expected_generation: u64,
    pub idempotency_key: String,
}
fn id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}
pub fn bootstrap_request(value: &Value) -> Result<Bootstrap> {
    let request: Bootstrap = serde_json::from_value(value.clone()).map_err(|_| Error::Schema)?;
    if request.schema_version != "1.0"
        || ![
            &request.tenant_id,
            &request.organization_id,
            &request.principal_id,
            &request.idempotency_key,
        ]
        .iter()
        .all(|value| id(value))
        || request.expected_generation >= 9007199254740991
    {
        return Err(Error::Schema);
    }
    Ok(request)
}
pub fn bootstrap_result(value: &Value, request: &Bootstrap) -> Result<()> {
    if value.as_object().ok_or(Error::Schema)?.len() != 10
        || value["schema_version"] != "1.0"
        || value["tenant_id"] != request.tenant_id
        || value["organization_id"] != request.organization_id
        || value["principal_id"] != request.principal_id
        || value["console_access"] != "NOT_GRANTED"
        || value["workload_authority"] != "NOT_GRANTED"
        || value["organization_version"] != 1
        || value["principal_version"] != 1
        || !value["event_id"].as_str().is_some_and(id)
        || value["identity_generation"]
            .as_u64()
            .is_none_or(|generation| generation < 2 || generation > 9007199254740991)
    {
        return Err(Error::Schema);
    }
    Ok(())
}
pub fn request(value: &Value) -> Result<Retirement> {
    if value.as_object().ok_or(Error::Schema)?.len() != 5 {
        return Err(Error::Schema);
    }
    let request: Retirement = serde_json::from_value(value.clone()).map_err(|_| Error::Schema)?;
    if request.schema_version != "1.0"
        || ![
            &request.tenant_id,
            &request.organization_id,
            &request.idempotency_key,
        ]
        .iter()
        .all(|value| id(value))
        || request.expected_version == 0
        || request.expected_version >= 9007199254740991
    {
        return Err(Error::Schema);
    }
    Ok(request)
}
pub fn result(value: &Value, tenant: &str, organization: &str) -> Result<()> {
    if value.as_object().ok_or(Error::Schema)?.len() != 8
        || value["schema_version"] != "1.0"
        || value["status"] != "REVOKED"
        || value["tenant_id"] != tenant
        || value["organization_id"] != organization
        || !value["event_id"].as_str().is_some_and(id)
        || ["version", "identity_generation"].iter().any(|field| {
            value[*field]
                .as_u64()
                .is_none_or(|n| n == 0 || n > 9007199254740991)
        })
        || value["revoked_principals"]
            .as_u64()
            .is_none_or(|n| n > 9007199254740991)
    {
        return Err(Error::Schema);
    }
    Ok(())
}
