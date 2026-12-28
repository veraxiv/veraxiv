//! Exact private application-secret identity; no source paths or value bytes.
use crate::{Error, Result};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
pub fn resource_id(resource: &Value) -> Result<String> {
    let object = resource.as_object().ok_or(Error::InvalidScope)?;
    let fields = ["provider", "type", "namespace", "secret_id", "environment"];
    if object.len() != fields.len()
        || resource["provider"] != "veraxiv_private"
        || resource["type"] != "application_secret"
    {
        return Err(Error::InvalidScope);
    }
    let mut identity = BTreeMap::new();
    for field in fields {
        let value = resource[field].as_str().ok_or(Error::InvalidScope)?;
        if value.is_empty()
            || value.len() > 128
            || !value.as_bytes()[0].is_ascii_alphanumeric()
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
        {
            return Err(Error::InvalidScope);
        }
        identity.insert(field, json!(value));
    }
    let mut bytes = b"veraxiv:delegation-resource:application-secret:v1\0".to_vec();
    bytes.extend_from_slice(&serde_json::to_vec(&identity).map_err(|_| Error::InvalidScope)?);
    Ok(format!(
        "application-secret:sha256:{:x}",
        Sha256::digest(&bytes)
    ))
}
