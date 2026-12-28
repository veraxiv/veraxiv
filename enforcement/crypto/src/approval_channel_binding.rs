//! Provider-user routing changes. Shape validity is never administrative authority.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

pub const MAX_REVISION: u64 = 9_007_199_254_740_991;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Github,
    Slack,
    Teams,
}
impl Provider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Slack => "slack",
            Self::Teams => "teams",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Operation {
    Bind,
    Revoke,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeRequest {
    pub schema_version: String,
    pub tenant_id: String,
    pub provider: Provider,
    pub installation_id: String,
    pub external_user_id: String,
    pub principal_id: String,
    /// Current tenant/provider/installation generation, shared by its mappings.
    pub expected_revision: u64,
    pub operation: Operation,
    pub idempotency_key: String,
}

pub(crate) fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

fn provider_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-@".contains(&byte))
}

impl ChangeRequest {
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != "1.0"
            || !identifier(&self.tenant_id)
            || !identifier(&self.principal_id)
            || !identifier(&self.idempotency_key)
            || !provider_identifier(&self.installation_id)
            || !provider_identifier(&self.external_user_id)
            || self.expected_revision >= MAX_REVISION
            || (self.operation == Operation::Revoke && self.expected_revision == 0)
        {
            return Err(Error::Schema);
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<String> {
        self.validate()?;
        Ok(crate::raw_digest(&crate::canonicalize_value(
            &serde_json::to_value(self).map_err(|_| Error::Schema)?,
        )?))
    }
}

pub fn parse_request(raw: &[u8]) -> Result<ChangeRequest> {
    if raw.len() > 8192 {
        return Err(Error::Limit);
    }
    // The shared parser rejects duplicate keys before typed deserialization.
    let value = crate::parse(raw)?;
    if value.as_object().is_none_or(|fields| fields.len() != 9) {
        return Err(Error::Schema);
    }
    let request: ChangeRequest = serde_json::from_value(value).map_err(|_| Error::Schema)?;
    request.validate()?;
    Ok(request)
}
