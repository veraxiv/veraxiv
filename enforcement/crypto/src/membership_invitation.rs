//! Closed invitation intent. Valid requests identify desired changes, not a
//! recipient, owner, membership, console role, or execution permission.
use crate::{Error, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const MAX_LIFETIME_SECONDS: i64 = 7 * 24 * 60 * 60;
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRequest {
    pub schema_version: String,
    pub tenant_id: String,
    pub organization_id: String,
    pub principal_id: String,
    pub invitation_id: String,
    pub recipient_issuer: String,
    pub recipient_subject: String,
    pub expected_generation: u64,
    pub expires_at: String,
    pub idempotency_key: String,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionRequest {
    pub schema_version: String,
    pub tenant_id: String,
    pub invitation_id: String,
    pub expected_version: u64,
    pub idempotency_key: String,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Create,
    Accept,
    Revoke,
}
impl Operation {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "create-membership-invitation" => Ok(Self::Create),
            "accept-membership-invitation" => Ok(Self::Accept),
            "revoke-membership-invitation" => Ok(Self::Revoke),
            _ => Err(Error::Domain),
        }
    }
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}
pub(crate) fn valid_issuer(value: &str) -> bool {
    if !(value.starts_with("https://")
        && value.len() > 8
        && value.len() <= 2048
        && !value
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
        && !value.contains('#')
        && !value.contains('?')
        && !value[8..].contains('@'))
    {
        return false;
    }
    let authority = value[8..].split('/').next().unwrap_or("");
    let (host, port) = authority
        .split_once(':')
        .map_or((authority, None), |(host, port)| (host, Some(port)));
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        && port.is_none_or(|value| {
            !value.is_empty()
                && value.bytes().all(|byte| byte.is_ascii_digit())
                && value.parse::<u16>().is_ok_and(|port| port > 0)
        })
}
impl CreateRequest {
    /// Historical validation is distinct from current creation-time expiry.
    pub fn validate_shape(&self) -> Result<DateTime<Utc>> {
        if self.schema_version != "1.0"
            || ![
                &self.tenant_id,
                &self.organization_id,
                &self.principal_id,
                &self.invitation_id,
                &self.idempotency_key,
            ]
            .iter()
            .all(|value| identifier(value))
            || !valid_issuer(&self.recipient_issuer)
            || self.recipient_subject.is_empty()
            || self.recipient_subject.len() > 512
            || self.recipient_subject.chars().any(char::is_control)
            || self.expected_generation == 0
            || self.expected_generation >= 9_007_199_254_740_991
            || self.expires_at.len() != 24
            || !self.expires_at.ends_with(".000Z")
        {
            return Err(Error::Schema);
        }
        DateTime::parse_from_rfc3339(&self.expires_at)
            .map(|value| value.with_timezone(&Utc))
            .map_err(|_| Error::Metadata)
    }
    pub fn validate_creation(&self, now: DateTime<Utc>) -> Result<()> {
        let lifetime = self
            .validate_shape()?
            .timestamp()
            .checked_sub(now.timestamp())
            .ok_or(Error::Metadata)?;
        if !(30..=MAX_LIFETIME_SECONDS).contains(&lifetime) {
            return Err(Error::Issuance);
        }
        Ok(())
    }
}
impl TransitionRequest {
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != "1.0"
            || ![&self.tenant_id, &self.invitation_id, &self.idempotency_key]
                .iter()
                .all(|value| identifier(value))
            || self.expected_version != 1
        {
            return Err(Error::Schema);
        }
        Ok(())
    }
}
pub fn parse_create(raw: &[u8], now: DateTime<Utc>) -> Result<CreateRequest> {
    if raw.len() > 8192 {
        return Err(Error::Limit);
    }
    let value = crate::parse(raw)?;
    if value.as_object().is_none_or(|fields| fields.len() != 10) {
        return Err(Error::Schema);
    }
    let request: CreateRequest = serde_json::from_value(value).map_err(|_| Error::Schema)?;
    request.validate_creation(now)?;
    Ok(request)
}
pub fn parse_transition(raw: &[u8]) -> Result<TransitionRequest> {
    if raw.len() > 4096 {
        return Err(Error::Limit);
    }
    let value = crate::parse(raw)?;
    if value.as_object().is_none_or(|fields| fields.len() != 5) {
        return Err(Error::Schema);
    }
    let request: TransitionRequest = serde_json::from_value(value).map_err(|_| Error::Schema)?;
    request.validate()?;
    Ok(request)
}
