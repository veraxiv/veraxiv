//! Strict console access change requests. Valid shape is never authority.
use crate::{Error, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const MAX_ROLE_LIFETIME_SECONDS: i64 = 90 * 24 * 60 * 60;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Grant,
    Revoke,
}
impl Operation {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "grant-role" => Ok(Self::Grant),
            "revoke-role" => Ok(Self::Revoke),
            _ => Err(Error::Domain),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestedRole {
    PolicyAuthor,
    PolicyReviewer,
    PolicyPublisher,
    PolicyOperator,
    ConsoleReader,
    IncidentResponder,
    OperationalIngestor,
    PrivacyAdmin,
    IdentityAdmin,
    BillingAdmin,
}
impl RequestedRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PolicyAuthor => "policy_author",
            Self::PolicyReviewer => "policy_reviewer",
            Self::PolicyPublisher => "policy_publisher",
            Self::PolicyOperator => "policy_operator",
            Self::ConsoleReader => "console_reader",
            Self::IncidentResponder => "incident_responder",
            Self::OperationalIngestor => "operational_ingestor",
            Self::PrivacyAdmin => "privacy_admin",
            Self::IdentityAdmin => "identity_admin",
            Self::BillingAdmin => "billing_admin",
        }
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeRequest {
    pub schema_version: String,
    pub tenant_id: String,
    pub principal_id: String,
    pub role: RequestedRole,
    pub expected_grant: String,
    pub expected_ordinal: u64,
    pub grant_id: String,
    pub expires_at: Option<String>,
    pub idempotency_key: String,
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}
pub fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
        && value.as_bytes()[14] == b'4'
        && b"89ab".contains(&value.as_bytes()[19])
}
impl ChangeRequest {
    pub fn validate(&self, operation: Operation, now: DateTime<Utc>) -> Result<()> {
        if self.schema_version != "1.0"
            || !identifier(&self.tenant_id)
            || !identifier(&self.principal_id)
            || !identifier(&self.idempotency_key)
            || !uuid(&self.grant_id)
            || self.expected_ordinal > 9_007_199_254_740_991
            || (self.expected_grant == "LEGACY" && self.expected_ordinal != 0)
            || !(self.expected_grant == "NONE"
                || self.expected_grant == "LEGACY"
                || uuid(&self.expected_grant))
        {
            return Err(Error::Schema);
        }
        match operation {
            Operation::Grant => {
                let value = self.expires_at.as_ref().ok_or(Error::Schema)?;
                if value.len() != 24 || !value.ends_with(".000Z") {
                    return Err(Error::Metadata);
                }
                let expiry = DateTime::parse_from_rfc3339(value)
                    .map_err(|_| Error::Metadata)?
                    .with_timezone(&Utc);
                let seconds = expiry
                    .timestamp()
                    .checked_sub(now.timestamp())
                    .ok_or(Error::Metadata)?;
                if !(30..=MAX_ROLE_LIFETIME_SECONDS).contains(&seconds) {
                    return Err(Error::Issuance);
                }
            }
            Operation::Revoke => {
                if self.expires_at.is_some() || self.expected_grant == "NONE" {
                    return Err(Error::Schema);
                }
            }
        }
        Ok(())
    }
}
/// Selectors and requested role remain untrusted until the native administrative
/// transaction checks current human authority, target and expected grant.
pub fn parse_request(
    raw: &[u8],
    operation: Operation,
    now: DateTime<Utc>,
) -> Result<ChangeRequest> {
    if raw.len() > 8192 {
        return Err(Error::Limit);
    }
    let value = crate::parse(raw)?;
    let fields = value.as_object().ok_or(Error::Schema)?;
    if fields.len() != 9 || !fields.contains_key("expires_at") {
        return Err(Error::Schema);
    }
    let request: ChangeRequest = serde_json::from_value(value).map_err(|_| Error::Schema)?;
    request.validate(operation, now)?;
    Ok(request)
}
