//! Closed two-party ownership intent. Shapes are not current owner authority,
//! original identity, consent, console roles, or execution permission.
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub schema_version: String,
    pub tenant_id: String,
    pub transfer_id: String,
    pub target_principal_id: String,
    pub target_identity_issuer: String,
    pub target_identity_subject: String,
    pub expected_root_ordinal: u64,
    pub expected_root_digest: String,
    pub expected_generation: u64,
    pub idempotency_key: String,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Acceptance {
    pub schema_version: String,
    pub tenant_id: String,
    pub transfer_id: String,
    pub expected_version: u64,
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
pub(crate) fn digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|raw| {
        raw.len() == 64
            && raw
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}
impl Proposal {
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != "1.0"
            || ![
                &self.tenant_id,
                &self.transfer_id,
                &self.target_principal_id,
                &self.idempotency_key,
            ]
            .iter()
            .all(|value| identifier(value))
            || !digest(&self.expected_root_digest)
            || self.expected_root_ordinal >= 9_007_199_254_740_991
            || self.expected_generation == 0
            || self.expected_generation >= 9_007_199_254_740_991
            || !crate::membership_invitation::valid_issuer(&self.target_identity_issuer)
            || self.target_identity_subject.is_empty()
            || self.target_identity_subject.len() > 512
            || self.target_identity_subject.chars().any(char::is_control)
        {
            return Err(Error::Schema);
        }
        Ok(())
    }
}
impl Acceptance {
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != "1.0"
            || self.expected_version != 1
            || ![&self.tenant_id, &self.transfer_id, &self.idempotency_key]
                .iter()
                .all(|value| identifier(value))
        {
            return Err(Error::Schema);
        }
        Ok(())
    }
}
pub fn parse_proposal(raw: &[u8]) -> Result<Proposal> {
    if raw.len() > 8192 {
        return Err(Error::Limit);
    }
    let value = crate::parse(raw)?;
    if value.as_object().is_none_or(|fields| fields.len() != 10) {
        return Err(Error::Schema);
    }
    let request: Proposal = serde_json::from_value(value).map_err(|_| Error::Schema)?;
    request.validate()?;
    Ok(request)
}
pub fn parse_acceptance(raw: &[u8]) -> Result<Acceptance> {
    if raw.len() > 4096 {
        return Err(Error::Limit);
    }
    let value = crate::parse(raw)?;
    if value.as_object().is_none_or(|fields| fields.len() != 5) {
        return Err(Error::Schema);
    }
    let request: Acceptance = serde_json::from_value(value).map_err(|_| Error::Schema)?;
    request.validate()?;
    Ok(request)
}
