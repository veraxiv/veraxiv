//! Body-bound human administrative authentication, never JWT role authority.
use crate::{Error, Result, store::ProfileConfiguration, verification::KeySet};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    pub profile: ProfileConfiguration,
    pub required_acr: String,
    pub required_amr: String,
    pub maximum_step_up_age_seconds: u64,
    pub jwks_path: String,
    pub allowed_uids: Vec<u32>,
}
pub struct VerifiedHuman {
    pub(crate) issuer: String,
    pub(crate) subject: String,
    pub(crate) jti: String,
    pub(crate) operation: String,
    pub(crate) request_digest: String,
    pub(crate) valid_until: u64,
    pub(crate) authentication_time: u64,
}
impl VerifiedHuman {
    /// Original authenticated identity facts for private checked clients. This
    /// does not expose a constructor, role, permission or general Operator.
    pub fn original_identity(&self) -> (&str, &str) { (&self.issuer, &self.subject) }
}
impl Configuration {
    pub fn validate(&self) -> Result<()> {
        self.profile.policy()?;
        if !self.profile.issuer.starts_with("https://")
            || self.required_acr.is_empty()
            || self.required_acr.len() > 128
            || self.required_amr.is_empty()
            || self.required_amr.len() > 128
            || !(1..=900).contains(&self.maximum_step_up_age_seconds)
            || !std::path::Path::new(&self.jwks_path).is_absolute()
            || self.allowed_uids.is_empty()
            || self.allowed_uids.len() > 128
            || self.allowed_uids.contains(&0)
            || self
                .allowed_uids
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != self.allowed_uids.len()
        {
            return Err(Error::Configuration);
        }
        Ok(())
    }
    pub fn verify(
        &self,
        token: &str,
        operation: &str,
        body: &Value,
        trust_bytes: &[u8],
        now: u64,
    ) -> Result<VerifiedHuman> {
        if !["enroll", "revoke"].contains(&operation) {
            return Err(Error::Forbidden);
        }
        self.verify_operation(token, operation, body, trust_bytes, now)
    }
    /// Separate closed capability for console access administration. The proof
    /// still contains no caller-provided role or principal authority.
    pub fn verify_organization_retirement(&self,token:&str,body:&Value,trust_bytes:&[u8],now:u64)->Result<VerifiedHuman>{
        veraxiv_crypto::organization_lifecycle::request(body).map_err(|_|Error::Claims)?;
        self.verify_operation(token,"retire-organization",body,trust_bytes,now)
    }
    pub fn verify_access(
        &self,
        token: &str,
        operation: &str,
        body: &Value,
        trust_bytes: &[u8],
        now: u64,
    ) -> Result<VerifiedHuman> {
        let raw = veraxiv_crypto::canonicalize_value(body).map_err(|_| Error::Json)?;
        let op = veraxiv_crypto::console_access::Operation::parse(operation)
            .map_err(|_| Error::Forbidden)?;
        let time =
            chrono::DateTime::from_timestamp(i64::try_from(now).map_err(|_| Error::Time)?, 0)
                .ok_or(Error::Time)?;
        veraxiv_crypto::console_access::parse_request(&raw, op, time).map_err(|_| Error::Claims)?;
        self.verify_operation(token, operation, body, trust_bytes, now)
    }
    pub fn verify_runtime_configuration(
        &self,
        token: &str,
        body: &Value,
        profile: &veraxiv_crypto::runtime_configuration::RuntimeProfile,
        trust_bytes: &[u8],
        now: u64,
    ) -> Result<VerifiedHuman> {
        let raw = veraxiv_crypto::canonicalize_value(body).map_err(|_| Error::Json)?;
        veraxiv_crypto::runtime_configuration::parse_request(&raw, profile)
            .map_err(|_| Error::Claims)?;
        self.verify_operation(token, "configure-runtime", body, trust_bytes, now)
    }
    /// Body-bound identity facts only. Current identity_admin authority, human
    /// target, signed mapping head and replay/CAS must be checked by the native
    /// transaction before a mapping can change. This cannot produce Operator.
    pub fn verify_approval_channel_binding(
        &self,
        token: &str,
        body: &Value,
        trust_bytes: &[u8],
        now: u64,
    ) -> Result<VerifiedHuman> {
        let raw = veraxiv_crypto::canonicalize_value(body).map_err(|_| Error::Json)?;
        veraxiv_crypto::approval_channel_binding::parse_request(&raw).map_err(|_| Error::Claims)?;
        self.verify_operation(token, "change-channel-reviewer", body, trust_bytes, now)
    }
    /// Only the private provisioning peer may call this capability; directory
    /// membership is intentionally not inferred from body issuer/role claims.
    pub fn verify_console_root(
        &self,
        token: &str,
        body: &Value,
        trust_bytes: &[u8],
        now: u64,
    ) -> Result<VerifiedHuman> {
        let raw = veraxiv_crypto::canonicalize_value(body).map_err(|_| Error::Json)?;
        veraxiv_crypto::console_root_witness::parse_request(&raw).map_err(|_| Error::Claims)?;
        self.verify_operation(token, "bootstrap-console-root", body, trust_bytes, now)
    }
    pub fn verify_membership_invitation(&self,token:&str,operation:&str,body:&Value,trust_bytes:&[u8],now:u64)->Result<VerifiedHuman>{
        let kind=veraxiv_crypto::membership_invitation::Operation::parse(operation).map_err(|_|Error::Claims)?;
        let raw=veraxiv_crypto::canonicalize_value(body).map_err(|_|Error::Json)?;
        if kind==veraxiv_crypto::membership_invitation::Operation::Create{
            let instant=chrono::DateTime::from_timestamp(i64::try_from(now).map_err(|_|Error::Time)?,0).ok_or(Error::Time)?;
            veraxiv_crypto::membership_invitation::parse_create(&raw,instant).map_err(|_|Error::Claims)?;
        }else{veraxiv_crypto::membership_invitation::parse_transition(&raw).map_err(|_|Error::Claims)?;}
        self.verify_operation(token,operation,body,trust_bytes,now)
    }
    pub fn verify_console_ownership(&self, token: &str, operation: &str, body: &Value, trust_bytes: &[u8], now: u64) -> Result<VerifiedHuman> {
        let raw = veraxiv_crypto::canonicalize_value(body).map_err(|_| Error::Json)?;
        match operation {
            "propose-console-ownership" => { veraxiv_crypto::console_ownership::parse_proposal(&raw).map_err(|_| Error::Claims)?; }
            "accept-console-ownership" => { veraxiv_crypto::console_ownership::parse_acceptance(&raw).map_err(|_| Error::Claims)?; }
            _ => return Err(Error::Forbidden),
        }
        self.verify_operation(token, operation, body, trust_bytes, now)
    }
    fn verify_operation(
        &self,
        token: &str,
        operation: &str,
        body: &Value,
        trust_bytes: &[u8],
        now: u64,
    ) -> Result<VerifiedHuman> {
        self.validate()?;
        let trust = veraxiv_crypto::parse(trust_bytes).map_err(|_| Error::Trust)?;
        let fields = trust.as_object().ok_or(Error::Trust)?;
        let fresh = trust["fresh_until"].as_u64().ok_or(Error::Trust)?;
        if fields.len() != 4
            || trust["issuer"] != self.profile.issuer
            || trust["audience"] != self.profile.audience
            || fresh <= now
            || fresh > now + 900
        {
            return Err(Error::Trust);
        }
        let keys = KeySet::from_jwks(
            &veraxiv_crypto::canonicalize_value(&trust["jwks"]).map_err(|_| Error::Trust)?,
        )?;
        let profile = self.profile.policy()?;
        let verified = keys.verify(token, &profile, now, self.profile.clock_tolerance)?;
        let claims = verified.claims();
        let subject = claims["sub"]
            .as_str()
            .filter(|value| !value.is_empty() && value.len() <= 512)
            .ok_or(Error::Claims)?;
        let jti = claims["jti"]
            .as_str()
            .filter(|value| !value.is_empty() && value.len() <= 128)
            .ok_or(Error::Claims)?;
        let auth_time = claims["auth_time"].as_u64().ok_or(Error::Claims)?;
        let token_expiry = claims["exp"].as_u64().ok_or(Error::Claims)?;
        if claims["azp"] != self.profile.authorized_party
            || claims["acr"] != self.required_acr
            || !claims["amr"].as_array().is_some_and(|values| {
                values
                    .iter()
                    .any(|value| value.as_str() == Some(self.required_amr.as_str()))
            })
            || auth_time > now
            || now - auth_time >= self.maximum_step_up_age_seconds
        {
            return Err(Error::Claims);
        }
        let bytes = veraxiv_crypto::canonicalize_value(body).map_err(|_| Error::Json)?;
        let digest = veraxiv_crypto::raw_digest(&bytes);
        let nonce = claims["nonce"].as_str().ok_or(Error::Claims)?;
        let prefix = format!("vrx-admin:{operation}:{digest}:");
        let random = nonce.strip_prefix(&prefix).ok_or(Error::Claims)?;
        if !(32..=128).contains(&random.len())
            || !random
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(Error::Claims);
        }
        let valid_until = token_expiry
            .min(fresh)
            .min(auth_time + self.maximum_step_up_age_seconds);
        if valid_until <= now {
            return Err(Error::Time);
        }
        Ok(VerifiedHuman {
            issuer: self.profile.issuer.clone(),
            subject: subject.to_owned(),
            jti: jti.to_owned(),
            operation: operation.to_owned(),
            request_digest: digest,
            valid_until,
            authentication_time: auth_time,
        })
    }
}
