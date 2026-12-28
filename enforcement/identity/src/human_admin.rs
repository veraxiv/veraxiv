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
/// Validates a complete staged issuer history. Removal retires a key ID for
/// this history; a later version cannot revive it or replace its key bytes.
/// The caller must establish trusted storage, ordering and current freshness.
#[allow(dead_code)]
pub fn validate_gc11_issuer_history(histories:&[Vec<u8>],issuer:&str,audience:&str)->Result<()> {
    use std::collections::{BTreeMap,BTreeSet};
    if histories.is_empty() || histories.len()>1024 || histories.iter().try_fold(0usize,|n,b|n.checked_add(b.len())).filter(|n|*n<=16_777_216).is_none(){return Err(Error::Trust);}
    let mut known=BTreeMap::<String,String>::new();let mut key_owners=BTreeMap::<String,String>::new();let mut active=BTreeSet::<String>::new();let mut retired=BTreeSet::<String>::new();
    for (i,raw) in histories.iter().enumerate() {
        let value=veraxiv_crypto::parse(raw).map_err(|_|Error::Trust)?;let fields=value.as_object().ok_or(Error::Trust)?;
        if fields.len()!=4 || value["issuer"]!=issuer || value["audience"]!=audience || value["fresh_until"].as_u64().is_none(){return Err(Error::Trust);}
        let jwks_obj=value["jwks"].as_object().ok_or(Error::Trust)?;
        let entries=value["jwks"]["keys"].as_array().ok_or(Error::Trust)?;
        if jwks_obj.len()!=1 {return Err(Error::Trust);}
        let mut next=BTreeSet::new();
        // An explicitly empty set is a valid fail-closed revocation state;
        // the live signature verifier still refuses it as unusable trust.
        if !entries.is_empty() {
            let jwks=veraxiv_crypto::canonicalize_value(&value["jwks"]).map_err(|_|Error::Trust)?;
            let keys=KeySet::from_jwks(&jwks).map_err(|_|Error::Trust)?;
            for entry in entries {
                let kid=entry["kid"].as_str().ok_or(Error::Trust)?;let digest=keys.key_digest(kid).ok_or(Error::Trust)?;
                if retired.contains(kid) || known.get(kid).is_some_and(|prior|prior!=digest) || key_owners.get(digest).is_some_and(|owner|owner!=kid){return Err(Error::Trust);}
                known.insert(kid.to_owned(),digest.to_owned());key_owners.insert(digest.to_owned(),kid.to_owned());next.insert(kid.to_owned());
            }
        }
        if i>0 {retired.extend(active.difference(&next).cloned());}active=next;
    }
    Ok(())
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
    /// Only the separate native grant service consumes this closed proof. It
    /// cannot authorize registry enrollment, root installation or an OS peer.
    pub fn verify_community_grant(&self,token:&str,operation:veraxiv_crypto::community_grant::Operation,body:&Value,trust_bytes:&[u8],now:u64)->Result<VerifiedHuman>{
        veraxiv_crypto::community_grant::request(body,operation).map_err(|_|Error::Claims)?;
        self.verify_operation(token,operation.name(),body,trust_bytes,now)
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
    /// A separate closed proof for connection configuration. It cannot become
    /// a registry Operator, policy publisher or execution authorization.
    pub fn verify_mcp_discovery(&self,token:&str,body:&Value,trust_bytes:&[u8],now:u64)->Result<VerifiedHuman>{
        veraxiv_contracts::validate("generic-mcp-discovery-request",body).map_err(|_|Error::Claims)?;
        self.verify_operation(token,"discover-mcp",body,trust_bytes,now)
    }
    /// A purpose-specific request-bound proof; it grants no operation execution authority.
    pub fn verify_mcp_manifest_enrollment(&self,token:&str,body:&Value,trust_bytes:&[u8],now:u64)->Result<VerifiedHuman>{
        veraxiv_contracts::validate("mcp-remote-manifest-enroll-request",body).map_err(|_|Error::Claims)?;
        self.verify_operation(token,"enroll-mcp-manifest",body,trust_bytes,now)
    }
    /// A distinct request-bound proof for staged operator identity enrollment.
    pub fn verify_mcp_operator_identity_enrollment(&self,token:&str,body:&Value,trust_bytes:&[u8],now:u64)->Result<VerifiedHuman>{
        veraxiv_contracts::validate("mcp-operator-identity-enroll-request",body).map_err(|_|Error::Claims)?;
        self.verify_operation(token,"enroll-mcp-operator-identity",body,trust_bytes,now)
    }
    pub fn verify_budget_configuration(&self,token:&str,body:&Value,trust_bytes:&[u8],now:u64)->Result<VerifiedHuman>{
        veraxiv_contracts::validate("generic-budget-configuration-request",body).map_err(|_|Error::Claims)?;
        self.verify_operation(token,"configure-budget",body,trust_bytes,now)
    }
    pub fn verify_operation_configuration(&self,token:&str,body:&Value,trust_bytes:&[u8],now:u64)->Result<VerifiedHuman>{
        veraxiv_crypto::operation_configuration::request(body).map_err(|_|Error::Claims)?;
        self.verify_operation(token,"configure-operation",body,trust_bytes,now)
    }
    pub fn verify_credential_configuration(&self,token:&str,body:&Value,trust_bytes:&[u8],now:u64)->Result<VerifiedHuman>{
        veraxiv_crypto::credential_configuration::request(body).map_err(|_|Error::Claims)?;
        self.verify_operation(token,"configure-credential",body,trust_bytes,now)
    }
    pub fn verify_connection_configuration(&self,token:&str,body:&Value,trust_bytes:&[u8],now:u64)->Result<VerifiedHuman>{
        veraxiv_crypto::connection_configuration::request(body).map_err(|_|Error::Claims)?;
        self.verify_operation(token,"configure-connection",body,trust_bytes,now)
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
    pub fn verify_billing_account(&self,token:&str,body:&Value,trust_bytes:&[u8],now:u64)->Result<VerifiedHuman>{
        veraxiv_crypto::billing_account::request(body).map_err(|_|Error::Claims)?;
        self.verify_operation(token,"configure-billing-account",body,trust_bytes,now)
    }
    pub fn verify_billing_portal(&self,token:&str,body:&Value,trust_bytes:&[u8],now:u64)->Result<VerifiedHuman>{
        veraxiv_crypto::billing_portal::request(body).map_err(|_|Error::Claims)?;
        self.verify_operation(token,"authorize-billing-portal",body,trust_bytes,now)
    }
    pub fn verify_billing_checkout(&self,token:&str,body:&Value,trust_bytes:&[u8],now:u64)->Result<VerifiedHuman>{
        veraxiv_crypto::billing_checkout::request(body).map_err(|_|Error::Claims)?;
        self.verify_operation(token,"authorize-billing-checkout",body,trust_bytes,now)
    }
    pub fn verify_billing_checkout_resolution(&self,token:&str,body:&Value,trust_bytes:&[u8],now:u64)->Result<VerifiedHuman>{
        veraxiv_crypto::billing_checkout_resolution::request(body).map_err(|_|Error::Claims)?;
        self.verify_operation(token,"resolve-billing-checkout",body,trust_bytes,now)
    }
    pub fn verify_billing_checkout_binding(&self,token:&str,body:&Value,trust_bytes:&[u8],now:u64)->Result<VerifiedHuman>{
        veraxiv_crypto::billing_checkout_binding::request(body).map_err(|_|Error::Claims)?;
        self.verify_operation(token,"bind-billing-checkout",body,trust_bytes,now)
    }
    pub fn verify_billing_checkout_read(&self,token:&str,body:&Value,trust_bytes:&[u8],now:u64)->Result<VerifiedHuman>{
        veraxiv_crypto::billing_checkout_read::request(body).map_err(|_|Error::Claims)?;
        self.verify_operation(token,"inspect-billing-checkout",body,trust_bytes,now)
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
        let verified = keys.verify_human_session(token, &profile, now, self.profile.clock_tolerance)?;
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
