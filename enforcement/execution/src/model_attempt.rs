//! Digest-only native transport journal. PREPARED is not proof of egress;
//! BINDING_VERIFIED is not model correctness, qualification or permission.
use crate::{Error, model_configuration::Limits};
use postgres::Client;
pub struct Attempt<'a> {
    pub id: String,
    pub tenant: &'a str,
    pub action: &'a str,
    pub action_digest: &'a str,
    pub principal: &'a str,
    pub limits: &'a Limits,
    pub provider: &'a veraxiv_policy::ActiveDecisionProvider,
    pub original_digest: String,
    pub egress_digest: String,
    pub request_digest: String,
}
impl Attempt<'_> {
    pub fn record(&self, database: &mut Client, stage: &str) -> Result<(), Error> {
        if !self.limits.hosted || !matches!(stage, "PREPARED" | "BINDING_VERIFIED" | "UNCONFIRMED")
        {
            return Err(Error::Configuration);
        }
        let revision = i64::try_from(self.limits.revision).map_err(|_| Error::Configuration)?;
        let contract_version =
            i64::try_from(self.provider.contract_version).map_err(|_| Error::Configuration)?;
        let privacy = if self.limits.redact {
            "REDACTED_CLOUD"
        } else {
            "FULL_CLOUD"
        };
        let redaction = self
            .limits
            .redact
            .then_some(veraxiv_crypto::model_redaction::PROFILE);
        let mut transaction = database.transaction().map_err(|_| Error::Storage)?;
        transaction
            .query_one(
                "SELECT set_config('veraxiv.tenant_id',$1,true)",
                &[&self.tenant],
            )
            .map_err(|_| Error::Storage)?;
        transaction.execute("INSERT INTO vrx_control.model_attempt_journal(tenant_id,attempt_id,stage,action_id,action_digest,principal_id,profile_id,revision,witness_digest,contract_id,contract_version,provider_id,provider_model,provider_version,privacy_mode,original_input_digest,egress_input_digest,request_digest,redaction_profile) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)",
   &[&self.tenant,&self.id,&stage,&self.action,&self.action_digest,&self.principal,&self.limits.profile_id,&revision,&self.limits.witness_digest,&self.provider.contract_id,&contract_version,&self.provider.provider_id,&self.provider.model,&self.provider.version,&privacy,&self.original_digest,&self.egress_digest,&self.request_digest,&redaction]).map_err(|_|Error::Storage)?;
        transaction.commit().map_err(|_| Error::Storage)
    }
}
