//! Original authenticated workload plus independent configured producer facts.
use crate::{
    Error, Result,
    store::{AuthenticatedContext, IdentityStore, trusted_now},
};
use serde::Deserialize;
use serde_json::Value;
use veraxiv_crypto::{TrustedKey, fleet_policy_installation};
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub tenant_id: String,
    pub principal_id: String,
    pub agent_id: String,
    pub issuer: String,
    pub trust_path: String,
}
impl Profile {
    pub fn validate(&self) -> Result<()> {
        if ![
            &self.tenant_id,
            &self.principal_id,
            &self.agent_id,
            &self.issuer,
        ]
        .iter()
        .all(|value| crate::identifier(value))
            || !std::path::Path::new(&self.trust_path).is_absolute()
        {
            return Err(Error::Configuration);
        }
        Ok(())
    }
}
pub fn consume(
    store: &mut IdentityStore,
    context: &AuthenticatedContext,
    body: &Value,
    profile: &Profile,
    keys: &[TrustedKey],
    p256: bool,
) -> Result<Value> {
    profile.validate()?;
    let raw = veraxiv_crypto::canonicalize_value(body).map_err(|_| Error::Json)?;
    let witness = fleet_policy_installation::verify(&raw, &profile.tenant_id, keys, p256)
        .map_err(|_| Error::Trust)?;
    if witness.principal_id != profile.principal_id
        || witness.agent_id != profile.agent_id
        || witness.issuer != profile.issuer
    {
        return Err(Error::Forbidden);
    }
    let raw_text = std::str::from_utf8(&raw).map_err(|_| Error::Json)?;
    let digest = veraxiv_crypto::raw_digest(&raw);
    store.with_current::<Value,Error>(context,|_|Ok(()),|tx,current|{
  let now=trusted_now()?;let at=chrono::DateTime::from_timestamp(i64::try_from(now).map_err(|_|Error::Time)?,0).ok_or(Error::Time)?;
  witness.current_at(at).map_err(|_|Error::Time)?;
  let expiry=chrono::DateTime::parse_from_rfc3339(&witness.valid_until).map_err(|_|Error::Time)?.timestamp();
  if witness.tenant_id!=current.tenant()||witness.organization_id!=current.organization()||witness.principal_id!=current.principal()||witness.agent_id!=current.agent()||witness.instance_id!=current.instance()||i64::try_from(witness.identity_generation).map_err(|_|Error::Claims)?!=current.generation()||expiry>i64::try_from(current.valid_until()).map_err(|_|Error::Time)?{return Err(Error::Forbidden);}
  current.require_valid_until_ms(expiry.checked_mul(1000).ok_or(Error::Time)?);
  let selected=tx.query_opt("SELECT bundle_digest,generation,status FROM vrx_execution_private.lock_activation($1)",&[&current.tenant()]).map_err(|_|Error::Storage)?.ok_or(Error::Conflict)?;
  if selected.get::<_,&str>("bundle_digest")!=witness.policy_digest||selected.get::<_,i64>("generation")!=i64::try_from(witness.policy_generation).map_err(|_|Error::Claims)?||selected.get::<_,&str>("status")!="active"{return Err(Error::Conflict);}
  let deadline=i64::try_from(current.valid_until()).map_err(|_|Error::Time)?;
  let result:String=tx.query_one("SELECT vrx_control.commit_fleet_installation($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)::text",&[&current.tenant(),&current.organization(),&current.principal(),&current.agent(),&current.instance(),&current.binding(),&current.credential(),&current.generation(),&deadline,&raw_text,&digest]).map_err(|_|Error::Storage)?.get(0);
  veraxiv_crypto::parse(result.as_bytes()).map_err(|_|Error::Storage)
 })
}
