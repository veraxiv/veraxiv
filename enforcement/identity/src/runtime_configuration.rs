//! Signed desired configuration under current opaque human authority.
//! This transaction does not apply worker configuration or invoke providers.
use crate::{Error, Result, continuity_transaction as journal, human_admin::VerifiedHuman,
    store::{trusted_now, operation_seconds, fence_operation}};
use std::sync::Arc;
use veraxiv_continuity_client::ManagedOperation;
use chrono::{DateTime, SecondsFormat, Utc};
use hmac::{Hmac, Mac};
use postgres::Client;
use serde_json::Value;
use sha2::Sha256;
use veraxiv_crypto::{
    TrustedKey,
    runtime_configuration::RuntimeProfile,
    runtime_configuration_witness::{KIND, Witness, WitnessSigner},
};
/// Read-only configuration snapshot under shared current-identity locks. The
/// distinct opaque context still requires an original consumed workload JWT.
pub fn read(store:&mut crate::store::IdentityStore,context:&crate::store::RuntimeConfigurationReadContext,
    body:&Value,profile:&RuntimeProfile,history:&[TrustedKey],p256:bool)->Result<Value>{
    if body.as_object().is_none_or(|o|o.len()!=1)||body["profile_id"].as_str()!=Some(profile.profile_id.as_str()){return Err(Error::Claims);}
    profile.validate().map_err(|_|Error::Configuration)?;
    store.with_current_runtime_read::<Value,Error>(context,|tx,current|{
        if current.tenant()!=profile.tenant_id||current.principal()!=profile.runtime_identity{return Err(Error::Forbidden);}
        let raw:Option<String>=tx.query_one("SELECT vrx_control.runtime_configuration_worker_snapshot($1,$2)::text",&[&current.tenant(),&profile.profile_id]).map_err(|_|Error::Storage)?.get(0);
        let envelope=veraxiv_crypto::parse(raw.ok_or(Error::NotFound)?.as_bytes()).map_err(|_|Error::Trust)?;
        let bytes=veraxiv_crypto::canonicalize_value(&envelope).map_err(|_|Error::Trust)?;
        let witness=veraxiv_crypto::runtime_configuration_witness::verify(&bytes,current.tenant(),history,p256).map_err(|_|Error::Trust)?;
        if witness.profile.profile_id!=profile.profile_id||witness.profile_digest!=profile.digest().map_err(|_|Error::Configuration)?{return Err(Error::Conflict);}
        let profile_json=veraxiv_crypto::canonicalize_value(&serde_json::to_value(profile).map_err(|_|Error::Configuration)?).map_err(|_|Error::Configuration)?;
        let configuration_json=veraxiv_crypto::canonicalize_value(&serde_json::to_value(&witness.configuration).map_err(|_|Error::Configuration)?).map_err(|_|Error::Configuration)?;
        let allowed:bool=tx.query_one("SELECT vrx_control.check_runtime_configuration_model($1,$2,$3)",&[&current.tenant(),&std::str::from_utf8(&profile_json).map_err(|_|Error::Configuration)?,&std::str::from_utf8(&configuration_json).map_err(|_|Error::Configuration)?]).map_err(|_|Error::Storage)?.get(0);
        if !allowed{return Err(Error::Forbidden);}
        Ok(serde_json::json!({"schema_version":"1.0","tenant_id":current.tenant(),"profile_id":profile.profile_id,"principal_id":current.principal(),"instance_id":current.instance(),"revision":witness.revision,"witness_digest":veraxiv_crypto::raw_digest(&bytes),"desired_witness":envelope}))
    })
}
/// Current workload identity is rechecked while holding the tenant revocation
/// mutex. Catalog ownership is fixed by the operator, not a body's tenant or
/// principal claim. An acknowledgement is a bounded producer observation.
pub fn consume(
    store: &mut crate::store::IdentityStore,
    context: &crate::store::AuthenticatedContext,
    operation: &str,
    body: &Value,
    profile: &RuntimeProfile,
    history: &[TrustedKey],
    p256: bool,
) -> Result<Value> {
    let object = body.as_object().ok_or(Error::Claims)?;
    if body["profile_id"].as_str() != Some(profile.profile_id.as_str())
        || (operation == "read-runtime-configuration" && object.len() != 1)
        || (operation == "record-runtime-health"
            && (object.len() != 6
                || !matches!(
                    body["status"].as_str(),
                    Some("AVAILABLE" | "UNAVAILABLE" | "DEGRADED")
                )
                || !matches!(
                    body["reason_code"].as_str(),
                    Some(
                        "NONE"
                            | "CREDENTIAL_UNAVAILABLE"
                            | "TARGET_UNAVAILABLE"
                            | "RATE_LIMITED"
                            | "TIMEOUT"
                            | "CONFIGURATION_REJECTED"
                            | "MODEL_VISIBILITY_UNKNOWN"
                    )
                )
                || body["duration_ms"]
                    .as_u64()
                    .is_none_or(|duration| duration > 30_000)
                || (body["status"] == "AVAILABLE") != (body["reason_code"] == "NONE")))
        || (operation == "acknowledge-runtime-configuration"
            && (object.len() != 5
                || !matches!(body["status"].as_str(), Some("APPLIED" | "REJECTED"))
                || !matches!(
                    body["reason_code"].as_str(),
                    Some(
                        "NONE"
                            | "PROFILE_MISMATCH"
                            | "CREDENTIAL_UNAVAILABLE"
                            | "IMPLEMENTATION_UNAVAILABLE"
                            | "CONFIGURATION_REJECTED"
                    )
                )))
        || !matches!(
            operation,
            "read-runtime-configuration"
                | "acknowledge-runtime-configuration"
                | "record-runtime-health"
        )
    {
        return Err(Error::Claims);
    }
    profile.validate().map_err(|_| Error::Configuration)?;
    store.with_current::<Value,Error>(context,|_|Ok(()),|tx,current|{
  if current.tenant()!=profile.tenant_id||current.principal()!=profile.runtime_identity{return Err(Error::Forbidden);}
  let raw:Option<String>=tx.query_one("SELECT vrx_control.runtime_configuration_worker_snapshot($1,$2)::text",
   &[&current.tenant(),&profile.profile_id]).map_err(|_|Error::Storage)?.get(0);
  let Some(raw)=raw else{return Err(Error::NotFound);};
  let envelope=veraxiv_crypto::parse(raw.as_bytes()).map_err(|_|Error::Trust)?;
  let bytes=veraxiv_crypto::canonicalize_value(&envelope).map_err(|_|Error::Trust)?;
  let witness=veraxiv_crypto::runtime_configuration_witness::verify(&bytes,current.tenant(),history,p256).map_err(|_|Error::Trust)?;
  if witness.profile.profile_id!=profile.profile_id||witness.profile_digest!=profile.digest().map_err(|_|Error::Configuration)?{return Err(Error::Conflict);}
  let profile_json=veraxiv_crypto::canonicalize_value(&serde_json::to_value(profile).map_err(|_|Error::Configuration)?).map_err(|_|Error::Configuration)?;
  let configuration_json=veraxiv_crypto::canonicalize_value(&serde_json::to_value(&witness.configuration).map_err(|_|Error::Configuration)?).map_err(|_|Error::Configuration)?;
  let allowed:bool=tx.query_one("SELECT vrx_control.check_runtime_configuration_model($1,$2,$3)",
   &[&current.tenant(),&std::str::from_utf8(&profile_json).map_err(|_|Error::Configuration)?,&std::str::from_utf8(&configuration_json).map_err(|_|Error::Configuration)?])
   .map_err(|_|Error::Storage)?.get(0);
  if !allowed{return Err(Error::Forbidden);}
  let digest=veraxiv_crypto::raw_digest(&bytes);
  if operation=="read-runtime-configuration"{
   return Ok(serde_json::json!({"schema_version":"1.0","tenant_id":current.tenant(),"profile_id":profile.profile_id,
    "principal_id":current.principal(),"instance_id":current.instance(),"revision":witness.revision,"witness_digest":digest,"desired_witness":envelope}));
  }
  if body["revision"].as_u64()!=Some(witness.revision)||body["witness_digest"].as_str()!=Some(digest.as_str())
   ||(body["status"]=="APPLIED"&&body["reason_code"]!="NONE")||(body["status"]=="REJECTED"&&body["reason_code"]=="NONE"){return Err(Error::Conflict);}
  let revision=i64::try_from(witness.revision).map_err(|_|Error::Limit)?;
  let now=trusted_now()?;let deadline=current.valid_until().min(now.checked_add(300).ok_or(Error::Time)?);
  let expiry=i64::try_from(deadline).map_err(|_|Error::Time)?;
  let status=body["status"].as_str().ok_or(Error::Claims)?;let code=body["reason_code"].as_str().ok_or(Error::Claims)?;
  if operation=="record-runtime-health"{
   let duration=i64::try_from(body["duration_ms"].as_u64().ok_or(Error::Claims)?).map_err(|_|Error::Limit)?;
   let result:String=tx.query_one("SELECT vrx_control.record_runtime_health($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)::text",
    &[&current.tenant(),&profile.profile_id,&current.principal(),&current.binding(),&current.instance(),&current.generation(),&revision,&digest,&status,&code,&expiry,&current.credential(),&duration])
    .map_err(|_|Error::Storage)?.get(0);
   return veraxiv_crypto::parse(result.as_bytes()).map_err(|_|Error::Storage);
  }
  let result:String=tx.query_one("SELECT vrx_control.record_runtime_configuration_ack($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)::text",
   &[&current.tenant(),&profile.profile_id,&current.principal(),&current.binding(),&current.instance(),&current.generation(),&revision,&digest,&status,&code,&expiry,&current.credential()])
   .map_err(|_|Error::Storage)?.get(0);
  veraxiv_crypto::parse(result.as_bytes()).map_err(|_|Error::Storage)
 })
}
fn instant(seconds: u64) -> Result<DateTime<Utc>> {
    DateTime::from_timestamp(i64::try_from(seconds).map_err(|_| Error::Time)?, 0).ok_or(Error::Time)
}
fn date(seconds: u64) -> Result<String> {
    Ok(instant(seconds)?.to_rfc3339_opts(SecondsFormat::Millis, true))
}
fn uuid() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| Error::Storage)?;
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    let raw: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &raw[..8],
        &raw[8..12],
        &raw[12..16],
        &raw[16..20],
        &raw[20..]
    ))
}
fn configuration_now(clock: &Option<Arc<ManagedOperation>>) -> Result<u64> {
    if clock.is_some() { operation_seconds(clock) } else { trusted_now() }
}

fn commit_configuration(
    mut tx: postgres::Transaction<'_>, capture: Option<journal::Capture>,
    clock: &Option<Arc<ManagedOperation>>, valid_until: u64, result: Value, fresh: bool,
) -> Result<Value> {
    if configuration_now(clock)? >= valid_until { return Err(Error::Time); }
    let prepared = capture.map(|capture| capture.prepare_with_required_changes(&mut tx, fresh)).transpose()?;
    if configuration_now(clock)? >= valid_until { return Err(Error::Time); }
    tx.commit().map_err(|_| Error::Storage)?;
    journal::acknowledge(prepared)?;
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn change(
    client: &mut Client,
    replay_key: &[u8; 32],
    mut proof: VerifiedHuman,
    body: &Value,
    profile: RuntimeProfile,
    tenants: &[String],
    signer: &WitnessSigner,
    history: &[TrustedKey],
    p256: bool,
    role_history: Option<(&[TrustedKey], bool)>,
    clock: Option<Arc<ManagedOperation>>,
    journal: Option<&journal::Journal>,
) -> Result<Value> {
    let raw = veraxiv_crypto::canonicalize_value(body).map_err(|_| Error::Json)?;
    let request = veraxiv_crypto::runtime_configuration::parse_request(&raw, &profile)
        .map_err(|_| Error::Claims)?;
    if proof.operation != "configure-runtime"
        || configuration_now(&clock)? >= proof.valid_until
        || proof.request_digest != veraxiv_crypto::raw_digest(&raw)
        || !tenants.contains(&request.tenant_id)
        || signer.trusted_key().tenant_id != request.tenant_id
    {
        return Err(Error::Unauthorized);
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(replay_key).map_err(|_| Error::Configuration)?;
    mac.update(b"veraxiv-runtime-configuration-token-v1\0");
    mac.update(
        &veraxiv_crypto::canonicalize_value(&serde_json::json!([proof.issuer, proof.jti]))
            .map_err(|_| Error::Json)?,
    );
    let tag: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    fence_operation(&clock, proof.valid_until)?;
    let owner = match (journal, &clock) {
        (Some(journal), Some(clock)) => {
            journal.require_runtime_configuration(&request.tenant_id)?;
            Some(journal.acquire(client, Arc::clone(clock))?)
        }
        (None, None) => None,
        _ => return Err(Error::Configuration),
    };
    let mut tx = client.transaction().map_err(|_| Error::Storage)?;
    tx.query_one(
        "SELECT set_config('veraxiv.tenant_id',$1,true)",
        &[&request.tenant_id],
    )
    .map_err(|_| Error::Storage)?;
    let capture = journal::capture(owner, &mut tx)?;
    let tenant = tx
        .query_opt(
            "SELECT status FROM vrx_identity.lock_tenant($1)",
            &[&request.tenant_id],
        )
        .map_err(|_| Error::Storage)?
        .ok_or(Error::NotFound)?;
    if tenant.get::<_, &str>(0) != "active" {
        return Err(Error::Revoked);
    }
    let actor=tx.query_opt("SELECT principal_id,legacy,epoch::text FROM vrx_control.lock_runtime_configuration_operator($1,$2,$3)",
  &[&proof.issuer,&proof.subject,&request.tenant_id]).map_err(|_|Error::Storage)?.ok_or(Error::Unauthorized)?;
    let actor_id: String = actor.get(0);
    let legacy: bool = actor.get(1);
    let epoch: Option<String> = actor.get(2);
    if legacy {
        if epoch.is_some() {
            return Err(Error::Trust);
        }
    } else {
        let (keys, enabled) = role_history.ok_or(Error::Trust)?;
        let epoch = epoch.ok_or(Error::Unauthorized)?;
        let epoch: veraxiv_crypto::console_access_witness::Epoch = serde_json::from_value(
            veraxiv_crypto::parse(epoch.as_bytes()).map_err(|_| Error::Trust)?,
        )
        .map_err(|_| Error::Trust)?;
        if epoch
            .current_role(
                &request.tenant_id,
                &actor_id,
                keys,
                enabled,
                instant(configuration_now(&clock)?)?,
            )
            .map_err(|_| Error::Trust)?
            != Some(veraxiv_crypto::console_access::RequestedRole::PolicyOperator)
        {
            return Err(Error::Unauthorized);
        }
        let deadline = DateTime::parse_from_rfc3339(&epoch.expires_at)
            .map_err(|_| Error::Time)?
            .timestamp();
        proof.valid_until = proof
            .valid_until
            .min(u64::try_from(deadline).map_err(|_| Error::Time)?);
    }
    fence_operation(&clock, proof.valid_until)?;
    let prior: Option<String> = tx
        .query_one(
            "SELECT vrx_control.runtime_configuration_prior_result($1,$2,$3,$4,$5)::text",
            &[
                &request.tenant_id,
                &actor_id,
                &request.idempotency_key,
                &proof.request_digest,
                &tag,
            ],
        )
        .map_err(|_| Error::Conflict)?
        .get(0);
    if let Some(prior) = prior {
        let result = veraxiv_crypto::parse(prior.as_bytes()).map_err(|_| Error::Storage)?;
        let raw = veraxiv_crypto::canonicalize_value(&result["desired_witness"])
            .map_err(|_| Error::Trust)?;
        let witness = veraxiv_crypto::runtime_configuration_witness::verify(
            &raw,
            &request.tenant_id,
            history,
            p256,
        )
        .map_err(|_| Error::Trust)?;
        if witness.actor_principal_id != actor_id
            || witness.request_digest != proof.request_digest
            || witness.profile.profile_id != request.profile_id
            || result["tenant_id"] != request.tenant_id
            || result["profile_id"] != request.profile_id
            || result["revision"] != witness.revision
            || result["event_id"] != witness.event_id
            || result["applied_status"] != "NOT_CONFIRMED"
        {
            return Err(Error::Trust);
        }
        return commit_configuration(tx, capture, &clock, proof.valid_until, result, false);
    }
    let snapshot: String = tx
        .query_one(
            "SELECT vrx_control.runtime_configuration_snapshot($1,$2)::text",
            &[&request.tenant_id, &request.profile_id],
        )
        .map_err(|_| Error::Storage)?
        .get(0);
    let snapshot = veraxiv_crypto::parse(snapshot.as_bytes()).map_err(|_| Error::Storage)?;
    let revision = snapshot["revision"].as_u64().ok_or(Error::Storage)?;
    if revision != request.expected_revision {
        return Err(Error::Conflict);
    }
    if revision > 0 {
        let raw =
            veraxiv_crypto::canonicalize_value(&snapshot["witness"]).map_err(|_| Error::Trust)?;
        let previous = veraxiv_crypto::runtime_configuration_witness::verify(
            &raw,
            &request.tenant_id,
            history,
            p256,
        )
        .map_err(|_| Error::Trust)?;
        if previous.revision != revision || previous.profile.profile_id != request.profile_id {
            return Err(Error::Trust);
        }
    } else if !snapshot["witness"].is_null() {
        return Err(Error::Trust);
    }
    let profile_json = veraxiv_crypto::canonicalize_value(
        &serde_json::to_value(&profile).map_err(|_| Error::Configuration)?,
    )
    .map_err(|_| Error::Configuration)?;
    let profile_json = std::str::from_utf8(&profile_json).map_err(|_| Error::Configuration)?;
    let request_json = std::str::from_utf8(&raw).map_err(|_| Error::Json)?;
    let valid: bool = tx
        .query_one(
            "SELECT vrx_control.check_runtime_configuration_model($1,$2,$3)",
            &[&request.tenant_id, &profile_json, &request_json],
        )
        .map_err(|_| Error::Storage)?
        .get(0);
    if !valid {
        return Err(Error::Forbidden);
    }
    let now = configuration_now(&clock)?;
    if now >= proof.valid_until {
        return Err(Error::Time);
    }
    let key = signer.trusted_key();
    let tenant = request.tenant_id.clone();
    let profile_id = request.profile_id.clone();
    let idempotency = request.idempotency_key.clone();
    let witness = Witness {
        schema_version: "1.0".into(),
        kind: KIND.into(),
        tenant_id: tenant.clone(),
        issuer: key.issuer.clone(),
        key_id: key.key_id.clone(),
        algorithm: key.algorithm,
        issued_at: date(now)?,
        event_id: uuid()?,
        actor_principal_id: actor_id,
        profile_digest: profile.digest().map_err(|_| Error::Configuration)?,
        profile,
        revision: revision.checked_add(1).ok_or(Error::Limit)?,
        previous_revision: revision,
        request_digest: proof.request_digest.clone(),
        configuration: request,
        authentication_issuer: proof.issuer.clone(),
        authentication_time: date(proof.authentication_time)?,
        authentication_valid_until: date(proof.valid_until)?,
        authentication_tag: format!("sha256:{tag}"),
    };
    let raw = signer
        .sign(&witness, instant(now)?)
        .map_err(|_| Error::Signature)?;
    veraxiv_crypto::runtime_configuration_witness::verify(&raw, &tenant, history, p256)
        .map_err(|_| Error::Trust)?;
    let raw = std::str::from_utf8(&raw).map_err(|_| Error::Json)?;
    let result: String = tx
        .query_one(
            "SELECT vrx_control.commit_runtime_configuration($1,$2,$3,$4,$5,$6,$7,$8)::text",
            &[
                &proof.issuer,
                &proof.subject,
                &tenant,
                &profile_id,
                &idempotency,
                &proof.request_digest,
                &tag,
                &raw,
            ],
        )
        .map_err(|_| Error::Conflict)?
        .get(0);
    let result = veraxiv_crypto::parse(result.as_bytes()).map_err(|_| Error::Storage)?;
    commit_configuration(tx, capture, &clock, proof.valid_until, result, true)
}
