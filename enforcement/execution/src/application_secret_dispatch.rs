//! One-use native secret dispatch. Only private salted packets cross this API;
//! terminal execution records contain exact source-access metadata, never data.
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Instant;
use veraxiv_crypto::{TrustedKey, local_ipc};
use veraxiv_evidence::{
    application_secret::{SecretPacket, SecretVersionRef},
    application_secret_transport as transport,
    worker_config::{PublicTrustInput, public_trust},
};
const DENIED: &str = "APPLICATION_SECRET_DISPATCH_DENIED";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    pub profile: veraxiv_adapter_sdk::application_secret::Profile,
    pub custodian_socket_path: String,
    pub custodian_uid: u32,
    pub custodian_gid: u32,
    pub gateway_uid: u32,
    pub decision_keys: Vec<Value>,
    #[serde(default)]
    pub p256_enabled: bool,
}
impl Configuration {
    pub fn validate(
        &self,
        runner_uid: u32,
        tenant: &str,
        authorization: &TrustedKey,
    ) -> Result<Vec<TrustedKey>, &'static str> {
        self.profile.validate().map_err(|_| DENIED)?;
        if runner_uid == 0
            || self.gateway_uid == 0
            || self.custodian_uid == 0
            || self.custodian_gid == 0
            || runner_uid == self.gateway_uid
            || runner_uid == self.custodian_uid
            || self.gateway_uid == self.custodian_uid
            || !std::path::Path::new(&self.custodian_socket_path).is_absolute()
        {
            return Err(DENIED);
        }
        let inputs: Vec<PublicTrustInput> = self
            .decision_keys
            .iter()
            .map(|value| serde_json::from_value(value.clone()).map_err(|_| DENIED))
            .collect::<Result<_, _>>()?;
        let keys = public_trust(inputs, tenant, "policy-decision", self.p256_enabled)
            .map_err(|_| DENIED)?;
        if keys
            .iter()
            .any(|key| key.public_key == authorization.public_key)
        {
            return Err(DENIED);
        }
        Ok(keys)
    }
}
fn tenant(tx: &mut postgres::Transaction<'_>, tenant: &str) -> Result<(), &'static str> {
    tx.batch_execute("SET LOCAL lock_timeout='2s';SET LOCAL statement_timeout='3s'")
        .map_err(|_| DENIED)?;
    tx.query_one("SELECT set_config('veraxiv.tenant_id',$1,true)", &[&tenant])
        .map_err(|_| DENIED)?;
    Ok(())
}
pub fn dispatch(
    runtime_dsn: &str,
    tenant_id: &str,
    c: &Configuration,
    authorization: &TrustedKey,
    id: &str,
) -> Result<(SecretPacket, Instant), &'static str> {
    let decisions = c.validate(unsafe { libc::geteuid() }, tenant_id, authorization)?;
    let mut config: postgres::Config = runtime_dsn.parse().map_err(|_| DENIED)?;
    config.connect_timeout(std::time::Duration::from_secs(3));
    let mut db = config.connect(postgres::NoTls).map_err(|_| DENIED)?;
    let mut tx = db.transaction().map_err(|_| DENIED)?;
    tenant(&mut tx, tenant_id)?;
    let row:Value=tx.query_one("SELECT to_jsonb(d)||jsonb_build_object('intent',a.intent,'decision_envelope',a.decision_envelope,'policy_bundle_digest',a.policy_bundle_digest,'activation_generation',a.activation_generation) FROM vrx_execution.dispatch_admissions d JOIN vrx_execution.actions a USING(tenant_id,action_id) WHERE d.tenant_id=$1 AND d.authorization_id=$2",&[&tenant_id,&id]).map_err(|_|DENIED)?.get(0);
    let deadline = crate::application_secret_admission::verify(
        &row,
        id,
        tenant_id,
        &c.profile,
        c.p256_enabled,
        std::slice::from_ref(authorization),
        &decisions,
    )?;
    let text = |field: &str| row[field].as_str().ok_or(DENIED);
    let generation = row["dispatch_generation"]
        .as_i64()
        .filter(|n| *n > 0)
        .ok_or(DENIED)?;
    let fence = row["fence"].as_i64().filter(|n| *n > 0).ok_or(DENIED)?;
    let admitted:Value=tx.query_one("SELECT vrx_execution_private.consume_dispatch_admission($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",&[&tenant_id,&id,&text("nonce")?,&text("action_digest")?,&text("decision_id")?,&text("decision_digest")?,&text("target_digest")?,&text("precondition_digest")?,&"native-application-secret-read",&"1.0",&"veraxiv-application-secret-adapter",&generation,&fence]).map_err(|_|DENIED)?.get(0);
    if admitted["intent"] != row["intent"] {
        return Err(DENIED);
    }
    tx.commit().map_err(|_| DENIED)?;
    let nonce = text("nonce")?;
    let result = (|| {
        if Instant::now() >= deadline {
            return Err(DENIED);
        }
        let mut stream = local_ipc::connect_verified(
            &c.custodian_socket_path,
            c.custodian_uid,
            Some(c.custodian_gid),
        )
        .map_err(|_| DENIED)?;
        transport::request(&mut stream, id, deadline).map_err(|_| DENIED)?;
        let reference = SecretVersionRef {
            secret_id: c.profile.version_ref.secret_id.clone(),
            version_id: c.profile.version_ref.version_id.clone(),
            object_digest: c.profile.version_ref.object_digest.clone(),
        };
        let packet = transport::receive(&mut stream, &reference, deadline).map_err(|_| DENIED)?;
        let mut tx = db.transaction().map_err(|_| DENIED)?;
        tenant(&mut tx, tenant_id)?;
        let current: Value = tx
            .query_one(
                "SELECT vrx_execution_private.lock_application_secret_admission($1,$2,false)",
                &[&tenant_id, &id],
            )
            .map_err(|_| DENIED)?
            .get(0);
        crate::application_secret_admission::verify(
            &current,
            id,
            tenant_id,
            &c.profile,
            c.p256_enabled,
            std::slice::from_ref(authorization),
            &decisions,
        )?;
        if current["intent"] != row["intent"]
            || current["authorization_envelope"] != row["authorization_envelope"]
            || Instant::now() >= deadline
        {
            return Err(DENIED);
        }
        if tx.query_opt("SELECT 1 FROM vrx_execution.application_secret_accesses WHERE tenant_id=$1 AND authorization_id=$2",&[&tenant_id,&id]).map_err(|_|DENIED)?.is_none(){return Err(DENIED);}
        let result = json!({"target":"application-secret","secret_access":{"status":"SOURCE_ACCESSED","secret_id":reference.secret_id,"version_id":reference.version_id,"object_digest":reference.object_digest,"purpose":row["intent"]["parameters"]["purpose"],"recipient_principal_id":row["principal_id"]},"delivery_status":"NOT_ATTESTED"});
        tx.query_one(
            "SELECT vrx_execution_private.complete_dispatch_admission($1,$2,$3,'COMPLETED',$4)",
            &[&tenant_id, &id, &nonce, &result],
        )
        .map_err(|_| DENIED)?;
        tx.commit().map_err(|_| DENIED)?;
        if Instant::now() >= deadline {
            return Err(DENIED);
        }
        Ok((packet, deadline))
    })();
    if result.is_err() {
        // Failure cannot return packet data or grant another attempt. Completion may
        // already have committed; in that case the guarded transition refuses this
        // fallback and preserves the exact successful source-access observation.
        if let Ok(mut tx) = db.transaction() {
            if tenant(&mut tx, tenant_id).is_ok() {
                let unknown = json!({"target":"application-secret","secret_access":{"status":"UNKNOWN"},"delivery_status":"NOT_ATTESTED"});
                if tx.query_one("SELECT vrx_execution_private.complete_dispatch_admission($1,$2,$3,'OUTCOME_UNKNOWN',$4)",&[&tenant_id,&id,&nonce,&unknown]).is_ok(){let _=tx.commit();}
            }
        }
    }
    result
}
