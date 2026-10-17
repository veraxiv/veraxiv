//! Original-MFA invitation changes, serialized under the tenant lock. An
//! accepted membership deliberately has no console or workload permission.
use crate::{
    Error, Result,
    human_admin::VerifiedHuman,
    store::{active, audit, idempotent, instant, remember, sql, tenant, trusted_now},
};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use postgres::{Client, Transaction};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha256;
use veraxiv_crypto::{
    TrustedKey,
    membership_invitation::{Operation, parse_create, parse_transition},
    membership_invitation_witness::{self as witnesses, Change, Witness, WitnessSigner},
};
fn moment(seconds: u64) -> Result<DateTime<Utc>> {
    DateTime::from_timestamp(i64::try_from(seconds).map_err(|_| Error::Time)?, 0).ok_or(Error::Time)
}
fn text(value: &Value) -> Result<String> {
    String::from_utf8(veraxiv_crypto::canonicalize_value(value).map_err(|_| Error::Json)?)
        .map_err(|_| Error::Json)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RootCandidate {
    #[serde(default)]
    root_ordinal: Option<u64>,
    tenant_id: String,
    principal_id: String,
    organization_id: String,
    identity_issuer: String,
    identity_subject: String,
    identity_generation: u64,
    witness: Value,
}
pub(crate) fn owner(
    tx: &mut Transaction<'_>,
    tenant: &str,
    issuer: &str,
    subject: &str,
    keys: &[TrustedKey],
    p256: bool,
    now: u64,
) -> Result<(String, Value, String)> {
    let row = sql(tx.query_opt(
        "SELECT principal_id FROM vrx_control.resolve_console_identity_v3($1,$2,$3)",
        &[&issuer, &subject, &tenant],
    ))?
    .ok_or(Error::Forbidden)?;
    let actor: String = row.get(0);
    let locked: String = sql(tx.query_one(
        "SELECT vrx_control.lock_console_access_context($1,$2,$3,$4,'policy_author')::text",
        &[&issuer, &subject, &tenant, &actor],
    ))?
    .get(0);
    let value = veraxiv_crypto::parse(locked.as_bytes()).map_err(|_| Error::Trust)?;
    if value["actor"] != actor {
        return Err(Error::Trust);
    }
    let candidate: RootCandidate =
        serde_json::from_value(value["root"].clone()).map_err(|_| Error::Trust)?;
    let bytes = veraxiv_crypto::canonicalize_value(&candidate.witness).map_err(|_| Error::Trust)?;
    let root = veraxiv_crypto::console_root_authority::verify(&bytes, tenant, keys, p256,moment(now)?)
        .map_err(|_| Error::Trust)?;
    if candidate.tenant_id != tenant
        || candidate.principal_id != actor
        || root.ordinal != candidate.root_ordinal.unwrap_or(0) || root.principal_id != actor
        || root.organization_id != candidate.organization_id
        || root.identity_issuer != issuer
        || root.identity_subject != subject
        || candidate.identity_issuer != issuer
        || candidate.identity_subject != subject
        || candidate.identity_generation < root.identity_generation
        || candidate.identity_generation > 9_007_199_254_740_991
        || root.issued_at > moment(now)?
    {
        return Err(Error::Trust);
    }
    Ok((actor, candidate.witness, veraxiv_crypto::raw_digest(&bytes)))
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn change(
    client: &mut Client,
    replay_key: &[u8; 32],
    proof: VerifiedHuman,
    body: &Value,
    tenants: &[String],
    signer: &WitnessSigner,
    history: &[TrustedKey],
    p256: bool,
    root_keys: &[TrustedKey],
    root_p256: bool,
    request_id: &str,
) -> Result<Value> {
    let now = trusted_now()?;
    let operation = Operation::parse(&proof.operation).map_err(|_| Error::Claims)?;
    let raw = veraxiv_crypto::canonicalize_value(body).map_err(|_| Error::Json)?;
    let digest = veraxiv_crypto::raw_digest(&raw);
    if proof.request_digest != digest || now >= proof.valid_until {
        return Err(Error::Time);
    }
    let (tenant_id, key, transition, creation) = match operation {
        Operation::Create => {
            let request = parse_create(&raw, moment(now)?).map_err(|_| Error::Claims)?;
            (
                request.tenant_id.clone(),
                request.idempotency_key.clone(),
                None,
                Some(request),
            )
        }
        _ => {
            let request = parse_transition(&raw).map_err(|_| Error::Claims)?;
            (
                request.tenant_id.clone(),
                request.idempotency_key.clone(),
                Some(request),
                None,
            )
        }
    };
    if !tenants.contains(&tenant_id) || signer.trusted_key().tenant_id != tenant_id {
        return Err(Error::Forbidden);
    }
    let mut tx = sql(client.transaction())?;
    let current = tenant(&mut tx, &tenant_id)?;
    active(&current)?;
    let generation =
        u64::try_from(current.get::<_, i64>("identity_generation")).map_err(|_| Error::Storage)?;
    let (invitation, owner_id, root_value, root_digest, actor, origin) = if let Some(request) =
        creation
    {
        if request.recipient_issuer != proof.issuer {
            return Err(Error::Forbidden);
        }
        let (owner_id, root, digest) = owner(
            &mut tx,
            &tenant_id,
            &proof.issuer,
            &proof.subject,
            root_keys,
            root_p256,
            now,
        )?;
        (request, owner_id.clone(), root, digest, owner_id, None)
    } else {
        let id = &transition.as_ref().ok_or(Error::Claims)?.invitation_id;
        let row=sql(tx.query_opt("SELECT *,origin_witness::text AS origin,to_char(expires_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS expiry FROM vrx_identity.membership_invitations WHERE tenant_id=$1 AND invitation_id=$2 FOR UPDATE",&[&tenant_id,&id]))?.ok_or(Error::NotFound)?;
        let origin: String = row.get("origin");
        let origin = witnesses::verify(origin.as_bytes(), &tenant_id, history, p256)
            .map_err(|_| Error::Trust)?;
        let request = origin.invitation.clone();
        let expiry: String = row.get("expiry");
        if origin.operation != Change::Create
            || request.invitation_id != *id
            || request.organization_id != row.get::<_, String>("organization_id")
            || request.principal_id != row.get::<_, String>("principal_id")
            || request.recipient_issuer != row.get::<_, String>("recipient_issuer")
            || request.recipient_subject != row.get::<_, String>("recipient_subject")
            || origin.owner_principal_id != row.get::<_, String>("owner_principal_id")
            || origin.owner_root_digest != row.get::<_, String>("owner_root_digest")
            || request.expires_at != expiry
        {
            return Err(Error::Trust);
        }
        let (owner_id, root, root_digest) = owner(
            &mut tx,
            &tenant_id,
            &origin.authentication_issuer,
            &origin.authentication_subject,
            root_keys,
            root_p256,
            now,
        )?;
        if owner_id != origin.owner_principal_id || root_digest != origin.owner_root_digest {
            return Err(Error::Trust);
        }
        let actor = if operation == Operation::Accept {
            if proof.issuer != request.recipient_issuer
                || proof.subject != request.recipient_subject
            {
                return Err(Error::Forbidden);
            }
            request.principal_id.clone()
        } else {
            if proof.issuer != origin.authentication_issuer
                || proof.subject != origin.authentication_subject
            {
                return Err(Error::Forbidden);
            }
            owner_id.clone()
        };
        (request, owner_id, root, root_digest, actor, Some(row))
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(replay_key).map_err(|_| Error::Configuration)?;
    mac.update(b"veraxiv-membership-invitation-token-v1\0");
    mac.update(
        &veraxiv_crypto::canonicalize_value(&json!([proof.issuer, proof.jti]))
            .map_err(|_| Error::Json)?,
    );
    let tag = format!(
        "sha256:{}",
        mac.finalize()
            .into_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    sql(tx.execute("INSERT INTO vrx_identity.membership_invitation_token_uses(token_tag,tenant_id,actor_id,operation,request_digest,idempotency_key) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",&[&tag,&tenant_id,&actor,&proof.operation,&digest,&key]))?;
    if sql(tx.query_opt("SELECT 1 FROM vrx_identity.membership_invitation_token_uses WHERE token_tag=$1 AND tenant_id=$2 AND actor_id=$3 AND operation=$4 AND request_digest=$5 AND idempotency_key=$6",&[&tag,&tenant_id,&actor,&proof.operation,&digest,&key]))?.is_none(){return Err(Error::Replay);}
    let change = match operation {
        Operation::Create => Change::Create,
        Operation::Accept => Change::Accept,
        Operation::Revoke => Change::Revoke,
    };
    let hex = digest.strip_prefix("sha256:").ok_or(Error::Claims)?;
    if let Some(prior) = idempotent(&mut tx, &tenant_id, &actor, &proof.operation, &key, hex)? {
        let bytes =
            veraxiv_crypto::canonicalize_value(&prior["witness"]).map_err(|_| Error::Trust)?;
        let fact =
            witnesses::verify(&bytes, &tenant_id, history, p256).map_err(|_| Error::Trust)?;
        if fact.operation != change
            || fact.request_digest != digest
            || fact.owner_root_digest != root_digest
            || fact.authentication_issuer != proof.issuer
            || fact.authentication_subject != proof.subject
            || text(&serde_json::to_value(&fact.invitation).map_err(|_| Error::Trust)?)?
                != text(&serde_json::to_value(&invitation).map_err(|_| Error::Trust)?)?
        {
            return Err(Error::Trust);
        }
        if trusted_now()? >= proof.valid_until {
            return Err(Error::Time);
        }
        sql(tx.commit())?;
        return Ok(prior);
    }
    if operation == Operation::Create {
        if invitation.expected_generation != generation {
            return Err(Error::Conflict);
        }
        let available: bool = sql(tx.query_one(
            "SELECT vrx_control.invitation_recipient_available($1,$2,$3,$4)",
            &[
                &tenant_id,
                &invitation.recipient_issuer,
                &invitation.recipient_subject,
                &invitation.principal_id,
            ],
        ))?
        .get(0);
        if !available {
            return Err(Error::Conflict);
        }
    } else {
        let row = origin.as_ref().ok_or(Error::Storage)?;
        if row.get::<_, String>("status") != "pending" || row.get::<_, i64>("version") != 1 {
            return Err(Error::Conflict);
        }
    }
    if sql(tx.query_opt("SELECT 1 FROM vrx_identity.organizations WHERE tenant_id=$1 AND organization_id=$2 AND status='active' FOR SHARE",&[&tenant_id,&invitation.organization_id]))?.is_none(){return Err(Error::Forbidden);}
    let now = trusted_now()?;
    if now >= proof.valid_until {
        return Err(Error::Time);
    }
    if operation == Operation::Accept {
        if DateTime::parse_from_rfc3339(&invitation.expires_at).map_err(|_| Error::Trust)?
            <= moment(now)?
        {
            return Err(Error::Time);
        }
        if sql(tx.query_opt(
            "SELECT 1 FROM vrx_identity.principals WHERE tenant_id=$1 AND principal_id=$2",
            &[&tenant_id, &invitation.principal_id],
        ))?
        .is_some()
        {
            return Err(Error::Conflict);
        }
        sql(tx.execute("INSERT INTO vrx_identity.principals(tenant_id,organization_id,principal_id,principal_type) VALUES($1,$2,$3,'human')",&[&tenant_id,&invitation.organization_id,&invitation.principal_id]))?;
        let root = text(&root_value)?;
        sql(tx.query_one(
            "SELECT vrx_control.commit_invited_membership($1,$2,$3,$4,$5)",
            &[
                &tenant_id,
                &invitation.invitation_id,
                &proof.issuer,
                &proof.subject,
                &root,
            ],
        ))?;
    }
    let next = generation
        .checked_add(u64::from(operation == Operation::Accept))
        .filter(|value| *value <= 9_007_199_254_740_991)
        .ok_or(Error::Limit)?;
    let version = if operation == Operation::Create { 1 } else { 2 };
    let event = audit(
        &mut tx,
        &tenant_id,
        &actor,
        &invitation.invitation_id,
        version,
        next as i64,
        &proof.operation,
        request_id,
    )?;
    let trusted = signer.trusted_key();
    let witness = Witness {
        schema_version: "1.0".into(),
        kind: witnesses::KIND.into(),
        tenant_id: tenant_id.clone(),
        issuer: trusted.issuer.clone(),
        key_id: trusted.key_id.clone(),
        algorithm: trusted.algorithm,
        issued_at: instant(now)?,
        event_id: event.clone(),
        operation: change,
        owner_principal_id: owner_id.clone(),
        owner_root_digest: root_digest.clone(),
        previous_version: if operation == Operation::Create { 0 } else { 1 },
        version: version as u64,
        previous_generation: generation,
        identity_generation: next,
        request_digest: digest.clone(),
        authentication_issuer: proof.issuer.clone(),
        authentication_subject: proof.subject.clone(),
        authentication_time: instant(proof.authentication_time)?,
        authentication_valid_until: instant(proof.valid_until)?,
        authentication_tag: tag,
        invitation: invitation.clone(),
        transition,
    };
    let signed = signer
        .sign(&witness, moment(now)?)
        .map_err(|_| Error::Signature)?;
    witnesses::verify(&signed, &tenant_id, history, p256).map_err(|_| Error::Trust)?;
    let signed_text = std::str::from_utf8(&signed).map_err(|_| Error::Json)?;
    if operation == Operation::Create {
        sql(tx.execute("INSERT INTO vrx_identity.membership_invitations(tenant_id,invitation_id,organization_id,principal_id,owner_principal_id,owner_root_digest,recipient_issuer,recipient_subject,expires_at,origin_witness) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::text::timestamptz,$10::text::jsonb)",&[&tenant_id,&invitation.invitation_id,&invitation.organization_id,&invitation.principal_id,&owner_id,&root_digest,&invitation.recipient_issuer,&invitation.recipient_subject,&invitation.expires_at,&signed_text]))?;
    } else {
        let status = if operation == Operation::Accept {
            "accepted"
        } else {
            "revoked"
        };
        if sql(tx.execute("UPDATE vrx_identity.membership_invitations SET status=$3,version=2,transition_witness=$4::text::jsonb WHERE tenant_id=$1 AND invitation_id=$2 AND status='pending' AND version=1",&[&tenant_id,&invitation.invitation_id,&status,&signed_text]))?!=1{return Err(Error::Conflict);}
    }
    if next != generation {
        sql(tx.execute("UPDATE vrx_identity.tenants SET identity_generation=$2,version=version+1 WHERE tenant_id=$1",&[&tenant_id,&(next as i64)]))?;
    }
    let result = json!({"schema_version":"1.0","tenant_id":tenant_id,"invitation_id":invitation.invitation_id,"principal_id":invitation.principal_id,"event_id":event,"status":match operation{Operation::Create=>"PENDING",Operation::Accept=>"ACCEPTED",Operation::Revoke=>"REVOKED"},"console_access":"NOT_GRANTED","workload_authority":"NOT_GRANTED","witness":veraxiv_crypto::parse(&signed).map_err(|_|Error::Json)?});
    remember(
        &mut tx,
        &tenant_id,
        &actor,
        &proof.operation,
        &key,
        hex,
        &result,
    )?;
    if trusted_now()? >= proof.valid_until {
        return Err(Error::Time);
    }
    sql(tx.commit())?;
    Ok(result)
}
