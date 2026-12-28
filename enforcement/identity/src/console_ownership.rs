//! Original two-party MFA ownership transitions. A proposal grants nothing.
//! Every mutation is serialized by the existing tenant lock; no mutation retry.
use crate::{
    Error, Result,
    human_admin::VerifiedHuman,
    membership_invitation::owner,
    store::{active, audit, idempotent, instant, remember, sql, tenant, trusted_now},
};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use postgres::Client;
use serde_json::{Value, json};
use sha2::Sha256;
use veraxiv_crypto::{
    TrustedKey,
    console_ownership::{parse_acceptance, parse_proposal},
    console_ownership_witness::{self as witnesses, Change, Witness, WitnessSigner},
    console_root_authority as authority,
};
fn moment(seconds: u64) -> Result<DateTime<Utc>> {
    DateTime::from_timestamp(i64::try_from(seconds).map_err(|_| Error::Time)?, 0).ok_or(Error::Time)
}
fn bytes(value: &Value) -> Result<Vec<u8>> {
    veraxiv_crypto::canonicalize_value(value).map_err(|_| Error::Json)
}
fn text(value: &Value) -> Result<String> {
    String::from_utf8(bytes(value)?).map_err(|_| Error::Json)
}
fn approval_deadline(row: &postgres::Row) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(&row.get::<_, String>("approval_deadline"))
        .map(|value| value.with_timezone(&Utc))
        .map_err(|_| Error::Trust)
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
    roots: &[TrustedKey],
    root_p256: bool,
    request_id: &str,
) -> Result<Value> {
    let now = trusted_now()?;
    let raw = bytes(body)?;
    let digest = veraxiv_crypto::raw_digest(&raw);
    if digest != proof.request_digest || now >= proof.valid_until {
        return Err(Error::Time);
    }
    let change = match proof.operation.as_str() {
        "propose-console-ownership" => Change::Propose,
        "accept-console-ownership" => Change::Accept,
        _ => return Err(Error::Forbidden),
    };
    let (tenant_id, transfer_id, key, proposal, acceptance) = if change == Change::Propose {
        let request = parse_proposal(&raw).map_err(|_| Error::Claims)?;
        (
            request.tenant_id.clone(),
            request.transfer_id.clone(),
            request.idempotency_key.clone(),
            Some(request),
            None,
        )
    } else {
        let request = parse_acceptance(&raw).map_err(|_| Error::Claims)?;
        (
            request.tenant_id.clone(),
            request.transfer_id.clone(),
            request.idempotency_key.clone(),
            None,
            Some(request),
        )
    };
    if !tenants.contains(&tenant_id) || signer.trusted_key().tenant_id != tenant_id {
        return Err(Error::Forbidden);
    }
    let mut tx = sql(client.transaction())?;
    let current = tenant(&mut tx, &tenant_id)?;
    active(&current)?;
    let generation =
        u64::try_from(current.get::<_, i64>("identity_generation")).map_err(|_| Error::Storage)?;
    let (proposal, owner_id, owner_issuer, owner_subject, approval, stored) = if let Some(request) =
        proposal
    {
        let (actor, _, _) = owner(
            &mut tx,
            &tenant_id,
            &proof.issuer,
            &proof.subject,
            roots,
            root_p256,
            now,
        )?;
        (
            request,
            actor,
            proof.issuer.clone(),
            proof.subject.clone(),
            None,
            None,
        )
    } else {
        let row = sql(tx.query_opt("SELECT *,proposal_witness::text AS proposal,acceptance_witness::text AS accepted,to_char(approval_valid_until AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS approval_deadline FROM vrx_control.console_ownership_transfers WHERE tenant_id=$1 AND transfer_id=$2 FOR UPDATE", &[&tenant_id,&transfer_id]))?.ok_or(Error::NotFound)?;
        let original: String = row.get("proposal");
        let fact = witnesses::verify(original.as_bytes(), &tenant_id, history, p256)
            .map_err(|_| Error::Trust)?;
        if fact.operation != Change::Propose
            || fact.proposal.transfer_id != transfer_id
            || fact.owner_principal_id != row.get::<_, String>("owner_principal_id")
            || fact.proposal.target_principal_id != row.get::<_, String>("target_principal_id")
            || fact.target_organization_id != row.get::<_, String>("target_organization_id")
            || fact.proposal.target_identity_issuer
                != row.get::<_, String>("target_identity_issuer")
            || fact.proposal.target_identity_subject
                != row.get::<_, String>("target_identity_subject")
            || fact.previous_ordinal
                != u64::try_from(row.get::<_, i64>("previous_ordinal")).map_err(|_| Error::Trust)?
            || fact.proposal.expected_root_digest != row.get::<_, String>("previous_root_digest")
            || fact.previous_generation
                != u64::try_from(row.get::<_, i64>("previous_generation"))
                    .map_err(|_| Error::Trust)?
            || DateTime::parse_from_rfc3339(&fact.authentication_valid_until)
                .map_err(|_| Error::Trust)?
                .with_timezone(&Utc)
                != approval_deadline(&row)?
            || proof.issuer != fact.proposal.target_identity_issuer
            || proof.subject != fact.proposal.target_identity_subject
        {
            return Err(Error::Trust);
        }
        (
            fact.proposal,
            fact.owner_principal_id,
            fact.owner_identity_issuer,
            fact.owner_identity_subject,
            Some(veraxiv_crypto::parse(original.as_bytes()).map_err(|_| Error::Trust)?),
            Some(row),
        )
    };
    let actor = if change == Change::Propose {
        &owner_id
    } else {
        &proposal.target_principal_id
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(replay_key).map_err(|_| Error::Configuration)?;
    mac.update(b"veraxiv-console-ownership-token-v1\0");
    mac.update(&bytes(&json!([proof.issuer, proof.jti]))?);
    let tag = format!(
        "sha256:{}",
        mac.finalize()
            .into_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    sql(tx.execute("INSERT INTO vrx_control.console_ownership_token_uses(token_tag,tenant_id,actor_id,operation,request_digest,idempotency_key) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING", &[&tag,&tenant_id,actor,&proof.operation,&digest,&key]))?;
    if sql(tx.query_opt("SELECT 1 FROM vrx_control.console_ownership_token_uses WHERE token_tag=$1 AND tenant_id=$2 AND actor_id=$3 AND operation=$4 AND request_digest=$5 AND idempotency_key=$6", &[&tag,&tenant_id,actor,&proof.operation,&digest,&key]))?.is_none() { return Err(Error::Replay); }
    let hex = digest.strip_prefix("sha256:").ok_or(Error::Claims)?;
    if let Some(prior) = idempotent(&mut tx, &tenant_id, actor, &proof.operation, &key, hex)? {
        let fact = witnesses::verify(&bytes(&prior["witness"])?, &tenant_id, history, p256)
            .map_err(|_| Error::Trust)?;
        if fact.operation != change
            || fact.request_digest != digest
            || fact.authentication_issuer != proof.issuer
            || fact.authentication_subject != proof.subject
            || text(&serde_json::to_value(&fact.proposal).map_err(|_| Error::Json)?)?
                != text(&serde_json::to_value(&proposal).map_err(|_| Error::Json)?)?
        {
            return Err(Error::Trust);
        }
        // Acceptance replay is allowed only while its selected complete lineage
        // is still current and the incoming original association remains active.
        if change == Change::Accept {
            let (_, chain, _) = owner(
                &mut tx,
                &tenant_id,
                &proof.issuer,
                &proof.subject,
                roots,
                root_p256,
                now,
            )?;
            let current =
                authority::verify(&bytes(&chain)?, &tenant_id, roots, root_p256, moment(now)?)
                    .map_err(|_| Error::Trust)?;
            if current.ordinal != fact.ordinal
                || chain["transfers"]
                    .as_array()
                    .and_then(|values| values.last())
                    != Some(&prior["witness"])
            {
                return Err(Error::Trust);
            }
            if stored
                .as_ref()
                .ok_or(Error::Storage)?
                .get::<_, Option<String>>("accepted")
                .as_deref()
                .map(|value| veraxiv_crypto::parse(value.as_bytes()))
                .transpose()
                .map_err(|_| Error::Trust)?
                .as_ref()
                != Some(&prior["witness"])
            {
                return Err(Error::Trust);
            }
        }
        if trusted_now()? >= proof.valid_until {
            return Err(Error::Time);
        }
        sql(tx.commit())?;
        return Ok(prior);
    }
    let (_, chain, root_digest) = owner(
        &mut tx,
        &tenant_id,
        &owner_issuer,
        &owner_subject,
        roots,
        root_p256,
        now,
    )?;
    let root = authority::verify(&bytes(&chain)?, &tenant_id, roots, root_p256, moment(now)?)
        .map_err(|_| Error::Trust)?;
    if root.principal_id != owner_id
        || root.ordinal != proposal.expected_root_ordinal
        || root_digest != proposal.expected_root_digest
        || generation != proposal.expected_generation
    {
        return Err(Error::Conflict);
    }
    if root.ordinal >= authority::MAX_TRANSFERS as u64 {
        return Err(Error::Limit);
    }
    let target_organization: String = sql(tx.query_one(
        "SELECT vrx_control.lock_console_ownership_target($1,$2,$3,$4,$5)",
        &[
            &tenant_id,
            &owner_id,
            &proposal.target_principal_id,
            &proposal.target_identity_issuer,
            &proposal.target_identity_subject,
        ],
    ))?
    .get(0);
    if let Some(row) = &stored {
        if row.get::<_, String>("status") != "pending"
            || row.get::<_, i64>("version") != 1
            || target_organization != row.get::<_, String>("target_organization_id")
        {
            return Err(Error::Conflict);
        }
        if approval_deadline(row)? <= moment(now)? {
            return Err(Error::Time);
        }
    }
    let now = trusted_now()?;
    if now >= proof.valid_until {
        return Err(Error::Time);
    }
    let next = generation
        .checked_add(u64::from(change == Change::Accept))
        .filter(|value| *value <= 9_007_199_254_740_991)
        .ok_or(Error::Limit)?;
    let ordinal = root.ordinal + u64::from(change == Change::Accept);
    let event = audit(
        &mut tx,
        &tenant_id,
        actor,
        &transfer_id,
        if change == Change::Accept { 2 } else { 1 },
        next as i64,
        &proof.operation,
        request_id,
    )?;
    let signing = signer.trusted_key();
    let witness = Witness {
        schema_version: "1.0".into(),
        kind: witnesses::KIND.into(),
        tenant_id: tenant_id.clone(),
        issuer: signing.issuer.clone(),
        key_id: signing.key_id.clone(),
        algorithm: signing.algorithm,
        issued_at: instant(now)?,
        event_id: event.clone(),
        operation: change,
        owner_principal_id: owner_id.clone(),
        owner_identity_issuer: owner_issuer,
        owner_identity_subject: owner_subject,
        target_organization_id: target_organization.clone(),
        previous_generation: generation,
        identity_generation: next,
        previous_ordinal: root.ordinal,
        ordinal,
        request_digest: digest.clone(),
        authentication_issuer: proof.issuer.clone(),
        authentication_subject: proof.subject.clone(),
        authentication_time: instant(proof.authentication_time)?,
        authentication_valid_until: instant(proof.valid_until)?,
        authentication_tag: tag,
        proposal: proposal.clone(),
        acceptance,
        approval,
    };
    let signed = signer
        .sign(&witness, moment(now)?)
        .map_err(|_| Error::Signature)?;
    witnesses::verify(&signed, &tenant_id, history, p256).map_err(|_| Error::Trust)?;
    let signed_text = std::str::from_utf8(&signed).map_err(|_| Error::Json)?;
    if change == Change::Propose {
        sql(tx.execute("INSERT INTO vrx_control.console_ownership_transfers(tenant_id,transfer_id,owner_principal_id,target_principal_id,target_organization_id,target_identity_issuer,target_identity_subject,previous_ordinal,previous_root_digest,previous_generation,approval_valid_until,proposal_witness) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::text::timestamptz,$12::text::jsonb)",
            &[&tenant_id,&transfer_id,&owner_id,&proposal.target_principal_id,&target_organization,&proposal.target_identity_issuer,&proposal.target_identity_subject,&(root.ordinal as i64),&root_digest,&(generation as i64),&witness.authentication_valid_until,&signed_text]))?;
    } else {
        let complete = authority::append(
            &bytes(&chain)?,
            &signed,
            &tenant_id,
            roots,
            root_p256,
            moment(now)?,
        )
        .map_err(|_| Error::Trust)?;
        let complete = std::str::from_utf8(&complete).map_err(|_| Error::Json)?;
        if sql(tx.execute("UPDATE vrx_control.console_ownership_transfers SET status='accepted',version=2,acceptance_witness=$3::text::jsonb WHERE tenant_id=$1 AND transfer_id=$2 AND status='pending' AND version=1",&[&tenant_id,&transfer_id,&signed_text]))? != 1 { return Err(Error::Conflict); }
        sql(tx.execute("INSERT INTO vrx_control.console_ownership_epochs(tenant_id,ordinal,transfer_id,principal_id,organization_id,identity_issuer,identity_subject,identity_generation,witness) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::text::jsonb)",
            &[&tenant_id,&(ordinal as i64),&transfer_id,&proposal.target_principal_id,&target_organization,&proposal.target_identity_issuer,&proposal.target_identity_subject,&(next as i64),&complete]))?;
        sql(tx.execute("UPDATE vrx_identity.tenants SET identity_generation=$2,version=version+1 WHERE tenant_id=$1",&[&tenant_id,&(next as i64)]))?;
    }
    let result = json!({"schema_version":"1.0","tenant_id":tenant_id,"transfer_id":transfer_id,"principal_id":proposal.target_principal_id,"event_id":event,
        "status":if change==Change::Accept {"ACCEPTED"} else {"PENDING"},"root_ordinal":ordinal,"workload_authority":"NOT_GRANTED","witness":veraxiv_crypto::parse(&signed).map_err(|_|Error::Json)?});
    remember(
        &mut tx,
        &tenant_id,
        actor,
        &proof.operation,
        &key,
        hex,
        &result,
    )?;
    let finished = trusted_now()?;
    if finished >= proof.valid_until {
        return Err(Error::Time);
    }
    if let Some(row) = &stored {
        if approval_deadline(row)? <= moment(finished)? {
            return Err(Error::Time);
        }
    }
    sql(tx.commit())?;
    Ok(result)
}
