//! Native console-role mutation. This module accepts only opaque MFA facts;
//! principal and current authority come from locked directory rows.
use crate::{
    Error, Result, continuity_transaction as journal, human_admin::VerifiedHuman,
    store::{fence_operation, operation_seconds},
};
use std::sync::Arc;
use veraxiv_continuity_client::ManagedOperation;
use chrono::{DateTime, SecondsFormat, Utc};
use hmac::{Hmac, Mac};
use postgres::Client;
use serde::Deserialize;
use serde_json::Value;
use sha2::Sha256;
use veraxiv_crypto::console_access::{Operation, parse_request};
use veraxiv_crypto::console_access_witness::{Change, KIND, Witness, WitnessSigner};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    #[serde(default)]
    root: Option<RootCandidate>,
    actor: String,
    current_grant: String,
    ordinal: u64,
    expires_at: Option<String>,
    origin_witness: Option<Value>,
    issued_at: Option<String>,
    grantor: Option<String>,
    request_digest: Option<String>,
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
    let raw: String = bytes.iter().map(|value| format!("{value:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &raw[..8],
        &raw[8..12],
        &raw[12..16],
        &raw[16..20],
        &raw[20..]
    ))
}
fn commit_verified_change(
    mut tx: postgres::Transaction<'_>,
    capture: Option<journal::Capture>,
    clock: &Option<Arc<ManagedOperation>>,
    valid_until: u64,
    result: Value,
    fresh_change: bool,
) -> Result<Value> {
    if operation_seconds(clock)? >= valid_until {
        return Err(Error::Time);
    }
    let prepared = capture
        .map(|capture| capture.prepare_with_required_changes(&mut tx, fresh_change))
        .transpose()?;
    if operation_seconds(clock)? >= valid_until {
        return Err(Error::Time);
    }
    tx.commit().map_err(|_| Error::Storage)?;
    journal::acknowledge(prepared)?;
    Ok(result)
}

pub(crate) fn change(
    client: &mut Client,
    replay_key: &[u8; 32],
    proof: VerifiedHuman,
    body: &Value,
    tenants: &[String],
    signer: &WitnessSigner,
    history: &[veraxiv_crypto::TrustedKey],
    p256_enabled: bool,
    root_history: Option<&(Vec<veraxiv_crypto::TrustedKey>, bool)>,
    clock: Option<Arc<ManagedOperation>>,
    journal: Option<&journal::Journal>,
) -> Result<Value> {
    let now = operation_seconds(&clock)?;
    let operation = Operation::parse(&proof.operation).map_err(|_| Error::Forbidden)?;
    let raw = veraxiv_crypto::canonicalize_value(body).map_err(|_| Error::Json)?;
    let request = parse_request(&raw, operation, instant(now)?).map_err(|_| Error::Claims)?;
    if now >= proof.valid_until
        || proof.request_digest != veraxiv_crypto::raw_digest(&raw)
        || !tenants.contains(&request.tenant_id)
        || signer.trusted_key().tenant_id != request.tenant_id
    {
        return Err(Error::Unauthorized);
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(replay_key).map_err(|_| Error::Configuration)?;
    mac.update(b"veraxiv-console-access-token-v1\0");
    mac.update(
        &veraxiv_crypto::canonicalize_value(&serde_json::json!([proof.issuer, proof.jti]))
            .map_err(|_| Error::Json)?,
    );
    let tag: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|value| format!("{value:02x}"))
        .collect();
    fence_operation(&clock, proof.valid_until)?;
    let owner = match (journal, &clock) {
        (Some(journal), Some(clock)) => {
            journal.require_console_access(&request.tenant_id)?;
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
    let mut capture = journal::capture(owner, &mut tx)?;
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
    let role = request.role.as_str();
    let snapshot: String = tx
        .query_one(
            "SELECT vrx_control.lock_console_access_context($1,$2,$3,$4,$5)::text",
            &[
                &proof.issuer,
                &proof.subject,
                &request.tenant_id,
                &request.principal_id,
                &role,
            ],
        )
        .map_err(|_| Error::Unauthorized)?
        .get(0);
    let snapshot: Snapshot = serde_json::from_str(&snapshot).map_err(|_| Error::Storage)?;
    if let Some(candidate) = &snapshot.root {
        let (keys, p256) = root_history.ok_or(Error::Trust)?;
        let bytes = veraxiv_crypto::canonicalize_value(&candidate.witness).map_err(|_| Error::Trust)?;
        let root = veraxiv_crypto::console_root_authority::verify(&bytes, &request.tenant_id, keys, *p256, instant(now)?).map_err(|_| Error::Trust)?;
        if candidate.tenant_id != request.tenant_id || candidate.principal_id != snapshot.actor
            || root.ordinal != candidate.root_ordinal.unwrap_or(0) || root.principal_id != snapshot.actor || root.organization_id != candidate.organization_id
            || candidate.identity_issuer != proof.issuer || candidate.identity_subject != proof.subject
            || root.identity_issuer != proof.issuer || root.identity_subject != proof.subject
            || candidate.identity_generation < root.identity_generation || candidate.identity_generation > 9_007_199_254_740_991
            || root.issued_at > instant(now)? {
            return Err(Error::Trust);
        }
    }
    let prior: Option<String> = tx
        .query_one(
            "SELECT vrx_control.console_access_prior_result($1,$2,$3,$4,$5)::text",
            &[
                &request.tenant_id,
                &snapshot.actor,
                &request.idempotency_key,
                &proof.request_digest,
                &tag,
            ],
        )
        .map_err(|_| Error::Conflict)?
        .get(0);
    if let Some(prior) = prior {
        let result = veraxiv_crypto::parse(prior.as_bytes()).map_err(|_| Error::Storage)?;
        let expected_operation = if operation == Operation::Grant {
            "GRANT"
        } else {
            "REVOKE"
        };
        if result["tenant_id"] != request.tenant_id
            || result["principal_id"] != request.principal_id
            || result["role"] != role
            || result["operation"] != expected_operation
        {
            return Err(Error::Trust);
        }
        let witnesses = result["witnesses"]
            .as_array()
            .filter(|values| !values.is_empty() && values.len() <= 2)
            .ok_or(Error::Trust)?;
        for envelope in witnesses {
            let raw = veraxiv_crypto::canonicalize_value(envelope).map_err(|_| Error::Trust)?;
            let witness = veraxiv_crypto::console_access_witness::verify(
                &raw,
                &request.tenant_id,
                history,
                p256_enabled,
            )
            .map_err(|_| Error::Trust)?;
            if witness.actor_principal_id != snapshot.actor
                || witness.target_principal_id != request.principal_id
                || witness.role != request.role
                || witness.request_digest != proof.request_digest
                || witness.previous_grant != request.expected_grant
            {
                return Err(Error::Trust);
            }
        }
        return commit_verified_change(tx, capture, &clock, proof.valid_until, result, false);
    }
    if snapshot.current_grant != request.expected_grant
        || snapshot.ordinal != request.expected_ordinal
    {
        return Err(Error::Conflict);
    }
    // Existing epoch origin must be verified before it can be retired. Roots
    // here are the native operator-selected administrative signing authority,
    // never supplied by the public request or the stored envelope.
    if let Some(origin) = &snapshot.origin_witness {
        let raw = veraxiv_crypto::canonicalize_value(origin).map_err(|_| Error::Trust)?;
        let witness = veraxiv_crypto::console_access_witness::verify(
            &raw,
            &request.tenant_id,
            history,
            p256_enabled,
        )
        .map_err(|_| Error::Trust)?;
        if witness.operation != Change::Grant
            || witness.next_grant != snapshot.current_grant
            || witness.target_principal_id != request.principal_id
            || witness.role != request.role
            || witness.grant_ordinal != snapshot.ordinal
            || witness.grant_expires_at != snapshot.expires_at
            || Some(&witness.issued_at) != snapshot.issued_at.as_ref()
            || Some(&witness.actor_principal_id) != snapshot.grantor.as_ref()
            || Some(&witness.request_digest) != snapshot.request_digest.as_ref()
        {
            return Err(Error::Trust);
        }
    } else if snapshot.current_grant != "NONE" && snapshot.current_grant != "LEGACY" {
        return Err(Error::Trust);
    }
    let now = operation_seconds(&clock)?;
    if now >= proof.valid_until {
        return Err(Error::Time);
    }
    request
        .validate(operation, instant(now)?)
        .map_err(|_| Error::Time)?;
    // Grants only replace NONE or an explicitly reviewed expired epoch.
    if operation == Operation::Grant && snapshot.current_grant != "NONE" {
        let expiry = snapshot.expires_at.as_ref().ok_or(Error::Conflict)?;
        if DateTime::parse_from_rfc3339(expiry)
            .map_err(|_| Error::Storage)?
            .timestamp()
            > now as i64
        {
            return Err(Error::Conflict);
        }
    }
    let key = signer.trusted_key();
    let mut witnesses = Vec::new();
    let make = |change, previous: String, next: String, ordinal, expiry| -> Result<Witness> {
        Ok(Witness {
            schema_version: "1.0".into(),
            kind: KIND.into(),
            tenant_id: request.tenant_id.clone(),
            issuer: key.issuer.clone(),
            key_id: key.key_id.clone(),
            algorithm: key.algorithm,
            issued_at: date(now)?,
            event_id: uuid()?,
            actor_principal_id: snapshot.actor.clone(),
            target_principal_id: request.principal_id.clone(),
            role: request.role,
            operation: change,
            previous_grant: previous,
            next_grant: next,
            grant_ordinal: ordinal,
            grant_expires_at: expiry,
            request_digest: proof.request_digest.clone(),
            authentication_issuer: proof.issuer.clone(),
            authentication_time: date(proof.authentication_time)?,
            authentication_valid_until: date(proof.valid_until)?,
            authentication_tag: format!("sha256:{tag}"),
        })
    };
    if operation == Operation::Grant && snapshot.current_grant != "NONE" {
        let expired = make(
            Change::Expire,
            snapshot.current_grant.clone(),
            "NONE".into(),
            snapshot.ordinal,
            snapshot.expires_at.clone(),
        )?;
        witnesses.push(
            veraxiv_crypto::parse(
                &signer
                    .sign(&expired, instant(now)?)
                    .map_err(|_| Error::Signature)?,
            )
            .map_err(|_| Error::Json)?,
        );
    }
    let witness = make(
        if operation == Operation::Grant {
            Change::Grant
        } else {
            Change::Revoke
        },
        snapshot.current_grant.clone(),
        if operation == Operation::Grant {
            request.grant_id.clone()
        } else {
            "NONE".into()
        },
        if operation == Operation::Grant {
            snapshot.ordinal.checked_add(1).ok_or(Error::Limit)?
        } else {
            snapshot.ordinal
        },
        if operation == Operation::Grant {
            request.expires_at.clone()
        } else {
            snapshot.expires_at.clone()
        },
    )?;
    witnesses.push(
        veraxiv_crypto::parse(
            &signer
                .sign(&witness, instant(now)?)
                .map_err(|_| Error::Signature)?,
        )
        .map_err(|_| Error::Json)?,
    );
    for envelope in &witnesses {
        let raw = veraxiv_crypto::canonicalize_value(envelope).map_err(|_| Error::Trust)?;
        veraxiv_crypto::console_access_witness::verify(
            &raw,
            &request.tenant_id,
            history,
            p256_enabled,
        )
        .map_err(|_| Error::Trust)?;
    }
    let serialized = veraxiv_crypto::canonicalize_value(&serde_json::json!(witnesses))
        .map_err(|_| Error::Json)?;
    let serialized = std::str::from_utf8(&serialized).map_err(|_| Error::Json)?;
    if operation == Operation::Revoke && snapshot.current_grant == "LEGACY" {
        if let Some(capture) = capture.as_mut() {
            capture.reserve_directory()?;
        }
    }
    let result: String = tx
        .query_one(
            "SELECT vrx_control.commit_console_access($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)::text",
            &[
                &proof.issuer,
                &proof.subject,
                &request.tenant_id,
                &request.principal_id,
                &role,
                &request.expected_grant,
                &request.idempotency_key,
                &proof.request_digest,
                &tag,
                &serialized,
            ],
        )
        .map_err(|_| Error::Conflict)?
        .get(0);
    let result = veraxiv_crypto::parse(result.as_bytes()).map_err(|_| Error::Storage)?;
    commit_verified_change(tx, capture, &clock, proof.valid_until, result, true)
}
