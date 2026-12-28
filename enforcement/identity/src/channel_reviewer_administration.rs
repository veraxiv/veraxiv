//! Native MFA/current directory authority owns signed reviewer changes.
//! Callback consumption requires the installation generation fence separately.
use crate::{
    Error, Result,
    human_admin::VerifiedHuman,
    continuity_transaction as journal,
    store::{identity_administrator, operation_seconds, fence_operation},
};
use chrono::{DateTime, SecondsFormat, Utc};
use hmac::{Hmac, Mac};
use postgres::Client;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha256;
use veraxiv_crypto::{
    TrustedKey,
    approval_channel_binding::{ChangeRequest, Operation, Provider},
    approval_channel_binding_witness::{self as binding, Witness, WitnessSigner},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    tenant_id: String,
    provider: Provider,
    installation_id: String,
    revision: u64,
    origin_witness: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    tenant_id: String,
    provider: Provider,
    installation_id: String,
    external_user_id: String,
    principal_id: String,
    status: String,
    revision: u64,
    origin_witness: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    head: Option<Head>,
    mapping: Option<Mapping>,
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
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}
fn witness(value: &Value, tenant: &str, history: &[TrustedKey], p256: bool) -> Result<Witness> {
    let raw = veraxiv_crypto::canonicalize_value(value).map_err(|_| Error::Trust)?;
    binding::verify(&raw, tenant, history, p256).map_err(|_| Error::Trust)
}
fn check_snapshot(
    snapshot: &Snapshot,
    request: &ChangeRequest,
    history: &[TrustedKey],
    p256: bool,
) -> Result<()> {
    let mut revision = 0;
    if let Some(head) = &snapshot.head {
        let origin = witness(&head.origin_witness, &request.tenant_id, history, p256)?;
        if head.tenant_id != request.tenant_id
            || head.provider != request.provider
            || head.installation_id != request.installation_id
            || origin.change.provider != head.provider
            || origin.change.installation_id != head.installation_id
            || origin.revision != head.revision
        {
            return Err(Error::Trust);
        }
        revision = head.revision;
    }
    if revision != request.expected_revision {
        return Err(Error::Conflict);
    }
    if let Some(mapping) = &snapshot.mapping {
        let origin = witness(&mapping.origin_witness, &request.tenant_id, history, p256)?;
        let expected_status = if origin.change.operation == Operation::Bind {
            "active"
        } else {
            "revoked"
        };
        if mapping.tenant_id != request.tenant_id
            || mapping.provider != request.provider
            || mapping.installation_id != request.installation_id
            || mapping.external_user_id != request.external_user_id
            || mapping.revision > revision
            || origin.change.provider != mapping.provider
            || origin.change.installation_id != mapping.installation_id
            || origin.change.external_user_id != mapping.external_user_id
            || origin.change.principal_id != mapping.principal_id
            || origin.revision != mapping.revision
            || mapping.status != expected_status
        {
            return Err(Error::Trust);
        }
    }
    if request.operation == Operation::Revoke
        && snapshot.mapping.as_ref().is_none_or(|mapping| {
            mapping.status != "active" || mapping.principal_id != request.principal_id
        })
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn change(
    client: &mut Client,
    replay_key: &[u8; 32],
    mut proof: VerifiedHuman,
    body: &Value,
    tenants: &[String],
    signer: &WitnessSigner,
    history: &[TrustedKey],
    p256: bool,
    roles: &[TrustedKey],
    role_p256: bool,
    clock: Option<std::sync::Arc<veraxiv_continuity_client::ManagedOperation>>,
    journal_owner: Option<journal::Owner>,
) -> Result<Value> {
    let raw = veraxiv_crypto::canonicalize_value(body).map_err(|_| Error::Json)?;
    let request =
        veraxiv_crypto::approval_channel_binding::parse_request(&raw).map_err(|_| Error::Claims)?;
    if proof.operation != "change-channel-reviewer"
        || proof.valid_until <= operation_seconds(&clock)?
        || proof.request_digest != request.digest().map_err(|_| Error::Claims)?
        || !tenants.contains(&request.tenant_id)
        || signer.trusted_key().tenant_id != request.tenant_id
    {
        return Err(Error::Unauthorized);
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(replay_key).map_err(|_| Error::Configuration)?;
    mac.update(b"veraxiv-channel-reviewer-token-v1\0");
    mac.update(
        &veraxiv_crypto::canonicalize_value(&json!([proof.issuer, proof.jti]))
            .map_err(|_| Error::Json)?,
    );
    let tag: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut tx = client.transaction().map_err(|_| Error::Storage)?;
    let capture = journal::capture(journal_owner, &mut tx)?;
    tx.batch_execute("SET LOCAL lock_timeout='2s';SET LOCAL statement_timeout='5s'")
        .map_err(|_| Error::Storage)?;
    tx.query_one(
        "SELECT set_config('veraxiv.tenant_id',$1,true)",
        &[&request.tenant_id],
    )
    .map_err(|_| Error::Storage)?;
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
    let role_history = Some((roles.to_vec(), role_p256));
    let (actor, expiry, _) = identity_administrator(
        &mut tx,
        &proof.issuer,
        &proof.subject,
        &request.tenant_id,
        role_history.as_ref(),
    )?;
    if let Some(expiry) = expiry {
        proof.valid_until = proof.valid_until.min(expiry);
    }
    if operation_seconds(&clock)? >= proof.valid_until {
        return Err(Error::Unauthorized);
    }
    fence_operation(&clock, proof.valid_until)?;
    let prior: Option<String> = tx
        .query_one(
            "SELECT vrx_control.prior_channel_reviewer_change($1,$2,$3,$4)::text",
            &[
                &request.tenant_id,
                &actor,
                &request.idempotency_key,
                &proof.request_digest,
            ],
        )
        .map_err(|_| Error::Conflict)?
        .get(0);
    if let Some(prior) = prior {
        let value = veraxiv_crypto::parse(prior.as_bytes()).map_err(|_| Error::Trust)?;
        let signed = witness(&value, &request.tenant_id, history, p256)?;
        if signed.actor_principal_id != actor
            || signed.request_digest != proof.request_digest
            || signed.change.digest().map_err(|_| Error::Trust)?
                != request.digest().map_err(|_| Error::Claims)?
        {
            return Err(Error::Trust);
        }
        if operation_seconds(&clock)? >= proof.valid_until {
            return Err(Error::Unauthorized);
        }
        let prepared = journal::prepare(capture, &mut tx)?;
        if operation_seconds(&clock)? >= proof.valid_until {
            return Err(Error::Unauthorized);
        }
        tx.commit().map_err(|_| Error::Storage)?;
        journal::acknowledge(prepared)?;
        return Ok(value);
    }
    let encoded: String = tx
        .query_one(
            "SELECT vrx_control.lock_channel_reviewer_snapshot($1,$2,$3,$4)::text",
            &[
                &request.tenant_id,
                &request.provider.as_str(),
                &request.installation_id,
                &request.external_user_id,
            ],
        )
        .map_err(|_| Error::Storage)?
        .get(0);
    let snapshot: Snapshot = serde_json::from_value(
        veraxiv_crypto::parse(encoded.as_bytes()).map_err(|_| Error::Trust)?,
    )
    .map_err(|_| Error::Trust)?;
    check_snapshot(&snapshot, &request, history, p256)?;
    if request.operation == Operation::Bind {
        let allowed: bool = tx
            .query_one(
                "SELECT vrx_control.lock_channel_reviewer_target($1,$2)",
                &[&request.tenant_id, &request.principal_id],
            )
            .map_err(|_| Error::Storage)?
            .get(0);
        if !allowed {
            return Err(Error::Forbidden);
        }
    }
    let now = operation_seconds(&clock)?;
    if now >= proof.valid_until {
        return Err(Error::Unauthorized);
    }
    let payload = Witness {
        schema_version: "1.0".into(),
        kind: binding::KIND.into(),
        tenant_id: request.tenant_id.clone(),
        issuer: signer.trusted_key().issuer.clone(),
        key_id: signer.trusted_key().key_id.clone(),
        algorithm: signer.trusted_key().algorithm,
        issued_at: date(now)?,
        event_id: uuid()?,
        actor_principal_id: actor,
        revision: request.expected_revision + 1,
        previous_revision: request.expected_revision,
        request_digest: proof.request_digest.clone(),
        change: request.clone(),
        authentication_issuer: proof.issuer.clone(),
        authentication_time: date(proof.authentication_time)?,
        authentication_valid_until: date(proof.valid_until)?,
        authentication_tag: format!("sha256:{tag}"),
    };
    let signed = signer
        .sign(&payload, instant(now)?)
        .map_err(|_| Error::Trust)?;
    binding::verify(&signed, &request.tenant_id, history, p256).map_err(|_| Error::Trust)?;
    let signed = std::str::from_utf8(&signed).map_err(|_| Error::Json)?;
    let deadline = i64::try_from(proof.valid_until).map_err(|_| Error::Time)?;
    let result: String = tx
        .query_one(
            "SELECT vrx_control.commit_channel_reviewer_change($1,$2,$3,$4,$5,$6)::text",
            &[
                &request.tenant_id,
                &proof.issuer,
                &proof.subject,
                &tag,
                &deadline,
                &signed,
            ],
        )
        .map_err(|_| Error::Conflict)?
        .get(0);
    let value = veraxiv_crypto::parse(result.as_bytes()).map_err(|_| Error::Trust)?;
    let checked = witness(&value, &request.tenant_id, history, p256)?;
    if checked.request_digest != payload.request_digest || checked.event_id != payload.event_id {
        return Err(Error::Trust);
    }
    if operation_seconds(&clock)? >= proof.valid_until {
        return Err(Error::Unauthorized);
    }
    let prepared = capture
        .map(|capture| capture.prepare_with_required_changes(&mut tx, true))
        .transpose()?;
    if operation_seconds(&clock)? >= proof.valid_until {
        return Err(Error::Unauthorized);
    }
    tx.commit().map_err(|_| Error::Storage)?;
    journal::acknowledge(prepared)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use veraxiv_crypto::Algorithm;

    fn fixture() -> (Value, ChangeRequest, TrustedKey) {
        let now = instant(crate::store::trusted_now().unwrap()).unwrap();
        let key = TrustedKey {
            tenant_id: "tenant-a".into(),
            issuer: "identity-a".into(),
            key_id: "bindings-a".into(),
            kind: binding::KIND.into(),
            algorithm: Algorithm::Ed25519,
            public_key: ed25519_dalek::SigningKey::from_bytes(&[103; 32])
                .verifying_key()
                .as_bytes()
                .to_vec(),
            not_before: now - chrono::Duration::days(1),
            not_after: now + chrono::Duration::days(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        let signer = WitnessSigner::from_secret_bytes(&[103; 32], key.clone(), false).unwrap();
        let signed = |revision, external: &str, operation| {
            let change = ChangeRequest {
                schema_version: "1.0".into(),
                tenant_id: "tenant-a".into(),
                provider: Provider::Slack,
                installation_id: "T123".into(),
                external_user_id: external.into(),
                principal_id: "reviewer-a".into(),
                expected_revision: revision - 1,
                operation,
                idempotency_key: format!("request-{revision}"),
            };
            let payload = Witness {
                schema_version: "1.0".into(),
                kind: binding::KIND.into(),
                tenant_id: "tenant-a".into(),
                issuer: key.issuer.clone(),
                key_id: key.key_id.clone(),
                algorithm: key.algorithm,
                issued_at: date(now.timestamp() as u64).unwrap(),
                event_id: uuid().unwrap(),
                actor_principal_id: "admin-a".into(),
                revision,
                previous_revision: revision - 1,
                request_digest: change.digest().unwrap(),
                change,
                authentication_issuer: "https://idp.example.test".into(),
                authentication_time: date(now.timestamp() as u64).unwrap(),
                authentication_valid_until: date(now.timestamp() as u64 + 60).unwrap(),
                authentication_tag: format!("sha256:{}", "a".repeat(64)),
            };
            serde_json::from_slice::<Value>(&signer.sign(&payload, now).unwrap()).unwrap()
        };
        let old = signed(1, "U123", Operation::Bind);
        let latest = signed(2, "UOTHER", Operation::Bind);
        let value = json!({"head":{"tenant_id":"tenant-a","provider":"slack","installation_id":"T123","revision":2,"origin_witness":latest},
            "mapping":{"tenant_id":"tenant-a","provider":"slack","installation_id":"T123","external_user_id":"U123","principal_id":"reviewer-a","status":"active","revision":1,"origin_witness":old}});
        let request = ChangeRequest {
            schema_version: "1.0".into(),
            tenant_id: "tenant-a".into(),
            provider: Provider::Slack,
            installation_id: "T123".into(),
            external_user_id: "U123".into(),
            principal_id: "reviewer-b".into(),
            expected_revision: 2,
            operation: Operation::Bind,
            idempotency_key: "request-3".into(),
        };
        (value, request, key)
    }
    fn check(value: Value, request: &ChangeRequest, keys: &[TrustedKey]) -> Result<()> {
        let snapshot: Snapshot = serde_json::from_value(value).map_err(|_| Error::Trust)?;
        check_snapshot(&snapshot, request, keys, false)
    }
    #[test]
    fn binding_snapshot_verifies_distinct_signed_mapping_and_installation_generations() {
        let (value, request, key) = fixture();
        assert!(check(value, &request, &[key]).is_ok());
        let (_, mut request, _) = fixture();
        request.expected_revision = 0;
        assert!(check(json!({"head":null,"mapping":null}), &request, &[]).is_ok());
    }
    #[test]
    fn binding_snapshot_refuses_head_scope_revision_and_signature_substitution() {
        let (value, request, key) = fixture();
        for (field, other) in [
            ("tenant_id", json!("tenant-b")),
            ("provider", json!("teams")),
            ("installation_id", json!("TOTHER")),
            ("revision", json!(3)),
        ] {
            let mut changed = value.clone();
            changed["head"][field] = other;
            assert!(check(changed, &request, std::slice::from_ref(&key)).is_err());
        }
        let mut changed = value;
        changed["head"]["origin_witness"]["signature"] = json!("forged");
        assert!(check(changed, &request, &[key]).is_err());
    }
    #[test]
    fn binding_snapshot_refuses_mapping_projection_or_origin_substitution() {
        let (value, request, key) = fixture();
        for (field, other) in [
            ("principal_id", json!("reviewer-b")),
            ("external_user_id", json!("UOTHER")),
            ("installation_id", json!("TOTHER")),
            ("status", json!("revoked")),
            ("revision", json!(2)),
        ] {
            let mut changed = value.clone();
            changed["mapping"][field] = other;
            assert!(check(changed, &request, std::slice::from_ref(&key)).is_err());
        }
        let mut changed = value.clone();
        changed["mapping"]["origin_witness"] = value["head"]["origin_witness"].clone();
        assert!(check(changed, &request, &[key]).is_err());
    }
    #[test]
    fn binding_snapshot_refuses_stale_half_present_wrong_purpose_or_invalidated_state() {
        let (value, mut request, key) = fixture();
        request.expected_revision = 1;
        assert!(check(value.clone(), &request, std::slice::from_ref(&key)).is_err());
        request.expected_revision = 2;
        let mut changed = value.clone();
        changed["head"] = Value::Null;
        assert!(check(changed, &request, std::slice::from_ref(&key)).is_err());
        assert!(check(value.clone(), &request, &[]).is_err());
        let mut wrong = key.clone();
        wrong.kind = "runtime-configuration-change".into();
        assert!(check(value.clone(), &request, &[wrong]).is_err());
        let mut wrong = key;
        wrong.entire_history_invalid = true;
        assert!(check(value, &request, &[wrong]).is_err());
    }
    #[test]
    fn binding_snapshot_revoke_requires_exact_current_active_mapping() {
        let (value, mut request, key) = fixture();
        request.operation = Operation::Revoke;
        assert!(check(value.clone(), &request, std::slice::from_ref(&key)).is_err());
        request.principal_id = "reviewer-a".into();
        assert!(check(value.clone(), &request, std::slice::from_ref(&key)).is_ok());
        let mut changed = value;
        changed["mapping"] = Value::Null;
        assert!(check(changed, &request, &[key]).is_err());
    }
}
