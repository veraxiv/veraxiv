//! Signed non-plaintext SQL access evidence. Only current native reviewer code
//! may call this after custody validation; this module grants no read permission.
use crate::{ApprovalContext, Error, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Value, json};
use veraxiv_crypto::{canonicalize_value, raw_digest, signing::ScopedSigner};

pub struct AccessEvidence {
    pub envelope: Value,
    pub content: Value,
}

fn id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

/// Uses the independently configured evidence key; an approval key cannot sign
/// access evidence. All identifiers are server-derived, never browser claims.
#[allow(clippy::too_many_arguments)]
pub fn sign_access(
    signer: &dyn ScopedSigner,
    context: &ApprovalContext,
    reviewer_principal: &str,
    reviewer_version: i64,
    original_proof_digest: &str,
    request_digest: &str,
    access_id: &str,
    now: DateTime<Utc>,
) -> Result<AccessEvidence> {
    let key = signer.trusted_key();
    if key.kind != "evidence-record" || key.tenant_id != context.tenant_id
        || !id(reviewer_principal) || !id(access_id) || reviewer_version < 1
        || !super::valid_context_digest(context)
        || !super::valid_digest(original_proof_digest)
        || !super::valid_digest(request_digest)
        || context.decision_context["target_preconditions"]["parameters"]["request_digest"] != request_digest
    { return Err(Error::Request); }
    let timestamp = now.to_rfc3339_opts(SecondsFormat::Millis, true);
    let content = json!({"schema_version":"1.0","kind":"postgres-review-access",
        "authorization":"NONE","event":"CURRENT_REVIEWER_DISCLOSURE_ADMITTED",
        "tenant_id":context.tenant_id,"action_id":context.action_id,
        "action_digest":context.action_digest,"decision_digest":context.basis_decision_digest,
        "decision_context_digest":context.decision_context_digest,
        "reviewer_principal_id":reviewer_principal,"reviewer_version":reviewer_version,
        "original_proof_digest":original_proof_digest,"request_digest":request_digest,
        "occurred_at":timestamp});
    let digest = raw_digest(&canonicalize_value(&content).map_err(|_| Error::Crypto)?);
    let payload = json!({"schema_version":"1.0","kind":"evidence-record","tenant_id":context.tenant_id,
        "issuer":key.issuer,"key_id":key.key_id,"algorithm":key.algorithm,
        "issued_at":timestamp,"evidence_id":access_id,"type":"postgres.review-access",
        "source_id":"native-postgres-review","collector_identity":"native-human-reviewer",
        "trust_class":"first_party_observed","observed_at":timestamp,"collected_at":timestamp,
        "expires_at":(now+chrono::Duration::minutes(5)).to_rfc3339_opts(SecondsFormat::Millis,true),
        "content_digest":digest,"object_ref":format!("sql-review-access://{digest}"),
        "related_actions":[context.action_id],"related_tasks":context.task_ids,"related_artifacts":[]});
    let bytes=signer.sign(&canonicalize_value(&payload).map_err(|_| Error::Crypto)?,now).map_err(|_| Error::Crypto)?;
    let envelope=veraxiv_crypto::parse(&bytes).map_err(|_| Error::Crypto)?;
    Ok(AccessEvidence {envelope,content})
}

/// Mandatory audit callback for inspect_original_sql. The caller has already
/// authenticated and locked current reviewer authority; commit remains owned by
/// that method. Signing/insert errors prevent release of the SQL projection.
pub fn record_access(
    tx: &mut postgres::Transaction<'_>,
    context: &ApprovalContext,
    principal: &str,
    original_proof_digest: &str,
    projection: &Value,
    signer: &dyn ScopedSigner,
) -> Result<()> {
    let row=tx.query_opt("SELECT version FROM vrx_approval.reviewers WHERE tenant_id=$1 AND principal_id=$2 AND status='active'",
        &[&context.tenant_id,&principal]).map_err(|_| Error::Storage)?.ok_or(Error::Inactive)?;
    let version:i64=row.get(0);
    let request_digest=projection["request_digest"].as_str().ok_or(Error::Request)?;
    let mut nonce=[0u8;16];getrandom::getrandom(&mut nonce).map_err(|_| Error::Crypto)?;
    use base64::{Engine,engine::general_purpose::URL_SAFE_NO_PAD};
    let access_id=format!("sql-access-{}",URL_SAFE_NO_PAD.encode(nonce));
    let now=DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or(Error::Expired)?;
    let evidence=sign_access(signer,context,principal,version,original_proof_digest,request_digest,&access_id,now)?;
    // Independently check backend output before persistence; a signature from an
    // incompatible remote backend cannot be treated as current native evidence.
    veraxiv_crypto::verify_envelope(&canonicalize_value(&evidence.envelope).map_err(|_| Error::Crypto)?,
        "evidence-record",&context.tenant_id,std::slice::from_ref(signer.trusted_key()),
        signer.trusted_key().algorithm==veraxiv_crypto::Algorithm::P256).map_err(|_| Error::Crypto)?;
    if evidence.envelope["payload"]["content_digest"]!=raw_digest(&canonicalize_value(&evidence.content).map_err(|_| Error::Crypto)?) {return Err(Error::Crypto);}
    tx.execute("INSERT INTO vrx_approval.sql_review_access(tenant_id,access_id,principal_id,action_id,action_digest,decision_digest,request_digest,original_proof_digest,reviewer_version,occurred_at,envelope,content) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
        &[&context.tenant_id,&access_id,&principal,&context.action_id,&context.action_digest,&context.basis_decision_digest,&request_digest,&original_proof_digest,&version,&now,&evidence.envelope,&evidence.content]).map_err(|_| Error::Storage)?;
    Ok(())
}
