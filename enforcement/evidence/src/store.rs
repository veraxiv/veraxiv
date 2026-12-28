use crate::{
    CollectorProfile, Error, EvidenceDraft, Freshness, Result, SigningMetadata, VerifiedEvidence,
    record_payload,
};
use chrono::{DateTime, Utc};
use postgres::Transaction;
use serde_json::Value;
use std::sync::Arc;
use veraxiv_crypto::signing::ScopedSigner;
use veraxiv_crypto::{TrustedKey, canonicalize_value, object_digest, raw_digest};
use veraxiv_identity::store::{AuthenticatedContext, IdentityStore, Operator};

pub(crate) fn checked_record_signature(
    signer: &dyn ScopedSigner,
    payload: &[u8],
    issued: DateTime<Utc>,
    expires: DateTime<Utc>,
    p256_enabled: bool,
) -> Result<Vec<u8>> {
    let envelope = veraxiv_crypto::signing::sign_exact(signer, payload, issued, p256_enabled)
        .map_err(|_| Error::Signature)?;
    if expires <= Utc::now() {
        return Err(Error::Trust);
    }
    Ok(envelope)
}

struct CacheRecord {
    content_digest: String,
    record_digest: String,
    envelope: Vec<u8>,
    availability: String,
}
impl CacheRecord {
    fn matches(&self, tenant: &str, verified: &VerifiedEvidence, envelope: &[u8]) -> bool {
        verified.tenant_id() == tenant
            && self.availability == "AVAILABLE"
            && self.content_digest == verified.content_digest()
            && self.record_digest == verified.record_digest()
            && self.envelope == envelope
    }
}
// The caller holds the same database object lock as retention and has already
// checked current original identity, collector scope, signature and freshness.
fn replicate_available_cache(
    blobs: &crate::BlobStore,
    tenant: &str,
    verified: &VerifiedEvidence,
    envelope: &[u8],
    content: &[u8],
    stored: &CacheRecord,
) -> Result<()> {
    if !stored.matches(tenant, verified, envelope) {
        return Err(Error::Conflict);
    }
    if raw_digest(content) != verified.content_digest() {
        return Err(Error::Digest);
    }
    if let Some(existing) = blobs.get(tenant, verified.content_digest())? {
        if existing != content {
            return Err(Error::Digest);
        }
        return Ok(());
    }
    blobs.put(tenant, verified.content_digest(), content)
}

pub struct EvidenceStore {
    blobs: Arc<crate::BlobStore>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetentionResult {
    Deleted,
    SharedContentRetained,
    AlreadyUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantRetentionPolicy {
    pub revision: i64,
    pub minimum_retention_seconds: u64,
}

impl EvidenceStore {
    pub fn new(blobs: Arc<crate::BlobStore>) -> Self {
        Self { blobs }
    }

    /// Changes a tenant's minimum evidence-retention duration using the
    /// identity service's kernel-authenticated operator authority. The caller
    /// must present the current revision; changes are audited and affect only
    /// records that have not already been retired.
    pub fn set_retention_policy(
        &self,
        identity: &mut IdentityStore,
        operator: &Operator,
        tenant_id: &str,
        expected_revision: i64,
        minimum_retention_seconds: u64,
    ) -> Result<TenantRetentionPolicy> {
        if !crate::identifier(tenant_id)
            || expected_revision < 0
            || minimum_retention_seconds > 315_360_000
        {
            return Err(Error::Configuration);
        }
        identity.with_operator(
            operator,
            tenant_id,
            |_| Ok::<(), Error>(()),
            |tx, _, actor| {
                let revision: i64 = tx
                    .query_one(
                        "SELECT vrx_evidence.set_retention_policy($1,$2,$3)",
                        &[
                            &expected_revision,
                            &(minimum_retention_seconds as i64),
                            &actor,
                        ],
                    )?
                    .get(0);
                Ok(TenantRetentionPolicy {
                    revision,
                    minimum_retention_seconds,
                })
            },
        )
    }

    /// Places an immutable, audited hold over one available tenant evidence
    /// record. Only a kernel-authorized operator can mutate hold state; raw
    /// reason text is never persisted, only its content digest.
    pub fn place_legal_hold(
        &self,
        identity: &mut IdentityStore,
        operator: &Operator,
        tenant_id: &str,
        hold_id: &str,
        evidence_id: &str,
        reason: &str,
    ) -> Result<i64> {
        if !crate::identifier(tenant_id)
            || !crate::identifier(hold_id)
            || !crate::identifier(evidence_id)
            || reason.trim().is_empty()
            || reason.len() > 4096
        {
            return Err(Error::Malformed);
        }
        let reason_digest = raw_digest(reason.as_bytes());
        identity.with_operator(
            operator,
            tenant_id,
            |_| Ok::<(), Error>(()),
            |tx, _, actor| {
                Ok(tx
                    .query_one(
                        "SELECT vrx_evidence.place_legal_hold($1,$2,$3,$4)",
                        &[&hold_id, &evidence_id, &reason_digest, &actor],
                    )?
                    .get(0))
            },
        )
    }

    /// Releases an active hold with a new append-only event. Releasing one
    /// hold never releases another hold on the same evidence record.
    pub fn release_legal_hold(
        &self,
        identity: &mut IdentityStore,
        operator: &Operator,
        tenant_id: &str,
        hold_id: &str,
        evidence_id: &str,
        reason: &str,
    ) -> Result<i64> {
        if !crate::identifier(tenant_id)
            || !crate::identifier(hold_id)
            || !crate::identifier(evidence_id)
            || reason.trim().is_empty()
            || reason.len() > 4096
        {
            return Err(Error::Malformed);
        }
        let reason_digest = raw_digest(reason.as_bytes());
        identity.with_operator(
            operator,
            tenant_id,
            |_| Ok::<(), Error>(()),
            |tx, _, actor| {
                Ok(tx
                    .query_one(
                        "SELECT vrx_evidence.release_legal_hold($1,$2,$3,$4)",
                        &[&hold_id, &evidence_id, &reason_digest, &actor],
                    )?
                    .get(0))
            },
        )
    }

    /// Finds bounded evidence candidates related to the authenticated action or
    /// its exact task/artifact references. Envelope metadata is only a query
    /// accelerator; callers must retrieve and cryptographically verify every
    /// candidate before using it as a fact or evidence-root leaf.
    pub fn related_ids(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        action_id: &str,
        task_ids: &[String],
        artifacts: &[crate::RelatedArtifact],
        maximum: usize,
    ) -> Result<Vec<String>> {
        if action_id.is_empty() || action_id.len() > 128 || maximum == 0 || maximum > 256 {
            return Err(Error::Limit);
        }
        let task_refs = serde_json::Value::Array(
            task_ids
                .iter()
                .cloned()
                .map(serde_json::Value::String)
                .collect(),
        );
        let artifact_refs = serde_json::Value::Array(
            artifacts
                .iter()
                .map(|artifact| serde_json::json!({"id":artifact.id,"digest":artifact.digest}))
                .collect(),
        );
        identity.with_current(
            context,
            |_| Ok::<(), Error>(()),
            |tx, actor| {
                let rows = tx.query(
                    "SELECT r.evidence_id FROM vrx_evidence.records r \
                     WHERE r.tenant_id=$1 AND r.availability='AVAILABLE' AND (\
                       (r.envelope::jsonb #> '{payload,related_actions}') ? $2::text OR \
                       EXISTS (SELECT 1 FROM jsonb_array_elements_text(COALESCE(r.envelope::jsonb #> '{payload,related_tasks}','[]'::jsonb)) task(value) \
                         WHERE $3::jsonb ? task.value) OR \
                       EXISTS (SELECT 1 FROM jsonb_array_elements(r.envelope::jsonb #> '{payload,related_artifacts}') artifact(value) \
                         WHERE $4::jsonb @> jsonb_build_array(artifact.value))\
                     ) ORDER BY r.created_at DESC,r.evidence_id LIMIT $5",
                    &[
                        &actor.tenant(),
                        &action_id,
                        &postgres::types::Json(&task_refs),
                        &postgres::types::Json(&artifact_refs),
                        &i64::try_from(maximum + 1).map_err(|_| Error::Limit)?,
                    ],
                )?;
                if rows.len() > maximum {
                    return Err(Error::Limit);
                }
                rows.into_iter()
                    .map(|row| Ok(row.get::<_, String>(0)))
                    .collect()
            },
        )
    }

    /// Record collector output under the identity transaction's server-derived
    /// tenant. A per-tenant/digest advisory lock spans blob publication and
    /// index insertion, preventing retention from racing a shared content write.
    pub fn ingest(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        collector: &CollectorProfile,
        signing: &SigningMetadata,
        signer: &dyn ScopedSigner,
        draft: EvidenceDraft,
    ) -> Result<Vec<u8>> {
        self.ingest_with_p256(identity, context, collector, signing, signer, draft, false)
    }

    /// Explicit signing curve admission; legacy collection remains Ed25519-only.
    pub fn ingest_with_p256(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        collector: &CollectorProfile,
        signing: &SigningMetadata,
        signer: &dyn ScopedSigner,
        draft: EvidenceDraft,
        p256_enabled: bool,
    ) -> Result<Vec<u8>> {
        if draft.content.is_empty() || draft.content.len() > crate::MAX_EVIDENCE_BYTES {
            return Err(Error::Limit);
        }
        let tenant = identity.with_current(
            context,
            |_| Ok::<(), Error>(()),
            |_, actor| {
                if !collector.authorizes(actor.principal()) {
                    return Err(Error::Trust);
                }
                Ok(actor.tenant().to_owned())
            },
        )?;
        let now =
            DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or(Error::Clock)?;
        if !draft
            .observed_at
            .timestamp_subsec_nanos()
            .is_multiple_of(1_000_000)
            || !draft
                .expires_at
                .timestamp_subsec_nanos()
                .is_multiple_of(1_000_000)
        {
            return Err(Error::Malformed);
        }
        let ttl_millis = draft.expires_at.timestamp_millis() - now.timestamp_millis();
        let ttl = ttl_millis / 1000;
        collector.allows(&draft.evidence_type, ttl)?;
        if ttl_millis > (collector.maximum_ttl_seconds as i64) * 1000 {
            return Err(Error::Trust);
        }
        if draft.observed_at > now + chrono::Duration::seconds(60)
            || draft.expires_at <= draft.observed_at
            || (draft.expires_at - draft.observed_at).num_milliseconds()
                > (collector.maximum_ttl_seconds as i64) * 1000
        {
            return Err(Error::Malformed);
        }
        let content_digest = raw_digest(&draft.content);
        let payload = record_payload(&tenant, collector, signing, &draft, &content_digest, now)?;
        let payload_bytes = canonicalize_value(&payload).map_err(|_| Error::Malformed)?;
        let envelope =
            checked_record_signature(signer, &payload_bytes, now, draft.expires_at, p256_enabled)?;
        let record_digest =
            object_digest("evidence-record", &payload_bytes).map_err(|_| Error::Malformed)?;
        identity.with_current(
            context,
            |_| Ok::<(), Error>(()),
            |tx, actor| {
                if actor.tenant() != tenant || !collector.authorizes(actor.principal()) {
                    return Err(Error::Identity);
                }
                let lock_key = object_lock_key(actor.tenant(), &content_digest);
                tx.query_one(
                    "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
                    &[&lock_key],
                )?;
                if draft.expires_at <= Utc::now() {
                    return Err(Error::Trust);
                }
                self.blobs
                    .put(actor.tenant(), &content_digest, &draft.content)?;
                insert_record(
                    tx,
                    actor.tenant(),
                    &draft.evidence_id,
                    &content_digest,
                    &record_digest,
                    &envelope,
                    now,
                )
            },
        )?;
        Ok(envelope)
    }

    /// Import externally signed collector evidence without re-signing or
    /// upgrading its provenance. Upload identity, collector namespace and
    /// signing trust are independently supplied by server configuration.
    pub fn import_signed(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        collector: &CollectorProfile,
        trusted_keys: &[TrustedKey],
        p256_enabled: bool,
        envelope: &[u8],
        content: &[u8],
    ) -> Result<VerifiedEvidence> {
        self.persist_signed(
            identity,
            context,
            collector,
            trusted_keys,
            p256_enabled,
            envelope,
            content,
            false,
        )
    }

    /// Populate this process's private encrypted cache from an exact already
    /// committed AVAILABLE signed record. Never creates metadata or revives a
    /// retained-away record. Requires original authenticated collector context.
    pub fn replicate_signed_cache(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        collector: &CollectorProfile,
        trusted_keys: &[TrustedKey],
        p256_enabled: bool,
        envelope: &[u8],
        content: &[u8],
    ) -> Result<VerifiedEvidence> {
        self.persist_signed(
            identity,
            context,
            collector,
            trusted_keys,
            p256_enabled,
            envelope,
            content,
            true,
        )
    }

    fn persist_signed(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        collector: &CollectorProfile,
        trusted_keys: &[TrustedKey],
        p256_enabled: bool,
        envelope: &[u8],
        content: &[u8],
        cache_existing_only: bool,
    ) -> Result<VerifiedEvidence> {
        if content.is_empty()
            || content.len() > crate::MAX_EVIDENCE_BYTES
            || envelope.len() > 262_144
        {
            return Err(Error::Limit);
        }
        let tenant = identity.with_current(
            context,
            |_| Ok::<(), Error>(()),
            |_, actor| {
                if !collector.authorizes(actor.principal()) {
                    return Err(Error::Trust);
                }
                Ok(actor.tenant().to_owned())
            },
        )?;
        let verified = VerifiedEvidence::verify_with_p256(
            envelope,
            content,
            &tenant,
            trusted_keys,
            p256_enabled,
        )?;
        let value = veraxiv_crypto::parse(envelope).map_err(|_| Error::Malformed)?;
        let payload = &value["payload"];
        let now =
            DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or(Error::Clock)?;
        let observed = parse_time(payload, "observed_at")?;
        let collected = parse_time(payload, "collected_at")?;
        let issued = parse_time(payload, "issued_at")?;
        let expires = parse_time(payload, "expires_at")?;
        if payload["source_id"] != collector.source_id
            || payload["collector_identity"] != collector.collector_identity
            || payload["trust_class"] != collector.trust_class.as_str()
            || observed > now
            || collected > now
            || issued > now
            || expires <= now
            || expires <= observed
            || collected < observed
            || issued < collected
            || (expires - observed).num_milliseconds()
                > (collector.maximum_ttl_seconds as i64) * 1000
        {
            return Err(Error::Trust);
        }
        let ttl = (expires - issued).num_milliseconds();
        collector.allows(
            payload["type"].as_str().ok_or(Error::Malformed)?,
            (ttl + 999) / 1000,
        )?;
        if ttl <= 0 || ttl > (collector.maximum_ttl_seconds as i64) * 1000 {
            return Err(Error::Trust);
        }
        identity.with_current(context, |_| Ok::<(),Error>(()), |transaction,actor| {
            if actor.tenant() != tenant || !collector.authorizes(actor.principal()) { return Err(Error::Identity); }
            transaction.query_one("SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
                &[&object_lock_key(&tenant,verified.content_digest())])?;
            let prior = transaction.query_opt("SELECT content_digest,record_digest,envelope,availability FROM vrx_evidence.records WHERE tenant_id=$1 AND evidence_id=$2",
                &[&tenant,&verified.evidence_id()])?;
            if let Some(prior) = prior {
                let stored=CacheRecord {
                    content_digest:prior.get("content_digest"),record_digest:prior.get("record_digest"),
                    envelope:prior.get::<_,String>("envelope").into_bytes(),availability:prior.get("availability"),
                };
                if cache_existing_only {
                    return replicate_available_cache(&self.blobs,&tenant,&verified,envelope,content,&stored);
                }
                if !stored.matches(&tenant,&verified,envelope) {return Err(Error::Conflict);}
                let existing = self.blobs.get(&tenant,verified.content_digest())?.ok_or(Error::Unavailable)?;
                if existing != content { return Err(Error::Digest); }
                return Ok(());
            }
            if cache_existing_only {return Err(Error::NotFound);}
            self.blobs.put(&tenant,verified.content_digest(),content)?;
            insert_record(transaction,&tenant,verified.evidence_id(),verified.content_digest(),verified.record_digest(),envelope,now)
        })?;
        Ok(verified)
    }

    /// Metadata is selected under FORCE RLS with the authenticated context.
    /// Content is decrypted and rehashed only after the transaction commits.
    pub fn retrieve(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        evidence_id: &str,
        trusted_keys: &[TrustedKey],
        now: DateTime<Utc>,
    ) -> Result<RetrievedEvidence> {
        self.retrieve_with_p256(identity, context, evidence_id, trusted_keys, now, true)
    }

    /// Retrieves and verifies evidence under an explicit operator P-256 policy.
    pub fn retrieve_with_p256(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        evidence_id: &str,
        trusted_keys: &[TrustedKey],
        now: DateTime<Utc>,
        p256_enabled: bool,
    ) -> Result<RetrievedEvidence> {
        let (tenant, digest, envelope, availability):
            (String, String, Vec<u8>, String) = identity.with_current(
            context,
            |_| Ok::<(), Error>(()),
            |tx, actor| {
                let row = tx
                    .query_opt(
                        "SELECT content_digest,envelope,availability FROM vrx_evidence.records WHERE tenant_id=$1 AND evidence_id=$2",
                        &[&actor.tenant(), &evidence_id],
                    )?
                    .ok_or(Error::NotFound)?;
                Ok((
                    actor.tenant().to_owned(),
                    row.get::<_, String>(0),
                    row.get::<_, String>(1).into_bytes(),
                    row.get::<_, String>(2),
                ))
            },
        )?;
        if availability == "UNAVAILABLE" {
            return Ok(RetrievedEvidence {
                envelope,
                content: None,
                freshness: Freshness::Unavailable,
            });
        }
        let record = serde_json::from_slice::<Value>(&envelope).map_err(|_| Error::Tampered)?;
        let payload = record.get("payload").ok_or(Error::Tampered)?;
        let observed_at = parse_time(payload, "observed_at")?;
        let expires_at = parse_time(payload, "expires_at")?;
        let Some(content) = self.blobs.get(&tenant, &digest)? else {
            return Ok(RetrievedEvidence {
                envelope,
                content: None,
                freshness: Freshness::Unavailable,
            });
        };
        let verified = VerifiedEvidence::verify_with_p256(
            &envelope,
            &content,
            &tenant,
            trusted_keys,
            p256_enabled,
        )?;
        if verified.content_digest != digest || verified.evidence_id != evidence_id {
            return Err(Error::Tampered);
        }
        Ok(RetrievedEvidence {
            envelope,
            content: Some(content),
            freshness: crate::freshness(observed_at, expires_at, now, true),
        })
    }

    /// Delete only content whose signed evidence expiry has elapsed. Tenant and
    /// record identity are re-read under the current authenticated identity
    /// before and during the one-way, append-only database transition. Physical
    /// deletion occurs only if no other AVAILABLE record references the same
    /// tenant content digest. A retry after a crash between retirement and
    /// deletion safely completes the object removal.
    pub fn expire(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        evidence_id: &str,
        trusted_keys: &[TrustedKey],
        now: DateTime<Utc>,
    ) -> Result<RetentionResult> {
        let (tenant, content_digest, record_digest, envelope, availability) = identity.with_current(
            context,
            |_| Ok::<(), Error>(()),
            |tx, actor| {
                let row = tx.query_opt(
                    "SELECT content_digest,record_digest,envelope,availability FROM vrx_evidence.records WHERE tenant_id=$1 AND evidence_id=$2",
                    &[&actor.tenant(), &evidence_id],
                )?.ok_or(Error::NotFound)?;
                Ok((
                    actor.tenant().to_owned(),
                    row.get::<_, String>(0),
                    row.get::<_, String>(1),
                    row.get::<_, String>(2).into_bytes(),
                    row.get::<_, String>(3),
                ))
            },
        )?;
        let facts = veraxiv_crypto::verify_envelope(
            &envelope,
            "evidence-record",
            &tenant,
            trusted_keys,
            true,
        )
        .map_err(|_| Error::Signature)?;
        let value = veraxiv_crypto::parse(&envelope).map_err(|_| Error::Malformed)?;
        let payload = value.get("payload").ok_or(Error::Malformed)?;
        let signed_evidence_id = payload["evidence_id"].as_str().ok_or(Error::Malformed)?;
        let signed_content_digest = payload["content_digest"].as_str().ok_or(Error::Malformed)?;
        let signed_expiry = parse_time(payload, "expires_at")?;
        let signed_record_digest = object_digest(
            "evidence-record",
            &canonicalize_value(payload).map_err(|_| Error::Malformed)?,
        )
        .map_err(|_| Error::Malformed)?;
        if signed_evidence_id != evidence_id
            || payload["tenant_id"].as_str() != Some(tenant.as_str())
            || signed_content_digest != content_digest
            || signed_record_digest != record_digest
            || facts.object_digest != record_digest
        {
            return Err(Error::Tampered);
        }
        if signed_expiry > now {
            return Err(Error::Conflict);
        }

        let (delete_object, deleted) = identity.with_current(
            context,
            |_| Ok::<(), Error>(()),
            |tx, actor| {
                if actor.tenant() != tenant {
                    return Err(Error::Identity);
                }
                let lock_key = object_lock_key(actor.tenant(), &content_digest);
                tx.query_one(
                    "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
                    &[&lock_key],
                )?;
                let row = tx.query_one(
                    "SELECT vrx_evidence.retire_expired_record($1,$2,$3)",
                    &[&evidence_id, &content_digest, &record_digest],
                )?;
                let delete_object = row.get::<_, bool>(0);
                let deleted = if delete_object {
                    self.blobs.delete_expired(actor.tenant(), &content_digest)?
                } else {
                    false
                };
                Ok((delete_object, deleted))
            },
        )?;
        Ok(if availability == "UNAVAILABLE" {
            RetentionResult::AlreadyUnavailable
        } else if delete_object && deleted {
            RetentionResult::Deleted
        } else if delete_object {
            RetentionResult::AlreadyUnavailable
        } else {
            RetentionResult::SharedContentRetained
        })
    }

    /// Retires a bounded set of expired evidence records for the tenant in a
    /// fresh authenticated context. Discovery is only a scheduling hint: each
    /// candidate is re-read and its signed envelope is verified by `expire`,
    /// and PostgreSQL rechecks the retention floor and every active legal hold
    /// in the one-way transition. A failed item stops the batch; previously
    /// completed items remain safe to retry because retirement is idempotent.
    pub fn expire_due_batch(
        &self,
        identity: &mut IdentityStore,
        context: &AuthenticatedContext,
        trusted_keys: &[TrustedKey],
        maximum: usize,
    ) -> Result<Vec<(String, RetentionResult)>> {
        if maximum == 0 || maximum > 100 {
            return Err(Error::Limit);
        }
        let candidates = identity.with_current(
            context,
            |_| Ok::<(), Error>(()),
            |tx, actor| {
                let rows = tx.query(
                    "SELECT r.evidence_id
                     FROM vrx_evidence.records r
                     LEFT JOIN vrx_evidence.retention_policies p ON p.tenant_id=r.tenant_id
                     WHERE r.tenant_id=$1 AND r.availability='AVAILABLE'
                       AND (r.envelope::jsonb #>> '{payload,expires_at}') ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{3}Z$'
                       AND (r.envelope::jsonb #>> '{payload,expires_at}') <= to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"')
                       AND to_timestamp(r.created_at/1000.0)+make_interval(secs=>COALESCE(p.minimum_retention_seconds,0)) <= clock_timestamp()
                       AND NOT EXISTS (
                         SELECT 1 FROM vrx_evidence.legal_hold_events h
                         WHERE h.tenant_id=r.tenant_id AND h.evidence_id=r.evidence_id AND h.operation='PLACED'
                           AND NOT EXISTS (
                             SELECT 1 FROM vrx_evidence.legal_hold_events released
                             WHERE released.tenant_id=h.tenant_id AND released.hold_id=h.hold_id
                               AND released.evidence_id=h.evidence_id AND released.operation='RELEASED'
                               AND released.revision>h.revision
                           )
                       )
                     ORDER BY r.envelope::jsonb #>> '{payload,expires_at}',r.evidence_id
                     LIMIT $2",
                    &[&actor.tenant(), &i64::try_from(maximum).map_err(|_| Error::Limit)?],
                )?;
                Ok(rows
                    .into_iter()
                    .map(|row| row.get::<_, String>(0))
                    .collect::<Vec<_>>())
            },
        )?;
        let now = Utc::now();
        candidates
            .into_iter()
            .map(|evidence_id| {
                let result = self.expire(identity, context, &evidence_id, trusted_keys, now)?;
                Ok((evidence_id, result))
            })
            .collect()
    }
}

fn object_lock_key(tenant: &str, content_digest: &str) -> String {
    format!("evidence-object:{tenant}:{content_digest}")
}

pub struct RetrievedEvidence {
    pub envelope: Vec<u8>,
    pub content: Option<Vec<u8>>,
    pub freshness: Freshness,
}

fn insert_record(
    tx: &mut Transaction<'_>,
    tenant: &str,
    evidence_id: &str,
    content_digest: &str,
    record_digest: &str,
    envelope: &[u8],
    now: DateTime<Utc>,
) -> Result<()> {
    let envelope = std::str::from_utf8(envelope).map_err(|_| Error::Malformed)?;
    tx.execute(
        "INSERT INTO vrx_evidence.records(tenant_id,evidence_id,content_digest,record_digest,envelope,availability,created_at) VALUES($1,$2,$3,$4,$5,'AVAILABLE',$6)",
        &[&tenant,&evidence_id,&content_digest,&record_digest,&envelope,&now.timestamp_millis()],
    )?;
    Ok(())
}

fn parse_time(payload: &Value, name: &str) -> Result<DateTime<Utc>> {
    payload[name]
        .as_str()
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
        .map(|value| value.with_timezone(&Utc))
        .ok_or(Error::Tampered)
}

#[cfg(test)]
mod cache_replication_tests {
    use super::*;
    struct Keys;
    impl crate::blob::TenantKeyProvider for Keys {
        fn key_for_tenant(&self, _: &str) -> Result<[u8; 32]> {
            Ok([173; 32])
        }
    }
    struct Fixture {
        root: std::path::PathBuf,
        blobs: crate::BlobStore,
        content: Vec<u8>,
        envelope: Vec<u8>,
        verified: VerifiedEvidence,
        stored: CacheRecord,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.root).unwrap();
        }
    }
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "vrx-replica-{}",
                veraxiv_identity::store::fresh_id().unwrap()
            ));
            let blobs = crate::BlobStore::open(&root, Arc::new(Keys)).unwrap();
            let content = br#"{"passed":true,"bounded":"synthetic-source-fact"}"#.to_vec();
            let (envelope, key) = crate::tests::signed_record(&content, "tenant-a");
            let verified =
                VerifiedEvidence::verify(&envelope, &content, "tenant-a", &[key]).unwrap();
            let stored = CacheRecord {
                content_digest: verified.content_digest().into(),
                record_digest: verified.record_digest().into(),
                envelope: envelope.clone(),
                availability: "AVAILABLE".into(),
            };
            Self {
                root,
                blobs,
                content,
                envelope,
                verified,
                stored,
            }
        }
        fn copy(&self) -> Result<()> {
            replicate_available_cache(
                &self.blobs,
                "tenant-a",
                &self.verified,
                &self.envelope,
                &self.content,
                &self.stored,
            )
        }
    }
    #[test]
    fn cache_replication_copies_actual_signed_content_into_encrypted_owner_cache() {
        let f = Fixture::new();
        f.copy().unwrap();
        assert_eq!(
            f.blobs
                .get("tenant-a", f.verified.content_digest())
                .unwrap()
                .unwrap(),
            f.content
        );
        let mut files = vec![];
        fn walk(p: &std::path::Path, out: &mut Vec<Vec<u8>>) {
            for e in std::fs::read_dir(p).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, out)
                } else {
                    out.push(std::fs::read(p).unwrap())
                }
            }
        }
        walk(&f.root, &mut files);
        assert_eq!(files.len(), 1);
        assert!(
            !files[0]
                .windows(f.content.len())
                .any(|part| part == f.content)
        );
    }
    #[test]
    fn cache_replication_repeated_exact_copy_preserves_existing_ciphertext() {
        let f = Fixture::new();
        f.copy().unwrap();
        fn bytes(p: &std::path::Path) -> Vec<u8> {
            for e in std::fs::read_dir(p).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    let b = bytes(&p);
                    if !b.is_empty() {
                        return b;
                    }
                } else {
                    return std::fs::read(p).unwrap();
                }
            }
            vec![]
        }
        let before = bytes(&f.root);
        f.copy().unwrap();
        assert_eq!(bytes(&f.root), before);
    }
    #[test]
    fn cache_replication_unavailable_metadata_cannot_recreate_content() {
        let mut f = Fixture::new();
        for state in ["DELETED", "UNAVAILABLE", "EXPIRED", ""] {
            f.stored.availability = state.into();
            assert!(f.copy().is_err());
            assert!(
                f.blobs
                    .get("tenant-a", f.verified.content_digest())
                    .unwrap()
                    .is_none()
            );
        }
    }
    #[test]
    fn cache_replication_substituted_digest_or_signed_record_is_refused() {
        let mut f = Fixture::new();
        let old = f.stored.content_digest.clone();
        f.stored.content_digest = format!("sha256:{}", "a".repeat(64));
        assert!(f.copy().is_err());
        f.stored.content_digest = old;
        f.stored.record_digest = format!("sha256:{}", "a".repeat(64));
        assert!(f.copy().is_err());
        f.stored.record_digest = f.verified.record_digest().into();
        f.stored.envelope.push(b' ');
        assert!(f.copy().is_err());
        assert!(
            f.blobs
                .get("tenant-a", f.verified.content_digest())
                .unwrap()
                .is_none()
        );
    }
    #[test]
    fn cache_replication_foreign_tenant_or_changed_plaintext_is_refused() {
        let f = Fixture::new();
        assert!(
            replicate_available_cache(
                &f.blobs,
                "tenant-b",
                &f.verified,
                &f.envelope,
                &f.content,
                &f.stored
            )
            .is_err()
        );
        assert!(
            replicate_available_cache(
                &f.blobs,
                "tenant-a",
                &f.verified,
                &f.envelope,
                b"changed",
                &f.stored
            )
            .is_err()
        );
        assert!(
            f.blobs
                .get("tenant-a", f.verified.content_digest())
                .unwrap()
                .is_none()
        );
    }
    #[test]
    fn cache_replication_preserves_read_only_custodian_boundary() {
        let f = Fixture::new();
        let reader = crate::BlobStore::open_read_only(&f.root, Arc::new(Keys)).unwrap();
        assert!(
            replicate_available_cache(
                &reader,
                "tenant-a",
                &f.verified,
                &f.envelope,
                &f.content,
                &f.stored
            )
            .is_err()
        );
        assert!(
            f.blobs
                .get("tenant-a", f.verified.content_digest())
                .unwrap()
                .is_none()
        );
        f.copy().unwrap();
        replicate_available_cache(
            &reader,
            "tenant-a",
            &f.verified,
            &f.envelope,
            &f.content,
            &f.stored,
        )
        .unwrap();
    }
}
