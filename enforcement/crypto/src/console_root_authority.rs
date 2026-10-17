//! Root/ownership lineage facts. Current directory/selection binding is still
//! required by consumers; no envelope chooses its own trusted public keys.
use crate::{Error, Result, TrustedKey};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;
pub const MAX_TRANSFERS: usize = 64;
pub const MAX_CHAIN_BYTES: usize = 262_144;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Chain {
    bootstrap: Value,
    transfers: Vec<Value>,
}
pub struct Authority {
    pub tenant_id: String,
    pub principal_id: String,
    pub organization_id: String,
    pub identity_issuer: String,
    pub identity_subject: String,
    pub identity_generation: u64,
    pub ordinal: u64,
    pub digest: String,
    pub issued_at: DateTime<Utc>,
}
pub fn parse_trust(raw: &[u8], tenant: &str) -> Result<(Vec<TrustedKey>, bool)> {
    let (keys, p256) = crate::console_access_witness::parse_trust_for_kinds(
        raw,
        tenant,
        &[
            crate::console_root_witness::KIND,
            crate::console_ownership_witness::KIND,
        ],
    )?;
    if !keys
        .iter()
        .any(|key| key.kind == crate::console_root_witness::KIND)
    {
        return Err(Error::Trust);
    }
    Ok((keys, p256))
}
/// The private bootstrap installer shares the configured lineage history, but
/// must select only bootstrap keys for its distinct signature domain.
pub fn bootstrap_trust(raw: &[u8], tenant: &str) -> Result<(Vec<TrustedKey>, bool)> {
    let (keys, p256) = parse_trust(raw, tenant)?;
    Ok((
        keys.into_iter()
            .filter(|key| key.kind == crate::console_root_witness::KIND)
            .collect(),
        p256,
    ))
}
/// Construct the next complete lineage and verify its predecessor before a
/// caller persists it. This does not select the chain or authorize a mutation.
pub fn append(
    raw: &[u8],
    accepted: &[u8],
    tenant: &str,
    keys: &[TrustedKey],
    p256: bool,
    now: DateTime<Utc>,
) -> Result<Vec<u8>> {
    let current = verify(raw, tenant, keys, p256, now)?;
    if current.ordinal >= MAX_TRANSFERS as u64 {
        return Err(Error::Limit);
    }
    let value = crate::parse(raw)?;
    let mut chain = if value.get("payload").is_some() {
        Chain {
            bootstrap: value,
            transfers: Vec::new(),
        }
    } else {
        serde_json::from_value(value).map_err(|_| Error::Schema)?
    };
    chain.transfers.push(crate::parse(accepted)?);
    let next =
        canonical(&serde_json::json!({"bootstrap":chain.bootstrap,"transfers":chain.transfers}))?;
    let authority = verify(&next, tenant, keys, p256, now)?;
    if authority.ordinal != current.ordinal + 1 {
        return Err(Error::Trust);
    }
    Ok(next)
}
fn canonical(value: &Value) -> Result<Vec<u8>> {
    crate::canonicalize_value(value)
}
pub fn verify(
    raw: &[u8],
    tenant: &str,
    keys: &[TrustedKey],
    p256: bool,
    now: DateTime<Utc>,
) -> Result<Authority> {
    if raw.len() > MAX_CHAIN_BYTES {
        return Err(Error::Limit);
    }
    let value = crate::parse(raw)?;
    let (bootstrap, transfers) = if value.get("payload").is_some() {
        (value.clone(), Vec::new())
    } else {
        let chain: Chain = serde_json::from_value(value.clone()).map_err(|_| Error::Schema)?;
        if chain.transfers.is_empty() || chain.transfers.len() > MAX_TRANSFERS {
            return Err(Error::Limit);
        }
        (chain.bootstrap, chain.transfers)
    };
    if keys.iter().any(|key| {
        key.kind != crate::console_root_witness::KIND
            && key.kind != crate::console_ownership_witness::KIND
    }) {
        return Err(Error::Trust);
    }
    let bootstrap_keys: Vec<TrustedKey> = keys
        .iter()
        .filter(|key| key.kind == crate::console_root_witness::KIND)
        .cloned()
        .collect();
    let transfer_keys: Vec<TrustedKey> = keys
        .iter()
        .filter(|key| key.kind == crate::console_ownership_witness::KIND)
        .cloned()
        .collect();
    let root = crate::console_root_witness::verify(
        &canonical(&bootstrap)?,
        tenant,
        &bootstrap_keys,
        p256,
    )?;
    let issued = DateTime::parse_from_rfc3339(&root.issued_at)
        .map_err(|_| Error::Metadata)?
        .with_timezone(&Utc);
    if issued > now {
        return Err(Error::Issuance);
    }
    let mut authority = Authority {
        tenant_id: root.tenant_id,
        principal_id: root.principal_id,
        organization_id: root.organization_id,
        identity_issuer: root.identity_issuer,
        identity_subject: root.identity_subject,
        identity_generation: root.identity_generation,
        ordinal: 0,
        digest: crate::raw_digest(&canonical(&bootstrap)?),
        issued_at: issued,
    };
    let mut prefix = Vec::<Value>::new();
    let mut events = std::collections::HashSet::new();
    for envelope in transfers {
        let transfer = crate::console_ownership_witness::verify(
            &canonical(&envelope)?,
            tenant,
            &transfer_keys,
            p256,
        )?;
        let issued = DateTime::parse_from_rfc3339(&transfer.issued_at)
            .map_err(|_| Error::Metadata)?
            .with_timezone(&Utc);
        if transfer.operation != crate::console_ownership_witness::Change::Accept
            || transfer.owner_principal_id != authority.principal_id
            || transfer.owner_identity_issuer != authority.identity_issuer
            || transfer.owner_identity_subject != authority.identity_subject
            || transfer.proposal.expected_root_digest != authority.digest
            || transfer.previous_ordinal != authority.ordinal
            || transfer.ordinal != authority.ordinal + 1
            || transfer.previous_generation < authority.identity_generation
            || issued < authority.issued_at
            || issued > now
            || !events.insert(transfer.event_id.clone())
        {
            return Err(Error::Trust);
        }
        authority.principal_id = transfer.proposal.target_principal_id;
        authority.organization_id = transfer.target_organization_id;
        authority.identity_issuer = transfer.proposal.target_identity_issuer;
        authority.identity_subject = transfer.proposal.target_identity_subject;
        authority.identity_generation = transfer.identity_generation;
        authority.ordinal = transfer.ordinal;
        authority.issued_at = issued;
        prefix.push(envelope);
        authority.digest = crate::raw_digest(&canonical(
            &serde_json::json!({"bootstrap":bootstrap,"transfers":prefix}),
        )?);
    }
    Ok(authority)
}
