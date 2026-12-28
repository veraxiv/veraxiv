//! Administrative witness facts. A valid witness alone grants no permission.
//! Live consumers must also bind exact epoch metadata/current directory state.
use crate::console_access::{MAX_ROLE_LIFETIME_SECONDS, RequestedRole, uuid};
use crate::{Algorithm, Error, LocalSecret, Result, TrustedKey};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
pub const KIND: &str = "console-access-change";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireKey {
    tenant_id: String,
    issuer: String,
    kind: String,
    key_id: String,
    algorithm: Algorithm,
    public_key: String,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    retired_at: Option<DateTime<Utc>>,
    invalid_from: Option<DateTime<Utc>>,
    entire_history_invalid: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireTrust {
    tenant_id: String,
    p256_enabled: bool,
    keys: Vec<WireKey>,
}
/// Parse operator-owned public history. Never call this on a proof attachment.
pub fn parse_trust(raw: &[u8], tenant: &str) -> Result<(Vec<TrustedKey>, bool)> {
    parse_trust_for_kind(raw, tenant, KIND)
}
pub(crate) fn parse_trust_for_kind(
    raw: &[u8],
    tenant: &str,
    kind: &str,
) -> Result<(Vec<TrustedKey>, bool)> {
    let (keys, p256) = parse_trust_keys(raw, tenant)?;
    validate_keys_for_kind(&keys, tenant, kind)?;
    Ok((keys, p256))
}
pub(crate) fn parse_trust_for_kinds(
    raw: &[u8],
    tenant: &str,
    kinds: &[&str],
) -> Result<(Vec<TrustedKey>, bool)> {
    if kinds.is_empty()
        || kinds.len() > 5
        || kinds.iter().collect::<HashSet<_>>().len() != kinds.len()
    {
        return Err(Error::Trust);
    }
    let (keys, p256) = parse_trust_keys(raw, tenant)?;
    if keys.iter().any(|key| !kinds.contains(&key.kind.as_str())) {
        return Err(Error::Trust);
    }
    for kind in kinds {
        let group: Vec<TrustedKey> = keys
            .iter()
            .filter(|key| key.kind == *kind)
            .cloned()
            .collect();
        if !group.is_empty() {
            validate_keys_for_kind(&group, tenant, kind)?;
        }
    }
    Ok((keys, p256))
}
fn parse_trust_keys(raw: &[u8], tenant: &str) -> Result<(Vec<TrustedKey>, bool)> {
    if raw.len() > 262_144 {
        return Err(Error::Limit);
    }
    let trust: WireTrust = serde_json::from_value(crate::parse(raw)?).map_err(|_| Error::Trust)?;
    if trust.tenant_id != tenant || trust.keys.is_empty() || trust.keys.len() > 128 {
        return Err(Error::Trust);
    }
    let mut keys = Vec::with_capacity(trust.keys.len());
    for key in trust.keys {
        let public_key = URL_SAFE_NO_PAD
            .decode(&key.public_key)
            .map_err(|_| Error::Key)?;
        if URL_SAFE_NO_PAD.encode(&public_key) != key.public_key {
            return Err(Error::Key);
        }
        keys.push(TrustedKey {
            tenant_id: key.tenant_id,
            issuer: key.issuer,
            kind: key.kind,
            key_id: key.key_id,
            algorithm: key.algorithm,
            public_key,
            not_before: key.not_before,
            not_after: key.not_after,
            retired_at: key.retired_at,
            invalid_from: key.invalid_from,
            entire_history_invalid: key.entire_history_invalid,
        });
    }
    Ok((keys, trust.p256_enabled))
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Epoch {
    pub tenant_id: String,
    pub grant_id: String,
    pub principal_id: String,
    pub role: RequestedRole,
    pub ordinal: u64,
    pub status: String,
    pub grantor_principal_id: String,
    pub issued_at: String,
    pub expires_at: String,
    pub request_digest: String,
    pub origin_witness: serde_json::Value,
}
impl Epoch {
    /// Signature + exact immutable row binding + current epoch expiry. Caller
    /// still owns current human/membership/tenant checks and mutation row locks.
    pub fn current_role(
        &self,
        tenant: &str,
        principal: &str,
        keys: &[TrustedKey],
        p256_enabled: bool,
        now: DateTime<Utc>,
    ) -> Result<Option<RequestedRole>> {
        if self.tenant_id != tenant
            || self.principal_id != principal
            || !identifier(principal)
            || !uuid(&self.grant_id)
            || self.status != "active"
        {
            return Err(Error::Trust);
        }
        let raw = crate::canonicalize_value(&self.origin_witness)?;
        let witness = verify(&raw, tenant, keys, p256_enabled)?;
        if witness.operation != Change::Grant
            || witness.next_grant != self.grant_id
            || witness.target_principal_id != self.principal_id
            || witness.role != self.role
            || witness.grant_ordinal != self.ordinal
            || witness.actor_principal_id != self.grantor_principal_id
            || witness.issued_at != self.issued_at
            || witness.grant_expires_at.as_deref() != Some(self.expires_at.as_str())
            || witness.request_digest != self.request_digest
            || time(&self.issued_at)? > now
        {
            return Err(Error::Trust);
        }
        Ok((time(&self.expires_at)? > now).then_some(self.role))
    }
}
#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Change {
    Grant,
    Revoke,
    Expire,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Witness {
    pub schema_version: String,
    pub kind: String,
    pub tenant_id: String,
    pub issuer: String,
    pub key_id: String,
    pub algorithm: Algorithm,
    pub issued_at: String,
    pub event_id: String,
    pub actor_principal_id: String,
    pub target_principal_id: String,
    pub role: RequestedRole,
    pub operation: Change,
    pub previous_grant: String,
    pub next_grant: String,
    pub grant_ordinal: u64,
    pub grant_expires_at: Option<String>,
    pub request_digest: String,
    pub authentication_issuer: String,
    pub authentication_time: String,
    pub authentication_valid_until: String,
    pub authentication_tag: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload: Witness,
    signature: String,
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}
fn digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|value| {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}
fn time(value: &str) -> Result<DateTime<Utc>> {
    if value.len() != 24 || !value.ends_with('Z') || value.as_bytes()[19] != b'.' {
        return Err(Error::Metadata);
    }
    DateTime::parse_from_rfc3339(value)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|_| Error::Metadata)
}
impl Witness {
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != "1.0"
            || self.kind != KIND
            || !identifier(&self.tenant_id)
            || !identifier(&self.issuer)
            || !identifier(&self.key_id)
            || !uuid(&self.event_id)
            || !identifier(&self.actor_principal_id)
            || !identifier(&self.target_principal_id)
            || !digest(&self.request_digest)
            || !digest(&self.authentication_tag)
            || !self.authentication_issuer.starts_with("https://")
            || self.authentication_issuer.len() > 2048
            || self.grant_ordinal > 9_007_199_254_740_991
            || !(self.previous_grant == "NONE"
                || self.previous_grant == "LEGACY"
                || uuid(&self.previous_grant))
            || !(self.next_grant == "NONE" || uuid(&self.next_grant))
        {
            return Err(Error::Schema);
        }
        let issued = time(&self.issued_at)?;
        let authenticated = time(&self.authentication_time)?;
        let deadline = time(&self.authentication_valid_until)?;
        if authenticated > issued
            || deadline <= issued
            || deadline
                .signed_duration_since(authenticated)
                .num_milliseconds()
                > 900_000
        {
            return Err(Error::Issuance);
        }
        match self.operation {
            Change::Grant => {
                if !uuid(&self.next_grant) || self.grant_ordinal == 0 {
                    return Err(Error::Schema);
                }
                let expiry = time(self.grant_expires_at.as_ref().ok_or(Error::Schema)?)?;
                let age = expiry.signed_duration_since(issued).num_milliseconds();
                if !(30_000..=MAX_ROLE_LIFETIME_SECONDS * 1000).contains(&age) {
                    return Err(Error::Issuance);
                }
            }
            Change::Revoke | Change::Expire => {
                if self.next_grant != "NONE" || self.previous_grant == "NONE" {
                    return Err(Error::Schema);
                }
                if self.previous_grant == "LEGACY" {
                    if self.operation == Change::Expire
                        || self.grant_ordinal != 0
                        || self.grant_expires_at.is_some()
                    {
                        return Err(Error::Schema);
                    }
                } else {
                    if self.grant_ordinal == 0 {
                        return Err(Error::Schema);
                    }
                    let expiry = time(self.grant_expires_at.as_ref().ok_or(Error::Schema)?)?;
                    if self.operation == Change::Expire && expiry > issued {
                        return Err(Error::Issuance);
                    }
                }
            }
        }
        Ok(())
    }
}
fn message(payload: &Witness) -> Result<Vec<u8>> {
    payload.validate()?;
    let mut bytes = b"veraxiv:console-access-change:v1\0".to_vec();
    bytes.extend(crate::canonicalize_value(
        &serde_json::to_value(payload).map_err(|_| Error::Schema)?,
    )?);
    Ok(bytes)
}
/// Dedicated administrative signer. Keep this capability inside the native
/// authority process; it must never be exposed as a caller-payload signing API.
pub struct WitnessSigner {
    secret: Option<LocalSecret>,
    backend: Option<Box<dyn crate::signing::P256SigningBackend>>,
    key: TrustedKey,
}
impl WitnessSigner {
    /// Seed bytes are read from an owner-only native authority file. They are
    /// never accepted in a role request, control API or browser configuration.
    pub fn from_secret_bytes(seed: &[u8], key: TrustedKey, p256_enabled: bool) -> Result<Self> {
        let seed: &[u8; 32] = seed.try_into().map_err(|_| Error::Key)?;
        let secret = match key.algorithm {
            Algorithm::Ed25519 => LocalSecret::Ed25519(ed25519_dalek::SigningKey::from_bytes(seed)),
            Algorithm::P256 => LocalSecret::P256(
                p256::ecdsa::SigningKey::from_bytes(seed.into()).map_err(|_| Error::Key)?,
            ),
        };
        Self::new(secret, key, p256_enabled)
    }
    pub fn new(secret: LocalSecret, key: TrustedKey, p256_enabled: bool) -> Result<Self> {
        validate_keys(std::slice::from_ref(&key), &key.tenant_id)?;
        let matches = match &secret {
            LocalSecret::Ed25519(secret) => {
                key.algorithm == Algorithm::Ed25519
                    && secret.verifying_key().as_bytes().as_slice() == key.public_key
            }
            LocalSecret::P256(secret) => {
                p256_enabled
                    && key.algorithm == Algorithm::P256
                    && secret.verifying_key().to_encoded_point(false).as_bytes() == key.public_key
            }
        };
        if !matches {
            return Err(Error::Key);
        }
        Ok(Self {
            secret: Some(secret),
            backend: None,
            key,
        })
    }
    pub fn from_backend(
        backend: Box<dyn crate::signing::P256SigningBackend>,
        key: TrustedKey,
        p256_enabled: bool,
    ) -> Result<Self> {
        validate_keys(std::slice::from_ref(&key), &key.tenant_id)?;
        crate::signing::validate_witness_key(&key, p256_enabled)?;
        if key.algorithm != Algorithm::P256 {
            return Err(Error::Algorithm);
        }
        Ok(Self {
            secret: None,
            backend: Some(backend),
            key,
        })
    }
    pub fn trusted_key(&self) -> &TrustedKey {
        &self.key
    }
    /// `now` comes from the native transaction owner. Backdated, wrong-purpose
    /// and wrong-tenant payloads cannot be signed with this capability.
    pub fn sign(&self, payload: &Witness, now: DateTime<Utc>) -> Result<Vec<u8>> {
        if payload.tenant_id != self.key.tenant_id
            || payload.issuer != self.key.issuer
            || payload.key_id != self.key.key_id
            || payload.algorithm != self.key.algorithm
            || time(&payload.issued_at)? != now
        {
            return Err(Error::Metadata);
        }
        self.key.issuance(now)?;
        let bytes = message(payload)?;
        use ed25519_dalek::Signer;
        let signature = match (&self.secret, &self.backend) {
            (Some(LocalSecret::Ed25519(secret)), None) => secret.sign(&bytes).to_bytes().to_vec(),
            (Some(LocalSecret::P256(secret)), None) => {
                let signature: p256::ecdsa::Signature = secret.sign(&bytes);
                signature
                    .normalize_s()
                    .unwrap_or(signature)
                    .to_bytes()
                    .to_vec()
            }
            (None, Some(backend)) => {
                crate::signing::sign_p256_message(backend.as_ref(), &self.key, &bytes, now, true)?
            }
            _ => return Err(Error::Key),
        };
        crate::canonicalize_value(&serde_json::json!({"payload":payload,
            "signature":URL_SAFE_NO_PAD.encode(signature)}))
    }
}
fn validate_keys(keys: &[TrustedKey], tenant: &str) -> Result<()> {
    validate_keys_for_kind(keys, tenant, KIND)
}
pub(crate) fn validate_keys_for_kind(keys: &[TrustedKey], tenant: &str, kind: &str) -> Result<()> {
    if ![
        KIND,
        crate::connection_configuration_witness::KIND,
        crate::credential_configuration_witness::KIND,
        "operation-pack",
        crate::operation_configuration_witness::KIND,
        crate::runtime_configuration_witness::KIND,
        crate::approval_channel_binding_witness::KIND,
        crate::console_root_witness::KIND,
        crate::membership_invitation_witness::KIND,
        crate::console_ownership_witness::KIND,
        crate::fleet_policy_installation::KIND,
        crate::organization_retirement_witness::KIND,
        crate::billing_account_binding::KIND,
        crate::billing_portal_authorization::KIND,
        crate::billing_checkout_authorization::KIND,
        crate::billing_checkout_read_authorization::KIND,
        crate::billing_checkout_observation_witness::KIND,
        crate::billing_checkout_binding_witness::KIND,
        crate::billing_checkout_resolution_witness::KIND,
        crate::billing_financial_observation::KIND,
        crate::billing_financial_qualification::KIND,
    ]
    .contains(&kind)
    {
        return Err(Error::Domain);
    }
    if !identifier(tenant) || keys.is_empty() || keys.len() > 128 {
        return Err(Error::Trust);
    }
    let mut seen = HashSet::new();
    for key in keys {
        if key.kind != kind
            || key.tenant_id != tenant
            || !identifier(&key.issuer)
            || !identifier(&key.key_id)
            || !seen.insert((&key.issuer, &key.key_id))
            || key.not_before >= key.not_after
            || [key.retired_at, key.invalid_from]
                .into_iter()
                .flatten()
                .any(|value| value < key.not_before || value >= key.not_after)
        {
            return Err(Error::Trust);
        }
    }
    Ok(())
}
/// Trust history is supplied by the operator, never an envelope. This separate
/// administrative domain is deliberately not a managed-action KINDS member.
pub fn verify(
    raw: &[u8],
    tenant: &str,
    keys: &[TrustedKey],
    p256_enabled: bool,
) -> Result<Witness> {
    if raw.len() > 16_384 || !identifier(tenant) || keys.is_empty() || keys.len() > 128 {
        return Err(Error::Trust);
    }
    let value = crate::parse(raw)?;
    let fields = value
        .get("payload")
        .and_then(|value| value.as_object())
        .ok_or(Error::Schema)?;
    if fields.len() != 21 || !fields.contains_key("grant_expires_at") {
        return Err(Error::Schema);
    }
    let envelope: Envelope = serde_json::from_value(value).map_err(|_| Error::Schema)?;
    envelope.payload.validate()?;
    if envelope.payload.tenant_id != tenant {
        return Err(Error::Trust);
    }
    validate_keys(keys, tenant)?;
    let key = keys
        .iter()
        .find(|key| key.key_id == envelope.payload.key_id && key.issuer == envelope.payload.issuer)
        .ok_or(Error::Trust)?;
    if key.algorithm != envelope.payload.algorithm {
        return Err(Error::Algorithm);
    }
    key.issuance(time(&envelope.payload.issued_at)?)?;
    let signature = URL_SAFE_NO_PAD
        .decode(&envelope.signature)
        .map_err(|_| Error::Encoding)?;
    if signature.len() != 64 || URL_SAFE_NO_PAD.encode(&signature) != envelope.signature {
        return Err(Error::Encoding);
    }
    let bytes = message(&envelope.payload)?;
    match key.algorithm {
        Algorithm::Ed25519 => {
            let raw: [u8; 32] = key
                .public_key
                .as_slice()
                .try_into()
                .map_err(|_| Error::Key)?;
            let key = ed25519_dalek::VerifyingKey::from_bytes(&raw).map_err(|_| Error::Key)?;
            let signature =
                ed25519_dalek::Signature::from_slice(&signature).map_err(|_| Error::Signature)?;
            key.verify_strict(&bytes, &signature)
                .map_err(|_| Error::Signature)?;
        }
        Algorithm::P256 => {
            use p256::ecdsa::signature::Verifier;
            if !p256_enabled {
                return Err(Error::Algorithm);
            }
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&key.public_key)
                .map_err(|_| Error::Key)?;
            let signature =
                p256::ecdsa::Signature::from_slice(&signature).map_err(|_| Error::Signature)?;
            if signature.normalize_s().is_some() {
                return Err(Error::Signature);
            }
            key.verify(&bytes, &signature)
                .map_err(|_| Error::Signature)?;
        }
    }
    Ok(envelope.payload)
}
