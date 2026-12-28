//! Two original-party ownership statements. Current selection and the entire
//! root lineage must be checked separately before assigning any fixed roles.
use crate::console_ownership::{Acceptance, Proposal};
use crate::{Algorithm, Error, LocalSecret, Result, TrustedKey};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
pub const KIND: &str = "console-ownership-transfer";
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Change {
    Propose,
    Accept,
}
#[derive(Serialize, Deserialize)]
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
    pub operation: Change,
    pub owner_principal_id: String,
    pub owner_identity_issuer: String,
    pub owner_identity_subject: String,
    pub target_organization_id: String,
    pub previous_generation: u64,
    pub identity_generation: u64,
    pub previous_ordinal: u64,
    pub ordinal: u64,
    pub request_digest: String,
    pub authentication_issuer: String,
    pub authentication_subject: String,
    pub authentication_time: String,
    pub authentication_valid_until: String,
    pub authentication_tag: String,
    pub proposal: Proposal,
    pub acceptance: Option<Acceptance>,
    pub approval: Option<serde_json::Value>,
}
impl Witness {
    pub fn validate(&self) -> Result<()> {
        self.proposal.validate()?;
        if self.schema_version != "1.0"
            || self.kind != KIND
            || self.tenant_id != self.proposal.tenant_id
            || ![
                &self.issuer,
                &self.key_id,
                &self.event_id,
                &self.owner_principal_id,
                &self.target_organization_id,
            ]
            .iter()
            .all(|value| id(value))
            || self.owner_principal_id == self.proposal.target_principal_id
            || !crate::membership_invitation::valid_issuer(&self.owner_identity_issuer)
            || self.owner_identity_subject.is_empty()
            || self.owner_identity_subject.len() > 512
            || self.owner_identity_subject.chars().any(char::is_control)
            || !digest(&self.request_digest)
            || !digest(&self.authentication_tag)
            || self.previous_generation != self.proposal.expected_generation
            || self.previous_ordinal != self.proposal.expected_root_ordinal
            || self.identity_generation
                != self.previous_generation + u64::from(self.operation == Change::Accept)
            || self.ordinal != self.previous_ordinal + u64::from(self.operation == Change::Accept)
        {
            return Err(Error::Schema);
        }
        let issued = time(&self.issued_at)?;
        let authenticated = time(&self.authentication_time)?;
        let deadline = time(&self.authentication_valid_until)?;
        if authenticated > issued
            || deadline <= issued
            || deadline.signed_duration_since(authenticated).num_seconds() > 900
        {
            return Err(Error::Issuance);
        }
        let request = match self.operation {
            Change::Propose => {
                if self.acceptance.is_some()
                    || self.approval.is_some()
                    || self.authentication_issuer != self.owner_identity_issuer
                    || self.authentication_subject != self.owner_identity_subject
                {
                    return Err(Error::Trust);
                }
                serde_json::to_value(&self.proposal).map_err(|_| Error::Schema)?
            }
            Change::Accept => {
                let request = self.acceptance.as_ref().ok_or(Error::Schema)?;
                request.validate()?;
                if self.approval.is_none()
                    || request.tenant_id != self.tenant_id
                    || request.transfer_id != self.proposal.transfer_id
                    || self.authentication_issuer != self.proposal.target_identity_issuer
                    || self.authentication_subject != self.proposal.target_identity_subject
                {
                    return Err(Error::Trust);
                }
                serde_json::to_value(request).map_err(|_| Error::Schema)?
            }
        };
        if self.request_digest != crate::raw_digest(&crate::canonicalize_value(&request)?) {
            return Err(Error::Metadata);
        }
        Ok(())
    }
}
fn message(witness: &Witness) -> Result<Vec<u8>> {
    witness.validate()?;
    let mut bytes = b"veraxiv:console-ownership-transfer:v1\0".to_vec();
    bytes.extend(crate::canonicalize_value(
        &serde_json::to_value(witness).map_err(|_| Error::Schema)?,
    )?);
    Ok(bytes)
}
fn id(value: &str) -> bool {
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
    if value.len() != 24 || !value.ends_with(".000Z") {
        return Err(Error::Metadata);
    }
    DateTime::parse_from_rfc3339(value)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|_| Error::Metadata)
}
pub fn parse_trust(raw: &[u8], tenant: &str) -> Result<(Vec<TrustedKey>, bool)> {
    crate::console_access_witness::parse_trust_for_kind(raw, tenant, KIND)
}
pub struct WitnessSigner {
    secret: Option<LocalSecret>,
    backend: Option<Box<dyn crate::signing::P256SigningBackend>>,
    key: TrustedKey,
}
impl WitnessSigner {
    pub fn from_secret_bytes(seed: &[u8], key: TrustedKey, p256: bool) -> Result<Self> {
        crate::console_access_witness::validate_keys_for_kind(
            std::slice::from_ref(&key),
            &key.tenant_id,
            KIND,
        )?;
        let seed: &[u8; 32] = seed.try_into().map_err(|_| Error::Key)?;
        let secret = match key.algorithm {
            Algorithm::Ed25519 => LocalSecret::Ed25519(ed25519_dalek::SigningKey::from_bytes(seed)),
            Algorithm::P256 if p256 => LocalSecret::P256(
                p256::ecdsa::SigningKey::from_bytes(seed.into()).map_err(|_| Error::Key)?,
            ),
            _ => return Err(Error::Algorithm),
        };
        let public = match &secret {
            LocalSecret::Ed25519(secret) => secret.verifying_key().as_bytes().to_vec(),
            LocalSecret::P256(secret) => secret
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
        };
        if public != key.public_key {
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
        crate::console_access_witness::validate_keys_for_kind(
            std::slice::from_ref(&key),
            &key.tenant_id,
            KIND,
        )?;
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
    pub fn sign(&self, witness: &Witness, now: DateTime<Utc>) -> Result<Vec<u8>> {
        if witness.tenant_id != self.key.tenant_id
            || witness.issuer != self.key.issuer
            || witness.key_id != self.key.key_id
            || witness.algorithm != self.key.algorithm
            || time(&witness.issued_at)? != now
        {
            return Err(Error::Metadata);
        }
        self.key.issuance(now)?;
        let bytes = message(witness)?;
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
        crate::canonicalize_value(
            &serde_json::json!({"payload":witness,"signature":URL_SAFE_NO_PAD.encode(signature)}),
        )
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload: Witness,
    signature: String,
}
fn verify_signature(raw: &[u8], tenant: &str, keys: &[TrustedKey], p256: bool) -> Result<Witness> {
    if raw.len() > 65536 {
        return Err(Error::Limit);
    }
    crate::console_access_witness::validate_keys_for_kind(keys, tenant, KIND)?;
    let envelope: Envelope =
        serde_json::from_value(crate::parse(raw)?).map_err(|_| Error::Schema)?;
    envelope.payload.validate()?;
    if envelope.payload.tenant_id != tenant {
        return Err(Error::Trust);
    }
    let key = keys
        .iter()
        .find(|key| key.issuer == envelope.payload.issuer && key.key_id == envelope.payload.key_id)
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
            let public: &[u8; 32] = key
                .public_key
                .as_slice()
                .try_into()
                .map_err(|_| Error::Key)?;
            let public = ed25519_dalek::VerifyingKey::from_bytes(public).map_err(|_| Error::Key)?;
            let signature =
                ed25519_dalek::Signature::from_slice(&signature).map_err(|_| Error::Signature)?;
            public
                .verify_strict(&bytes, &signature)
                .map_err(|_| Error::Signature)?;
        }
        Algorithm::P256 => {
            if !p256 {
                return Err(Error::Algorithm);
            }
            use p256::ecdsa::signature::Verifier;
            let public = p256::ecdsa::VerifyingKey::from_sec1_bytes(&key.public_key)
                .map_err(|_| Error::Key)?;
            let signature =
                p256::ecdsa::Signature::from_slice(&signature).map_err(|_| Error::Signature)?;
            if signature.normalize_s().is_some() {
                return Err(Error::Signature);
            }
            public
                .verify(&bytes, &signature)
                .map_err(|_| Error::Signature)?;
        }
    }
    Ok(envelope.payload)
}

pub fn verify(raw: &[u8], tenant: &str, keys: &[TrustedKey], p256: bool) -> Result<Witness> {
    let fact = verify_signature(raw, tenant, keys, p256)?;
    if fact.operation == Change::Accept {
        let approval = fact.approval.as_ref().ok_or(Error::Schema)?;
        let bytes = crate::canonicalize_value(approval)?;
        let original = verify_signature(&bytes, tenant, keys, p256)?;
        if original.operation != Change::Propose
            || original.approval.is_some()
            || original.owner_principal_id != fact.owner_principal_id
            || original.owner_identity_issuer != fact.owner_identity_issuer
            || original.owner_identity_subject != fact.owner_identity_subject
            || original.target_organization_id != fact.target_organization_id
            || original.previous_generation != fact.previous_generation
            || original.previous_ordinal != fact.previous_ordinal
            || crate::canonicalize_value(
                &serde_json::to_value(&original.proposal).map_err(|_| Error::Schema)?,
            )? != crate::canonicalize_value(
                &serde_json::to_value(&fact.proposal).map_err(|_| Error::Schema)?,
            )?
            || time(&original.issued_at)? > time(&fact.issued_at)?
            || time(&original.authentication_valid_until)? <= time(&fact.issued_at)?
        {
            return Err(Error::Trust);
        }
    }
    Ok(fact)
}
