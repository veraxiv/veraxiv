//! Signed invitation facts, never permissions. Native consumers must verify
//! original recipient/current owner and the guarded pending-state transition.
use crate::membership_invitation::{CreateRequest, TransitionRequest};
use crate::{Algorithm, Error, LocalSecret, Result, TrustedKey};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
pub const KIND: &str = "console-membership-invitation";
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Change {
    Create,
    Accept,
    Revoke,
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
    pub owner_root_digest: String,
    pub previous_version: u64,
    pub version: u64,
    pub request_digest: String,
    pub authentication_issuer: String,
    pub authentication_subject: String,
    pub previous_generation: u64,
    pub identity_generation: u64,
    pub authentication_time: String,
    pub authentication_valid_until: String,
    pub authentication_tag: String,
    pub invitation: CreateRequest,
    pub transition: Option<TransitionRequest>,
}
impl Witness {
    pub fn validate(&self) -> Result<()> {
        let expiry = self.invitation.validate_shape()?;
        if self.schema_version != "1.0"
            || self.kind != KIND
            || self.tenant_id != self.invitation.tenant_id
            || ![
                &self.issuer,
                &self.key_id,
                &self.event_id,
                &self.owner_principal_id,
            ]
            .iter()
            .all(|value| id(value))
            || !digest(&self.owner_root_digest)
            || !digest(&self.request_digest)
            || !digest(&self.authentication_tag)
            || self.previous_generation < self.invitation.expected_generation
            || self.previous_generation >= 9_007_199_254_740_991
            || self.identity_generation
                != self.previous_generation + u64::from(self.operation == Change::Accept)
            || !self.authentication_issuer.starts_with("https://")
            || self.authentication_issuer.len() > 2048
            || self
                .authentication_issuer
                .chars()
                .any(|value| value.is_whitespace() || value.is_control())
            || self.authentication_subject.is_empty()
            || self.authentication_subject.len() > 512
            || self.authentication_subject.chars().any(char::is_control)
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
            Change::Create => {
                if self.previous_version != 0
                    || self.version != 1
                    || self.transition.is_some()
                    || self.previous_generation != self.invitation.expected_generation
                {
                    return Err(Error::Schema);
                }
                self.invitation.validate_creation(issued)?;
                serde_json::to_value(&self.invitation).map_err(|_| Error::Schema)?
            }
            Change::Accept | Change::Revoke => {
                let transition = self.transition.as_ref().ok_or(Error::Schema)?;
                transition.validate()?;
                if self.previous_version != 1
                    || self.version != 2
                    || transition.tenant_id != self.tenant_id
                    || transition.invitation_id != self.invitation.invitation_id
                {
                    return Err(Error::Schema);
                }
                if self.operation == Change::Accept
                    && (issued >= expiry
                        || self.authentication_issuer != self.invitation.recipient_issuer
                        || self.authentication_subject != self.invitation.recipient_subject)
                {
                    return Err(Error::Trust);
                }
                serde_json::to_value(transition).map_err(|_| Error::Schema)?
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
    let mut bytes = b"veraxiv:console-membership-invitation:v1\0".to_vec();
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
pub fn verify(raw: &[u8], tenant: &str, keys: &[TrustedKey], p256: bool) -> Result<Witness> {
    if raw.len() > 16384 {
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
