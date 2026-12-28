//! Pinned RS256 verification over the original JOSE bytes. Verified assertions
//! remain identity claims, never an authenticated context or permission.
use crate::{
    Error, ParsedAssertion, Profile, Result, jose_key_id, object, parse_assertion,
    parse_human_session_assertion, segment, text,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey};
use rsa::{BigUint, RsaPublicKey, traits::PublicKeyParts};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Construct only from server-owned trust configuration. No network lookup or
/// URL following occurs; a refreshed key set must receive a shared DB revision.
pub struct KeySet {
    keys: BTreeMap<String, TrustedKey>,
}
struct TrustedKey {
    decoding: DecodingKey,
    digest: String,
    signature_bytes: usize,
}
impl KeySet {
    pub fn from_jwks(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 65_536 {
            return Err(Error::Limit);
        }
        let jwks = object(bytes)?;
        if jwks.as_object().unwrap().len() != 1 {
            return Err(Error::Configuration);
        }
        let entries = jwks["keys"].as_array().ok_or(Error::Configuration)?;
        if entries.is_empty() || entries.len() > 16 {
            return Err(Error::Configuration);
        }
        let mut keys = BTreeMap::new();
        for entry in entries {
            let fields = entry.as_object().ok_or(Error::Configuration)?;
            if fields
                .keys()
                .any(|k| !["kty", "alg", "use", "kid", "n", "e"].contains(&k.as_str()))
                || entry["kty"] != "RSA"
                || entry["alg"] != "RS256"
                || entry["use"] != "sig"
            {
                return Err(Error::Configuration);
            }
            let kid = text(entry, "kid", 128)?;
            if !jose_key_id(kid) {
                return Err(Error::Configuration);
            }
            let n = text(entry, "n", 1400)?;
            let e = text(entry, "e", 16)?;
            let modulus = segment(n, 1024)?;
            let exponent = segment(e, 8)?;
            // JWK Base64urlUInt requires minimal unsigned integer encoding.
            if modulus.first() == Some(&0) || exponent != [1, 0, 1] {
                return Err(Error::Configuration);
            }
            let public = RsaPublicKey::new(
                BigUint::from_bytes_be(&modulus),
                BigUint::from_bytes_be(&exponent),
            )
            .map_err(|_| Error::Configuration)?;
            if !(2048..=8192).contains(&public.n().bits()) {
                return Err(Error::Configuration);
            }
            let mut hash = Sha256::new();
            hash.update(b"veraxiv:oidc-rs256-key:v1\0");
            hash.update((modulus.len() as u64).to_be_bytes());
            hash.update(&modulus);
            hash.update((exponent.len() as u64).to_be_bytes());
            hash.update(&exponent);
            let digest = format!("sha256:{:x}", hash.finalize());
            let key = TrustedKey {
                decoding: DecodingKey::from_rsa_components(n, e)
                    .map_err(|_| Error::Configuration)?,
                digest,
                signature_bytes: public.size(),
            };
            if keys.insert(kid.to_owned(), key).is_some() {
                return Err(Error::Configuration);
            }
        }
        Ok(Self { keys })
    }

    pub fn key_digest(&self, kid: &str) -> Option<&str> {
        self.keys.get(kid).map(|key| key.digest.as_str())
    }

    /// Does not perform registry resolution, replay admission or revocation.
    pub fn verify(
        &self,
        token: &str,
        profile: &Profile,
        now: u64,
        uncertainty: u64,
    ) -> Result<VerifiedAssertion> {
        self.verify_parsed(parse_assertion(token, profile, now, uncertainty)?)
    }

    /// Original-human authentication only. Keeps the issuer's bounded session
    /// bytes, including URL-safe leading punctuation; grants no role/authority.
    /// Generic workload run and JTI validation remain unchanged.
    pub fn verify_human_session(
        &self,
        token: &str,
        profile: &Profile,
        now: u64,
        uncertainty: u64,
    ) -> Result<VerifiedAssertion> {
        self.verify_parsed(parse_human_session_assertion(
            token, profile, now, uncertainty,
        )?)
    }

    fn verify_parsed(&self, parsed: ParsedAssertion) -> Result<VerifiedAssertion> {
        let key = self.keys.get(parsed.key_id()).ok_or(Error::Trust)?;
        if parsed.signature().len() != key.signature_bytes {
            return Err(Error::Signature);
        }
        let valid = jsonwebtoken::crypto::verify(
            &URL_SAFE_NO_PAD.encode(parsed.signature()),
            parsed.signing_input(),
            &key.decoding,
            Algorithm::RS256,
        )
        .map_err(|_| Error::Signature)?;
        if !valid {
            return Err(Error::Signature);
        }
        Ok(VerifiedAssertion {
            parsed,
            key_digest: key.digest.clone(),
        })
    }
}

/// Cryptographically verified claims. Private fields prohibit construction by
/// consumers; successful verification confers no tenant, role or authority.
pub struct VerifiedAssertion {
    parsed: ParsedAssertion,
    key_digest: String,
}
impl VerifiedAssertion {
    pub fn key_digest(&self) -> &str {
        &self.key_digest
    }
    pub fn claims(&self) -> &serde_json::Value {
        self.parsed.unverified_claims()
    }
    pub fn key_id(&self) -> &str {
        self.parsed.key_id()
    }
}
