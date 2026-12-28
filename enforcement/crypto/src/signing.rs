//! Signing capabilities are independently scoped crypto facts, never permissions.
use crate::{Algorithm, CatalogValidator, DateTime, Error, LocalSigner, Result, TrustedKey, Utc};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::Signature;
use serde_json::json;
use sha2::{Digest, Sha256};
/// Admit independently configured public roots before constructing a signing capability.
pub fn validate_scoped_key(key: &TrustedKey, p256_enabled: bool) -> Result<()> {
    crate::validate_history(std::slice::from_ref(key))?;
    validate_public_key(key, p256_enabled)
}
/// Separate administrative domains stay outside the managed-action catalog.
pub fn validate_witness_key(key: &TrustedKey, p256_enabled: bool) -> Result<()> {
    crate::console_access_witness::validate_keys_for_kind(
        std::slice::from_ref(key),
        &key.tenant_id,
        &key.kind,
    )?;
    validate_public_key(key, p256_enabled)
}
/// Current administrative signing key scope only, never action authority.
pub fn validate_witness_signing_key(
    key: &TrustedKey,
    now: DateTime<Utc>,
    p256_enabled: bool,
) -> Result<()> {
    validate_witness_key(key, p256_enabled)?;
    key.issuance(now)
}
fn validate_public_key(key: &TrustedKey, p256_enabled: bool) -> Result<()> {
    match key.algorithm {
        Algorithm::Ed25519 => {
            let bytes: [u8; 32] = key
                .public_key
                .as_slice()
                .try_into()
                .map_err(|_| Error::Key)?;
            ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| Error::Key)?;
        }
        Algorithm::P256 => {
            if !p256_enabled || key.public_key.len() != 65 || key.public_key[0] != 4 {
                return Err(Error::Key);
            }
            p256::ecdsa::VerifyingKey::from_sec1_bytes(&key.public_key).map_err(|_| Error::Key)?;
        }
    }
    Ok(())
}
/// Current key issuance scope only; never action or principal authority.
pub fn validate_signing_key(
    key: &TrustedKey,
    now: DateTime<Utc>,
    p256_enabled: bool,
) -> Result<()> {
    validate_scoped_key(key, p256_enabled)?;
    key.issuance(now)
}
/// Validate catalog and independently configured signing scope before any custody operation.
/// This returns structural data, not dispatch authority or live permissions.
pub fn validated_signing_payload(
    raw: &[u8],
    key: &TrustedKey,
    now: DateTime<Utc>,
) -> Result<serde_json::Value> {
    crate::validate_history(std::slice::from_ref(key))?;
    let payload = crate::parse(raw)?;
    let (_, issued) = crate::metadata(&payload, key, &CatalogValidator)?;
    if issued != now {
        return Err(Error::Retired);
    }
    key.issuance(now)?;
    Ok(payload)
}
pub trait ScopedSigner: Send + Sync {
    fn trusted_key(&self) -> &TrustedKey;
    fn sign(&self, payload: &[u8], now: DateTime<Utc>) -> Result<Vec<u8>>;
    /// Unsupported by default. A v1-only custody backend cannot silently sign
    /// a new-version permission under its old framing.
    fn sign_v2(&self, _payload: &[u8], _now: DateTime<Utc>) -> Result<Vec<u8>> {
        Err(Error::Domain)
    }
}
pub fn sign_exact_v2(
    signer: &dyn ScopedSigner,
    raw: &[u8],
    now: DateTime<Utc>,
    p256_enabled: bool,
) -> Result<Vec<u8>> {
    validate_signing_key(signer.trusted_key(), now, p256_enabled)?;
    let expected = crate::v2::validated_signing_payload(raw, signer.trusted_key(), now)?;
    let signed = signer.sign_v2(raw, now)?;
    crate::v2::verify_envelope(
        &signed,
        &signer.trusted_key().kind,
        &signer.trusted_key().tenant_id,
        std::slice::from_ref(signer.trusted_key()),
        p256_enabled,
    )?;
    let returned = crate::parse(&signed)?;
    if crate::canonicalize_value(&returned["payload"])? != crate::canonicalize_value(&expected)? {
        return Err(Error::Metadata);
    }
    Ok(signed)
}
/// Exact independently checked backend result, not action authority. Canonical
/// comparison permits JCS-equivalent numeric encoding, never payload mutation.
pub fn sign_exact(
    signer: &dyn ScopedSigner,
    raw: &[u8],
    now: DateTime<Utc>,
    p256_enabled: bool,
) -> Result<Vec<u8>> {
    validate_signing_key(signer.trusted_key(), now, p256_enabled)?;
    let expected = validated_signing_payload(raw, signer.trusted_key(), now)?;
    let signed = signer.sign(raw, now)?;
    crate::verify_envelope(
        &signed,
        &signer.trusted_key().kind,
        &signer.trusted_key().tenant_id,
        std::slice::from_ref(signer.trusted_key()),
        p256_enabled,
    )?;
    let returned = crate::parse(&signed)?;
    if crate::canonicalize_value(&returned["payload"])? != crate::canonicalize_value(&expected)? {
        return Err(Error::Metadata);
    }
    Ok(signed)
}
impl ScopedSigner for LocalSigner {
    fn trusted_key(&self) -> &TrustedKey {
        LocalSigner::trusted_key(self)
    }
    fn sign(&self, payload: &[u8], now: DateTime<Utc>) -> Result<Vec<u8>> {
        LocalSigner::sign(self, payload, now)
    }
    fn sign_v2(&self, payload: &[u8], now: DateTime<Utc>) -> Result<Vec<u8>> {
        LocalSigner::sign_v2(self, payload, now)
    }
}
pub trait P256SigningBackend: Send + Sync {
    /// Sign exactly the domain-separated SHA256 digest with a configured key.
    fn sign_digest(&self, digest: [u8; 32]) -> Result<Vec<u8>>;
}
/// Checked primitive for an already domain-framed typed witness message.
/// Caller owns typed schema/metadata validation. This returns signature bytes,
/// never authority; remote backends cannot choose the independent public root.
pub fn sign_p256_message(
    backend: &dyn P256SigningBackend,
    key: &TrustedKey,
    message: &[u8],
    issued: DateTime<Utc>,
    p256_enabled: bool,
) -> Result<Vec<u8>> {
    validate_witness_key(key, p256_enabled)?;
    key.issuance(issued)?;
    // Financial evidence already has a separate 256 KiB wire contract. Keep
    // other administrative domains at their existing smaller bound.
    let maximum = if [
        crate::billing_financial_observation::KIND,
        crate::billing_financial_qualification::KIND,
    ]
    .contains(&key.kind.as_str())
    {
        262_144
    } else {
        32_768
    };
    if key.algorithm != Algorithm::P256 || message.is_empty() || message.len() > maximum {
        return Err(Error::Key);
    }
    let digest: [u8; 32] = Sha256::digest(message).into();
    let mut der = backend.sign_digest(digest)?;
    if der.len() > 80 {
        return Err(Error::Signature);
    }
    let signature = Signature::from_der(&der).map_err(|_| Error::Signature)?;
    der.fill(0);
    let signature = signature.normalize_s().unwrap_or(signature);
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    p256::ecdsa::VerifyingKey::from_sec1_bytes(&key.public_key)
        .map_err(|_| Error::Key)?
        .verify_prehash(&digest, &signature)
        .map_err(|_| Error::Signature)?;
    Ok(signature.to_bytes().to_vec())
}
pub struct CheckedP256Signer<B: P256SigningBackend> {
    backend: B,
    key: TrustedKey,
}
impl<B: P256SigningBackend> CheckedP256Signer<B> {
    pub fn new(backend: B, key: TrustedKey, p256_enabled: bool) -> Result<Self> {
        validate_scoped_key(&key, p256_enabled)?;
        if key.algorithm != Algorithm::P256 {
            return Err(Error::Key);
        }
        Ok(Self { backend, key })
    }
}
impl<B: P256SigningBackend> ScopedSigner for CheckedP256Signer<B> {
    fn trusted_key(&self) -> &TrustedKey {
        &self.key
    }
    fn sign_v2(&self, raw: &[u8], now: DateTime<Utc>) -> Result<Vec<u8>> {
        let payload = crate::v2::validated_signing_payload(raw, &self.key, now)?;
        let digest: [u8; 32] = Sha256::digest(crate::v2::message(&self.key.kind, raw)?).into();
        let mut der = self.backend.sign_digest(digest)?;
        if der.len() > 80 {
            return Err(Error::Signature);
        }
        let signature = Signature::from_der(&der).map_err(|_| Error::Signature)?;
        der.fill(0);
        let signature = signature.normalize_s().unwrap_or(signature);
        let envelope = crate::canonicalize_value(
            &json!({"payload":payload,"signature":URL_SAFE_NO_PAD.encode(signature.to_bytes())}),
        )?;
        crate::v2::verify_envelope(
            &envelope,
            &self.key.kind,
            &self.key.tenant_id,
            std::slice::from_ref(&self.key),
            true,
        )?;
        Ok(envelope)
    }
    fn sign(&self, raw: &[u8], now: DateTime<Utc>) -> Result<Vec<u8>> {
        let payload = validated_signing_payload(raw, &self.key, now)?;
        let digest: [u8; 32] = Sha256::digest(crate::message(&self.key.kind, raw)?).into();
        let mut der = self.backend.sign_digest(digest)?;
        if der.len() > 80 {
            return Err(Error::Signature);
        }
        let signature = Signature::from_der(&der).map_err(|_| Error::Signature)?;
        der.fill(0);
        let signature = signature.normalize_s().unwrap_or(signature);
        let envelope = crate::canonicalize_value(
            &json!({"payload":payload,"signature":URL_SAFE_NO_PAD.encode(signature.to_bytes())}),
        )?;
        crate::verify_envelope(
            &envelope,
            &self.key.kind,
            &self.key.tenant_id,
            std::slice::from_ref(&self.key),
            true,
        )?;
        Ok(envelope)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct Backend {
        secret: SigningKey,
        calls: Arc<AtomicUsize>,
        failure: Option<Vec<u8>>,
    }
    impl P256SigningBackend for Backend {
        fn sign_digest(&self, digest: [u8; 32]) -> Result<Vec<u8>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(bytes) = &self.failure {
                return Ok(bytes.clone());
            }
            let signature: Signature = self
                .secret
                .sign_prehash(&digest)
                .map_err(|_| Error::Signature)?;
            Ok(signature.to_der().as_bytes().to_vec())
        }
    }
    fn fixture() -> (Backend, TrustedKey, serde_json::Value, DateTime<Utc>) {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).unwrap();
        let secret = SigningKey::from_bytes((&seed).into()).unwrap();
        seed.fill(0);
        let vectors = crate::parse(include_bytes!(
            "../../../packages/contracts/fixtures/signatures/vectors.json"
        ))
        .unwrap();
        let mut payload = vectors["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["algorithm"] == "P256")
            .unwrap()["envelope"]["payload"]
            .clone();
        payload["key_id"] = json!("scoped-test-key");
        let now = DateTime::parse_from_rfc3339(payload["issued_at"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc);
        let key = TrustedKey {
            tenant_id: payload["tenant_id"].as_str().unwrap().into(),
            issuer: payload["issuer"].as_str().unwrap().into(),
            kind: "log-checkpoint".into(),
            key_id: "scoped-test-key".into(),
            algorithm: Algorithm::P256,
            public_key: secret
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
            not_before: now - chrono::Duration::seconds(1),
            not_after: now + chrono::Duration::days(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        (
            Backend {
                secret,
                calls: Arc::new(AtomicUsize::new(0)),
                failure: None,
            },
            key,
            payload,
            now,
        )
    }
    fn bytes(value: &serde_json::Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }
    #[test]
    fn independently_verifies_domain_separated_backend_signature() {
        let (backend, key, payload, now) = fixture();
        let calls = backend.calls.clone();
        let signer = CheckedP256Signer::new(backend, key.clone(), true).unwrap();
        let envelope = signer.sign(&bytes(&payload), now).unwrap();
        let facts =
            crate::verify_envelope(&envelope, &key.kind, &key.tenant_id, &[key.clone()], true)
                .unwrap();
        assert_eq!(facts.key_id, key.key_id);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let mut tampered = crate::parse(&envelope).unwrap();
        tampered["payload"]["tree_size"] = json!(999);
        assert!(
            crate::verify_envelope(
                &bytes(&tampered),
                &key.kind,
                &key.tenant_id,
                std::slice::from_ref(&key),
                true
            )
            .is_err()
        );
    }
    #[test]
    fn rejects_tenant_issuer_key_and_purpose_before_backend() {
        let (backend, key, payload, now) = fixture();
        let calls = backend.calls.clone();
        let signer = CheckedP256Signer::new(backend, key, true).unwrap();
        for field in ["tenant_id", "issuer", "key_id", "kind"] {
            let mut changed = payload.clone();
            changed[field] = json!("other");
            assert!(signer.sign(&bytes(&changed), now).is_err());
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn requires_exact_trusted_time_and_catalog_schema() {
        let (backend, key, payload, now) = fixture();
        let calls = backend.calls.clone();
        let signer = CheckedP256Signer::new(backend, key, true).unwrap();
        assert_eq!(
            signer.sign(&bytes(&payload), now + chrono::Duration::seconds(1)),
            Err(Error::Retired)
        );
        let mut changed = payload;
        changed["permissions"] = json!(["ALLOW"]);
        assert_eq!(signer.sign(&bytes(&changed), now), Err(Error::Schema));
        assert_eq!(
            signer.sign(br#"{"kind":"log-checkpoint","kind":"log-checkpoint"}"#, now),
            Err(Error::DuplicateKey)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn refuses_disabled_algorithm_and_invalid_public_key() {
        let (backend, key, _, _) = fixture();
        assert!(CheckedP256Signer::new(backend, key, false).is_err());
        let (backend, mut key, _, _) = fixture();
        key.public_key.fill(0);
        assert!(CheckedP256Signer::new(backend, key, true).is_err());
    }
    #[test]
    fn backend_wrong_key_and_malformed_der_never_return_envelope() {
        let (backend, mut key, payload, now) = fixture();
        let (_, other, _, _) = fixture();
        key.public_key = other.public_key;
        let signer = CheckedP256Signer::new(backend, key, true).unwrap();
        assert_eq!(signer.sign(&bytes(&payload), now), Err(Error::Signature));
        for bad in [vec![], vec![0; 64], vec![0; 81]] {
            let (mut backend, key, payload, now) = fixture();
            backend.failure = Some(bad);
            let signer = CheckedP256Signer::new(backend, key, true).unwrap();
            assert_eq!(signer.sign(&bytes(&payload), now), Err(Error::Signature));
        }
    }
    #[test]
    fn retirement_revocation_and_expiry_refuse_backend_calls() {
        for mode in 0..4 {
            let (backend, mut key, payload, now) = fixture();
            let calls = backend.calls.clone();
            match mode {
                0 => key.retired_at = Some(now),
                1 => key.invalid_from = Some(now),
                2 => key.not_after = now,
                _ => key.entire_history_invalid = true,
            }
            let signer = CheckedP256Signer::new(backend, key, true).unwrap();
            assert!(signer.sign(&bytes(&payload), now).is_err());
            assert_eq!(calls.load(Ordering::SeqCst), 0);
        }
    }
    // Primitive signature bytes only: these buffers are not financial schema
    // evidence, permissions, paid entitlement or an active provider operation.
    #[test]
    fn financial_message_bound_preserves_checked_large_digest_signatures() {
        use p256::ecdsa::signature::hazmat::PrehashVerifier;
        for kind in [
            crate::billing_financial_observation::KIND,
            crate::billing_financial_qualification::KIND,
        ] {
            let (backend, mut key, _, now) = fixture();
            key.kind = kind.into();
            let calls = backend.calls.clone();
            let message = vec![7u8; 65536];
            let signed = sign_p256_message(&backend, &key, &message, now, true).unwrap();
            let signature = Signature::from_slice(&signed).unwrap();
            let digest: [u8; 32] = Sha256::digest(&message).into();
            p256::ecdsa::VerifyingKey::from_sec1_bytes(&key.public_key)
                .unwrap()
                .verify_prehash(&digest, &signature)
                .unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
    }
    #[test]
    fn other_administrative_message_bounds_stay_small() {
        let (backend, mut key, _, now) = fixture();
        key.kind = crate::runtime_configuration_witness::KIND.into();
        assert!(sign_p256_message(&backend, &key, &vec![7; 32769], now, true).is_err());
        assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn financial_oversized_and_empty_buffers_never_call_backend() {
        for size in [0, 262145] {
            let (backend, mut key, _, now) = fixture();
            key.kind = crate::billing_financial_observation::KIND.into();
            assert!(sign_p256_message(&backend, &key, &vec![7; size], now, true).is_err());
            assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
        }
    }
    #[test]
    fn financial_primitive_disabled_curve_and_retired_keys_refuse_before_backend() {
        for mode in 0..2 {
            let (backend, mut key, _, now) = fixture();
            key.kind = crate::billing_financial_qualification::KIND.into();
            if mode == 1 {
                key.retired_at = Some(now)
            }
            assert!(
                sign_p256_message(
                    &backend,
                    &key,
                    b"typed owner must validate its own schema",
                    now,
                    mode == 1
                )
                .is_err()
            );
            assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
        }
    }
    #[test]
    fn financial_primitive_does_not_accept_wrong_backend_digest() {
        let (mut backend, mut key, _, now) = fixture();
        key.kind = crate::billing_financial_observation::KIND.into();
        backend.secret = p256::ecdsa::SigningKey::from_bytes((&[83u8; 32]).into()).unwrap();
        assert!(
            sign_p256_message(
                &backend,
                &key,
                b"typed owner must validate its own schema",
                now,
                true
            )
            .is_err()
        );
        assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    }
}
