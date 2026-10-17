//! Actual P256 delegation envelope/history checks; no KMS transport qualification.
use crate::store::{keys, keys_with_p256};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{SecondsFormat, Utc};
use p256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};
use serde_json::{Value, json};
use veraxiv_crypto::{
    Error as CryptoError,
    signing::{CheckedP256Signer, P256SigningBackend, ScopedSigner},
};
struct Backend(SigningKey);
impl P256SigningBackend for Backend {
    fn sign_digest(&self, digest: [u8; 32]) -> veraxiv_crypto::Result<Vec<u8>> {
        let signature: Signature = self
            .0
            .sign_prehash(&digest)
            .map_err(|_| CryptoError::Signature)?;
        Ok(signature.to_der().as_bytes().to_vec())
    }
}
fn fixture() -> (SigningKey, Value, Value, chrono::DateTime<Utc>) {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).unwrap();
    let secret = SigningKey::from_bytes((&seed).into()).unwrap();
    seed.fill(0);
    let now = crate::now();
    let stamp = |time: chrono::DateTime<Utc>| time.to_rfc3339_opts(SecondsFormat::Millis, true);
    let history = json!({"schema_version":"1.0","tenant_id":"tenant-custody","issuer":"delegator","purpose":"delegation-grant","keys":[{"key_id":"grant-current","algorithm":"P256","public_key":URL_SAFE_NO_PAD.encode(secret.verifying_key().to_encoded_point(false).as_bytes()),"not_before":stamp(now-chrono::Duration::seconds(60)),"not_after":stamp(now+chrono::Duration::minutes(10)),"entire_history_invalid":false}]});
    let payload = json!({"schema_version":"1.0","kind":"delegation-grant","tenant_id":"tenant-custody","issuer":"delegator","algorithm":"P256","key_id":"grant-current","grant_id":"grant-test","issuer_principal_id":"agent-parent","subject_principal_id":"agent-child","issued_at":stamp(now),"not_before":stamp(now),"expires_at":stamp(now+chrono::Duration::minutes(1)),"max_uses":1,"max_depth":1,"allow_redelegation":false,"nonce":URL_SAFE_NO_PAD.encode([9u8;32]),"scope":{"actions":["local.conformance"],"resources":["resource-test"],"environments":["sandbox"],"tasks":["task-test"],"constraints":[]},"ancestry":{"type":"root","root_authority":{"id":"root-test","digest":format!("sha256:{}","a".repeat(64))}}});
    (secret, history, payload, now)
}
#[test]
fn p256_history_requires_explicit_server_algorithm_selection() {
    let (_, history, _, _) = fixture();
    assert_eq!(
        keys(&history, "tenant-custody").err(),
        Some(crate::Error::Unsupported)
    );
    assert_eq!(
        keys_with_p256(&history, "tenant-custody", true).unwrap()[0].algorithm,
        veraxiv_crypto::Algorithm::P256
    );
}
#[test]
fn actual_backend_signed_grant_verifies_only_under_independent_current_root() {
    let (secret, history, payload, now) = fixture();
    let trust = keys_with_p256(&history, "tenant-custody", true).unwrap();
    let signer = CheckedP256Signer::new(Backend(secret), trust[0].clone(), true).unwrap();
    let envelope = signer
        .sign(&serde_json::to_vec(&payload).unwrap(), now)
        .unwrap();
    assert!(
        veraxiv_crypto::verify_envelope(
            &envelope,
            "delegation-grant",
            "tenant-custody",
            &trust,
            true
        )
        .is_ok()
    );
    assert!(
        veraxiv_crypto::verify_envelope(
            &envelope,
            "delegation-grant",
            "tenant-custody",
            &trust,
            false
        )
        .is_err()
    );
    let (_, other, _, _) = fixture();
    assert!(
        veraxiv_crypto::verify_envelope(
            &envelope,
            "delegation-grant",
            "tenant-custody",
            &keys_with_p256(&other, "tenant-custody", true).unwrap(),
            true
        )
        .is_err()
    );
}
#[test]
fn foreign_tenant_purpose_duplicate_id_and_invalid_curve_roots_refuse() {
    let (_, history, _, _) = fixture();
    assert!(keys_with_p256(&history, "other-tenant", true).is_err());
    for mode in 0..3 {
        let mut bad = history.clone();
        match mode {
            0 => bad["purpose"] = json!("approval-record"),
            1 => {
                let duplicate = bad["keys"][0].clone();
                bad["keys"].as_array_mut().unwrap().push(duplicate);
            }
            _ => {
                let mut bytes = [0u8; 65];
                bytes[0] = 4;
                bad["keys"][0]["public_key"] = json!(URL_SAFE_NO_PAD.encode(bytes));
            }
        }
        assert!(keys_with_p256(&bad, "tenant-custody", true).is_err());
    }
}
#[test]
fn tampered_scope_or_ancestry_invalidates_actual_backend_grant() {
    let (secret, history, payload, now) = fixture();
    let trust = keys_with_p256(&history, "tenant-custody", true).unwrap();
    let signer = CheckedP256Signer::new(Backend(secret), trust[0].clone(), true).unwrap();
    let envelope = signer
        .sign(&serde_json::to_vec(&payload).unwrap(), now)
        .unwrap();
    for field in ["scope", "ancestry"] {
        let mut changed = veraxiv_crypto::parse(&envelope).unwrap();
        if field == "scope" {
            changed["payload"]["scope"]["resources"] = json!(["foreign-resource"]);
        } else {
            changed["payload"]["ancestry"]["root_authority"]["id"] = json!("other-root");
        }
        assert!(
            veraxiv_crypto::verify_envelope(
                &serde_json::to_vec(&changed).unwrap(),
                "delegation-grant",
                "tenant-custody",
                &trust,
                true
            )
            .is_err()
        );
    }
}
#[test]
fn retired_invalidated_and_expired_history_prevents_fresh_signing() {
    let (secret, history, payload, now) = fixture();
    for mode in 0..4 {
        let mut changed = history.clone();
        match mode {
            0 => {
                changed["keys"][0]["retired_at"] =
                    json!(now.to_rfc3339_opts(SecondsFormat::Millis, true))
            }
            1 => {
                changed["keys"][0]["invalid_from"] =
                    json!(now.to_rfc3339_opts(SecondsFormat::Millis, true))
            }
            2 => {
                changed["keys"][0]["not_after"] =
                    json!(now.to_rfc3339_opts(SecondsFormat::Millis, true))
            }
            _ => changed["keys"][0]["entire_history_invalid"] = json!(true),
        }
        let trust = keys_with_p256(&changed, "tenant-custody", true).unwrap();
        let signer =
            CheckedP256Signer::new(Backend(secret.clone()), trust[0].clone(), true).unwrap();
        assert!(
            signer
                .sign(&serde_json::to_vec(&payload).unwrap(), now)
                .is_err()
        );
    }
}
