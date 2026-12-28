//! Real controlled RSA/JWKS interoperability checks; no registry/role authority.
use crate::{
    Error, Profile, human_admin::Configuration, store::ProfileConfiguration, verification::KeySet,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rsa::{RsaPrivateKey, pkcs1::EncodeRsaPrivateKey, traits::PublicKeyParts};
use serde_json::{Value, json};
use std::sync::LazyLock;
const NOW: u64 = 1_792_000_000;
static KEY: LazyLock<RsaPrivateKey> =
    LazyLock::new(|| RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048).unwrap());
static OTHER: LazyLock<RsaPrivateKey> =
    LazyLock::new(|| RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048).unwrap());
fn profile() -> Profile {
    Profile::new(
        "https://idp.example.test".into(),
        "console".into(),
        "console".into(),
        "JWT".into(),
        "sid".into(),
        600,
        2,
        1,
    )
    .unwrap()
}
fn claims() -> Value {
    json!({"iss":"https://idp.example.test","sub":"original-subject","aud":"console","azp":"console","iat":NOW,"exp":NOW+300,"sid":"session-a","jti":"event-a","auth_time":NOW,"acr":"mfa","amr":["pwd","otp"]})
}
fn jwks(kid: &str) -> Value {
    json!({"keys":[{"kty":"RSA","alg":"RS256","use":"sig","kid":kid,"n":URL_SAFE_NO_PAD.encode(KEY.n().to_bytes_be()),"e":URL_SAFE_NO_PAD.encode(KEY.e().to_bytes_be())}]})
}
fn keys(kid: &str) -> crate::Result<KeySet> {
    KeySet::from_jwks(&serde_json::to_vec(&jwks(kid)).unwrap())
}
fn signed_with(kid: &str, c: &Value, key: &RsaPrivateKey) -> String {
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some(kid.into());
    h.typ = Some("JWT".into());
    jsonwebtoken::encode(
        &h,
        c,
        &EncodingKey::from_rsa_der(key.to_pkcs1_der().unwrap().as_bytes()),
    )
    .unwrap()
}
fn token(kid: &str, c: &Value) -> String {
    signed_with(kid, c, &KEY)
}
#[test]
fn jose_hyphen_prefixed_pinned_key_verifies_original_signed_bytes() {
    let k = keys("-issuer-key").unwrap();
    let t = token("-issuer-key", &claims());
    let v = k.verify(&t, &profile(), NOW, 0).unwrap();
    assert_eq!(v.key_id(), "-issuer-key");
    assert_eq!(v.claims()["sub"], "original-subject");
}
#[test]
fn jose_underscore_prefixed_pinned_key_verifies_without_key_id_rewriting() {
    let k = keys("_Issuer-key").unwrap();
    assert!(
        k.verify(&token("_Issuer-key", &claims()), &profile(), NOW, 0)
            .is_ok()
    );
    assert!(matches!(
        k.verify(&token("_issuer-key", &claims()), &profile(), NOW, 0),
        Err(Error::Trust)
    ));
    assert!(matches!(
        k.verify(&token("Issuer-key", &claims()), &profile(), NOW, 0),
        Err(Error::Trust)
    ));
}
#[test]
fn jose_bounded_ids_preserve_exact_fingerprint_and_maximum_length() {
    let kid = format!("-{}", "a".repeat(127));
    let k = keys(&kid).unwrap();
    assert!(
        k.verify(&token(&kid, &claims()), &profile(), NOW, 0)
            .is_ok()
    );
    assert_eq!(
        k.key_digest(&kid),
        keys("legacy-key").unwrap().key_digest("legacy-key")
    );
    assert!(keys(&(kid + "a")).is_err());
}
#[test]
fn jose_supported_prefix_never_accepts_unknown_key_or_changed_signing_material() {
    let k = keys("-issuer-key").unwrap();
    assert!(matches!(
        k.verify(&token("other-key", &claims()), &profile(), NOW, 0),
        Err(Error::Trust)
    ));
    assert!(matches!(
        k.verify(
            &signed_with("-issuer-key", &claims(), &OTHER),
            &profile(),
            NOW,
            0
        ),
        Err(Error::Signature)
    ));
    let t = token("-issuer-key", &claims());
    let mut parts: Vec<String> = t.split('.').map(str::to_owned).collect();
    let mut signature = URL_SAFE_NO_PAD.decode(&parts[2]).unwrap();
    signature[0] ^= 1;
    parts[2] = URL_SAFE_NO_PAD.encode(signature);
    assert!(matches!(
        k.verify(&parts.join("."), &profile(), NOW, 0),
        Err(Error::Signature)
    ));
}
#[test]
fn jose_duplicate_and_unsupported_configured_key_ids_refuse() {
    let mut duplicate = jwks("-issuer-key");
    let same = duplicate["keys"][0].clone();
    duplicate["keys"].as_array_mut().unwrap().push(same);
    assert!(KeySet::from_jwks(&serde_json::to_vec(&duplicate).unwrap()).is_err());
    for kid in [
        "",
        " key",
        "key ",
        "key\n",
        "key/other",
        "https://keys.example",
        "ключ",
    ] {
        assert!(keys(kid).is_err());
        assert!(crate::parse_assertion(&token(kid, &claims()), &profile(), NOW, 0).is_err());
    }
}
#[test]
fn jose_prefix_support_does_not_change_session_or_jti_identifier_contracts() {
    let k = keys("-issuer-key").unwrap();
    for (field, value) in [("sid", "-session"), ("jti", "_event")] {
        let mut c = claims();
        c[field] = json!(value);
        assert!(matches!(
            k.verify(&token("-issuer-key", &c), &profile(), NOW, 0),
            Err(Error::Claims)
        ));
    }
}
#[test]
fn jose_original_claims_and_expiration_remain_exact_under_supported_key_prefix() {
    let k = keys("_issuer-key").unwrap();
    for (field, value) in [
        ("iss", json!("https://other.example")),
        ("aud", json!("other")),
        ("azp", json!("other")),
        ("exp", json!(NOW)),
    ] {
        let mut c = claims();
        c[field] = value;
        assert!(
            k.verify(&token("_issuer-key", &c), &profile(), NOW, 0)
                .is_err()
        );
    }
}
fn human_config() -> Configuration {
    Configuration {
        profile: ProfileConfiguration {
            issuer: "https://idp.example.test".into(),
            audience: "console".into(),
            authorized_party: "console".into(),
            token_type: "JWT".into(),
            run_claim: "sid".into(),
            maximum_lifetime: 600,
            future_skew: 2,
            clock_tolerance: 1,
        },
        required_acr: "mfa".into(),
        required_amr: "otp".into(),
        maximum_step_up_age_seconds: 120,
        jwks_path: "/operator/jwks".into(),
        allowed_uids: vec![21001],
    }
}
#[test]
fn jose_original_body_bound_human_mfa_works_and_rejects_substitution_or_stale_trust() {
    let body = json!({"schema_version":"1.0","tenant_id":"tenant-a","provider":"github","installation_id":"github-review-test","external_user_id":"42","principal_id":"human-a","expected_revision":0,"operation":"BIND","idempotency_key":"mapping-a"});
    let digest = veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(&body).unwrap());
    let mut c = claims();
    c["nonce"] = json!(format!(
        "vrx-admin:change-channel-reviewer:{digest}:{}",
        "r".repeat(32)
    ));
    let trust = json!({"issuer":"https://idp.example.test","audience":"console","fresh_until":NOW+300,"jwks":jwks("-human-key")});
    let trust_bytes = serde_json::to_vec(&trust).unwrap();
    let cfg = human_config();
    let checked = cfg
        .verify_approval_channel_binding(&token("-human-key", &c), &body, &trust_bytes, NOW)
        .unwrap();
    assert_eq!(
        checked.original_identity(),
        ("https://idp.example.test", "original-subject")
    );
    let mut changed = body.clone();
    changed["principal_id"] = json!("other");
    assert!(
        cfg.verify_approval_channel_binding(&token("-human-key", &c), &changed, &trust_bytes, NOW)
            .is_err()
    );
    for (field, value) in [("amr", json!(["pwd"])), ("nonce", json!("unbound"))] {
        let mut bad = c.clone();
        bad[field] = value;
        assert!(
            cfg.verify_approval_channel_binding(
                &token("-human-key", &bad),
                &body,
                &trust_bytes,
                NOW
            )
            .is_err()
        );
    }
    assert!(
        cfg.verify_approval_channel_binding(
            &token("-human-key", &c),
            &body,
            &trust_bytes,
            NOW + 300
        )
        .is_err()
    );
}

// F-APPROVAL-01: configured human issuers own opaque session identifiers;
// these signed fixtures contain no real identity or authentication material.
fn issuer_session_case(sid: &str) -> (Value, Value, Vec<u8>) {
    let body = json!({"schema_version":"1.0","tenant_id":"tenant-a","provider":"github","installation_id":"github-review-test","external_user_id":"42","principal_id":"human-a","expected_revision":0,"operation":"BIND","idempotency_key":"session-compatibility"});
    let digest = veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(&body).unwrap());
    let mut c = claims();
    c["sid"] = json!(sid);
    c["nonce"] = json!(format!(
        "vrx-admin:change-channel-reviewer:{digest}:{}",
        "r".repeat(32)
    ));
    let trust = json!({"issuer":"https://idp.example.test","audience":"console","fresh_until":NOW+300,"jwks":jwks("human-session-key")});
    (body, c, serde_json::to_vec(&trust).unwrap())
}
fn checked_issuer_session(
    body: &Value,
    c: &Value,
    trust: &[u8],
) -> crate::Result<crate::human_admin::VerifiedHuman> {
    human_config().verify_approval_channel_binding(&token("human-session-key", c), body, trust, NOW)
}
#[test]
fn human_issuer_session_hyphen_prefix_authenticates_original_body() {
    let (body, c, trust) = issuer_session_case("-abcdefghijklmnopqrstuvw");
    let v = checked_issuer_session(&body, &c, &trust).unwrap();
    assert_eq!(
        v.original_identity(),
        ("https://idp.example.test", "original-subject")
    );
    assert_eq!(
        v.request_digest,
        veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(&body).unwrap())
    );
    assert_eq!(v.operation, "change-channel-reviewer");
}
#[test]
fn human_issuer_session_underscore_prefix_authenticates_original_body() {
    let (body, c, trust) = issuer_session_case("_abcdefghijklmnopqrstuvw");
    let v = checked_issuer_session(&body, &c, &trust).unwrap();
    assert_eq!(v.subject, "original-subject");
    assert_eq!(v.authentication_time, NOW);
    assert_eq!(v.valid_until, NOW + 120);
}
#[test]
fn human_issuer_session_bounds_and_unsafe_characters_are_still_refused() {
    let (body, c, trust) = issuer_session_case(&format!("-{}", "a".repeat(127)));
    assert!(checked_issuer_session(&body, &c, &trust).is_ok());
    for sid in [
        "".to_owned(),
        format!("-{}", "a".repeat(128)),
        ".session".into(),
        ":session".into(),
        "-bad session".into(),
        "_bad/session".into(),
        "_bad\nsession".into(),
        "_é".into(),
    ] {
        let mut bad = c.clone();
        bad["sid"] = json!(sid);
        assert!(checked_issuer_session(&body, &bad, &trust).is_err());
    }
}
#[test]
fn human_issuer_session_forged_signature_does_not_authenticate() {
    let (body, c, trust) = issuer_session_case("-original-session");
    let forged = signed_with("human-session-key", &c, &OTHER);
    assert!(matches!(
        human_config().verify_approval_channel_binding(&forged, &body, &trust, NOW),
        Err(Error::Signature)
    ));
    let original = token("human-session-key", &c);
    let parts: Vec<_> = original.split('.').collect();
    let mut changed = c;
    changed["sid"] = json!("_different-session");
    let replaced = format!(
        "{}.{}.{}",
        parts[0],
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&changed).unwrap()),
        parts[2]
    );
    assert!(matches!(
        human_config().verify_approval_channel_binding(&replaced, &body, &trust, NOW),
        Err(Error::Signature)
    ));
}
#[test]
fn human_issuer_session_does_not_bypass_mfa_body_or_issuer_binding() {
    let (body, c, trust) = issuer_session_case("_original-session");
    for (field, value) in [
        ("iss", json!("https://other.example")),
        ("aud", json!("other")),
        ("azp", json!("other")),
        ("amr", json!(["pwd"])),
        ("auth_time", json!(NOW - 121)),
        ("exp", json!(NOW)),
        ("nonce", json!("unbound")),
    ] {
        let mut bad = c.clone();
        bad[field] = value;
        assert!(checked_issuer_session(&body, &bad, &trust).is_err());
    }
    let mut changed = body.clone();
    changed["tenant_id"] = json!("tenant-other");
    assert!(checked_issuer_session(&changed, &c, &trust).is_err());
}
#[test]
fn human_issuer_session_does_not_change_workload_or_jti_grammar() {
    let (body, c, trust) = issuer_session_case("_original-session");
    assert!(matches!(
        keys("human-session-key").unwrap().verify(
            &token("human-session-key", &c),
            &profile(),
            NOW,
            0
        ),
        Err(Error::Claims)
    ));
    let mut bad = c;
    bad["jti"] = json!("_not-an-application-event-id");
    assert!(matches!(
        checked_issuer_session(&body, &bad, &trust),
        Err(Error::Claims)
    ));
}
#[test]
fn human_issuer_session_requires_exact_pinned_trust_and_fresh_snapshot() {
    let (body, c, trust) = issuer_session_case("-original-session");
    let mut wrong: Value = serde_json::from_slice(&trust).unwrap();
    wrong["jwks"] = jwks("other-key");
    assert!(matches!(
        checked_issuer_session(&body, &c, &serde_json::to_vec(&wrong).unwrap()),
        Err(Error::Trust)
    ));
    let mut stale: Value = serde_json::from_slice(&trust).unwrap();
    stale["fresh_until"] = json!(NOW);
    assert!(matches!(
        checked_issuer_session(&body, &c, &serde_json::to_vec(&stale).unwrap()),
        Err(Error::Trust)
    ));
}
