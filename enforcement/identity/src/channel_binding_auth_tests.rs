//! Real RS256 verification against controlled public trust. No database role or
//! provider identity is inferred from these original authenticated facts.
use crate::{human_admin::Configuration, store::ProfileConfiguration};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rsa::{
    RsaPrivateKey,
    pkcs1::EncodeRsaPrivateKey,
    traits::PublicKeyParts,
};
use serde_json::{Value, json};
use std::sync::LazyLock;

const NOW: u64 = 1_792_000_000;
static KEY: LazyLock<RsaPrivateKey> =
    LazyLock::new(|| RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048).unwrap());

fn body() -> Value {
    json!({"schema_version":"1.0","tenant_id":"tenant-a","provider":"slack","installation_id":"T123","external_user_id":"U123","principal_id":"reviewer-a","expected_revision":0,"operation":"BIND","idempotency_key":"mapping-a"})
}
fn config() -> Configuration {
    Configuration {
        profile: ProfileConfiguration {
            issuer: "https://idp.example.test".into(),
            audience: "veraxiv-console".into(),
            authorized_party: "console-a".into(),
            token_type: "JWT".into(),
            run_claim: "sid".into(),
            maximum_lifetime: 600,
            future_skew: 2,
            clock_tolerance: 1,
        },
        required_acr: "mfa".into(),
        required_amr: "otp".into(),
        maximum_step_up_age_seconds: 120,
        jwks_path: "/operator-owned/jwks".into(),
        allowed_uids: vec![21001],
    }
}
fn trust() -> Value {
    json!({"issuer":"https://idp.example.test","audience":"veraxiv-console","fresh_until":NOW+300,
    "jwks":{"keys":[{"kty":"RSA","alg":"RS256","use":"sig","kid":"controlled-a",
        "n":URL_SAFE_NO_PAD.encode(KEY.n().to_bytes_be()),"e":URL_SAFE_NO_PAD.encode(KEY.e().to_bytes_be())}]}})
}
fn claims(body: &Value) -> Value {
    let digest = veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(body).unwrap());
    json!({"iss":"https://idp.example.test","sub":"original-admin-subject","aud":"veraxiv-console","azp":"console-a",
        "iat":NOW,"exp":NOW+300,"jti":"auth-event-a","sid":"session-a","auth_time":NOW,"acr":"mfa","amr":["pwd","otp"],
        "nonce":format!("vrx-admin:change-channel-reviewer:{digest}:{}","r".repeat(32)),"roles":["untrusted-role-claim"]})
}
fn sign(claims: &Value) -> String {
    let der = KEY.to_pkcs1_der().unwrap();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("controlled-a".into());
    header.typ = Some("JWT".into());
    jsonwebtoken::encode(
        &header,
        claims,
        &EncodingKey::from_rsa_der(der.as_bytes()),
    )
    .unwrap()
}
fn verify(
    body: &Value,
    claims: &Value,
    trust: &Value,
    now: u64,
) -> crate::Result<crate::human_admin::VerifiedHuman> {
    config().verify_approval_channel_binding(
        &sign(claims),
        body,
        &serde_json::to_vec(trust).unwrap(),
        now,
    )
}

#[test]
fn channel_binding_mfa_original_signed_subject_and_exact_request_are_preserved() {
    let request = body();
    let c = claims(&request);
    let checked = verify(&request, &c, &trust(), NOW).unwrap();
    assert_eq!(
        checked.original_identity(),
        ("https://idp.example.test", "original-admin-subject")
    );
    assert_eq!(checked.operation, "change-channel-reviewer");
    assert_eq!(
        checked.request_digest,
        veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(&request).unwrap())
    );
    assert_eq!(checked.valid_until, NOW + 120);
    assert_eq!(checked.authentication_time, NOW);
    // Body target and token role claims never become the authenticated actor.
    assert_ne!(checked.subject, request["principal_id"].as_str().unwrap());
}

#[test]
fn channel_binding_mfa_body_and_operation_nonce_substitution_refuse() {
    let request = body();
    let c = claims(&request);
    for field in [
        "tenant_id",
        "principal_id",
        "installation_id",
        "external_user_id",
        "idempotency_key",
    ] {
        let mut changed = request.clone();
        changed[field] = json!("other");
        assert!(verify(&changed, &c, &trust(), NOW).is_err());
    }
    let mut changed = request.clone();
    changed["expected_revision"] = json!(1);
    assert!(verify(&changed, &c, &trust(), NOW).is_err());
    changed = request.clone();
    changed["operation"] = json!("REVOKE");
    changed["expected_revision"] = json!(1);
    assert!(verify(&changed, &c, &trust(), NOW).is_err());
    for operation in ["configure-runtime", "grant-role", "enroll"] {
        let mut other = c.clone();
        other["nonce"] = json!(
            c["nonce"]
                .as_str()
                .unwrap()
                .replace("change-channel-reviewer", operation)
        );
        assert!(verify(&request, &other, &trust(), NOW).is_err());
    }
}

#[test]
fn channel_binding_mfa_stale_weak_and_foreign_authentication_refuse() {
    let request = body();
    let c = claims(&request);
    for (field, value) in [
        ("acr", json!("password")),
        ("amr", json!(["pwd"])),
        ("azp", json!("other-client")),
        ("iss", json!("https://foreign.example.test")),
        ("aud", json!("other-api")),
        ("auth_time", json!(NOW - 120)),
        ("auth_time", json!(NOW + 1)),
        ("exp", json!(NOW - 2)),
        ("sid", json!("")),
    ] {
        let mut changed = c.clone();
        changed[field] = value;
        assert!(
            verify(&request, &changed, &trust(), NOW).is_err(),
            "{field}"
        );
    }
    for (field, value) in [
        ("fresh_until", json!(NOW)),
        ("fresh_until", json!(NOW + 901)),
        ("issuer", json!("https://foreign.example.test")),
        ("audience", json!("other-api")),
    ] {
        let mut changed = trust();
        changed[field] = value;
        assert!(verify(&request, &c, &changed, NOW).is_err());
    }
}

#[test]
fn channel_binding_mfa_signature_and_untrusted_key_refuse() {
    let request = body();
    let token = sign(&claims(&request));
    let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
    let mut signature = URL_SAFE_NO_PAD.decode(&parts[2]).unwrap();
    signature[0] ^= 1;
    parts[2] = URL_SAFE_NO_PAD.encode(signature);
    assert!(
        config()
            .verify_approval_channel_binding(
                &parts.join("."),
                &request,
                &serde_json::to_vec(&trust()).unwrap(),
                NOW
            )
            .is_err()
    );
    let mut changed = trust();
    changed["jwks"]["keys"][0]["kid"] = json!("unknown-key");
    assert!(
        config()
            .verify_approval_channel_binding(
                &token,
                &request,
                &serde_json::to_vec(&changed).unwrap(),
                NOW
            )
            .is_err()
    );
    let mut added = trust();
    added["jwks"]["keys"][0]["jku"] = json!("https://attacker.example.test/keys");
    assert!(
        config()
            .verify_approval_channel_binding(
                &token,
                &request,
                &serde_json::to_vec(&added).unwrap(),
                NOW
            )
            .is_err()
    );
}

#[test]
fn channel_binding_mfa_closed_request_and_original_admin_purpose_remain_separate() {
    let request = body();
    let c = claims(&request);
    for field in ["actor", "roles", "token", "approval", "url"] {
        let mut changed = request.clone();
        changed[field] = json!("injected");
        assert!(verify(&changed, &claims(&changed), &trust(), NOW).is_err());
    }
    for field in request.as_object().unwrap().keys() {
        let mut changed = request.clone();
        changed.as_object_mut().unwrap().remove(field);
        assert!(verify(&changed, &claims(&changed), &trust(), NOW).is_err());
    }
    assert!(
        config()
            .verify(
                &sign(&c),
                "change-channel-reviewer",
                &request,
                &serde_json::to_vec(&trust()).unwrap(),
                NOW
            )
            .is_err()
    );
    assert!(
        config()
            .verify_access(
                &sign(&c),
                "grant-role",
                &request,
                &serde_json::to_vec(&trust()).unwrap(),
                NOW
            )
            .is_err()
    );
}
