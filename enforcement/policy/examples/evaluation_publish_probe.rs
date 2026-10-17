//! Disposable-PostgreSQL acceptance probe for the Rust result publication
//! transaction. Test keys and facts are supplied only by the local fixture.
use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use std::{env, fs, path::Path};
use veraxiv_crypto::{Algorithm, LocalSecret, LocalSigner, TrustedKey, object_digest};
use veraxiv_policy::{
    DecisionContext, EvaluationPublication, PolicyRuntime, load_active_policy, publish_evaluation,
    signed_decision,
};

fn trusted_key(
    tenant: &str,
    issuer: &str,
    kind: &str,
    key_id: &str,
    seed: [u8; 32],
) -> (TrustedKey, LocalSigner) {
    let signing = SigningKey::from_bytes(&seed);
    let now = Utc::now();
    let trusted = TrustedKey {
        tenant_id: tenant.into(),
        issuer: issuer.into(),
        kind: kind.into(),
        key_id: key_id.into(),
        algorithm: Algorithm::Ed25519,
        public_key: signing.verifying_key().to_bytes().to_vec(),
        not_before: now - chrono::Duration::days(1),
        not_after: now + chrono::Duration::days(1),
        retired_at: None,
        invalid_from: None,
        entire_history_invalid: false,
    };
    let signer = LocalSigner::new(LocalSecret::Ed25519(signing), trusted.clone(), false).unwrap();
    (trusted, signer)
}

fn required(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("missing {name}"))
}

fn run() -> Result<Value, String> {
    let tenant = required("VERAXIV_S22_TENANT");
    let action_id = required("VERAXIV_S22_ACTION_ID");
    let event_id = required("VERAXIV_S22_EVENT_ID");
    let owner = required("VERAXIV_S22_LEASE_OWNER");
    let lease_token = required("VERAXIV_S22_LEASE_TOKEN");
    let request_digest = required("VERAXIV_S22_REQUEST_DIGEST");
    let dsn = required("VERAXIV_S22_DATABASE_URL");
    let intent: Value = serde_json::from_slice(
        &fs::read(required("VERAXIV_S22_INTENT_FILE")).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    let runtime_dir = required("VERAXIV_S22_PRIVATE_DIR");
    let bundle_keys = vec![
        trusted_key(
            "tenant-a",
            "t23-policy-issuer",
            "policy-bundle",
            "t23-bundle-key",
            std::array::from_fn(|i| (i + 1) as u8),
        )
        .0,
    ];
    let activation_keys = vec![
        trusted_key(
            "tenant-a",
            "t23-policy-issuer",
            "policy-activation",
            "t23-activation-key",
            std::array::from_fn(|i| (i + 51) as u8),
        )
        .0,
    ];
    let (decision_key, decision_signer) = trusted_key(
        "tenant-a",
        "s22-test-decision-issuer",
        "policy-decision",
        "s22-test-decision-key",
        [91; 32],
    );
    let mut db =
        postgres::Client::connect(&dsn, postgres::NoTls).map_err(|error| error.to_string())?;
    let policy = load_active_policy(&mut db, &tenant, &bundle_keys, &activation_keys, false)
        .map_err(|error| format!("active policy: {error:?}"))?;
    let opa = Path::new(&required("VERAXIV_S22_OPA_BINARY")).to_path_buf();
    let runtime = PolicyRuntime::start(policy.bundle(), Some(&opa), Some(Path::new(&runtime_dir)))
        .map_err(|error| format!("policy runtime: {error:?}"))?;
    let policy_input = json!({"valid":true,"scope":{"allowed":true},"signals":{"mandatory_available":true},"evidence":{"ready":true},"facts":{"ci.result":{"passed":true,"pending":false,"requires_approval":false}},"approval":{"required":false,"satisfied":false,"denied":false},"pending":false});
    let result = runtime
        .evaluate(&policy_input)
        .map_err(|error| format!("policy evaluation: {error:?}"))?;
    let action_digest = object_digest(
        "action-intent",
        &fs::read(required("VERAXIV_S22_INTENT_FILE")).map_err(|error| error.to_string())?,
    )
    .map_err(|error| format!("action digest: {error:?}"))?;
    let context = DecisionContext {
        tenant_id: tenant.clone(),
        action_id: action_id.clone(),
        action_digest,
        principal_id: intent["principal_id"]
            .as_str()
            .ok_or("principal missing")?
            .into(),
        agent_id: None,
        agent_instance_id: None,
        delegation_state_digest: format!("sha256:{}", "a".repeat(64)),
        delegation_generation: 1,
        evidence_root: veraxiv_crypto::raw_digest(b""),
        signals: vec![],
        risk_tier: "R1".into(),
        issuer: "s22-test-decision-issuer".into(),
        key_id: "s22-test-decision-key".into(),
        algorithm: "Ed25519".into(),
    };
    let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or("clock")?;
    let envelope = if let Ok(path) = env::var("VERAXIV_S22_DECISION_INPUT_FILE") {
        fs::read(path).map_err(|error| error.to_string())?
    } else {
        signed_decision(&result, &context, policy.bundle(), &decision_signer, now)
            .map_err(|error| format!("decision signing: {error:?}"))?
    };
    if let Ok(path) = env::var("VERAXIV_S22_DECISION_OUTPUT_FILE") {
        fs::write(path, &envelope).map_err(|error| error.to_string())?;
    }
    let envelope_value: Value =
        serde_json::from_slice(&envelope).map_err(|error| error.to_string())?;
    let outcome = publish_evaluation(
        &mut db,
        EvaluationPublication {
            tenant_id: &tenant,
            action_id: &action_id,
            event_id: &event_id,
            lease_owner: &owner,
            lease_token: &lease_token,
            request_digest: &request_digest,
            normalized_intent: &intent,
            decision_envelope: &envelope,
            signals: &[],
            evidence_records: &[],
        },
        &policy,
        &[decision_key],
        false,
        now,
    )
    .map_err(|error| format!("result publication: {error:?}"))?;
    Ok(
        json!({"status":"published","outcome":outcome,"decision_id":envelope_value["payload"]["decision_id"]}),
    )
}

fn main() {
    match run() {
        Ok(value) => println!("{value}"),
        Err(error) => {
            eprintln!("S22_EVALUATION_REJECTED: {error}");
            std::process::exit(1);
        }
    }
}
