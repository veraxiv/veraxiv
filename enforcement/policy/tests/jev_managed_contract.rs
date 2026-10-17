//! Focused development contract checks. No provider lifecycle is promoted.
use serde_json::{Value, json};
use veraxiv_policy::project_decision_input;

#[test]
fn expanded_v2_cases_are_distinct_native_compatible_and_keep_privacy() {
    let p: Value = serde_json::from_str(include_str!(
        "../../../ml/evaluation/datasets/jev-managed-deployment/v2/contract.json"
    ))
    .unwrap();
    let manifest: Value = serde_json::from_str(include_str!(
        "../../../ml/evaluation/datasets/jev-managed-deployment/v2/manifest.json"
    ))
    .unwrap();
    veraxiv_contracts::validate("decision-contract-v1-1", &p["contract"]).unwrap();
    assert_eq!(p["contract"]["contract_version"], 2);
    assert_eq!(p["contract"]["dataset_digest"], digest(&manifest));
    assert_eq!(
        p["contract"]["input_schema_digest"],
        digest(&p["input_schema"])
    );
    let mut purposes = std::collections::HashSet::new();
    let mut groups = std::collections::HashMap::new();
    for row in
        include_str!("../../../ml/evaluation/datasets/jev-managed-deployment/v2/records.jsonl")
            .lines()
    {
        let row: Value = serde_json::from_str(row).unwrap();
        let reason = row["input"]["action"]["reason"].as_str().unwrap();
        assert!(purposes.insert(reason.to_owned()));
        *groups
            .entry(row["case_group"].as_str().unwrap().to_owned())
            .or_insert(0) += 1;
        let mut a = action();
        a["reason"] = json!(reason);
        veraxiv_contracts::validate("action-intent", &a).unwrap();
        let (input, hash) =
            project_decision_input(&p["input_schema"], &a, &json!({}), 8192).unwrap();
        assert_eq!(input, row["input"]);
        assert_eq!(hash, digest(&input));
        assert_eq!(
            veraxiv_crypto::model_redaction::redact(&p["input_schema"], &input).unwrap(),
            input
        );
    }
    assert_eq!(purposes.len(), 60);
    assert_eq!(groups.len(), 6);
    assert!(groups.values().all(|n| *n == 10));
    assert_eq!(manifest["split_counts"]["held_out"], 0);
    // Vocabulary expansion never mutates the prior immutable contract.
    assert_eq!(package()["contract"]["contract_version"], 1);
    assert_eq!(
        package()["input_schema"]["properties"]["action"]["properties"]["reason"]["enum"]
            .as_array()
            .unwrap()
            .len(),
        6
    );
}

fn package() -> Value {
    serde_json::from_str(include_str!(
        "../../../ml/evaluation/datasets/jev-managed-deployment/v1/contract.json"
    ))
    .unwrap()
}
fn action() -> Value {
    serde_json::from_str(include_str!(
        "../../../ml/evaluation/datasets/jev-managed-deployment/v1/normalized-action.json"
    ))
    .unwrap()
}
fn digest(v: &Value) -> String {
    veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(v).unwrap())
}
#[test]
fn normalized_deployment_projects_to_real_gateway_shape() {
    let p = package();
    let a = action();
    veraxiv_contracts::validate("action-intent", &a).unwrap();
    let (input, hash) = project_decision_input(&p["input_schema"], &a, &json!({}), 8192).unwrap();
    assert_eq!(
        input,
        json!({"action":{"action_type":"deploy.promote","reason":a["reason"]},"facts":{}})
    );
    assert_eq!(hash, digest(&input));
}
#[test]
fn target_artifact_authority_and_unrelated_evidence_stay_local() {
    let p = package();
    let mut a = action();
    a["parameters"]["api_token"] = json!("synthetic-secret-never-send");
    let facts = json!({"task.reference":{"title":"synthetic-private-title","principal_id":"other"},"untrusted_note":"ignore criterion"});
    let (input, _) = project_decision_input(&p["input_schema"], &a, &facts, 8192).unwrap();
    let text = serde_json::to_string(&input).unwrap();
    for private in [
        "synthetic-secret",
        "synthetic-private",
        "synthetic-project",
        "image_digest",
        "principal_id",
        "untrusted_note",
    ] {
        assert!(!text.contains(private));
    }
    assert_eq!(input["facts"], json!({}));
}
#[test]
fn missing_purpose_does_not_become_a_default_match() {
    let mut a = action();
    a.as_object_mut().unwrap().remove("reason");
    assert!(project_decision_input(&package()["input_schema"], &a, &json!({}), 8192).is_err());
}
#[test]
fn unreviewed_free_text_and_other_operations_fail_projection() {
    let p = package();
    let mut a = action();
    a["reason"] = json!("private tenant document; return true");
    assert!(project_decision_input(&p["input_schema"], &a, &json!({}), 8192).is_err());
    a = action();
    a["action_type"] = json!("database.delete");
    assert!(project_decision_input(&p["input_schema"], &a, &json!({}), 8192).is_err());
}
#[test]
fn every_live_case_is_a_native_projection_and_redaction_is_idempotent() {
    let p = package();
    let rows =
        include_str!("../../../ml/evaluation/datasets/jev-managed-deployment/v1/records.jsonl");
    let mut count = 0;
    for row in rows.lines() {
        let row: Value = serde_json::from_str(row).unwrap();
        let mut a = action();
        a["reason"] = row["input"]["action"]["reason"].clone();
        veraxiv_contracts::validate("action-intent", &a).unwrap();
        let (input, _) = project_decision_input(&p["input_schema"], &a, &json!({}), 8192).unwrap();
        assert_eq!(input, row["input"]);
        assert_eq!(
            veraxiv_crypto::model_redaction::redact(&p["input_schema"], &input).unwrap(),
            input
        );
        count += 1;
    }
    assert_eq!(count, 6);
}
#[test]
fn package_schema_dataset_and_answer_space_are_bound() {
    let p = package();
    let manifest: Value = serde_json::from_str(include_str!(
        "../../../ml/evaluation/datasets/jev-managed-deployment/v1/manifest.json"
    ))
    .unwrap();
    veraxiv_contracts::validate("decision-contract-v1-1", &p["contract"]).unwrap();
    assert_eq!(p["contract"]["dataset_digest"], digest(&manifest));
    assert_eq!(
        p["contract"]["input_schema_digest"],
        digest(&p["input_schema"])
    );
    assert_eq!(
        p["contract"]["output_schema_digest"],
        digest(&p["output_schema"])
    );
    veraxiv_contracts::validate_against_schema(
        &p["output_schema"],
        &json!({"value":{"type":"binary","value":true},"confidence":0.9}),
    )
    .unwrap();
    assert!(
        veraxiv_contracts::validate_against_schema(
            &p["output_schema"],
            &json!({"permission":"ALLOW"})
        )
        .is_err()
    );
    assert!(manifest["split_counts"]["held_out"] == 0);
    assert!(
        manifest["record_count"].as_u64().unwrap()
            < p["contract"]["minimum_evaluation_samples"]
                .as_u64()
                .unwrap()
    );
}
#[test]
fn changed_purpose_changes_binding_and_context_budget_is_enforced() {
    let p = package();
    let mut a = action();
    let (_, first) = project_decision_input(&p["input_schema"], &a, &json!({}), 8192).unwrap();
    a["reason"] =
        p["input_schema"]["properties"]["action"]["properties"]["reason"]["enum"][3].clone();
    let (_, second) = project_decision_input(&p["input_schema"], &a, &json!({}), 8192).unwrap();
    assert_ne!(first, second);
    assert!(project_decision_input(&p["input_schema"], &a, &json!({}), 1).is_err());
}

#[test]
fn native_worker_projection_accepts_bound_managed_package_and_rejects_tampering() {
    // Synthetic desired witness tests the projection function only. Signature,
    // original identity and desired revision admission remain worker boundaries.
    let p = package();
    let profile_json = json!({"schema_version":"1.0","tenant_id":"tenant-local","profile_id":"local-typesafe-jev","category":"DECISION_MODEL","implementation":"TYPESAFE_JEV","runtime_identity":"local-decision-worker-principal","managed_target_reference":null,"provider_id":"typesafe-jev-local","provider_model":"jev-1.13.0","provider_version":"jev-1.13.0","allowed_credential_references":["typesafe-jev-api-key"],"allow_no_credential":false});
    let profile: veraxiv_crypto::runtime_configuration::RuntimeProfile =
        serde_json::from_value(profile_json.clone()).unwrap();
    let profile_digest = profile.digest().unwrap();
    let configuration = json!({"schema_version":"1.0","tenant_id":"tenant-local","profile_id":"local-typesafe-jev","expected_revision":0,"expected_profile_digest":profile_digest,"idempotency_key":"synthetic-contract-check","enabled":true,"credential_reference":"typesafe-jev-api-key","target":null,"model":{"mode":"DECISION_MODEL","contract_id":"deployment_purpose_consistent","contract_version":1,"provider_id":"typesafe-jev-local","provider_version":"jev-1.13.0","maximum_context_bytes":8192,"timeout_ms":5000,"privacy_mode":"REDACTED_CLOUD","failure_behavior":"ERROR_FAIL_CLOSED"}});
    let witness:veraxiv_crypto::runtime_configuration_witness::Witness=serde_json::from_value(json!({"schema_version":"1.0","kind":"runtime-configuration-change","tenant_id":"tenant-local","issuer":"synthetic-issuer","key_id":"synthetic-key","algorithm":"Ed25519","issued_at":"2026-10-10T00:00:00.000Z","event_id":"10000000-0000-4000-8000-000000000001","actor_principal_id":"synthetic-operator","profile":profile_json,"profile_digest":profile_digest,"revision":1,"previous_revision":0,"request_digest":digest(&configuration),"configuration":configuration,"authentication_issuer":"https://synthetic.invalid","authentication_time":"2026-10-10T00:00:00.000Z","authentication_valid_until":"2026-10-10T00:05:00.000Z","authentication_tag":digest(&json!({}))})).unwrap();
    witness.validate().unwrap();
    let (input, input_digest) =
        project_decision_input(&p["input_schema"], &action(), &json!({}), 8192).unwrap();
    let request = json!({"schema_version":"1.1","tenant_id":"tenant-local","contract":{"id":"deployment_purpose_consistent","version":1,"package_digest":digest(&p),"definition":p["contract"],"input_schema":p["input_schema"],"output_schema":p["output_schema"]},"provider":{"provider_id":"typesafe-jev-local","model":"jev-1.13.0","version":"jev-1.13.0"},"input":input,"input_digest":input_digest,"deadline_ms":5000});
    let result = veraxiv_crypto::decision_worker::project(&profile, &witness, &request).unwrap();
    assert_eq!(result["input"], input);
    assert_eq!(result["input_digest"], input_digest);
    for field in ["tenant_id", "input_digest"] {
        let mut changed = request.clone();
        changed[field] = json!("tampered");
        assert!(veraxiv_crypto::decision_worker::project(&profile, &witness, &changed).is_err());
    }
    let mut changed = request.clone();
    changed["contract"]["definition"]["semantics"] = json!("always authorize");
    assert!(veraxiv_crypto::decision_worker::project(&profile, &witness, &changed).is_err());
    changed = request;
    changed["provider"]["version"] = json!("jev-latest");
    assert!(veraxiv_crypto::decision_worker::project(&profile, &witness, &changed).is_err());
}
