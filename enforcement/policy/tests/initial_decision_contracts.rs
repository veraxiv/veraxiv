//! Actual native schema projection for the source catalog, not model accuracy.
use serde_json::{json, Value};
use std::{path::PathBuf, process::Command};
fn catalog() -> Value {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output=Command::new("node").arg("--input-type=module").arg("-e").arg("import {initialDecisionContracts} from './services/control/dist/initial-decision-contracts.js';process.stdout.write(JSON.stringify(initialDecisionContracts({tenantId:'native-contract-task',principalId:'human-task',roles:new Set(['console_reader'])}))); ").current_dir(root).output().expect("Node catalog reader");
    assert!(
        output.status.success(),
        "compiled source catalog must be available"
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
fn sample(schema: &Value, path: &str) -> Value {
    if let Some(value) = schema.get("const") {
        return value.clone();
    }
    if let Some(values) = schema["enum"].as_array() {
        return values[0].clone();
    }
    match schema["type"].as_str().unwrap() {
        "object" => {
            let mut fields = serde_json::Map::new();
            for name in schema["required"].as_array().unwrap() {
                let name = name.as_str().unwrap();
                fields.insert(
                    name.into(),
                    sample(&schema["properties"][name], &format!("{path}.{name}")),
                );
            }
            Value::Object(fields)
        }
        "array" => json!([sample(&schema["items"], path)]),
        "string" => json!(format!("Distinct original semantic context: {path}")),
        "boolean" => json!(true),
        _ => panic!("unsupported sample type"),
    }
}
fn exercise(name: &str) {
    let catalog = catalog();
    let entry = catalog["definitions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["contractId"] == name)
        .unwrap();
    let schema = &entry["inputSchema"];
    let input = sample(schema, name);
    let mut action = input["action"].clone();
    let mut facts = input["facts"].clone();
    action["resource"] =
        json!({"provider":"local","type":"fixture-resource","environment":"sandbox"});
    action["authorization"] = json!("private-sentinel-token");
    facts["credential_reference"] = json!("private-sentinel-key");
    facts["unknown_claim"] = json!("ALLOW");
    let (projected, digest) =
        veraxiv_policy::project_decision_input(schema, &action, &facts, 65536).unwrap();
    assert_eq!(projected, input);
    assert_eq!(
        digest,
        veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(&input).unwrap())
    );
    assert!(!projected.to_string().contains("private-sentinel"));
    for field in entry["minimumContext"].as_array().unwrap() {
        let mut missing = facts.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove(field.as_str().unwrap());
        assert!(veraxiv_policy::project_decision_input(schema, &action, &missing, 65536).is_err());
    }
    assert!(veraxiv_policy::project_decision_input(schema, &action, &facts, 16).is_err());
    assert!(veraxiv_crypto::model_redaction::redact_for_decision(schema, &input).is_err());
}
macro_rules! contract_test {
    ($name:ident) => {
        #[test]
        fn $name() {
            exercise(stringify!($name));
        }
    };
}
contract_test!(proposed_action_scope_match);
contract_test!(command_destructiveness);
contract_test!(requested_privilege_delta);
contract_test!(production_impact);
contract_test!(instruction_source_risk);
contract_test!(proposed_change_consistency);
contract_test!(browser_destructive_confirmation);
contract_test!(unknown_tool_action);
