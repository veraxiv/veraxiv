use serde_json::{json, Value};
use veraxiv_crypto::choice_decision::ChoiceRubric;
fn rubric() -> Value {
    json!({"type":"choice","criteria":{"read":"read","delete":"delete","unknown":"unknown"},"unknown_choice":"unknown"})
}
fn digest() -> String {
    veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(&rubric()).unwrap())
}
fn schema() -> Value {
    json!({"type":"object","additionalProperties":false,"required":["value","confidence"],"properties":{"value":{"type":"object","additionalProperties":false,"required":["type","value","answer_space_digest"],"properties":{"type":{"type":"string","const":"choice"},"value":{"type":"string","enum":["read","delete","unknown"]},"answer_space_digest":{"type":"string","const":digest()}}},"confidence":{"type":"number","minimum":0,"maximum":1}}})
}
fn observed() -> Value {
    json!({"type":"choice","choice":"delete","score":0,"raw_score":0,"confidence":0.7,"probabilities":{"read":0.1,"delete":0.8,"unknown":0.1},"answer_space_digest":digest(),"abstained":false})
}
#[test]
fn exact_closed_choice_finishes_only_as_untrusted_bounded_value() {
    let rubric = ChoiceRubric::from_schema(&schema()).unwrap();
    let finished = rubric.finish(&observed()).unwrap();
    assert_eq!(finished["value"]["value"], "delete");
    assert_eq!(finished["value"]["answer_space_digest"], digest());
    assert!(finished.get("authorization").is_none());
    veraxiv_contracts::validate_against_schema(&schema(), &finished).unwrap();
}
#[test]
fn exact_rubric_projection_retains_all_reviewed_options_and_digest() {
    let projected = ChoiceRubric::from_schema(&schema()).unwrap().projection();
    assert_eq!(projected["criteria"], rubric()["criteria"]);
    assert_eq!(projected["answer_space_digest"], digest());
    assert_eq!(projected["unknown_choice"], "unknown");
}
#[test]
fn unknown_is_unavailable_even_with_high_confidence() {
    let rubric = ChoiceRubric::from_schema(&schema()).unwrap();
    let mut input = observed();
    input["choice"] = json!("unknown");
    input["probabilities"] = json!({"read":0.1,"delete":0.1,"unknown":0.8});
    input["abstained"] = json!(true);
    assert!(rubric.finish(&input).is_err());
    input["abstained"] = json!(false);
    assert!(rubric.finish(&input).is_err());
}
#[test]
fn schema_rebound_digest_missing_unknown_and_duplicate_options_refuse() {
    for choices in [
        json!(["read", "delete"]),
        json!(["read", "read", "unknown"]),
        json!(["read", "delete", "unknown", "invented"]),
    ] {
        let mut input = schema();
        input["properties"]["value"]["properties"]["value"]["enum"] = choices;
        assert!(ChoiceRubric::from_schema(&input).is_err());
    }
    let mut bad = schema();
    bad["properties"]["value"]["properties"]["answer_space_digest"]["const"] =
        json!("sha256:".to_owned() + &"a".repeat(64));
    assert!(ChoiceRubric::from_schema(&bad).is_err());
}
#[test]
fn confidence_extra_fields_and_wrong_output_kind_refuse() {
    let rubric = ChoiceRubric::from_schema(&schema()).unwrap();
    for (field, value) in [
        ("confidence", json!(1.1)),
        ("confidence", json!("high")),
        ("type", json!("binary")),
        ("permission", json!("ALLOW")),
        ("score", json!(0.5)),
        ("raw_score", json!(1)),
        ("abstained", json!(true)),
    ] {
        let mut input = observed();
        input[field] = value;
        assert!(rubric.finish(&input).is_err());
    }
}
#[test]
fn missing_invented_negative_and_unsummed_probabilities_refuse() {
    let rubric = ChoiceRubric::from_schema(&schema()).unwrap();
    for distribution in [
        json!({"read":0.1,"delete":0.8}),
        json!({"read":0.1,"delete":0.8,"invented":0.1}),
        json!({"read":-0.1,"delete":0.8,"unknown":0.3}),
        json!({"read":0.1,"delete":0.8,"unknown":0.2}),
    ] {
        let mut input = observed();
        input["probabilities"] = distribution;
        assert!(rubric.finish(&input).is_err());
    }
}
#[test]
fn nonmaximal_or_unreviewed_choice_cannot_finish() {
    let rubric = ChoiceRubric::from_schema(&schema()).unwrap();
    for name in ["read", "invented"] {
        let mut input = observed();
        input["choice"] = json!(name);
        assert!(rubric.finish(&input).is_err());
    }
}
#[test]
fn open_schema_and_unbounded_labels_are_not_a_closed_native_choice() {
    let mut open = schema();
    open["properties"]["value"]["additionalProperties"] = json!(true);
    assert!(ChoiceRubric::from_schema(&open).is_err());
    for name in ["../other".to_string(), "x".repeat(129)] {
        let mut bad = schema();
        bad["properties"]["value"]["properties"]["value"]["enum"] =
            json!(["read", name, "unknown"]);
        assert!(ChoiceRubric::from_schema(&bad).is_err());
    }
}
