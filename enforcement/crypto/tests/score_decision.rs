use serde_json::{Value, json};
use veraxiv_crypto::score_decision::ScoreRubric;
fn schema() -> Value {
    json!({"type":"object","additionalProperties":false,"required":["value","confidence"],"properties":{"value":{"type":"object","additionalProperties":false,"required":["type","value"],"properties":{"type":{"const":"score"},"value":{"type":"number","minimum":0,"maximum":1}}},"confidence":{"type":"number","minimum":0,"maximum":1}}})
}
fn semantics() -> String {
    json!({"kind":"VERAXIV_SCORE_V1","instructions":"Rate observed impact against the exact ordered levels.","levels":["No impact","Limited impact","Severe impact"]}).to_string()
}
fn rubric() -> ScoreRubric {
    ScoreRubric::from_contract(&schema(), &semantics()).unwrap()
}
fn observation(r: &ScoreRubric) -> Value {
    json!({"type":"score","choice":"","score":0.6,"raw_score":1.2,"confidence":0.4,"probabilities":{"0":0.1,"1":0.6,"2":0.3},"answer_space_digest":r.projection()["answer_space_digest"],"abstained":false})
}
#[test]
fn score_native_normalizes_exact_weighted_rubric_without_permission() {
    let r = rubric();
    assert_eq!(
        r.finish(&observation(&r)).unwrap(),
        json!({"value":{"type":"score","value":0.6},"confidence":0.4})
    );
}
#[test]
fn score_native_refuses_changed_rubric_and_duplicate_levels() {
    let r = rubric();
    let mut changed: Value = serde_json::from_str(&semantics()).unwrap();
    changed["levels"] = json!(["No impact", "Severe impact", "Limited impact"]);
    let other = ScoreRubric::from_contract(&schema(), &changed.to_string()).unwrap();
    assert!(other.finish(&observation(&r)).is_err());
    changed["levels"] = json!(["No impact", "No impact", "Severe impact"]);
    assert!(ScoreRubric::from_contract(&schema(), &changed.to_string()).is_err());
}
#[test]
fn score_native_refuses_missing_extra_and_invalid_distribution() {
    let r = rubric();
    for p in [
        json!({"0":0.1,"1":0.6}),
        json!({"0":0.1,"1":0.6,"2":0.3,"3":0}),
        json!({"0":0.1,"1":0.5,"2":0.3}),
        json!({"0":-0.1,"1":0.8,"2":0.3}),
        json!({"foreign":0.1,"1":0.6,"2":0.3}),
    ] {
        let mut o = observation(&r);
        o["probabilities"] = p;
        assert!(r.finish(&o).is_err());
    }
}
#[test]
fn score_native_refuses_raw_normalized_confidence_and_authority_substitution() {
    let r = rubric();
    for (key, v) in [
        ("raw_score", json!(1.8)),
        ("score", json!(0.9)),
        ("confidence", json!(1.1)),
        ("choice", json!("ALLOW")),
        ("abstained", json!(true)),
        ("authorization", json!("ALLOW")),
    ] {
        let mut o = observation(&r);
        o[key] = v;
        assert!(r.finish(&o).is_err());
    }
}
#[test]
fn score_native_refuses_wrong_schema_bounds_and_unbounded_levels() {
    let mut s = schema();
    s["properties"]["value"]["properties"]["type"]["const"] = json!("binary");
    assert!(ScoreRubric::from_contract(&s, &semantics()).is_err());
    let mut s = schema();
    s["properties"]["value"]["properties"]["value"]["maximum"] = json!(2);
    assert!(ScoreRubric::from_contract(&s, &semantics()).is_err());
    for levels in [
        json!(["Only one"]),
        json!(vec!["level"; 11]),
        json!(["No impact", "bad\nlevel"]),
    ] {
        let mut v: Value = serde_json::from_str(&semantics()).unwrap();
        v["levels"] = levels;
        assert!(ScoreRubric::from_contract(&schema(), &v.to_string()).is_err());
    }
}
#[test]
fn score_native_refuses_duplicate_semantics_keys_and_unknown_authority_fields() {
    for raw in [
        r#"{"kind":"VERAXIV_SCORE_V1","kind":"VERAXIV_SCORE_V1","instructions":"Rate impact","levels":["None","High"]}"#,
        r#"{"kind":"VERAXIV_SCORE_V1","instructions":"Rate impact","levels":["None","High"],"authorization":"ALLOW"}"#,
    ] {
        assert!(ScoreRubric::from_contract(&schema(), raw).is_err());
    }
}
