// Generated record-local predicates.
use crate::{Error, Result};
use serde_json::Value;
pub const TIMESTAMP_ORDERS: &[(&str, &str, bool)] = &[
    ("created_at", "expires_at", true),
    ("issued_at", "expires_at", true),
    ("not_before", "expires_at", true),
    ("approved_at", "expires_at", true),
    ("collected_at", "expires_at", true),
    ("observed_at", "collected_at", false),
    ("started_at", "completed_at", false),
    ("issued_at", "admitted_at", false),
    ("admitted_at", "expires_at", true),
    ("issued_at", "not_before", false),
];
pub fn validate_predicates(name: &str, v: &Value) -> Result<()> {
    match name {
        "inclusion-proof" => {
            if v["leaf_index"].as_f64().ok_or(Error::Semantic)?
                >= v["tree_size"].as_f64().ok_or(Error::Semantic)?
            {
                return Err(Error::Semantic);
            }
        }
        "consistency-proof" => {
            if v["old_tree_size"].as_f64().ok_or(Error::Semantic)?
                > v["new_tree_size"].as_f64().ok_or(Error::Semantic)?
            {
                return Err(Error::Semantic);
            }
        }
        "reconciliation-result" => {
            if (v["status"] == "VERIFIED")
                && ((v.get("after").is_none())
                    || (v["desired_state_digest"] != v["observed_state_digest"]))
            {
                return Err(Error::Semantic);
            }
        }
        "action-state" => {
            if (v["lifecycle"] != "EVALUATING")
                && ((v["execution"] != "NOT_STARTED") || (v["reconciliation"] != "NOT_STARTED"))
            {
                return Err(Error::Semantic);
            }
            if (v["execution"] == "CLAIMED")
                && ((v["normalization_complete"] != true) || (v["authorization"] != "ALLOW"))
            {
                return Err(Error::Semantic);
            }
            if ((v["execution"] == "NOT_STARTED") || (v["execution"] == "CLAIMED"))
                && (v["reconciliation"] != "NOT_STARTED")
            {
                return Err(Error::Semantic);
            }
            if (v["reconciliation"] != "NOT_STARTED")
                && ((v.get("dispatch_evidence").is_none())
                    && (v.get("external_execution_evidence").is_none()))
            {
                return Err(Error::Semantic);
            }
            if (v["reconciliation"] == "VERIFIED")
                && ((v["execution"] != "EXECUTED")
                    || (!(v["trusted_observations"]
                        .as_array()
                        .is_some_and(|a| !a.is_empty()))))
            {
                return Err(Error::Semantic);
            }
            if (v["authorization"] == "ALLOW") && (v["normalization_complete"] != true) {
                return Err(Error::Semantic);
            }
            if (v["receipt"] != "NOT_ISSUED") && (v.get("signed_snapshot").is_none()) {
                return Err(Error::Semantic);
            }
            if (v["receipt"] == "COMMITTED")
                && ((v.get("log_inclusion").is_none()) || (v.get("checkpoint").is_none()))
            {
                return Err(Error::Semantic);
            }
        }
        "execution-record" => {
            if ((v["execution_status"] == "NOT_STARTED") || (v["execution_status"] == "CLAIMED"))
                && (v["reconciliation_status"] != "NOT_STARTED")
            {
                return Err(Error::Semantic);
            }
            if (v["reconciliation_status"] == "VERIFIED")
                && ((v["execution_status"] != "EXECUTED")
                    || (v.get("post_state").is_none())
                    || (v["actual_capability"] != "L4"))
            {
                return Err(Error::Semantic);
            }
        }
        "execution-receipt" => {
            if ((v["execution_status"] == "NOT_STARTED") || (v["execution_status"] == "CLAIMED"))
                && (v["reconciliation_status"] != "NOT_STARTED")
            {
                return Err(Error::Semantic);
            }
            if (v["reconciliation_status"] == "VERIFIED")
                && ((v["execution_status"] != "EXECUTED")
                    || (v.get("post_state").is_none())
                    || (v["actual_capability"] != "L4"))
            {
                return Err(Error::Semantic);
            }
            if (v["assurance"] == "OBSERVE_ONLY") && (v["actual_capability"] != "L0") {
                return Err(Error::Semantic);
            }
            if (v["assurance"] == "ADVISORY") && (v["actual_capability"] != "L1") {
                return Err(Error::Semantic);
            }
            if (v["assurance"] == "PRE_EXECUTION_GATE") && (v["actual_capability"] != "L2") {
                return Err(Error::Semantic);
            }
            if (v["assurance"] == "SDK_GATED") && (v["actual_capability"] != "L2") {
                return Err(Error::Semantic);
            }
            if (v["assurance"] == "MANAGED_EXECUTION") && (v["actual_capability"] != "L3") {
                return Err(Error::Semantic);
            }
            if (v["assurance"] == "MANAGED_EXECUTION_WITH_RECONCILIATION")
                && (v["actual_capability"] != "L4")
            {
                return Err(Error::Semantic);
            }
        }
        _ => {}
    }
    Ok(())
}
