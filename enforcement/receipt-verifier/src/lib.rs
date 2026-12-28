//! Offline receipt verification against operator-supplied trust roots.
//! A valid signature proves signer control, never policy correctness or safety.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use veraxiv_crypto::{TrustedKey, object_digest, parse, raw_digest, verify_envelope};

const MAX_BUNDLE_BYTES: usize = 1_048_576;
pub mod generic_observation;
pub mod github_merge_history;
pub mod trust;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Check {
    Pass,
    Fail,
    NotProvided,
    NotRequired,
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checks {
    pub action_digest: Check,
    pub evidence_root: Check,
    pub issuer_at_issuance: Check,
    pub policy_digest: Check,
    pub schema: Check,
    pub signature: Check,
    pub transparency: Check,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signals: Option<Check>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationResult {
    pub schema_version: String,
    pub status: String,
    pub checks: Checks,
    pub diagnostic_codes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assurance: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconciliation_status: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct Options<'a> {
    pub tenant_id: &'a str,
    pub p256_enabled: bool,
    pub require_transparency: bool,
}

#[derive(Debug)]
pub enum Error {
    Bundle,
    Unsupported,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bundle => f.write_str("invalid receipt bundle"),
            Self::Unsupported => f.write_str("unsupported receipt proof"),
        }
    }
}
impl std::error::Error for Error {}

pub fn verify_bundle(
    raw: &[u8],
    keys: &[TrustedKey],
    options: Options<'_>,
) -> Result<VerificationResult, Error> {
    if raw.is_empty() || raw.len() > MAX_BUNDLE_BYTES || options.tenant_id.is_empty() {
        return Err(Error::Bundle);
    }
    let bundle = parse(raw).map_err(|_| Error::Bundle)?;
    let bundle_version = get_text(&bundle, "schema_version");
    let result_version = match bundle_version {
        "1.0" => "1.0",
        "1.1" => "1.1",
        _ => return Err(Error::Unsupported),
    };
    let bundle_schema = if bundle_version == "1.1" {
        "receipt-bundle-v1-1"
    } else {
        "receipt-bundle"
    };
    veraxiv_contracts::validate(bundle_schema, &bundle).map_err(|_| Error::Bundle)?;
    let receipt_env = bundle.get("receipt").ok_or(Error::Bundle)?;
    let receipt_payload = receipt_env.get("payload").ok_or(Error::Bundle)?;
    let tenant = receipt_payload
        .get("tenant_id")
        .and_then(Value::as_str)
        .ok_or(Error::Bundle)?;
    if tenant != options.tenant_id {
        return Err(Error::Bundle);
    }
    let receipt_bytes =
        veraxiv_crypto::canonicalize_value(receipt_env).map_err(|_| Error::Bundle)?;
    let receipt_signature = verify_envelope(
        &receipt_bytes,
        "execution-receipt",
        options.tenant_id,
        keys,
        options.p256_enabled,
    );
    let mut checks = Checks {
        action_digest: Check::Unavailable,
        evidence_root: Check::Unavailable,
        issuer_at_issuance: if receipt_signature.is_ok() {
            Check::Pass
        } else {
            Check::Fail
        },
        policy_digest: Check::Unavailable,
        schema: Check::Pass,
        signature: if receipt_signature.is_ok() {
            Check::Pass
        } else {
            Check::Fail
        },
        transparency: if options.require_transparency {
            Check::Unavailable
        } else {
            Check::NotProvided
        },
        signals: (result_version == "1.1").then_some(Check::NotRequired),
    };
    let mut diagnostics = Vec::new();
    let mut signal_evidence_failed = false;
    let decision_missing = bundle.get("decision").is_none();
    let mut decision_evidence_mismatch = false;
    if let Some(decision) = bundle.get("decision") {
        let bytes = veraxiv_crypto::canonicalize_value(decision).map_err(|_| Error::Bundle)?;
        let payload = decision.get("payload").ok_or(Error::Bundle)?;
        if verify_envelope(
            &bytes,
            "policy-decision",
            options.tenant_id,
            keys,
            options.p256_enabled,
        )
        .is_err()
            || raw_digest(&bytes) != get_text(receipt_payload, "decision_digest")
            || get_text(payload, "decision_id") != get_text(receipt_payload, "decision_id")
            || get_text(payload, "action_id") != get_text(receipt_payload, "action_id")
            || get_text(payload, "action_digest") != get_text(receipt_payload, "action_digest")
            || get_text(payload, "principal_id") != get_text(receipt_payload, "principal_id")
            || get_text(payload, "policy_bundle_digest")
                != get_text(receipt_payload, "policy_bundle_digest")
            || get_text(payload, "outcome") != "ALLOW"
        {
            checks.signature = Check::Fail;
            diagnostics.push("DECISION-SIGNATURE-OR-BINDING-INVALID".into());
        }
        decision_evidence_mismatch =
            get_text(payload, "evidence_root") != get_text(receipt_payload, "evidence_root");
    } else {
        diagnostics.push("DECISION-DISCLOSURE-MISSING".into());
    }
    let receipt_digest = get_text(receipt_payload, "action_digest");
    if let Some(action) = bundle.get("action") {
        let action_tenant = get_text(action, "tenant_id");
        let action_id = get_text(action, "action_id");
        let receipt_id = get_text(receipt_payload, "action_id");
        let bytes = veraxiv_crypto::canonicalize_value(action).map_err(|_| Error::Bundle)?;
        let digest = object_digest("action-intent", &bytes).map_err(|_| Error::Bundle)?;
        checks.action_digest =
            if digest == receipt_digest && action_tenant == tenant && action_id == receipt_id {
                Check::Pass
            } else {
                Check::Fail
            };
    }
    if let Some(policy_env) = bundle.get("policy") {
        let policy_payload = policy_env.get("payload").ok_or(Error::Bundle)?;
        let bytes =
            veraxiv_crypto::canonicalize_value(policy_payload).map_err(|_| Error::Bundle)?;
        let digest = object_digest("policy-bundle", &bytes).map_err(|_| Error::Bundle)?;
        let policy_signature = veraxiv_crypto::canonicalize_value(policy_env)
            .ok()
            .and_then(|env| {
                verify_envelope(
                    &env,
                    "policy-bundle",
                    options.tenant_id,
                    keys,
                    options.p256_enabled,
                )
                .ok()
            });
        checks.policy_digest = if digest == get_text(receipt_payload, "policy_bundle_digest")
            && policy_signature.is_some()
        {
            Check::Pass
        } else {
            Check::Fail
        };
    }
    if let Some(signal_values) = bundle.get("signal_evidence") {
        let signal_check = verify_signal_attestations(
            &bundle,
            signal_values,
            tenant,
            receipt_payload,
            keys,
            options.p256_enabled,
        );
        checks.signals = Some(signal_check);
        if signal_check == Check::Fail {
            signal_evidence_failed = true;
            diagnostics.push("SIGNAL-EVIDENCE-INVALID".into());
        }
    } else if let Some(decision_env) = bundle.get("decision") {
        let refs = decision_env
            .pointer("/payload/signal_refs")
            .and_then(Value::as_array);
        if refs.is_some_and(|refs| !refs.is_empty()) {
            signal_evidence_failed = true;
            if result_version == "1.1" {
                checks.signals = Some(Check::Fail);
            }
            diagnostics.push("SIGNAL-EVIDENCE-MISSING".into());
        }
    }
    let empty_root = raw_digest(b"");
    match bundle.get("evidence").and_then(Value::as_array) {
        Some(records) => {
            let mut ids = HashSet::new();
            let mut all_signatures_valid = true;
            for env in records {
                let payload = env.get("payload").ok_or(Error::Bundle)?;
                let id = get_text(payload, "evidence_id").to_string();
                if !ids.insert(id.clone()) {
                    return Err(Error::Bundle);
                }
                let canonical =
                    veraxiv_crypto::canonicalize_value(env).map_err(|_| Error::Bundle)?;
                if verify_envelope(
                    &canonical,
                    "evidence-record",
                    options.tenant_id,
                    keys,
                    options.p256_enabled,
                )
                .is_err()
                {
                    all_signatures_valid = false;
                }
            }
            let root =
                veraxiv_crypto::evidence_envelope_root(records).map_err(|_| Error::Bundle)?;
            checks.evidence_root =
                if all_signatures_valid && root == get_text(receipt_payload, "evidence_root") {
                    Check::Pass
                } else {
                    Check::Fail
                };
        }
        None if get_text(receipt_payload, "evidence_root") == empty_root => {
            checks.evidence_root = Check::Pass
        }
        None => checks.evidence_root = Check::Unavailable,
    }
    if decision_evidence_mismatch {
        checks.evidence_root = Check::Fail;
    }
    match (bundle.get("inclusion"), bundle.get("checkpoint")) {
        (Some(proof), Some(checkpoint_env)) => {
            let checkpoint_payload = checkpoint_env.get("payload").ok_or(Error::Bundle)?;
            let checkpoint_bytes =
                veraxiv_crypto::canonicalize_value(checkpoint_env).map_err(|_| Error::Bundle)?;
            let trusted = verify_envelope(
                &checkpoint_bytes,
                "log-checkpoint",
                options.tenant_id,
                keys,
                options.p256_enabled,
            )
            .is_ok();
            let root_ok = proof_root(proof, &receipt_bytes)
                .map(|root| {
                    root == get_text(checkpoint_payload, "root_hash")
                        && get_text(proof, "log_id") == get_text(checkpoint_payload, "log_id")
                        && proof.get("tree_size").and_then(Value::as_u64)
                            == checkpoint_payload.get("tree_size").and_then(Value::as_u64)
                })
                .unwrap_or(false);
            checks.transparency = if trusted && root_ok {
                Check::Pass
            } else {
                Check::Fail
            };
        }
        (None, None) if options.require_transparency => checks.transparency = Check::Unavailable,
        (None, None) => checks.transparency = Check::NotProvided,
        _ => checks.transparency = Check::Fail,
    }
    if checks.action_digest == Check::Fail {
        diagnostics.push("ACTION-DIGEST-MISMATCH".into());
    }
    if checks.policy_digest == Check::Fail {
        diagnostics.push("POLICY-DIGEST-MISMATCH".into());
    }
    if checks.evidence_root == Check::Fail {
        diagnostics.push("EVIDENCE-ROOT-MISMATCH".into());
    }
    if checks.signature == Check::Fail {
        diagnostics.push("SIGNATURE-OR-TRUST-INVALID".into());
    }
    if checks.transparency == Check::Fail {
        diagnostics.push("TRANSPARENCY-PROOF-INVALID".into());
    }
    if checks.transparency == Check::Unavailable {
        diagnostics.push("TRANSPARENCY-PROOF-UNAVAILABLE".into());
    }
    if checks.action_digest == Check::Unavailable
        || checks.policy_digest == Check::Unavailable
        || checks.evidence_root == Check::Unavailable
    {
        diagnostics.push("DISCLOSURE-INCOMPLETE".into());
    }
    let approval_disclosure =
        verify_authority_references(&bundle, receipt_payload, keys, options, true);
    let delegation_disclosure =
        verify_authority_references(&bundle, receipt_payload, keys, options, false);
    for (label, check) in [
        ("APPROVAL", approval_disclosure),
        ("DELEGATION", delegation_disclosure),
    ] {
        if check == Check::Fail {
            diagnostics.push(format!("{label}-DISCLOSURE-INVALID"));
        }
        if check == Check::Unavailable {
            diagnostics.push(format!("{label}-DISCLOSURE-INCOMPLETE"));
        }
    }
    let failed = [
        &checks.action_digest,
        &checks.evidence_root,
        &checks.issuer_at_issuance,
        &checks.policy_digest,
        &checks.schema,
        &checks.signature,
        &checks.transparency,
        &checks.signals.unwrap_or(Check::NotRequired),
    ]
    .contains(&&Check::Fail)
        || signal_evidence_failed
        || approval_disclosure == Check::Fail
        || delegation_disclosure == Check::Fail;
    let incomplete = decision_missing
        || approval_disclosure == Check::Unavailable
        || delegation_disclosure == Check::Unavailable
        || [
            &checks.action_digest,
            &checks.evidence_root,
            &checks.policy_digest,
            &checks.transparency,
            &checks.signals.unwrap_or(Check::NotRequired),
        ]
        .contains(&&Check::Unavailable);
    let status = if failed {
        "INVALID"
    } else if incomplete {
        "INCOMPLETE"
    } else {
        "VERIFIED_UNDER_POLICY"
    };
    let result = VerificationResult {
        schema_version: result_version.into(),
        status: status.into(),
        checks,
        diagnostic_codes: diagnostics,
        assurance: receipt_payload
            .get("assurance")
            .and_then(Value::as_str)
            .map(str::to_string),
        execution_status: receipt_payload
            .get("execution_status")
            .and_then(Value::as_str)
            .map(str::to_string),
        reconciliation_status: receipt_payload
            .get("reconciliation_status")
            .and_then(Value::as_str)
            .map(str::to_string),
    };
    let encoded = serde_json::to_value(&result).map_err(|_| Error::Bundle)?;
    let result_schema = if result_version == "1.1" {
        "verification-result-v1-1"
    } else {
        "verification-result"
    };
    veraxiv_contracts::validate(result_schema, &encoded).map_err(|_| Error::Bundle)?;
    Ok(result)
}

/// Verify the signed objects named by the receipt. Historical reviewer roles,
/// revocation and quota state remain attestations of the trusted receipt issuer;
/// signatures and these bindings do not establish current execution authority.
fn verify_authority_references(
    bundle: &Value,
    receipt: &Value,
    keys: &[TrustedKey],
    options: Options<'_>,
    approval: bool,
) -> Check {
    let (reference_field, disclosure_field, kind, id_field) = if approval {
        (
            "approval_refs",
            "approvals",
            "approval-record",
            "approval_id",
        )
    } else {
        (
            "delegation_refs",
            "delegations",
            "delegation-grant",
            "grant_id",
        )
    };
    let Some(references) = receipt[reference_field].as_array() else {
        return Check::Fail;
    };
    if references.is_empty() {
        if bundle[disclosure_field]
            .as_array()
            .is_some_and(|objects| !objects.is_empty())
        {
            return Check::Fail;
        }
        if approval
            && (bundle
                .pointer("/decision/payload/risk_tier")
                .is_some_and(|tier| tier == "R4")
                || bundle
                    .pointer("/policy/payload/required_approvals")
                    .and_then(Value::as_array)
                    .is_some_and(|roles| !roles.is_empty()))
        {
            return Check::Fail;
        }
        return Check::NotRequired;
    }
    let Some(objects) = bundle[disclosure_field].as_array() else {
        return Check::Unavailable;
    };
    if objects.len() < references.len() {
        return Check::Unavailable;
    }
    if objects.len() != references.len() {
        return Check::Fail;
    }
    let Some(decision_time) = bundle
        .pointer("/decision/payload/issued_at")
        .and_then(Value::as_str)
        .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
    else {
        return Check::Unavailable;
    };
    let mut seen = HashSet::new();
    let mut context: Option<&str> = None;
    for reference in references {
        let id = get_text(reference, "id");
        if id.is_empty() || !seen.insert(id) {
            return Check::Fail;
        }
        let Some(envelope) = objects
            .iter()
            .find(|object| get_text(&object["payload"], id_field) == id)
        else {
            return Check::Fail;
        };
        let payload = &envelope["payload"];
        let Ok(bytes) = veraxiv_crypto::canonicalize_value(envelope) else {
            return Check::Fail;
        };
        if verify_envelope(&bytes, kind, options.tenant_id, keys, options.p256_enabled).is_err() {
            return Check::Fail;
        }
        let digest = if approval {
            raw_digest(&bytes)
        } else {
            let Ok(bytes) = veraxiv_crypto::canonicalize_value(payload) else {
                return Check::Fail;
            };
            let Ok(digest) = object_digest(kind, &bytes) else {
                return Check::Fail;
            };
            digest
        };
        if digest != get_text(reference, "digest") {
            return Check::Fail;
        }
        let Some(issued) =
            chrono::DateTime::parse_from_rfc3339(get_text(payload, "issued_at")).ok()
        else {
            return Check::Fail;
        };
        let Some(expires) =
            chrono::DateTime::parse_from_rfc3339(get_text(payload, "expires_at")).ok()
        else {
            return Check::Fail;
        };
        if issued > decision_time || expires <= decision_time {
            return Check::Fail;
        }
        if approval {
            let current_context = get_text(payload, "decision_context_digest");
            if get_text(payload, "action_id") != get_text(receipt, "action_id")
                || get_text(payload, "action_digest") != get_text(receipt, "action_digest")
                || get_text(payload, "reviewer_principal_id") == get_text(receipt, "principal_id")
                || get_text(payload, "disposition") != "APPROVED"
                || current_context.is_empty()
                || context.is_some_and(|previous| previous != current_context)
            {
                return Check::Fail;
            }
            context = Some(current_context);
        } else {
            let Some(not_before) =
                chrono::DateTime::parse_from_rfc3339(get_text(payload, "not_before")).ok()
            else {
                return Check::Fail;
            };
            if not_before > decision_time {
                return Check::Fail;
            }
            if payload["ancestry"]["type"] == "parent" {
                let parent = &payload["ancestry"]["grant"];
                if !references.iter().any(|reference| reference == parent) {
                    return Check::Fail;
                }
            }
        }
    }
    if approval {
        let Some(roles) = bundle
            .pointer("/policy/payload/required_approvals")
            .and_then(Value::as_array)
        else {
            return Check::Unavailable;
        };
        let mut reviewers = HashSet::new();
        if objects
            .iter()
            .any(|object| !reviewers.insert(get_text(&object["payload"], "reviewer_principal_id")))
        {
            return Check::Fail;
        }
        let candidates: Vec<Vec<usize>> = roles
            .iter()
            .map(|role| {
                objects
                    .iter()
                    .enumerate()
                    .filter(|(_, object)| {
                        object["payload"]["roles"]
                            .as_array()
                            .is_some_and(|roles| roles.contains(role))
                    })
                    .map(|(index, _)| index)
                    .collect()
            })
            .collect();
        let mut assigned = vec![None; objects.len()];
        let mut budget = 1_000_000usize;
        for role in 0..candidates.len() {
            if !assign_approval_role(
                role,
                &candidates,
                &mut assigned,
                &mut vec![false; objects.len()],
                &mut budget,
            ) {
                return Check::Fail;
            }
        }
    } else {
        let Some(action_chain) = bundle
            .pointer("/action/delegation_chain")
            .and_then(Value::as_array)
        else {
            return Check::Unavailable;
        };
        if action_chain != references {
            return Check::Fail;
        }
        if !objects.iter().any(|object| {
            get_text(&object["payload"], "subject_principal_id")
                == get_text(receipt, "principal_id")
        }) {
            return Check::Fail;
        }
    }
    Check::Pass
}

fn assign_approval_role(
    role: usize,
    candidates: &[Vec<usize>],
    assigned: &mut [Option<usize>],
    visited: &mut [bool],
    budget: &mut usize,
) -> bool {
    for &reviewer in &candidates[role] {
        if *budget == 0 {
            return false;
        }
        *budget -= 1;
        if visited[reviewer] {
            continue;
        }
        visited[reviewer] = true;
        if assigned[reviewer].is_none_or(|previous| {
            assign_approval_role(previous, candidates, assigned, visited, budget)
        }) {
            assigned[reviewer] = Some(role);
            return true;
        }
    }
    false
}

fn verify_signal_attestations(
    bundle: &Value,
    signal_values: &Value,
    tenant_id: &str,
    receipt: &Value,
    keys: &[TrustedKey],
    p256_enabled: bool,
) -> Check {
    let Some(signals) = signal_values.as_array() else {
        return Check::Fail;
    };
    let Some(decision) = bundle.get("decision") else {
        return Check::Fail;
    };
    let Some(decision_payload) = decision.get("payload") else {
        return Check::Fail;
    };
    let Ok(decision_bytes) = veraxiv_crypto::canonicalize_value(decision) else {
        return Check::Fail;
    };
    if verify_envelope(
        &decision_bytes,
        "policy-decision",
        tenant_id,
        keys,
        p256_enabled,
    )
    .is_err()
        || get_text(decision_payload, "tenant_id") != tenant_id
        || get_text(decision_payload, "action_id") != get_text(receipt, "action_id")
        || get_text(decision_payload, "action_digest") != get_text(receipt, "action_digest")
    {
        return Check::Fail;
    }
    let Some(references) = decision_payload
        .get("signal_refs")
        .and_then(Value::as_array)
    else {
        return Check::Fail;
    };
    if references.len() != signals.len() {
        return Check::Fail;
    }
    let decision_issued = get_text(decision_payload, "issued_at");
    let receipt_issued = get_text(receipt, "issued_at");
    let Ok(decision_time) = chrono::DateTime::parse_from_rfc3339(decision_issued) else {
        return Check::Fail;
    };
    let Ok(receipt_time) = chrono::DateTime::parse_from_rfc3339(receipt_issued) else {
        return Check::Fail;
    };
    if decision_time > receipt_time {
        return Check::Fail;
    }
    let mut seen = HashSet::new();
    for attestation in signals {
        if veraxiv_contracts::validate("decision-signal-attestation-v1-1", attestation).is_err()
            || get_text(attestation, "tenant_id") != tenant_id
            || get_text(attestation, "action_id") != get_text(receipt, "action_id")
            || get_text(attestation, "action_digest") != get_text(receipt, "action_digest")
            || get_text(attestation, "issued_at") != decision_issued
        {
            return Check::Fail;
        }
        let signal_id = get_text(attestation, "signal_id");
        if signal_id.is_empty() || !seen.insert(signal_id.to_owned()) {
            return Check::Fail;
        }
        let Some(signal) = attestation.get("signal") else {
            return Check::Fail;
        };
        let Some(lifecycle) = attestation.get("lifecycle_evidence") else {
            return Check::Fail;
        };
        let Some(lifecycle_envelope) = lifecycle.get("envelope") else {
            return Check::Fail;
        };
        let Some(lifecycle_report) = lifecycle.get("report") else {
            return Check::Fail;
        };
        let lifecycle_report_digest = get_text(lifecycle, "report_digest");
        if veraxiv_contracts::validate("decision-evaluation-envelope", lifecycle_envelope).is_err()
            || get_text(&lifecycle["transition"], "from_lifecycle") != "CANARY"
            || get_text(&lifecycle["transition"], "to_lifecycle") != "ACTIVE"
        {
            return Check::Fail;
        }
        let Ok(lifecycle_bytes) = veraxiv_crypto::canonicalize_value(lifecycle_envelope) else {
            return Check::Fail;
        };
        let Ok(lifecycle_payload) = verify_envelope(
            &lifecycle_bytes,
            "decision-evaluation",
            tenant_id,
            keys,
            p256_enabled,
        ) else {
            return Check::Fail;
        };
        let lifecycle_package_digest = get_text(attestation, "contract_package_digest");
        let Ok(lifecycle_report_bytes) = veraxiv_crypto::canonicalize_value(
            &json!({"report":lifecycle_report,"contract_package_digest":lifecycle_package_digest}),
        ) else {
            return Check::Fail;
        };
        let lifecycle_report_calculated = raw_digest(&lifecycle_report_bytes);
        let event = lifecycle_envelope.get("payload").unwrap_or(&Value::Null);
        let provider_report = lifecycle_report.get("provider").unwrap_or(&Value::Null);
        if lifecycle_payload.tenant_id != tenant_id
            || get_text(event, "evaluation_kind") != "CANARY"
            || get_text(event, "contract_id") != get_text(attestation, "contract_id")
            || get_text(event, "contract_digest") != lifecycle_package_digest
            || get_text(event, "provider_id") != get_text(attestation, "provider_id")
            || get_text(event, "provider_model") != get_text(attestation, "provider_model")
            || get_text(event, "provider_version") != get_text(attestation, "provider_version")
            || get_text(event, "report_digest") != lifecycle_report_digest
            || event.get("dataset_id") != lifecycle_report.get("dataset_id")
            || event.get("dataset_version") != lifecycle_report.get("dataset_version")
            || event.get("dataset_manifest_digest")
                != lifecycle_report.get("dataset_manifest_digest")
            || event.get("dataset_digest") != lifecycle_report.get("dataset_digest")
            || event.get("sample_count") != lifecycle_report.get("sample_count")
            || event.get("qualification_pass") != Some(&Value::Bool(true))
            || lifecycle_report_calculated != lifecycle_report_digest
            || get_text(lifecycle_report, "contract_id") != get_text(attestation, "contract_id")
            || lifecycle_report.get("contract_version") != signal.get("contract_version")
            || get_text(lifecycle_report, "contract_digest")
                != get_text(event, "contract_semantic_digest")
            || get_text(lifecycle_report, "evaluation_kind") != "CANARY"
            || lifecycle_report.get("qualification_pass") != Some(&Value::Bool(true))
            || lifecycle_report.get("metric_thresholds_pass") != Some(&Value::Bool(true))
            || lifecycle_report
                .get("qualification_reasons")
                .and_then(Value::as_array)
                .is_none_or(|reasons| !reasons.is_empty())
            || provider_report.get("provider_id").and_then(Value::as_str)
                != Some(get_text(attestation, "provider_id"))
            || provider_report.get("model").and_then(Value::as_str)
                != Some(get_text(attestation, "provider_model"))
            || provider_report.get("version").and_then(Value::as_str)
                != Some(get_text(attestation, "provider_version"))
            || provider_report.get("lifecycle").and_then(Value::as_str) != Some("CANARY")
            || get_text(attestation, "lifecycle_evidence_digest") != raw_digest(&lifecycle_bytes)
        {
            return Check::Fail;
        }
        if veraxiv_contracts::validate("decision-signal-v1-1", signal).is_err()
            || get_text(signal, "tenant_id") != tenant_id
            || get_text(signal, "signal_id") != signal_id
            || signal.pointer("/contract/id").and_then(Value::as_str)
                != Some(get_text(attestation, "contract_id"))
            || signal.pointer("/contract/digest").and_then(Value::as_str)
                != Some(get_text(attestation, "contract_package_digest"))
            || get_text(signal, "provider_id") != get_text(attestation, "provider_id")
            || get_text(signal, "provider_model") != get_text(attestation, "provider_model")
            || get_text(signal, "provider_version") != get_text(attestation, "provider_version")
            || get_text(signal, "input_digest") != get_text(attestation, "input_digest")
            || get_text(signal, "expires_at") != get_text(attestation, "expires_at")
        {
            return Check::Fail;
        }
        let Ok(signal_bytes) = veraxiv_crypto::canonicalize_value(signal) else {
            return Check::Fail;
        };
        if raw_digest(&signal_bytes) != get_text(attestation, "signal_digest") {
            return Check::Fail;
        }
        let Ok(attestation_bytes) = veraxiv_crypto::canonicalize_value(attestation) else {
            return Check::Fail;
        };
        let attestation_digest = raw_digest(&attestation_bytes);
        if !references.iter().any(|reference| {
            get_text(reference, "id") == signal_id
                && get_text(reference, "digest") == attestation_digest
        }) {
            return Check::Fail;
        }
        let Ok(expires) = chrono::DateTime::parse_from_rfc3339(get_text(attestation, "expires_at"))
        else {
            return Check::Fail;
        };
        if expires <= decision_time {
            return Check::Fail;
        }
    }
    Check::Pass
}

fn get_text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

/// RFC 6962-style leaf/node framing with largest-power-of-two tree splits.
pub fn merkle_root(leaves: &[&[u8]]) -> String {
    if leaves.is_empty() {
        return raw_digest(b"");
    }
    let hashes: Vec<[u8; 32]> = leaves.iter().map(|leaf| hash_leaf(leaf)).collect();
    format!("sha256:{}", hex(&root(&hashes)))
}

fn hash_leaf(leaf: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update([0]);
    hash.update(leaf);
    hash.finalize().into()
}
fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update([1]);
    hash.update(left);
    hash.update(right);
    hash.finalize().into()
}
fn split(size: usize) -> usize {
    1usize << (usize::BITS - 1 - size.leading_zeros() - u32::from(size.is_power_of_two()))
}
fn root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.len() == 1 {
        return leaves[0];
    }
    let k = split(leaves.len());
    hash_node(&root(&leaves[..k]), &root(&leaves[k..]))
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn proof_root(proof: &Value, receipt_env: &[u8]) -> Option<String> {
    let index = usize::try_from(proof.get("leaf_index")?.as_u64()?).ok()?;
    let size = usize::try_from(proof.get("tree_size")?.as_u64()?).ok()?;
    let siblings = proof.get("siblings")?.as_array()?;
    if size == 0 || index >= size || siblings.len() > 64 {
        return None;
    }
    let mut path = Vec::with_capacity(siblings.len());
    for item in siblings {
        let text = item.as_str()?.strip_prefix("sha256:")?;
        if text.len() != 64 {
            return None;
        }
        let mut bytes = [0; 32];
        for i in 0..32 {
            bytes[i] = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
        }
        path.push(bytes);
    }
    let mut cursor = 0;
    let leaf = hash_leaf(receipt_env);
    let computed = inclusion_root(index, size, &leaf, &path, &mut cursor)?;
    if cursor != path.len() {
        return None;
    }
    Some(format!("sha256:{}", hex(&computed)))
}

fn inclusion_root(
    index: usize,
    size: usize,
    leaf: &[u8; 32],
    path: &[[u8; 32]],
    cursor: &mut usize,
) -> Option<[u8; 32]> {
    if size == 1 {
        return Some(*leaf);
    }
    let k = split(size);
    if index < k {
        let left = inclusion_root(index, k, leaf, path, cursor)?;
        let right = *path.get(*cursor)?;
        *cursor += 1;
        Some(hash_node(&left, &right))
    } else {
        let left = *path.get(*cursor)?;
        *cursor += 1;
        let right = inclusion_root(index - k, size - k, leaf, path, cursor)?;
        Some(hash_node(&left, &right))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use chrono::{DateTime, Utc};
    use ed25519_dalek::SigningKey;
    use veraxiv_crypto::{Algorithm, LocalSecret, LocalSigner};

    fn instant() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-10-01T00:00:00.000Z")
            .unwrap()
            .with_timezone(&Utc)
    }
    fn signer(kind: &str, id: &str, secret: [u8; 32]) -> (LocalSigner, TrustedKey) {
        let key = SigningKey::from_bytes(&secret);
        let trust = TrustedKey {
            tenant_id: "tenant-a".into(),
            issuer: "issuer-a".into(),
            kind: kind.into(),
            key_id: id.into(),
            algorithm: Algorithm::Ed25519,
            public_key: key.verifying_key().to_bytes().to_vec(),
            not_before: instant() - chrono::Duration::days(1),
            not_after: instant() + chrono::Duration::days(365),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        (
            LocalSigner::new(LocalSecret::Ed25519(key), trust.clone(), false).unwrap(),
            trust,
        )
    }
    fn sign(signer: &LocalSigner, value: Value) -> Value {
        let bytes = veraxiv_crypto::canonicalize_value(&value).unwrap();
        let signed = signer
            .sign(&bytes, instant())
            .unwrap_or_else(|error| panic!("sign {} failed: {error:?}", get_text(&value, "kind")));
        parse(&signed).unwrap()
    }
    fn receipt_payload(
        action_digest: &str,
        policy_digest: &str,
        evidence_root: &str,
        decision_digest: &str,
    ) -> Value {
        serde_json::json!({
            "schema_version":"1.0","kind":"execution-receipt","tenant_id":"tenant-a","issuer":"issuer-a","key_id":"receipt-key","algorithm":"Ed25519","issued_at":"2026-10-01T00:00:00.000Z",
            "receipt_id":"receipt-1","action_id":"action-1","action_digest":action_digest,"decision_id":"decision-1","decision_digest":decision_digest,"principal_id":"principal-1","delegation_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","policy_bundle_digest":policy_digest,"evidence_root":evidence_root,
            "adapter_id":"adapter.local","adapter_version":"1.0.0","actual_capability":"L4","assurance":"MANAGED_EXECUTION_WITH_RECONCILIATION","execution_status":"EXECUTED","reconciliation_status":"VERIFIED","approval_refs":[],"delegation_refs":[],"reason_codes":[]
            ,"post_state":{"id":"state-1","digest":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"}
        })
    }
    fn action() -> Value {
        serde_json::json!({"schema_version":"1.0","kind":"action-intent","tenant_id":"tenant-a","organization_id":"org-a","principal_id":"principal-1","action_id":"action-1","action_type":"local.conformance","normalizer_id":"local-conformance","normalizer_version":"1.0","resource":{"provider":"local","type":"conformance","id":"target-1","environment":"sandbox"},"parameters":{"content_digest":"sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"},"task_refs":[],"artifact_refs":[],"context_refs":[],"delegation_chain":[{"id":"grant-1","digest":"sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}],"idempotency_key":"key-1","created_at":"2026-10-01T00:00:00.000Z","expires_at":"2026-10-02T00:00:00.000Z"})
    }
    fn bundle(
        keys: &[TrustedKey],
        corrupt_sig: bool,
        include_proofs: bool,
    ) -> (Vec<u8>, Vec<TrustedKey>) {
        let (receipt_signer, receipt_key) = signer("execution-receipt", "receipt-key", [1; 32]);
        let (policy_signer, policy_key) = signer("policy-bundle", "policy-key", [2; 32]);
        let action = action();
        let action_bytes = veraxiv_crypto::canonicalize_value(&action).unwrap();
        let action_digest = object_digest("action-intent", &action_bytes).unwrap();
        let policy_payload = serde_json::json!({"schema_version":"1.0","kind":"policy-bundle","tenant_id":"tenant-a","issuer":"issuer-a","key_id":"policy-key","algorithm":"Ed25519","issued_at":"2026-10-01T00:00:00.000Z","bundle_id":"policy-1","bundle_version":1,"engine":"OPA","engine_version":"1.0","language_version":"1.0","schema_versions":["1.0"],"rules":[{"path":"policy.rego","content_digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}],"required_facts":[],"required_signals":[],"required_approvals":[],"budgets":{"allowed_clock_skew_ms":0,"approval_ttl_ms":1000,"convergence_deadline_ms":1000,"decision_ttl_ms":1000,"evidence_ttl_ms":1000,"max_attempts":1,"provider_deadline_ms":1000,"signal_ttl_ms":1000}});
        let policy_digest = object_digest(
            "policy-bundle",
            &veraxiv_crypto::canonicalize_value(&policy_payload).unwrap(),
        )
        .unwrap();
        let (decision_signer, decision_key) = signer("policy-decision", "decision-key", [4; 32]);
        let decision_env = sign(
            &decision_signer,
            serde_json::json!({
                "schema_version":"1.0","kind":"policy-decision","tenant_id":"tenant-a",
                "issuer":"issuer-a","key_id":"decision-key","algorithm":"Ed25519",
                "issued_at":"2026-10-01T00:00:00.000Z","decision_id":"decision-1",
                "action_id":"action-1","action_digest":action_digest,"principal_id":"principal-1",
                "policy_bundle_digest":policy_digest,"activation_generation":1,
                "delegation_state_digest":format!("sha256:{}","b".repeat(64)),"delegation_generation":1,
                "evidence_root":raw_digest(b""),"signal_refs":[],"outcome":"ALLOW","reason_codes":[],
                "matched_rules":["fixture"],"required_obligations":[],"risk_tier":"R1",
                "expires_at":"2026-10-01T00:00:10.000Z","nonce":URL_SAFE_NO_PAD.encode([7u8;32])
            }),
        );
        let decision_digest =
            raw_digest(&veraxiv_crypto::canonicalize_value(&decision_env).unwrap());
        let receipt_env = sign(
            &receipt_signer,
            receipt_payload(
                &action_digest,
                &policy_digest,
                &raw_digest(b""),
                &decision_digest,
            ),
        );
        let mut receipt = receipt_env.clone();
        if corrupt_sig {
            receipt["signature"] = Value::String(URL_SAFE_NO_PAD.encode([9; 64]));
        }
        let policy_env = sign(&policy_signer, policy_payload);
        let mut trust = vec![receipt_key, policy_key, decision_key];
        trust.extend_from_slice(keys);
        let mut body = serde_json::json!({"schema_version":"1.0","receipt":receipt,"action":action,"decision":decision_env,"policy":policy_env,"evidence":[]});
        if include_proofs {
            let leaf = veraxiv_crypto::canonicalize_value(&receipt_env).unwrap();
            let root = format!("sha256:{}", hex(&hash_leaf(&leaf)));
            let (checkpoint_signer, checkpoint_key) = signer("log-checkpoint", "log-key", [3; 32]);
            trust.push(checkpoint_key);
            let checkpoint = sign(
                &checkpoint_signer,
                serde_json::json!({"schema_version":"1.0","kind":"log-checkpoint","tenant_id":"tenant-a","issuer":"issuer-a","key_id":"log-key","algorithm":"Ed25519","issued_at":"2026-10-01T00:00:00.000Z","timestamp":"2026-10-01T00:00:00.000Z","log_id":"log-1","tree_size":1,"root_hash":root}),
            );
            body["checkpoint"] = checkpoint;
            body["inclusion"] =
                serde_json::json!({"log_id":"log-1","tree_size":1,"leaf_index":0,"siblings":[]});
        }
        let _ = keys;
        (veraxiv_crypto::canonicalize_value(&body).unwrap(), trust)
    }
    fn options(require_transparency: bool) -> Options<'static> {
        Options {
            tenant_id: "tenant-a",
            p256_enabled: false,
            require_transparency,
        }
    }

    fn signal_bundle() -> (Value, Vec<TrustedKey>) {
        let (raw, mut trust) = bundle(&[], false, false);
        let mut value = parse(&raw).unwrap();
        let action_digest = value["receipt"]["payload"]["action_digest"].clone();
        let signal = serde_json::json!({
            "schema_version":"1.1","tenant_id":"tenant-a","signal_id":"sig-1",
            "contract":{"id":"risk.score","digest":format!("sha256:{}", "a".repeat(64))},
            "contract_version":1,"provider_id":"provider-a","provider_model":"model-a",
            "provider_version":"2026-01","value":{"type":"binary","value":true},
            "input_digest":format!("sha256:{}", "b".repeat(64)),
            "created_at":"2026-10-01T00:00:00.000Z","expires_at":"2026-10-01T00:00:30.000Z",
            "verification_state":"unverified","attempts":[{"attempt":1,"started_at":"2026-10-01T00:00:01.000Z","completed_at":"2026-10-01T00:00:02.000Z","outcome":"received"}]
        });
        let signal_digest = raw_digest(&veraxiv_crypto::canonicalize_value(&signal).unwrap());
        let package_digest = format!("sha256:{}", "a".repeat(64));
        let semantic_digest = format!("sha256:{}", "f".repeat(64));
        let report = serde_json::json!({
            "contract_id":"risk.score","contract_version":1,"contract_digest":semantic_digest,
            "dataset_id":"risk-fixture","dataset_version":1,
            "dataset_manifest_digest":format!("sha256:{}", "1".repeat(64)),
            "dataset_digest":format!("sha256:{}", "2".repeat(64)),"evaluation_kind":"CANARY",
            "provider":{"provider_id":"provider-a","model":"model-a","version":"2026-01","lifecycle":"CANARY"},
            "sample_count":20,"qualification_pass":true,"metric_thresholds_pass":true,
            "qualification_reasons":[]
        });
        let report_digest = raw_digest(
            &veraxiv_crypto::canonicalize_value(
                &serde_json::json!({"report":report,"contract_package_digest":package_digest}),
            )
            .unwrap(),
        );
        let (evaluation_signer, evaluation_key) =
            signer("decision-evaluation", "evaluation-key", [5; 32]);
        trust.push(evaluation_key);
        let lifecycle_envelope = sign(
            &evaluation_signer,
            serde_json::json!({
                "schema_version":"1.0","kind":"decision-evaluation","tenant_id":"tenant-a",
                "issuer":"issuer-a","algorithm":"Ed25519","key_id":"evaluation-key",
                "issued_at":"2026-10-01T00:00:00.000Z","evaluation_kind":"CANARY",
                "contract_id":"risk.score","contract_version":1,"contract_digest":package_digest,
                "contract_semantic_digest":semantic_digest,"dataset_id":report["dataset_id"],
                "dataset_version":report["dataset_version"],"dataset_manifest_digest":report["dataset_manifest_digest"],
                "dataset_digest":report["dataset_digest"],"provider_id":"provider-a",
                "provider_model":"model-a","provider_version":"2026-01","report_digest":report_digest,
                "sample_count":20,"qualification_pass":true
            }),
        );
        let lifecycle_evidence_digest =
            raw_digest(&veraxiv_crypto::canonicalize_value(&lifecycle_envelope).unwrap());
        let lifecycle_evidence = serde_json::json!({
            "envelope":lifecycle_envelope,"report":report,"report_digest":report_digest,
            "transition":{"from_lifecycle":"CANARY","to_lifecycle":"ACTIVE"}
        });
        let attestation = serde_json::json!({
            "schema_version":"1.1","tenant_id":"tenant-a","action_id":"action-1",
            "action_digest":action_digest,"signal_id":"sig-1","signal_digest":signal_digest,
            "contract_id":"risk.score","contract_package_digest":package_digest,
            "provider_id":"provider-a","provider_model":"model-a","provider_version":"2026-01",
            "lifecycle_evidence_digest":lifecycle_evidence_digest,
            "input_digest":signal["input_digest"],"issued_at":"2026-10-01T00:00:00.000Z",
            "expires_at":"2026-10-01T00:00:30.000Z","signal":signal,
            "lifecycle_evidence":lifecycle_evidence
        });
        let attestation_digest =
            raw_digest(&veraxiv_crypto::canonicalize_value(&attestation).unwrap());
        let (decision_signer, _) = signer("policy-decision", "decision-key", [4; 32]);
        let decision = sign(
            &decision_signer,
            serde_json::json!({
                "schema_version":"1.0","kind":"policy-decision","tenant_id":"tenant-a",
                "issuer":"issuer-a","algorithm":"Ed25519","key_id":"decision-key",
                "issued_at":"2026-10-01T00:00:00.000Z","decision_id":"decision-1",
                "action_id":"action-1","action_digest":action_digest,"principal_id":"principal-1",
                "policy_bundle_digest":value["receipt"]["payload"]["policy_bundle_digest"],"activation_generation":1,
                "delegation_state_digest":format!("sha256:{}", "b".repeat(64)),"delegation_generation":1,
                "evidence_root":raw_digest(b""),"signal_refs":[{"id":"sig-1","digest":attestation_digest}],
                "outcome":"ALLOW","reason_codes":[],"matched_rules":["bound-signal"],"required_obligations":[],
                "risk_tier":"R1","expires_at":"2026-10-01T00:00:10.000Z",
                "nonce":URL_SAFE_NO_PAD.encode([8u8; 32])
            }),
        );
        value["schema_version"] = serde_json::json!("1.1");
        let decision_digest = raw_digest(&veraxiv_crypto::canonicalize_value(&decision).unwrap());
        value["receipt"]["payload"]["decision_digest"] = serde_json::json!(decision_digest);
        let (receipt_signer, _) = signer("execution-receipt", "receipt-key", [1; 32]);
        value["receipt"] = sign(&receipt_signer, value["receipt"]["payload"].clone());
        value["decision"] = decision;
        value["signal_evidence"] = serde_json::json!([attestation]);
        (value, trust)
    }

    #[test]
    fn valid_receipt_and_policy_bind_action_and_trusted_keys() {
        let (raw, keys) = bundle(&[], false, false);
        let value = parse(&raw).unwrap();
        assert!(
            veraxiv_contracts::validate("execution-receipt-envelope", &value["receipt"]).is_ok(),
            "receipt envelope rejected"
        );
        assert!(
            veraxiv_contracts::validate("policy-bundle-envelope", &value["policy"]).is_ok(),
            "policy envelope rejected"
        );
        assert!(
            veraxiv_contracts::validate("action-intent", &value["action"]).is_ok(),
            "action rejected"
        );
        assert!(
            veraxiv_contracts::validate("receipt-bundle", &value).is_ok(),
            "bundle contract rejected: {:?}",
            veraxiv_contracts::validate("receipt-bundle", &value)
        );
        let result = verify_bundle(&raw, &keys, options(false)).unwrap();
        assert_eq!(result.status, "VERIFIED_UNDER_POLICY", "{result:?}");
        assert_eq!(result.checks.signature, Check::Pass);
        assert_eq!(result.checks.action_digest, Check::Pass);
        assert_eq!(result.checks.policy_digest, Check::Pass);
        assert_eq!(result.checks.evidence_root, Check::Pass);
    }

    #[test]
    fn versioned_signal_receipt_verifies_signed_action_bound_attestation() {
        let (value, keys) = signal_bundle();
        assert!(veraxiv_contracts::validate("receipt-bundle-v1-1", &value).is_ok());
        assert!(
            veraxiv_contracts::validate(
                "decision-signal-attestation-v1-1",
                &value["signal_evidence"][0]
            )
            .is_ok()
        );
        assert!(
            veraxiv_contracts::validate(
                "decision-signal-v1-1",
                &value["signal_evidence"][0]["signal"]
            )
            .is_ok()
        );
        let decision_bytes = veraxiv_crypto::canonicalize_value(&value["decision"]).unwrap();
        assert!(
            verify_envelope(&decision_bytes, "policy-decision", "tenant-a", &keys, false).is_ok()
        );
        let attestation_digest =
            raw_digest(&veraxiv_crypto::canonicalize_value(&value["signal_evidence"][0]).unwrap());
        assert_eq!(
            value["decision"]["payload"]["signal_refs"][0]["digest"],
            attestation_digest
        );
        let raw = veraxiv_crypto::canonicalize_value(&value).unwrap();
        let result = verify_bundle(&raw, &keys, options(false)).unwrap();
        assert_eq!(result.status, "VERIFIED_UNDER_POLICY");
        assert_eq!(result.schema_version, "1.1");
        assert_eq!(result.checks.signals, Some(Check::Pass));

        let mut changed = value.clone();
        changed["signal_evidence"][0]["signal"]["value"]["value"] = Value::Bool(false);
        let raw = veraxiv_crypto::canonicalize_value(&changed).unwrap();
        let result = verify_bundle(&raw, &keys, options(false)).unwrap();
        assert_eq!(result.status, "INVALID");
        assert_eq!(result.checks.signals, Some(Check::Fail));
    }

    #[test]
    fn versioned_signal_receipt_cannot_omit_attestation_referenced_by_decision() {
        let (mut value, keys) = signal_bundle();
        value["signal_evidence"] = serde_json::json!([]);
        let raw = veraxiv_crypto::canonicalize_value(&value).unwrap();
        let result = verify_bundle(&raw, &keys, options(false)).unwrap();
        assert_eq!(result.status, "INVALID");
        assert_eq!(result.checks.signals, Some(Check::Fail));
        assert!(
            result
                .diagnostic_codes
                .iter()
                .any(|code| code == "SIGNAL-EVIDENCE-INVALID")
        );
    }

    #[test]
    fn legacy_bundle_with_unfulfilled_signal_refs_is_invalid_without_changing_v1_result_shape() {
        let (mut value, keys) = signal_bundle();
        value["schema_version"] = serde_json::json!("1.0");
        value.as_object_mut().unwrap().remove("signal_evidence");
        let raw = veraxiv_crypto::canonicalize_value(&value).unwrap();
        let result = verify_bundle(&raw, &keys, options(false)).unwrap();
        assert_eq!(result.status, "INVALID");
        assert_eq!(result.schema_version, "1.0");
        assert_eq!(result.checks.signals, None);
        assert!(
            result
                .diagnostic_codes
                .iter()
                .any(|code| code == "SIGNAL-EVIDENCE-MISSING")
        );
    }

    #[test]
    fn tampered_signature_and_wrong_tenant_are_rejected() {
        let (bad, keys) = bundle(&[], true, false);
        assert_eq!(
            verify_bundle(&bad, &keys, options(false)).unwrap().status,
            "INVALID"
        );
        let (good, keys) = bundle(&[], false, false);
        assert!(
            verify_bundle(
                &good,
                &keys,
                Options {
                    tenant_id: "tenant-b",
                    ..options(false)
                }
            )
            .is_err()
        );
    }

    #[test]
    fn unsupported_or_ambiguous_bundle_fails_before_verification() {
        assert!(
            verify_bundle(
                br#"{"schema_version":"1.0","receipt":{},"receipt":{}}"#,
                &[],
                options(false)
            )
            .is_err()
        );
        assert!(
            verify_bundle(
                br#"{"schema_version":"2.0","receipt":{}}"#,
                &[],
                options(false)
            )
            .is_err()
        );
    }

    #[test]
    fn required_transparency_proof_is_verified_against_checkpoint_signature() {
        let (raw, keys) = bundle(&[], false, true);
        let result = verify_bundle(&raw, &keys, options(true)).unwrap();
        assert_eq!(result.status, "VERIFIED_UNDER_POLICY");
        assert_eq!(result.checks.transparency, Check::Pass);
    }

    #[test]
    fn missing_required_transparency_is_incomplete_not_success() {
        let (raw, keys) = bundle(&[], false, false);
        let result = verify_bundle(&raw, &keys, options(true)).unwrap();
        assert_eq!(result.status, "INCOMPLETE");
        assert_eq!(result.checks.transparency, Check::Unavailable);
    }

    #[test]
    fn evidence_merkle_uses_empty_and_rfc6962_leaf_framing() {
        assert_eq!(merkle_root(&[]), raw_digest(b""));
        let root = merkle_root(&[b"x"]);
        assert_ne!(root, raw_digest(b"x"));
    }

    #[test]
    fn altered_action_or_policy_is_invalid_even_with_valid_receipt_signature() {
        let (raw, keys) = bundle(&[], false, false);
        let mut parsed = parse(&raw).unwrap();
        parsed["action"]["action_id"] = Value::String("other-action".into());
        let result = verify_bundle(
            &veraxiv_crypto::canonicalize_value(&parsed).unwrap(),
            &keys,
            options(false),
        )
        .unwrap();
        assert_eq!(result.status, "INVALID");
        assert_eq!(result.checks.action_digest, Check::Fail);
    }

    #[test]
    fn merkle_tree_handles_odd_sizes() {
        let values: Vec<Vec<u8>> = (0..5).map(|i| vec![i]).collect();
        let refs: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();
        let root5 = merkle_root(&refs);
        assert!(root5.starts_with("sha256:"));
        assert_ne!(root5, merkle_root(&refs[..4]));
    }
}
