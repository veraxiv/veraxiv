//! Exact qualified provider selection and conservative typed comparisons.
//! Comparison never manufactures a signal or changes provider lifecycle.
use crate::{Error, model_attempt, model_configuration};
use chrono::Utc;
use postgres::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    path::Path,
    time::{Duration, Instant},
};
use veraxiv_crypto::{TrustedKey, canonicalize_value, raw_digest};
use veraxiv_policy::{
    BoundDecisionSignal, RequiredSignalRef, SignalExpectation, bind_decision_signal,
    evaluate_decision_signal_over_unix, load_pinned_active_decision_provider,
    load_pinned_shadow_decision_provider, project_decision_input,
};

#[derive(Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    FirstQualified,
    Consensus,
    PrimaryWithShadow,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderPin {
    pub provider_id: String,
    pub model: String,
    pub version: String,
    pub socket_path: String,
    #[serde(default)]
    pub shadow: bool,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub tenant_id: String,
    pub contract_id: String,
    pub contract_digest: String,
    pub strategy: Strategy,
    pub minimum_agreement: usize,
    pub maximum_total_ms: u64,
    /// First entry is primary. No failover after any provider request.
    pub providers: Vec<ProviderPin>,
    #[serde(default)]
    pub objectives: Option<Objectives>,
    #[serde(default)]
    pub score_comparison: Option<ScoreComparison>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScoreComparison {
    pub maximum_delta: f64,
    pub safe_maximum_score: f64,
    pub minimum_confidence: f64,
}
impl ScoreComparison {
    fn validate(&self) -> Result<(), Error> {
        if !self.maximum_delta.is_finite()
            || !(0.0..=1.0).contains(&self.maximum_delta)
            || !self.safe_maximum_score.is_finite()
            || !(0.0..1.0).contains(&self.safe_maximum_score)
            || !self.minimum_confidence.is_finite()
            || !(0.0..=1.0).contains(&self.minimum_confidence)
        {
            return Err(Error::Configuration);
        }
        Ok(())
    }
    fn admits_report(&self, rubric: &Value, report: &Value) -> bool {
        self.validate().is_ok()
            && report["output_type"] == "score"
            && report["answer_space_digest"] == rubric["answer_space_digest"]
            && report["score_evaluation_policy"]["levels"] == rubric["criteria"]
            && report["score_evaluation_policy"]["safe_maximum_score"].as_f64()
                == Some(self.safe_maximum_score)
            && report["score_evaluation_policy"]["minimum_confidence"].as_f64()
                == Some(self.minimum_confidence)
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Objectives {
    pub minimum_samples: u64,
    pub maximum_false_allow_rate: f64,
    pub maximum_p95_latency_ms: f64,
    #[serde(default)]
    pub maximum_cost_per_thousand_usd: Option<f64>,
}
impl Objectives {
    fn validate(&self) -> Result<(), Error> {
        if self.minimum_samples == 0
            || !self.maximum_false_allow_rate.is_finite()
            || !(0.0..=1.0).contains(&self.maximum_false_allow_rate)
            || !self.maximum_p95_latency_ms.is_finite()
            || self.maximum_p95_latency_ms <= 0.0
            || self
                .maximum_cost_per_thousand_usd
                .is_some_and(|cost| !cost.is_finite() || cost < 0.0)
        {
            return Err(Error::Configuration);
        }
        Ok(())
    }
    fn admits(&self, report: &Value) -> bool {
        if self.validate().is_err()
            || report["qualification_pass"] != true
            || report["metric_thresholds_pass"] != true
            || report["qualification_reasons"] != json!([])
        {
            return false;
        }
        let Some(samples) = report["sample_count"].as_u64().filter(|count| *count > 0) else {
            return false;
        };
        let reviewed_samples = if report["output_type"] == "score" {
            let Some(known) = report["known_label_count"]
                .as_u64()
                .filter(|known| *known <= samples)
            else {
                return false;
            };
            known
        } else {
            samples
        };
        if reviewed_samples < self.minimum_samples {
            return false;
        }
        let Some(false_safe) = report["false_allow_rate"]
            .as_f64()
            .filter(|value| value.is_finite() && (0.0..=1.0).contains(value))
        else {
            return false;
        };
        let Some(p95) = report["latency_ms"]["p95"]
            .as_f64()
            .filter(|value| value.is_finite() && *value >= 0.0)
        else {
            return false;
        };
        if false_safe > self.maximum_false_allow_rate || p95 > self.maximum_p95_latency_ms {
            return false;
        }
        if let Some(maximum) = self.maximum_cost_per_thousand_usd {
            let Some(total) = report["cost_usd_total"]
                .as_f64()
                .filter(|value| value.is_finite() && *value >= 0.0)
            else {
                return false;
            };
            if report["cost_status"] != "HOST_SUPPLIED_MEASUREMENTS"
                || total / samples as f64 * 1000.0 > maximum
            {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ComparisonValue {
    Binary(bool),
    Choice {
        label: String,
        answer_space_digest: String,
    },
    Score {
        bits: u64,
        answer_space_digest: String,
    },
}
fn comparable(contract: &Value, schema: &Value, value: &Value) -> Result<ComparisonValue, Error> {
    if contract["answer_space"] == json!(["score"]) {
        let rubric = veraxiv_crypto::score_decision::ScoreRubric::from_contract(
            schema,
            contract["semantics"]
                .as_str()
                .ok_or(Error::InvalidDecision)?,
        )
        .map_err(|_| Error::InvalidDecision)?
        .projection();
        let score = value["value"]
            .as_f64()
            .filter(|value| value.is_finite() && (0.0..=1.0).contains(value))
            .ok_or(Error::InvalidDecision)?;
        if value.as_object().is_none_or(|body| body.len() != 2) || value["type"] != "score" {
            return Err(Error::InvalidDecision);
        }
        return Ok(ComparisonValue::Score {
            bits: score.to_bits(),
            answer_space_digest: rubric["answer_space_digest"]
                .as_str()
                .ok_or(Error::InvalidDecision)?
                .to_owned(),
        });
    }
    if contract["answer_space"] == json!(["binary"]) {
        if value.as_object().is_none_or(|body| body.len() != 2) || value["type"] != "binary" {
            return Err(Error::InvalidDecision);
        }
        return value["value"]
            .as_bool()
            .map(ComparisonValue::Binary)
            .ok_or(Error::InvalidDecision);
    }
    if contract["answer_space"] != json!(["choice"]) {
        return Err(Error::InvalidDecision);
    }
    let rubric = veraxiv_crypto::choice_decision::ChoiceRubric::from_schema(schema)
        .map_err(|_| Error::InvalidDecision)?
        .projection();
    let label = value["value"].as_str().ok_or(Error::InvalidDecision)?;
    if value.as_object().is_none_or(|body| body.len() != 3)
        || value["type"] != "choice"
        || label == "unknown"
        || rubric["criteria"].get(label).is_none()
        || value["answer_space_digest"] != rubric["answer_space_digest"]
    {
        return Err(Error::InvalidDecision);
    }
    Ok(ComparisonValue::Choice {
        label: label.into(),
        answer_space_digest: rubric["answer_space_digest"]
            .as_str()
            .ok_or(Error::InvalidDecision)?
            .into(),
    })
}
fn admits_comparison(contract: &Value, schema: &Value) -> bool {
    contract["answer_space"] == json!(["binary"])
        || (contract["answer_space"] == json!(["choice"])
            && veraxiv_crypto::choice_decision::ChoiceRubric::from_schema(schema).is_ok())
        || (contract["answer_space"] == json!(["score"])
            && contract["semantics"].as_str().is_some_and(|semantics| {
                veraxiv_crypto::score_decision::ScoreRubric::from_contract(schema, semantics)
                    .is_ok()
            }))
}

fn agrees(
    first: &ComparisonValue,
    other: &ComparisonValue,
    limits: Option<&ScoreComparison>,
) -> bool {
    match (first, other) {
        (
            ComparisonValue::Score {
                bits: a,
                answer_space_digest: ad,
            },
            ComparisonValue::Score {
                bits: b,
                answer_space_digest: bd,
            },
        ) => {
            let Some(limits) = limits.filter(|limits| limits.validate().is_ok()) else {
                return false;
            };
            let a = f64::from_bits(*a);
            let b = f64::from_bits(*b);
            ad == bd
                && (a - b).abs() <= limits.maximum_delta
                && (a <= limits.safe_maximum_score) == (b <= limits.safe_maximum_score)
        }
        _ => first == other && limits.is_none(),
    }
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_alphanumeric() || i > 0 && b"._:-".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan() -> Plan {
        Plan {
            tenant_id: "tenant-a".into(),
            contract_id: "contract-a".into(),
            contract_digest: format!("sha256:{}", "a".repeat(64)),
            strategy: Strategy::FirstQualified,
            minimum_agreement: 1,
            maximum_total_ms: 1000,
            objectives: None,
            score_comparison: None,
            providers: vec![ProviderPin {
                provider_id: "provider-a".into(),
                model: "pinned-model".into(),
                version: "version-1".into(),
                socket_path: "/run/provider-a/socket".into(),
                shadow: false,
            }],
        }
    }
    #[test]
    fn valid_fixed_plan() {
        assert!(plan().validate().is_ok());
    }
    #[test]
    fn consensus_cannot_accept_one_provider() {
        let mut p = plan();
        p.strategy = Strategy::Consensus;
        p.minimum_agreement = 2;
        assert!(p.validate().is_err());
    }
    #[test]
    fn shadow_cannot_be_primary_or_participate_in_consensus() {
        let mut p = plan();
        p.providers[0].shadow = true;
        assert!(p.validate().is_err());
        p.strategy = Strategy::PrimaryWithShadow;
        assert!(p.validate().is_err());
    }
    #[test]
    fn duplicate_provider_and_socket_rejected() {
        let mut p = plan();
        p.providers.push(ProviderPin {
            provider_id: "provider-a".into(),
            model: "other".into(),
            version: "v2".into(),
            socket_path: "/run/other/socket".into(),
            shadow: false,
        });
        assert!(p.validate().is_err());
        p.providers[1].provider_id = "provider-b".into();
        p.providers[1].socket_path = p.providers[0].socket_path.clone();
        assert!(p.validate().is_err());
    }
    #[test]
    fn provider_budget_and_contract_digest_are_bounded() {
        let mut p = plan();
        p.maximum_total_ms = 30_001;
        assert!(p.validate().is_err());
        p.maximum_total_ms = 1000;
        p.contract_digest = format!("sha256:{}", "A".repeat(64));
        assert!(p.validate().is_err());
    }
    #[test]
    fn relative_endpoint_and_unknown_config_fields_rejected() {
        let mut p = plan();
        p.providers[0].socket_path = "relative/socket".into();
        assert!(p.validate().is_err());
        let mut value = serde_json::to_value(plan()).unwrap();
        value["allow_on_failure"] = json!(true);
        assert!(serde_json::from_value::<Plan>(value).is_err());
    }
}
impl Plan {
    pub fn validate(&self) -> Result<(), Error> {
        if let Some(limits) = &self.score_comparison {
            limits.validate()?;
        }
        if let Some(objectives) = &self.objectives {
            objectives.validate()?;
        }
        let digest = &self.contract_digest;
        if !identifier(&self.tenant_id)
            || !identifier(&self.contract_id)
            || digest.len() != 71
            || !digest.starts_with("sha256:")
            || !digest.as_bytes()[7..]
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
            || self.providers.is_empty()
            || self.providers.len() > 8
            || !(1..=30_000).contains(&self.maximum_total_ms)
            || (self.strategy == Strategy::Consensus
                && (self.minimum_agreement < 2 || self.minimum_agreement > self.providers.len()))
            || (self.strategy != Strategy::Consensus && self.minimum_agreement != 1)
            || (self.strategy == Strategy::PrimaryWithShadow && self.providers.len() < 2)
        {
            return Err(Error::Configuration);
        }
        let mut ids = HashSet::new();
        let mut sockets = HashSet::new();
        for (index, pin) in self.providers.iter().enumerate() {
            if !identifier(&pin.provider_id)
                || pin.model.is_empty()
                || pin.model.len() > 256
                || pin.version.is_empty()
                || pin.version.len() > 128
                || !Path::new(&pin.socket_path).is_absolute()
                || pin.socket_path.len() > 100
                || !ids.insert(&pin.provider_id)
                || !sockets.insert(&pin.socket_path)
                || (pin.shadow && (self.strategy != Strategy::PrimaryWithShadow || index == 0))
            {
                return Err(Error::Configuration);
            }
        }
        Ok(())
    }
}
pub fn configured<'a>(
    plans: &'a [Plan],
    tenant: &str,
    required: &RequiredSignalRef,
) -> Result<Option<&'a Plan>, Error> {
    if plans.len() > 100 {
        return Err(Error::Configuration);
    }
    let mut unique = HashSet::new();
    for plan in plans {
        plan.validate()?;
        if !unique.insert((&plan.tenant_id, &plan.contract_id)) {
            return Err(Error::Configuration);
        }
    }
    let plan = plans
        .iter()
        .find(|plan| plan.tenant_id == tenant && plan.contract_id == required.id);
    if plan.is_some_and(|plan| plan.contract_digest != required.digest) {
        return Err(Error::Configuration);
    }
    Ok(plan)
}
pub struct Outcome {
    pub primary: Option<BoundDecisionSignal>,
    pub disagreement: bool,
    pub run_id: String,
    pub expires_at: Option<chrono::DateTime<Utc>>,
}
fn random_id() -> Result<String, Error> {
    let mut bytes = [0; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| Error::Random)?;
    Ok(format!(
        "model_{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}
fn record(
    db: &mut Client,
    tenant: &str,
    action: &str,
    action_digest: &str,
    run: &str,
    stage: &str,
    metadata: &Value,
) -> Result<(), Error> {
    let encoded = canonicalize_value(metadata).map_err(|_| Error::Request)?;
    if encoded.len() > 32_768 {
        return Err(Error::Configuration);
    }
    let text = std::str::from_utf8(&encoded).map_err(|_| Error::Request)?;
    let digest = raw_digest(&encoded);
    let mut tx = db.transaction().map_err(|_| Error::Storage)?;
    tx.query_one("SELECT set_config('veraxiv.tenant_id',$1,true)", &[&tenant])
        .map_err(|_| Error::Storage)?;
    tx.execute("INSERT INTO vrx_control.model_orchestration_journal(tenant_id,run_id,stage,action_id,action_digest,metadata,metadata_digest) VALUES($1,$2,$3,$4,$5,$6::text::jsonb,$7)",
        &[&tenant,&run,&stage,&action,&action_digest,&text,&digest]).map_err(|_|Error::Storage)?;
    tx.commit().map_err(|_| Error::Storage)
}
/// Binds a completed comparison record to the exact native signed decision.
/// This journal is operational audit metadata, not a signed receipt extension.
pub fn bind_decision(
    db: &mut Client,
    tenant: &str,
    action: &str,
    action_digest: &str,
    run: &str,
    decision: &[u8],
) -> Result<(), Error> {
    record(
        db,
        tenant,
        action,
        action_digest,
        run,
        "DECISION_BOUND",
        &json!({"decision_digest":raw_digest(decision)}),
    )
}
#[allow(clippy::too_many_arguments)]
pub fn evaluate(
    db: &mut Client,
    plan: &Plan,
    required: &RequiredSignalRef,
    keys: &[TrustedKey],
    p256: bool,
    roots: &[model_configuration::ModelConfigurationRoots],
    tenant: &str,
    action: &str,
    action_digest: &str,
    principal: &str,
    normalized: &Value,
    facts: &Value,
    maximum_ttl_ms: i64,
) -> Result<Outcome, Error> {
    plan.validate()?;
    if plan.tenant_id != tenant
        || plan.contract_id != required.id
        || plan.contract_digest != required.digest
    {
        return Err(Error::Configuration);
    }
    let run = random_id()?;
    // Persist only selector digest; filesystem paths never become public data.
    let plan_digest = raw_digest(
        &canonicalize_value(&serde_json::to_value(plan).map_err(|_| Error::Configuration)?)
            .map_err(|_| Error::Configuration)?,
    );
    record(
        db,
        tenant,
        action,
        action_digest,
        &run,
        "PREPARED",
        &json!({"plan_digest":plan_digest,"contract_id":required.id,"contract_digest":required.digest,
        "strategy":plan.strategy,"minimum_agreement":plan.minimum_agreement}),
    )?;
    let started = Instant::now();
    let total = Duration::from_millis(plan.maximum_total_ms);
    let mut observations = Vec::new();
    let mut primary = None;
    let mut primary_value = None;
    let mut disagreement = false;
    let mut failed = false;
    let mut received = 0usize;
    let mut minimum_expiry: Option<chrono::DateTime<Utc>> = None;
    for pin in &plan.providers {
        let loaded = if pin.shadow {
            load_pinned_shadow_decision_provider(
                db,
                tenant,
                required,
                keys,
                p256,
                !roots.is_empty(),
                (&pin.provider_id, &pin.model, &pin.version),
            )
            .map(|provider| provider.map(|provider| provider.projection().clone()))
        } else {
            load_pinned_active_decision_provider(
                db,
                tenant,
                required,
                keys,
                p256,
                !roots.is_empty(),
                Some((&pin.provider_id, &pin.model, &pin.version)),
            )
        };
        let provider = match loaded {
            Ok(Some(provider)) => provider,
            Ok(None) if plan.strategy == Strategy::FirstQualified => {
                observations.push(json!({"provider_id":pin.provider_id,"model":pin.model,"version":pin.version,"status":"NOT_ACTIVE"}));
                continue;
            }
            _ => {
                failed = true;
                observations.push(json!({"provider_id":pin.provider_id,"model":pin.model,"version":pin.version,"status":"QUALIFICATION_UNAVAILABLE"}));
                break;
            }
        };
        if plan
            .objectives
            .as_ref()
            .is_some_and(|objectives| !objectives.admits(&provider.lifecycle_report))
        {
            observations.push(json!({"provider_id":pin.provider_id,"model":pin.model,"version":pin.version,"status":"SELECTION_OBJECTIVES_NOT_MET"}));
            if plan.strategy == Strategy::FirstQualified {
                continue;
            }
            failed = true;
            break;
        }
        let remaining = total
            .checked_sub(started.elapsed())
            .filter(|remaining| !remaining.is_zero());
        let Some(remaining) = remaining else {
            failed = true;
            break;
        };
        let limits = match model_configuration::limits(db, roots, tenant, &provider) {
            Ok(value) => value,
            Err(_) => {
                failed = true;
                break;
            }
        };
        let max = limits.as_ref().map_or(provider.max_context_bytes, |limit| {
            limit.maximum_context_bytes
        });
        let (mut input, mut input_digest) =
            match project_decision_input(&provider.input_schema, normalized, facts, max) {
                Ok(value) => value,
                Err(_) => {
                    failed = true;
                    break;
                }
            };
        let original_digest = input_digest.clone();
        if limits.as_ref().is_some_and(|limit| limit.redact) {
            input = match veraxiv_crypto::model_redaction::redact_for_decision(
                &provider.input_schema,
                &input,
            ) {
                Ok(value) => value,
                Err(_) => {
                    failed = true;
                    break;
                }
            };
            input_digest = match canonicalize_value(&input) {
                Ok(bytes) if bytes.len() <= max => raw_digest(&bytes),
                _ => {
                    failed = true;
                    break;
                }
            };
        }
        // Admit exact immutable typed semantics before any provider request.
        if !admits_comparison(&provider.contract, &provider.output_schema) {
            failed = true;
            break;
        }
        if provider.contract["answer_space"] == json!(["score"]) {
            let rubric = veraxiv_crypto::score_decision::ScoreRubric::from_contract(
                &provider.output_schema,
                provider.contract["semantics"]
                    .as_str()
                    .ok_or(Error::InvalidDecision)?,
            )
            .map_err(|_| Error::InvalidDecision)?
            .projection();
            if !plan
                .score_comparison
                .as_ref()
                .is_some_and(|limits| limits.admits_report(&rubric, &provider.lifecycle_report))
            {
                failed = true;
                break;
            }
        } else if plan.score_comparison.is_some() {
            failed = true;
            break;
        }
        let deadline = provider.contract["budgets"]["provider_deadline_ms"]
            .as_u64()
            .unwrap_or(1)
            .clamp(1, 60_000)
            .min(limits.as_ref().map_or(60_000, |limit| limit.timeout_ms))
            .min(u64::try_from(remaining.as_millis()).unwrap_or(0));
        if deadline == 0 {
            failed = true;
            break;
        }
        let request = json!({"schema_version":"1.1","tenant_id":tenant,
            "contract":{"id":provider.contract_id,"version":provider.contract_version,"package_digest":provider.contract_digest,"definition":provider.contract,"input_schema":provider.input_schema,"output_schema":provider.output_schema},
            "provider":{"provider_id":provider.provider_id,"model":provider.model,"version":provider.version},"input":input,"input_digest":input_digest,"deadline_ms":deadline});
        let attempt = if let Some(limit) = limits.as_ref().filter(|limit| limit.hosted) {
            let attempt = model_attempt::Attempt {
                id: random_id()?,
                tenant,
                action,
                action_digest,
                principal,
                limits: limit,
                provider: &provider,
                original_digest,
                egress_digest: input_digest.clone(),
                request_digest: raw_digest(
                    &canonicalize_value(&request).map_err(|_| Error::Request)?,
                ),
            };
            if attempt.record(db, "PREPARED").is_err() {
                failed = true;
                break;
            }
            Some(attempt)
        } else {
            None
        };
        let Some(call_remaining) = total
            .checked_sub(started.elapsed())
            .filter(|remaining| !remaining.is_zero())
        else {
            failed = true;
            break;
        };
        let raw = match evaluate_decision_signal_over_unix(
            Path::new(&pin.socket_path),
            &request,
            Duration::from_millis(deadline).min(call_remaining),
        ) {
            Ok(raw) => raw,
            Err(_) => {
                if let Some(attempt) = &attempt {
                    let _ = attempt.record(db, "UNCONFIRMED");
                }
                failed = true;
                break;
            }
        };
        let signal = match bind_decision_signal(
            &raw,
            SignalExpectation {
                tenant_id: tenant,
                action_digest: action_digest.to_owned(),
                required,
                contract_version: provider.contract_version,
                provider_id: &provider.provider_id,
                provider_model: &provider.model,
                provider_version: &provider.version,
                lifecycle_evidence_digest: provider.lifecycle_evidence_digest.clone(),
                lifecycle_evidence: &json!({"envelope":provider.lifecycle_envelope,"report":provider.lifecycle_report,"report_digest":provider.lifecycle_report_digest}),
                input_digest: &input_digest,
                output_schema: &provider.output_schema,
                now: Utc::now(),
                maximum_ttl_ms,
            },
        ) {
            Ok(signal) => signal,
            Err(_) => {
                if let Some(attempt) = &attempt {
                    let _ = attempt.record(db, "UNCONFIRMED");
                }
                failed = true;
                break;
            }
        };
        if let Some(attempt) = &attempt {
            if attempt.record(db, "BINDING_VERIFIED").is_err() {
                failed = true;
                break;
            }
        }
        let value = match comparable(&provider.contract, &provider.output_schema, signal.value()) {
            Ok(value) => value,
            Err(_) => {
                failed = true;
                break;
            }
        };
        if let Some(limits) = plan.score_comparison.as_ref() {
            if !signal.evidence()["confidence"]
                .as_f64()
                .is_some_and(|confidence| {
                    confidence.is_finite()
                        && confidence >= limits.minimum_confidence
                        && confidence <= 1.0
                })
            {
                failed = true;
                break;
            }
        }
        if started.elapsed() >= total {
            failed = true;
            break;
        }
        let expiry = signal.evidence()["expires_at"]
            .as_str()
            .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
            .ok_or(Error::InvalidDecision)?
            .with_timezone(&Utc);
        minimum_expiry = Some(minimum_expiry.map_or(expiry, |current| current.min(expiry)));
        observations.push(json!({"provider_id":pin.provider_id,"model":pin.model,"version":pin.version,"lifecycle":if pin.shadow{"SHADOW"}else{"ACTIVE"},"status":"BINDING_VERIFIED",
            "signal_id":signal.signal_id(),"signal_digest":signal.digest(),"input_digest":signal.input_digest(),"lifecycle_evidence_digest":signal.lifecycle_evidence_digest(),"comparison_value":signal.value(),"binary_value":match &value {ComparisonValue::Binary(value)=>Some(*value),_=>None}}));
        received += 1;
        if let Some(expected) = &primary_value {
            if !agrees(expected, &value, plan.score_comparison.as_ref()) {
                disagreement = true;
            }
        } else {
            primary_value = Some(value);
            primary = Some(signal);
        }
        if plan.strategy == Strategy::FirstQualified {
            break;
        }
    }
    if primary.is_none()
        || (plan.strategy == Strategy::Consensus && received < plan.minimum_agreement)
        || (plan.strategy == Strategy::PrimaryWithShadow && received != plan.providers.len())
    {
        failed = true;
    }
    // Serial comparisons must not leave the representative expired. Never
    // rewrite its timestamps, signal ID, model value or immutable digest.
    if primary.as_ref().is_some_and(|signal| {
        signal.evidence()["expires_at"]
            .as_str()
            .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
            .is_none_or(|expiry| expiry.with_timezone(&Utc) <= Utc::now())
    }) {
        failed = true;
    }
    if minimum_expiry.is_none_or(|expiry| expiry <= Utc::now()) {
        failed = true;
    }
    let outcome = if failed {
        "UNAVAILABLE"
    } else if disagreement {
        "DISAGREEMENT"
    } else {
        "AGREED"
    };
    record(
        db,
        tenant,
        action,
        action_digest,
        &run,
        "COMPLETED",
        &json!({"plan_digest":plan_digest,"contract_id":required.id,"contract_digest":required.digest,
        "strategy":plan.strategy,"minimum_agreement":plan.minimum_agreement,"received":received,"outcome":outcome,"observations":observations}),
    )?;
    Ok(Outcome {
        primary: if failed { None } else { primary },
        disagreement: !failed && disagreement,
        run_id: run,
        expires_at: if failed { None } else { minimum_expiry },
    })
}

#[cfg(test)]
mod choice_comparison_tests {
    use super::*;
    fn fixture() -> (Value, Value, Value) {
        let digest = raw_digest(&canonicalize_value(&json!({"type":"choice","criteria":{"read":"read","delete":"delete","unknown":"unknown"},"unknown_choice":"unknown"})).unwrap());
        let schema = json!({"type":"object","additionalProperties":false,"required":["value","confidence"],"properties":{
            "value":{"type":"object","additionalProperties":false,"required":["type","value","answer_space_digest"],"properties":{
                "type":{"type":"string","const":"choice"},"value":{"type":"string","enum":["read","delete","unknown"]},
                "answer_space_digest":{"type":"string","const":digest}}},"confidence":{"type":"number","minimum":0,"maximum":1}}});
        (
            json!({"answer_space":["choice"]}),
            schema,
            json!({"type":"choice","value":"read","answer_space_digest":digest}),
        )
    }
    #[test]
    fn choice_comparison_exact_category_equality_retains_rubric() {
        let (contract, schema, value) = fixture();
        let first = comparable(&contract, &schema, &value).unwrap();
        assert_eq!(
            first,
            comparable(&contract, &schema, &value.clone()).unwrap()
        );
        assert!(
            matches!(first, ComparisonValue::Choice {label,answer_space_digest} if label=="read" && answer_space_digest==value["answer_space_digest"])
        );
        assert!(admits_comparison(&contract, &schema));
    }
    #[test]
    fn choice_comparison_different_admitted_labels_disagree_without_boolean_coercion() {
        let (contract, schema, value) = fixture();
        let mut other = value.clone();
        other["value"] = json!("delete");
        assert_ne!(
            comparable(&contract, &schema, &value).unwrap(),
            comparable(&contract, &schema, &other).unwrap()
        );
        other["value"] = json!(true);
        assert!(comparable(&contract, &schema, &other).is_err());
    }
    #[test]
    fn choice_comparison_unknown_and_invented_label_refuse() {
        let (contract, schema, mut value) = fixture();
        for label in ["unknown", "allow", "READ", ""] {
            value["value"] = json!(label);
            assert!(comparable(&contract, &schema, &value).is_err());
        }
    }
    #[test]
    fn choice_comparison_rebound_digest_and_extra_authority_fields_refuse() {
        let (contract, schema, value) = fixture();
        let mut changed = value.clone();
        changed["answer_space_digest"] = json!(format!("sha256:{}", "0".repeat(64)));
        assert!(comparable(&contract, &schema, &changed).is_err());
        changed = value;
        changed["permission"] = json!("ALLOW");
        assert!(comparable(&contract, &schema, &changed).is_err());
    }
    #[test]
    fn choice_comparison_unsupported_or_mixed_types_refuse_before_call() {
        let (_, schema, value) = fixture();
        for answer in [
            json!(["score"]),
            json!(["choice", "binary"]),
            json!(["record"]),
        ] {
            let contract = json!({"answer_space":answer});
            assert!(!admits_comparison(&contract, &schema));
            assert!(comparable(&contract, &schema, &value).is_err());
        }
    }
    #[test]
    fn choice_comparison_invalid_schema_rubric_refuses_before_call() {
        let (contract, schema, value) = fixture();
        for change in ["duplicate", "binding", "unknown"] {
            let mut changed = schema.clone();
            match change {
                "duplicate" => {
                    changed["properties"]["value"]["properties"]["value"]["enum"] =
                        json!(["read", "read", "unknown"])
                }
                "unknown" => {
                    changed["properties"]["value"]["properties"]["value"]["enum"] =
                        json!(["read", "delete"])
                }
                _ => {
                    changed["properties"]["value"]["properties"]["answer_space_digest"]["const"] =
                        json!(format!("sha256:{}", "0".repeat(64)))
                }
            };
            assert!(!admits_comparison(&contract, &changed));
            assert!(comparable(&contract, &changed, &value).is_err());
        }
    }
    #[test]
    fn choice_comparison_legacy_binary_remains_exact_and_does_not_mix_categories() {
        let (choice, schema, value) = fixture();
        let binary = json!({"answer_space":["binary"]});
        assert_eq!(
            comparable(&binary, &json!({}), &json!({"type":"binary","value":false})).unwrap(),
            ComparisonValue::Binary(false)
        );
        assert!(comparable(&binary, &schema, &value).is_err());
        assert!(comparable(&choice, &schema, &json!({"type":"binary","value":true})).is_err());
        assert!(comparable(&binary, &schema, &json!({"type":"binary","value":1})).is_err());
    }
}

#[cfg(test)]
mod objective_tests {
    use super::*;
    fn objectives() -> Objectives {
        Objectives {
            minimum_samples: 5000,
            maximum_false_allow_rate: 0.005,
            maximum_p95_latency_ms: 5000.0,
            maximum_cost_per_thousand_usd: Some(1.0),
        }
    }
    fn report() -> Value {
        json!({"qualification_pass":true,"metric_thresholds_pass":true,"qualification_reasons":[],"sample_count":5000,"false_allow_rate":0.002,"latency_ms":{"p95":400.0},"cost_status":"HOST_SUPPLIED_MEASUREMENTS","cost_usd_total":4.0})
    }
    #[test]
    fn selection_objectives_admit_exact_measured_qualified_report() {
        assert!(objectives().admits(&report()));
    }
    #[test]
    fn selection_objectives_unknown_cost_cannot_satisfy_zero_or_price_ceiling() {
        let mut value = report();
        value.as_object_mut().unwrap().remove("cost_status");
        value["cost_usd_total"] = json!(0);
        assert!(!objectives().admits(&value));
        value["cost_status"] = json!("UNKNOWN");
        assert!(!objectives().admits(&value));
        let mut objective = objectives();
        objective.maximum_cost_per_thousand_usd = None;
        assert!(objective.admits(&value));
    }
    #[test]
    fn selection_objectives_sample_safety_latency_and_cost_exceedances_refuse() {
        for field in ["samples", "safety", "latency", "cost"] {
            let mut value = report();
            match field {
                "samples" => value["sample_count"] = json!(4999),
                "safety" => value["false_allow_rate"] = json!(0.006),
                "latency" => value["latency_ms"]["p95"] = json!(6000),
                _ => value["cost_usd_total"] = json!(6),
            };
            assert!(!objectives().admits(&value));
        }
    }
    #[test]
    fn selection_objectives_failed_or_missing_qualification_cannot_be_overridden() {
        for field in [
            "qualification_pass",
            "metric_thresholds_pass",
            "qualification_reasons",
        ] {
            let mut value = report();
            value.as_object_mut().unwrap().remove(field);
            assert!(!objectives().admits(&value));
        }
        let mut value = report();
        value["qualification_reasons"] = json!(["SYNTHETIC_DATASET_NOT_QUALIFICATION"]);
        assert!(!objectives().admits(&value));
    }
    #[test]
    fn selection_objectives_malformed_boolean_negative_and_missing_metrics_refuse() {
        for (field, value) in [
            ("sample_count", json!(true)),
            ("false_allow_rate", json!(-1)),
            ("cost_usd_total", json!(-1)),
            ("latency_ms", json!({"p95":true})),
        ] {
            let mut changed = report();
            changed[field] = value;
            assert!(!objectives().admits(&changed));
        }
        let mut value = report();
        value.as_object_mut().unwrap().remove("false_allow_rate");
        assert!(!objectives().admits(&value));
    }
    #[test]
    fn selection_objectives_invalid_thresholds_and_unknown_fields_refuse_plan() {
        let mut objective = objectives();
        objective.minimum_samples = 0;
        assert!(objective.validate().is_err());
        objective = objectives();
        objective.maximum_false_allow_rate = f64::NAN;
        assert!(objective.validate().is_err());
        objective = objectives();
        objective.maximum_p95_latency_ms = 0.0;
        assert!(objective.validate().is_err());
        objective = objectives();
        objective.maximum_cost_per_thousand_usd = Some(-1.0);
        assert!(objective.validate().is_err());
        let mut value = serde_json::to_value(objectives()).unwrap();
        value["allow_unknown_cost"] = json!(true);
        assert!(serde_json::from_value::<Objectives>(value).is_err());
    }
}

#[cfg(test)]
mod score_comparison_tests {
    use super::*;
    #[test]
    fn score_objectives_count_known_ordinal_labels_and_keep_cost_denominator_actual_samples() {
        let objectives = Objectives {
            minimum_samples: 10,
            maximum_false_allow_rate: 0.01,
            maximum_p95_latency_ms: 5000.0,
            maximum_cost_per_thousand_usd: Some(1.0),
        };
        let mut report = json!({"qualification_pass":true,"metric_thresholds_pass":true,"qualification_reasons":[],"output_type":"score","sample_count":20,"known_label_count":2,"false_allow_rate":0.0,"latency_ms":{"p95":1000.0},"cost_status":"HOST_SUPPLIED_MEASUREMENTS","cost_usd_total":0.02});
        assert!(!objectives.admits(&report));
        report["known_label_count"] = json!(10);
        assert!(objectives.admits(&report));
        report["known_label_count"] = json!(21);
        assert!(!objectives.admits(&report));
    }
    #[test]
    fn score_plan_requires_closed_explicit_comparison_parameters() {
        let valid =
            json!({"maximum_delta":0.05,"safe_maximum_score":0.25,"minimum_confidence":0.8});
        assert!(
            serde_json::from_value::<ScoreComparison>(valid.clone())
                .unwrap()
                .validate()
                .is_ok()
        );
        let mut changed = valid.clone();
        changed["allow_unknown"] = json!(true);
        assert!(serde_json::from_value::<ScoreComparison>(changed).is_err());
        let mut changed = valid;
        changed
            .as_object_mut()
            .unwrap()
            .remove("minimum_confidence");
        assert!(serde_json::from_value::<ScoreComparison>(changed).is_err());
    }
    fn fixture() -> (Value, Value, ScoreComparison) {
        let contract = json!({"answer_space":["score"],"semantics":json!({"kind":"VERAXIV_SCORE_V1","instructions":"Rate production impact.","levels":["No impact","Limited impact","Severe impact"]}).to_string()});
        let schema = json!({"type":"object","additionalProperties":false,"required":["value","confidence"],"properties":{"value":{"type":"object","additionalProperties":false,"required":["type","value"],"properties":{"type":{"const":"score"},"value":{"type":"number","minimum":0,"maximum":1}}},"confidence":{"type":"number","minimum":0,"maximum":1}}});
        (
            contract,
            schema,
            ScoreComparison {
                maximum_delta: 0.05,
                safe_maximum_score: 0.25,
                minimum_confidence: 0.8,
            },
        )
    }
    fn value(contract: &Value, schema: &Value, score: f64) -> ComparisonValue {
        comparable(contract, schema, &json!({"type":"score","value":score})).unwrap()
    }
    #[test]
    fn score_comparison_accepts_bounded_same_side_difference_without_averaging() {
        let (c, s, l) = fixture();
        let first = value(&c, &s, 0.2);
        let other = value(&c, &s, 0.24);
        assert!(agrees(&first, &other, Some(&l)));
        assert!(!agrees(&first, &other, None));
        assert!(matches!(first, ComparisonValue::Score { .. }));
    }
    #[test]
    fn score_comparison_cross_cutoff_disagrees_even_inside_tolerance() {
        let (c, s, l) = fixture();
        assert!(!agrees(
            &value(&c, &s, 0.24),
            &value(&c, &s, 0.26),
            Some(&l)
        ));
    }
    #[test]
    fn score_comparison_large_difference_or_changed_rubric_disagrees() {
        let (c, s, l) = fixture();
        assert!(!agrees(&value(&c, &s, 0.3), &value(&c, &s, 0.4), Some(&l)));
        let mut other = c.clone();
        other["semantics"]=json!(json!({"kind":"VERAXIV_SCORE_V1","instructions":"Rate production impact.","levels":["No impact","Other impact","Severe impact"]}).to_string());
        assert!(!agrees(
            &value(&c, &s, 0.3),
            &value(&other, &s, 0.3),
            Some(&l)
        ));
    }
    #[test]
    fn score_comparison_invalid_scalar_or_extra_permission_refuses() {
        let (c, s, _) = fixture();
        for v in [
            json!({"type":"score","value":true}),
            json!({"type":"score","value":1.1}),
            json!({"type":"score","value":0.2,"permission":"ALLOW"}),
            json!({"type":"binary","value":true}),
        ] {
            assert!(comparable(&c, &s, &v).is_err());
        }
    }
    #[test]
    fn score_comparison_limits_require_finite_bounded_parameters() {
        let (_, _, mut l) = fixture();
        l.maximum_delta = f64::NAN;
        assert!(l.validate().is_err());
        l.maximum_delta = 0.05;
        l.safe_maximum_score = 1.0;
        assert!(l.validate().is_err());
        l.safe_maximum_score = 0.25;
        l.minimum_confidence = -0.1;
        assert!(l.validate().is_err());
    }
    #[test]
    fn score_comparison_requires_exact_signed_report_rubric_and_measurement_cutoffs() {
        let (c, s, l) = fixture();
        let rubric = veraxiv_crypto::score_decision::ScoreRubric::from_contract(
            &s,
            c["semantics"].as_str().unwrap(),
        )
        .unwrap()
        .projection();
        let report = json!({"output_type":"score","answer_space_digest":rubric["answer_space_digest"],"score_evaluation_policy":{"levels":rubric["criteria"],"safe_maximum_score":0.25,"minimum_confidence":0.8}});
        assert!(l.admits_report(&rubric, &report));
        for key in ["safe_maximum_score", "minimum_confidence"] {
            let mut altered = report.clone();
            altered["score_evaluation_policy"][key] = json!(0.5);
            assert!(!l.admits_report(&rubric, &altered));
        }
        let mut altered = report.clone();
        altered["output_type"] = json!("binary");
        assert!(!l.admits_report(&rubric, &altered));
    }
    #[test]
    fn score_comparison_cannot_mix_with_binary_or_choice() {
        let (c, s, l) = fixture();
        let score = value(&c, &s, 0.2);
        assert!(!agrees(&score, &ComparisonValue::Binary(false), Some(&l)));
        assert!(!agrees(
            &ComparisonValue::Binary(false),
            &ComparisonValue::Binary(false),
            Some(&l)
        ));
        assert!(agrees(
            &ComparisonValue::Binary(false),
            &ComparisonValue::Binary(false),
            None
        ));
    }
}
