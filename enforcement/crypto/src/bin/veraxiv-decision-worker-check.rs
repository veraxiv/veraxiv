//! Verified desired configuration + exact contract input/output checks only.
//! No model credentials, provider calls, signing or permission constructor.
use chrono::{DateTime, SecondsFormat, Utc};
use std::{
    env,
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
fn private(path: &str, limit: u64) -> Result<Vec<u8>, ()> {
    if !Path::new(path).is_absolute() {
        return Err(());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| ())?;
    let metadata = file.metadata().map_err(|_| ())?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.len() > limit
    {
        return Err(());
    }
    let mut raw = Vec::new();
    file.take(limit + 1).read_to_end(&mut raw).map_err(|_| ())?;
    if raw.len() as u64 > limit {
        return Err(());
    }
    Ok(raw)
}
fn run() -> Result<(), ()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [profile_path, trust_path, mode] = args.as_slice() else {
        return Err(());
    };
    if !matches!(
        mode.as_str(),
        "project"
            | "finish"
            | "advisory-project"
            | "advisory-finish"
            | "review-project"
            | "review-finish"
    ) {
        return Err(());
    }
    let profile =
        veraxiv_crypto::runtime_configuration::parse_profile(&private(profile_path, 16_384)?)
            .map_err(|_| ())?;
    let (keys, p256) = veraxiv_crypto::runtime_configuration_witness::parse_trust(
        &private(trust_path, 262_144)?,
        &profile.tenant_id,
    )
    .map_err(|_| ())?;
    let mut raw = Vec::new();
    std::io::stdin()
        .take(1_048_577)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    if raw.len() > 1_048_576 {
        return Err(());
    }
    let body = veraxiv_crypto::parse(&raw).map_err(|_| ())?;
    let advisory = mode.starts_with("advisory-");
    let review = mode.starts_with("review-");
    let projection = mode.ends_with("project");
    if body.as_object().ok_or(())?.len() != if projection { 2 } else { 5 } {
        return Err(());
    }
    let witness_raw =
        veraxiv_crypto::canonicalize_value(&body["desired_witness"]).map_err(|_| ())?;
    let witness = veraxiv_crypto::runtime_configuration_witness::verify(
        &witness_raw,
        &profile.tenant_id,
        &keys,
        p256,
    )
    .map_err(|_| ())?;
    let projected = if advisory {
        veraxiv_crypto::advisory_summary::project(&profile, &witness, &body["request"])
    } else {
        veraxiv_crypto::decision_worker::project(&profile, &witness, &body["request"])
    }
    .map_err(|_| ())?;
    if review {
        veraxiv_crypto::advisory_evidence::validate_projection(&projected).map_err(|_| ())?;
    }
    let result = if projection {
        projected
    } else {
        let instant = |name: &str| -> Result<DateTime<Utc>, ()> {
            let text = body[name].as_str().ok_or(())?;
            let value = DateTime::parse_from_rfc3339(text)
                .map_err(|_| ())?
                .with_timezone(&Utc);
            if value.to_rfc3339_opts(SecondsFormat::Millis, true) != text {
                return Err(());
            }
            Ok(value)
        };
        let start = instant("started_at")?;
        let completed = instant("completed_at")?;
        let now = Utc::now();
        let deadline = projected["deadline_ms"].as_i64().ok_or(())?;
        let ttl = if advisory {
            300000
        } else {
            projected["signal_ttl_ms"].as_i64().ok_or(())?
        };
        let expiry = start
            .checked_add_signed(chrono::Duration::milliseconds(ttl))
            .ok_or(())?;
        if completed < start
            || completed > now
            || completed.signed_duration_since(start).num_milliseconds() > deadline
            || expiry <= now
        {
            return Err(());
        }
        if review {
            let probabilities = body["probabilities"].as_object().ok_or(())?;
            veraxiv_crypto::advisory_evidence::validate_probabilities(&body["probabilities"])
                .map_err(|_| ())?;
            serde_json::json!({"schema_version":"1.0","tenant_id":profile.tenant_id,"kind":"ADVISORY_EVIDENCE_UNVERIFIED","authorization":"NONE","source_digest":projected["input_digest"],
                "probabilities":probabilities,"provider_id":profile.provider_id,"provider_model":profile.provider_model,"provider_version":profile.provider_version,
                "configuration_revision":witness.revision,"configuration_witness_digest":veraxiv_crypto::raw_digest(&witness_raw),"created_at":body["completed_at"]})
        } else if advisory {
            let summary = body["summary"].as_str().ok_or(())?;
            if summary.is_empty()
                || summary.len() > 8192
                || summary
                    .chars()
                    .any(|c| c.is_control() && !matches!(c, '\n' | '\t'))
            {
                return Err(());
            }
            serde_json::json!({"schema_version":"1.0","tenant_id":profile.tenant_id,"kind":"ADVISORY_UNVERIFIED","source_digest":projected["source_digest"],
                "summary":summary,"provider_id":profile.provider_id,"provider_model":profile.provider_model,"provider_version":profile.provider_version,
                "configuration_revision":witness.revision,"configuration_witness_digest":veraxiv_crypto::raw_digest(&witness_raw),"created_at":body["completed_at"]})
        } else {
            let (value, probability) = if projected["output_type"] == "choice" {
                let rubric = veraxiv_crypto::choice_decision::ChoiceRubric::from_schema(
                    &projected["output_schema"],
                )
                .map_err(|_| ())?;
                (
                    rubric.finish(&body["typed_observation"]).map_err(|_| ())?,
                    None,
                )
            } else if projected["output_type"] == "score" {
                let rubric = veraxiv_crypto::score_decision::ScoreRubric::from_contract(
                    &projected["output_schema"],
                    body["request"]["contract"]["definition"]["semantics"]
                        .as_str()
                        .ok_or(())?,
                )
                .map_err(|_| ())?;
                (
                    rubric.finish(&body["typed_observation"]).map_err(|_| ())?,
                    None,
                )
            } else {
                let probability = body["probability"].as_f64().ok_or(())?;
                if !probability.is_finite() || !(0.0..=1.0).contains(&probability) {
                    return Err(());
                }
                (
                    serde_json::json!({"value":{"type":"binary","value":probability>=0.5},"confidence":probability.max(1.0-probability)}),
                    Some(probability),
                )
            };
            veraxiv_contracts::validate_against_schema(&projected["output_schema"], &value)
                .map_err(|_| ())?;
            let mut entropy = [0u8; 16];
            getrandom::getrandom(&mut entropy).map_err(|_| ())?;
            let signal_id = format!(
                "sig_{}",
                entropy
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
            let mut signal = serde_json::json!({"schema_version":"1.1","tenant_id":profile.tenant_id,"signal_id":signal_id,
   "contract":{"id":projected["contract_id"],"digest":projected["contract_package_digest"]},"contract_version":projected["contract_version"],
   "provider_id":profile.provider_id,"provider_model":profile.provider_model,"provider_version":profile.provider_version,
   "value":value["value"],"confidence":value["confidence"],"input_digest":projected["input_digest"],
   "created_at":body["started_at"],"expires_at":expiry.to_rfc3339_opts(SecondsFormat::Millis,true),"verification_state":"unverified",
   "attempts":[{"attempt":1,"started_at":body["started_at"],"completed_at":body["completed_at"],"outcome":"received"}]});
            if let Some(probability) = probability {
                signal["probability"] = serde_json::json!(probability);
            }
            veraxiv_contracts::validate("decision-signal-v1-1", &signal).map_err(|_| ())?;
            signal
        }
    };
    let bytes = veraxiv_crypto::canonicalize_value(&result).map_err(|_| ())?;
    std::io::stdout().write_all(&bytes).map_err(|_| ())
}
fn main() {
    if run().is_err() {
        eprintln!("DECISION_WORKER_CHECK_FAILED");
        std::process::exit(1);
    }
}
