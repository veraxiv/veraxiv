//! Verify a receipt bundle offline using operator-provided trust configuration.
use chrono::Utc;
use std::io::Read;
use veraxiv_receipt_verifier::{
    Options,
    generic_observation::{inspect_proposed_bound_receipt, ProposedBoundReceiptTrust, Reconciliation, verify_portable_bundle},
    trust, verify_bundle,
};

fn read_bounded(path: &str, limit: usize) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|_| "input_unavailable".to_string())?;
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "input_unavailable".to_string())?;
    if bytes.len() > limit {
        return Err("input_too_large".into());
    }
    Ok(bytes)
}

fn run() -> Result<(Vec<u8>, i32), String> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut bound_native=false;
    #[cfg(feature="manifest-bound-runtime")]
    if args.first().is_some_and(|arg|arg=="--bound-receipt") {args.remove(0);bound_native=true;}
    #[cfg(feature="acceptance")]
    let bound_stage=if args.first().is_some_and(|arg|arg=="--bound-stage") {args.remove(0);true} else {false};
    let [config_path, bundle_path] = args.as_slice() else {
        return Err(
            "usage: veraxiv-receipt-verify <trust-config.json> <receipt-bundle.json>".into(),
        );
    };
    let raw_config = read_bounded(config_path, 1_048_576)?;
    let config = trust::parse(&raw_config)?;
    let raw_bundle = read_bounded(bundle_path, 1_048_576)?;
    let parsed = veraxiv_crypto::parse(&raw_bundle).map_err(|_| "invalid_receipt_bundle")?;
    #[cfg(feature="acceptance")]
    {bound_native=bound_native||bound_stage;}
    if bound_native {
        let roots=ProposedBoundReceiptTrust {manifest:&config.keys,policy:&config.keys,decision:&config.keys,admission:&config.keys,approval:&config.keys,receipt:&config.keys,observer:&config.observer_keys};
        let result=veraxiv_receipt_verifier::generic_observation::verify_bound_portable_bundle(&parsed,&config.tenant_id,&roots,Utc::now(),true).map_err(|_|"invalid_receipt_bundle")?;
        let (status,reconciliation,code)=match result {Some(Reconciliation::DriftDetected)=>("DRIFT_DETECTED","DRIFT_DETECTED",1),_=>("INCOMPLETE","INCOMPLETE",2)};
        let output=serde_json::to_vec(&serde_json::json!({"schema_version":"2.0","status":status,"reconciliation":reconciliation,
            "assurance":if result.is_some(){parsed.pointer("/disclosure/payload/assurance")}else{None},
            "execution":if result.is_some(){parsed.pointer("/disclosure/payload/execution")}else{None},"diagnostic_codes":["BOUND_RECEIPT_L4_UNQUALIFIED"]})).map_err(|_|"verification_failed")?;
        return Ok((output,code));
    }
    if parsed.get("kind").and_then(serde_json::Value::as_str)==Some("mcp-manifest-bound-receipt-bundle") {
        let roots=ProposedBoundReceiptTrust {manifest:&config.keys,policy:&config.keys,decision:&config.keys,admission:&config.keys,approval:&config.keys,receipt:&config.keys,observer:&config.observer_keys};
        let result=inspect_proposed_bound_receipt(&raw_bundle,&config.tenant_id,&roots,Utc::now()).map_err(|_|"invalid_receipt_bundle")?;
        if result!=Reconciliation::Incomplete {return Err("verification_failed".into());}
        let output=serde_json::to_vec(&serde_json::json!({"schema_version":"2.0","status":"INCOMPLETE","reconciliation":"INCOMPLETE","assurance":null,"execution":null,"diagnostic_codes":["BOUND_RECEIPT_UNQUALIFIED"]})).map_err(|_|"verification_failed")?;
        return Ok((output,2));
    }
    if parsed
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
        == Some("2.0")
    {
        // The receipt cannot choose the operator's verification context. Missing
        // disclosure still goes through the verifier's INCOMPLETE result.
        if let Some(disclosure) = parsed.get("disclosure") {
            if disclosure
                .pointer("/payload/tenant_id")
                .and_then(serde_json::Value::as_str)
                != Some(config.tenant_id.as_str())
            {
                return Err("invalid_receipt_bundle".into());
            }
        }
        let reconciliation = verify_portable_bundle(
            &parsed,
            &config.keys,
            &config.observer_keys,
            config.p256_enabled,
            Utc::now(),
        )
        .map_err(|_| "invalid_receipt_bundle")?;
        let status = match reconciliation {
            Reconciliation::Verified => "VERIFIED_UNDER_POLICY",
            Reconciliation::DriftDetected => "DRIFT_DETECTED",
            Reconciliation::Incomplete => "INCOMPLETE",
        };
        let exit = match reconciliation {
            Reconciliation::Verified => 0,
            Reconciliation::Incomplete => 2,
            Reconciliation::DriftDetected => 1,
        };
        let reconciliation_name = match reconciliation {
            Reconciliation::Verified => "VERIFIED",
            Reconciliation::DriftDetected => "DRIFT_DETECTED",
            Reconciliation::Incomplete => "INCOMPLETE",
        };
        let output =
            serde_json::to_vec(&serde_json::json!({"schema_version":"2.0","status":status,
            "reconciliation":reconciliation_name,
            "assurance":parsed.pointer("/disclosure/payload/assurance"),
            "execution":parsed.pointer("/disclosure/payload/execution"),
            "diagnostic_codes":[]}))
            .map_err(|_| "verification_failed")?;
        return Ok((output, exit));
    }
    let result = verify_bundle(
        &raw_bundle,
        &config.keys,
        Options {
            tenant_id: &config.tenant_id,
            p256_enabled: config.p256_enabled,
            require_transparency: config.require_transparency,
        },
    )
    .map_err(|_| "invalid_receipt_bundle")?;
    let status = if result.status == "VERIFIED_UNDER_POLICY" {
        0
    } else if result.status == "INCOMPLETE" {
        2
    } else {
        1
    };
    let output = serde_json::to_vec(&result).map_err(|_| "verification_failed")?;
    Ok((output, status))
}

fn main() {
    match run() {
        Ok((output, status)) => {
            if std::io::Write::write_all(&mut std::io::stdout(), &output).is_err() {
                std::process::exit(1);
            }
            let _ = std::io::Write::write_all(&mut std::io::stdout(), b"\n");
            std::process::exit(status);
        }
        Err(code) => {
            eprintln!("{{\"operation\":\"receipt.verify\",\"code\":\"{code}\"}}");
            std::process::exit(1);
        }
    }
}
