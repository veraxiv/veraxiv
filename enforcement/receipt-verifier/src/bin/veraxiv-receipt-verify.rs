//! Verify a receipt bundle offline using operator-provided trust configuration.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::io::Read;
use veraxiv_crypto::{Algorithm, TrustedKey};
use veraxiv_receipt_verifier::{Options, verify_bundle};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    tenant_id: String,
    p256_enabled: bool,
    require_transparency: bool,
    keys: Vec<Key>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    tenant_id: String,
    issuer: String,
    kind: String,
    key_id: String,
    algorithm: Algorithm,
    public_key: String,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    retired_at: Option<DateTime<Utc>>,
    invalid_from: Option<DateTime<Utc>>,
    entire_history_invalid: bool,
}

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
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [config_path, bundle_path] = args.as_slice() else {
        return Err(
            "usage: veraxiv-receipt-verify <trust-config.json> <receipt-bundle.json>".into(),
        );
    };
    let raw_config = read_bounded(config_path, 1_048_576)?;
    let config_value = veraxiv_crypto::parse(&raw_config).map_err(|_| "invalid_trust_config")?;
    let config: Config =
        serde_json::from_value(config_value).map_err(|_| "invalid_trust_config")?;
    if config.tenant_id.is_empty() || config.keys.is_empty() {
        return Err("invalid_trust_config".into());
    }
    let mut keys = Vec::with_capacity(config.keys.len());
    for entry in config.keys {
        let bytes = URL_SAFE_NO_PAD
            .decode(&entry.public_key)
            .map_err(|_| "invalid_trust_config")?;
        if URL_SAFE_NO_PAD.encode(&bytes) != entry.public_key {
            return Err("invalid_trust_config".into());
        }
        keys.push(TrustedKey {
            tenant_id: entry.tenant_id,
            issuer: entry.issuer,
            kind: entry.kind,
            key_id: entry.key_id,
            algorithm: entry.algorithm,
            public_key: bytes,
            not_before: entry.not_before,
            not_after: entry.not_after,
            retired_at: entry.retired_at,
            invalid_from: entry.invalid_from,
            entire_history_invalid: entry.entire_history_invalid,
        });
    }
    let raw_bundle = read_bounded(bundle_path, 1_048_576)?;
    let result = verify_bundle(
        &raw_bundle,
        &keys,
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
