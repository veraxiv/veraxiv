use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::os::unix::fs::MetadataExt;
use std::{env, fs};
use veraxiv_crypto::{Algorithm, TrustedKey};
use veraxiv_policy::load_active_policy;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyConfig {
    expected_kind: String,
    trusted_tenant: String,
    p256_enabled: bool,
    keys: Vec<KeyConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyConfig {
    tenant_id: String,
    issuer: String,
    kind: String,
    key_id: String,
    algorithm: String,
    public_key: String,
    not_before: String,
    not_after: String,
    retired_at: Option<String>,
    invalid_from: Option<String>,
    entire_history_invalid: bool,
}

fn read_config(path: &str, expected_kind: &str, tenant: &str) -> Result<VerifyConfig, String> {
    let metadata = fs::symlink_metadata(path).map_err(|_| "CONFIG_UNAVAILABLE")?;
    // SAFETY: geteuid has no arguments or memory requirements.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.len() > 65_536
    {
        return Err("CONFIG_UNSAFE".into());
    }
    let config: VerifyConfig =
        serde_json::from_slice(&fs::read(path).map_err(|_| "CONFIG_UNAVAILABLE")?)
            .map_err(|_| "CONFIG_INVALID")?;
    if config.expected_kind != expected_kind
        || config.trusted_tenant != tenant
        || config.keys.is_empty()
    {
        return Err("CONFIG_INVALID".into());
    }
    Ok(config)
}

fn trusted_keys(config: VerifyConfig) -> Result<Vec<TrustedKey>, String> {
    config
        .keys
        .into_iter()
        .map(|key| {
            let algorithm = match key.algorithm.as_str() {
                "Ed25519" => Algorithm::Ed25519,
                "P256" => Algorithm::P256,
                _ => return Err("CONFIG_INVALID".into()),
            };
            let public_key = URL_SAFE_NO_PAD
                .decode(&key.public_key)
                .map_err(|_| "CONFIG_INVALID")?;
            let parse = |value: &str| {
                DateTime::parse_from_rfc3339(value)
                    .map(|date| date.with_timezone(&Utc))
                    .map_err(|_| "CONFIG_INVALID".to_owned())
            };
            Ok(TrustedKey {
                tenant_id: key.tenant_id,
                issuer: key.issuer,
                kind: key.kind,
                key_id: key.key_id,
                algorithm,
                public_key,
                not_before: parse(&key.not_before)?,
                not_after: parse(&key.not_after)?,
                retired_at: key.retired_at.as_deref().map(parse).transpose()?,
                invalid_from: key.invalid_from.as_deref().map(parse).transpose()?,
                entire_history_invalid: key.entire_history_invalid,
            })
        })
        .collect()
}

fn run() -> Result<String, String> {
    let database_url =
        env::var("VERAXIV_POLICY_DATABASE_URL").map_err(|_| "DATABASE_CONFIGURATION_MISSING")?;
    let tenant =
        env::var("VERAXIV_POLICY_TENANT_ID").map_err(|_| "TENANT_CONFIGURATION_MISSING")?;
    let bundle_config = read_config(
        &env::var("VERAXIV_POLICY_BUNDLE_VERIFY_CONFIG")
            .map_err(|_| "BUNDLE_TRUST_CONFIGURATION_MISSING")?,
        "policy-bundle",
        &tenant,
    )?;
    let activation_config = read_config(
        &env::var("VERAXIV_POLICY_ACTIVATION_VERIFY_CONFIG")
            .map_err(|_| "ACTIVATION_TRUST_CONFIGURATION_MISSING")?,
        "policy-activation",
        &tenant,
    )?;
    if bundle_config.p256_enabled != activation_config.p256_enabled {
        return Err("CONFIG_INVALID".into());
    }
    let p256_enabled = bundle_config.p256_enabled;
    let bundle_keys = trusted_keys(bundle_config)?;
    let activation_keys = trusted_keys(activation_config)?;
    let mut client = postgres::Client::connect(&database_url, postgres::NoTls)
        .map_err(|_| "DATABASE_UNAVAILABLE")?;
    let active = load_active_policy(
        &mut client,
        &tenant,
        &bundle_keys,
        &activation_keys,
        p256_enabled,
    )
    .map_err(|_| "ACTIVE_POLICY_INVALID")?;
    Ok(serde_json::json!({
        "status":"verified",
        "tenant_id":active.bundle().tenant_id(),
        "bundle_digest":active.bundle().digest(),
        "activation_generation":active.activation().generation(),
        "activation_id":active.activation().activation_id(),
        "engine":match active.bundle().engine() {
            veraxiv_policy::PolicyEngineKind::Opa => "OPA",
            veraxiv_policy::PolicyEngineKind::Cedar => "Cedar",
        }
    })
    .to_string())
}

fn main() {
    match run() {
        Ok(output) => println!("{output}"),
        Err(code) => {
            eprintln!("{{\"status\":\"rejected\",\"code\":\"{code}\"}}");
            std::process::exit(1);
        }
    }
}
