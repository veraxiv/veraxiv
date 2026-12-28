//! Strict public trust configuration shared by offline operator commands.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use veraxiv_crypto::{Algorithm, TrustedKey};

pub struct Trust {
    pub tenant_id: String,
    pub p256_enabled: bool,
    pub require_transparency: bool,
    pub keys: Vec<TrustedKey>,
    pub observer_keys: Vec<TrustedKey>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    tenant_id: String,
    p256_enabled: bool,
    require_transparency: bool,
    keys: Vec<Key>,
    #[serde(default)]
    observer_keys: Vec<Key>,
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
fn parse_keys(entries: Vec<Key>, tenant: &str) -> Result<Vec<TrustedKey>, &'static str> {
    if entries.len() > 256 {
        return Err("invalid_trust_config");
    }
    let mut keys = Vec::with_capacity(entries.len());
    for e in entries {
        let public_key = URL_SAFE_NO_PAD
            .decode(&e.public_key)
            .map_err(|_| "invalid_trust_config")?;
        if URL_SAFE_NO_PAD.encode(&public_key) != e.public_key
            || e.tenant_id != tenant
            || e.not_before >= e.not_after
        {
            return Err("invalid_trust_config");
        }
        keys.push(TrustedKey {
            tenant_id: e.tenant_id,
            issuer: e.issuer,
            kind: e.kind,
            key_id: e.key_id,
            algorithm: e.algorithm,
            public_key,
            not_before: e.not_before,
            not_after: e.not_after,
            retired_at: e.retired_at,
            invalid_from: e.invalid_from,
            entire_history_invalid: e.entire_history_invalid,
        });
    }
    veraxiv_crypto::validate_history(&keys).map_err(|_| "invalid_trust_config")?;
    Ok(keys)
}
pub fn parse(raw: &[u8]) -> Result<Trust, &'static str> {
    let value = veraxiv_crypto::parse(raw).map_err(|_| "invalid_trust_config")?;
    let config: Config = serde_json::from_value(value).map_err(|_| "invalid_trust_config")?;
    if config.tenant_id.is_empty() || config.keys.is_empty() {
        return Err("invalid_trust_config");
    }
    let keys = parse_keys(config.keys, &config.tenant_id)?;
    let observer_keys = parse_keys(config.observer_keys, &config.tenant_id)?;
    if observer_keys
        .iter()
        .any(|k| k.kind != "operation-observation")
    {
        return Err("invalid_trust_config");
    }
    Ok(Trust {
        tenant_id: config.tenant_id,
        p256_enabled: config.p256_enabled,
        require_transparency: config.require_transparency,
        keys,
        observer_keys,
    })
}
