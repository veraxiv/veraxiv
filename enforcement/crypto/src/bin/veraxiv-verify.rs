//! Offline crypto facts only; trust comes from an operator-owned configuration.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::io::{Read, Write};
use veraxiv_crypto::{Algorithm, Error, Result, TrustedKey};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    expected_kind: String,
    trusted_tenant: String,
    p256_enabled: bool,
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
fn run() -> Result<Vec<u8>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [path] = args.as_slice() else {
        return Err(Error::Trust);
    };
    let mut config = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| Error::Trust)?
        .take((veraxiv_crypto::MAX_BYTES + 1) as u64)
        .read_to_end(&mut config)
        .map_err(|_| Error::Trust)?;
    let cfg: Configuration =
        serde_json::from_value(veraxiv_crypto::parse(&config)?).map_err(|_| Error::Trust)?;
    let mut keys = Vec::new();
    for k in cfg.keys {
        let public_key = URL_SAFE_NO_PAD
            .decode(&k.public_key)
            .map_err(|_| Error::Key)?;
        if URL_SAFE_NO_PAD.encode(&public_key) != k.public_key {
            return Err(Error::Key);
        }
        keys.push(TrustedKey {
            tenant_id: k.tenant_id,
            issuer: k.issuer,
            kind: k.kind,
            key_id: k.key_id,
            algorithm: k.algorithm,
            public_key,
            not_before: k.not_before,
            not_after: k.not_after,
            retired_at: k.retired_at,
            invalid_from: k.invalid_from,
            entire_history_invalid: k.entire_history_invalid,
        });
    }
    let mut raw = Vec::new();
    std::io::stdin()
        .take((veraxiv_crypto::MAX_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| Error::Json)?;
    let facts = veraxiv_crypto::verify_envelope(
        &raw,
        &cfg.expected_kind,
        &cfg.trusted_tenant,
        &keys,
        cfg.p256_enabled,
    )?;
    serde_json::to_vec(&facts).map_err(|_| Error::Json)
}
fn main() {
    match run() {
        Ok(bytes) => {
            if std::io::stdout().write_all(&bytes).is_err() {
                std::process::exit(1);
            }
        }
        Err(error) => {
            eprintln!("{{\"operation\":\"crypto.verify\",\"code\":\"{error}\"}}");
            std::process::exit(1);
        }
    }
}
