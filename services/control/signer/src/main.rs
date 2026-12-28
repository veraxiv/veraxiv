use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::Value;
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use veraxiv_crypto::{Algorithm, Error as CryptoError, LocalSecret, LocalSigner, TrustedKey};

const MAX_CONFIG: usize = 4096;
const MAX_PAYLOAD: usize = veraxiv_crypto::MAX_BYTES;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    tenant_id: String,
    issuer: String,
    bundle_key_id: String,
    bundle_seed: String,
    activation_key_id: String,
    activation_seed: String,
    #[serde(default)]
    evaluation_key_id: Option<String>,
    #[serde(default)]
    evaluation_seed: Option<String>,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
}

fn secure_config(path: &Path) -> Result<Vec<u8>, &'static str> {
    let mut options = OpenOptions::new();
    options.read(true);
    options.custom_flags(libc::O_NOFOLLOW);
    let file = options.open(path).map_err(|_| "CONFIG_UNAVAILABLE")?;
    let metadata = file.metadata().map_err(|_| "CONFIG_UNAVAILABLE")?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err("CONFIG_PERMISSIONS");
    }
    if metadata.len() as usize > MAX_CONFIG {
        return Err("CONFIG_LIMIT");
    }
    let mut raw = Vec::new();
    file.take((MAX_CONFIG + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| "CONFIG_UNAVAILABLE")?;
    if raw.len() > MAX_CONFIG {
        return Err("CONFIG_LIMIT");
    }
    Ok(raw)
}

fn decode_seed(text: &str) -> Result<[u8; 32], &'static str> {
    let raw = URL_SAFE_NO_PAD.decode(text).map_err(|_| "CONFIG_KEY")?;
    if raw.len() != 32 || URL_SAFE_NO_PAD.encode(&raw) != text {
        return Err("CONFIG_KEY");
    }
    raw.try_into().map_err(|_| "CONFIG_KEY")
}

fn make_signer(config: &Configuration, kind: &str) -> Result<LocalSigner, &'static str> {
    let (key_id, seed_text): (&str, &str) = match kind {
        "policy-bundle" => (&config.bundle_key_id, &config.bundle_seed),
        "policy-activation" => (&config.activation_key_id, &config.activation_seed),
        "decision-evaluation" => (
            config.evaluation_key_id.as_deref().ok_or("CONFIG_KEY")?,
            config.evaluation_seed.as_deref().ok_or("CONFIG_KEY")?,
        ),
        _ => return Err("UNSUPPORTED_KIND"),
    };
    if config.tenant_id.is_empty()
        || config.issuer.is_empty()
        || key_id.is_empty()
        || config.not_before >= config.not_after
    {
        return Err("CONFIG_INVALID");
    }
    let signing_key = SigningKey::from_bytes(&decode_seed(seed_text)?);
    let trusted = TrustedKey {
        tenant_id: config.tenant_id.clone(),
        issuer: config.issuer.clone(),
        kind: kind.to_owned(),
        key_id: key_id.to_owned(),
        algorithm: Algorithm::Ed25519,
        public_key: signing_key.verifying_key().to_bytes().to_vec(),
        not_before: config.not_before,
        not_after: config.not_after,
        retired_at: None,
        invalid_from: None,
        entire_history_invalid: false,
    };
    LocalSigner::new(LocalSecret::Ed25519(signing_key), trusted, false).map_err(|_| "CONFIG_KEY")
}

fn signing_error_code(error: CryptoError) -> &'static str {
    match error {
        CryptoError::Json => "SIGN_JSON",
        CryptoError::DuplicateKey => "SIGN_DUPLICATE_KEY",
        CryptoError::Limit => "SIGN_LIMIT",
        CryptoError::Number => "SIGN_NUMBER",
        CryptoError::Domain => "SIGN_DOMAIN",
        CryptoError::Metadata => "SIGN_METADATA",
        CryptoError::Schema => "SIGN_SCHEMA",
        CryptoError::Encoding => "SIGN_ENCODING",
        CryptoError::Key => "SIGN_KEY",
        CryptoError::Trust => "SIGN_TRUST",
        CryptoError::Issuance => "SIGN_ISSUANCE",
        CryptoError::Retired => "SIGN_RETIRED",
        CryptoError::Signature => "SIGN_SIGNATURE",
        CryptoError::Algorithm => "SIGN_ALGORITHM",
    }
}

fn run() -> Result<Vec<u8>, &'static str> {
    let mut args = std::env::args_os().skip(1);
    let path = args.next().ok_or("CONFIG_REQUIRED")?;
    let operation = args.next();
    if args.next().is_some() {
        return Err("INVALID_ARGUMENTS");
    }
    let config_bytes = secure_config(Path::new(&path))?;
    let config_value = veraxiv_crypto::parse(&config_bytes).map_err(|_| "CONFIG_INVALID")?;
    let config: Configuration =
        serde_json::from_value(config_value).map_err(|_| "CONFIG_INVALID")?;
    if config.bundle_key_id == config.activation_key_id
        || config.bundle_seed == config.activation_seed
        || config
            .evaluation_key_id
            .as_ref()
            .is_some_and(|key| key == &config.bundle_key_id || key == &config.activation_key_id)
        || config
            .evaluation_seed
            .as_ref()
            .is_some_and(|seed| seed == &config.bundle_seed || seed == &config.activation_seed)
        || config.evaluation_key_id.is_some() != config.evaluation_seed.is_some()
    {
        return Err("SIGNING_KEY_REUSE");
    }

    if let Some(operation) = operation {
        if operation != "--public-metadata" { return Err("INVALID_ARGUMENTS"); }
        let bundle = make_signer(&config, "policy-bundle")?;
        let activation = make_signer(&config, "policy-activation")?;
        let now = Utc::now();
        if now < config.not_before || now >= config.not_after { return Err("CONFIG_KEY_EXPIRED"); }
        return serde_json::to_vec(&serde_json::json!({"tenant_id":config.tenant_id,"issuer":config.issuer,
            "bundle_key_id":config.bundle_key_id,"activation_key_id":config.activation_key_id,"algorithm":"Ed25519",
            "bundle_public_key":URL_SAFE_NO_PAD.encode(&bundle.trusted_key().public_key),
            "activation_public_key":URL_SAFE_NO_PAD.encode(&activation.trusted_key().public_key),
            "not_before":config.not_before,"not_after":config.not_after})).map_err(|_| "CONFIG_INVALID");
    }

    let mut payload_bytes = Vec::new();
    std::io::stdin()
        .take((MAX_PAYLOAD + 1) as u64)
        .read_to_end(&mut payload_bytes)
        .map_err(|_| "PAYLOAD_READ")?;
    if payload_bytes.len() > MAX_PAYLOAD {
        return Err("PAYLOAD_LIMIT");
    }
    let payload: Value = veraxiv_crypto::parse(&payload_bytes).map_err(|_| "PAYLOAD_INVALID")?;
    let object = payload.as_object().ok_or("PAYLOAD_INVALID")?;
    let kind = object
        .get("kind")
        .and_then(Value::as_str)
        .ok_or("PAYLOAD_INVALID")?;
    let issued_at = object
        .get("issued_at")
        .and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .ok_or("PAYLOAD_INVALID")?
        .with_timezone(&Utc);
    if object.get("tenant_id").and_then(Value::as_str) != Some(config.tenant_id.as_str())
        || object.get("issuer").and_then(Value::as_str) != Some(config.issuer.as_str())
    {
        return Err("PAYLOAD_TRUST_MISMATCH");
    }
    let signer = make_signer(&config, kind)?;
    let now = Utc::now();
    if issued_at > now + chrono::Duration::seconds(30)
        || issued_at < now - chrono::Duration::seconds(300)
        || now < config.not_before || now >= config.not_after {
        return Err("SIGN_ISSUANCE");
    }
    (if payload["schema_version"]=="2.0" { signer.sign_v2(&payload_bytes,issued_at) }
     else { signer.sign(&payload_bytes,issued_at) }).map_err(signing_error_code)
}

fn main() {
    match run() {
        Ok(bytes) => {
            if std::io::stdout().write_all(&bytes).is_err() {
                std::process::exit(1);
            }
        }
        Err(code) => {
            eprintln!("{{\"operation\":\"policy.sign\",\"code\":\"{code}\"}}");
            std::process::exit(1);
        }
    }
}
