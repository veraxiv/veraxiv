//! Private one-shot remote signer. No HTTP listener, permissions or local-key fallback.
use chrono::{DateTime, Utc};
use std::{
    io::{Read, Write},
    path::Path,
};
use veraxiv_crypto::signing::{CheckedP256Signer, ScopedSigner};
use veraxiv_local_policy_signer::{
    aws_kms::{AwsKmsP256Backend, configured_client},
    managed_profile::ManagedProfile,
};
async fn run() -> Result<Vec<u8>, &'static str> {
    let mut args = std::env::args_os().skip(1);
    let path = args.next().ok_or("CUSTODY_CONFIG_REQUIRED")?;
    let operation = args.next();
    if args.next().is_some() {
        return Err("INVALID_ARGUMENTS");
    }
    let profile = ManagedProfile::read(Path::new(&path))?;
    if let Some(operation) = operation {
        if operation != "--public-metadata" {
            return Err("INVALID_ARGUMENTS");
        }
        return profile.public_metadata();
    }
    let mut raw = Vec::new();
    std::io::stdin()
        .take((veraxiv_crypto::MAX_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| "PAYLOAD_READ")?;
    if raw.len() > veraxiv_crypto::MAX_BYTES - 1024 {
        return Err("PAYLOAD_LIMIT");
    }
    let payload = veraxiv_crypto::parse(&raw).map_err(|_| "PAYLOAD_INVALID")?;
    let field = |name| {
        payload
            .get(name)
            .and_then(serde_json::Value::as_str)
            .ok_or("PAYLOAD_INVALID")
    };
    let issued = DateTime::parse_from_rfc3339(field("issued_at")?)
        .map_err(|_| "SIGN_ISSUANCE")?
        .with_timezone(&Utc);
    let now = Utc::now();
    if issued > now || issued < now - chrono::Duration::seconds(30) {
        return Err("SIGN_ISSUANCE");
    }
    let key = profile.select(field("kind")?, field("key_id")?, now)?;
    let trusted = profile.trusted(key)?;
    let arn = key.key_arn.clone();
    veraxiv_crypto::signing::validated_signing_payload(&raw, &trusted, issued)
        .map_err(|_| "PAYLOAD_TRUST_MISMATCH")?;
    let client = configured_client(&profile.region).await?;
    let backend = AwsKmsP256Backend::new(client, arn).map_err(|_| "CUSTODY_KEY_INVALID")?;
    let signer = CheckedP256Signer::new(backend, trusted, profile.p256_enabled)
        .map_err(|_| "CUSTODY_KEY_INVALID")?;
    let envelope = tokio::task::spawn_blocking(move || signer.sign(&raw, issued))
        .await
        .map_err(|_| "KMS_SIGN_UNAVAILABLE")?
        .map_err(|_| "KMS_SIGN_INVALID")?;
    profile.select(field("kind")?, field("key_id")?, Utc::now())?;
    Ok(envelope)
}
fn main() {
    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| "SIGN_RUNTIME")
        .and_then(|runtime| runtime.block_on(run()));
    match result {
        Ok(bytes) => {
            if std::io::stdout().write_all(&bytes).is_err() {
                std::process::exit(1)
            }
        }
        Err(code) => {
            eprintln!("custody.sign: {code}");
            std::process::exit(1)
        }
    }
}
