//! Managed policy signing. No private key material or local fallback exists here.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use p256::ecdsa::VerifyingKey;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::Duration,
};
use veraxiv_crypto::signing::{CheckedP256Signer, ScopedSigner};
use veraxiv_crypto::{Algorithm, TrustedKey};
use veraxiv_local_policy_signer::aws_kms::AwsKmsP256Backend;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    key_id: String,
    key_arn: String,
    /// Independently provisioned SEC1 public key, not trust obtained from a signature.
    public_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    schema_version: String,
    tenant_id: String,
    issuer: String,
    region: String,
    p256_enabled: bool,
    bundle: Key,
    activation: Key,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

fn public_key(key: &Key) -> Result<Vec<u8>, &'static str> {
    let bytes = URL_SAFE_NO_PAD
        .decode(&key.public_key)
        .map_err(|_| "CONFIG_KEY")?;
    if ![33, 65].contains(&bytes.len()) || URL_SAFE_NO_PAD.encode(&bytes) != key.public_key {
        return Err("CONFIG_KEY");
    }
    VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| "CONFIG_KEY")?;
    Ok(bytes)
}

fn key_arn(arn: &str, region: &str) -> bool {
    let parts: Vec<_> = arn.split(':').collect();
    if parts.len() != 6
        || parts[0] != "arn"
        || !["aws", "aws-us-gov", "aws-cn"].contains(&parts[1])
        || parts[2] != "kms"
        || parts[3] != region
        || parts[4].len() != 12
        || !parts[4].bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    let Some(id) = parts[5].strip_prefix("key/") else {
        return false;
    };
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn configuration(path: &Path) -> Result<Configuration, &'static str> {
    if !path.is_absolute() || std::fs::canonicalize(path).map_err(|_| "CONFIG_UNAVAILABLE")? != path
    {
        return Err("CONFIG_UNAVAILABLE");
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| "CONFIG_UNAVAILABLE")?;
    let meta = file.metadata().map_err(|_| "CONFIG_UNAVAILABLE")?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o777 != 0o600
        || meta.nlink() != 1
        || meta.len() < 2
        || meta.len() > 16384
    {
        return Err("CONFIG_PERMISSIONS");
    }
    let mut bytes = Vec::new();
    file.take(16385)
        .read_to_end(&mut bytes)
        .map_err(|_| "CONFIG_UNAVAILABLE")?;
    if bytes.len() > 16384 {
        return Err("CONFIG_LIMIT");
    }
    let config: Configuration =
        serde_json::from_value(veraxiv_crypto::parse(&bytes).map_err(|_| "CONFIG_INVALID")?)
            .map_err(|_| "CONFIG_INVALID")?;
    if config.schema_version != "1.0"
        || !config.p256_enabled
        || !identifier(&config.tenant_id)
        || !identifier(&config.issuer)
        || config.region.is_empty()
        || config.region.len() > 32
        || !config
            .region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || !identifier(&config.bundle.key_id)
        || !identifier(&config.activation.key_id)
        || config.bundle.key_id == config.activation.key_id
        || config.bundle.key_arn == config.activation.key_arn
        || !key_arn(&config.bundle.key_arn, &config.region)
        || !key_arn(&config.activation.key_arn, &config.region)
        || config.not_before >= config.not_after
    {
        return Err("CONFIG_INVALID");
    }
    let bundle =
        VerifyingKey::from_sec1_bytes(&public_key(&config.bundle)?).map_err(|_| "CONFIG_KEY")?;
    let activation = VerifyingKey::from_sec1_bytes(&public_key(&config.activation)?)
        .map_err(|_| "CONFIG_KEY")?;
    if bundle.to_encoded_point(false) == activation.to_encoded_point(false) {
        return Err("SIGNING_KEY_REUSE");
    }
    let now = Utc::now();
    if now < config.not_before || now >= config.not_after {
        return Err("CONFIG_KEY_EXPIRED");
    }
    Ok(config)
}

async fn run() -> Result<Vec<u8>, &'static str> {
    let mut args = std::env::args_os().skip(1);
    let path = args.next().ok_or("CONFIG_REQUIRED")?;
    let operation = args.next();
    if args.next().is_some() {
        return Err("INVALID_ARGUMENTS");
    }
    let config = configuration(Path::new(&path))?;
    if let Some(operation) = operation {
        if operation != "--public-metadata" {
            return Err("INVALID_ARGUMENTS");
        }
        return serde_json::to_vec(&json!({"tenant_id":config.tenant_id,"issuer":config.issuer,"algorithm":"P256",
            "bundle_key_id":config.bundle.key_id,"activation_key_id":config.activation.key_id,
            "bundle_public_key":config.bundle.public_key,"activation_public_key":config.activation.public_key,
            "not_before":config.not_before,"not_after":config.not_after})).map_err(|_| "CONFIG_INVALID");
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
    let kind = payload
        .get("kind")
        .and_then(Value::as_str)
        .ok_or("PAYLOAD_INVALID")?;
    let key = match kind {
        "policy-bundle" => &config.bundle,
        "policy-activation" => &config.activation,
        _ => return Err("UNSUPPORTED_KIND"),
    };
    veraxiv_contracts::validate(kind, &payload).map_err(|_| "PAYLOAD_SCHEMA")?;
    for (name, expected) in [
        ("tenant_id", config.tenant_id.as_str()),
        ("issuer", config.issuer.as_str()),
        ("key_id", key.key_id.as_str()),
        ("algorithm", "P256"),
        ("schema_version", "1.0"),
    ] {
        if payload.get(name).and_then(Value::as_str) != Some(expected) {
            return Err("PAYLOAD_TRUST_MISMATCH");
        }
    }
    let issued_text = payload
        .get("issued_at")
        .and_then(Value::as_str)
        .ok_or("PAYLOAD_INVALID")?;
    let issued = DateTime::parse_from_rfc3339(issued_text)
        .map_err(|_| "PAYLOAD_INVALID")?
        .with_timezone(&Utc);
    let now = Utc::now();
    if issued_text.len() != 24
        || !issued_text.ends_with('Z')
        || issued_text.as_bytes()[19] != b'.'
        || issued > now + chrono::Duration::seconds(30)
        || issued < now - chrono::Duration::seconds(300)
        || issued < config.not_before
        || issued >= config.not_after
    {
        return Err("SIGN_ISSUANCE");
    }
    let client = veraxiv_local_policy_signer::aws_kms::configured_client(&config.region).await?;
    let trusted = TrustedKey {
        tenant_id: config.tenant_id.clone(),
        issuer: config.issuer.clone(),
        kind: kind.to_owned(),
        key_id: key.key_id.clone(),
        algorithm: Algorithm::P256,
        public_key: VerifyingKey::from_sec1_bytes(&public_key(key)?)
            .map_err(|_| "CONFIG_KEY")?
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
        not_before: config.not_before,
        not_after: config.not_after,
        retired_at: None,
        invalid_from: None,
        entire_history_invalid: false,
    };
    let backend = AwsKmsP256Backend::new(client, key.key_arn.clone()).map_err(|_| "CONFIG_KEY")?;
    let signer =
        CheckedP256Signer::new(backend, trusted, config.p256_enabled).map_err(|_| "CONFIG_KEY")?;
    // Existing producer freshness checks above constrain issued independently of the payload.
    let envelope = tokio::task::spawn_blocking(move || signer.sign(&raw, issued))
        .await
        .map_err(|_| "KMS_SIGN_UNAVAILABLE")?
        .map_err(|_| "KMS_SIGNATURE_INVALID")?;
    if Utc::now() >= config.not_after {
        return Err("CONFIG_KEY_EXPIRED");
    }
    Ok(envelope)
}

fn main() {
    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| "SIGN_RUNTIME")
        .and_then(|runtime| {
            runtime.block_on(async {
                tokio::time::timeout(Duration::from_secs(12), run())
                    .await
                    .map_err(|_| "KMS_SIGN_TIMEOUT")?
            })
        });
    match result {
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

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use std::os::unix::fs::PermissionsExt;
    fn config_value() -> Value {
        let public = |seed: u8| {
            let key = SigningKey::from_bytes((&[seed; 32]).into()).unwrap();
            URL_SAFE_NO_PAD.encode(key.verifying_key().to_encoded_point(false).as_bytes())
        };
        json!({"schema_version":"1.0","tenant_id":"tenant-custody","issuer":"policy-custodian","region":"us-east-1","p256_enabled":true,
            "bundle":{"key_id":"bundle-key","key_arn":"arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000001","public_key":public(1)},
            "activation":{"key_id":"activation-key","key_arn":"arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000002","public_key":public(2)},
            "not_before":(Utc::now()-chrono::Duration::seconds(60)).to_rfc3339_opts(chrono::SecondsFormat::Millis,true),
            "not_after":(Utc::now()+chrono::Duration::seconds(600)).to_rfc3339_opts(chrono::SecondsFormat::Millis,true)})
    }
    static TEMP_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    struct OwnedDirectory(std::path::PathBuf);
    impl Drop for OwnedDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn with_file(run: impl FnOnce(&Path, &Path, Value)) {
        let root = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "veraxiv-policy-custody-{}-{}-{}",
                std::process::id(),
                TEMP_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        std::fs::create_dir(&root).unwrap();
        let _cleanup = OwnedDirectory(root.clone());
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("policy.json");
        let value = config_value();
        std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        run(&root, &path, value);
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn kms_policy_actual_independent_p256_public_roots_are_admitted_without_a_private_seed() {
        with_file(|_, path, _| {
            let config = configuration(path).unwrap();
            assert_eq!(config.tenant_id, "tenant-custody");
            assert_ne!(
                public_key(&config.bundle).unwrap(),
                public_key(&config.activation).unwrap()
            );
        });
    }
    #[test]
    fn kms_policy_shared_linked_or_aliased_configuration_files_refuse() {
        with_file(|root, path, _| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(configuration(path).is_err());
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let link = root.join("alias.json");
            std::os::unix::fs::symlink(path, &link).unwrap();
            assert!(configuration(&link).is_err());
            let hard = root.join("hard.json");
            std::fs::hard_link(path, &hard).unwrap();
            assert!(configuration(path).is_err());
        });
    }
    #[test]
    fn kms_policy_same_key_id_arn_or_public_material_cannot_cross_signing_purposes() {
        with_file(|_, path, value| {
            for field in ["key_id", "key_arn", "public_key"] {
                let mut bad = value.clone();
                bad["activation"][field] = bad["bundle"][field].clone();
                std::fs::write(path, serde_json::to_vec(&bad).unwrap()).unwrap();
                assert!(configuration(path).is_err());
            }
        });
    }
    #[test]
    fn kms_policy_wrong_region_alias_or_expired_profile_cannot_be_selected() {
        with_file(|_, path, value| {
            for field in ["wrong-region", "alias", "expired"] {
                let mut bad = value.clone();
                match field {
                    "wrong-region" => bad["region"] = json!("us-west-2"),
                    "alias" => {
                        bad["bundle"]["key_arn"] =
                            json!("arn:aws:kms:us-east-1:123456789012:alias/customer")
                    }
                    _ => {
                        bad["not_after"] = json!(
                            (Utc::now() - chrono::Duration::seconds(1))
                                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                        )
                    }
                };
                std::fs::write(path, serde_json::to_vec(&bad).unwrap()).unwrap();
                assert!(configuration(path).is_err());
            }
        });
    }
    #[test]
    fn kms_policy_duplicate_json_unknown_fields_or_disabled_algorithm_cannot_weaken_trust() {
        with_file(|_, path, value| {
            let mut extra = value.clone();
            extra["private_seed"] = json!("forbidden");
            std::fs::write(path, serde_json::to_vec(&extra).unwrap()).unwrap();
            assert!(configuration(path).is_err());
            let mut disabled = value.clone();
            disabled["p256_enabled"] = json!(false);
            std::fs::write(path, serde_json::to_vec(&disabled).unwrap()).unwrap();
            assert!(configuration(path).is_err());
            let raw = serde_json::to_string(&value).unwrap().replacen(
                "\"tenant_id\":\"tenant-custody\"",
                "\"tenant_id\":\"tenant-custody\",\"tenant_id\":\"other\"",
                1,
            );
            std::fs::write(path, raw).unwrap();
            assert!(configuration(path).is_err());
        });
    }
}
