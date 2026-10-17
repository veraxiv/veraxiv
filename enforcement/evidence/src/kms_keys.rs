//! AWS KMS-backed envelope data-key lookup for private/hosted profiles.
//!
//! The configuration contains only KMS ciphertext blobs. KMS wrapping keys and
//! plaintext data keys are never written by this provider. Each unwrap carries
//! an exact tenant/version/purpose encryption context and fails closed.
use crate::{Error, Result};
use aws_sdk_kms::{
    Client,
    primitives::Blob,
    types::{DataKeySpec, EncryptionAlgorithmSpec},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::Duration,
};
use zeroize::Zeroize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderConfiguration {
    schema_version: String,
    region: String,
    entries: Vec<KeyEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyEntry {
    tenant_id: String,
    key_id: String,
    wrapping_key_arn: String,
    ciphertext_blob: String,
    active: bool,
}

#[derive(Clone)]
struct ResolvedEntry {
    wrapping_key_arn: String,
    ciphertext: Vec<u8>,
}

/// Synchronous adapter for `TenantKeyProvider`; callers should invoke it from
/// the enforcement worker's blocking thread, never an async executor thread.
/// Hosted mode uses only the explicitly projected web identity; the developer
/// credential chain remains available solely outside that mode.
pub struct AwsKmsTenantKeyProvider {
    client: Client,
    runtime: tokio::runtime::Runtime,
    entries: HashMap<(String, String), ResolvedEntry>,
    active: HashMap<String, String>,
}

impl AwsKmsTenantKeyProvider {
    pub fn open(config_path: impl AsRef<Path>) -> Result<Self> {
        let config = read_configuration(config_path.as_ref())?;
        let region = config.region.clone();
        let (entries, active) = validate_configuration(config)?;
        let hosted = std::env::var("VERAXIV_RUNTIME_MODE").as_deref() == Ok("HOSTED_MANAGED");
        let environment = veraxiv_crypto::custody::custody_environment();
        let profile = veraxiv_crypto::custody::hosted_federation(hosted, &environment)
            .map_err(|_| Error::Configuration)?;
        let federation = if let Some(profile) = profile {
            let mut bytes =
                crate::worker_config::read_private_file(Path::new(&profile.token_file), 16_384)
                    .map_err(|_| Error::Configuration)?;
            let invalid = bytes.is_empty() || bytes.iter().any(|byte| byte.is_ascii_whitespace());
            bytes.zeroize();
            if invalid {
                return Err(Error::Configuration);
            }
            Some(
                aws_config::web_identity_token::WebIdentityTokenCredentialsProvider::builder()
                    .configure(
                        &aws_config::provider_config::ProviderConfig::without_region()
                            .with_region(Some(aws_config::Region::new(region.clone()))),
                    )
                    .static_configuration(aws_config::web_identity_token::StaticConfiguration {
                        web_identity_token_file: profile.token_file.into(),
                        role_arn: profile.role_arn,
                        session_name: "veraxiv-evidence-custodian".into(),
                    })
                    .build(),
            )
        } else {
            None
        };
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| Error::Configuration)?;
        let client = runtime.block_on(async {
            if let Some(provider) = federation {
                Client::from_conf(
                    aws_sdk_kms::config::Builder::new()
                        .behavior_version(aws_config::BehaviorVersion::latest())
                        .region(aws_config::Region::new(region))
                        .credentials_provider(provider)
                        .retry_config(
                            aws_config::retry::RetryConfig::standard().with_max_attempts(2),
                        )
                        .timeout_config(
                            aws_config::timeout::TimeoutConfig::builder()
                                .operation_timeout(Duration::from_secs(8))
                                .build(),
                        )
                        .build(),
                )
            } else {
                let sdk = aws_config::defaults(aws_config::BehaviorVersion::latest())
                    .region(aws_config::Region::new(region))
                    .retry_config(aws_config::retry::RetryConfig::standard().with_max_attempts(2))
                    .timeout_config(
                        aws_config::timeout::TimeoutConfig::builder()
                            .operation_timeout(Duration::from_secs(8))
                            .build(),
                    )
                    .load()
                    .await;
                Client::new(&sdk)
            }
        });
        Ok(Self {
            client,
            runtime,
            entries,
            active,
        })
    }

    fn unwrap(&self, tenant_id: &str, key_id: &str) -> Result<[u8; 32]> {
        // Nested blocking inside an async runtime is a programming error; turn
        // it into an explicit closed failure instead of panicking.
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(Error::Storage);
        }
        let entry = self
            .entries
            .get(&(tenant_id.to_owned(), key_id.to_owned()))
            .ok_or(Error::Configuration)?;
        let context = encryption_context(tenant_id, key_id);
        let reply = self
            .runtime
            .block_on(async {
                self.client
                    .decrypt()
                    .key_id(&entry.wrapping_key_arn)
                    .encryption_algorithm(EncryptionAlgorithmSpec::SymmetricDefault)
                    .ciphertext_blob(Blob::new(entry.ciphertext.clone()))
                    .set_encryption_context(Some(context))
                    .send()
                    .await
            })
            .map_err(|_| Error::Storage)?;
        validate_unwrap_reply(reply, &entry.wrapping_key_arn)
    }
}

fn validate_unwrap_reply(
    reply: aws_sdk_kms::operation::decrypt::DecryptOutput,
    expected: &str,
) -> Result<[u8; 32]> {
    let matching = reply.key_id() == Some(expected)
        && reply.encryption_algorithm() == Some(&EncryptionAlgorithmSpec::SymmetricDefault)
        && reply.ciphertext_for_recipient().is_none();
    let mut plaintext = reply.plaintext.ok_or(Error::Storage)?.into_inner();
    if !matching || plaintext.len() != 32 {
        plaintext.zeroize();
        return Err(if matching {
            Error::Storage
        } else {
            Error::Trust
        });
    }
    let mut key = [0_u8; 32];
    key.copy_from_slice(&plaintext);
    plaintext.zeroize();
    Ok(key)
}
fn validate_generated_reply(
    reply:aws_sdk_kms::operation::generate_data_key_without_plaintext::GenerateDataKeyWithoutPlaintextOutput,
    expected: &str,
) -> Result<String> {
    if reply.key_id() != Some(expected) {
        return Err(Error::Trust);
    }
    let blob = reply.ciphertext_blob().ok_or(Error::Storage)?;
    if blob.as_ref().is_empty() || blob.as_ref().len() > 6144 {
        return Err(Error::Storage);
    }
    Ok(URL_SAFE_NO_PAD.encode(blob.as_ref()))
}
fn validate_configuration(
    config: ProviderConfiguration,
) -> Result<(
    HashMap<(String, String), ResolvedEntry>,
    HashMap<String, String>,
)> {
    if config.schema_version != "1.0"
        || !valid_region(&config.region)
        || config.entries.is_empty()
        || config.entries.len() > 10_000
    {
        return Err(Error::Configuration);
    }
    let mut entries = HashMap::new();
    let mut active = HashMap::new();
    for entry in config.entries {
        if !valid_identifier(&entry.tenant_id, 128)
            || !valid_identifier(&entry.key_id, 64)
            || !valid_wrapping_key_arn(&entry.wrapping_key_arn, &config.region)
        {
            return Err(Error::Configuration);
        }
        let ciphertext = URL_SAFE_NO_PAD
            .decode(&entry.ciphertext_blob)
            .map_err(|_| Error::Configuration)?;
        if ciphertext.is_empty()
            || ciphertext.len() > 6_144
            || URL_SAFE_NO_PAD.encode(&ciphertext) != entry.ciphertext_blob
        {
            return Err(Error::Configuration);
        }
        let pair = (entry.tenant_id.clone(), entry.key_id.clone());
        if entries
            .insert(
                pair,
                ResolvedEntry {
                    wrapping_key_arn: entry.wrapping_key_arn,
                    ciphertext,
                },
            )
            .is_some()
        {
            return Err(Error::Configuration);
        }
        if entry.active && active.insert(entry.tenant_id, entry.key_id).is_some() {
            return Err(Error::Configuration);
        }
    }
    let tenants: HashSet<_> = entries.keys().map(|(tenant, _)| tenant).collect();
    if tenants.iter().any(|tenant| !active.contains_key(*tenant)) {
        return Err(Error::Configuration);
    }
    Ok((entries, active))
}

impl super::TenantKeyProvider for AwsKmsTenantKeyProvider {
    fn key_for_tenant(&self, tenant_id: &str) -> Result<[u8; 32]> {
        let key_id = self.active_key_id(tenant_id)?;
        self.unwrap(tenant_id, &key_id)
    }

    fn active_key_id(&self, tenant_id: &str) -> Result<String> {
        let key_id = self.active.get(tenant_id).ok_or(Error::Configuration)?;
        if !self
            .entries
            .contains_key(&(tenant_id.to_owned(), key_id.clone()))
        {
            return Err(Error::Configuration);
        }
        Ok(key_id.clone())
    }

    fn key_for_tenant_key_id(&self, tenant_id: &str, key_id: &str) -> Result<[u8; 32]> {
        self.unwrap(tenant_id, key_id)
    }
}

/// Operator-side provisioning API; it returns only the KMS ciphertext blob.
pub async fn generate_wrapped_data_key(
    client: &Client,
    region: &str,
    wrapping_key_arn: &str,
    tenant_id: &str,
    key_id: &str,
) -> Result<String> {
    if !valid_region(region)
        || !valid_wrapping_key_arn(wrapping_key_arn, region)
        || !valid_identifier(tenant_id, 128)
        || !valid_identifier(key_id, 64)
    {
        return Err(Error::Configuration);
    }
    let context = encryption_context(tenant_id, key_id);
    let response = client
        .generate_data_key_without_plaintext()
        .key_id(wrapping_key_arn)
        .key_spec(DataKeySpec::Aes256)
        .set_encryption_context(Some(context))
        .send()
        .await
        .map_err(|_| Error::Storage)?;
    validate_generated_reply(response, wrapping_key_arn)
}

fn encryption_context(tenant_id: &str, key_id: &str) -> HashMap<String, String> {
    let tenant_binding = Sha256::digest(tenant_id.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    HashMap::from([
        ("veraxiv:tenant_binding_sha256".to_owned(), tenant_binding),
        ("veraxiv:data_key_id".to_owned(), key_id.to_owned()),
        ("veraxiv:purpose".to_owned(), "evidence-blob-v1".to_owned()),
    ])
}

fn read_configuration(path: &Path) -> Result<ProviderConfiguration> {
    if !path.is_absolute() || std::fs::canonicalize(path).map_err(|_| Error::Configuration)? != path
    {
        return Err(Error::Configuration);
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    let file = options.open(path).map_err(|_| Error::Configuration)?;
    let metadata = file.metadata().map_err(|_| Error::Configuration)?;
    // SAFETY: geteuid has no pointer arguments or memory requirements.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.len() < 2
        || metadata.len() > 1_048_576
    {
        return Err(Error::Configuration);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(1_048_577)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Configuration)?;
    if bytes.len() > 1_048_576 {
        return Err(Error::Configuration);
    }
    serde_json::from_value(veraxiv_crypto::parse(&bytes).map_err(|_| Error::Configuration)?)
        .map_err(|_| Error::Configuration)
}

fn valid_region(value: &str) -> bool {
    (3..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && value.as_bytes()[0].is_ascii_lowercase()
}

fn valid_wrapping_key_arn(arn: &str, region: &str) -> bool {
    if arn.len() > 2_048 {
        return false;
    }
    let parts: Vec<_> = arn.split(':').collect();
    parts.len() == 6
        && parts[0] == "arn"
        && ["aws", "aws-us-gov", "aws-cn"].contains(&parts[1])
        && parts[2] == "kms"
        && parts[3] == region
        && parts[4].len() == 12
        && parts[4].bytes().all(|byte| byte.is_ascii_digit())
        && parts[5].strip_prefix("key/").is_some_and(|id| {
            id.len() == 36
                && id.bytes().enumerate().all(|(index, byte)| {
                    if [8, 13, 18, 23].contains(&index) {
                        byte == b'-'
                    } else {
                        byte.is_ascii_hexdigit()
                    }
                })
        })
}

fn valid_identifier(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    fn entry(tenant_id: &str, key_id: &str, active: bool) -> KeyEntry {
        KeyEntry {
            tenant_id: tenant_id.into(),
            key_id: key_id.into(),
            wrapping_key_arn:
                "arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000001".into(),
            ciphertext_blob: URL_SAFE_NO_PAD.encode([1_u8; 48]),
            active,
        }
    }

    fn config(entries: Vec<KeyEntry>) -> ProviderConfiguration {
        ProviderConfiguration {
            schema_version: "1.0".into(),
            region: "us-east-1".into(),
            entries,
        }
    }

    #[test]
    fn accepts_versioned_per_tenant_wrapped_key_configuration() {
        let (entries, active) = validate_configuration(config(vec![
            entry("tenant-a", "key-1", true),
            entry("tenant-a", "key-0", false),
        ]))
        .unwrap();
        assert_eq!(active.get("tenant-a").map(String::as_str), Some("key-1"));
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn rejects_missing_active_duplicate_and_cross_tenant_key_configuration() {
        assert!(validate_configuration(config(vec![entry("tenant-a", "key-1", false)])).is_err());
        assert!(
            validate_configuration(config(vec![
                entry("tenant-a", "key-1", true),
                entry("tenant-a", "key-2", true)
            ]))
            .is_err()
        );
        assert!(
            validate_configuration(config(vec![
                entry("tenant-a", "key-1", true),
                entry("tenant-b", "key-1", false)
            ]))
            .is_err()
        );
    }

    #[test]
    fn rejects_invalid_region_tenant_version_and_ciphertext() {
        let mut invalid_region = config(vec![entry("tenant-a", "key-1", true)]);
        invalid_region.region = "https://attacker.test".into();
        assert!(validate_configuration(invalid_region).is_err());
        assert!(validate_configuration(config(vec![entry("tenant/a", "key-1", true)])).is_err());
        assert!(
            validate_configuration(ProviderConfiguration {
                schema_version: "2.0".into(),
                region: "us-east-1".into(),
                entries: vec![entry("tenant-a", "key-1", true)]
            })
            .is_err()
        );
        let mut invalid_blob = entry("tenant-a", "key-1", true);
        invalid_blob.ciphertext_blob = "not-base64".into();
        assert!(validate_configuration(config(vec![invalid_blob])).is_err());
        let mut wrong_region = entry("tenant-a", "key-1", true);
        wrong_region.wrapping_key_arn = wrong_region
            .wrapping_key_arn
            .replace("us-east-1", "us-west-2");
        assert!(validate_configuration(config(vec![wrong_region])).is_err());
    }

    #[test]
    fn kms_encryption_context_is_bound_to_tenant_key_version_and_purpose() {
        let context = encryption_context("tenant-a", "dek-2");
        let expected_binding = Sha256::digest(b"tenant-a")
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(
            context
                .get("veraxiv:tenant_binding_sha256")
                .map(String::as_str),
            Some(expected_binding.as_str())
        );
        assert_eq!(
            context.get("veraxiv:data_key_id").map(String::as_str),
            Some("dek-2")
        );
        assert_eq!(
            context.get("veraxiv:purpose").map(String::as_str),
            Some("evidence-blob-v1")
        );
    }

    #[test]
    fn kms_provider_config_requires_private_non_symlinked_operator_file() {
        let root = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "veraxiv-kms-config-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("provider.json");
        let bytes = serde_json::json!({
            "schema_version": "1.0",
            "region": "us-east-1",
            "entries": [{
                "tenant_id": "tenant-a", "key_id": "dek-1",
                "wrapping_key_arn": "arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000001",
                "ciphertext_blob": URL_SAFE_NO_PAD.encode([1_u8; 48]), "active": true
            }]
        });
        fs::write(&path, serde_json::to_vec(&bytes).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_configuration(&path).is_ok());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_configuration(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let link = root.join("provider-link.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read_configuration(&link).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    fn decrypt_reply(
        key: &str,
        algorithm: EncryptionAlgorithmSpec,
        bytes: Vec<u8>,
    ) -> aws_sdk_kms::operation::decrypt::DecryptOutput {
        aws_sdk_kms::operation::decrypt::DecryptOutput::builder()
            .key_id(key)
            .encryption_algorithm(algorithm)
            .plaintext(Blob::new(bytes))
            .build()
    }
    #[test]
    fn kms_unwrap_actual_sdk_reply_requires_exact_arn_symmetric_algorithm_and_key_length() {
        let expected =
            "arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000001";
        assert_eq!(
            validate_unwrap_reply(
                decrypt_reply(
                    expected,
                    EncryptionAlgorithmSpec::SymmetricDefault,
                    vec![47; 32]
                ),
                expected
            )
            .unwrap(),
            [47; 32]
        );
        assert!(
            validate_unwrap_reply(
                decrypt_reply(
                    "other-key",
                    EncryptionAlgorithmSpec::SymmetricDefault,
                    vec![47; 32]
                ),
                expected
            )
            .is_err()
        );
        assert!(
            validate_unwrap_reply(
                decrypt_reply(
                    expected,
                    EncryptionAlgorithmSpec::RsaesOaepSha256,
                    vec![47; 32]
                ),
                expected
            )
            .is_err()
        );
        for length in [0, 31, 33] {
            assert!(
                validate_unwrap_reply(
                    decrypt_reply(
                        expected,
                        EncryptionAlgorithmSpec::SymmetricDefault,
                        vec![47; length]
                    ),
                    expected
                )
                .is_err()
            );
        }
    }
    #[test]
    fn kms_unwrap_missing_or_recipient_only_reply_never_becomes_a_plaintext_key() {
        let missing = aws_sdk_kms::operation::decrypt::DecryptOutput::builder()
            .key_id("expected")
            .encryption_algorithm(EncryptionAlgorithmSpec::SymmetricDefault)
            .build();
        assert!(validate_unwrap_reply(missing, "expected").is_err());
        let unexpected = aws_sdk_kms::operation::decrypt::DecryptOutput::builder()
            .key_id("expected")
            .encryption_algorithm(EncryptionAlgorithmSpec::SymmetricDefault)
            .plaintext(Blob::new(vec![1; 32]))
            .ciphertext_for_recipient(Blob::new(vec![2; 48]))
            .build();
        assert!(validate_unwrap_reply(unexpected, "expected").is_err());
    }
    #[test]
    fn kms_generated_actual_sdk_reply_requires_exact_configured_wrapping_key() {
        let reply=aws_sdk_kms::operation::generate_data_key_without_plaintext::GenerateDataKeyWithoutPlaintextOutput::builder().key_id("expected").ciphertext_blob(Blob::new(vec![53;48])).build();
        assert_eq!(
            validate_generated_reply(reply, "expected").unwrap(),
            URL_SAFE_NO_PAD.encode([53; 48])
        );
        let wrong=aws_sdk_kms::operation::generate_data_key_without_plaintext::GenerateDataKeyWithoutPlaintextOutput::builder().key_id("other").ciphertext_blob(Blob::new(vec![53;48])).build();
        assert!(validate_generated_reply(wrong, "expected").is_err());
    }
    #[test]
    fn kms_generated_missing_empty_or_oversized_ciphertext_cannot_publish_a_key_entry() {
        let missing=aws_sdk_kms::operation::generate_data_key_without_plaintext::GenerateDataKeyWithoutPlaintextOutput::builder().key_id("expected").build();
        assert!(validate_generated_reply(missing, "expected").is_err());
        for length in [0, 6145] {
            let reply=aws_sdk_kms::operation::generate_data_key_without_plaintext::GenerateDataKeyWithoutPlaintextOutput::builder().key_id("expected").ciphertext_blob(Blob::new(vec![1;length])).build();
            assert!(validate_generated_reply(reply, "expected").is_err());
        }
    }
    #[test]
    fn kms_wrapped_configuration_oversized_blob_and_duplicate_json_refuse() {
        let mut oversized = entry("tenant-a", "key-1", true);
        oversized.ciphertext_blob = URL_SAFE_NO_PAD.encode(vec![1; 6145]);
        assert!(validate_configuration(config(vec![oversized])).is_err());
        let root = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "veraxiv-kms-closed-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("keys.json");
        fs::write(&path,b"{\"schema_version\":\"1.0\",\"schema_version\":\"2.0\",\"region\":\"us-east-1\",\"entries\":[]}").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_configuration(&path).is_err());
        let linked = root.join("linked.json");
        fs::hard_link(&path, &linked).unwrap();
        assert!(read_configuration(&path).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
