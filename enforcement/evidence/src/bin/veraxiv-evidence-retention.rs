//! One-shot tenant evidence retention worker, intended for an external
//! scheduler. Tenant authority comes from a fresh Rust-verified workload
//! assertion from an explicitly configured peer-verified original proof source
//! or the legacy stdin path; config tenant is only a consistency check.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::{
    env,
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};
use veraxiv_crypto::{Algorithm, TrustedKey, validate_history};
use veraxiv_evidence::{BlobStore, EvidenceStore, open_tenant_key_provider};
use veraxiv_identity::store::{IdentityStore, fresh_id};
use zeroize::Zeroizing;

const MAX_CONFIG_BYTES: u64 = 65_536;
const MAX_TOKEN_BYTES: usize = 16_384;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    runtime_dsn: String,
    profile_id: String,
    expected_tenant_id: String,
    replay_key_path: PathBuf,
    tenant_key_provider_path: PathBuf,
    object_root: PathBuf,
    maximum_batch_size: usize,
    trusted_keys: Vec<TrustedKeyInput>,
    #[serde(default)]
    assertion_source: Option<veraxiv_crypto::original_assertion::Source>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustedKeyInput {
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

fn main() -> ExitCode {
    match run(env::args_os().skip(1).collect(), std::io::stdin().lock()) {
        Ok(summary) => {
            println!("{summary}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("evidence retention worker failed: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<std::ffi::OsString>, mut token_input: impl Read) -> Result<String, String> {
    let [config_arg] = args.as_slice() else {
        return Err("usage: veraxiv-evidence-retention <private-config.json>; configure original assertion_source or send one fresh assertion on stdin".into());
    };
    let config_path = PathBuf::from(config_arg);
    let raw_config = read_private_file(&config_path, MAX_CONFIG_BYTES)?;
    veraxiv_crypto::parse(&raw_config).map_err(|_| "invalid worker configuration")?;
    let config: Config =
        serde_json::from_slice(&raw_config).map_err(|_| "invalid worker configuration")?;
    if !identifier(&config.profile_id)
        || !identifier(&config.expected_tenant_id)
        || config.runtime_dsn.is_empty()
        || config.runtime_dsn.len() > 4096
        || config.maximum_batch_size == 0
        || config.maximum_batch_size > 100
    {
        return Err("worker configuration rejected".into());
    }

    // A configured source is exclusive: transport failure never falls back to
    // stdin, an environment assertion, cached claims or a local signer.
    let token_bytes = match &config.assertion_source {
        Some(source) => {
            let original = source
                .fetch()
                .map_err(|_| "original workload assertion unavailable")?;
            Zeroizing::new(original.0.clone())
        }
        None => Zeroizing::new(read_bounded_token(&mut token_input)?),
    };
    let token = std::str::from_utf8(&token_bytes).map_err(|_| "workload assertion is not UTF-8")?;
    let replay_bytes = Zeroizing::new(read_private_file(&config.replay_key_path, 32)?);
    let replay_key: [u8; 32] = replay_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "replay key must contain exactly 32 bytes")?;

    let mut trusted_keys = Vec::with_capacity(config.trusted_keys.len());
    for input in config.trusted_keys {
        if input.tenant_id != config.expected_tenant_id || input.kind != "evidence-record" {
            return Err(
                "evidence trust roots must match the configured tenant and evidence-record kind"
                    .into(),
            );
        }
        let public_key = URL_SAFE_NO_PAD
            .decode(&input.public_key)
            .map_err(|_| "invalid evidence public key encoding")?;
        if URL_SAFE_NO_PAD.encode(&public_key) != input.public_key {
            return Err("non-canonical evidence public key encoding".into());
        }
        trusted_keys.push(TrustedKey {
            tenant_id: input.tenant_id,
            issuer: input.issuer,
            kind: input.kind,
            key_id: input.key_id,
            algorithm: input.algorithm,
            public_key,
            not_before: input.not_before,
            not_after: input.not_after,
            retired_at: input.retired_at,
            invalid_from: input.invalid_from,
            entire_history_invalid: input.entire_history_invalid,
        });
    }
    if trusted_keys.is_empty() {
        return Err("at least one evidence trust root is required".into());
    }
    validate_history(&trusted_keys).map_err(|_| "evidence trust history is invalid")?;

    let mut identity = IdentityStore::connect(&config.runtime_dsn, replay_key, false)
        .map_err(|_| "identity database connection rejected")?;
    let request_id = fresh_id().map_err(|_| "request ID generation failed")?;
    let context = identity
        .authenticate(&config.profile_id, token, &request_id, 0)
        .map_err(|_| "workload identity rejected")?;
    if context.tenant_hint() != config.expected_tenant_id {
        return Err("authenticated tenant does not match this worker configuration".into());
    }

    let key_provider = open_tenant_key_provider(&config.tenant_key_provider_path)
        .map_err(|_| "tenant key provider configuration rejected")?;
    let blobs = BlobStore::open(&config.object_root, key_provider)
        .map_err(|_| "evidence object store configuration rejected")?;
    let store = EvidenceStore::new(Arc::new(blobs));
    let outcomes = store
        .expire_due_batch(
            &mut identity,
            &context,
            &trusted_keys,
            config.maximum_batch_size,
        )
        .map_err(|_| "bounded evidence retention sweep failed closed")?;

    let mut deleted = 0usize;
    let mut shared = 0usize;
    let mut unavailable = 0usize;
    for (_, result) in outcomes.iter() {
        match result {
            veraxiv_evidence::RetentionResult::Deleted => deleted += 1,
            veraxiv_evidence::RetentionResult::SharedContentRetained => shared += 1,
            veraxiv_evidence::RetentionResult::AlreadyUnavailable => unavailable += 1,
        }
    }
    Ok(serde_json::json!({
        "selected": outcomes.len(),
        "deleted": deleted,
        "shared_content_retained": shared,
        "already_unavailable": unavailable,
    })
    .to_string())
}

fn read_bounded_token(input: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    input
        .take((MAX_TOKEN_BYTES + 2) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "workload assertion input unavailable")?;
    if bytes.len() > MAX_TOKEN_BYTES + 1 {
        return Err("workload assertion exceeds the size limit".into());
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    if bytes.is_empty()
        || bytes.len() > MAX_TOKEN_BYTES
        || bytes.iter().any(|byte| byte.is_ascii_whitespace())
    {
        return Err("workload assertion framing is invalid".into());
    }
    Ok(bytes)
}

fn read_private_file(path: &Path, maximum: u64) -> Result<Vec<u8>, String> {
    // Open once without following the final symlink, then check this descriptor.
    // Do not validate one pathname inode and read a replacement inode later.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| "private input unavailable")?;
    let metadata = file.metadata().map_err(|_| "private input unavailable")?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > maximum {
        return Err("private input is not a bounded regular file".into());
    }
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
        return Err("private input owner or permissions rejected".into());
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "private input read failed")?;
    if bytes.len() as u64 > maximum {
        return Err("private input exceeds the size limit".into());
    }
    Ok(bytes)
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn command_requires_one_config_argument() {
        assert!(run(vec![], Cursor::new(b"token".to_vec())).is_err());
        assert!(run(vec!["a".into(), "b".into()], Cursor::new(b"token".to_vec())).is_err());
    }

    #[test]
    fn assertion_input_accepts_one_bounded_line_without_exposing_it() {
        assert_eq!(
            read_bounded_token(&mut Cursor::new(b"abc.def.ghi\n")),
            Ok(b"abc.def.ghi".to_vec())
        );
        assert!(read_bounded_token(&mut Cursor::new(b"")).is_err());
        assert!(read_bounded_token(&mut Cursor::new(b"a\nb")).is_err());
        assert!(read_bounded_token(&mut Cursor::new(vec![b'a'; MAX_TOKEN_BYTES + 2])).is_err());
    }

    #[test]
    fn worker_identity_fields_are_closed_and_bounded() {
        assert!(identifier("tenant-a"));
        assert!(!identifier("tenant/a"));
        assert!(!identifier(""));
        assert!(!identifier(&"a".repeat(129)));
    }
}
