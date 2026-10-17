//! Import an existing signed collector record and exact bytes. Never re-sign
//! caller data as observed evidence, and never infer tenant from the request.
use serde::Deserialize;
use serde_json::Value;
use std::{
    env,
    io::{BufRead, Read},
    path::{Path, PathBuf},
    sync::Arc,
};
use veraxiv_evidence::{
    BlobStore, CollectorProfile, EvidenceStore, TrustClass, open_tenant_key_provider,
    worker_config::{PublicTrustInput, public_trust, read_private_file},
};
use veraxiv_identity::store::{IdentityStore, fresh_id};
use zeroize::{Zeroize, Zeroizing};

const MAX_HEADER: usize = 262_144;
const MAX_CONTENT: usize = 16 * 1024 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    cache_existing_only: bool,
    runtime_dsn: String,
    profile_id: String,
    expected_tenant_id: String,
    replay_key_path: PathBuf,
    tenant_key_provider_path: PathBuf,
    object_root: PathBuf,
    collector: Collector,
    trusted_keys: Vec<PublicTrustInput>,
    #[serde(default)]
    p256_enabled: bool,
    #[serde(default)]
    assertion_source: Option<veraxiv_crypto::original_assertion::Source>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Collector {
    source_id: String,
    collector_identity: String,
    trust_class: String,
    allowed_types: Vec<String>,
    authorized_principals: Vec<String>,
    maximum_ttl_seconds: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(default)]
    workload_assertion: String,
    envelope: Value,
    content_bytes: usize,
}
impl Drop for Request {
    fn drop(&mut self) {
        self.workload_assertion.zeroize();
    }
}

fn run() -> Result<(), &'static str> {
    if unsafe { libc::geteuid() } == 0 {
        return Err("NON_ROOT_IMPORTER_REQUIRED");
    }
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [path] = args.as_slice() else {
        return Err("PRIVATE_IMPORT_CONFIG_REQUIRED");
    };
    let raw = read_private_file(Path::new(path), 65_536)?;
    veraxiv_crypto::parse(&raw).map_err(|_| "IMPORT_CONFIG_INVALID")?;
    let config: Config = serde_json::from_slice(&raw).map_err(|_| "IMPORT_CONFIG_INVALID")?;
    if config.runtime_dsn.is_empty()
        || config.runtime_dsn.len() > 4096
        || config.profile_id.is_empty()
        || config.collector.authorized_principals.len() > 128
        || config.collector.allowed_types.len() > 128
    {
        return Err("IMPORT_CONFIG_INVALID");
    }
    let class = match config.collector.trust_class.as_str() {
        "first_party_observed" => TrustClass::FirstPartyObserved,
        "third_party_signed" => TrustClass::ThirdPartySigned,
        "third_party_unsigned" => TrustClass::ThirdPartyUnsigned,
        "agent_asserted" => TrustClass::AgentAsserted,
        "human_asserted" => TrustClass::HumanAsserted,
        _ => return Err("IMPORT_CONFIG_INVALID"),
    };
    let authorized_principals = config.collector.authorized_principals.clone();
    let collector = CollectorProfile::configured(
        config.collector.source_id,
        config.collector.collector_identity,
        class,
        config.collector.allowed_types,
        config.collector.authorized_principals,
        config.collector.maximum_ttl_seconds,
    )
    .map_err(|_| "IMPORT_CONFIG_INVALID")?;
    let keys = public_trust(
        config.trusted_keys,
        &config.expected_tenant_id,
        "evidence-record",
        config.p256_enabled,
    )?;
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut header = Zeroizing::new(Vec::new());
    (&mut input)
        .take((MAX_HEADER + 1) as u64)
        .read_until(b'\n', &mut header)
        .map_err(|_| "IMPORT_INPUT_UNAVAILABLE")?;
    if header.is_empty() || header.len() > MAX_HEADER || header.last() != Some(&b'\n') {
        return Err("IMPORT_INPUT_LIMIT");
    }
    // The crypto parser rejects duplicate keys before the typed decode.
    let parsed = veraxiv_crypto::parse(&header).map_err(|_| "IMPORT_INPUT_INVALID")?;
    let mut request: Request =
        serde_json::from_value(parsed).map_err(|_| "IMPORT_INPUT_INVALID")?;
    if request.content_bytes == 0 || request.content_bytes > MAX_CONTENT {
        return Err("CONTENT_LENGTH_INVALID");
    }
    // The private operator config selects delivery, never the signed record or
    // request body. A configured broker cannot fall back to a caller assertion.
    let assertion = match &config.assertion_source {
        Some(source) => {
            if !request.workload_assertion.is_empty() {
                request.workload_assertion.zeroize();
                return Err("WORKLOAD_ASSERTION_SOURCE_CONFLICT");
            }
            let original = source
                .fetch()
                .map_err(|_| "ORIGINAL_WORKLOAD_ASSERTION_UNAVAILABLE")?;
            Zeroizing::new(original.0.clone())
        }
        None => Zeroizing::new(std::mem::take(&mut request.workload_assertion).into_bytes()),
    };
    let token = std::str::from_utf8(&assertion).map_err(|_| "WORKLOAD_ASSERTION_INVALID")?;
    if token.is_empty()
        || token.len() > 16384
        || token.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return Err("WORKLOAD_ASSERTION_INVALID");
    }
    let replay = Zeroizing::new(read_private_file(&config.replay_key_path, 32)?);
    let replay_key: [u8; 32] = replay
        .as_slice()
        .try_into()
        .map_err(|_| "REPLAY_KEY_INVALID")?;
    let mut identity = IdentityStore::connect(&config.runtime_dsn, replay_key, false)
        .map_err(|_| "IDENTITY_UNAVAILABLE")?;
    let context = identity
        .authenticate(
            &config.profile_id,
            token,
            &fresh_id().map_err(|_| "REQUEST_ID_UNAVAILABLE")?,
            0,
        )
        .map_err(|_| "WORKLOAD_IDENTITY_REJECTED");
    request.workload_assertion.zeroize();
    header.zeroize();
    let context = context?;
    if context.tenant_hint() != config.expected_tenant_id {
        return Err("TENANT_CONTEXT_MISMATCH");
    }
    if !authorized_principals
        .iter()
        .any(|principal| principal == context.principal_hint())
    {
        return Err("COLLECTOR_IDENTITY_REJECTED");
    }
    let mut content = Zeroizing::new(Vec::new());
    input
        .take((request.content_bytes + 1) as u64)
        .read_to_end(&mut content)
        .map_err(|_| "CONTENT_INPUT_UNAVAILABLE")?;
    if content.len() != request.content_bytes {
        return Err("CONTENT_LENGTH_INVALID");
    }
    let envelope = veraxiv_crypto::canonicalize_value(&request.envelope)
        .map_err(|_| "EVIDENCE_ENVELOPE_INVALID")?;
    if env::var("VERAXIV_RUNTIME_MODE").as_deref() == Ok("HOSTED_MANAGED")
        && !std::fs::symlink_metadata(&config.tenant_key_provider_path)
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
    {
        return Err("HOSTED_KMS_PROVIDER_REQUIRED");
    }
    let provider = open_tenant_key_provider(&config.tenant_key_provider_path)
        .map_err(|_| "KEY_PROVIDER_UNAVAILABLE")?;
    let blobs =
        BlobStore::open(&config.object_root, provider).map_err(|_| "OBJECT_STORE_UNAVAILABLE")?;
    let store = EvidenceStore::new(Arc::new(blobs));
    let verified = if config.cache_existing_only {
        store.replicate_signed_cache(
            &mut identity,
            &context,
            &collector,
            &keys,
            config.p256_enabled,
            &envelope,
            &content,
        )
    } else {
        store.import_signed(
            &mut identity,
            &context,
            &collector,
            &keys,
            config.p256_enabled,
            &envelope,
            &content,
        )
    }
    .map_err(|_| "SIGNED_EVIDENCE_IMPORT_REJECTED")?;
    println!(
        "Imported signed evidence {} ({})",
        verified.evidence_id(),
        verified.content_digest()
    );
    Ok(())
}
fn main() {
    if let Err(code) = run() {
        eprintln!("{code}");
        std::process::exit(1);
    }
}
