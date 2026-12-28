//! Private Unix-socket managed runner. It supports local conformance, one
//! configured PostgreSQL target, and explicitly configured managed providers.
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;
use std::{
    env, fs,
    io::{Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    time::Duration,
};
use veraxiv_adapter_sdk::{
    AdapterRegistry, AuthorizationExpectation, AuthorizedAction, ManagedAdapter,
    NormalizationContext, ReconciliationStatus, VerifiedExecutionAuthorization,
};
use veraxiv_crypto::{Algorithm, TrustedKey};
use veraxiv_evidence::{BlobStore, VerifiedEvidence, open_tenant_key_provider};
use veraxiv_postgres_adapter::{
    EncryptedMutationPayloadStore, ManagedPostgresAdapter, PostgresAdapter,
};

const MAX_REQUEST: usize = 1_056_768;
const MAX_BODY: usize = 1_048_576;
const MAX_ADAPTER_BODY: usize = 6 * 1024 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    application_secret: Option<veraxiv_execution::application_secret_dispatch::Configuration>,
    #[serde(default)]
    github_release: Option<veraxiv_execution::github_release_dispatch::Configuration>,
    #[serde(default)]
    github_managed_merge: Option<veraxiv_execution::github_merge_dispatch::Configuration>,
    socket_path: String,
    #[serde(default)]
    socket_gid: Option<u32>,
    runtime_dsn: String,
    tenant_id: String,
    allowed_uids: Vec<u32>,
    #[serde(default = "dispatch_default")]
    dispatch_enabled: bool,
    #[serde(default = "dispatch_default")]
    local_conformance_enabled: bool,
    issuer: String,
    key_id: String,
    public_key_hex: String,
    not_before: String,
    not_after: String,
    #[serde(default = "authorization_algorithm_default")]
    authorization_algorithm: String,
    #[serde(default)]
    authorization_p256_enabled: bool,
    #[serde(default)]
    authorization_retired_at: Option<String>,
    #[serde(default)]
    authorization_invalid_from: Option<String>,
    #[serde(default)]
    authorization_entire_history_invalid: bool,
    #[serde(default)]
    postgres: Option<PostgresTargetConfig>,
    #[serde(default)]
    postgres_sql_review_enabled: bool,
    #[serde(default)]
    cloudrun_socket_path: Option<String>,
    #[serde(default)]
    cloudrun_socket_peer_uid: Option<u32>,
    #[serde(default)]
    cloudrun_socket_gid: Option<u32>,
    #[serde(default)]
    cloudrun: Option<CloudRunTargetConfig>,
    #[serde(default)]
    cloudrun_creation: Option<veraxiv_adapter_sdk::cloudrun_creation::CreationProfile>,
    #[serde(default)]
    cloudrun_creation_manifest: Option<KubernetesManifestConfig>,
    #[serde(default)]
    kubernetes: Option<veraxiv_execution::kubernetes_dispatch::Configuration>,
    #[serde(default)]
    kubernetes_manifest: Option<KubernetesManifestConfig>,
    #[serde(default)]
    github_socket_path: Option<String>,
    #[serde(default)]
    github_socket_peer_uid: Option<u32>,
    #[serde(default)]
    github_socket_gid: Option<u32>,
    #[serde(default)]
    github: Option<GitHubTargetConfig>,
    #[serde(default)]
    azure_socket_path: Option<String>,
    #[serde(default)]
    azure_socket_peer_uid: Option<u32>,
    #[serde(default)]
    azure_socket_gid: Option<u32>,
    #[serde(default)]
    azure_artifact: Option<AzureArtifactConfig>,
    #[serde(default)]
    artifact_reader_socket_path: Option<String>,
    #[serde(default)]
    artifact_reader_peer_uid: Option<u32>,
    #[serde(default)]
    artifact_reader_socket_gid: Option<u32>,
}
fn dispatch_default() -> bool {
    true
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PostgresTargetConfig {
    #[serde(default)]
    runtime_configuration: Option<veraxiv_execution::runtime_target_configuration::Configuration>,
    connection_config: String,
    database: String,
    environment: String,
    organization_id: String,
    payload_root: String,
    #[serde(alias = "key_directory")]
    key_provider_path: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CloudRunTargetConfig {
    project: String,
    region: String,
    service: String,
    environment: String,
    image_repository: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GitHubTargetConfig {
    owner: String,
    repository: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AzureArtifactConfig {
    account: String,
    container: String,
    environment: String,
    #[serde(default)]
    object_directory: String,
    #[serde(default)]
    key_provider_path: String,
    trusted_keys: Vec<EvidenceTrustKey>,
    #[serde(default)]
    p256_enabled: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KubernetesManifestConfig {
    source: veraxiv_execution::kubernetes_manifest::ManifestSource,
    trusted_keys: Vec<EvidenceTrustKey>,
    #[serde(default)]
    p256_enabled: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceTrustKey {
    issuer: String,
    key_id: String,
    algorithm: String,
    public_key_hex: String,
    not_before: String,
    not_after: String,
    #[serde(default)]
    retired_at: Option<String>,
    #[serde(default)]
    invalid_from: Option<String>,
    #[serde(default)]
    entire_history_invalid: bool,
}
fn die() -> String {
    "request_denied".into()
}
fn timestamp(s: &str) -> Result<DateTime<Utc>, String> {
    DateTime::parse_from_rfc3339(s)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| die())
}
fn hex(s: &str) -> Result<Vec<u8>, String> {
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(die());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| die()))
        .collect()
}
fn config(path: &str) -> Result<Config, String> {
    let m = fs::symlink_metadata(path).map_err(|_| die())?;
    // SAFETY: geteuid has no pointer arguments or memory requirements.
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o077 != 0
        || m.len() > 32768
    {
        return Err(die());
    }
    let c: Config =
        serde_json::from_slice(&fs::read(path).map_err(|_| die())?).map_err(|_| die())?;
    if env::var("VERAXIV_RUNTIME_MODE").as_deref() == Ok("HOSTED_MANAGED")
        && c.local_conformance_enabled
    {
        return Err(die());
    }
    if c.allowed_uids.is_empty()
        || c.allowed_uids
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != c.allowed_uids.len()
    {
        return Err(die());
    }
    if c.kubernetes.is_some() != c.kubernetes_manifest.is_some()
        || c.kubernetes.as_ref().is_some_and(|configuration| {
            !veraxiv_execution::kubernetes_dispatch::configured(configuration, unsafe {
                libc::geteuid()
            })
        })
        || c.kubernetes_manifest.as_ref().is_some_and(|profile| {
            profile.source.source_id.is_empty()
                || profile.source.collector_identity.is_empty()
                || !(1..=86400).contains(&profile.source.maximum_age_seconds)
                || manifest_keys(&c, profile).is_err()
        })
    {
        return Err(die());
    }
    if c.cloudrun_creation.is_some() != c.cloudrun_creation_manifest.is_some()
        || c.cloudrun_creation.as_ref().is_some_and(|profile| {
            profile.validate().is_err()
                || c.cloudrun_socket_path.is_none()
                || c.cloudrun_socket_peer_uid.is_none()
                || c.cloudrun_socket_gid.is_none()
                || c.artifact_reader_socket_path.is_none()
                || c.artifact_reader_peer_uid.is_none()
                || c.artifact_reader_socket_gid.is_none()
                || c.cloudrun.as_ref().is_none_or(|target| {
                    profile.project != target.project
                        || profile.region != target.region
                        || profile.service != target.service
                        || profile.environment != target.environment
                        || profile.image_repository != target.image_repository
                })
        })
        || c.cloudrun_creation_manifest
            .as_ref()
            .is_some_and(|profile| {
                profile.source.source_id.is_empty()
                    || profile.source.collector_identity.is_empty()
                    || !(1..=86400).contains(&profile.source.maximum_age_seconds)
                    || manifest_keys(&c, profile).is_err()
            })
    {
        return Err(die());
    }
    if c.cloudrun.is_some() != c.cloudrun_socket_path.is_some()
        || c.cloudrun_socket_peer_uid.is_some() != c.cloudrun_socket_gid.is_some()
        || c.cloudrun_socket_peer_uid.is_some_and(|uid| {
            uid == 0 || uid == unsafe { libc::geteuid() } || c.cloudrun_socket_path.is_none()
        })
        || c.cloudrun_socket_gid == Some(0)
        || c.cloudrun.as_ref().is_some_and(|target| {
            target.project.is_empty()
                || target.region.is_empty()
                || target.service.is_empty()
                || target.environment.is_empty()
                || target.image_repository.is_empty()
        })
    {
        return Err(die());
    }
    if c.github.is_some() != c.github_socket_path.is_some()
        || c.github_socket_peer_uid.is_some() != c.github_socket_gid.is_some()
        || c.github_socket_peer_uid.is_some_and(|uid| {
            uid == 0 || uid == unsafe { libc::geteuid() } || c.github_socket_path.is_none()
        })
        || c.github_socket_gid == Some(0)
        || c.github
            .as_ref()
            .is_some_and(|target| target.owner.is_empty() || target.repository.is_empty())
    {
        return Err(die());
    }
    if c.azure_artifact.is_some() != c.azure_socket_path.is_some()
        || c.azure_socket_peer_uid.is_some() != c.azure_socket_gid.is_some()
        || c.azure_socket_peer_uid.is_some_and(|uid| {
            uid == 0 || uid == unsafe { libc::geteuid() } || c.azure_socket_path.is_none()
        })
        || c.azure_socket_gid == Some(0)
        || c.azure_artifact.as_ref().is_some_and(|target| {
            target.account.is_empty()
                || target.container.is_empty()
                || target.environment.is_empty()
                || (c.artifact_reader_socket_path.is_none()
                    && (target.object_directory.is_empty() || target.key_provider_path.is_empty()))
                || target.trusted_keys.is_empty()
                || target.trusted_keys.iter().any(|key| {
                    key.issuer.is_empty()
                        || key.key_id.is_empty()
                        || match key.algorithm.as_str() {
                            "Ed25519" => {
                                hex(&key.public_key_hex).map_or(true, |bytes| bytes.len() != 32)
                            }
                            "P-256" => {
                                !target.p256_enabled
                                    || hex(&key.public_key_hex)
                                        .map_or(true, |bytes| bytes.len() != 65)
                            }
                            _ => true,
                        }
                        || timestamp(&key.not_before).is_err()
                        || timestamp(&key.not_after).is_err()
                        || timestamp(&key.not_before).ok() >= timestamp(&key.not_after).ok()
                        || key
                            .retired_at
                            .as_ref()
                            .is_some_and(|value| timestamp(value).is_err())
                        || key
                            .invalid_from
                            .as_ref()
                            .is_some_and(|value| timestamp(value).is_err())
                })
        })
    {
        return Err(die());
    }
    let reader_count = [
        c.artifact_reader_socket_path.is_some(),
        c.artifact_reader_peer_uid.is_some(),
        c.artifact_reader_socket_gid.is_some(),
    ]
    .into_iter()
    .filter(|present| *present)
    .count();
    if (reader_count != 0 && reader_count != 3)
        || c.artifact_reader_peer_uid
            .is_some_and(|uid| uid == 0 || uid == unsafe { libc::geteuid() })
        || c.artifact_reader_socket_gid == Some(0)
        || (reader_count != 0
            && c.azure_artifact.is_none()
            && c.kubernetes.is_none()
            && c.cloudrun_creation.is_none()
            && c.github_release.is_none()
            && c.github_managed_merge.is_none())
        || (c.kubernetes.is_some() && reader_count != 3)
        || (env::var("VERAXIV_RUNTIME_MODE").as_deref() == Ok("HOSTED_MANAGED")
            && c.azure_artifact.is_some()
            && reader_count != 3)
    {
        return Err(die());
    }
    let authorization = authorization_key(&c)?;
    if let Some(merge) = &c.github_managed_merge {
        if !cfg!(target_os = "linux")
            || !c.dispatch_enabled
            || reader_count != 3
            || c.github.is_some()
            || c.github_socket_path.is_some()
            || c.github_socket_peer_uid.is_some()
            || c.github_socket_gid.is_some()
            || c.github_release.is_some()
        {
            return Err(die());
        }
        let mut peers = c.allowed_uids.clone();
        peers.push(c.artifact_reader_peer_uid.ok_or_else(die)?);
        for uid in [c.cloudrun_socket_peer_uid, c.azure_socket_peer_uid]
            .into_iter()
            .flatten()
        {
            peers.push(uid)
        }
        merge
            .validate(
                &c.tenant_id,
                unsafe { libc::geteuid() },
                &peers,
                &authorization,
            )
            .map_err(|_| die())?;
    }
    if let Some(release) = &c.github_release {
        if !cfg!(target_os = "linux") || !c.dispatch_enabled || reader_count != 3 {
            return Err(die());
        }
        let mut peers = c.allowed_uids.clone();
        peers.push(c.artifact_reader_peer_uid.ok_or_else(die)?);
        release
            .validate(
                &c.tenant_id,
                unsafe { libc::geteuid() },
                &peers,
                &authorization,
            )
            .map_err(|_| die())?;
    }
    if let Some(secret) = &c.application_secret {
        if !cfg!(target_os = "linux")
            || env::var("VERAXIV_RUNTIME_MODE").as_deref() != Ok("LOCAL_SANDBOX")
            || !c.dispatch_enabled
            || !c.allowed_uids.contains(&secret.gateway_uid)
        {
            return Err(die());
        }
        secret
            .validate(unsafe { libc::geteuid() }, &c.tenant_id, &authorization)
            .map_err(|_| die())?;
        veraxiv_evidence::application_secret::disable_process_core_dumps().map_err(|_| die())?;
    }
    Ok(c)
}
fn authorization_algorithm_default() -> String {
    "Ed25519".into()
}
fn authorization_key(c: &Config) -> Result<TrustedKey, String> {
    let algorithm = match c.authorization_algorithm.as_str() {
        "Ed25519" => Algorithm::Ed25519,
        "P256" | "P-256" if c.authorization_p256_enabled => Algorithm::P256,
        _ => return Err(die()),
    };
    let key = TrustedKey {
        tenant_id: c.tenant_id.clone(),
        issuer: c.issuer.clone(),
        kind: "execution-authorization".into(),
        key_id: c.key_id.clone(),
        algorithm,
        public_key: hex(&c.public_key_hex)?,
        not_before: timestamp(&c.not_before)?,
        not_after: timestamp(&c.not_after)?,
        retired_at: c
            .authorization_retired_at
            .as_deref()
            .map(timestamp)
            .transpose()?,
        invalid_from: c
            .authorization_invalid_from
            .as_deref()
            .map(timestamp)
            .transpose()?,
        entire_history_invalid: c.authorization_entire_history_invalid,
    };
    veraxiv_crypto::signing::validate_scoped_key(&key, c.authorization_p256_enabled)
        .map_err(|_| die())?;
    Ok(key)
}
fn release_binding_matches(
    c: &Config,
    binding: &(String, String, String),
    action: &Value,
    now: DateTime<Utc>,
) -> bool {
    binding
        == &(
            "github-new-release-tag".into(),
            "1.0".into(),
            "veraxiv-github-release-adapter".into(),
        )
        && c.github_release.as_ref().is_some_and(|release| {
            veraxiv_adapter_sdk::github_release::check_action(action, &release.source.profile, now)
                .is_ok()
        })
        && c.artifact_reader_socket_path.is_some()
        && c.artifact_reader_peer_uid.is_some()
        && c.artifact_reader_socket_gid.is_some()
}

fn github_binding_matches(c: &Config, binding: &(String, String, String), action: &Value) -> bool {
    binding
        == &(
            "github-merge".into(),
            "1.0".into(),
            "veraxiv-github-adapter".into(),
        )
        && c.github.as_ref().is_some_and(|target| {
            action["resource"]["provider"] == "github"
                && action["resource"]["type"] == "pull_request"
                && action["resource"]["owner"] == target.owner
                && action["resource"]["repository"] == target.repository
                && action["parameters"]["head_commit"]
                    .as_str()
                    .is_some_and(|sha| {
                        sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())
                    })
                && matches!(
                    action["parameters"]["merge_method"].as_str(),
                    Some("merge" | "squash" | "rebase")
                )
                && action["task_refs"].as_array().is_some_and(|refs| {
                    !refs.is_empty()
                        && refs.iter().all(|item| {
                            item["id"].as_str().is_some_and(|id| !id.is_empty())
                                && item["digest"].as_str().is_some_and(|digest| {
                                    digest.len() == 71
                                        && digest.starts_with("sha256:")
                                        && digest[7..].bytes().all(|b| b.is_ascii_hexdigit())
                                })
                        })
                })
        })
        && c.github_socket_path.is_some()
}
fn managed_merge_binding_matches(
    c: &Config,
    binding: &(String, String, String),
    action: &Value,
    now: DateTime<Utc>,
) -> bool {
    c.github_managed_merge
        .as_ref()
        .is_some_and(|merge| merge.binding_matches(binding, action, now))
        && c.github.is_none()
        && c.github_socket_path.is_none()
        && c.github_socket_peer_uid.is_none()
        && c.github_socket_gid.is_none()
        && c.github_release.is_none()
        && action["context_refs"]
            .as_array()
            .is_some_and(|refs| refs.len() == 2)
        && c.artifact_reader_socket_path.as_ref().is_some_and(|path| {
            Path::new(path).is_absolute() && path.len() <= 100 && !path.contains('\0')
        })
        && c.artifact_reader_peer_uid.is_some_and(|uid| uid != 0)
        && c.artifact_reader_socket_gid.is_some_and(|gid| gid != 0)
}
fn artifact_publish_binding_matches(
    c: &Config,
    binding: &(String, String, String),
    action: &Value,
) -> bool {
    let Some(target) = c.azure_artifact.as_ref() else {
        return false;
    };
    let refs = action["artifact_refs"].as_array();
    let content_digest = action["parameters"]["content_digest"].as_str();
    binding
        == &(
            "azure-blob-publish".into(),
            "1.0".into(),
            "veraxiv-azure-blob-adapter".into(),
        )
        && action["normalizer_id"] == "azure-blob-publish"
        && action["normalizer_version"] == "1.0"
        && action["resource"]["provider"] == "azure"
        && action["resource"]["type"] == "blob_container"
        && action["resource"]["account"] == target.account
        && action["resource"]["container"] == target.container
        && action["resource"]["environment"] == target.environment
        && content_digest.is_some_and(valid_sha256)
        && refs.is_some_and(|items| {
            items.len() == 1
                && items[0]["id"].as_str().is_some_and(|id| !id.is_empty())
                && items[0]["digest"].as_str() == content_digest
        })
}
fn valid_sha256(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..].bytes().all(|byte| byte.is_ascii_hexdigit())
}
fn artifact_content(
    c: &Config,
    tx: &mut postgres::Transaction<'_>,
    action: &Value,
    provided: Option<Vec<u8>>,
) -> Result<Vec<u8>, String> {
    let target = c.azure_artifact.as_ref().ok_or_else(die)?;
    let artifact = action["artifact_refs"]
        .as_array()
        .filter(|items| items.len() == 1)
        .and_then(|items| items.first())
        .ok_or_else(die)?;
    let evidence_id = artifact["id"].as_str().ok_or_else(die)?;
    let expected_digest = action["parameters"]["content_digest"]
        .as_str()
        .filter(|digest| valid_sha256(digest))
        .ok_or_else(die)?;
    if artifact["digest"].as_str() != Some(expected_digest) {
        return Err(die());
    }
    let row = tx
        .query_opt(
            "SELECT content_digest,record_digest,envelope,availability FROM vrx_evidence.records WHERE tenant_id=$1 AND evidence_id=$2",
            &[&c.tenant_id, &evidence_id],
        )
        .map_err(|_| die())?
        .ok_or_else(die)?;
    let stored_digest: String = row.get("content_digest");
    let stored_record_digest: String = row.get("record_digest");
    let envelope: String = row.get("envelope");
    let availability: String = row.get("availability");
    if availability != "AVAILABLE" || stored_digest != expected_digest {
        return Err(die());
    }
    let content = match provided {
        Some(content) => content,
        None => {
            let key_provider =
                open_tenant_key_provider(&target.key_provider_path).map_err(|_| die())?;
            let blobs = BlobStore::open_read_only(&target.object_directory, key_provider)
                .map_err(|_| die())?;
            blobs
                .get(&c.tenant_id, expected_digest)
                .map_err(|_| die())?
                .ok_or_else(die)?
        }
    };
    let trusted_keys = target
        .trusted_keys
        .iter()
        .map(|configured| {
            let algorithm = match configured.algorithm.as_str() {
                "Ed25519" => Algorithm::Ed25519,
                "P-256" => Algorithm::P256,
                _ => return Err(die()),
            };
            let public_key = hex(&configured.public_key_hex)?;
            if (algorithm == Algorithm::Ed25519 && public_key.len() != 32)
                || (algorithm == Algorithm::P256 && public_key.len() != 65)
            {
                return Err(die());
            }
            Ok(TrustedKey {
                tenant_id: c.tenant_id.clone(),
                issuer: configured.issuer.clone(),
                kind: "evidence-record".into(),
                key_id: configured.key_id.clone(),
                algorithm,
                public_key,
                not_before: timestamp(&configured.not_before)?,
                not_after: timestamp(&configured.not_after)?,
                retired_at: configured
                    .retired_at
                    .as_deref()
                    .map(timestamp)
                    .transpose()?,
                invalid_from: configured
                    .invalid_from
                    .as_deref()
                    .map(timestamp)
                    .transpose()?,
                entire_history_invalid: configured.entire_history_invalid,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let verified = VerifiedEvidence::verify_with_p256(
        envelope.as_bytes(),
        &content,
        &c.tenant_id,
        &trusted_keys,
        target.p256_enabled,
    )
    .map_err(|_| die())?;
    if verified.evidence_id() != evidence_id
        || verified.content_digest() != expected_digest
        || verified.record_digest() != stored_record_digest
    {
        return Err(die());
    }
    let payload: Value = serde_json::from_str(&envelope).map_err(|_| die())?;
    let now = Utc::now();
    let observed = payload["payload"]["observed_at"]
        .as_str()
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
        .ok_or_else(die)?;
    let expires = payload["payload"]["expires_at"]
        .as_str()
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
        .ok_or_else(die)?;
    if observed.with_timezone(&Utc) > now + chrono::Duration::seconds(60)
        || expires.with_timezone(&Utc) <= now
        || content.is_empty()
        || content.len() > 4 * 1024 * 1024
    {
        return Err(die());
    }
    Ok(content)
}
fn postgres_adapter(
    c: &Config,
) -> Result<(ManagedPostgresAdapter, Arc<EncryptedMutationPayloadStore>), String> {
    let target = c.postgres.as_ref().ok_or_else(die)?;
    let runtime_admission = target
        .runtime_configuration
        .as_ref()
        .map(|configuration| {
            veraxiv_execution::runtime_target_configuration::admit(
                configuration,
                &c.runtime_dsn,
                &c.tenant_id,
                &target.database,
            )
        })
        .transpose()?;
    let keys = open_tenant_key_provider(&target.key_provider_path).map_err(|_| die())?;
    let payloads = Arc::new(
        EncryptedMutationPayloadStore::open(&target.payload_root, c.tenant_id.clone(), keys)
            .map_err(|_| die())?,
    );
    let inner = PostgresAdapter::connect(&target.connection_config, &target.environment)
        .map_err(|_| die())?;
    let managed = ManagedPostgresAdapter::new(inner, target.database.clone(), payloads.clone())
        .map_err(|_| die())?;
    if let (Some(configuration), Some(admission)) =
        (&target.runtime_configuration, &runtime_admission)
    {
        veraxiv_execution::runtime_target_configuration::acknowledge(
            configuration,
            &c.runtime_dsn,
            &c.tenant_id,
            admission,
        )?;
    }
    Ok((managed, payloads))
}
fn allowed_peer(stream: &UnixStream, allowed: &[u32]) -> bool {
    use std::os::fd::AsRawFd;
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    let uid = {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return false;
        }
        uid
    };
    #[cfg(target_os = "linux")]
    let uid = {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        } != 0
        {
            return false;
        }
        cred.uid
    };
    #[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "linux")))]
    let uid: u32 = return false;
    allowed.contains(&uid)
}
struct RunnerRequest {
    path: String,
    body: Value,
}
fn read_request(stream: &mut UnixStream) -> Result<RunnerRequest, String> {
    let mut bytes = Vec::new();
    let mut buf = [0; 1024];
    let split = loop {
        let n = stream.read(&mut buf).map_err(|_| die())?;
        if n == 0 {
            return Err(die());
        }
        bytes.extend_from_slice(&buf[..n]);
        if bytes.len() > MAX_REQUEST {
            return Err(die());
        }
        if let Some(p) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
    };
    let head = std::str::from_utf8(&bytes[..split]).map_err(|_| die())?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or_else(die)?;
    let request_parts = request_line.split_ascii_whitespace().collect::<Vec<_>>();
    if request_parts.len() != 3 || request_parts[0] != "POST" || request_parts[2] != "HTTP/1.1" {
        return Err(die());
    }
    let path = request_parts[1].to_owned();
    if !matches!(
        path.as_str(),
        "/v1/dispatch"
            | "/v1/dispatch-secret"
            | "/v1/normalize/postgres"
            | "/v1/review/postgres-payload"
            | "/v1/health/target"
    ) {
        return Err(die());
    }
    let mut len = None;
    let mut host = false;
    let mut connection = false;
    let mut content_type = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once(':').ok_or_else(die)?;
        if k.is_empty()
            || !k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || v.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7f)
        {
            return Err(die());
        }
        if k.eq_ignore_ascii_case("content-length") {
            if len.is_some() {
                return Err(die());
            }
            len = Some(v.trim().parse::<usize>().map_err(|_| die())?);
        } else if k.eq_ignore_ascii_case("host") {
            if host || v.trim().is_empty() {
                return Err(die());
            }
            host = true;
        } else if k.eq_ignore_ascii_case("content-type") {
            if path != "/v1/dispatch-secret" || content_type || v.trim() != "application/json" {
                return Err(die());
            }
            content_type = true;
        } else if k.eq_ignore_ascii_case("connection") {
            if connection || !v.trim().eq_ignore_ascii_case("close") {
                return Err(die());
            }
            connection = true;
        } else {
            return Err(die());
        }
    }
    let len = len.ok_or_else(die)?;
    if !host || len > MAX_BODY || (path == "/v1/dispatch-secret" && !content_type) {
        return Err(die());
    }
    while bytes.len() < split + len {
        let n = stream.read(&mut buf).map_err(|_| die())?;
        if n == 0 {
            return Err(die());
        }
        bytes.extend_from_slice(&buf[..n]);
        if bytes.len() > MAX_REQUEST {
            return Err(die());
        }
    }
    if bytes.len() != split + len {
        return Err(die());
    }
    let body: Value = if path == "/v1/health/target" && len == 0 {
        json!({})
    } else {
        veraxiv_crypto::parse(&bytes[split..]).map_err(|_| die())?
    };
    Ok(RunnerRequest { path, body })
}
fn postgres_health(c: &Config, body: &Value) -> Value {
    let unknown = || json!({"recorded":false,"status":"UNKNOWN"});
    if body.as_object().is_none_or(|object| !object.is_empty()) {
        return unknown();
    }
    let Some(target) = &c.postgres else {
        return unknown();
    };
    let Some(configuration) = &target.runtime_configuration else {
        return unknown();
    };
    let Ok(admission) = veraxiv_execution::runtime_target_configuration::admit(
        configuration,
        &c.runtime_dsn,
        &c.tenant_id,
        &target.database,
    ) else {
        return unknown();
    };
    let start = std::time::Instant::now();
    let available = PostgresAdapter::connect(&target.connection_config, &target.environment)
        .and_then(|mut adapter| adapter.probe_database(&target.database))
        .is_ok();
    let duration = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    if veraxiv_execution::runtime_target_configuration::record_health(
        configuration,
        &c.runtime_dsn,
        &c.tenant_id,
        &admission,
        available,
        duration,
    )
    .is_err()
    {
        return unknown();
    }
    json!({"recorded":true,"status":if available{"AVAILABLE"}else{"UNAVAILABLE"}})
}
fn normalize_postgres(c: &Config, body: &Value) -> Result<Value, String> {
    let fields = [
        "action_id",
        "idempotency_key",
        "native_request",
        "organization_id",
        "principal_id",
        "agent_id",
        "agent_instance_id",
        "delegation_chain",
        "task_refs",
        "artifact_refs",
        "context_refs",
    ];
    let object = body.as_object().ok_or_else(die)?;
    if object.len() != fields.len() || fields.iter().any(|field| !object.contains_key(*field)) {
        return Err(die());
    }
    let target = c.postgres.as_ref().ok_or_else(die)?;
    let organization_id = body["organization_id"].as_str().ok_or_else(die)?;
    if organization_id != target.organization_id {
        return Err(die());
    }
    let action_id = body["action_id"].as_str().ok_or_else(die)?;
    let principal_id = body["principal_id"].as_str().ok_or_else(die)?;
    let idempotency_key = body["idempotency_key"].as_str().ok_or_else(die)?;
    let agent_id = match &body["agent_id"] {
        Value::Null => None,
        Value::String(value) => Some(value.as_str()),
        _ => return Err(die()),
    };
    let agent_instance_id = match &body["agent_instance_id"] {
        Value::Null => None,
        Value::String(value) => Some(value.as_str()),
        _ => return Err(die()),
    };
    if agent_id.is_some() != agent_instance_id.is_some() {
        return Err(die());
    }
    let now = Utc::now();
    let context = NormalizationContext {
        action_id,
        tenant_id: &c.tenant_id,
        organization_id,
        principal_id,
        agent_id,
        agent_instance_id,
        idempotency_key,
        created_at: now,
        expires_at: now + chrono::Duration::minutes(5),
        delegation_chain: &body["delegation_chain"],
        task_refs: &body["task_refs"],
        artifact_refs: &body["artifact_refs"],
        context_refs: &body["context_refs"],
    };
    let (adapter, payloads) = postgres_adapter(c)?;
    let intent = adapter
        .normalize(&body["native_request"], &context)
        .map_err(|_| die())?;
    if intent["tenant_id"] != c.tenant_id || intent["organization_id"] != target.organization_id {
        return Err(die());
    }
    let native_sql = body["native_request"]["sql"].as_str().ok_or_else(die)?;
    let digest = intent["parameters"]["request_digest"]
        .as_str()
        .ok_or_else(die)?;
    payloads
        .put(action_id, digest, native_sql.as_bytes())
        .map_err(|_| die())?;
    Ok(json!({"action_intent":intent}))
}
fn review_postgres_payload(c: &Config, body: &Value) -> Result<Value, String> {
    if !c.postgres_sql_review_enabled
        || body
            .as_object()
            .is_none_or(|value| value.len() != 2 || !value.contains_key("intent"))
        || body["schema_version"] != "1.0"
    {
        return Err(die());
    }
    let intent = &body["intent"];
    veraxiv_contracts::validate("action-intent", intent).map_err(|_| die())?;
    if DateTime::parse_from_rfc3339(intent["expires_at"].as_str().ok_or_else(die)?)
        .map_err(|_| die())?
        .with_timezone(&Utc)
        <= Utc::now()
    {
        return Err(die());
    }
    let target = c.postgres.as_ref().ok_or_else(die)?;
    if intent["tenant_id"] != c.tenant_id
        || intent["organization_id"] != target.organization_id
        || intent["resource"]["database"] != target.database
        || intent["resource"]["environment"] != target.environment
        || intent["resource"]["provider"] != "postgres"
        || intent["resource"]["type"] != "database_table"
        || intent["normalizer_id"] != "postgres-destructive-sql"
        || intent["normalizer_version"] != "1.0"
    {
        return Err(die());
    }
    let _admission = target
        .runtime_configuration
        .as_ref()
        .map(|configuration| {
            veraxiv_execution::runtime_target_configuration::admit(
                configuration,
                &c.runtime_dsn,
                &c.tenant_id,
                &target.database,
            )
        })
        .transpose()?;
    let keys = open_tenant_key_provider(&target.key_provider_path).map_err(|_| die())?;
    let payloads =
        EncryptedMutationPayloadStore::open(&target.payload_root, c.tenant_id.clone(), keys)
            .map_err(|_| die())?;
    payloads.review_exact_action(intent).map_err(|_| die())
}

fn dispatch(c: &Config, authorization_id: &str) -> Result<Value, String> {
    let mut db = postgres::Client::connect(&c.runtime_dsn, postgres::NoTls).map_err(|_| {
        eprintln!("runner database connect failed");
        die()
    })?;
    let mut tx = db.transaction().map_err(|_| {
        eprintln!("runner database transaction failed");
        die()
    })?;
    tx.query_one(
        "SELECT set_config('veraxiv.tenant_id',$1,true)",
        &[&c.tenant_id],
    )
    .map_err(|_| {
        eprintln!("runner tenant context failed");
        die()
    })?;
    let row=tx.query_opt("SELECT d.authorization_envelope,a.intent,d.nonce,d.action_digest,d.decision_id,d.decision_digest,d.target_digest,d.precondition_digest,d.adapter_id,d.adapter_version,d.audience,d.dispatch_generation,d.fence FROM vrx_execution.dispatch_admissions d JOIN vrx_execution.actions a USING(tenant_id,action_id) WHERE d.tenant_id=$1 AND d.authorization_id=$2",&[&c.tenant_id,&authorization_id]).map_err(|_|{eprintln!("runner admission lookup failed");die()})?.ok_or_else(die)?;
    let envelope: Value = row.get("authorization_envelope");
    let action: Value = row.get("intent");
    if action["action_type"] == "secret.read" {
        return Err(die());
    }
    let envelope_bytes = veraxiv_crypto::canonicalize_value(&envelope).map_err(|_| die())?;
    let now = Utc::now();
    let key = authorization_key(&c)?;
    let binding = (
        row.get::<_, String>("adapter_id"),
        row.get::<_, String>("adapter_version"),
        row.get::<_, String>("audience"),
    );
    let postgres_action = matches!(
        action["action_type"].as_str(),
        Some("database.delete" | "database.write")
    );
    let cloudrun_creation_action = action["action_type"] == "deploy.create";
    let cloudrun_deletion_action = action["action_type"] == "cloud.resource.delete";
    let cloudrun_action = matches!(
        action["action_type"].as_str(),
        Some("deploy.promote" | "deploy.rollback")
    );
    let kubernetes_action = action["action_type"] == "kubernetes.deployment.image.update";
    let github_action = action["action_type"] == "code.merge";
    let managed_merge_action = github_action && action["normalizer_version"] == "1.1";
    let github_release_action = action["action_type"] == "code.release";
    let azure_artifact_action = action["action_type"] == "artifact.publish";
    let binding_matches = if postgres_action {
        binding
            == (
                "postgres-destructive".into(),
                "1.0".into(),
                "veraxiv-postgres-adapter".into(),
            )
            && c.postgres.as_ref().is_some_and(|target| {
                action["resource"]["database"] == target.database
                    && action["resource"]["environment"] == target.environment
            })
    } else if cloudrun_creation_action {
        binding==("gcp-cloud-run-create".into(),"1.0".into(),"veraxiv-cloudrun-create-adapter".into())
            && c.cloudrun_creation.as_ref().is_some_and(|profile| {
                let native=json!({"project":action["resource"]["project"],"region":action["resource"]["region"],"service":action["resource"]["service"],"environment":action["resource"]["environment"],"image_digest":action["parameters"]["image_digest"]});
                profile.validate().is_ok() && action["resource"]["provider"]=="gcp" && action["resource"]["type"]=="cloud_run_service"
                    && native["project"]==profile.project && native["region"]==profile.region && native["service"]==profile.service && native["environment"]==profile.environment
                    && action["parameters"]["runtime"]==json!(profile.runtime)
                    && action["parameters"]["image"]==json!(format!("{}@{}",profile.image_repository,native["image_digest"].as_str().unwrap_or("")))
                    && veraxiv_adapter_sdk::cloudrun_creation::manifest_reference(&action).is_ok()
            }) && c.cloudrun_creation_manifest.is_some() && c.cloudrun_socket_peer_uid.is_some() && c.cloudrun_socket_gid.is_some()
    } else if cloudrun_deletion_action {
        binding
            == (
                "gcp-cloud-run-delete".into(),
                "1.0".into(),
                "veraxiv-cloudrun-delete-adapter".into(),
            )
            && action["normalizer_id"] == "gcp-cloud-run-delete"
            && veraxiv_contracts::validate("action-intent", &action).is_ok()
            && c.cloudrun.as_ref().is_some_and(|target| {
                action["resource"]["provider"] == "gcp"
                    && action["resource"]["type"] == "cloud_run_service"
                    && action["resource"]["project"] == target.project
                    && action["resource"]["region"] == target.region
                    && action["resource"]["service"] == target.service
                    && action["resource"]["environment"] == target.environment
                    && action["parameters"]["expected_current_image"]
                        .as_str()
                        .is_some_and(|image| {
                            image.starts_with(&format!("{}@sha256:", target.image_repository))
                        })
            })
            && c.cloudrun_socket_path.is_some()
            && c.cloudrun_socket_peer_uid.is_some()
            && c.cloudrun_socket_gid.is_some()
    } else if cloudrun_action {
        binding
            == (
                "gcp-cloud-run".into(),
                "1.0".into(),
                "veraxiv-cloudrun-adapter".into(),
            )
            && c.cloudrun.as_ref().is_some_and(|target| {
                action["resource"]["provider"] == "gcp"
                    && action["resource"]["type"] == "cloud_run_service"
                    && action["resource"]["project"] == target.project
                    && action["resource"]["region"] == target.region
                    && action["resource"]["service"] == target.service
                    && action["resource"]["environment"] == target.environment
                    && action["parameters"]["image_digest"]
                        .as_str()
                        .is_some_and(|digest| {
                            digest.starts_with("sha256:")
                                && digest.len() == 71
                                && digest[7..].bytes().all(|b| b.is_ascii_hexdigit())
                        })
                    && action["parameters"]["expected_current_image"]
                        .as_str()
                        .is_some_and(|image| {
                            image.starts_with(&format!("{}@sha256:", target.image_repository))
                        })
            })
            && c.cloudrun_socket_path.is_some()
    } else if kubernetes_action {
        c.kubernetes.as_ref().is_some_and(|configuration| {
            veraxiv_execution::kubernetes_dispatch::configured(configuration, unsafe {
                libc::geteuid()
            }) && veraxiv_execution::kubernetes_dispatch::binding_matches(
                configuration,
                &binding,
                &action,
            )
        })
    } else if github_release_action {
        release_binding_matches(c, &binding, &action, Utc::now())
    } else if managed_merge_action {
        managed_merge_binding_matches(c, &binding, &action, Utc::now())
    } else if github_action {
        github_binding_matches(c, &binding, &action)
    } else if azure_artifact_action {
        artifact_publish_binding_matches(c, &binding, &action)
    } else {
        c.local_conformance_enabled
            && binding == ("conformance".into(), "1.0".into(), "adapter:local".into())
            && action["action_type"] == "local.conformance"
    };
    if !binding_matches {
        eprintln!("runner adapter binding rejected");
        return Err(die());
    }
    let verified = VerifiedExecutionAuthorization::verify(
        &envelope_bytes,
        &action,
        &AuthorizationExpectation {
            adapter_id: &binding.0,
            adapter_version: &binding.1,
            audience: &binding.2,
            trusted_tenant: &c.tenant_id,
            trusted_keys: std::slice::from_ref(&key),
            p256_enabled: c.authorization_p256_enabled,
            now,
        },
    )
    .map_err(|_| {
        eprintln!("runner authorization verification failed");
        die()
    })?;
    let generation: i64 = row.get("dispatch_generation");
    let fence: i64 = row.get("fence");
    let nonce = verified.nonce().to_owned();
    if verified.authorization_id() != authorization_id
        || verified.nonce() != row.get::<_, String>("nonce")
        || verified.action_digest() != row.get::<_, String>("action_digest")
        || verified.decision_id() != row.get::<_, String>("decision_id")
        || verified.decision_digest() != row.get::<_, String>("decision_digest")
        || verified.target_digest() != row.get::<_, String>("target_digest")
        || verified.precondition_digest() != row.get::<_, String>("precondition_digest")
        || verified.dispatch_generation() != generation as u64
        || verified.fence() != fence as u64
    {
        eprintln!("runner authorization row binding rejected");
        return Err(die());
    }
    let postgres_adapter = if postgres_action {
        Some(postgres_adapter(c)?)
    } else {
        None
    };
    let azure_content = if azure_artifact_action && c.artifact_reader_socket_path.is_none() {
        Some(artifact_content(c, &mut tx, &action, None)?)
    } else {
        None
    };
    let admitted:Value=tx.query_one("SELECT vrx_execution_private.consume_dispatch_admission($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",&[&c.tenant_id,&authorization_id,&verified.nonce(),&verified.action_digest(),&verified.decision_id(),&verified.decision_digest(),&verified.target_digest(),&verified.precondition_digest(),&binding.0,&binding.1,&binding.2,&generation,&fence]).map_err(|_|{eprintln!("runner durable consume failed");die()})?.get(0);
    if admitted["intent"] != action {
        eprintln!("runner persisted action mismatch");
        return Err(die());
    }
    if let Some((adapter, _payloads)) = postgres_adapter {
        // Commit the one-use/current-claim admission before contacting the target.
        // A crash after this point is terminal/indeterminate and must not replay.
        tx.commit().map_err(|_| {
            eprintln!("runner admission commit failed");
            die()
        })?;
        let mut registry = AdapterRegistry::default();
        registry.register(Box::new(adapter)).map_err(|_| die())?;
        let authorized = AuthorizedAction::new(action.clone(), verified).map_err(|_| die())?;
        let lifecycle = registry.execute_l4(&authorized, None, now);
        let (terminal_status, result) = match lifecycle {
            Ok(execution) => {
                let verified = execution.reconciliation.status == ReconciliationStatus::Verified
                    && execution.execution.status
                        == veraxiv_adapter_sdk::AdapterExecutionStatus::Succeeded;
                let result = json!({
                    "target":"postgres",
                    "action_id":execution.before.action_id,
                    "execution_status":format!("{:?}",execution.execution.status),
                    "reconciliation_status":format!("{:?}",execution.reconciliation.status),
                    "desired_state_digest":execution.reconciliation.desired_state_digest,
                    "observed_state_digest":execution.reconciliation.observed_state_digest,
                    "reason_code":execution.reconciliation.reason_code,
                });
                (
                    if verified {
                        "COMPLETED"
                    } else {
                        "OUTCOME_UNKNOWN"
                    },
                    result,
                )
            }
            Err(_) => (
                "OUTCOME_UNKNOWN",
                json!({"target":"postgres","status":"INDETERMINATE"}),
            ),
        };
        complete_admission(c, authorization_id, &nonce, terminal_status, &result)?;
        return Ok(
            json!({"status":terminal_status,"authorization_id":authorization_id,"result":result}),
        );
    }
    if managed_merge_action {
        // Durable consumption is committed before source custody or any call
        // to a credential holder. Dispatch independently rechecks original state.
        tx.commit().map_err(|_| die())?;
        let merge = c.github_managed_merge.as_ref().ok_or_else(die)?;
        let mut peers = c.allowed_uids.clone();
        peers.push(c.artifact_reader_peer_uid.ok_or_else(die)?);
        let (status, result) = match read_managed_artifact(c, authorization_id, &action) {
            Ok(content) => veraxiv_execution::github_merge_dispatch::dispatch(
                &c.runtime_dsn,
                &c.tenant_id,
                merge,
                &key,
                authorization_id,
                &content,
                &peers,
            ),
            Err(_) => (
                "FAILED",
                json!({"target":"github-managed-merge","reason_code":"EVIDENCE_MISSING","reconciliation_status":"NOT_STARTED"}),
            ),
        };
        complete_admission(c, authorization_id, &nonce, status, &result)?;
        return Ok(json!({"status":status,"authorization_id":authorization_id,"result":result}));
    }
    if github_release_action {
        // No provider call precedes this durable one-use consumption commit.
        tx.commit().map_err(|_| die())?;
        let release = c.github_release.as_ref().ok_or_else(die)?;
        let mut peers = c.allowed_uids.clone();
        peers.push(c.artifact_reader_peer_uid.ok_or_else(die)?);
        let (status, result) = match read_managed_artifact(c, authorization_id, &action) {
            Ok(content) => veraxiv_execution::github_release_dispatch::dispatch(
                &c.runtime_dsn,
                &c.tenant_id,
                release,
                &key,
                authorization_id,
                &content,
                &peers,
            ),
            Err(_) => (
                "FAILED",
                json!({"target":"github-new-release-tag","reason_code":"EVIDENCE_MISSING","reconciliation_status":"NOT_STARTED"}),
            ),
        };
        complete_admission(c, authorization_id, &nonce, status, &result)?;
        return Ok(json!({"status":status,"authorization_id":authorization_id,"result":result}));
    }
    if kubernetes_action {
        // Durable admission is consumed before any credential-holding target call.
        tx.commit().map_err(|_| die())?;
        let configuration = c.kubernetes.as_ref().ok_or_else(die)?;
        let deadline = timestamp(verified.expires_at())?;
        let proof = read_managed_artifact(c, authorization_id, &action).and_then(|content| {
            let mut db =
                postgres::Client::connect(&c.runtime_dsn, postgres::NoTls).map_err(|_| die())?;
            let mut tx = db.transaction().map_err(|_| die())?;
            tx.query_one(
                "SELECT set_config('veraxiv.tenant_id',$1,true)",
                &[&c.tenant_id],
            )
            .map_err(|_| die())?;
            let proof = manifest_content(c, &mut tx, &action, &content)?;
            tx.commit().map_err(|_| die())?;
            Ok(proof)
        });
        let (terminal_status, result) = match proof {
            Ok(proof) => veraxiv_execution::kubernetes_dispatch::dispatch(
                configuration,
                authorization_id,
                &action,
                deadline,
                Some(&proof),
            ),
            Err(_) => (
                "FAILED",
                json!({"target":"kubernetes","reason_code":"EVIDENCE_MISSING","reconciliation_status":"NOT_STARTED"}),
            ),
        };
        complete_admission(c, authorization_id, &nonce, terminal_status, &result)?;
        return Ok(
            json!({"status":terminal_status,"authorization_id":authorization_id,"result":result}),
        );
    }
    if cloudrun_creation_action {
        tx.commit().map_err(|_| die())?;
        // Artifact custody rechecks current consumed admission independently.
        let proof = read_managed_artifact(c, authorization_id, &action);
        let (mut status, mut result) = if proof.is_ok()
            && timestamp(verified.expires_at())? > Utc::now()
        {
            execute_private_adapter_with_peer(
                c.cloudrun_socket_path.as_deref().ok_or_else(die)?,
                c.cloudrun_socket_peer_uid.ok_or_else(die)?,
                c.cloudrun_socket_gid,
                authorization_id,
                &action,
                "/v1/execute/cloud-run-create",
                "cloud-run-create",
                Some(json!({"valid_until":verified.expires_at()})),
            )
        } else {
            (
                "FAILED",
                json!({"target":"cloud-run-create","reason_code":"EVIDENCE_MISSING","reconciliation_status":"NOT_STARTED"}),
            )
        };
        if status == "COMPLETED" {
            match veraxiv_execution::cloudrun_creation::reconcile(&action, &result, Utc::now()) {
                Ok(projected) => result = projected,
                Err(_) => {
                    status = "OUTCOME_UNKNOWN";
                    result = json!({"target":"cloud-run-create","reason_code":"OUTCOME_UNKNOWN","reconciliation_status":"INDETERMINATE"});
                }
            }
        }
        complete_admission(c, authorization_id, &nonce, status, &result)?;
        return Ok(json!({"status":status,"authorization_id":authorization_id,"result":result}));
    }
    if cloudrun_deletion_action {
        tx.commit().map_err(|_| die())?;
        let socket = c.cloudrun_socket_path.as_deref().ok_or_else(die)?;
        let (mut status, mut result) = execute_private_adapter_with_peer(
            socket,
            c.cloudrun_socket_peer_uid.ok_or_else(die)?,
            c.cloudrun_socket_gid,
            authorization_id,
            &action,
            "/v1/execute/cloud-run-delete",
            "cloud-run-delete",
            None,
        );
        if status == "COMPLETED" {
            match veraxiv_execution::cloudrun_deletion::reconcile(&action, &result, Utc::now()) {
                Ok(projected) => result = projected,
                Err(_) => {
                    status = "OUTCOME_UNKNOWN";
                    result = json!({"target":"cloud-run-delete","reason_code":"OUTCOME_UNKNOWN","reconciliation_status":"INDETERMINATE"});
                }
            }
        }
        complete_admission(c, authorization_id, &nonce, status, &result)?;
        return Ok(json!({"status":status,"authorization_id":authorization_id,"result":result}));
    }
    if cloudrun_action {
        // The durable one-use admission is consumed before the sidecar can
        // contact Cloud Run. Any runner/sidecar loss after this boundary is
        // recorded as unknown and can never trigger an automatic retry.
        tx.commit().map_err(|_| {
            eprintln!("runner admission commit failed");
            die()
        })?;
        let socket_path = c.cloudrun_socket_path.as_deref().ok_or_else(die)?;
        let (terminal_status, result) = execute_private_adapter_with_peer(
            socket_path,
            c.cloudrun_socket_peer_uid
                .unwrap_or_else(|| unsafe { libc::geteuid() }),
            c.cloudrun_socket_gid,
            authorization_id,
            &action,
            if action["action_type"] == "deploy.rollback" {
                "/v1/execute/deploy-rollback"
            } else {
                "/v1/execute/deploy-promote"
            },
            "cloud-run",
            None,
        );
        complete_admission(c, authorization_id, &nonce, terminal_status, &result)?;
        return Ok(
            json!({"status":terminal_status,"authorization_id":authorization_id,"result":result}),
        );
    }
    if github_action {
        // The durable one-use admission is consumed before the sidecar can
        // call GitHub. A lost response is terminal and is never retried here.
        tx.commit().map_err(|_| {
            eprintln!("runner admission commit failed");
            die()
        })?;
        let socket_path = c.github_socket_path.as_deref().ok_or_else(die)?;
        let (terminal_status, result) = execute_private_adapter_with_peer(
            socket_path,
            c.github_socket_peer_uid
                .unwrap_or_else(|| unsafe { libc::geteuid() }),
            c.github_socket_gid,
            authorization_id,
            &action,
            "/v1/execute/code-merge",
            "github",
            None,
        );
        complete_admission(c, authorization_id, &nonce, terminal_status, &result)?;
        return Ok(
            json!({"status":terminal_status,"authorization_id":authorization_id,"result":result}),
        );
    }
    if azure_artifact_action {
        // Only verified evidence bytes cross the private adapter boundary, and
        // only after the one-use admission is durably consumed.
        tx.commit().map_err(|_| {
            eprintln!("runner admission commit failed");
            die()
        })?;
        let content = azure_content
            .map(Ok)
            .unwrap_or_else(|| read_managed_artifact(c, authorization_id, &action));
        let content = match content {
            Ok(content) if timestamp(verified.expires_at())? > Utc::now() => content,
            _ => {
                let result = json!({"target":"azure-blob","status":"FAILED","reason_code":"ARTIFACT_CONTENT_UNAVAILABLE"});
                complete_admission(c, authorization_id, &nonce, "FAILED", &result)?;
                return Ok(
                    json!({"status":"FAILED","authorization_id":authorization_id,"result":result}),
                );
            }
        };
        let socket_path = c.azure_socket_path.as_deref().ok_or_else(die)?;
        let (terminal_status, result) = execute_private_adapter_with_peer(
            socket_path,
            c.azure_socket_peer_uid
                .unwrap_or_else(|| unsafe { libc::geteuid() }),
            c.azure_socket_gid,
            authorization_id,
            &action,
            "/v1/execute/artifact-publish",
            "azure-blob",
            Some(
                json!({"content_base64":base64::Engine::encode(&base64::engine::general_purpose::STANDARD,&content),"valid_until":verified.expires_at()}),
            ),
        );
        let (terminal_status, result) =
            project_azure_result(&action, content.len(), terminal_status, result, Utc::now());
        complete_admission(c, authorization_id, &nonce, terminal_status, &result)?;
        return Ok(
            json!({"status":terminal_status,"authorization_id":authorization_id,"result":result}),
        );
    }
    let resource = action["resource"]["id"].as_str().ok_or_else(|| {
        eprintln!("runner resource missing");
        die()
    })?;
    let digest = action["parameters"]["content_digest"]
        .as_str()
        .ok_or_else(|| {
            eprintln!("runner target digest missing");
            die()
        })?;
    let action_id = action["action_id"].as_str().ok_or_else(|| {
        eprintln!("runner action id missing");
        die()
    })?;
    let updated=tx.query_one("INSERT INTO vrx_execution.local_conformance_state(tenant_id,resource_id,content_digest,last_action_id,updated_at) VALUES($1,$2,$3,$4,clock_timestamp()) ON CONFLICT(tenant_id,resource_id) DO UPDATE SET content_digest=EXCLUDED.content_digest,last_action_id=EXCLUDED.last_action_id,updated_at=EXCLUDED.updated_at RETURNING content_digest,last_action_id,updated_at",&[&c.tenant_id,&resource,&digest,&action_id]).map_err(|_|{eprintln!("runner local target write failed");die()})?;
    let observed: String = updated.get("content_digest");
    let observed_action: String = updated.get("last_action_id");
    let result = json!({"target":"local-conformance","resource_id":resource,"desired_digest":digest,"observed_digest":observed,"action_id":observed_action,"reconciled":observed==digest&&observed_action==action_id});
    tx.query_one(
        "SELECT vrx_execution_private.complete_dispatch_admission($1,$2,$3,'COMPLETED',$4)",
        &[&c.tenant_id, &authorization_id, &nonce, &result],
    )
    .map_err(|_| {
        eprintln!("runner terminal record failed");
        die()
    })?;
    tx.commit().map_err(|_| {
        eprintln!("runner database commit failed");
        die()
    })?;
    Ok(json!({"status":"COMPLETED","authorization_id":authorization_id,"result":result}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactResponse {
    evidence_id: String,
    content_digest: String,
    content_base64: String,
}
fn read_managed_artifact(
    c: &Config,
    authorization_id: &str,
    action: &Value,
) -> Result<Vec<u8>, String> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let path = c.artifact_reader_socket_path.as_deref().ok_or_else(die)?;
    let owner = c.artifact_reader_peer_uid.ok_or_else(die)?;
    veraxiv_crypto::local_ipc::verify(path, owner, c.artifact_reader_socket_gid)
        .map_err(|_| die())?;
    let mut stream = UnixStream::connect(path).map_err(|_| die())?;
    if veraxiv_crypto::local_ipc::peer_uid(&stream).map_err(|_| die())? != owner {
        return Err(die());
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(25)))
        .map_err(|_| die())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|_| die())?;
    stream
        .write_all(
            &serde_json::to_vec(&json!({"authorization_id":authorization_id}))
                .map_err(|_| die())?,
        )
        .map_err(|_| die())?;
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(|_| die())?;
    let mut response = Vec::new();
    stream
        .take((MAX_ADAPTER_BODY + 1) as u64)
        .read_to_end(&mut response)
        .map_err(|_| die())?;
    if response.len() > MAX_ADAPTER_BODY {
        return Err(die());
    }
    // Typed serde rejects duplicate and unknown fields; the bounded byte body
    // is larger than the crypto envelope parser's independent one-MiB limit.
    let response: ArtifactResponse = serde_json::from_slice(&response).map_err(|_| die())?;
    let content = STANDARD
        .decode(&response.content_base64)
        .map_err(|_| die())?;
    let merge = action["action_type"] == "code.merge" && action["normalizer_version"] == "1.1";
    if action["action_type"] == "code.release" || merge {
        if STANDARD.encode(&content) != response.content_base64
            || content.is_empty()
            || content.len() > 262144
            || veraxiv_crypto::raw_digest(&content) != response.content_digest
        {
            return Err(die());
        }
        let mut db =
            postgres::Client::connect(&c.runtime_dsn, postgres::NoTls).map_err(|_| die())?;
        let mut tx = db.transaction().map_err(|_| die())?;
        tx.query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&c.tenant_id],
        )
        .map_err(|_| die())?;
        let query = if merge {
            "SELECT vrx_control.github_merge_proposal_digest($1,$2,$3)"
        } else {
            "SELECT vrx_control.github_release_proposal_digest($1,$2,$3)"
        };
        let proposal: String = tx
            .query_one(
                query,
                &[
                    &c.tenant_id,
                    &action["action_id"].as_str().ok_or_else(die)?,
                    &action["principal_id"].as_str().ok_or_else(die)?,
                ],
            )
            .map_err(|_| die())?
            .get(0);
        let expected = if merge {
            veraxiv_execution::github_merge_evidence::evidence_id(
                &c.tenant_id,
                action["action_id"].as_str().ok_or_else(die)?,
                &proposal,
            )
        } else {
            veraxiv_execution::github_release_evidence::evidence_id(
                &c.tenant_id,
                action["action_id"].as_str().ok_or_else(die)?,
                &proposal,
            )
        }
        .map_err(|_| die())?;
        if response.evidence_id != expected {
            return Err(die());
        }
        tx.commit().map_err(|_| die())?;
        // The final effect module independently verifies the exact stored
        // record/signatures/current authority before calling the writer.
        return Ok(content);
    }
    let kubernetes = matches!(
        action["action_type"].as_str(),
        Some("kubernetes.deployment.image.update" | "deploy.create")
    );
    let (expected_id, expected_digest) = if kubernetes {
        veraxiv_execution::kubernetes_manifest::manifest_reference(action).map_err(|_| die())?
    } else {
        (
            action["artifact_refs"][0]["id"].as_str().ok_or_else(die)?,
            action["parameters"]["content_digest"]
                .as_str()
                .ok_or_else(die)?,
        )
    };
    if STANDARD.encode(&content) != response.content_base64
        || content.len() > 4 * 1024 * 1024
        || (kubernetes && content.len() > 524_288)
        || response.content_digest != expected_digest
        || response.evidence_id != expected_id
        || veraxiv_crypto::raw_digest(&content) != response.content_digest
    {
        return Err(die());
    }
    // Independently verify public signed evidence metadata in the runner.
    let mut db = postgres::Client::connect(&c.runtime_dsn, postgres::NoTls).map_err(|_| die())?;
    let mut tx = db.transaction().map_err(|_| die())?;
    tx.query_one(
        "SELECT set_config('veraxiv.tenant_id',$1,true)",
        &[&c.tenant_id],
    )
    .map_err(|_| die())?;
    let content = if kubernetes {
        manifest_content(c, &mut tx, action, &content)?;
        content
    } else {
        artifact_content(c, &mut tx, action, Some(content))?
    };
    tx.commit().map_err(|_| die())?;
    Ok(content)
}
fn manifest_keys(
    c: &Config,
    profile: &KubernetesManifestConfig,
) -> Result<Vec<TrustedKey>, String> {
    if profile.trusted_keys.is_empty() || profile.trusted_keys.len() > 256 {
        return Err(die());
    }
    profile
        .trusted_keys
        .iter()
        .map(|key| {
            let algorithm = match key.algorithm.as_str() {
                "Ed25519" => Algorithm::Ed25519,
                "P-256" if profile.p256_enabled => Algorithm::P256,
                _ => return Err(die()),
            };
            let public_key = hex(&key.public_key_hex)?;
            if key.issuer.is_empty()
                || key.key_id.is_empty()
                || public_key == hex(&c.public_key_hex)?
                || (algorithm == Algorithm::Ed25519 && public_key.len() != 32)
                || (algorithm == Algorithm::P256 && public_key.len() != 65)
                || timestamp(&key.not_before)? >= timestamp(&key.not_after)?
            {
                return Err(die());
            }
            Ok(TrustedKey {
                tenant_id: c.tenant_id.clone(),
                issuer: key.issuer.clone(),
                kind: "evidence-record".into(),
                key_id: key.key_id.clone(),
                algorithm,
                public_key,
                not_before: timestamp(&key.not_before)?,
                not_after: timestamp(&key.not_after)?,
                retired_at: key.retired_at.as_deref().map(timestamp).transpose()?,
                invalid_from: key.invalid_from.as_deref().map(timestamp).transpose()?,
                entire_history_invalid: key.entire_history_invalid,
            })
        })
        .collect()
}
fn manifest_content(
    c: &Config,
    tx: &mut postgres::Transaction<'_>,
    action: &Value,
    content: &[u8],
) -> Result<veraxiv_execution::kubernetes_manifest::ManifestProof, String> {
    let profile = if action["action_type"] == "deploy.create" {
        c.cloudrun_creation_manifest.as_ref()
    } else {
        c.kubernetes_manifest.as_ref()
    }
    .ok_or_else(die)?;
    let (id, digest) =
        veraxiv_execution::kubernetes_manifest::manifest_reference(action).map_err(|_| die())?;
    let row=tx.query_opt("SELECT content_digest,record_digest,envelope,availability FROM vrx_evidence.records WHERE tenant_id=$1 AND evidence_id=$2",&[&c.tenant_id,&id]).map_err(|_|die())?.ok_or_else(die)?;
    if row.get::<_, String>("availability") != "AVAILABLE"
        || row.get::<_, String>("content_digest") != digest
    {
        return Err(die());
    }
    veraxiv_execution::kubernetes_manifest::verify_manifest_evidence(
        action,
        &c.tenant_id,
        content,
        row.get::<_, String>("envelope").as_bytes(),
        &row.get::<_, String>("record_digest"),
        &manifest_keys(c, profile)?,
        &profile.source,
        profile.p256_enabled,
        Utc::now(),
    )
    .map_err(|_| die())
}
fn complete_admission(
    c: &Config,
    authorization_id: &str,
    nonce: &str,
    status: &str,
    result: &Value,
) -> Result<(), String> {
    let mut db = postgres::Client::connect(&c.runtime_dsn, postgres::NoTls).map_err(|_| die())?;
    let mut tx = db.transaction().map_err(|_| die())?;
    tx.query_one(
        "SELECT set_config('veraxiv.tenant_id',$1,true)",
        &[&c.tenant_id],
    )
    .map_err(|_| die())?;
    tx.query_one(
        "SELECT vrx_execution_private.complete_dispatch_admission($1,$2,$3,$4,$5)",
        &[&c.tenant_id, &authorization_id, &nonce, &status, result],
    )
    .map_err(|_| {
        eprintln!("runner terminal record failed");
        die()
    })?;
    tx.commit().map_err(|_| die())
}

fn execute_cloudrun(
    socket_path: &str,
    authorization_id: &str,
    intent: &Value,
) -> (&'static str, Value) {
    execute_private_adapter(
        socket_path,
        authorization_id,
        intent,
        "/v1/execute/deploy-promote",
        "cloud-run",
        None,
    )
}

fn execute_github(
    socket_path: &str,
    authorization_id: &str,
    intent: &Value,
) -> (&'static str, Value) {
    execute_private_adapter(
        socket_path,
        authorization_id,
        intent,
        "/v1/execute/code-merge",
        "github",
        None,
    )
}

fn execute_azure(
    socket_path: &str,
    authorization_id: &str,
    intent: &Value,
    content: &[u8],
) -> (&'static str, Value) {
    let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, content);
    execute_private_adapter(
        socket_path,
        authorization_id,
        intent,
        "/v1/execute/artifact-publish",
        "azure-blob",
        Some(json!({"content_base64":encoded})),
    )
}

fn execute_private_adapter(
    socket_path: &str,
    authorization_id: &str,
    intent: &Value,
    route: &str,
    target: &str,
    extra: Option<Value>,
) -> (&'static str, Value) {
    execute_private_adapter_with_peer(
        socket_path,
        unsafe { libc::geteuid() },
        None,
        authorization_id,
        intent,
        route,
        target,
        extra,
    )
}

fn project_azure_result(
    action: &Value,
    content_bytes: usize,
    status: &'static str,
    result: Value,
    now: DateTime<Utc>,
) -> (&'static str, Value) {
    if status != "COMPLETED" {
        return (status, result);
    }
    if result["provider_result"]["content_bytes"].as_u64() == Some(content_bytes as u64) {
        if let Ok(projected) = veraxiv_execution::azure_publication::reconcile(action, &result, now)
        {
            return ("COMPLETED", projected);
        }
    }
    (
        "OUTCOME_UNKNOWN",
        json!({"target":"azure-blob","reason_code":"OUTCOME_UNKNOWN","reconciliation_status":"INDETERMINATE"}),
    )
}

fn execute_private_adapter_with_peer(
    socket_path: &str,
    owner: u32,
    group: Option<u32>,
    authorization_id: &str,
    intent: &Value,
    route: &str,
    target: &str,
    extra: Option<Value>,
) -> (&'static str, Value) {
    let unknown = || {
        (
            "OUTCOME_UNKNOWN",
            json!({"target":target,"status":"INDETERMINATE"}),
        )
    };
    if veraxiv_crypto::local_ipc::verify(socket_path, owner, group).is_err() {
        return unknown();
    }
    let mut stream = match UnixStream::connect(socket_path) {
        Ok(value) => value,
        Err(_) => return unknown(),
    };
    if !allowed_peer(&stream, &[owner]) {
        return unknown();
    }
    let timeout = std::time::Duration::from_secs(100);
    if stream.set_read_timeout(Some(timeout)).is_err()
        || stream.set_write_timeout(Some(timeout)).is_err()
    {
        return unknown();
    }
    let mut request_body = json!({"authorization_id":authorization_id,"intent":intent});
    if let Some(extra) = extra {
        let Some(fields) = extra.as_object() else {
            return unknown();
        };
        for (name, value) in fields {
            request_body[name] = value.clone();
        }
    }
    let body = match serde_json::to_vec(&request_body) {
        Ok(value) if value.len() <= MAX_ADAPTER_BODY => value,
        _ => return unknown(),
    };
    let request = format!(
        "POST {route} HTTP/1.1\r\nHost: local\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    if stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.write_all(&body))
        .is_err()
    {
        return unknown();
    }
    let mut response = Vec::new();
    if stream
        .take((MAX_BODY + 8192) as u64)
        .read_to_end(&mut response)
        .is_err()
        || response.len() > MAX_BODY + 8192
    {
        return unknown();
    }
    let Some(separator) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
        return unknown();
    };
    let header = match std::str::from_utf8(&response[..separator]) {
        Ok(value) => value,
        Err(_) => return unknown(),
    };
    let mut lines = header.split("\r\n");
    let Some(status_line) = lines.next() else {
        return unknown();
    };
    let status_code = status_line
        .split_ascii_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok());
    let mut content_length = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return unknown();
        };
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return unknown();
            }
            content_length = value.trim().parse::<usize>().ok();
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return unknown();
        }
    }
    let body = &response[separator + 4..];
    if content_length != Some(body.len()) {
        return unknown();
    }
    let value: Value = match veraxiv_crypto::parse(body) {
        Ok(value) => value,
        Err(_) => return unknown(),
    };
    match (status_code, value["status"].as_str()) {
        (Some(200), Some("COMPLETED")) => (
            "COMPLETED",
            json!({"target":target,"provider_result":value["result"]}),
        ),
        (_, Some("FAILED")) => (
            "FAILED",
            json!({"target":target,"reason_code":value["error"]}),
        ),
        (_, Some("OUTCOME_UNKNOWN")) => unknown(),
        _ => unknown(),
    }
}

fn response(s: &mut UnixStream, code: u16, value: &Value) {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let reason = if code == 200 {
        "OK"
    } else if code == 403 {
        "Forbidden"
    } else {
        "Conflict"
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        body.len()
    );
    let _ = s
        .write_all(head.as_bytes())
        .and_then(|_| s.write_all(&body));
}
fn acquire_runner_lease(c: &Config) -> Result<postgres::Client, String> {
    let mut lease = postgres::Client::connect(&c.runtime_dsn, postgres::NoTls).map_err(|_| {
        eprintln!("runner lease database connect failed");
        die()
    })?;
    lease
        .query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,false)",
            &[&c.tenant_id],
        )
        .map_err(|_| die())?;
    let digest = veraxiv_crypto::raw_digest(c.tenant_id.as_bytes());
    let advisory_key = u64::from_str_radix(&digest[7..23], 16).map_err(|_| die())? as i64;
    let acquired: bool = lease
        .query_one("SELECT pg_try_advisory_lock($1)", &[&advisory_key])
        .map_err(|_| die())?
        .get(0);
    if !acquired {
        eprintln!("runner tenant lease is already held");
        return Err(die());
    }
    let recovered: i64 = lease
        .query_one(
            "SELECT vrx_execution_private.recover_consumed_admissions($1)",
            &[&c.tenant_id],
        )
        .map_err(|_| {
            eprintln!("runner consumed-admission recovery failed");
            die()
        })?
        .get(0);
    if recovered > 0 {
        eprintln!("runner recovered {recovered} consumed admissions as outcome unknown");
    }
    Ok(lease)
}
fn run() -> Result<(), String> {
    let p = env::args().nth(1).ok_or_else(die)?;
    if env::args().nth(2).is_some() {
        return Err(die());
    }
    let c = config(&p).map_err(|_| {
        eprintln!("runner config rejected");
        die()
    })?;
    // Keep this session open while serving. A successor can recover stale
    // CONSUMED rows only after PostgreSQL confirms the previous process exited.
    let _runner_lease = if c.dispatch_enabled {
        Some(acquire_runner_lease(&c)?)
    } else {
        None
    };
    let listener =
        veraxiv_crypto::local_ipc::bind(&c.socket_path, unsafe { libc::geteuid() }, c.socket_gid)
            .map_err(|e| {
            eprintln!("runner socket bind failed: {}", e.kind());
            die()
        })?;
    for mut s in listener.incoming().flatten() {
        let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
        if !allowed_peer(&s, &c.allowed_uids) {
            response(&mut s, 403, &json!({"error":"request_denied"}));
            continue;
        }
        let parsed = read_request(&mut s);
        if let Ok(request) = &parsed {
            if request.path == "/v1/dispatch-secret" {
                let result = (|| {
                    let secret = c.application_secret.as_ref().ok_or_else(die)?;
                    if !c.dispatch_enabled
                        || veraxiv_crypto::local_ipc::peer_uid(&s).ok() != Some(secret.gateway_uid)
                    {
                        return Err(die());
                    }
                    let object = request.body.as_object().ok_or_else(die)?;
                    if object.len() != 1 {
                        return Err(die());
                    }
                    let id = request.body["authorization_id"]
                        .as_str()
                        .filter(|id| {
                            !id.is_empty()
                                && id.len() <= 128
                                && id
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                        })
                        .ok_or_else(die)?;
                    veraxiv_execution::application_secret_dispatch::dispatch(
                        &c.runtime_dsn,
                        &c.tenant_id,
                        secret,
                        &authorization_key(&c)?,
                        id,
                    )
                    .map_err(|_| die())
                })();
                match result {
                    Ok((packet, deadline)) => {
                        let _ = veraxiv_evidence::application_secret_transport::send_http(
                            &mut s, &packet, deadline,
                        );
                    }
                    Err(_) => response(&mut s, 409, &json!({"error":"request_denied"})),
                }
                continue;
            }
        }
        let request = parsed.and_then(|request| match request.path.as_str() {
            "/v1/dispatch" => {
                if !c.dispatch_enabled {
                    return Err(die());
                }
                let object = request.body.as_object().ok_or_else(die)?;
                if object.len() != 1 || !object.contains_key("authorization_id") {
                    return Err(die());
                }
                let id = request.body["authorization_id"].as_str().ok_or_else(die)?;
                if id.is_empty()
                    || id.len() > 128
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
                {
                    return Err(die());
                }
                dispatch(&c, id)
            }
            "/v1/normalize/postgres" => normalize_postgres(&c, &request.body),
            "/v1/review/postgres-payload" => review_postgres_payload(&c, &request.body),
            "/v1/health/target" => Ok(postgres_health(&c, &request.body)),
            _ => Err(die()),
        });
        match request {
            Ok(v) => response(&mut s, 200, &v),
            Err(error) => {
                eprintln!("runner request rejected: {error}");
                response(&mut s, 409, &json!({"error":"request_denied"}))
            }
        }
    }
    Ok(())
}
fn main() {
    if run().is_err() {
        eprintln!("runner startup failed");
        std::process::exit(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runner_authorization_custody_legacy_key_remains_ed25519() {
        let (c, _) = manifest_profile();
        let key = authorization_key(&c).unwrap();
        assert_eq!(key.algorithm, Algorithm::Ed25519);
        assert_eq!(key.kind, "execution-authorization");
    }
    #[test]
    fn runner_authorization_custody_p256_requires_explicit_enablement() {
        let (mut c, _) = manifest_profile();
        let secret = p256::ecdsa::SigningKey::from_bytes((&[89u8; 32]).into()).unwrap();
        c.public_key_hex = hex(secret.verifying_key().to_encoded_point(false).as_bytes());
        c.authorization_algorithm = "P256".into();
        assert!(authorization_key(&c).is_err());
        c.authorization_p256_enabled = true;
        assert_eq!(authorization_key(&c).unwrap().algorithm, Algorithm::P256);
        c.authorization_algorithm = "P-256".into();
        assert_eq!(authorization_key(&c).unwrap().algorithm, Algorithm::P256);
    }
    #[test]
    fn runner_authorization_custody_wrong_key_size_or_curve_point_refuses() {
        let (mut c, _) = manifest_profile();
        c.public_key_hex = "00".repeat(31);
        assert!(authorization_key(&c).is_err());
        c.authorization_algorithm = "P256".into();
        c.authorization_p256_enabled = true;
        c.public_key_hex = "00".repeat(65);
        assert!(authorization_key(&c).is_err());
    }
    #[test]
    fn runner_authorization_custody_preserves_retirement_and_history_invalidation() {
        let (mut c, _) = manifest_profile();
        c.authorization_retired_at = Some("2026-10-13T00:00:00Z".into());
        c.authorization_invalid_from = Some("2026-10-12T00:00:00Z".into());
        c.authorization_entire_history_invalid = true;
        let key = authorization_key(&c).unwrap();
        assert_eq!(
            key.retired_at,
            Some(timestamp("2026-10-13T00:00:00Z").unwrap())
        );
        assert!(key.invalid_from.is_some());
        assert!(key.entire_history_invalid);
    }
    #[test]
    fn runner_authorization_custody_unknown_algorithm_and_bad_history_refuses() {
        let (mut c, _) = manifest_profile();
        c.authorization_algorithm = "invented".into();
        assert!(authorization_key(&c).is_err());
        c.authorization_algorithm = "Ed25519".into();
        c.authorization_retired_at = Some("not-a-time".into());
        assert!(authorization_key(&c).is_err());
    }
    use std::{fs, os::unix::fs::PermissionsExt};
    use veraxiv_postgres_adapter::MutationPayloadResolver;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
    fn manifest_profile() -> (Config, KubernetesManifestConfig) {
        let root = ed25519_dalek::SigningKey::from_bytes(&[111; 32])
            .verifying_key()
            .to_bytes();
        let evidence = ed25519_dalek::SigningKey::from_bytes(&[112; 32])
            .verifying_key()
            .to_bytes();
        let config=serde_json::from_value(json!({"socket_path":"/run/native/runner.sock","runtime_dsn":"host=/run/database dbname=postgres user=vrx_identity_runtime","tenant_id":"tenant-a","allowed_uids":[21009],"issuer":"execution-root","key_id":"execution-key","public_key_hex":hex(&root),"not_before":"2026-01-01T00:00:00Z","not_after":"2030-01-01T00:00:00Z"})).unwrap();
        let profile=serde_json::from_value(json!({"source":{"source_id":"registry-source","collector_identity":"registry-collector","maximum_age_seconds":120},"trusted_keys":[{"issuer":"manifest-custodian","key_id":"manifest-key","algorithm":"Ed25519","public_key_hex":hex(&evidence),"not_before":"2026-01-01T00:00:00Z","not_after":"2030-01-01T00:00:00Z"}]})).unwrap();
        (config, profile)
    }
    #[test]
    fn kubernetes_manifest_profile_pins_independent_evidence_key_purpose() {
        let (config, profile) = manifest_profile();
        let keys = manifest_keys(&config, &profile).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].kind, "evidence-record");
        assert_eq!(keys[0].tenant_id, "tenant-a");
        assert_ne!(
            keys[0].public_key,
            super::hex(&config.public_key_hex).unwrap()
        );
    }
    #[test]
    fn kubernetes_manifest_profile_empty_or_unknown_key_refuses() {
        let (config, mut profile) = manifest_profile();
        profile.trusted_keys[0].algorithm = "model-decided".into();
        assert!(manifest_keys(&config, &profile).is_err());
        profile.trusted_keys.clear();
        assert!(manifest_keys(&config, &profile).is_err());
    }
    #[test]
    fn kubernetes_manifest_profile_cross_purpose_key_reuse_refuses_hex_case_alias() {
        let (config, mut profile) = manifest_profile();
        profile.trusted_keys[0].public_key_hex = config.public_key_hex.to_uppercase();
        assert!(manifest_keys(&config, &profile).is_err());
    }
    #[test]
    fn kubernetes_manifest_profile_disabled_p256_or_wrong_key_size_refuses() {
        let (config, mut profile) = manifest_profile();
        profile.trusted_keys[0].algorithm = "P-256".into();
        profile.trusted_keys[0].public_key_hex = "00".repeat(65);
        assert!(manifest_keys(&config, &profile).is_err());
        profile.p256_enabled = true;
        profile.trusted_keys[0].public_key_hex = "00".repeat(32);
        assert!(manifest_keys(&config, &profile).is_err());
    }
    #[test]
    fn kubernetes_manifest_profile_invalid_history_intervals_refuse() {
        let (config, mut profile) = manifest_profile();
        profile.trusted_keys[0].not_after = profile.trusted_keys[0].not_before.clone();
        assert!(manifest_keys(&config, &profile).is_err());
        profile.trusted_keys[0].not_after = "2030-01-01T00:00:00Z".into();
        profile.trusted_keys[0].invalid_from = Some("invalid-time".into());
        assert!(manifest_keys(&config, &profile).is_err());
    }

    #[test]
    fn azure_artifact_binding_requires_fixed_target_and_single_digest_bound_evidence_ref() {
        let config = Config {
            application_secret: None,
            github_release: None,
            github_managed_merge: None,
            socket_path: "/run/veraxiv/runner.sock".into(),
            socket_gid: None,
            runtime_dsn: String::new(),
            tenant_id: "tenant-a".into(),
            allowed_uids: vec![unsafe { libc::geteuid() }],
            dispatch_enabled: true,
            postgres_sql_review_enabled: false,
            local_conformance_enabled: true,
            issuer: "issuer".into(),
            key_id: "key".into(),
            public_key_hex: "00".repeat(32),
            not_before: "2026-01-01T00:00:00Z".into(),
            not_after: "2030-01-01T00:00:00Z".into(),
            authorization_algorithm: "Ed25519".into(),
            authorization_p256_enabled: false,
            authorization_retired_at: None,
            authorization_invalid_from: None,
            authorization_entire_history_invalid: false,
            postgres: None,
            cloudrun_socket_path: None,
            cloudrun_socket_peer_uid: None,
            cloudrun_socket_gid: None,
            cloudrun: None,
            cloudrun_creation: None,
            cloudrun_creation_manifest: None,
            kubernetes: None,
            kubernetes_manifest: None,
            github_socket_path: None,
            github_socket_peer_uid: None,
            github_socket_gid: None,
            github: None,
            azure_socket_path: Some("/run/veraxiv/azure.sock".into()),
            azure_socket_peer_uid: None,
            azure_socket_gid: None,
            azure_artifact: Some(AzureArtifactConfig {
                account: "veraxivtest".into(),
                container: "releases".into(),
                environment: "sandbox".into(),
                object_directory: "/var/lib/veraxiv/evidence".into(),
                key_provider_path: "/etc/veraxiv/evidence-keys".into(),
                trusted_keys: vec![],
                p256_enabled: false,
            }),
            artifact_reader_socket_path: None,
            artifact_reader_peer_uid: None,
            artifact_reader_socket_gid: None,
        };
        let digest = format!("sha256:{}", "a".repeat(64));
        let binding = (
            "azure-blob-publish".into(),
            "1.0".into(),
            "veraxiv-azure-blob-adapter".into(),
        );
        let mut action = json!({
            "action_type":"artifact.publish",
            "normalizer_id":"azure-blob-publish",
            "normalizer_version":"1.0",
            "resource":{"provider":"azure","type":"blob_container","account":"veraxivtest","container":"releases","environment":"sandbox"},
            "parameters":{"content_digest":digest},
            "artifact_refs":[{"id":"evidence-1","digest":digest}]
        });
        assert!(artifact_publish_binding_matches(&config, &binding, &action));
        action["artifact_refs"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":"evidence-2","digest":digest}));
        assert!(!artifact_publish_binding_matches(
            &config, &binding, &action
        ));
        action["artifact_refs"] =
            json!([{"id":"evidence-1","digest":format!("sha256:{}", "b".repeat(64))}]);
        assert!(!artifact_publish_binding_matches(
            &config, &binding, &action
        ));
        action["artifact_refs"] = json!([{"id":"evidence-1","digest":digest}]);
        action["resource"]["container"] = json!("other-container");
        assert!(!artifact_publish_binding_matches(
            &config, &binding, &action
        ));
    }

    #[test]
    fn cloudrun_dispatch_uses_private_sidecar_and_preserves_terminal_result() {
        let mut random = [0_u8; 16];
        getrandom::getrandom(&mut random).unwrap();
        let root = std::path::Path::new("/tmp").join(format!("vc-{}", hex(&random)));
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let root = fs::canonicalize(&root).unwrap();
        let socket_path = root.join("adapter.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)).unwrap();

        let action = json!({
            "action_type":"deploy.promote",
            "resource":{"provider":"gcp","type":"cloud_run_service","project":"sandbox-a","region":"us-central1","service":"api","environment":"staging"},
            "parameters":{"revision":"api-00012","image_digest":format!("sha256:{}", "a".repeat(64))}
        });
        let expected_action = action.clone();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
                assert!(request.len() < 8192);
            }
            let header = String::from_utf8(request).unwrap();
            let length = header
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .unwrap();
            let mut body = vec![0_u8; length];
            stream.read_exact(&mut body).unwrap();
            let envelope: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(envelope["authorization_id"], "authorization-1");
            assert_eq!(envelope["intent"], expected_action);
            let response_body = serde_json::to_vec(&json!({
                "status":"COMPLETED",
                "result":{"revision":"api-00012","image_digest":format!("sha256:{}", "a".repeat(64)),"traffic":[{"revision":"api-00012","percent":100}]}
            })).unwrap();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response_body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.write_all(&response_body).unwrap();
        });

        let (status, result) =
            execute_cloudrun(socket_path.to_str().unwrap(), "authorization-1", &action);
        server.join().unwrap();
        assert_eq!(status, "COMPLETED");
        assert_eq!(result["target"], "cloud-run");
        assert_eq!(result["provider_result"]["revision"], "api-00012");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn creation_private_dispatch_preserves_intent_and_original_admission_deadline() {
        let mut random = [0_u8; 16];
        getrandom::getrandom(&mut random).unwrap();
        let root = std::path::Path::new("/tmp").join(format!("vcc-{}", hex(&random)));
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let root = fs::canonicalize(&root).unwrap();
        let socket_path = root.join("adapter.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)).unwrap();

        let action = json!({
            "action_type":"deploy.create",
            "resource":{"provider":"gcp","type":"cloud_run_service","project":"sandbox-a","region":"us-central1","service":"api","environment":"staging"},
            "parameters":{"revision":"api-00012","image_digest":format!("sha256:{}", "a".repeat(64))}
        });
        let expected_action = action.clone();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
                assert!(request.len() < 8192);
            }
            let header = String::from_utf8(request).unwrap();
            let length = header
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .unwrap();
            let mut body = vec![0_u8; length];
            stream.read_exact(&mut body).unwrap();
            let envelope: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(envelope["authorization_id"], "authorization-1");
            assert!(header.starts_with("POST /v1/execute/cloud-run-create HTTP/1.1"));
            assert_eq!(envelope["intent"], expected_action);
            assert_eq!(envelope["valid_until"], "2026-10-15T00:00:30.000Z");
            let response_body = serde_json::to_vec(&json!({
                "status":"COMPLETED",
                "result":{"revision":"api-00012","image_digest":format!("sha256:{}", "a".repeat(64)),"traffic":[{"revision":"api-00012","percent":100}]}
            })).unwrap();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response_body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.write_all(&response_body).unwrap();
        });

        let (status, result) = execute_private_adapter_with_peer(
            socket_path.to_str().unwrap(),
            unsafe { libc::geteuid() },
            None,
            "authorization-1",
            &action,
            "/v1/execute/cloud-run-create",
            "cloud-run-create",
            Some(json!({"valid_until":"2026-10-15T00:00:30.000Z"})),
        );
        server.join().unwrap();
        assert_eq!(status, "COMPLETED");
        assert_eq!(result["target"], "cloud-run-create");
        assert_eq!(result["provider_result"]["revision"], "api-00012");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn github_dispatch_uses_private_sidecar_and_preserves_terminal_result() {
        let mut random = [0_u8; 16];
        getrandom::getrandom(&mut random).unwrap();
        let root = std::path::Path::new("/tmp").join(format!("vg-{}", hex(&random)));
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let root = fs::canonicalize(&root).unwrap();
        let socket_path = root.join("adapter.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)).unwrap();

        let action = json!({
            "action_type":"code.merge",
            "resource":{"provider":"github","type":"pull_request","owner":"veraxiv","repository":"platform","pr_number":42,"base_branch":"main"},
            "parameters":{"head_commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","merge_method":"squash"},
            "task_refs":[{"id":"VRX-814","digest":format!("sha256:{}", "c".repeat(64))}]
        });
        let expected_action = action.clone();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
                assert!(request.len() < 8192);
            }
            let header = String::from_utf8(request).unwrap();
            assert!(header.starts_with("POST /v1/execute/code-merge HTTP/1.1\r\n"));
            let length = header
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .unwrap();
            let mut body = vec![0_u8; length];
            stream.read_exact(&mut body).unwrap();
            let envelope: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(envelope["authorization_id"], "authorization-2");
            assert_eq!(envelope["intent"], expected_action);
            let response_body = serde_json::to_vec(&json!({
                "status":"COMPLETED",
                "result":{"merged":true,"merged_head_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
            }))
            .unwrap();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response_body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.write_all(&response_body).unwrap();
        });

        let (status, result) =
            execute_github(socket_path.to_str().unwrap(), "authorization-2", &action);
        server.join().unwrap();
        assert_eq!(status, "COMPLETED");
        assert_eq!(result["target"], "github");
        assert_eq!(result["provider_result"]["merged"], true);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn github_dispatch_requires_exact_configured_repository_and_bound_task_facts() {
        let config = Config {
            application_secret: None,
            github_release: None,
            github_managed_merge: None,
            socket_path: "/run/veraxiv/runner.sock".into(),
            socket_gid: None,
            runtime_dsn: String::new(),
            tenant_id: "tenant-a".into(),
            allowed_uids: vec![unsafe { libc::geteuid() }],
            dispatch_enabled: true,
            postgres_sql_review_enabled: false,
            local_conformance_enabled: true,
            issuer: "issuer".into(),
            key_id: "key".into(),
            public_key_hex: "00".repeat(32),
            not_before: "2026-01-01T00:00:00Z".into(),
            not_after: "2030-01-01T00:00:00Z".into(),
            authorization_algorithm: "Ed25519".into(),
            authorization_p256_enabled: false,
            authorization_retired_at: None,
            authorization_invalid_from: None,
            authorization_entire_history_invalid: false,
            postgres: None,
            cloudrun_socket_path: None,
            cloudrun_socket_peer_uid: None,
            cloudrun_socket_gid: None,
            cloudrun: None,
            cloudrun_creation: None,
            cloudrun_creation_manifest: None,
            kubernetes: None,
            kubernetes_manifest: None,
            github_socket_path: Some("/run/veraxiv/github.sock".into()),
            github_socket_peer_uid: None,
            github_socket_gid: None,
            azure_socket_path: None,
            azure_socket_peer_uid: None,
            azure_socket_gid: None,
            azure_artifact: None,
            artifact_reader_socket_path: None,
            artifact_reader_peer_uid: None,
            artifact_reader_socket_gid: None,
            github: Some(GitHubTargetConfig {
                owner: "veraxiv".into(),
                repository: "platform".into(),
            }),
        };
        let binding = (
            "github-merge".into(),
            "1.0".into(),
            "veraxiv-github-adapter".into(),
        );
        let action = json!({
            "action_type":"code.merge",
            "resource":{"provider":"github","type":"pull_request","owner":"veraxiv","repository":"platform","pr_number":42,"base_branch":"main"},
            "parameters":{"head_commit":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","merge_method":"squash"},
            "task_refs":[{"id":"VRX-814","digest":format!("sha256:{}", "c".repeat(64))}]
        });
        assert!(github_binding_matches(&config, &binding, &action));

        let mut substituted = action.clone();
        substituted["resource"]["repository"] = json!("attacker-repo");
        assert!(!github_binding_matches(&config, &binding, &substituted));
        let mut missing_task = action.clone();
        missing_task["task_refs"] = json!([]);
        assert!(!github_binding_matches(&config, &binding, &missing_task));
        let mut changed_head = action.clone();
        changed_head["parameters"]["head_commit"] = json!("not-a-commit");
        assert!(!github_binding_matches(&config, &binding, &changed_head));
        let mut wrong_audience = binding.clone();
        wrong_audience.2 = "adapter:local".into();
        assert!(!github_binding_matches(&config, &wrong_audience, &action));
    }

    #[test]
    fn postgres_runner_normalizes_from_trusted_identity_and_stages_encrypted_request() {
        let dsn =
            env::var("S18_POSTGRES_DSN").expect("S18 acceptance supplies disposable PostgreSQL");
        let mut target = postgres::Client::connect(&dsn, postgres::NoTls).unwrap();
        target
            .batch_execute("DROP SCHEMA IF EXISTS app CASCADE; CREATE SCHEMA app; CREATE TABLE app.sessions(id integer PRIMARY KEY, tenant_id text NOT NULL); INSERT INTO app.sessions VALUES (1,'tenant-a'),(2,'tenant-b')")
            .unwrap();

        let mut random = [0_u8; 16];
        getrandom::getrandom(&mut random).unwrap();
        let root = std::env::temp_dir().join(format!("veraxiv-s18-runner-{}", hex(&random)));
        let key_directory = root.join("keys");
        let payload_root = root.join("payloads");
        fs::create_dir_all(&key_directory).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&key_directory, fs::Permissions::from_mode(0o700)).unwrap();
        let tenant_hash = veraxiv_crypto::raw_digest(b"tenant-a")
            .strip_prefix("sha256:")
            .unwrap()
            .to_owned();
        let key_path = key_directory.join(format!("tenant-{tenant_hash}.key"));
        fs::write(&key_path, [0x57; 32]).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

        let mut config = Config {
            application_secret: None,
            github_release: None,
            github_managed_merge: None,
            socket_path: root.join("runner.sock").display().to_string(),
            socket_gid: None,
            runtime_dsn: dsn.clone(),
            tenant_id: "tenant-a".into(),
            allowed_uids: vec![unsafe { libc::geteuid() }],
            dispatch_enabled: false,
            postgres_sql_review_enabled: false,
            local_conformance_enabled: true,
            issuer: "execution-issuer".into(),
            key_id: "execution-key".into(),
            public_key_hex: "00".repeat(32),
            not_before: "2026-01-01T00:00:00Z".into(),
            not_after: "2030-01-01T00:00:00Z".into(),
            authorization_algorithm: "Ed25519".into(),
            authorization_p256_enabled: false,
            authorization_retired_at: None,
            authorization_invalid_from: None,
            authorization_entire_history_invalid: false,
            cloudrun_socket_path: None,
            cloudrun_socket_peer_uid: None,
            cloudrun_socket_gid: None,
            cloudrun: None,
            cloudrun_creation: None,
            cloudrun_creation_manifest: None,
            kubernetes: None,
            kubernetes_manifest: None,
            github_socket_path: None,
            github_socket_peer_uid: None,
            github_socket_gid: None,
            github: None,
            azure_socket_path: None,
            azure_socket_peer_uid: None,
            azure_socket_gid: None,
            azure_artifact: None,
            artifact_reader_socket_path: None,
            artifact_reader_peer_uid: None,
            artifact_reader_socket_gid: None,
            postgres: Some(PostgresTargetConfig {
                runtime_configuration: None,
                connection_config: dsn,
                database: "veraxiv_s18_test".into(),
                environment: "staging".into(),
                organization_id: "org-a".into(),
                payload_root: payload_root.display().to_string(),
                key_provider_path: key_directory.display().to_string(),
            }),
        };
        let sql = "DELETE FROM app.sessions WHERE tenant_id = 'tenant-a'";
        let digest = format!("sha256:{}", "a".repeat(64));
        let task = json!([{"id":"task-a","digest":digest}]);
        let body = json!({
            "action_id":"action-s18-runner",
            "idempotency_key":"idem-s18-runner",
            "native_request":{"sql":sql},
            "organization_id":"org-a",
            "principal_id":"agent-a",
            "agent_id":"agent-runtime",
            "agent_instance_id":"instance-a",
            "delegation_chain":[{"id":"grant-a","digest":digest}],
            "task_refs":task,
            "artifact_refs":[],
            "context_refs":[]
        });
        let response = normalize_postgres(&config, &body).unwrap();
        let intent = &response["action_intent"];
        assert_eq!(intent["tenant_id"], "tenant-a");
        assert_eq!(intent["organization_id"], "org-a");
        assert_eq!(intent["principal_id"], "agent-a");
        assert_eq!(intent["action_type"], "database.write");
        assert_eq!(intent["normalizer_id"], "postgres-destructive-sql");
        assert_eq!(
            intent["parameters"]["target_state_digest"]
                .as_str()
                .unwrap()
                .len(),
            71
        );
        let request_digest = intent["parameters"]["request_digest"].as_str().unwrap();
        let (adapter, payloads) = postgres_adapter(&config).unwrap();
        drop(adapter);
        assert_eq!(
            payloads
                .resolve("action-s18-runner", request_digest)
                .unwrap(),
            sql.as_bytes()
        );
        let persisted = fs::read_dir(&payload_root)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let ciphertext = fs::read(persisted.path()).unwrap();
        assert!(
            !ciphertext
                .windows(sql.len())
                .any(|window| window == sql.as_bytes())
        );
        let read_request = json!({"schema_version":"1.0","intent":intent});
        assert!(review_postgres_payload(&config, &read_request).is_err());
        println!("SQL custody route case: unconfigured disclosure route refuses");
        config.postgres_sql_review_enabled = true;
        let reviewed = review_postgres_payload(&config, &read_request).unwrap();
        assert_eq!(reviewed["authorization"], "NONE");
        assert_eq!(reviewed["request_digest"], request_digest);
        assert_eq!(reviewed["predicate"], "tenant_id = 'tenant-a'");
        println!("SQL custody route case: enabled exact encrypted request projection passed");
        for field in [
            "tenant",
            "organization",
            "database",
            "environment",
            "normalizer",
        ] {
            let mut changed = read_request.clone();
            match field {
                "tenant" => changed["intent"]["tenant_id"] = json!("tenant-b"),
                "organization" => changed["intent"]["organization_id"] = json!("org-b"),
                "database" => changed["intent"]["resource"]["database"] = json!("other_database"),
                "environment" => changed["intent"]["resource"]["environment"] = json!("production"),
                _ => changed["intent"]["normalizer_id"] = json!("other-normalizer"),
            }
            assert!(review_postgres_payload(&config, &changed).is_err());
        }
        println!(
            "SQL custody route case: fixed tenant/org/database/environment/normalizer pins refuse substitution"
        );
        let mut changed = read_request.clone();
        changed["intent"]["parameters"]["request_digest"] =
            json!(format!("sha256:{}", "f".repeat(64)));
        assert!(review_postgres_payload(&config, &changed).is_err());
        println!("SQL custody route case: unavailable exact digest refuses");
        let mut changed = read_request.clone();
        changed["tenant_id"] = json!("tenant-a");
        assert!(review_postgres_payload(&config, &changed).is_err());
        println!(
            "SQL custody route case: caller identity additions refuse in the private wire contract"
        );
        // Read custody needs neither a target connection nor a target credential.
        config.postgres.as_mut().unwrap().connection_config = "invalid connection string".into();
        assert_eq!(
            review_postgres_payload(&config, &read_request).unwrap(),
            reviewed
        );
        println!("SQL custody route case: disclosure never opens the target database credential");
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod application_secret_http_tests {
    use super::*;
    use std::net::Shutdown;
    fn frame(path: &str, extra: &str, body: &str) -> Vec<u8> {
        format!("POST {path} HTTP/1.1\r\nHost: local\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}",body.len()).into_bytes()
    }
    fn parse(bytes: &[u8]) -> Result<RunnerRequest, String> {
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        sender.write_all(bytes).unwrap();
        sender.shutdown(Shutdown::Write).unwrap();
        read_request(&mut receiver)
    }
    #[test]
    fn application_secret_http_accepts_actual_native_metadata_sender() {
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        veraxiv_evidence::application_secret_transport::request_http(
            &mut sender,
            "authorization-a",
            std::time::Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        let parsed = read_request(&mut receiver).unwrap();
        assert_eq!(parsed.path, "/v1/dispatch-secret");
        assert_eq!(parsed.body, json!({"authorization_id":"authorization-a"}));
    }
    #[test]
    fn application_secret_http_refuses_alias_query_and_other_paths() {
        for path in [
            "/v1/dispatch-secret/",
            "/v1/dispatch-secret?tenant=other",
            "/v1/read-secret",
            "/v1/dispatch-secret/other",
        ] {
            assert!(
                parse(&frame(
                    path,
                    "Content-Type: application/json\r\n",
                    "{\"authorization_id\":\"authorization-a\"}"
                ))
                .is_err()
            );
        }
    }
    #[test]
    fn application_secret_http_requires_one_exact_json_content_type() {
        for header in [
            "",
            "Content-Type: text/plain\r\n",
            "Content-Type: application/json\r\nContent-Type: application/json\r\n",
        ] {
            assert!(
                parse(&frame(
                    "/v1/dispatch-secret",
                    header,
                    "{\"authorization_id\":\"authorization-a\"}"
                ))
                .is_err()
            );
        }
    }
    #[test]
    fn application_secret_http_refuses_duplicate_json_truncation_or_method_substitution() {
        let good = frame(
            "/v1/dispatch-secret",
            "Content-Type: application/json\r\n",
            "{\"authorization_id\":\"authorization-a\"}",
        );
        let mut truncated = good.clone();
        truncated.pop();
        assert!(parse(&truncated).is_err());
        let get = String::from_utf8(good)
            .unwrap()
            .replacen("POST ", "GET ", 1);
        assert!(parse(get.as_bytes()).is_err());
        assert!(
            parse(&frame(
                "/v1/dispatch-secret",
                "Content-Type: application/json\r\n",
                "{\"authorization_id\":\"a\",\"authorization_id\":\"b\"}"
            ))
            .is_err()
        );
    }
    #[test]
    fn application_secret_http_keeps_existing_private_dispatch_framing() {
        assert!(parse(&frame("/v1/dispatch", "", "{}")).is_ok());
    }
}

#[cfg(test)]
mod release_binding_tests {
    use super::*;
    fn fixture() -> (Config, Value, (String, String, String), DateTime<Utc>) {
        let profile: Value = serde_json::from_str(include_str!(
            "../../../../tests/product/fixtures/github-new-release-source-profile.json"
        ))
        .unwrap();
        let action = serde_json::from_str(include_str!(
            "../../../../tests/product/fixtures/github-new-release-intent.json"
        ))
        .unwrap();
        // Pure target binding, not a configured authority or separate peer proof.
        let config=serde_json::from_value(json!({"socket_path":"/run/native/runner.sock","runtime_dsn":"host=/run/veraxiv-postgres user=vrx_identity_runtime dbname=veraxiv","tenant_id":"tenant-a","allowed_uids":[21003],"issuer":"gateway","key_id":"authorization-key","public_key_hex":"a".repeat(64),"not_before":"2026-01-01T00:00:00Z","not_after":"2030-01-01T00:00:00Z","artifact_reader_socket_path":"/run/custodian/reader.sock","artifact_reader_peer_uid":21040,"artifact_reader_socket_gid":21041,"github_release":{"source":{"profile":profile,"source":{"issuer":"release-issuer","key_id":"release-key","source_id":"release-source","collector_identity":"release-collector","maximum_ttl_seconds":60},"configuration":{"profile_path":"/private/profile.json","trust_path":"/private/trust.json"}},"writer":{"socket_path":"/run/release-writer/api.sock","owner_uid":21036,"socket_gid":21037},"observer":{"socket_path":"/run/release-observer/api.sock","owner_uid":21038,"socket_gid":21039},"decision_keys":[],"evidence_keys":[]}})).unwrap();
        (
            config,
            action,
            (
                "github-new-release-tag".into(),
                "1.0".into(),
                "veraxiv-github-release-adapter".into(),
            ),
            DateTime::parse_from_rfc3339("2026-10-15T12:00:02Z")
                .unwrap()
                .with_timezone(&Utc),
        )
    }
    #[test]
    fn release_binding_requires_explicit_source_and_exact_adapter_audience() {
        let (c, a, b, n) = fixture();
        assert!(release_binding_matches(&c, &b, &a, n));
        let (mut c, a, b, n) = fixture();
        c.github_release = None;
        assert!(!release_binding_matches(&c, &b, &a, n));
    }
    #[test]
    fn release_binding_requires_separate_custodian_endpoint_metadata() {
        for field in ["path", "uid", "gid"] {
            let (mut c, a, b, n) = fixture();
            match field {
                "path" => c.artifact_reader_socket_path = None,
                "uid" => c.artifact_reader_peer_uid = None,
                _ => c.artifact_reader_socket_gid = None,
            };
            assert!(!release_binding_matches(&c, &b, &a, n));
        }
    }
    #[test]
    fn release_binding_refuses_repository_id_target_environment_or_source_substitution() {
        for path in [
            "/resource/repository",
            "/resource/repository_id",
            "/resource/repository_node_id",
            "/resource/base_branch",
            "/resource/environment",
            "/parameters/source_configuration_reference",
        ] {
            let (c, mut a, b, n) = fixture();
            *a.pointer_mut(path).unwrap() = json!("other");
            assert!(!release_binding_matches(&c, &b, &a, n), "{path}");
        }
    }
    #[test]
    fn release_binding_has_no_legacy_merge_update_or_delete_fallback() {
        for field in [0, 1, 2] {
            let (c, a, mut b, n) = fixture();
            match field {
                0 => b.0 = "github-merge".into(),
                1 => b.1 = "2.0".into(),
                _ => b.2 = "veraxiv-github-adapter".into(),
            };
            assert!(!release_binding_matches(&c, &b, &a, n));
        }
        let (c, mut a, b, n) = fixture();
        a["parameters"]["operation"] = json!("UPDATE_EXISTING_TAG");
        assert!(!release_binding_matches(&c, &b, &a, n));
    }
    #[test]
    fn release_binding_refuses_zero_delete_commit_and_artifact_swap() {
        for variant in ["zero", "artifact"] {
            let (c, mut a, b, n) = fixture();
            if variant == "zero" {
                a["parameters"]["expected_merge_commit"] = json!("0".repeat(40))
            } else {
                a["parameters"]["artifact_digest"] = json!(format!("sha256:{}", "e".repeat(64)))
            }
            assert!(!release_binding_matches(&c, &b, &a, n));
        }
    }
}

#[cfg(test)]
mod azure_observation_tests {
    use super::*;
    fn fixture() -> Value {
        serde_json::from_str(include_str!(
            "../../fixtures/azure-publication-observation.json"
        ))
        .unwrap()
    }
    fn project(f: &Value, size: usize, status: &'static str) -> (&'static str, Value) {
        project_azure_result(
            &f["action"],
            size,
            status,
            f["result"].clone(),
            DateTime::parse_from_rfc3339(f["now"].as_str().unwrap())
                .unwrap()
                .with_timezone(&Utc),
        )
    }
    #[test]
    fn azure_completed_private_result_requires_exact_artifact_byte_count() {
        let f = fixture();
        let size = f["content_utf8"].as_str().unwrap().len();
        let (status, result) = project(&f, size, "COMPLETED");
        assert_eq!(status, "COMPLETED");
        assert_eq!(result["reconciliation_status"], "VERIFIED");
        let (status, result) = project(&f, size + 1, "COMPLETED");
        assert_eq!(status, "OUTCOME_UNKNOWN");
        assert_eq!(result["reconciliation_status"], "INDETERMINATE");
    }
    #[test]
    fn azure_changed_private_target_cannot_become_completed_native_result() {
        let mut f = fixture();
        f["result"]["provider_result"]["target"]["Account"] = json!("otheraccount");
        assert_eq!(
            project(&f, f["content_utf8"].as_str().unwrap().len(), "COMPLETED").0,
            "OUTCOME_UNKNOWN"
        );
    }
    #[test]
    fn azure_unknown_or_failed_private_outcome_never_acquires_verified_projection() {
        let f = fixture();
        for status in ["FAILED", "OUTCOME_UNKNOWN"] {
            let (actual, result) = project(&f, 20, status);
            assert_eq!(actual, status);
            assert_eq!(result, f["result"]);
            assert!(result.get("reconciliation_status").is_none());
        }
    }
    #[test]
    fn azure_generic_success_flags_cannot_replace_provider_observation() {
        let mut f = fixture();
        f["result"] = json!({"target":"azure-blob","reconciled":true});
        assert_eq!(project(&f, 20, "COMPLETED").0, "OUTCOME_UNKNOWN");
    }
    #[test]
    fn azure_future_readback_cannot_become_completed_native_result() {
        let mut f = fixture();
        f["result"]["provider_result"]["observed_at"] = json!("2026-10-15T12:00:03Z");
        assert_eq!(
            project(&f, f["content_utf8"].as_str().unwrap().len(), "COMPLETED").0,
            "OUTCOME_UNKNOWN"
        );
    }
}

#[cfg(test)]
mod managed_merge_binding_tests {
    use super::*;
    use veraxiv_adapter_sdk::github_merge_profile::RuntimeRole;
    fn fixture() -> (Config, Value, (String, String, String), DateTime<Utc>) {
        let shared: Value = serde_json::from_str(include_str!(
            "../../../../tests/product/fixtures/github-managed-merge-credential-target.json"
        ))
        .unwrap();
        let p: veraxiv_adapter_sdk::github_merge_profile::Profile =
            serde_json::from_value(shared["metadata"].clone()).unwrap();
        let c=serde_json::from_value(json!({"socket_path":"/run/runner/api.sock","runtime_dsn":"host=/run/veraxiv-postgres user=vrx_identity_runtime dbname=veraxiv","tenant_id":"tenant-a","allowed_uids":[21003],"issuer":"gateway","key_id":"authorization-key","public_key_hex":"a".repeat(64),"not_before":"2026-01-01T00:00:00Z","not_after":"2030-01-01T00:00:00Z","artifact_reader_socket_path":"/run/custody/api.sock","artifact_reader_peer_uid":21072,"artifact_reader_socket_gid":21073,"github_managed_merge":{"source":{"profile":shared["metadata"],"source":{"issuer":"merge-source","key_id":"merge-key","source_id":"source-a","collector_identity":"collector-a","maximum_ttl_seconds":60},"configuration":{"writer_profile_path":"/private/writer.json","observer_profile_path":"/private/observer.json","trust_path":"/private/trust.json"}},"writer":{"socket_path":"/run/writer/api.sock","owner_uid":21068,"socket_gid":21069},"observer":{"socket_path":"/run/observer/api.sock","owner_uid":21070,"socket_gid":21071},"decision_keys":[],"evidence_keys":[]}})).unwrap();
        let mut a: Value = serde_json::from_str(include_str!(
            "../../../../tests/product/fixtures/github-new-release-intent.json"
        ))
        .unwrap();
        a["action_type"] = json!("code.merge");
        a["normalizer_id"] = json!("github-merge");
        a["normalizer_version"] = json!("1.1");
        a["created_at"] = json!("2026-10-16T00:00:00.000Z");
        a["expires_at"] = json!("2026-10-16T00:05:00.000Z");
        a["resource"] = json!({"provider":"github","type":"pull_request","owner":"veraxiv","repository":"platform","pr_number":42,"base_branch":"main","environment":"release"});
        a["parameters"] = json!({"head_commit":"c".repeat(40),"merge_method":"squash"});
        a["context_refs"] = json!([{"id":p.context_reference_id(RuntimeRole::Writer).unwrap(),"digest":format!("sha256:{}","b".repeat(64))},{"id":p.context_reference_id(RuntimeRole::Observer).unwrap(),"digest":format!("sha256:{}","e".repeat(64))}]);
        (
            c,
            a,
            (
                "github-merge".into(),
                "1.1".into(),
                "veraxiv-github-managed-merge-adapter".into(),
            ),
            DateTime::parse_from_rfc3339("2026-10-16T00:01:00.000Z")
                .unwrap()
                .with_timezone(&Utc),
        )
    }
    #[test]
    fn managed_runner_requires_explicit_source_and_distinct_audience() {
        let (c, a, b, n) = fixture();
        assert!(managed_merge_binding_matches(&c, &b, &a, n));
        let (mut c, a, b, n) = fixture();
        c.github_managed_merge = None;
        assert!(!managed_merge_binding_matches(&c, &b, &a, n));
    }
    #[test]
    fn managed_runner_cannot_fallback_to_review_legacy_or_release_selection() {
        for index in [0, 1, 2] {
            let (c, a, mut b, n) = fixture();
            match index {
                0 => b.0 = "github-new-release-tag".into(),
                1 => b.1 = "1.0".into(),
                _ => b.2 = "veraxiv-github-adapter".into(),
            };
            assert!(!managed_merge_binding_matches(&c, &b, &a, n));
            assert!(!github_binding_matches(&c, &b, &a));
        }
    }
    #[test]
    fn managed_runner_requires_exact_private_custodian_metadata() {
        for variant in ["path", "uid", "gid", "zero", "relative"] {
            let (mut c, a, b, n) = fixture();
            match variant {
                "path" => c.artifact_reader_socket_path = None,
                "uid" => c.artifact_reader_peer_uid = None,
                "gid" => c.artifact_reader_socket_gid = None,
                "zero" => c.artifact_reader_peer_uid = Some(0),
                _ => c.artifact_reader_socket_path = Some("relative".into()),
            };
            assert!(!managed_merge_binding_matches(&c, &b, &a, n));
        }
    }
    #[test]
    fn managed_runner_requires_immutable_environment_head_and_task_bindings() {
        for (path, value) in [
            ("/resource/environment", json!("other")),
            ("/parameters/head_commit", json!("0".repeat(40))),
            ("/task_refs", json!([])),
            ("/context_refs", json!([])),
            ("/tenant_id", json!("foreign")),
        ] {
            let (c, mut a, b, n) = fixture();
            *a.pointer_mut(path).unwrap() = value;
            assert!(!managed_merge_binding_matches(&c, &b, &a, n));
        }
    }
    #[test]
    fn managed_runner_refuses_old_approval_bound_metadata_after_key_rotation() {
        let (mut c, a, b, n) = fixture();
        c.github_managed_merge
            .as_mut()
            .unwrap()
            .source
            .profile
            .writer
            .credential_public_key_sha256 = Some("f".repeat(64));
        assert!(!managed_merge_binding_matches(&c, &b, &a, n));
    }
    #[test]
    fn managed_runner_expired_action_or_extra_unresolved_context_never_selects() {
        let (c, a, b, n) = fixture();
        assert!(!managed_merge_binding_matches(
            &c,
            &b,
            &a,
            n + chrono::Duration::minutes(5)
        ));
        let (c, mut a, b, n) = fixture();
        a["context_refs"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":"extra","digest":format!("sha256:{}","f".repeat(64))}));
        assert!(!managed_merge_binding_matches(&c, &b, &a, n));
    }
    #[test]
    fn managed_runner_cannot_combine_legacy_socket_or_target_modes() {
        for variant in ["socket", "peer", "gid", "target"] {
            let (mut c, a, b, n) = fixture();
            match variant {
                "socket" => c.github_socket_path = Some("/run/legacy.sock".into()),
                "peer" => c.github_socket_peer_uid = Some(21012),
                "gid" => c.github_socket_gid = Some(21012),
                _ => {
                    c.github = Some(GitHubTargetConfig {
                        owner: "veraxiv".into(),
                        repository: "platform".into(),
                    })
                }
            };
            assert!(!managed_merge_binding_matches(&c, &b, &a, n));
        }
    }
}
