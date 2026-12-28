//! Local HTTP workload gateway. It authenticates workload JWTs for both
//! lifecycle operations and never turns a durable claim into adapter permission.
use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    env, fs,
    io::{Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use veraxiv_action_domains::delegation_resource_id;
use veraxiv_adapter_sdk::{
    CloudRunPreconditions, NormalizationContext, normalize_cloud_run_promote,
    normalize_cloud_run_rollback, normalize_github_merge,
};
use veraxiv_approval::{ApprovalContext, ApprovalStore, HumanAuthProfile, SigningMetadata};
use veraxiv_continuity_client::{ClientConfiguration, OperationEntry};
use veraxiv_crypto::{Algorithm, TrustedKey, object_digest, verify_envelope};
use veraxiv_delegation::store::Authority;
use veraxiv_evidence::{
    BlobStore, EvidenceStore, Freshness, RelatedArtifact, VerifiedEvidence,
    open_tenant_key_provider,
};
use veraxiv_execution::{
    AdapterBinding, AdmissionSigning, ClaimAuthority, Error, gateway_telemetry,
};
use veraxiv_identity::{
    bearer_assertion,
    store::{IdentityStore, ProfileConfiguration, fresh_id},
};
use veraxiv_policy::{
    DecisionContext, DecisionExpectation, EvaluationPublication, PolicyRuntime,
    ReevaluationPublication, SignalExpectation, bind_decision_signal,
    evaluate_decision_signal_over_unix, fail_action_proposal_evaluation, lease_action_proposal,
    load_active_decision_provider_with_runtime_configuration, load_active_policy,
    project_decision_input, publish_evaluation, publish_reevaluation, read_action_state_projection,
    read_published_evaluation, release_action_proposal_lease, verify_policy_decision,
};

const MAX_REQUEST_BYTES: usize = 1_048_576;
const IO_TIMEOUT_SECONDS: u64 = 10;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    socket_path: String,
    #[serde(default)]
    socket_gid: Option<u32>,
    runner_socket_path: String,
    #[serde(default)]
    runner_peer_uid: Option<u32>,
    #[serde(default)]
    runner_socket_gid: Option<u32>,
    #[serde(default)]
    telemetry_path: Option<String>,
    #[serde(default)]
    iam_normalizer_socket_path: Option<String>,
    #[serde(default)]
    iam_normalizer_peer_uid: Option<u32>,
    #[serde(default)]
    iam_normalizer_socket_gid: Option<u32>,
    #[serde(default)]
    cloudrun_normalizer_socket_path: Option<String>,
    #[serde(default)]
    cloudrun_creation: Option<veraxiv_adapter_sdk::cloudrun_creation::CreationProfile>,
    #[serde(default)]
    application_secret: Option<veraxiv_adapter_sdk::application_secret::Profile>,
    #[serde(default)]
    application_secret_delivery_enabled: bool,
    #[serde(default)]
    cloudrun_normalizer_peer_uid: Option<u32>,
    #[serde(default)]
    cloudrun_normalizer_socket_gid: Option<u32>,
    #[serde(default)]
    kubernetes_normalizer_socket_path: Option<String>,
    #[serde(default)]
    kubernetes_normalizer_peer_uid: Option<u32>,
    #[serde(default)]
    kubernetes_normalizer_socket_gid: Option<u32>,
    #[serde(default)]
    kubernetes_target: Option<veraxiv_adapter_sdk::kubernetes::KubernetesTarget>,
    #[serde(default)]
    azure_artifact_target: Option<AzureArtifactTargetConfig>,
    #[serde(default)]
    github_review_target: Option<GitHubReviewTargetConfig>,
    #[serde(default)]
    approval_delivery_principal_ids: Vec<String>,
    #[serde(default)]
    github_review_principal_ids: Vec<String>,
    runtime_dsn: String,
    #[serde(default)]
    identity_workload_continuity_profile_path: Option<String>,
    replay_key_hex: String,
    profile_id: String,
    profile: ProfileConfiguration,
    clock_uncertainty_seconds: u64,
    tenant_id: String,
    organization_id: String,
    delegation_profile_id: String,
    delegation_uncertainty_ms: u64,
    delegation_tolerance_ms: u64,
    claim_ttl_ms: u64,
    admission_ttl_ms: u64,
    #[serde(default)]
    authorization_signing_seed_hex: String,
    #[serde(default)]
    authorization_managed_signer_profile_path: Option<String>,
    #[serde(default)]
    authorization_signing_keys: Vec<KeyConfig>,
    #[serde(default)]
    authorization_p256_enabled: bool,
    authorization_issuer: String,
    authorization_key_id: String,
    maximum_connections: usize,
    decision_p256_enabled: bool,
    decision_keys: Vec<KeyConfig>,
    #[serde(default)]
    evaluation: Option<EvaluationConfig>,
    #[serde(default)]
    approval: Option<ApprovalConfig>,
    adapters: HashMap<String, AdapterConfig>,
    allowed_uids: Vec<u32>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AzureArtifactTargetConfig {
    account: String,
    container: String,
    environment: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GitHubReviewTargetConfig {
    owner: String,
    repository: String,
    pr_number: u64,
    base_branch: String,
    environment: String,
}
fn valid_github_review_target(t: &GitHubReviewTargetConfig) -> bool {
    let safe = |v: &str, max: usize| {
        !v.is_empty()
            && v.len() <= max
            && v.as_bytes()[0].is_ascii_alphanumeric()
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
    };
    t.environment == "sandbox"
        && t.pr_number >= 1
        && t.pr_number <= 9_007_199_254_740_991
        && safe(&t.owner, 39)
        && t.owner
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && safe(&t.repository, 100)
        && t.repository
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        && safe(&t.base_branch, 128)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalConfig {
    database_dsn: String,
    issuer: String,
    audience: String,
    authorized_party: String,
    token_type: String,
    session_claim: String,
    max_lifetime_seconds: u64,
    future_skew_seconds: u64,
    clock_tolerance_seconds: u64,
    required_acr: String,
    required_amr: String,
    max_step_up_age_seconds: u64,
    jwks: Value,
    #[serde(default)]
    jwks_path: Option<String>,
    signers: Vec<ApprovalSignerConfig>,
    #[serde(default)]
    signing_keys: Vec<KeyConfig>,
    #[serde(default)]
    p256_enabled: bool,
    #[serde(default)]
    sql_review_signer: Option<veraxiv_execution::decision_custody::AuditSignerSelection>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalSignerConfig {
    tenant_id: String,
    issuer: String,
    key_id: String,
    #[serde(default)]
    seed_hex: String,
    #[serde(default)]
    managed_signer_profile_path: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvaluationConfig {
    database_dsn: String,
    bundle_keys: Vec<KeyConfig>,
    activation_keys: Vec<KeyConfig>,
    #[serde(default)]
    provider_evaluation_keys: Vec<KeyConfig>,
    #[serde(default)]
    signal_evaluator_socket_path: Option<String>,
    #[serde(default)]
    model_runtime_configuration:
        Vec<veraxiv_execution::model_configuration::ModelConfigurationRoots>,
    #[serde(default)]
    model_orchestration: Vec<veraxiv_execution::model_orchestration::Plan>,
    #[serde(default)]
    decision_signing_seed_hex: String,
    #[serde(default)]
    decision_managed_signer_profile_path: Option<String>,
    #[serde(default)]
    decision_signing_keys: Vec<KeyConfig>,
    decision_issuer: String,
    decision_key_id: String,
    opa_binary: String,
    private_directory: String,
    lease_owner: String,
    lease_ttl_ms: u64,
    risk_tier: String,
    p256_enabled: bool,
    #[serde(default)]
    evidence: Option<EvidenceConfig>,
    #[serde(default)]
    task_reference_collector: Option<TaskReferenceCollector>,
    #[serde(default)]
    cloudrun_state_collector: Option<CloudRunStateCollector>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CloudRunStateCollector {
    #[serde(default)]
    seed_hex: String,
    #[serde(default)]
    managed_signer_profile_path: Option<String>,
    key_id: String,
    issuer: String,
    source_id: String,
    collector_identity: String,
    authorized_principals: Vec<String>,
    maximum_ttl_seconds: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskReferenceCollector {
    #[serde(default)]
    seed_hex: String,
    #[serde(default)]
    managed_signer_profile_path: Option<String>,
    key_id: String,
    issuer: String,
    principal_id: String,
    #[serde(default)]
    allow_local_postgres_tasks: bool,
    #[serde(default)]
    allow_local_github_review_tasks: bool,
    #[serde(default)]
    allow_local_github_managed_merge_tasks: bool,
    #[serde(default)]
    allow_local_kubernetes_tasks: bool,
    #[serde(default)]
    allow_local_azure_tasks: bool,
    #[serde(default)]
    allow_local_application_secret_tasks: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceConfig {
    #[serde(default)]
    github_managed_merge: Option<GitHubManagedMergeEvidenceConfig>,
    #[serde(default)]
    github_release: Option<GitHubReleaseEvidenceConfig>,
    object_directory: String,
    #[serde(alias = "key_directory")]
    key_provider_path: String,
    trusted_keys: Vec<KeyConfig>,
    p256_enabled: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GitHubReleaseEvidenceConfig {
    profile: veraxiv_adapter_sdk::github_release::Profile,
    source: veraxiv_execution::github_release_evidence::Source,
    configuration: veraxiv_execution::github_release_configuration::ConfigurationRoots,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GitHubManagedMergeEvidenceConfig {
    profile: veraxiv_adapter_sdk::github_merge_profile::Profile,
    source: veraxiv_execution::github_merge_evidence::Source,
    configuration: veraxiv_execution::github_merge_configuration::ConfigurationRoots,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyConfig {
    tenant_id: String,
    issuer: String,
    kind: String,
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
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdapterConfig {
    adapter_id: String,
    version: String,
    audience: String,
}
struct Service {
    config: Config,
    identity_workload_continuity: Option<ClientConfiguration>,
    replay_key: [u8; 32],
    authority: ClaimAuthority,
    authorization_signer: Box<dyn veraxiv_crypto::signing::ScopedSigner>,
    evaluation_signer: Option<Box<dyn veraxiv_crypto::signing::ScopedSigner>>,
    evaluation_decision_keys: Vec<TrustedKey>,
}
struct HttpRequest {
    method: String,
    path: String,
    authorization: String,
    body: Vec<u8>,
    reviewed_action_digest: Option<String>,
    reviewed_decision_digest: Option<String>,
}

fn hex_bytes(text: &str) -> Result<Vec<u8>, Error> {
    if text.is_empty()
        || !text.len().is_multiple_of(2)
        || !text.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Error::Configuration);
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| Error::Configuration))
        .collect()
}
fn timestamp(value: &str) -> Result<DateTime<Utc>, Error> {
    DateTime::parse_from_rfc3339(value)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|_| Error::Configuration)
}
fn load_config(path: &str) -> Result<Config, Error> {
    let metadata = fs::symlink_metadata(path).map_err(|_| Error::Configuration)?;
    // SAFETY: geteuid has no arguments or memory requirements.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.len() > 65_536
    {
        return Err(Error::Configuration);
    }
    let config: Config = serde_json::from_slice(&fs::read(path).map_err(|_| Error::Configuration)?)
        .map_err(|_| Error::Configuration)?;
    if !veraxiv_execution::kubernetes_observation::valid_authority_configuration(
        config.kubernetes_target.is_some(),
        config
            .adapters
            .contains_key("kubernetes-deployment-image:1.0"),
        config
            .evaluation
            .as_ref()
            .map(|evaluation| evaluation.risk_tier.as_str()),
        config.approval.is_some(),
    ) {
        return Err(Error::Configuration);
    }
    if !veraxiv_execution::kubernetes_observation::valid_transport_configuration(
        config.kubernetes_normalizer_socket_path.as_deref(),
        config.kubernetes_normalizer_peer_uid,
        config.kubernetes_normalizer_socket_gid,
        config.kubernetes_target.is_some(),
        unsafe { libc::geteuid() },
    ) {
        return Err(Error::Configuration);
    }
    if !veraxiv_execution::approval_delivery_context::valid_readers(
        &config.approval_delivery_principal_ids,
    ) || !veraxiv_execution::approval_delivery_context::valid_readers(
        &config.github_review_principal_ids,
    ) || config.allowed_uids.is_empty()
        || config.iam_normalizer_peer_uid.is_some() != config.iam_normalizer_socket_gid.is_some()
        || config.iam_normalizer_peer_uid.is_some_and(|uid| {
            uid == 0
                || uid == unsafe { libc::geteuid() }
                || config.iam_normalizer_socket_path.is_none()
        })
        || config.iam_normalizer_socket_gid == Some(0)
        || config.cloudrun_normalizer_peer_uid.is_some()
            != config.cloudrun_normalizer_socket_gid.is_some()
        || config.cloudrun_normalizer_peer_uid.is_some_and(|uid| {
            uid == 0
                || uid == unsafe { libc::geteuid() }
                || config.cloudrun_normalizer_socket_path.is_none()
        })
        || config.cloudrun_normalizer_socket_gid == Some(0)
        || !gateway_telemetry::validate_path(config.telemetry_path.as_deref())
        || config
            .allowed_uids
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != config.allowed_uids.len()
        || config.adapters.is_empty()
        || config.github_review_target.as_ref().is_some_and(|t| {
            !valid_github_review_target(t)
                || config
                    .evaluation
                    .as_ref()
                    .is_none_or(|e| e.risk_tier != "R4")
                || config.adapters.get("github-merge:1.1").is_none_or(|a| {
                    a.adapter_id != "github-merge"
                        || a.version != "1.1"
                        || a.audience != "veraxiv-github-adapter"
                })
        })
        || config
            .adapters
            .get("azure-blob-publish:1.0")
            .is_some_and(|adapter| {
                adapter.adapter_id != "azure-blob-publish"
                    || adapter.version != "1.0"
                    || adapter.audience != "veraxiv-azure-blob-adapter"
                    || config.azure_artifact_target.as_ref().is_none_or(|target| {
                        target.account.is_empty()
                            || target.container.is_empty()
                            || target.environment.is_empty()
                    })
            })
        || (config.azure_artifact_target.is_some()
            && !config.adapters.contains_key("azure-blob-publish:1.0"))
        || config
            .adapters
            .get("github-new-release-tag:1.0")
            .is_some_and(|adapter| {
                adapter.adapter_id != "github-new-release-tag"
                    || adapter.version != "1.0"
                    || adapter.audience != "veraxiv-github-release-adapter"
                    || config.approval.is_none()
                    || config.evaluation.as_ref().is_none_or(|evaluation| {
                        evaluation.risk_tier != "R4"
                            || evaluation
                                .evidence
                                .as_ref()
                                .and_then(|evidence| evidence.github_release.as_ref())
                                .is_none_or(|release| {
                                    release.profile.validate_metadata().is_err()
                                        || release.profile.trust_expires_at <= Utc::now()
                                })
                    })
            })
        || config
            .adapters
            .get("native-application-secret-read:1.0")
            .is_some_and(|adapter| {
                adapter.adapter_id != "native-application-secret-read"
                    || adapter.version != "1.0"
                    || adapter.audience != "veraxiv-application-secret-adapter"
                    || config
                        .application_secret
                        .as_ref()
                        .is_none_or(|profile| profile.validate().is_err())
                    || config
                        .evaluation
                        .as_ref()
                        .is_none_or(|evaluation| evaluation.risk_tier != "R4")
                    || config.approval.is_none()
            })
        || (config.application_secret.is_some()
            && !config
                .adapters
                .contains_key("native-application-secret-read:1.0"))
        || config
            .adapters
            .get("gcp-cloud-run-create:1.0")
            .is_some_and(|adapter| {
                adapter.adapter_id != "gcp-cloud-run-create"
                    || adapter.version != "1.0"
                    || adapter.audience != "veraxiv-cloudrun-create-adapter"
                    || config
                        .evaluation
                        .as_ref()
                        .is_none_or(|evaluation| evaluation.risk_tier != "R4")
                    || config.approval.is_none()
                    || config
                        .cloudrun_creation
                        .as_ref()
                        .is_none_or(|profile| profile.validate().is_err())
                    || config.cloudrun_normalizer_socket_path.is_none()
                    || config.cloudrun_normalizer_peer_uid.is_none()
                    || config.cloudrun_normalizer_socket_gid.is_none()
            })
        || (config.cloudrun_creation.is_some()
            && !config.adapters.contains_key("gcp-cloud-run-create:1.0"))
        || config
            .adapters
            .get("gcp-cloud-run-delete:1.0")
            .is_some_and(|adapter| {
                adapter.adapter_id != "gcp-cloud-run-delete"
                    || adapter.version != "1.0"
                    || adapter.audience != "veraxiv-cloudrun-delete-adapter"
                    || config.cloudrun_normalizer_socket_path.is_none()
                    || config.cloudrun_normalizer_peer_uid.is_none()
                    || config.cloudrun_normalizer_socket_gid.is_none()
            })
        || config.decision_keys.is_empty()
        || !(1..=128).contains(&config.maximum_connections)
        || config.clock_uncertainty_seconds > config.profile.clock_tolerance
        || config.replay_key_hex.len() != 64
        || (config.authorization_managed_signer_profile_path.is_none()
            && config.authorization_signing_seed_hex.len() != 64)
        || (config.authorization_managed_signer_profile_path.is_some()
            && !config.authorization_signing_seed_hex.is_empty())
        || config.admission_ttl_ms == 0
        || config.admission_ttl_ms > 30_000
        || (config.approval.is_some() && config.evaluation.is_none())
        || config.evaluation.as_ref().is_some_and(|evaluation| {
            evaluation.database_dsn.is_empty()
                || evaluation.bundle_keys.is_empty()
                || evaluation.activation_keys.is_empty()
                || (evaluation.decision_managed_signer_profile_path.is_none()
                    && evaluation.decision_signing_seed_hex.len() != 64)
                || (evaluation.decision_managed_signer_profile_path.is_some()
                    && !evaluation.decision_signing_seed_hex.is_empty())
                || evaluation.decision_issuer.is_empty()
                || evaluation.decision_key_id.is_empty()
                || evaluation.opa_binary.is_empty()
                || evaluation.private_directory.is_empty()
                || evaluation.lease_owner.is_empty()
                || evaluation.lease_ttl_ms == 0
                || evaluation.lease_ttl_ms > 60_000
                || evaluation
                    .cloudrun_state_collector
                    .as_ref()
                    .is_some_and(|collector| {
                        (collector.managed_signer_profile_path.is_none()
                            && collector.seed_hex.len() != 64)
                            || (collector.managed_signer_profile_path.is_some()
                                && !collector.seed_hex.is_empty())
                            || collector.key_id.is_empty()
                            || collector.issuer.is_empty()
                            || collector.authorized_principals.is_empty()
                            || collector.authorized_principals.len() > 128
                            || collector.maximum_ttl_seconds == 0
                            || collector.maximum_ttl_seconds > 300
                            || evaluation.evidence.is_none()
                            || config.cloudrun_normalizer_socket_path.is_none()
                    })
                || !["R0", "R1", "R2", "R3", "R4"].contains(&evaluation.risk_tier.as_str())
        })
        || config.approval.as_ref().is_some_and(|approval| {
            approval.database_dsn.is_empty()
                || approval.issuer.is_empty()
                || approval.audience.is_empty()
                || approval.authorized_party.is_empty()
                || approval.session_claim.is_empty()
                || approval.required_acr.is_empty()
                || approval.required_amr.is_empty()
                || approval.signers.is_empty()
                || !approval.jwks.is_object()
                || approval
                    .signers
                    .iter()
                    .any(|signer| signer.tenant_id != config.tenant_id)
                || approval
                    .signers
                    .iter()
                    .map(|signer| signer.tenant_id.as_str())
                    .collect::<std::collections::HashSet<_>>()
                    .len()
                    != approval.signers.len()
                || approval.signers.iter().any(|signer| {
                    signer.tenant_id.is_empty()
                        || signer.issuer.is_empty()
                        || signer.key_id.is_empty()
                        || match signer.managed_signer_profile_path.as_ref() {
                            Some(path) => path.is_empty() || !signer.seed_hex.is_empty(),
                            None => {
                                signer.seed_hex.len() != 64
                                    || !signer.seed_hex.bytes().all(|byte| byte.is_ascii_hexdigit())
                            }
                        }
                })
        })
    {
        return Err(Error::Configuration);
    }
    Ok(config)
}
fn build_service(config: Config) -> Result<Service, Error> {
    if config.application_secret_delivery_enabled {
        let uid = unsafe { libc::geteuid() };
        if !cfg!(target_os = "linux")
            || uid == 0
            || env::var("VERAXIV_RUNTIME_MODE").as_deref() != Ok("LOCAL_SANDBOX")
            || config.application_secret.is_none()
            || config
                .runner_peer_uid
                .is_none_or(|peer| peer == 0 || peer == uid)
            || config.runner_socket_gid.is_none_or(|gid| gid == 0)
        {
            return Err(Error::Configuration);
        }
        veraxiv_evidence::application_secret::disable_process_core_dumps()
            .map_err(|_| Error::Configuration)?;
    }
    config.profile.policy().map_err(|_| Error::Configuration)?;
    if let Some(approval) = &config.approval {
        for signer in &approval.signers {
            approval_signer(approval, signer, Utc::now())?;
        }
    }
    if let Some(evaluation) = &config.evaluation {
        for (keys, expected_kind) in [
            (&evaluation.bundle_keys, "policy-bundle"),
            (&evaluation.activation_keys, "policy-activation"),
        ] {
            let parsed = configured_keys(keys)?;
            if parsed.is_empty()
                || parsed
                    .iter()
                    .any(|key| key.tenant_id != config.tenant_id || key.kind != expected_kind)
            {
                return Err(Error::Configuration);
            }
        }
        if let Some(evidence) = &evaluation.evidence {
            let keys = configured_keys(&evidence.trusted_keys)?;
            if evidence.object_directory.is_empty()
                || evidence.key_provider_path.is_empty()
                || keys.is_empty()
                || keys
                    .iter()
                    .any(|key| key.tenant_id != config.tenant_id || key.kind != "evidence-record")
            {
                return Err(Error::Configuration);
            }
            if let Some(collector) = &evaluation.cloudrun_state_collector {
                veraxiv_evidence::CollectorProfile::configured(
                    collector.source_id.clone(),
                    collector.collector_identity.clone(),
                    veraxiv_evidence::TrustClass::FirstPartyObserved,
                    vec!["cloudrun.state".into()],
                    collector.authorized_principals.clone(),
                    collector.maximum_ttl_seconds,
                )
                .map_err(|_| Error::Configuration)?;
                let signer = collector_signer(
                    &config.tenant_id,
                    &collector.issuer,
                    &collector.key_id,
                    &collector.seed_hex,
                    collector.managed_signer_profile_path.as_deref(),
                    evidence,
                    Utc::now(),
                )?;
                let public = &signer.trusted_key().public_key;
                let matching = keys
                    .iter()
                    .filter(|key| {
                        key.issuer == collector.issuer
                            && key.key_id == collector.key_id
                            && &key.public_key == public
                    })
                    .count();
                if matching != 1
                    || keys.iter().any(|key| {
                        &key.public_key == public
                            && (key.issuer != collector.issuer || key.key_id != collector.key_id)
                    })
                {
                    return Err(Error::Configuration);
                }
                let mut other_seeds = vec![
                    config.authorization_signing_seed_hex.as_str(),
                    evaluation.decision_signing_seed_hex.as_str(),
                ];
                if let Some(task) = &evaluation.task_reference_collector {
                    other_seeds.push(&task.seed_hex);
                }
                if let Some(approval) = &config.approval {
                    for signer in &approval.signers {
                        other_seeds.push(&signer.seed_hex);
                    }
                }
                if !collector.seed_hex.is_empty() {
                    let seed = hex_bytes(&collector.seed_hex)?;
                    if other_seeds
                        .iter()
                        .any(|other| hex_bytes(other).is_ok_and(|bytes| bytes == seed))
                    {
                        return Err(Error::Configuration);
                    }
                }
                for configured in [
                    &config.decision_keys,
                    &config.authorization_signing_keys,
                    &evaluation.decision_signing_keys,
                    &evaluation.bundle_keys,
                    &evaluation.activation_keys,
                    &evaluation.provider_evaluation_keys,
                ] {
                    if configured_keys(configured)?
                        .iter()
                        .any(|key| &key.public_key == public)
                    {
                        return Err(Error::Configuration);
                    }
                }
                if let Some(approval) = &config.approval {
                    if configured_keys(&approval.signing_keys)?
                        .iter()
                        .any(|key| &key.public_key == public)
                    {
                        return Err(Error::Configuration);
                    }
                }
            }
            if let Some(collector) = &evaluation.task_reference_collector {
                collector_signer(
                    &config.tenant_id,
                    &collector.issuer,
                    &collector.key_id,
                    &collector.seed_hex,
                    collector.managed_signer_profile_path.as_deref(),
                    evidence,
                    Utc::now(),
                )?;
            }
        }
    }
    let replay_key: [u8; 32] = hex_bytes(&config.replay_key_hex)?
        .try_into()
        .map_err(|_| Error::Configuration)?;
    let mut keys = Vec::with_capacity(config.decision_keys.len());
    for key in &config.decision_keys {
        let algorithm = match key.algorithm.as_str() {
            "Ed25519" => Algorithm::Ed25519,
            "P-256" | "P256" => Algorithm::P256,
            _ => return Err(Error::Configuration),
        };
        let public_key = hex_bytes(&key.public_key_hex)?;
        if (algorithm == Algorithm::Ed25519 && public_key.len() != 32)
            || (algorithm == Algorithm::P256 && public_key.len() != 65)
        {
            return Err(Error::Configuration);
        }
        keys.push(TrustedKey {
            tenant_id: key.tenant_id.clone(),
            issuer: key.issuer.clone(),
            kind: key.kind.clone(),
            key_id: key.key_id.clone(),
            algorithm,
            public_key,
            not_before: timestamp(&key.not_before)?,
            not_after: timestamp(&key.not_after)?,
            retired_at: key.retired_at.as_deref().map(timestamp).transpose()?,
            invalid_from: key.invalid_from.as_deref().map(timestamp).transpose()?,
            entire_history_invalid: key.entire_history_invalid,
        });
    }
    let authority = Authority::new(
        config.tenant_id.clone(),
        config.organization_id.clone(),
        config.delegation_profile_id.clone(),
        config.delegation_uncertainty_ms,
        config.delegation_tolerance_ms,
    )
    .map_err(|_| Error::Configuration)?;
    let authority = ClaimAuthority::new(
        authority,
        keys,
        config.decision_p256_enabled,
        config.claim_ttl_ms,
    )?;
    let now =
        DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or(Error::Expired)?;
    let authorization_roots = configured_keys(&config.authorization_signing_keys)?;
    let selection = veraxiv_execution::decision_custody::DecisionCustody {
        purpose: veraxiv_execution::decision_custody::Purpose::ExecutionAuthorization,
        tenant: &config.tenant_id,
        issuer: &config.authorization_issuer,
        key_id: &config.authorization_key_id,
        seed_hex: &config.authorization_signing_seed_hex,
        managed_profile: config
            .authorization_managed_signer_profile_path
            .as_deref()
            .map(Path::new),
        roots: &authorization_roots,
        p256_enabled: config.authorization_p256_enabled,
        hosted: std::env::var("VERAXIV_RUNTIME_MODE").as_deref() == Ok("HOSTED_MANAGED"),
    };
    let (authorization_signer, _) = selection.signer(now)?;
    let (evaluation_signer, evaluation_decision_keys) = if let Some(evaluation) = &config.evaluation
    {
        let roots = configured_keys(&evaluation.decision_signing_keys)?;
        let selection = veraxiv_execution::decision_custody::DecisionCustody {
            purpose: veraxiv_execution::decision_custody::Purpose::PolicyDecision,
            tenant: &config.tenant_id,
            issuer: &evaluation.decision_issuer,
            key_id: &evaluation.decision_key_id,
            seed_hex: &evaluation.decision_signing_seed_hex,
            managed_profile: evaluation
                .decision_managed_signer_profile_path
                .as_deref()
                .map(Path::new),
            roots: &roots,
            p256_enabled: evaluation.p256_enabled,
            hosted: std::env::var("VERAXIV_RUNTIME_MODE").as_deref() == Ok("HOSTED_MANAGED"),
        };
        let (signer, keys) = selection.signer(now)?;
        (Some(signer), keys)
    } else {
        (None, Vec::new())
    };
    let identity_workload_continuity = config.identity_workload_continuity_profile_path.as_deref()
        .map(load_identity_workload_continuity)
        .transpose()?;
    Ok(Service {
        config,
        identity_workload_continuity,
        replay_key,
        authority,
        authorization_signer,
        evaluation_signer,
        evaluation_decision_keys,
    })
}
fn allowed_peer(stream: &UnixStream, allowlist: &[u32]) -> bool {
    use std::os::fd::AsRawFd;
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    let uid = {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        // SAFETY: connected Unix socket and initialized output pointers.
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return false;
        }
        uid
    };
    #[cfg(target_os = "linux")]
    let uid = {
        // SAFETY: SO_PEERCRED writes the documented ucred structure.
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
    allowlist.contains(&uid)
}
fn read_request(stream: &mut UnixStream) -> Result<HttpRequest, Error> {
    let mut bytes = Vec::with_capacity(4096);
    let header_end = loop {
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(Error::Request);
        }
        if let Some(pos) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let mut buf = [0; 2048];
        let n = stream.read(&mut buf).map_err(|_| Error::Request)?;
        if n == 0 {
            return Err(Error::Request);
        }
        bytes.extend_from_slice(&buf[..n]);
    };
    let header = std::str::from_utf8(&bytes[..header_end]).map_err(|_| Error::Request)?;
    let mut lines = header.split("\r\n");
    let mut start = lines.next().ok_or(Error::Request)?.split(' ');
    let method = start.next().ok_or(Error::Request)?.to_owned();
    let path = start.next().ok_or(Error::Request)?.to_owned();
    if start.next() != Some("HTTP/1.1") || start.next().is_some() || !path.starts_with('/') {
        return Err(Error::Request);
    }
    let mut content_length = None;
    let mut authorization = None;
    let mut reviewed_action_digest = None;
    let mut reviewed_decision_digest = None;
    let mut host = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or(Error::Request)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
            || value
                .bytes()
                .any(|byte| byte < 0x20 && byte != b'\t' || byte == 0x7f)
        {
            return Err(Error::Request);
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(Error::Request);
            }
            content_length = Some(value.trim().parse::<usize>().map_err(|_| Error::Request)?);
        } else if name.eq_ignore_ascii_case("authorization") {
            if authorization.is_some() {
                return Err(Error::Authentication);
            }
            authorization = Some(value.trim().to_owned());
        } else if name.eq_ignore_ascii_case("x-veraxiv-reviewed-action")
            || name.eq_ignore_ascii_case("x-veraxiv-reviewed-decision")
        {
            let slot = if name.eq_ignore_ascii_case("x-veraxiv-reviewed-action") {
                &mut reviewed_action_digest
            } else {
                &mut reviewed_decision_digest
            };
            let digest = value.trim();
            if slot.is_some()
                || digest.len() != 71
                || !digest.starts_with("sha256:")
                || !digest[7..]
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(Error::Request);
            }
            *slot = Some(digest.to_owned());
        } else if name.eq_ignore_ascii_case("host") {
            if host || value.trim().is_empty() {
                return Err(Error::Request);
            }
            host = true;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(Error::Request);
        }
    }
    if !host {
        return Err(Error::Request);
    }
    if reviewed_action_digest.is_some() != reviewed_decision_digest.is_some()
        || (reviewed_action_digest.is_some() && !(method == "POST" && path.ends_with("/approvals")))
    {
        return Err(Error::Request);
    }
    let length = content_length.ok_or(Error::Request)?;
    if length > MAX_REQUEST_BYTES || header_end + length > MAX_REQUEST_BYTES {
        return Err(Error::Request);
    }
    while bytes.len() < header_end + length {
        let mut buf = [0; 4096];
        let n = stream.read(&mut buf).map_err(|_| Error::Request)?;
        if n == 0 {
            return Err(Error::Request);
        }
        bytes.extend_from_slice(&buf[..n]);
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(Error::Request);
        }
    }
    if bytes.len() != header_end + length {
        return Err(Error::Request);
    }
    Ok(HttpRequest {
        method,
        path,
        authorization: authorization.ok_or(Error::Authentication)?,
        body: bytes[header_end..].to_vec(),
        reviewed_action_digest,
        reviewed_decision_digest,
    })
}
fn status(error: Error) -> u16 {
    match error {
        Error::Authentication => 401,
        Error::Forbidden => 403,
        Error::NotFound => 404,
        Error::Conflict | Error::Replay => 409,
        Error::Expired | Error::Stale => 412,
        Error::InvalidDecision | Error::ArchitecturalConflict => 422,
        Error::Request => 400,
        Error::Configuration | Error::Storage | Error::Random => 503,
    }
}

fn configured_keys(configured: &[KeyConfig]) -> Result<Vec<TrustedKey>, Error> {
    configured
        .iter()
        .map(|key| {
            let algorithm = match key.algorithm.as_str() {
                "Ed25519" => Algorithm::Ed25519,
                "P-256" | "P256" => Algorithm::P256,
                _ => return Err(Error::Configuration),
            };
            let public_key = hex_bytes(&key.public_key_hex)?;
            if (algorithm == Algorithm::Ed25519 && public_key.len() != 32)
                || (algorithm == Algorithm::P256 && public_key.len() != 65)
            {
                return Err(Error::Configuration);
            }
            Ok(TrustedKey {
                tenant_id: key.tenant_id.clone(),
                issuer: key.issuer.clone(),
                kind: key.kind.clone(),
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

fn evaluate_proposal(
    service: &Service,
    identity: &mut IdentityStore,
    context: &veraxiv_identity::store::AuthenticatedContext,
    projection: &Value,
    action_id: &str,
) -> Result<Value, Error> {
    let evaluation = service
        .config
        .evaluation
        .as_ref()
        .ok_or(Error::Configuration)?;
    let signer = service
        .evaluation_signer
        .as_deref()
        .ok_or(Error::Configuration)?;
    let now =
        DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or(Error::Expired)?;
    let tenant = projection["tenant_id"]
        .as_str()
        .ok_or(Error::Authentication)?;
    let organization = projection["organization_id"]
        .as_str()
        .ok_or(Error::Authentication)?;
    let principal = projection["principal_id"]
        .as_str()
        .ok_or(Error::Authentication)?;
    let agent = projection["agent_id"]
        .as_str()
        .filter(|value| !value.is_empty());
    let instance = projection["instance_id"]
        .as_str()
        .filter(|value| !value.is_empty());
    if agent.is_some() != instance.is_some()
        || tenant != context.tenant_hint()
        || principal != context.principal_hint()
        || tenant != service.config.tenant_id
        || organization != service.config.organization_id
    {
        return Err(Error::Authentication);
    }
    let mut db = postgres::Client::connect(&evaluation.database_dsn, postgres::NoTls)
        .map_err(|_| Error::Storage)?;
    if let Some(result) = read_published_evaluation(
        &mut db,
        tenant,
        action_id,
        principal,
        &service.evaluation_decision_keys,
        evaluation.p256_enabled,
        now,
    )
    .map_err(|error| {
        eprintln!("stored evaluation projection invalid: {error:?}");
        Error::InvalidDecision
    })? {
        require_live_intent(&result["normalized_intent"], now)?;
        if result["state"] != "REQUIRE_APPROVAL" {
            return Ok(result);
        }
        return reevaluate_proposal(
            service,
            identity,
            context,
            projection,
            action_id,
            tenant,
            organization,
            principal,
            agent,
            instance,
            &mut db,
            &result,
            now,
        );
    }
    let lease = lease_action_proposal(
        &mut db,
        tenant,
        action_id,
        principal,
        &evaluation.lease_owner,
        now,
        chrono::Duration::milliseconds(evaluation.lease_ttl_ms as i64),
    )
    .map_err(|_| Error::Conflict)?;
    let evaluated = (|| -> Result<Value, Error> {
        let normalizer_key = format!(
            "{}:{}",
            lease.intent["normalizer_id"]
                .as_str()
                .ok_or(Error::Request)?,
            lease.intent["normalizer_version"]
                .as_str()
                .ok_or(Error::Request)?
        );
        if !service.config.adapters.contains_key(&normalizer_key) {
            return Err(Error::Forbidden);
        }
        let valid_until = DateTime::parse_from_rfc3339(
            projection["valid_until"]
                .as_str()
                .ok_or(Error::Authentication)?,
        )
        .map(|value| value.with_timezone(&Utc))
        .map_err(|_| Error::Authentication)?;
        let normalized = veraxiv_execution::proposal::normalize_proposal(
            &lease.intent,
            action_id,
            &veraxiv_execution::proposal::AuthenticatedActor {
                tenant_id: tenant,
                organization_id: organization,
                principal_id: principal,
                agent_id: agent,
                agent_instance_id: instance,
                valid_until,
            },
            now,
        )
        .map_err(|_| Error::Request)?;
        let action_digest = object_digest(
            "action-intent",
            &veraxiv_crypto::canonicalize_value(&normalized).map_err(|_| Error::Request)?,
        )
        .map_err(|_| Error::Request)?;
        let facts = delegation_facts(&normalized, &action_digest)?;
        let authority = Authority::new(
            tenant.to_owned(),
            organization.to_owned(),
            service.config.delegation_profile_id.clone(),
            service.config.delegation_uncertainty_ms,
            service.config.delegation_tolerance_ms,
        )
        .map_err(|_| Error::Configuration)?;
        let delegation = authority
            .validate_current(identity, context, &facts)
            .map_err(|_| Error::Forbidden)?;
        let snapshot = &delegation["snapshot"];
        let delegation_digest = veraxiv_execution::policy_state_digest(snapshot)?;
        let generation = snapshot["delegation_generation"]
            .as_u64()
            .ok_or(Error::Forbidden)?;
        let bundle_keys = configured_keys(&evaluation.bundle_keys)?;
        let activation_keys = configured_keys(&evaluation.activation_keys)?;
        let policy = load_active_policy(
            &mut db,
            tenant,
            &bundle_keys,
            &activation_keys,
            evaluation.p256_enabled,
        )
        .map_err(|error| {
            eprintln!("active policy load rejected: {error:?}");
            match error {
                veraxiv_policy::PolicyError::Storage | veraxiv_policy::PolicyError::Io => {
                    Error::Storage
                }
                veraxiv_policy::PolicyError::StaleActivation => Error::Configuration,
                _ => Error::InvalidDecision,
            }
        })?;
        let runtime = PolicyRuntime::start(
            policy.bundle(),
            Some(Path::new(&evaluation.opa_binary)),
            Some(Path::new(&evaluation.private_directory)),
        )
        .map_err(|_| Error::Configuration)?;
        let evidence = resolve_action_evidence(
            identity,
            &mut db,
            EvidenceEvaluation {
                context,
                tenant,
                action_id,
                proposal_digest: &lease.request_digest,
                intent: &normalized,
                bundle: policy.bundle(),
                configured: evaluation.evidence.as_ref(),
                managed_merge_selected: managed_merge_selected(
                    &service.config.adapters,
                    &normalized,
                ),
                cloudrun_collector: evaluation.cloudrun_state_collector.as_ref(),
                now,
            },
        )?;
        let policy_input = json!({
            "valid":true,
            "scope":{"allowed":true},
            "signals":{"mandatory_available":policy.bundle().required_signals().is_empty()},
            "evidence":{"ready":evidence.ready},
            "facts":evidence.facts,
            "approval":{"required":evaluation.risk_tier == "R4","satisfied":false,"denied":false},
            "pending":false
        });
        let EvaluatedSignals {
            signals,
            available: signals_available,
            disagreement: provider_disagreement,
            runs: orchestration_runs,
            expires: orchestration_expiry,
        } = evaluate_required_signals(
            evaluation,
            &mut db,
            &policy,
            tenant,
            action_id,
            &action_digest,
            principal,
            &normalized,
            &evidence.facts,
        )?;
        let result = if signals_available && provider_disagreement {
            runtime.evaluate_provider_disagreement()
        } else if signals_available && !signals.is_empty() {
            runtime
                .evaluate_with_signals(&policy_input, &signals)
                .unwrap_or_else(|_| runtime.evaluate_fail_closed(&policy_input))
        } else {
            runtime.evaluate_fail_closed(&policy_input)
        };
        if result.outcome() == "REQUIRE_APPROVAL" && policy.bundle().required_approvals().is_empty()
        {
            return Err(Error::InvalidDecision);
        }
        let decision_now =
            DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or(Error::Expired)?;
        require_live_intent(&normalized, decision_now)?;
        let decision = veraxiv_policy::signed_decision_until_with_p256(
            &result,
            &DecisionContext {
                tenant_id: tenant.to_owned(),
                action_id: action_id.to_owned(),
                action_digest: action_digest.clone(),
                principal_id: principal.to_owned(),
                agent_id: agent.map(str::to_owned),
                agent_instance_id: instance.map(str::to_owned),
                delegation_state_digest: delegation_digest,
                delegation_generation: generation,
                evidence_root: evidence.root,
                signals: signals.clone(),
                risk_tier: evaluation.risk_tier.clone(),
                issuer: evaluation.decision_issuer.clone(),
                key_id: evaluation.decision_key_id.clone(),
                algorithm: match signer.trusted_key().algorithm {
                    Algorithm::Ed25519 => "Ed25519",
                    Algorithm::P256 => "P256",
                }
                .into(),
            },
            policy.bundle(),
            signer,
            decision_now,
            if signals_available {
                orchestration_expiry
            } else {
                None
            },
            evaluation.p256_enabled,
        )
        .map_err(|error| {
            eprintln!("decision signing rejected: {error:?}");
            Error::InvalidDecision
        })?;
        for run in &orchestration_runs {
            veraxiv_execution::model_orchestration::bind_decision(
                &mut db,
                tenant,
                action_id,
                &action_digest,
                run,
                &decision,
            )?;
        }
        let outcome = publish_evaluation(
            &mut db,
            EvaluationPublication {
                tenant_id: tenant,
                action_id,
                event_id: &lease.event_id,
                lease_owner: &lease.lease_owner,
                lease_token: &lease.lease_token,
                request_digest: &lease.request_digest,
                normalized_intent: &normalized,
                decision_envelope: &decision,
                signals: &signals,
                evidence_records: &evidence.records,
            },
            &policy,
            &service.evaluation_decision_keys,
            evaluation.p256_enabled,
            decision_now,
        )
        .map_err(|_| Error::Conflict)?;
        let envelope: Value =
            serde_json::from_slice(&decision).map_err(|_| Error::InvalidDecision)?;
        Ok(json!({"action_id":action_id,"state":outcome,"decision":envelope,"replayed":false}))
    })();
    if let Err(error) = &evaluated
        && let Some(release_at) = DateTime::from_timestamp_millis(Utc::now().timestamp_millis())
    {
        let cleanup = if matches!(error, Error::Storage | Error::Configuration | Error::Random) {
            release_action_proposal_lease(&mut db, &lease, true, release_at)
        } else {
            let reason = match error {
                Error::Authentication => "IDENTITY_UNVERIFIED",
                Error::Forbidden => "DELEGATION_SCOPE_VIOLATION",
                Error::InvalidDecision | Error::ArchitecturalConflict => "POLICY_INVALID",
                Error::Request
                | Error::NotFound
                | Error::Expired
                | Error::Stale
                | Error::Conflict
                | Error::Replay => "ACTION_CHANGED",
                Error::Configuration | Error::Storage | Error::Random => "POLICY_UNAVAILABLE",
            };
            fail_action_proposal_evaluation(&mut db, &lease, reason, release_at)
        };
        // If cleanup itself is unavailable, the expiring lease remains the
        // recovery mechanism; the exact token fence prevents stale writes.
        let _ = cleanup;
    }
    evaluated
}

struct EvaluatedSignals {
    signals: Vec<veraxiv_policy::BoundDecisionSignal>,
    available: bool,
    disagreement: bool,
    runs: Vec<String>,
    expires: Option<DateTime<Utc>>,
}

#[allow(clippy::too_many_arguments)]
fn evaluate_required_signals(
    evaluation: &EvaluationConfig,
    db: &mut postgres::Client,
    policy: &veraxiv_policy::VerifiedActivePolicy,
    tenant: &str,
    action_id: &str,
    action_digest: &String,
    principal: &str,
    normalized: &Value,
    facts: &Value,
) -> Result<EvaluatedSignals, Error> {
    let mut signals = Vec::new();
    let mut signals_available = true;
    let mut provider_disagreement = false;
    let mut orchestration_runs = Vec::new();
    let mut orchestration_expiry: Option<DateTime<Utc>> = None;
    if !policy.bundle().required_signals().is_empty() {
        let evaluation_keys = configured_keys(&evaluation.provider_evaluation_keys)?;
        let socket_path = evaluation.signal_evaluator_socket_path.as_deref();
        if socket_path.is_none() && evaluation.model_orchestration.is_empty() {
            signals_available = false;
        }
        // Configured plans own exact per-provider sockets. A missing legacy
        // socket is unavailable only for a contract without a scoped plan.
        if socket_path.is_some() || !evaluation.model_orchestration.is_empty() {
            for required in policy.bundle().required_signals() {
                match veraxiv_execution::model_orchestration::configured(
                    &evaluation.model_orchestration,
                    tenant,
                    required,
                ) {
                    Ok(Some(plan)) => {
                        match veraxiv_execution::model_orchestration::evaluate(
                            db,
                            plan,
                            required,
                            &evaluation_keys,
                            evaluation.p256_enabled,
                            &evaluation.model_runtime_configuration,
                            tenant,
                            action_id,
                            &action_digest,
                            principal,
                            normalized,
                            facts,
                            policy.bundle().signal_ttl_ms(),
                        ) {
                            Ok(outcome) => {
                                orchestration_runs.push(outcome.run_id);
                                provider_disagreement |= outcome.disagreement;
                                if let Some(expiry) = outcome.expires_at {
                                    orchestration_expiry = Some(
                                        orchestration_expiry
                                            .map_or(expiry, |current| current.min(expiry)),
                                    );
                                }
                                if let Some(signal) = outcome.primary {
                                    signals.push(signal);
                                    continue;
                                }
                                signals_available = false;
                                break;
                            }
                            Err(_) => {
                                signals_available = false;
                                break;
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(_) => {
                        signals_available = false;
                        break;
                    }
                }
                let Some(socket_path) = socket_path else {
                    signals_available = false;
                    break;
                };
                let provider = match load_active_decision_provider_with_runtime_configuration(
                    db,
                    tenant,
                    required,
                    &evaluation_keys,
                    evaluation.p256_enabled,
                    !evaluation.model_runtime_configuration.is_empty(),
                ) {
                    Ok(Some(provider)) => provider,
                    _ => {
                        signals_available = false;
                        break;
                    }
                };
                let runtime_limits = match veraxiv_execution::model_configuration::limits(
                    db,
                    &evaluation.model_runtime_configuration,
                    tenant,
                    &provider,
                ) {
                    Ok(limits) => limits,
                    Err(_) => {
                        signals_available = false;
                        break;
                    }
                };
                let maximum_context_bytes = runtime_limits
                    .as_ref()
                    .map_or(provider.max_context_bytes, |limits| {
                        limits.maximum_context_bytes
                    });
                let (mut projected_input, mut input_digest) = match project_decision_input(
                    &provider.input_schema,
                    normalized,
                    facts,
                    maximum_context_bytes,
                ) {
                    Ok(projected) => projected,
                    Err(_) => {
                        signals_available = false;
                        break;
                    }
                };
                let original_input_digest = input_digest.clone();
                if runtime_limits.as_ref().is_some_and(|limits| limits.redact) {
                    projected_input = match veraxiv_crypto::model_redaction::redact_for_decision(
                        &provider.input_schema,
                        &projected_input,
                    ) {
                        Ok(input) => input,
                        Err(_) => {
                            signals_available = false;
                            break;
                        }
                    };
                    input_digest = match veraxiv_crypto::canonicalize_value(&projected_input) {
                        Ok(bytes) if bytes.len() <= maximum_context_bytes => {
                            veraxiv_crypto::raw_digest(&bytes)
                        }
                        _ => {
                            signals_available = false;
                            break;
                        }
                    };
                }
                let mut provider_deadline_ms = provider.contract["budgets"]["provider_deadline_ms"]
                    .as_u64()
                    .unwrap_or(1)
                    .clamp(1, 60_000);
                if let Some(limits) = runtime_limits.as_ref() {
                    provider_deadline_ms = provider_deadline_ms.min(limits.timeout_ms);
                }
                let request = json!({
                    "schema_version":"1.1", "tenant_id":tenant,
                    "contract":{"id":provider.contract_id,"version":provider.contract_version,"package_digest":provider.contract_digest,"definition":provider.contract,"input_schema":provider.input_schema,"output_schema":provider.output_schema},
                    "provider":{"provider_id":provider.provider_id,"model":provider.model,"version":provider.version},
                    "input":projected_input,"input_digest":input_digest,
                    "deadline_ms":provider_deadline_ms
                });
                let attempt =
                    if let Some(limits) = runtime_limits.as_ref().filter(|limits| limits.hosted) {
                        let attempt = veraxiv_execution::model_attempt::Attempt {
                            id: fresh_id().map_err(|_| Error::Random)?,
                            tenant,
                            action: action_id,
                            action_digest: &action_digest,
                            principal,
                            limits,
                            provider: &provider,
                            original_digest: original_input_digest,
                            egress_digest: input_digest.clone(),
                            request_digest: veraxiv_crypto::raw_digest(
                                &veraxiv_crypto::canonicalize_value(&request)
                                    .map_err(|_| Error::Request)?,
                            ),
                        };
                        if attempt.record(db, "PREPARED").is_err() {
                            signals_available = false;
                            break;
                        }
                        Some(attempt)
                    } else {
                        None
                    };
                let socket = Path::new(socket_path);
                let raw = match evaluate_decision_signal_over_unix(
                    socket,
                    &request,
                    Duration::from_millis(provider_deadline_ms),
                ) {
                    Ok(raw) => raw,
                    Err(_) => {
                        if let Some(attempt) = &attempt {
                            let _ = attempt.record(db, "UNCONFIRMED");
                        }
                        signals_available = false;
                        break;
                    }
                };
                match bind_decision_signal(
                    &raw,
                    SignalExpectation {
                        tenant_id: tenant,
                        action_digest: action_digest.clone(),
                        required,
                        contract_version: provider.contract_version,
                        provider_id: &provider.provider_id,
                        provider_model: &provider.model,
                        provider_version: &provider.version,
                        lifecycle_evidence_digest: provider.lifecycle_evidence_digest.clone(),
                        lifecycle_evidence: &json!({
                            "envelope":provider.lifecycle_envelope,
                            "report":provider.lifecycle_report,
                            "report_digest":provider.lifecycle_report_digest
                        }),
                        input_digest: &input_digest,
                        output_schema: &provider.output_schema,
                        now: Utc::now(),
                        maximum_ttl_ms: policy.bundle().signal_ttl_ms(),
                    },
                ) {
                    Ok(signal) => {
                        if let Some(attempt) = &attempt {
                            if attempt.record(db, "BINDING_VERIFIED").is_err() {
                                signals_available = false;
                                break;
                            }
                        }
                        signals.push(signal);
                    }
                    Err(_) => {
                        if let Some(attempt) = &attempt {
                            let _ = attempt.record(db, "UNCONFIRMED");
                        }
                        signals_available = false;
                        break;
                    }
                }
            }
        }
    }
    if !signals_available {
        signals.clear();
    }

    Ok(EvaluatedSignals {
        signals,
        available: signals_available,
        disagreement: provider_disagreement,
        runs: orchestration_runs,
        expires: orchestration_expiry,
    })
}

// Reevaluation may refresh the decision, never the immutable intent's lifetime.
fn require_live_intent(intent: &Value, now: DateTime<Utc>) -> Result<(), Error> {
    let created = timestamp(
        intent["created_at"]
            .as_str()
            .ok_or(Error::InvalidDecision)?,
    )?;
    let expires = timestamp(
        intent["expires_at"]
            .as_str()
            .ok_or(Error::InvalidDecision)?,
    )?;
    if created > now || expires <= now || expires <= created {
        return Err(Error::Expired);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn reevaluate_proposal(
    service: &Service,
    identity: &mut IdentityStore,
    auth_context: &veraxiv_identity::store::AuthenticatedContext,
    projection: &Value,
    action_id: &str,
    tenant: &str,
    organization: &str,
    principal: &str,
    agent: Option<&str>,
    instance: Option<&str>,
    db: &mut postgres::Client,
    previous: &Value,
    now: DateTime<Utc>,
) -> Result<Value, Error> {
    let evaluation = service
        .config
        .evaluation
        .as_ref()
        .ok_or(Error::Configuration)?;
    let signer = service
        .evaluation_signer
        .as_deref()
        .ok_or(Error::Configuration)?;
    let normalized = previous["normalized_intent"].clone();
    require_live_intent(&normalized, now)?;
    veraxiv_contracts::validate("action-intent", &normalized).map_err(|error| {
        eprintln!("reevaluation action contract invalid: {error:?}");
        Error::InvalidDecision
    })?;
    let action_digest = object_digest(
        "action-intent",
        &veraxiv_crypto::canonicalize_value(&normalized).map_err(|error| {
            eprintln!("reevaluation action canonicalization failed: {error:?}");
            Error::InvalidDecision
        })?,
    )
    .map_err(|error| {
        eprintln!("reevaluation action digest failed: {error:?}");
        Error::InvalidDecision
    })?;
    if normalized["tenant_id"] != tenant
        || normalized["action_id"] != action_id
        || normalized["principal_id"] != principal
        || normalized["organization_id"] != organization
        || previous["decision"]["payload"]["action_digest"] != action_digest
        || projection["valid_until"].as_str().is_none()
    {
        return Err(Error::Authentication);
    }
    let facts = delegation_facts(&normalized, &action_digest)?;
    let authority = Authority::new(
        tenant.to_owned(),
        organization.to_owned(),
        service.config.delegation_profile_id.clone(),
        service.config.delegation_uncertainty_ms,
        service.config.delegation_tolerance_ms,
    )
    .map_err(|_| Error::Configuration)?;
    let delegation = authority
        .validate_current(identity, auth_context, &facts)
        .map_err(|_| Error::Forbidden)?;
    let delegation_digest = veraxiv_execution::policy_state_digest(&delegation["snapshot"])?;
    let delegation_generation = delegation["snapshot"]["delegation_generation"]
        .as_u64()
        .ok_or(Error::Forbidden)?;
    let policy = load_active_policy(
        db,
        tenant,
        &configured_keys(&evaluation.bundle_keys)?,
        &configured_keys(&evaluation.activation_keys)?,
        evaluation.p256_enabled,
    )
    .map_err(|error| {
        eprintln!("reevaluation active policy invalid: {error:?}");
        Error::InvalidDecision
    })?;
    let proposal_digest = read_proposal_digest(db, tenant, action_id, principal)?;
    let evidence = resolve_action_evidence(
        identity,
        db,
        EvidenceEvaluation {
            context: auth_context,
            tenant,
            action_id,
            proposal_digest: &proposal_digest,
            intent: &normalized,
            bundle: policy.bundle(),
            configured: evaluation.evidence.as_ref(),
            managed_merge_selected: managed_merge_selected(&service.config.adapters, &normalized),
            cloudrun_collector: evaluation.cloudrun_state_collector.as_ref(),
            now,
        },
    )?;

    let approval_context = if previous["expired"] == false
        && previous["decision"]["payload"]["policy_bundle_digest"] == policy.bundle().digest()
        && previous["decision"]["payload"]["activation_generation"]
            == policy.activation().generation()
        && previous["decision"]["payload"]["delegation_state_digest"] == delegation_digest
        && previous["decision"]["payload"]["delegation_generation"] == delegation_generation
        && previous["decision"]["payload"]["evidence_root"] == evidence.root
    {
        ApprovalContext::from_verified_evaluation(
            tenant,
            action_id,
            previous,
            policy.bundle().required_approvals(),
            u64::try_from(policy.bundle().approval_ttl_ms()).map_err(|_| Error::InvalidDecision)?,
            7_200_000,
            true,
        )
        .ok()
    } else {
        None
    };
    if policy.bundle().required_approvals().is_empty() {
        return Err(Error::InvalidDecision);
    }
    let (
        approval_satisfied,
        approval_denied,
        approval_status,
        approval_evidence_digest,
        expected_reviewer_authority,
        approval_snapshot,
    ) = current_approval_state(
        service,
        db,
        tenant,
        action_id,
        principal,
        &action_digest,
        &policy,
        approval_context.as_ref(),
        now,
        evaluation.p256_enabled,
        &delegation_digest,
        &evidence.root,
    )
    .inspect_err(|error| {
        eprintln!("reevaluation approval snapshot invalid: {error:?}");
    })?;
    if evaluation.risk_tier == "R4" && policy.bundle().required_approvals().is_empty() {
        return Err(Error::InvalidDecision);
    }
    if previous["approval_evidence_digest"] == approval_evidence_digest {
        return Ok(previous.clone());
    }
    let runtime = PolicyRuntime::start(
        policy.bundle(),
        Some(Path::new(&evaluation.opa_binary)),
        Some(Path::new(&evaluation.private_directory)),
    )
    .map_err(|_| Error::Configuration)?;
    let policy_input = json!({
        "valid":true,
        "scope":{"allowed":true},
        "signals":{"mandatory_available":policy.bundle().required_signals().is_empty()},
        "evidence":{"ready":evidence.ready},
        "facts":evidence.facts,
        "approval":{"required":evaluation.risk_tier == "R4","satisfied":approval_satisfied,"denied":approval_denied},
        "pending":false
    });
    let evaluated = evaluate_required_signals(
        evaluation,
        db,
        &policy,
        tenant,
        action_id,
        &action_digest,
        principal,
        &normalized,
        &evidence.facts,
    )?;
    let result = if evaluated.available && evaluated.disagreement {
        runtime.evaluate_provider_disagreement()
    } else if evaluated.available && !evaluated.signals.is_empty() {
        runtime
            .evaluate_with_signals(&policy_input, &evaluated.signals)
            .unwrap_or_else(|_| runtime.evaluate_fail_closed(&policy_input))
    } else {
        runtime.evaluate_fail_closed(&policy_input)
    };
    let decision_now =
        DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or(Error::Expired)?;
    require_live_intent(&normalized, decision_now)?;
    let decision = veraxiv_policy::signed_decision_until_with_p256(
        &result,
        &DecisionContext {
            tenant_id: tenant.to_owned(),
            action_id: action_id.to_owned(),
            action_digest: action_digest.clone(),
            principal_id: principal.to_owned(),
            agent_id: agent.map(str::to_owned),
            agent_instance_id: instance.map(str::to_owned),
            delegation_state_digest: delegation_digest,
            delegation_generation,
            evidence_root: evidence.root,
            signals: evaluated.signals.clone(),
            risk_tier: evaluation.risk_tier.clone(),
            issuer: evaluation.decision_issuer.clone(),
            key_id: evaluation.decision_key_id.clone(),
            algorithm: match signer.trusted_key().algorithm {
                Algorithm::Ed25519 => "Ed25519",
                Algorithm::P256 => "P256",
            }
            .into(),
        },
        policy.bundle(),
        signer,
        decision_now,
        if evaluated.available {
            evaluated.expires
        } else {
            None
        },
        evaluation.p256_enabled,
    )
    .map_err(|error| {
        eprintln!("reevaluation signed decision invalid: {error:?}");
        Error::InvalidDecision
    })?;
    for run in &evaluated.runs {
        veraxiv_execution::model_orchestration::bind_decision(
            db,
            tenant,
            action_id,
            &action_digest,
            run,
            &decision,
        )?;
    }
    let outcome = publish_reevaluation(
        db,
        ReevaluationPublication {
            signals: &evaluated.signals,
            tenant_id: tenant,
            action_id,
            principal_id: principal,
            action_digest: &action_digest,
            predecessor_digest: previous["decision_digest"]
                .as_str()
                .ok_or(Error::InvalidDecision)?,
            approval_evidence_digest: &approval_evidence_digest,
            approval_context_digest: approval_context
                .as_ref()
                .map(|context| context.decision_context_digest.as_str()),
            approval_status: &approval_status,
            expected_reviewer_authority: &expected_reviewer_authority,
            approval_snapshot: &approval_snapshot,
            decision_envelope: &decision,
            evidence_records: &evidence.records,
        },
        &policy,
        &service.evaluation_decision_keys,
        evaluation.p256_enabled,
        decision_now,
    )
    .map_err(|_| Error::Conflict)?;
    let envelope: Value = serde_json::from_slice(&decision).map_err(|_| Error::InvalidDecision)?;
    let state = read_action_state_projection(db, tenant, action_id, principal)
        .map_err(|_| Error::Storage)?
        .ok_or(Error::NotFound)?;
    Ok(
        json!({"action_id":action_id,"state":outcome,"decision":envelope,"approval_status":state["approval_status"],"replayed":false}),
    )
}

#[allow(clippy::too_many_arguments)]
fn collector_signer(
    tenant: &str,
    issuer: &str,
    key_id: &str,
    seed: &str,
    profile: Option<&str>,
    evidence: &EvidenceConfig,
    now: DateTime<Utc>,
) -> Result<Box<dyn veraxiv_crypto::signing::ScopedSigner>, Error> {
    let roots = configured_keys(&evidence.trusted_keys)?;
    Ok(veraxiv_execution::decision_custody::DecisionCustody {
        purpose: veraxiv_execution::decision_custody::Purpose::EvidenceCollector,
        tenant,
        issuer,
        key_id,
        seed_hex: seed,
        managed_profile: profile.map(Path::new),
        roots: &roots,
        p256_enabled: evidence.p256_enabled,
        hosted: std::env::var("VERAXIV_RUNTIME_MODE").as_deref() == Ok("HOSTED_MANAGED"),
    }
    .signer(now)?
    .0)
}

fn approval_signer(
    config: &ApprovalConfig,
    selected: &ApprovalSignerConfig,
    now: DateTime<Utc>,
) -> Result<
    (
        Box<dyn veraxiv_crypto::signing::ScopedSigner>,
        Vec<TrustedKey>,
    ),
    Error,
> {
    let roots = configured_keys(&config.signing_keys)?;
    veraxiv_execution::decision_custody::DecisionCustody {
        purpose: veraxiv_execution::decision_custody::Purpose::HumanApproval,
        tenant: &selected.tenant_id,
        issuer: &selected.issuer,
        key_id: &selected.key_id,
        seed_hex: &selected.seed_hex,
        managed_profile: selected
            .managed_signer_profile_path
            .as_deref()
            .map(Path::new),
        roots: &roots,
        p256_enabled: config.p256_enabled,
        hosted: std::env::var("VERAXIV_RUNTIME_MODE").as_deref() == Ok("HOSTED_MANAGED"),
    }
    .signer(now)
}

fn current_approval_state(
    service: &Service,
    db: &mut postgres::Client,
    tenant: &str,
    action_id: &str,
    principal: &str,
    action_digest: &str,
    policy: &veraxiv_policy::VerifiedActivePolicy,
    context: Option<&ApprovalContext>,
    now: DateTime<Utc>,
    p256_enabled: bool,
    delegation_digest: &str,
    evidence_root: &str,
) -> Result<(bool, bool, String, String, Value, Value), Error> {
    db.query_one(
        "SELECT set_config('veraxiv.tenant_id',$1,false)",
        &[&tenant],
    )
    .map_err(|_| Error::Storage)?;
    let rows = if let Some(context) = context {
        db.query(
        "SELECT a.approval_id,a.action_digest,a.decision_context_digest,a.reviewer_principal_id,a.disposition,a.envelope, \
                r.version AS reviewer_version,r.status AS reviewer_status,r.roles,r.scope,p.principal_type,p.status AS principal_status,t.status AS tenant_status \
         FROM vrx_approval.approvals a \
         JOIN vrx_approval.reviewers r ON r.tenant_id=a.tenant_id AND r.principal_id=a.reviewer_principal_id \
         JOIN vrx_identity.principals p ON p.tenant_id=r.tenant_id AND p.principal_id=r.principal_id \
         JOIN vrx_identity.tenants t ON t.tenant_id=r.tenant_id \
         WHERE a.tenant_id=$1 AND a.action_id=$2 AND a.decision_context_digest=$3 \
         ORDER BY a.issued_at,a.approval_id LIMIT 1025",
        &[&tenant, &action_id, &context.decision_context_digest],
    ).map_err(|_| Error::Storage)?
    } else {
        Vec::new()
    };
    // A bounded candidate set is safe only if overflow fails closed. Scoping the
    // query to the exact stable context prevents stale approvals from consuming
    // this budget and hiding a current-context denial or required role.
    if rows.len() > 1024 {
        return Err(Error::InvalidDecision);
    }
    let mut signer_keys = Vec::new();
    if let Some(config) = service.config.approval.as_ref() {
        for signer in config
            .signers
            .iter()
            .filter(|value| value.tenant_id == tenant)
        {
            if config.signing_keys.is_empty() {
                // Legacy local roots only. Managed custody requires independently configured roots.
                signer_keys.extend(approval_signer(config, signer, now)?.1);
            } else {
                signer_keys = configured_keys(&config.signing_keys)?;
            }
        }
    }
    let bundle_digest = policy.bundle().digest();
    let generation = policy.activation().generation();
    let mut role_list: Vec<String> = policy
        .bundle()
        .required_approvals()
        .iter()
        .map(|role| {
            role.as_str()
                .ok_or_else(|| {
                    eprintln!("approval role in verified policy is not a string");
                    Error::InvalidDecision
                })
                .map(str::to_owned)
        })
        .collect::<Result<_, _>>()?;
    role_list.sort();
    role_list.dedup();
    let mut snapshots = Vec::with_capacity(rows.len());
    let mut reviewer_authority = std::collections::BTreeMap::<String, Value>::new();
    let mut valid_approvals = Vec::new();
    let mut basis_digests = std::collections::HashSet::new();
    if let Some(context) = context {
        basis_digests.insert(context.basis_decision_digest.clone());
    }
    let history = db.query(
        "SELECT decision_digest,decision_envelope,outcome FROM vrx_control.action_evaluations WHERE tenant_id=$1 AND action_id=$2 \
         UNION ALL SELECT decision_digest,decision_envelope,outcome FROM vrx_control.action_reevaluation_runs WHERE tenant_id=$1 AND action_id=$2",
        &[&tenant, &action_id],
    ).map_err(|_| Error::Storage)?;
    for basis in history {
        let digest: String = basis
            .try_get("decision_digest")
            .map_err(|_| Error::Storage)?;
        let bytes: Vec<u8> = basis
            .try_get("decision_envelope")
            .map_err(|_| Error::Storage)?;
        let outcome: String = basis.try_get("outcome").map_err(|_| Error::Storage)?;
        let basis_envelope: Value = serde_json::from_slice(&bytes).map_err(|error| {
            eprintln!("approval basis decision envelope is malformed: {error}");
            Error::InvalidDecision
        })?;
        let basis_bundle = basis_envelope["payload"]["policy_bundle_digest"]
            .as_str()
            .unwrap_or("");
        let basis_generation = basis_envelope["payload"]["activation_generation"]
            .as_u64()
            .unwrap_or(0);
        if outcome == "REQUIRE_APPROVAL"
            && verify_policy_decision(
                &bytes,
                &DecisionExpectation {
                    tenant_id: tenant,
                    action_id,
                    action_digest,
                    policy_bundle_digest: basis_bundle,
                    activation_generation: basis_generation,
                },
                &service.evaluation_decision_keys,
                now,
                p256_enabled,
            )
            .is_ok()
        {
            basis_digests.insert(digest);
        }
    }
    for row in rows {
        let envelope: Value = row.try_get("envelope").map_err(|_| Error::Storage)?;
        let bytes = serde_json::to_vec(&envelope).map_err(|error| {
            eprintln!("stored approval envelope cannot be serialized: {error}");
            Error::InvalidDecision
        })?;
        let reviewer: String = row
            .try_get("reviewer_principal_id")
            .map_err(|_| Error::Storage)?;
        let stored_approval_id: String = row.try_get("approval_id").map_err(|_| Error::Storage)?;
        let stored_disposition: String = row.try_get("disposition").map_err(|_| Error::Storage)?;
        let reviewer_status: String = row.try_get("reviewer_status").map_err(|_| Error::Storage)?;
        let principal_status: String = row
            .try_get("principal_status")
            .map_err(|_| Error::Storage)?;
        let principal_type: String = row.try_get("principal_type").map_err(|_| Error::Storage)?;
        let tenant_status: String = row.try_get("tenant_status").map_err(|_| Error::Storage)?;
        let current_roles: Vec<String> = row.try_get("roles").map_err(|_| Error::Storage)?;
        let current_scope: Value = row.try_get("scope").map_err(|_| Error::Storage)?;
        let reviewer_version: i64 = row
            .try_get("reviewer_version")
            .map_err(|_| Error::Storage)?;
        reviewer_authority.insert(
            reviewer.clone(),
            json!({
                "reviewer_principal_id":reviewer.clone(),
                "reviewer_version":reviewer_version,
                "reviewer_status":reviewer_status.clone(),
                "reviewer_roles":current_roles.clone(),
                "reviewer_scope":current_scope.clone(),
                "principal_type":principal_type.clone(),
                "principal_status":principal_status.clone(),
                "tenant_status":tenant_status.clone(),
            }),
        );
        let snapshot_index = snapshots.len();
        snapshots.push(json!({"envelope":envelope.clone(),"reviewer_version":reviewer_version,"reviewer_status":reviewer_status.clone(),"principal_status":principal_status.clone(),
            "principal_type":principal_type.clone(),"tenant_status":tenant_status.clone(),"roles":current_roles.clone(),"scope":current_scope.clone(),"eligible":false}));
        let Some(context) = context else { continue };
        if verify_envelope(
            &bytes,
            "approval-record",
            tenant,
            &signer_keys,
            service
                .config
                .approval
                .as_ref()
                .is_some_and(|config| config.p256_enabled),
        )
        .is_err()
            || envelope["payload"]["action_id"] != action_id
            || envelope["payload"]["action_digest"] != action_digest
            || envelope["payload"]["decision_context_digest"] != context.decision_context_digest
            || envelope["payload"]["reviewer_principal_id"] != reviewer
            || envelope["payload"]["disposition"] != stored_disposition
            || envelope["payload"]["approval_id"] != stored_approval_id
            || row.try_get::<_, String>("action_digest").ok().as_deref() != Some(action_digest)
            || row
                .try_get::<_, String>("decision_context_digest")
                .ok()
                .as_deref()
                != Some(context.decision_context_digest.as_str())
            || !basis_digests.contains(
                envelope["payload"]["basis_decision_digest"]
                    .as_str()
                    .unwrap_or(""),
            )
            || reviewer_status != "active"
            || principal_status != "active"
            || tenant_status != "active"
            || principal_type != "human"
            || reviewer == principal
        {
            continue;
        }
        let issued = envelope["payload"]["issued_at"]
            .as_str()
            .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
            .map(|value| value.with_timezone(&Utc));
        let expires = envelope["payload"]["expires_at"]
            .as_str()
            .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
            .map(|value| value.with_timezone(&Utc));
        if issued.is_none_or(|value| value > now) || expires.is_none_or(|value| value <= now) {
            continue;
        }
        let envelope_roles: Vec<String> = envelope["payload"]["roles"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        if !envelope_roles
            .iter()
            .all(|role| current_roles.contains(role))
            || !veraxiv_approval::reviewer_authorized_for_context(
                &reviewer,
                &current_roles,
                &current_scope,
                context,
            )
        {
            continue;
        }
        snapshots[snapshot_index]["eligible"] = json!(true);
        valid_approvals.push((
            reviewer,
            envelope["payload"]["disposition"]
                .as_str()
                .unwrap_or("")
                .to_owned(),
            envelope_roles,
        ));
    }
    let expected_reviewer_authority = Value::Array(reviewer_authority.into_values().collect());
    let snapshot = json!({"bundle_digest":bundle_digest,"generation":generation,"delegation_digest":delegation_digest,
        "evidence_root":evidence_root,"context_digest":context.map(|value|value.decision_context_digest.as_str()),"records":snapshots});
    let evidence_digest = object_digest(
        "approval-evidence-snapshot",
        &veraxiv_crypto::canonicalize_value(&snapshot).map_err(|_| Error::InvalidDecision)?,
    )
    .map_err(|_| Error::InvalidDecision)?;
    if valid_approvals
        .iter()
        .any(|(_, disposition, _)| disposition == "DENIED")
    {
        return Ok((
            false,
            true,
            "APPROVAL_DENIED".into(),
            evidence_digest,
            expected_reviewer_authority,
            snapshot,
        ));
    }
    let eligible = valid_approvals
        .iter()
        .filter(|(_, disposition, _)| disposition == "APPROVED")
        .map(|(reviewer, _, roles)| (reviewer.clone(), roles.clone()))
        .collect::<Vec<_>>();
    let all_roles_covered = role_list.len() == policy.bundle().required_approvals().len()
        && veraxiv_approval::distinct_reviewers_cover_roles(&role_list, &eligible);
    let status = if all_roles_covered {
        "APPROVED"
    } else {
        "WAITING_APPROVAL"
    };
    Ok((
        all_roles_covered,
        false,
        status.into(),
        evidence_digest,
        expected_reviewer_authority,
        snapshot,
    ))
}

struct ResolvedActionEvidence {
    facts: Value,
    root: String,
    ready: bool,
    records: Vec<Value>,
}

struct EvidenceEvaluation<'a> {
    managed_merge_selected: bool,
    context: &'a veraxiv_identity::store::AuthenticatedContext,
    tenant: &'a str,
    action_id: &'a str,
    proposal_digest: &'a str,
    intent: &'a Value,
    bundle: &'a veraxiv_policy::VerifiedBundle,
    configured: Option<&'a EvidenceConfig>,
    cloudrun_collector: Option<&'a CloudRunStateCollector>,
    now: DateTime<Utc>,
}

// Inputs come from the verified active bundle and private installed source.
// No request-body ready/approval flag can satisfy this policy prerequisite.
fn release_source_policy_matches(
    intent: &Value,
    required_facts: &[&str],
    configured: bool,
) -> bool {
    intent["action_type"] != "code.release"
        || (configured
            && required_facts
                .iter()
                .filter(|fact| **fact == "release.readiness")
                .count()
                == 1)
}
fn managed_merge_selected(adapters: &HashMap<String, AdapterConfig>, intent: &Value) -> bool {
    intent["action_type"] == "code.merge"
        && intent["normalizer_id"] == "github-merge"
        && intent["normalizer_version"] == "1.1"
        && adapters.get("github-merge:1.1").is_some_and(|a| {
            a.adapter_id == "github-merge"
                && a.version == "1.1"
                && a.audience == "veraxiv-github-managed-merge-adapter"
        })
}
fn managed_merge_source_policy_matches(
    selected: bool,
    required: &[&str],
    configured: bool,
) -> bool {
    !selected
        || (configured
            && required
                .iter()
                .filter(|f| **f == "github.merge.readiness")
                .count()
                == 1)
}

fn resolve_action_evidence(
    identity: &mut IdentityStore,
    settings_database: &mut postgres::Client,
    request: EvidenceEvaluation<'_>,
) -> Result<ResolvedActionEvidence, Error> {
    let EvidenceEvaluation {
        context,
        tenant,
        action_id,
        proposal_digest,
        intent,
        bundle,
        configured,
        managed_merge_selected,
        cloudrun_collector,
        now,
    } = request;
    let required_facts = bundle
        .required_facts()
        .iter()
        .map(|fact| fact.as_str().ok_or(Error::InvalidDecision))
        .collect::<Result<Vec<_>, _>>()?;
    if !release_source_policy_matches(
        intent,
        &required_facts,
        configured
            .and_then(|config| config.github_release.as_ref())
            .is_some(),
    ) {
        return Err(Error::InvalidDecision);
    }
    if !managed_merge_source_policy_matches(
        managed_merge_selected,
        &required_facts,
        configured
            .and_then(|c| c.github_managed_merge.as_ref())
            .is_some(),
    ) {
        return Err(Error::InvalidDecision);
    }
    let task_refs = intent["task_refs"].as_array().ok_or(Error::Request)?;
    let artifact_refs = intent["artifact_refs"].as_array().ok_or(Error::Request)?;
    let context_refs = intent["context_refs"].as_array().ok_or(Error::Request)?;
    let has_references =
        !task_refs.is_empty() || !artifact_refs.is_empty() || !context_refs.is_empty();
    let Some(configured) = configured else {
        return Ok(ResolvedActionEvidence {
            facts: json!({}),
            root: veraxiv_crypto::raw_digest(b""),
            ready: required_facts.is_empty() && !has_references,
            records: vec![],
        });
    };
    let key_provider = open_tenant_key_provider(&configured.key_provider_path)
        .map_err(|_| Error::Configuration)?;
    let blob_store = Arc::new(
        BlobStore::open(&configured.object_directory, key_provider)
            .map_err(|_| Error::Configuration)?,
    );
    let store = EvidenceStore::new(blob_store);
    let task_ids = task_refs
        .iter()
        .map(|item| item["id"].as_str().map(str::to_owned).ok_or(Error::Request))
        .collect::<Result<Vec<_>, _>>()?;
    let artifacts = artifact_refs
        .iter()
        .map(|item| {
            Ok(RelatedArtifact {
                id: item["id"].as_str().ok_or(Error::Request)?.to_owned(),
                digest: item["digest"].as_str().ok_or(Error::Request)?.to_owned(),
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let evidence_ids = store
        .related_ids(identity, context, action_id, &task_ids, &artifacts, 64)
        .map_err(map_evidence_error)?;
    let trusted_keys = configured_keys(&configured.trusted_keys)?;
    let mut records = Vec::new();
    let mut managed_contexts_resolved = false;
    let mut record_payloads = Vec::new();
    let mut total_content_bytes = 0usize;
    for evidence_id in evidence_ids {
        let retrieved = match store.retrieve_with_p256(
            identity,
            context,
            &evidence_id,
            &trusted_keys,
            now,
            configured.p256_enabled,
        ) {
            Ok(record) => record,
            Err(veraxiv_evidence::Error::NotFound) => continue,
            Err(error) => return Err(map_evidence_error(error)),
        };
        let Some(content) = retrieved.content else {
            continue;
        };
        total_content_bytes = total_content_bytes
            .checked_add(content.len())
            .filter(|size| *size <= MAX_REQUEST_BYTES)
            .ok_or(Error::InvalidDecision)?;
        let envelope: Value =
            serde_json::from_slice(&retrieved.envelope).map_err(|_| Error::InvalidDecision)?;
        let payload = envelope.get("payload").ok_or(Error::InvalidDecision)?;
        if payload["tenant_id"].as_str() != Some(tenant)
            || payload["evidence_id"].as_str() != Some(evidence_id.as_str())
        {
            return Err(Error::InvalidDecision);
        }
        let action_bound = payload["related_actions"]
            .as_array()
            .is_some_and(|values| values.iter().any(|value| value.as_str() == Some(action_id)));
        let related_tasks = payload["related_tasks"]
            .as_array()
            .ok_or(Error::InvalidDecision)?;
        let related_artifacts = payload["related_artifacts"]
            .as_array()
            .ok_or(Error::InvalidDecision)?;
        let binds_reference = action_bound
            || task_ids.iter().any(|task| {
                related_tasks
                    .iter()
                    .any(|value| value.as_str() == Some(task))
            })
            || artifacts.iter().any(|artifact| {
                related_artifacts.iter().any(|value| {
                    value["id"].as_str() == Some(artifact.id.as_str())
                        && value["digest"].as_str() == Some(artifact.digest.as_str())
                })
            });
        if !binds_reference {
            return Err(Error::InvalidDecision);
        }
        let verified_evidence = VerifiedEvidence::verify_with_p256(
            &retrieved.envelope,
            &content,
            tenant,
            &trusted_keys,
            configured.p256_enabled,
        )
        .map_err(map_evidence_error)?;
        // Other immutable actions may share tasks/artifacts. Their signed
        // release-specific facts cannot satisfy or poison this action's source.
        if payload["type"] == "github.merge.readiness" && !action_bound {
            continue;
        }
        if payload["type"] == "github.merge.readiness" {
            if !managed_merge_selected {
                return Err(Error::InvalidDecision);
            }
            let installed = configured
                .github_managed_merge
                .as_ref()
                .ok_or(Error::InvalidDecision)?;
            let proof = veraxiv_execution::github_merge_evidence::verify_with_roots(
                &installed.profile,
                &installed.source,
                &veraxiv_execution::github_merge_evidence::Binding {
                    intent,
                    proposal_digest,
                    record_digest: verified_evidence.record_digest(),
                },
                &trusted_keys,
                &installed.configuration,
                configured.p256_enabled,
                &content,
                &retrieved.envelope,
                Utc::now(),
            )
            .map_err(|_| Error::InvalidDecision)?;
            let mut tx = settings_database
                .transaction()
                .map_err(|_| Error::Storage)?;
            tx.batch_execute("SET LOCAL lock_timeout='3s';SET LOCAL statement_timeout='5s'")
                .map_err(|_| Error::Storage)?;
            tx.query_one("SELECT set_config('veraxiv.tenant_id',$1,true)", &[&tenant])
                .map_err(|_| Error::Storage)?;
            veraxiv_execution::github_merge_configuration::current(
                &mut tx,
                tenant,
                proof.configuration(),
            )
            .map_err(|_| Error::InvalidDecision)?;
            tx.commit().map_err(|_| Error::Storage)?;
            managed_contexts_resolved =
                proof.resolves_contexts(&installed.profile, intent, Utc::now());
        }
        if payload["type"] == "release.readiness" && !action_bound {
            continue;
        }
        if payload["type"] == "release.readiness" {
            let release = configured
                .github_release
                .as_ref()
                .ok_or(Error::InvalidDecision)?;
            if intent["action_type"] != "code.release" {
                return Err(Error::InvalidDecision);
            }
            let proof = veraxiv_execution::github_release_evidence::verify_with_roots(
                &release.profile,
                &release.source,
                &veraxiv_execution::github_release_evidence::Binding {
                    intent,
                    proposal_digest,
                    record_digest: verified_evidence.record_digest(),
                },
                &trusted_keys,
                &release.configuration,
                configured.p256_enabled,
                &content,
                &retrieved.envelope,
                now,
            )
            .map_err(|_| Error::InvalidDecision)?;
            let mut tx = settings_database
                .transaction()
                .map_err(|_| Error::Storage)?;
            tx.batch_execute("SET LOCAL lock_timeout='3s';SET LOCAL statement_timeout='5s'")
                .map_err(|_| Error::Storage)?;
            tx.query_one("SELECT set_config('veraxiv.tenant_id',$1,true)", &[&tenant])
                .map_err(|_| Error::Storage)?;
            veraxiv_execution::github_release_configuration::current(
                &mut tx,
                tenant,
                proof.configuration(),
            )
            .map_err(|_| Error::InvalidDecision)?;
            tx.commit().map_err(|_| Error::Storage)?;
        }
        if payload["type"] == "cloudrun.state" {
            let collector = cloudrun_collector.ok_or(Error::InvalidDecision)?;
            if !action_bound
                || payload["trust_class"] != "first_party_observed"
                || payload["issuer"] != collector.issuer
                || payload["key_id"] != collector.key_id
                || payload["source_id"] != collector.source_id
                || payload["collector_identity"] != collector.collector_identity
            {
                return Err(Error::InvalidDecision);
            }
            let fact = veraxiv_crypto::parse(&content).map_err(|_| Error::InvalidDecision)?;
            if fact.as_object().is_none_or(|object| object.len() != 5)
                || fact["schema_version"] != "1.0"
                || fact["action_id"] != action_id
                || fact["proposal_digest"] != proposal_digest
                || fact["requester_principal_id"] != context.principal_hint()
                || fact["observation"]["observed_at"] != payload["observed_at"]
            {
                return Err(Error::InvalidDecision);
            }
            let mut snapshot = fact["observation"].clone();
            if snapshot.as_object().is_none_or(|object| object.len() != 6) {
                return Err(Error::InvalidDecision);
            }
            snapshot
                .as_object_mut()
                .ok_or(Error::InvalidDecision)?
                .remove("observed_at");
            let preconditions = parse_cloudrun_preconditions(
                &snapshot,
                &json!({"project":intent["resource"]["project"],"region":intent["resource"]["region"],"service":intent["resource"]["service"]}),
            )?;
            if intent["parameters"]["expected_current_image"] != preconditions.current_image
                || intent["parameters"]["expected_generation"] != preconditions.generation
                || intent["parameters"]["expected_etag"] != preconditions.etag
                || intent["parameters"]["expected_serving_revision"]
                    != preconditions.serving_revision
            {
                return Err(Error::InvalidDecision);
            }
        }
        record_payloads.push((payload.clone(), content, retrieved.freshness));
        records.push(envelope);
    }
    let root =
        veraxiv_crypto::evidence_envelope_root(&records).map_err(|_| Error::InvalidDecision)?;
    let mut fact_values = serde_json::Map::new();
    let max_age = chrono::Duration::milliseconds(bundle.evidence_ttl_ms());
    let mut facts_ready = true;
    for fact in required_facts {
        let matching = record_payloads
            .iter()
            .filter(|(payload, content, freshness)| {
                payload["type"].as_str() == Some(fact)
                    && payload["trust_class"].as_str() == Some("first_party_observed")
                    && *freshness == Freshness::Fresh
                    && timestamp(payload["observed_at"].as_str().unwrap_or(""))
                        .is_ok_and(|observed| now - observed <= max_age)
                    && content.len() <= 1_048_576
            })
            .collect::<Vec<_>>();
        if matching.len() != 1 {
            facts_ready = false;
            continue;
        }
        let (_, content, _) = matching[0];
        let value: Value = match serde_json::from_slice(content) {
            Ok(value) => value,
            Err(_) => {
                facts_ready = false;
                continue;
            }
        };
        veraxiv_crypto::canonicalize_value(&value).map_err(|_| Error::InvalidDecision)?;
        fact_values.insert(fact.to_owned(), value);
    }
    let all_tasks_covered = task_refs.iter().all(|task| {
        record_payloads.iter().any(|(payload, _, freshness)| {
            *freshness == Freshness::Fresh
                && payload["content_digest"] == task["digest"]
                && payload["related_tasks"]
                    .as_array()
                    .is_some_and(|values| values.iter().any(|value| value == &task["id"]))
        })
    });
    let all_artifacts_covered = artifacts.iter().all(|artifact| {
        record_payloads.iter().any(|(payload, _, freshness)| {
            *freshness == Freshness::Fresh
                && payload["related_artifacts"]
                    .as_array()
                    .is_some_and(|values| {
                        values.iter().any(|value| {
                            value["id"].as_str() == Some(artifact.id.as_str())
                                && value["digest"].as_str() == Some(artifact.digest.as_str())
                        })
                    })
        })
    });
    let ready = facts_ready
        && all_tasks_covered
        && all_artifacts_covered
        && (context_refs.is_empty() || managed_contexts_resolved);
    Ok(ResolvedActionEvidence {
        facts: Value::Object(fact_values),
        root,
        ready,
        records,
    })
}

fn map_evidence_error(error: veraxiv_evidence::Error) -> Error {
    match error {
        veraxiv_evidence::Error::Storage | veraxiv_evidence::Error::Unavailable => Error::Storage,
        veraxiv_evidence::Error::Identity => Error::Authentication,
        veraxiv_evidence::Error::Configuration => Error::Configuration,
        _ => Error::InvalidDecision,
    }
}

fn delegation_facts(intent: &Value, action_digest: &str) -> Result<Value, Error> {
    let chain = intent["delegation_chain"]
        .as_array()
        .ok_or(Error::Request)?;
    let leaf = chain
        .last()
        .and_then(|entry| entry["id"].as_str())
        .ok_or(Error::Request)?;
    let task_ids = intent["task_refs"]
        .as_array()
        .ok_or(Error::Request)?
        .iter()
        .map(|task| task["id"].as_str().map(str::to_owned).ok_or(Error::Request))
        .collect::<Result<Vec<_>, _>>()?;
    let resource_id = delegation_resource_id(
        intent["action_type"].as_str().ok_or(Error::Request)?,
        &intent["resource"],
    )
    .map_err(|_| Error::Request)?;
    let mut facts = json!({
        "schema_version":"1.0", "leaf_id":leaf,
        "facts":{
            "schema_version":"1.0", "action_id":intent["action_id"],
            "action_digest":action_digest, "action_type":intent["action_type"],
            "resource_id":resource_id,
            "environment":intent["resource"]["environment"], "task_ids":task_ids
        }
    });
    if intent["action_type"] == "secret.read" {
        if intent["parameters"]["recipient_principal_id"] != intent["principal_id"] {
            return Err(Error::Request);
        }
        facts["facts"]["secret_purpose"] = intent["parameters"]["purpose"].clone();
        facts["facts"]["secret_version"] = intent["parameters"]["version_id"].clone();
        facts["facts"]["secret_recipient"] = intent["principal_id"].clone();
    }
    if intent["action_type"] == "code.release" {
        let target = veraxiv_action_domains::github_release::ReleaseTagTarget::from_resource(
            &intent["resource"],
        )
        .map_err(|_| Error::Request)?;
        let request = veraxiv_action_domains::github_release::NewReleaseTagRequest {
            target,
            expected_merge_commit: intent["parameters"]["expected_merge_commit"]
                .as_str()
                .ok_or(Error::Request)?
                .to_owned(),
            expected_pr_head_commit: intent["parameters"]["expected_pr_head_commit"]
                .as_str()
                .ok_or(Error::Request)?
                .to_owned(),
            artifact_digest: intent["parameters"]["artifact_digest"]
                .as_str()
                .ok_or(Error::Request)?
                .to_owned(),
        };
        request.validate().map_err(|_| Error::Request)?;
        let artifacts = intent["artifact_refs"]
            .as_array()
            .filter(|values| values.len() == 1)
            .ok_or(Error::Request)?;
        if artifacts[0]["digest"] != request.artifact_digest {
            return Err(Error::Request);
        }
        facts["facts"]["release_tag"] = json!(request.target.tag);
        facts["facts"]["release_commit_sha"] = json!(request.expected_merge_commit);
        facts["facts"]["release_artifact_digest"] = json!(request.artifact_digest);
    }
    if intent["action_type"] == "iam.role.grant" {
        facts["facts"]["iam_role_arn"] = intent["resource"]["role_arn"].clone();
        facts["facts"]["iam_principal_arn"] = intent["parameters"]["principal_arn"].clone();
        facts["facts"]["iam_permissions"] = intent["parameters"]["permissions"].clone();
        facts["facts"]["iam_resource_arns"] = intent["parameters"]["resource_arns"].clone();
    }
    veraxiv_contracts::validate("delegation-validation-request", &facts)
        .map_err(|_| Error::Request)?;
    Ok(facts)
}

fn valid_action_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

fn parse_cloudrun_preconditions(
    observed: &Value,
    native_request: &Value,
) -> Result<CloudRunPreconditions, Error> {
    let object = observed.as_object().ok_or(Error::Request)?;
    let fields = [
        "target",
        "expected_current_image",
        "expected_generation",
        "expected_etag",
        "expected_serving_revision",
    ];
    if object.len() != fields.len() || fields.iter().any(|field| !object.contains_key(*field)) {
        return Err(Error::Request);
    }
    if observed["target"]["project"] != native_request["project"]
        || observed["target"]["location"] != native_request["region"]
        || observed["target"]["service"] != native_request["service"]
    {
        return Err(Error::Forbidden);
    }
    Ok(CloudRunPreconditions {
        current_image: observed["expected_current_image"]
            .as_str()
            .ok_or(Error::Request)?
            .to_owned(),
        generation: observed["expected_generation"]
            .as_str()
            .ok_or(Error::Request)?
            .to_owned(),
        etag: observed["expected_etag"]
            .as_str()
            .ok_or(Error::Request)?
            .to_owned(),
        serving_revision: observed["expected_serving_revision"]
            .as_str()
            .ok_or(Error::Request)?
            .to_owned(),
    })
}

fn submit_approval(
    service: &Service,
    request: &HttpRequest,
    action_id: &str,
) -> Result<Value, Error> {
    let approval = service
        .config
        .approval
        .as_ref()
        .ok_or(Error::Configuration)?;
    let evaluation_config = service
        .config
        .evaluation
        .as_ref()
        .ok_or(Error::Configuration)?;
    let bearer =
        bearer_assertion(&[request.authorization.as_str()]).map_err(|_| Error::Authentication)?;
    let body: Value = veraxiv_crypto::parse(&request.body).map_err(|_| Error::Request)?;
    veraxiv_contracts::validate("approval-request", &body).map_err(|_| Error::Request)?;

    let auth = HumanAuthProfile::new(
        approval.issuer.clone(),
        approval.audience.clone(),
        approval.authorized_party.clone(),
        approval.token_type.clone(),
        approval.session_claim.clone(),
        approval.max_lifetime_seconds,
        approval.future_skew_seconds,
        approval.clock_tolerance_seconds,
        approval.required_acr.clone(),
        approval.required_amr.clone(),
        approval.max_step_up_age_seconds,
        &approval_jwks(approval)?,
    )
    .map_err(|_| Error::Configuration)?;
    let mut approvals = ApprovalStore::new(
        postgres::Client::connect(&approval.database_dsn, postgres::NoTls)
            .map_err(|_| Error::Storage)?,
        auth,
        service.evaluation_decision_keys.clone(),
        evaluation_config.p256_enabled,
    );
    // Tenant selection is exclusively from the authenticated human reviewer registry.
    let tenant_id = approvals
        .resolve_reviewer_tenant(bearer)
        .map_err(approval_error)?;
    if tenant_id != service.config.tenant_id {
        return Err(Error::Forbidden);
    }

    let now =
        DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or(Error::Expired)?;
    let mut evaluations =
        postgres::Client::connect(&evaluation_config.database_dsn, postgres::NoTls)
            .map_err(|_| Error::Storage)?;
    evaluations
        .query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,false)",
            &[&tenant_id],
        )
        .map_err(|_| Error::Storage)?;
    let proposal = evaluations.query_opt(
        "SELECT principal_id FROM vrx_control.action_proposals WHERE tenant_id=$1 AND action_id=$2",
        &[&tenant_id, &action_id],
    ).map_err(|_| Error::Storage)?.ok_or(Error::NotFound)?;
    let principal_id: String = proposal
        .try_get("principal_id")
        .map_err(|_| Error::Storage)?;
    let published = read_published_evaluation(
        &mut evaluations,
        &tenant_id,
        action_id,
        &principal_id,
        &service.evaluation_decision_keys,
        evaluation_config.p256_enabled,
        now,
    )
    .map_err(|_| Error::InvalidDecision)?
    .ok_or(Error::InvalidDecision)?;
    if published["state"] != "REQUIRE_APPROVAL" || published["expired"] != false {
        return Err(Error::Forbidden);
    }
    let active = load_active_policy(
        &mut evaluations,
        &tenant_id,
        &configured_keys(&evaluation_config.bundle_keys)?,
        &configured_keys(&evaluation_config.activation_keys)?,
        evaluation_config.p256_enabled,
    )
    .map_err(|_| Error::InvalidDecision)?;
    let decision_payload = &published["decision"]["payload"];
    if decision_payload["policy_bundle_digest"] != active.bundle().digest()
        || decision_payload["activation_generation"] != active.activation().generation()
    {
        return Err(Error::Stale);
    }
    let ttl_ms =
        u64::try_from(active.bundle().approval_ttl_ms()).map_err(|_| Error::InvalidDecision)?;
    let context = ApprovalContext::from_verified_evaluation(
        &tenant_id,
        action_id,
        &published,
        active.bundle().required_approvals(),
        ttl_ms,
        7_200_000,
        true,
    )
    .map_err(approval_error)?;
    if request
        .reviewed_action_digest
        .as_deref()
        .is_some_and(|digest| digest != context.action_digest)
        || request
            .reviewed_decision_digest
            .as_deref()
            .is_some_and(|digest| digest != context.basis_decision_digest)
    {
        return Err(Error::Stale);
    }
    let signer_config = approval
        .signers
        .iter()
        .find(|signer| signer.tenant_id == tenant_id)
        .ok_or(Error::Configuration)?;
    let (signer, _) = approval_signer(approval, signer_config, now)?;
    let signing = SigningMetadata {
        issuer: signer_config.issuer.clone(),
        key_id: signer_config.key_id.clone(),
        algorithm: match signer.trusted_key().algorithm {
            Algorithm::Ed25519 => "Ed25519",
            Algorithm::P256 => "P256",
        }
        .into(),
    };
    let submission = approvals
        .submit_with_p256(
            bearer,
            &body,
            &context,
            &signing,
            signer.as_ref(),
            approval.p256_enabled,
        )
        .map_err(approval_error)?;
    let state =
        read_action_state_projection(&mut evaluations, &tenant_id, action_id, &principal_id)
            .map_err(|_| Error::Storage)?
            .ok_or(Error::NotFound)?;
    let response = json!({"schema_version":"1.0","operation_id":submission.envelope["payload"]["approval_id"],"action_id":action_id,"state":state});
    veraxiv_contracts::validate("operation-response", &response)
        .map_err(|_| Error::InvalidDecision)?;
    Ok(response)
}

fn inspect_postgres_sql(
    service: &Service,
    request: &HttpRequest,
    action_id: &str,
) -> Result<Value, Error> {
    let approval = service
        .config
        .approval
        .as_ref()
        .ok_or(Error::Configuration)?;
    let evaluation_config = service
        .config
        .evaluation
        .as_ref()
        .ok_or(Error::Configuration)?;
    let bearer =
        bearer_assertion(&[request.authorization.as_str()]).map_err(|_| Error::Authentication)?;
    let body: Value = veraxiv_crypto::parse(&request.body).map_err(|_| Error::Request)?;
    let object = body.as_object().ok_or(Error::Request)?;
    if object.len() != 3
        || body["schema_version"] != "1.0"
        || !object.contains_key("action_digest")
        || !object.contains_key("decision_digest")
    {
        return Err(Error::Request);
    }
    let signer_config = approval
        .sql_review_signer
        .as_ref()
        .filter(|signer| signer.tenant() == service.config.tenant_id)
        .ok_or(Error::Configuration)?;

    let auth = HumanAuthProfile::new(
        approval.issuer.clone(),
        approval.audience.clone(),
        approval.authorized_party.clone(),
        approval.token_type.clone(),
        approval.session_claim.clone(),
        approval.max_lifetime_seconds,
        approval.future_skew_seconds,
        approval.clock_tolerance_seconds,
        approval.required_acr.clone(),
        approval.required_amr.clone(),
        approval.max_step_up_age_seconds,
        &approval_jwks(approval)?,
    )
    .map_err(|_| Error::Configuration)?;
    let mut approvals = ApprovalStore::new(
        postgres::Client::connect(&approval.database_dsn, postgres::NoTls)
            .map_err(|_| Error::Storage)?,
        auth,
        service.evaluation_decision_keys.clone(),
        evaluation_config.p256_enabled,
    );
    // Tenant selection is exclusively from the authenticated human reviewer registry.
    let tenant_id = approvals
        .resolve_reviewer_tenant(bearer)
        .map_err(approval_error)?;
    if tenant_id != service.config.tenant_id {
        return Err(Error::Forbidden);
    }

    // Same action fence as approval/reevaluation publication; keep it and the
    // current activation lock throughout custody, reviewer authorization/audit.
    let mut fence_database =
        postgres::Client::connect(&service.config.runtime_dsn, postgres::NoTls)
            .map_err(|_| Error::Storage)?;
    let mut fence = fence_database.transaction().map_err(|_| Error::Storage)?;
    fence
        .batch_execute("SET LOCAL lock_timeout='3s'; SET LOCAL statement_timeout='5s'")
        .map_err(|_| Error::Storage)?;
    fence
        .query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&tenant_id],
        )
        .map_err(|_| Error::Storage)?;
    fence.query_one("SELECT pg_advisory_xact_lock(hashtextextended(json_build_array($1::text,$2::text)::text,662))",&[&tenant_id,&action_id]).map_err(|_| Error::Storage)?;
    let activation = fence
        .query_opt(
            "SELECT * FROM vrx_execution_private.lock_activation($1)",
            &[&tenant_id],
        )
        .map_err(|_| Error::Storage)?
        .ok_or(Error::Stale)?;
    let now =
        DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or(Error::Expired)?;
    let mut evaluations =
        postgres::Client::connect(&evaluation_config.database_dsn, postgres::NoTls)
            .map_err(|_| Error::Storage)?;
    evaluations
        .query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,false)",
            &[&tenant_id],
        )
        .map_err(|_| Error::Storage)?;
    let proposal = evaluations.query_opt(
        "SELECT principal_id FROM vrx_control.action_proposals WHERE tenant_id=$1 AND action_id=$2",
        &[&tenant_id, &action_id],
    ).map_err(|_| Error::Storage)?.ok_or(Error::NotFound)?;
    let principal_id: String = proposal
        .try_get("principal_id")
        .map_err(|_| Error::Storage)?;
    let published = read_published_evaluation(
        &mut evaluations,
        &tenant_id,
        action_id,
        &principal_id,
        &service.evaluation_decision_keys,
        evaluation_config.p256_enabled,
        now,
    )
    .map_err(|_| Error::InvalidDecision)?
    .ok_or(Error::InvalidDecision)?;
    if published["state"] != "REQUIRE_APPROVAL" || published["expired"] != false {
        return Err(Error::Forbidden);
    }
    let active = load_active_policy(
        &mut evaluations,
        &tenant_id,
        &configured_keys(&evaluation_config.bundle_keys)?,
        &configured_keys(&evaluation_config.activation_keys)?,
        evaluation_config.p256_enabled,
    )
    .map_err(|_| Error::InvalidDecision)?;
    let decision_payload = &published["decision"]["payload"];
    if decision_payload["policy_bundle_digest"] != active.bundle().digest()
        || decision_payload["activation_generation"] != active.activation().generation()
    {
        return Err(Error::Stale);
    }
    let ttl_ms =
        u64::try_from(active.bundle().approval_ttl_ms()).map_err(|_| Error::InvalidDecision)?;
    let context = ApprovalContext::from_verified_evaluation(
        &tenant_id,
        action_id,
        &published,
        active.bundle().required_approvals(),
        ttl_ms,
        7_200_000,
        true,
    )
    .map_err(approval_error)?;
    if body["action_digest"] != context.action_digest
        || body["decision_digest"] != context.basis_decision_digest
        || activation.get::<_, String>("status") != "active"
        || activation.get::<_, String>("bundle_digest") != context.policy_bundle_digest
        || activation.get::<_, i64>("generation") != context.activation_generation as i64
    {
        return Err(Error::Stale);
    }
    let intent = &published["normalized_intent"];
    if timestamp(intent["expires_at"].as_str().ok_or(Error::Expired)?)? <= Utc::now() {
        return Err(Error::Expired);
    }
    if intent["normalizer_id"] != "postgres-destructive-sql"
        || intent["normalizer_version"] != "1.0"
    {
        return Err(Error::Forbidden);
    }
    let evidence_config = evaluation_config
        .evidence
        .as_ref()
        .ok_or(Error::Configuration)?;
    let keys = configured_keys(&evidence_config.trusted_keys)?;
    let selection = veraxiv_execution::decision_custody::DecisionCustody {
        purpose: veraxiv_execution::decision_custody::Purpose::SqlReviewAudit,
        tenant: &tenant_id,
        issuer: signer_config.issuer(),
        key_id: signer_config.key_id(),
        seed_hex: signer_config.seed(),
        managed_profile: signer_config.managed_profile(),
        roots: &keys,
        p256_enabled: evidence_config.p256_enabled,
        hosted: std::env::var("VERAXIV_RUNTIME_MODE").as_deref() == Ok("HOSTED_MANAGED"),
    };
    let (signer, _) = selection.signer(
        DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or(Error::Expired)?,
    )?;
    let projection = approvals
        .inspect_original_sql(
            bearer,
            &context,
            || {
                runner_local_with_peer(
                    &service.config.runner_socket_path,
                    service
                        .config
                        .runner_peer_uid
                        .unwrap_or_else(|| unsafe { libc::geteuid() }),
                    service.config.runner_socket_gid,
                    "/v1/review/postgres-payload",
                    &json!({"schema_version":"1.0","intent":intent}),
                )
                .map_err(|_| veraxiv_approval::Error::Storage)
            },
            |tx, principal, context, proof, projection| {
                veraxiv_approval::sql_review_audit::record_access(
                    tx,
                    context,
                    principal,
                    proof,
                    projection,
                    signer.as_ref(),
                )
            },
        )
        .map_err(approval_error)?;
    if timestamp(intent["expires_at"].as_str().ok_or(Error::Expired)?)? <= Utc::now() {
        return Err(Error::Expired);
    }
    // Current fences release only after the disclosure evidence has committed.
    fence.commit().map_err(|_| Error::Storage)?;
    Ok(
        json!({"projection":projection,"tenant_id":tenant_id,"action_digest":context.action_digest,"decision_digest":context.basis_decision_digest,"authorization":"NONE"}),
    )
}

fn approval_error(error: veraxiv_approval::Error) -> Error {
    use veraxiv_approval::Error as ApprovalError;
    match error {
        ApprovalError::Authentication => Error::Authentication,
        ApprovalError::Conflict => Error::Conflict,
        ApprovalError::Expired => Error::Expired,
        ApprovalError::Request => Error::Request,
        ApprovalError::Inactive
        | ApprovalError::Forbidden
        | ApprovalError::Scope
        | ApprovalError::StepUp => Error::Forbidden,
        ApprovalError::Configuration
        | ApprovalError::Storage
        | ApprovalError::Crypto
        | ApprovalError::Random => Error::Storage,
    }
}

fn approval_jwks(config: &ApprovalConfig) -> Result<Vec<u8>, Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let Some(path) = &config.jwks_path else {
        return serde_json::to_vec(&config.jwks).map_err(|_| Error::Configuration);
    };
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| Error::Configuration)?;
    let metadata = file.metadata().map_err(|_| Error::Configuration)?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
        || metadata.len() > 65536
    {
        return Err(Error::Configuration);
    }
    let mut bytes = Vec::new();
    file.take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Storage)?;
    if bytes.len() > 65536 {
        return Err(Error::Configuration);
    }
    let snapshot = veraxiv_crypto::parse(&bytes).map_err(|_| Error::Configuration)?;
    if snapshot.as_object().is_none_or(|object| object.len() != 4)
        || snapshot["issuer"] != config.issuer
        || snapshot["audience"] != config.audience
        || snapshot["fresh_until"].as_i64().is_none_or(|until| {
            until <= Utc::now().timestamp() || until > Utc::now().timestamp() + 900
        })
        || !snapshot["jwks"].is_object()
    {
        return Err(Error::Configuration);
    }
    serde_json::to_vec(&snapshot["jwks"]).map_err(|_| Error::Configuration)
}

fn local_task_action_allowed(intent: &Value, allow_postgres: bool, risk: &str) -> bool {
    intent["action_type"] == "local.conformance"
        || (allow_postgres
            && risk == "R4"
            && intent["action_type"] == "database.write"
            && intent["normalizer_id"] == "postgres-destructive-sql"
            && intent["normalizer_version"] == "1.0"
            && intent["resource"]["provider"] == "postgres"
            && intent["resource"]["database"] == "veraxiv_disposable"
            && intent["resource"]["schema"] == "app"
            && intent["resource"]["table"] == "sessions"
            && intent["resource"]["id"] == "app.sessions"
            && intent["resource"]["environment"] == "sandbox"
            && intent["parameters"]["operation"] == "delete_rows")
}
fn local_kubernetes_task_allowed(
    intent: &Value,
    target: Option<&veraxiv_adapter_sdk::kubernetes::KubernetesTarget>,
    enabled: bool,
    risk: &str,
) -> bool {
    let Some(target) = target else {
        return false;
    };
    enabled
        && risk == "R4"
        && target.environment == "sandbox"
        && intent["action_type"] == "kubernetes.deployment.image.update"
        && intent["normalizer_id"] == "kubernetes-deployment-image"
        && intent["normalizer_version"] == "1.0"
        && intent["resource"]
            == json!({"provider":"kubernetes","type":"deployment","cluster_id":target.cluster_id,"namespace":target.namespace,"deployment":target.deployment,"uid":target.uid,"environment":target.environment})
        && intent["parameters"]["container"] == target.container
        && intent["parameters"]["image_repository"] == target.image_repository
}
fn local_azure_task_allowed(
    intent: &Value,
    target: Option<&AzureArtifactTargetConfig>,
    enabled: bool,
    risk: &str,
) -> bool {
    let Some(target) = target else {
        return false;
    };
    enabled
        && risk == "R4"
        && target.environment == "sandbox"
        && intent["action_type"] == "artifact.publish"
        && intent["normalizer_id"] == "azure-blob-publish"
        && intent["normalizer_version"] == "1.0"
        && intent["resource"]
            == json!({"provider":"azure","type":"blob_container","account":target.account,"container":target.container,"environment":target.environment})
        && intent["parameters"]["content_digest"]
            .as_str()
            .is_some_and(|digest| {
                digest.len() == 71
                    && digest.starts_with("sha256:")
                    && digest[7..]
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
        && intent["artifact_refs"].as_array().is_some_and(|refs| {
            refs.len() == 1 && refs[0]["digest"] == intent["parameters"]["content_digest"]
        })
}
fn local_github_review_task_allowed(
    intent: &Value,
    target: Option<&GitHubReviewTargetConfig>,
    enabled: bool,
    risk: &str,
) -> bool {
    let Some(t) = target else {
        return false;
    };
    enabled
        && risk == "R4"
        && valid_github_review_target(t)
        && intent["action_type"] == "code.merge"
        && intent["normalizer_id"] == "github-merge"
        && intent["normalizer_version"] == "1.1"
        && intent["resource"]
            == json!({"provider":"github","type":"pull_request","owner":t.owner,"repository":t.repository,"pr_number":t.pr_number,"base_branch":t.base_branch,"environment":"sandbox"})
        && intent["parameters"]["head_commit"]
            .as_str()
            .is_some_and(|h| {
                h.len() == 40
                    && h != "0".repeat(40)
                    && h.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
}
// This permits only attachment of an agent-asserted document to an already
// owned proposal. Jira relationships, readiness, settings, approval and native
// dispatch remain independently required; this is never first-party evidence.
fn local_managed_merge_task_allowed(
    intent: &Value,
    source: Option<&GitHubManagedMergeEvidenceConfig>,
    enabled: bool,
    risk: &str,
) -> bool {
    let Some(source) = source else {
        return false;
    };
    let p = &source.profile;
    let resource = &intent["resource"];
    let parameters = &intent["parameters"];
    let context_ids = [
        p.context_reference_id(veraxiv_adapter_sdk::github_merge_profile::RuntimeRole::Writer),
        p.context_reference_id(veraxiv_adapter_sdk::github_merge_profile::RuntimeRole::Observer),
    ];
    enabled
        && risk == "R4"
        && p.validate_managed_credentials().is_ok()
        && p.target.tenant_id == "tenant-local"
        && p.target.organization_id == "org-local"
        && p.target.environment == "sandbox"
        && intent["action_type"] == "code.merge"
        && intent["normalizer_id"] == "github-merge"
        && intent["normalizer_version"] == "1.1"
        && resource.as_object().is_some_and(|o| o.len() == 7)
        && resource["provider"] == "github"
        && resource["type"] == "pull_request"
        && resource["owner"] == p.target.owner
        && resource["repository"] == p.target.repository
        && resource["base_branch"] == p.target.base_branch
        && resource["environment"] == "sandbox"
        && resource["pr_number"]
            .as_u64()
            .is_some_and(|n| n > 0 && n <= 9_007_199_254_740_991)
        && parameters.as_object().is_some_and(|o| o.len() == 2)
        && parameters["head_commit"].as_str().is_some_and(|h| {
            h.len() == 40
                && h != "0".repeat(40)
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        && matches!(
            parameters["merge_method"].as_str(),
            Some("merge" | "squash" | "rebase")
        )
        && intent["context_refs"].as_array().is_some_and(|refs| {
            refs.len() == 2
                && context_ids.iter().all(|id| {
                    id.as_ref().is_ok_and(|id| {
                        refs.iter()
                            .filter(|r| r["id"].as_str() == Some(id.as_str()))
                            .count()
                            == 1
                    })
                })
        })
}
fn local_application_secret_task_allowed(
    intent: &Value,
    trusted_principal: &str,
    profile: Option<&veraxiv_adapter_sdk::application_secret::Profile>,
    enabled: bool,
    risk: &str,
) -> bool {
    let Some(profile) = profile else {
        return false;
    };
    enabled
        && risk == "R4"
        && profile.environment == "sandbox"
        && veraxiv_adapter_sdk::application_secret::check_proposal(
            intent,
            profile,
            trusted_principal,
        )
        .is_ok()
}
fn ingest_task_reference(
    service: &Service,
    identity: &mut IdentityStore,
    context: &veraxiv_identity::store::AuthenticatedContext,
    action_id: &str,
    body: &[u8],
) -> Result<Value, Error> {
    use veraxiv_evidence::{CollectorProfile, EvidenceDraft, TrustClass};
    let evaluation = service
        .config
        .evaluation
        .as_ref()
        .ok_or(Error::Configuration)?;
    let collector = evaluation
        .task_reference_collector
        .as_ref()
        .ok_or(Error::Configuration)?;
    let evidence = evaluation.evidence.as_ref().ok_or(Error::Configuration)?;
    if context.tenant_hint() != service.config.tenant_id
        || context.principal_hint() != collector.principal_id
    {
        return Err(Error::Forbidden);
    }
    let request = veraxiv_crypto::parse(body).map_err(|_| Error::Request)?;
    let object = request.as_object().ok_or(Error::Request)?;
    if object.len() != 3
        || request["schema_version"] != "1.0"
        || !object.contains_key("task_id")
        || !object.contains_key("document")
        || !request["document"].is_object()
    {
        return Err(Error::Request);
    }
    let task_id = request["task_id"]
        .as_str()
        .filter(|id| valid_action_id(id))
        .ok_or(Error::Request)?;
    let content =
        veraxiv_crypto::canonicalize_value(&request["document"]).map_err(|_| Error::Request)?;
    let digest = veraxiv_crypto::raw_digest(&content);
    let mut database = postgres::Client::connect(&evaluation.database_dsn, postgres::NoTls)
        .map_err(|_| Error::Storage)?;
    let mut transaction = database.transaction().map_err(|_| Error::Storage)?;
    transaction
        .query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&context.tenant_hint()],
        )
        .map_err(|_| Error::Storage)?;
    let row = transaction.query_opt("SELECT p.intent FROM vrx_control.action_proposals p JOIN vrx_control.action_proposal_state s USING(tenant_id,action_id) WHERE p.tenant_id=$1 AND p.action_id=$2 AND p.principal_id=$3 AND s.lifecycle='PROPOSED'",
        &[&context.tenant_hint(),&action_id,&context.principal_hint()]).map_err(|_| Error::Storage)?.ok_or(Error::NotFound)?;
    let intent: Value = row.get(0);
    if !(local_task_action_allowed(
        &intent,
        collector.allow_local_postgres_tasks,
        &evaluation.risk_tier,
    ) || local_github_review_task_allowed(
        &intent,
        service.config.github_review_target.as_ref(),
        collector.allow_local_github_review_tasks,
        &evaluation.risk_tier,
    ) || local_managed_merge_task_allowed(
        &intent,
        evidence.github_managed_merge.as_ref(),
        collector.allow_local_github_managed_merge_tasks,
        &evaluation.risk_tier,
    ) || local_azure_task_allowed(
        &intent,
        service.config.azure_artifact_target.as_ref(),
        collector.allow_local_azure_tasks,
        &evaluation.risk_tier,
    ) || local_kubernetes_task_allowed(
        &intent,
        service.config.kubernetes_target.as_ref(),
        collector.allow_local_kubernetes_tasks,
        &evaluation.risk_tier,
    ) || local_application_secret_task_allowed(
        &intent,
        context.principal_hint(),
        service.config.application_secret.as_ref(),
        collector.allow_local_application_secret_tasks,
        &evaluation.risk_tier,
    )) || !intent["task_refs"].as_array().is_some_and(|references| {
        references
            .iter()
            .any(|reference| reference["id"] == task_id && reference["digest"] == digest)
    }) {
        return Err(Error::Forbidden);
    }
    transaction.commit().map_err(|_| Error::Storage)?;
    let keys = configured_keys(&evidence.trusted_keys)?;
    let store = EvidenceStore::new(Arc::new(
        BlobStore::open(
            &evidence.object_directory,
            open_tenant_key_provider(&evidence.key_provider_path)
                .map_err(|_| Error::Configuration)?,
        )
        .map_err(|_| Error::Configuration)?,
    ));
    let binding = veraxiv_crypto::canonicalize_value(
        &json!({"action_id":action_id,"task_id":task_id,"digest":digest}),
    )
    .map_err(|_| Error::Request)?;
    let evidence_id = format!("task-ref-{}", &veraxiv_crypto::raw_digest(&binding)[7..]);
    let now =
        DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or(Error::Expired)?;
    match store.retrieve_with_p256(
        identity,
        context,
        &evidence_id,
        &keys,
        now,
        evidence.p256_enabled,
    ) {
        Ok(existing) => {
            if existing.content.as_deref() != Some(content.as_slice())
                || existing.freshness != Freshness::Fresh
            {
                return Err(Error::Conflict);
            }
        }
        Err(veraxiv_evidence::Error::NotFound) => {
            let signer = collector_signer(
                context.tenant_hint(),
                &collector.issuer,
                &collector.key_id,
                &collector.seed_hex,
                collector.managed_signer_profile_path.as_deref(),
                evidence,
                now,
            )?;
            let profile = CollectorProfile::configured(
                "veraxiv-local-task-reference".into(),
                "local-task-reference".into(),
                TrustClass::AgentAsserted,
                vec!["task.reference".into()],
                vec![collector.principal_id.clone()],
                86400,
            )
            .map_err(|_| Error::Configuration)?;
            store
                .ingest_with_p256(
                    identity,
                    context,
                    &profile,
                    &veraxiv_evidence::SigningMetadata {
                        issuer: collector.issuer.clone(),
                        key_id: collector.key_id.clone(),
                        algorithm: match signer.trusted_key().algorithm {
                            Algorithm::Ed25519 => "Ed25519",
                            Algorithm::P256 => "P256",
                        }
                        .into(),
                    },
                    signer.as_ref(),
                    EvidenceDraft {
                        evidence_id: evidence_id.clone(),
                        evidence_type: "task.reference".into(),
                        observed_at: now,
                        expires_at: now + chrono::Duration::days(1),
                        related_actions: vec![action_id.into()],
                        related_tasks: vec![task_id.into()],
                        related_artifacts: vec![],
                        content,
                    },
                    evidence.p256_enabled,
                )
                .map_err(map_evidence_error)?;
        }
        Err(error) => return Err(map_evidence_error(error)),
    }
    Ok(json!({"evidence_id":evidence_id,"content_digest":digest,"trust_class":"agent_asserted"}))
}

/// Caller supplies only an action selector. The fact bytes come from the
/// peer-authenticated read-only provider boundary, never the request body.
fn read_proposal_digest(
    database: &mut postgres::Client,
    tenant: &str,
    action_id: &str,
    principal: &str,
) -> Result<String, Error> {
    let mut transaction = database.transaction().map_err(|_| Error::Storage)?;
    transaction
        .query_one("SELECT set_config('veraxiv.tenant_id',$1,true)", &[&tenant])
        .map_err(|_| Error::Storage)?;
    let row=transaction.query_opt("SELECT intent,request_digest FROM vrx_control.action_proposals WHERE tenant_id=$1 AND action_id=$2 AND principal_id=$3",
        &[&tenant,&action_id,&principal]).map_err(|_| Error::Storage)?.ok_or(Error::NotFound)?;
    let proposal: Value = row.get(0);
    let digest: String = row.get(1);
    if veraxiv_crypto::raw_digest(
        &veraxiv_crypto::canonicalize_value(&proposal).map_err(|_| Error::InvalidDecision)?,
    ) != digest
    {
        return Err(Error::InvalidDecision);
    }
    transaction.commit().map_err(|_| Error::Storage)?;
    Ok(digest)
}

fn collect_cloudrun_state(
    service: &Service,
    identity: &mut IdentityStore,
    context: &veraxiv_identity::store::AuthenticatedContext,
    action_id: &str,
) -> Result<Value, Error> {
    use veraxiv_evidence::{CollectorProfile, EvidenceDraft, TrustClass};
    let evaluation = service
        .config
        .evaluation
        .as_ref()
        .ok_or(Error::Configuration)?;
    let collector = evaluation
        .cloudrun_state_collector
        .as_ref()
        .ok_or(Error::Configuration)?;
    let evidence = evaluation.evidence.as_ref().ok_or(Error::Configuration)?;
    if context.tenant_hint() != service.config.tenant_id
        || !collector
            .authorized_principals
            .iter()
            .any(|principal| principal == context.principal_hint())
    {
        return Err(Error::Forbidden);
    }
    // Current registry authority is checked before any provider read and
    // independently again by EvidenceStore when publishing the record.
    let projection = identity
        .current_projection(
            context,
            &json!({"schema_version":"1.0"}),
            &fresh_id().map_err(|_| Error::Random)?,
        )
        .map_err(|_| Error::Authentication)?;
    let mut database = postgres::Client::connect(&evaluation.database_dsn, postgres::NoTls)
        .map_err(|_| Error::Storage)?;
    let mut transaction = database.transaction().map_err(|_| Error::Storage)?;
    transaction
        .query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&context.tenant_hint()],
        )
        .map_err(|_| Error::Storage)?;
    let row=transaction.query_opt("SELECT p.intent,p.request_digest FROM vrx_control.action_proposals p JOIN vrx_control.action_proposal_state s USING(tenant_id,action_id) WHERE p.tenant_id=$1 AND p.action_id=$2 AND p.principal_id=$3 AND s.lifecycle='PROPOSED' AND s.execution='NOT_STARTED'",
        &[&context.tenant_hint(),&action_id,&context.principal_hint()]).map_err(|_| Error::Storage)?.ok_or(Error::NotFound)?;
    let proposal: Value = row.get(0);
    let stored_digest: String = row.get(1);
    transaction.commit().map_err(|_| Error::Storage)?;
    let proposal_digest = veraxiv_crypto::raw_digest(
        &veraxiv_crypto::canonicalize_value(&proposal).map_err(|_| Error::Request)?,
    );
    if stored_digest != proposal_digest
        || projection["organization_id"] != service.config.organization_id
    {
        return Err(Error::Forbidden);
    }
    let normalized_at =
        DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or(Error::Expired)?;
    let valid_until = timestamp(
        projection["valid_until"]
            .as_str()
            .ok_or(Error::Authentication)?,
    )?;
    let intent = veraxiv_execution::proposal::normalize_proposal(
        &proposal,
        action_id,
        &veraxiv_execution::proposal::AuthenticatedActor {
            tenant_id: context.tenant_hint(),
            organization_id: &service.config.organization_id,
            principal_id: context.principal_hint(),
            agent_id: projection["agent_id"].as_str().filter(|id| !id.is_empty()),
            agent_instance_id: projection["instance_id"]
                .as_str()
                .filter(|id| !id.is_empty()),
            valid_until,
        },
        normalized_at,
    )
    .map_err(|_| Error::Request)?;
    if !matches!(
        intent["action_type"].as_str(),
        Some("deploy.promote" | "deploy.rollback")
    ) || intent["normalizer_id"] != "gcp-cloud-run"
        || intent["resource"]["provider"] != "gcp"
        || intent["resource"]["type"] != "cloud_run_service"
    {
        return Err(Error::Forbidden);
    }
    let binding=veraxiv_crypto::canonicalize_value(&json!({"tenant_id":context.tenant_hint(),"action_id":action_id,"proposal_digest":proposal_digest})).map_err(|_| Error::Request)?;
    let evidence_id = format!(
        "cloudrun-state-{}",
        &veraxiv_crypto::raw_digest(&binding)[7..]
    );
    let keys = configured_keys(&evidence.trusted_keys)?;
    let store = EvidenceStore::new(Arc::new(
        BlobStore::open(
            &evidence.object_directory,
            open_tenant_key_provider(&evidence.key_provider_path)
                .map_err(|_| Error::Configuration)?,
        )
        .map_err(|_| Error::Configuration)?,
    ));
    let now =
        DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or(Error::Expired)?;
    let action_expiry = timestamp(intent["expires_at"].as_str().ok_or(Error::Request)?)?;
    if action_expiry <= now {
        return Err(Error::Expired);
    }
    // One immutable observation per action. A stale record requires a new
    // action, avoiding ambiguous multiple fresh facts at evaluation time.
    match store.retrieve_with_p256(
        identity,
        context,
        &evidence_id,
        &keys,
        now,
        evidence.p256_enabled,
    ) {
        Ok(existing) => {
            let envelope =
                veraxiv_crypto::parse(&existing.envelope).map_err(|_| Error::InvalidDecision)?;
            let payload = &envelope["payload"];
            if payload["type"] != "cloudrun.state"
                || payload["trust_class"] != "first_party_observed"
                || payload["issuer"] != collector.issuer
                || payload["key_id"] != collector.key_id
                || payload["source_id"] != collector.source_id
                || payload["collector_identity"] != collector.collector_identity
            {
                return Err(Error::InvalidDecision);
            }
            let content = existing.content.ok_or(Error::InvalidDecision)?;
            let recorded = veraxiv_crypto::parse(&content).map_err(|_| Error::InvalidDecision)?;
            if existing.freshness != Freshness::Fresh
                || recorded["proposal_digest"] != proposal_digest
                || recorded["action_id"] != action_id
                || recorded["requester_principal_id"] != context.principal_hint()
            {
                return Err(Error::Conflict);
            }
            return Ok(
                json!({"evidence_id":evidence_id,"content_digest":veraxiv_crypto::raw_digest(&content),"trust_class":"first_party_observed","cached":true}),
            );
        }
        Err(veraxiv_evidence::Error::NotFound) => (),
        Err(error) => return Err(map_evidence_error(error)),
    }
    let socket = service
        .config
        .cloudrun_normalizer_socket_path
        .as_deref()
        .ok_or(Error::Configuration)?;
    let observed = runner_local_with_peer(
        socket,
        service
            .config
            .cloudrun_normalizer_peer_uid
            .unwrap_or_else(|| unsafe { libc::geteuid() }),
        service.config.cloudrun_normalizer_socket_gid,
        "/v1/observe/cloud-run-state",
        &json!({}),
    )?;
    if observed.as_object().is_none_or(|object| object.len() != 6) {
        return Err(Error::Request);
    }
    let observed_at = timestamp(observed["observed_at"].as_str().ok_or(Error::Request)?)?;
    let issued =
        DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or(Error::Expired)?;
    if observed_at > issued
        || issued - observed_at > chrono::Duration::seconds(5)
        || !observed_at
            .timestamp_subsec_nanos()
            .is_multiple_of(1_000_000)
    {
        return Err(Error::Expired);
    }
    let mut snapshot = observed.clone();
    snapshot
        .as_object_mut()
        .ok_or(Error::Request)?
        .remove("observed_at");
    let preconditions = parse_cloudrun_preconditions(
        &snapshot,
        &json!({"project":intent["resource"]["project"],"region":intent["resource"]["region"],"service":intent["resource"]["service"]}),
    )?;
    if intent["parameters"]["expected_current_image"] != preconditions.current_image
        || intent["parameters"]["expected_generation"] != preconditions.generation
        || intent["parameters"]["expected_etag"] != preconditions.etag
        || intent["parameters"]["expected_serving_revision"] != preconditions.serving_revision
    {
        return Err(Error::Conflict);
    }
    let expires = std::cmp::min(
        action_expiry,
        observed_at + chrono::Duration::seconds(collector.maximum_ttl_seconds as i64),
    );
    if expires - issued < chrono::Duration::seconds(1) {
        return Err(Error::Expired);
    }
    let content = veraxiv_crypto::canonicalize_value(
        &json!({"schema_version":"1.0","action_id":action_id,"proposal_digest":proposal_digest,
        "requester_principal_id":context.principal_hint(),"observation":observed}),
    )
    .map_err(|_| Error::Request)?;
    let signer = collector_signer(
        context.tenant_hint(),
        &collector.issuer,
        &collector.key_id,
        &collector.seed_hex,
        collector.managed_signer_profile_path.as_deref(),
        evidence,
        issued,
    )?;
    let profile = CollectorProfile::configured(
        collector.source_id.clone(),
        collector.collector_identity.clone(),
        TrustClass::FirstPartyObserved,
        vec!["cloudrun.state".into()],
        collector.authorized_principals.clone(),
        collector.maximum_ttl_seconds,
    )
    .map_err(|_| Error::Configuration)?;
    let digest = veraxiv_crypto::raw_digest(&content);
    store
        .ingest_with_p256(
            identity,
            context,
            &profile,
            &veraxiv_evidence::SigningMetadata {
                issuer: collector.issuer.clone(),
                key_id: collector.key_id.clone(),
                algorithm: match signer.trusted_key().algorithm {
                    Algorithm::Ed25519 => "Ed25519",
                    Algorithm::P256 => "P256",
                }
                .into(),
            },
            signer.as_ref(),
            EvidenceDraft {
                evidence_id: evidence_id.clone(),
                evidence_type: "cloudrun.state".into(),
                observed_at,
                expires_at: expires,
                related_actions: vec![action_id.into()],
                related_tasks: vec![],
                related_artifacts: vec![],
                content,
            },
            evidence.p256_enabled,
        )
        .map_err(map_evidence_error)?;
    Ok(
        json!({"evidence_id":evidence_id,"content_digest":digest,"trust_class":"first_party_observed","cached":false}),
    )
}

fn register_evaluation_request(
    service: &Service,
    context: &veraxiv_identity::store::AuthenticatedContext,
    action_id: &str,
    key: &str,
) -> Result<String, Error> {
    let evaluation = service
        .config
        .evaluation
        .as_ref()
        .ok_or(Error::Configuration)?;
    let mut database = postgres::Client::connect(&evaluation.database_dsn, postgres::NoTls)
        .map_err(|_| Error::Storage)?;
    let mut transaction = database.transaction().map_err(|_| Error::Storage)?;
    transaction
        .query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&context.tenant_hint()],
        )
        .map_err(|_| Error::Storage)?;
    let scope = format!(
        "evaluate-request:{}:{}:{key}",
        context.tenant_hint(),
        context.principal_hint()
    );
    transaction
        .query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
            &[&scope],
        )
        .map_err(|_| Error::Storage)?;
    let existing=transaction.query_opt("SELECT action_id,operation_id FROM vrx_control.action_evaluation_requests WHERE tenant_id=$1 AND principal_id=$2 AND idempotency_key=$3",
        &[&context.tenant_hint(),&context.principal_hint(),&key]).map_err(|_| Error::Storage)?;
    let operation = if let Some(row) = existing {
        if row.get::<_, String>(0) != action_id {
            return Err(Error::Conflict);
        }
        row.get::<_, String>(1)
    } else {
        let owns=transaction.query_opt("SELECT action_id FROM vrx_control.action_proposals WHERE tenant_id=$1 AND action_id=$2 AND principal_id=$3",
            &[&context.tenant_hint(),&action_id,&context.principal_hint()]).map_err(|_| Error::Storage)?.is_some();
        if !owns {
            return Err(Error::NotFound);
        }
        let operation = fresh_id().map_err(|_| Error::Random)?;
        transaction.execute("INSERT INTO vrx_control.action_evaluation_requests(tenant_id,principal_id,idempotency_key,action_id,operation_id) VALUES($1,$2,$3,$4,$5)",
            &[&context.tenant_hint(),&context.principal_hint(),&key,&action_id,&operation]).map_err(|_| Error::Storage)?;
        operation
    };
    transaction.commit().map_err(|_| Error::Storage)?;
    Ok(operation)
}

fn approval_delivery_context(
    service: &Service,
    identity: &mut IdentityStore,
    authenticated: &veraxiv_identity::store::AuthenticatedContext,
    action_id: &str,
    raw: &[u8],
    github: bool,
) -> Result<Value, Error> {
    use veraxiv_execution::approval_delivery_context as notification;
    let reviewer = notification::reviewer_request(raw).map_err(|_| Error::Request)?;
    let projection = identity
        .current_projection(
            authenticated,
            &json!({"schema_version":"1.0"}),
            &fresh_id().map_err(|_| Error::Random)?,
        )
        .map_err(|_| Error::Authentication)?;
    let readers = if github {
        &service.config.github_review_principal_ids
    } else {
        &service.config.approval_delivery_principal_ids
    };
    if !notification::reader_allowed(
        readers,
        &service.config.tenant_id,
        &service.config.organization_id,
        authenticated.tenant_hint(),
        authenticated.principal_hint(),
        &projection,
    ) {
        return Err(Error::Forbidden);
    }
    let evaluation = service
        .config
        .evaluation
        .as_ref()
        .ok_or(Error::Configuration)?;
    if service.config.approval.is_none() {
        return Err(Error::Configuration);
    }
    let tenant = authenticated.tenant_hint();
    let mut db = postgres::Client::connect(&evaluation.database_dsn, postgres::NoTls)
        .map_err(|_| Error::Storage)?;
    db.query_one(
        "SELECT set_config('veraxiv.tenant_id',$1,false)",
        &[&tenant],
    )
    .map_err(|_| Error::Storage)?;
    // The initiator is a selector from the immutable proposal, never a fabricated
    // authenticated actor. This operation reads only; it grants no permission.
    let principal:String=db.query_opt("SELECT principal_id FROM vrx_control.action_proposals WHERE tenant_id=$1 AND action_id=$2",&[&tenant,&action_id]).map_err(|_|Error::Storage)?.ok_or(Error::NotFound)?.get(0);
    let now =
        DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or(Error::Expired)?;
    let published = read_published_evaluation(
        &mut db,
        tenant,
        action_id,
        &principal,
        &service.evaluation_decision_keys,
        evaluation.p256_enabled,
        now,
    )
    .map_err(|_| Error::InvalidDecision)?
    .ok_or(Error::NotFound)?;
    let state = read_action_state_projection(&mut db, tenant, action_id, &principal)
        .map_err(|_| Error::Storage)?
        .ok_or(Error::NotFound)?;
    if published["state"] != "REQUIRE_APPROVAL"
        || published["expired"] != false
        || published["approval_status"] != "WAITING_APPROVAL"
        || state["approval_status"] != "WAITING_APPROVAL"
        || state["authorization"] != "REQUIRE_APPROVAL"
        || state["execution"] != "NOT_STARTED"
    {
        return Err(Error::Forbidden);
    }
    require_live_intent(&published["normalized_intent"], now)?;
    let active = load_active_policy(
        &mut db,
        tenant,
        &configured_keys(&evaluation.bundle_keys)?,
        &configured_keys(&evaluation.activation_keys)?,
        evaluation.p256_enabled,
    )
    .map_err(|_| Error::InvalidDecision)?;
    let payload = &published["decision"]["payload"];
    if payload["policy_bundle_digest"] != active.bundle().digest()
        || payload["activation_generation"] != active.activation().generation()
    {
        return Err(Error::Stale);
    }
    let ttl =
        u64::try_from(active.bundle().approval_ttl_ms()).map_err(|_| Error::InvalidDecision)?;
    let context = ApprovalContext::from_verified_evaluation(
        tenant,
        action_id,
        &published,
        active.bundle().required_approvals(),
        ttl,
        7_200_000,
        true,
    )
    .map_err(approval_error)?;
    // Original MFA commits approval evidence before the workload reevaluates.
    // A still-waiting proposal projection must not keep prompting an already
    // satisfied, denied or already-responded reviewer context.
    let (satisfied, denied, _, _, _, approval_snapshot) = current_approval_state(
        service,
        &mut db,
        tenant,
        action_id,
        &principal,
        &context.action_digest,
        &active,
        Some(&context),
        now,
        evaluation.p256_enabled,
        payload["delegation_state_digest"]
            .as_str()
            .ok_or(Error::InvalidDecision)?,
        payload["evidence_root"]
            .as_str()
            .ok_or(Error::InvalidDecision)?,
    )?;
    if satisfied
        || denied
        || approval_snapshot["records"]
            .as_array()
            .is_some_and(|records| {
                records.iter().any(|record| {
                    record["eligible"] == true
                        && record["envelope"]["payload"]["reviewer_principal_id"] == reviewer
                })
            })
    {
        return Err(Error::Forbidden);
    }
    let row=db.query_opt("SELECT r.principal_id,r.roles,r.scope,r.version,r.status AS reviewer_status,p.principal_type,p.status AS principal_status,t.status AS tenant_status FROM vrx_approval.reviewers r JOIN vrx_identity.principals p ON p.tenant_id=r.tenant_id AND p.principal_id=r.principal_id JOIN vrx_identity.tenants t ON t.tenant_id=r.tenant_id WHERE r.tenant_id=$1 AND r.principal_id=$2 AND p.organization_id=$3",&[&tenant,&reviewer,&service.config.organization_id]).map_err(|_|Error::Storage)?.ok_or(Error::Forbidden)?;
    let reviewer = notification::Reviewer {
        principal_id: row.get("principal_id"),
        principal_type: row.get("principal_type"),
        principal_status: row.get("principal_status"),
        reviewer_status: row.get("reviewer_status"),
        tenant_status: row.get("tenant_status"),
        roles: row.get("roles"),
        scope: row.get("scope"),
        version: row.get("version"),
    };
    let date = |value: &Value| -> Result<DateTime<Utc>, Error> {
        DateTime::parse_from_rfc3339(value.as_str().ok_or(Error::Expired)?)
            .map(|v| v.with_timezone(&Utc))
            .map_err(|_| Error::Expired)
    };
    let summary = notification::summary(
        &context,
        &reviewer,
        now,
        &[
            date(&projection["valid_until"])?,
            date(&published["normalized_intent"]["expires_at"])?,
            date(&payload["expires_at"])?,
        ],
    )
    .map_err(|_| Error::Forbidden)?;
    if github {
        veraxiv_execution::github_review_context::summary(summary, &published["normalized_intent"])
            .map_err(|_| Error::Forbidden)
    } else {
        Ok(summary)
    }
}

fn load_identity_workload_continuity(path: &str) -> Result<ClientConfiguration, Error> {
    let raw = veraxiv_crypto::billing_financial_configuration::private(path, 65_536)
        .map_err(|_| Error::Configuration)?;
    let profile = veraxiv_crypto::parse(&raw).map_err(|_| Error::Configuration)?;
    serde_json::from_value(profile).map_err(|_| Error::Configuration)
}

fn connect_workload_identity(
    service: &Service,
    entry: Option<veraxiv_continuity_client::Result<OperationEntry>>,
) -> Result<IdentityStore, Error> {
    let dsn = &service.config.runtime_dsn;
    let key = service.replay_key;
    match &service.identity_workload_continuity {
        Some(profile) => {
            let entry = entry.ok_or(Error::Configuration)?.map_err(|_| Error::Storage)?;
            IdentityStore::connect_continuity(dsn, key, profile, entry).map_err(|_| Error::Storage)
        }
        None => IdentityStore::connect(dsn, key, false).map_err(|_| Error::Storage),
    }
}

fn handle(
    service: &Service,
    request: HttpRequest,
    entry: Option<veraxiv_continuity_client::Result<OperationEntry>>,
) -> Result<Value, Error> {
    let notification_action_id = request
        .path
        .strip_prefix("/v1/actions/")
        .and_then(|p| p.strip_suffix("/approval-delivery-context"));
    let github_notification_action_id = request
        .path
        .strip_prefix("/v1/actions/")
        .and_then(|p| p.strip_suffix("/github-approval-delivery-context"));
    if let Some(action_id) = notification_action_id.or(github_notification_action_id) {
        if request.method != "POST"
            || request.path.matches('/').count() != 4
            || !valid_action_id(action_id)
            || request.body.len() > 4096
        {
            return Err(Error::Request);
        }
        veraxiv_execution::approval_delivery_context::reviewer_request(&request.body)
            .map_err(|_| Error::Request)?;
    }
    if request.method != "POST" && request.method != "GET" {
        return Err(Error::Request);
    }
    let evaluation_action_id = request
        .path
        .strip_prefix("/v1/actions/")
        .and_then(|path| path.strip_suffix("/evaluate"));
    let execution_action_id = request
        .path
        .strip_prefix("/v1/actions/")
        .and_then(|path| path.strip_suffix("/execute"));
    let decision_action_id = request
        .path
        .strip_prefix("/v1/actions/")
        .and_then(|path| path.strip_suffix("/decision"));
    let approval_action_id = request
        .path
        .strip_prefix("/v1/actions/")
        .and_then(|path| path.strip_suffix("/approvals"));
    let task_reference_action_id = request
        .path
        .strip_prefix("/v1/actions/")
        .and_then(|path| path.strip_suffix("/task-reference"));
    let cloudrun_collection_action_id = request
        .path
        .strip_prefix("/v1/actions/")
        .and_then(|path| path.strip_suffix("/collect-cloud-run-state"));
    if let Some(action_id) = cloudrun_collection_action_id {
        if request.method != "POST"
            || request.path.matches('/').count() != 4
            || !valid_action_id(action_id)
            || !request.body.is_empty()
        {
            return Err(Error::Request);
        }
    }
    if let Some(action_id) = task_reference_action_id {
        if request.method != "POST"
            || request.path.matches('/').count() != 4
            || !valid_action_id(action_id)
        {
            return Err(Error::Request);
        }
    }
    if (request.method == "POST" && decision_action_id.is_some())
        || (request.method == "GET" && evaluation_action_id.is_some())
    {
        return Err(Error::Request);
    }
    if let Some(action_id) = evaluation_action_id {
        if request.method != "POST"
            || request.path.matches('/').count() != 4
            || !valid_action_id(action_id)
            || request.body.len() > 4096
        {
            return Err(Error::Request);
        }
        if !request.body.is_empty() {
            let body = veraxiv_crypto::parse(&request.body).map_err(|_| Error::Request)?;
            veraxiv_contracts::validate("evaluate-request", &body).map_err(|_| Error::Request)?;
        }
        if service.config.evaluation.is_none() {
            return Err(Error::Configuration);
        }
    }
    if let Some(action_id) = decision_action_id {
        if request.method != "GET"
            || request.path.matches('/').count() != 4
            || !valid_action_id(action_id)
            || !request.body.is_empty()
        {
            return Err(Error::Request);
        }
        if service.config.evaluation.is_none() {
            return Err(Error::Configuration);
        }
    }
    if let Some(action_id) = request
        .path
        .strip_prefix("/v1/actions/")
        .and_then(|path| path.strip_suffix("/review-postgres-original"))
    {
        if request.method != "POST"
            || request.path.matches('/').count() != 4
            || !valid_action_id(action_id)
            || request.body.is_empty()
        {
            return Err(Error::Request);
        }
        return inspect_postgres_sql(service, &request, action_id);
    }
    if let Some(action_id) = approval_action_id {
        if request.method != "POST"
            || request.path.matches('/').count() != 4
            || !valid_action_id(action_id)
            || request.body.is_empty()
        {
            return Err(Error::Request);
        }
        return submit_approval(service, &request, action_id);
    }
    if let Some(action_id) = execution_action_id
        && (request.method != "POST"
            || request.path.matches('/').count() != 4
            || !valid_action_id(action_id))
    {
        return Err(Error::Request);
    }
    let token =
        bearer_assertion(&[request.authorization.as_str()]).map_err(|_| Error::Authentication)?;
    let mut identity = connect_workload_identity(service, entry)?;
    let context = identity
        .authenticate(
            &service.config.profile_id,
            token,
            &fresh_id().map_err(|_| Error::Random)?,
            service.config.clock_uncertainty_seconds,
        )
        .map_err(|_| Error::Authentication)?;
    if let Some(action_id) = github_notification_action_id {
        return approval_delivery_context(
            service,
            &mut identity,
            &context,
            action_id,
            &request.body,
            true,
        );
    }
    if let Some(action_id) = notification_action_id {
        return approval_delivery_context(
            service,
            &mut identity,
            &context,
            action_id,
            &request.body,
            false,
        );
    }
    if let Some(action_id) = task_reference_action_id {
        return ingest_task_reference(service, &mut identity, &context, action_id, &request.body);
    }
    if let Some(action_id) = cloudrun_collection_action_id {
        return collect_cloudrun_state(service, &mut identity, &context, action_id);
    }
    if let Some(action_id) = evaluation_action_id {
        let projection = identity
            .current_projection(
                &context,
                &json!({"schema_version":"1.0"}),
                &fresh_id().map_err(|_| Error::Random)?,
            )
            .map_err(|_| Error::Authentication)?;
        if request.body.is_empty() {
            return evaluate_proposal(service, &mut identity, &context, &projection, action_id);
        }
        let body = veraxiv_crypto::parse(&request.body).map_err(|_| Error::Request)?;
        let key = body["idempotency_key"].as_str().ok_or(Error::Request)?;
        let operation_id = register_evaluation_request(service, &context, action_id, key)?;
        evaluate_proposal(service, &mut identity, &context, &projection, action_id)?;
        let evaluation = service
            .config
            .evaluation
            .as_ref()
            .ok_or(Error::Configuration)?;
        let mut database = postgres::Client::connect(&evaluation.database_dsn, postgres::NoTls)
            .map_err(|_| Error::Storage)?;
        let state = read_action_state_projection(
            &mut database,
            context.tenant_hint(),
            action_id,
            context.principal_hint(),
        )
        .map_err(|_| Error::Storage)?
        .ok_or(Error::NotFound)?;
        let response = json!({"schema_version":"1.0","operation_id":operation_id,"action_id":action_id,"state":state});
        veraxiv_contracts::validate("operation-response", &response)
            .map_err(|_| Error::InvalidDecision)?;
        return Ok(response);
    }
    if let Some(action_id) = decision_action_id {
        let projection = identity
            .current_projection(
                &context,
                &json!({"schema_version":"1.0"}),
                &fresh_id().map_err(|_| Error::Random)?,
            )
            .map_err(|_| Error::Authentication)?;
        let evaluation = service
            .config
            .evaluation
            .as_ref()
            .ok_or(Error::Configuration)?;
        let tenant = projection["tenant_id"]
            .as_str()
            .ok_or(Error::Authentication)?;
        let principal = projection["principal_id"]
            .as_str()
            .ok_or(Error::Authentication)?;
        if tenant != context.tenant_hint() || principal != context.principal_hint() {
            return Err(Error::Authentication);
        }
        let now =
            DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).ok_or(Error::Expired)?;
        let mut db = postgres::Client::connect(&evaluation.database_dsn, postgres::NoTls)
            .map_err(|_| Error::Storage)?;
        let state = read_action_state_projection(&mut db, tenant, action_id, principal)
            .map_err(|_| Error::Storage)?
            .ok_or(Error::NotFound)?;
        if state["authorization"] == "EVALUATING" {
            let response = json!({"schema_version":"1.0","action_id":action_id,"status":"PENDING","state":state});
            veraxiv_contracts::validate("decision-response", &response)
                .map_err(|_| Error::InvalidDecision)?;
            return Ok(response);
        }
        let evaluation_result = read_published_evaluation(
            &mut db,
            tenant,
            action_id,
            principal,
            &service.evaluation_decision_keys,
            evaluation.p256_enabled,
            now,
        )
        .map_err(|_| Error::InvalidDecision)?
        .ok_or(Error::InvalidDecision)?;
        let response = json!({"schema_version":"1.0","action_id":action_id,"status":"DECIDED","decision":evaluation_result["decision"],"state":state});
        veraxiv_contracts::validate("decision-response", &response)
            .map_err(|_| Error::InvalidDecision)?;
        return Ok(response);
    }
    let body: Value = veraxiv_crypto::parse(&request.body).map_err(|_| Error::Request)?;
    if let Some(normalizer_id) = request.path.strip_prefix("/v1/actions/normalize/") {
        if !matches!(
            normalizer_id,
            "github-merge"
                | "github-merge-environment"
                | "gcp-cloud-run"
                | "gcp-cloud-run-rollback"
                | "gcp-cloud-run-delete"
                | "gcp-cloud-run-create"
                | "native-application-secret-read"
                | "github-new-release-tag"
                | "postgres-destructive-sql"
                | "aws-iam-role-grant"
                | "azure-blob-publish"
                | "kubernetes-deployment-image"
        ) {
            return Err(Error::Forbidden);
        }
        let registry_key = if normalizer_id == "github-merge-environment" {
            "github-merge:1.1".to_owned()
        } else {
            format!(
                "{}:1.0",
                if normalizer_id == "gcp-cloud-run-rollback" {
                    "gcp-cloud-run"
                } else {
                    normalizer_id
                }
            )
        };
        if !service.config.adapters.contains_key(&registry_key) {
            return Err(Error::Forbidden);
        }
        let obj = body.as_object().ok_or(Error::Request)?;
        let fields = [
            "action_id",
            "idempotency_key",
            "native_request",
            "delegation_chain",
            "task_refs",
            "artifact_refs",
            "context_refs",
        ];
        if obj.len() != fields.len() || fields.iter().any(|key| !obj.contains_key(*key)) {
            return Err(Error::Request);
        }
        let projection = identity
            .current_projection(
                &context,
                &json!({"schema_version":"1.0"}),
                &fresh_id().map_err(|_| Error::Random)?,
            )
            .map_err(|_| Error::Authentication)?;
        let created_at = Utc::now();
        let normalization = NormalizationContext {
            action_id: body["action_id"].as_str().ok_or(Error::Request)?,
            tenant_id: projection["tenant_id"]
                .as_str()
                .ok_or(Error::Authentication)?,
            organization_id: projection["organization_id"]
                .as_str()
                .ok_or(Error::Authentication)?,
            principal_id: projection["principal_id"]
                .as_str()
                .ok_or(Error::Authentication)?,
            agent_id: projection["agent_id"].as_str(),
            agent_instance_id: projection["instance_id"].as_str(),
            idempotency_key: body["idempotency_key"].as_str().ok_or(Error::Request)?,
            created_at,
            expires_at: created_at + chrono::Duration::minutes(5),
            delegation_chain: &body["delegation_chain"],
            task_refs: &body["task_refs"],
            artifact_refs: &body["artifact_refs"],
            context_refs: &body["context_refs"],
        };
        if normalizer_id == "azure-blob-publish" {
            let valid_until = DateTime::parse_from_rfc3339(
                projection["valid_until"]
                    .as_str()
                    .ok_or(Error::Authentication)?,
            )
            .map(|value| value.with_timezone(&Utc))
            .map_err(|_| Error::Authentication)?;
            let native = body["native_request"].as_object().ok_or(Error::Request)?;
            if native.len() != 1 || !native.contains_key("content_digest") {
                return Err(Error::Request);
            }
            let target = service
                .config
                .azure_artifact_target
                .as_ref()
                .ok_or(Error::Forbidden)?;
            let proposal = json!({
                "schema_version":"1.0",
                "action_type":"artifact.publish",
                "normalizer_id":"azure-blob-publish",
                "normalizer_version":"1.0",
                "idempotency_key":normalization.idempotency_key,
                "parameters":{"content_digest":body["native_request"]["content_digest"]},
                "resource":{"provider":"azure","type":"blob_container","account":target.account,"container":target.container,"environment":target.environment},
                "delegation_chain":body["delegation_chain"],
                "task_refs":body["task_refs"],
                "artifact_refs":body["artifact_refs"],
                "context_refs":body["context_refs"]
            });
            let normalized = veraxiv_execution::proposal::normalize_proposal(
                &proposal,
                normalization.action_id,
                &veraxiv_execution::proposal::AuthenticatedActor {
                    tenant_id: normalization.tenant_id,
                    organization_id: normalization.organization_id,
                    principal_id: normalization.principal_id,
                    agent_id: normalization.agent_id,
                    agent_instance_id: normalization.agent_instance_id,
                    valid_until,
                },
                created_at,
            )
            .map_err(|_| Error::Request)?;
            return Ok(json!({"action_intent":normalized}));
        }
        if normalizer_id == "postgres-destructive-sql" {
            let runner_context = json!({
                "action_id":normalization.action_id,
                "idempotency_key":normalization.idempotency_key,
                "native_request":body["native_request"],
                "organization_id":normalization.organization_id,
                "principal_id":normalization.principal_id,
                "agent_id":normalization.agent_id,
                "agent_instance_id":normalization.agent_instance_id,
                "delegation_chain":body["delegation_chain"],
                "task_refs":body["task_refs"],
                "artifact_refs":body["artifact_refs"],
                "context_refs":body["context_refs"],
            });
            return runner_local_with_peer(
                &service.config.runner_socket_path,
                service
                    .config
                    .runner_peer_uid
                    .unwrap_or_else(|| unsafe { libc::geteuid() }),
                service.config.runner_socket_gid,
                "/v1/normalize/postgres",
                &runner_context,
            );
        }
        if normalizer_id == "aws-iam-role-grant" {
            let socket = service
                .config
                .iam_normalizer_socket_path
                .as_deref()
                .ok_or(Error::Forbidden)?;
            let normalizer_context = json!({
                "action_id":normalization.action_id,
                "tenant_id":normalization.tenant_id,
                "organization_id":normalization.organization_id,
                "principal_id":normalization.principal_id,
                "agent_id":normalization.agent_id.unwrap_or_default(),
                "agent_instance_id":normalization.agent_instance_id.unwrap_or_default(),
                "idempotency_key":normalization.idempotency_key,
                "delegation_chain":body["delegation_chain"],
                "task_refs":body["task_refs"],
                "artifact_refs":body["artifact_refs"],
                "context_refs":body["context_refs"],
                "created_at":normalization.created_at.to_rfc3339_opts(chrono::SecondsFormat::Millis,true),
                "expires_at":normalization.expires_at.to_rfc3339_opts(chrono::SecondsFormat::Millis,true),
            });
            return runner_local_with_peer(
                socket,
                service
                    .config
                    .iam_normalizer_peer_uid
                    .unwrap_or_else(|| unsafe { libc::geteuid() }),
                service.config.iam_normalizer_socket_gid,
                "/v1/normalize/iam-role-grant",
                &json!({"native_request":body["native_request"],"authenticated_context":normalizer_context}),
            );
        }
        if normalizer_id == "kubernetes-deployment-image" {
            let target = service
                .config
                .kubernetes_target
                .as_ref()
                .ok_or(Error::Forbidden)?;
            let socket = service
                .config
                .kubernetes_normalizer_socket_path
                .as_deref()
                .ok_or(Error::Forbidden)?;
            let peer_uid = service
                .config
                .kubernetes_normalizer_peer_uid
                .ok_or(Error::Forbidden)?;
            let observed = runner_local_with_peer(
                socket,
                peer_uid,
                service.config.kubernetes_normalizer_socket_gid,
                "/v1/normalize/kubernetes-preconditions",
                &json!({}),
            )?;
            let preconditions = veraxiv_execution::kubernetes_observation::preconditions(
                &observed,
                target,
                Utc::now(),
            )
            .map_err(|_| {
                eprintln!("kubernetes observation projection rejected");
                Error::Request
            })?;
            let action = veraxiv_adapter_sdk::kubernetes::normalize_deployment_image(
                &body["native_request"],
                target,
                &preconditions,
                &normalization,
            )
            .map_err(|_| {
                eprintln!("kubernetes action normalization rejected");
                Error::Request
            })?;
            return Ok(json!({"action_intent":action}));
        }
        if normalizer_id == "github-new-release-tag" {
            let release = service
                .config
                .evaluation
                .as_ref()
                .and_then(|evaluation| evaluation.evidence.as_ref())
                .and_then(|evidence| evidence.github_release.as_ref())
                .ok_or(Error::Configuration)?;
            let action = veraxiv_adapter_sdk::github_release::normalize(
                &body["native_request"],
                &release.profile,
                &normalization,
                Utc::now(),
            )
            .map_err(|_| Error::Request)?;
            return Ok(json!({"action_intent":action}));
        }
        if normalizer_id == "native-application-secret-read" {
            // Immutable private metadata only: normalization never opens a
            // secret object or its encryption key before native admission.
            let profile = service
                .config
                .application_secret
                .as_ref()
                .ok_or(Error::Configuration)?;
            let action = veraxiv_adapter_sdk::application_secret::normalize(
                &body["native_request"],
                profile,
                &normalization,
            )
            .map_err(|_| Error::Request)?;
            return Ok(json!({"action_intent":action}));
        }
        if normalizer_id == "gcp-cloud-run-create" {
            let profile = service
                .config
                .cloudrun_creation
                .as_ref()
                .ok_or(Error::Configuration)?;
            let socket = service
                .config
                .cloudrun_normalizer_socket_path
                .as_deref()
                .ok_or(Error::Forbidden)?;
            let observed = runner_local_with_peer(
                socket,
                service
                    .config
                    .cloudrun_normalizer_peer_uid
                    .ok_or(Error::Configuration)?,
                service.config.cloudrun_normalizer_socket_gid,
                "/v1/normalize/cloud-run-create-preconditions",
                &json!({}),
            )?;
            if observed.as_object().is_none_or(|v| v.len() != 3)
                || observed["expected_absent"] != true
                || observed["target"]
                    != json!({"project":profile.project,"location":profile.region,"service":profile.service})
                || observed["runtime"] != json!(profile.runtime)
            {
                return Err(Error::Request);
            }
            let action = veraxiv_adapter_sdk::cloudrun_creation::normalize(
                &body["native_request"],
                profile,
                true,
                &normalization,
            )
            .map_err(|_| Error::Request)?;
            return Ok(json!({"action_intent":action}));
        }
        if normalizer_id == "gcp-cloud-run-delete" {
            let socket = service
                .config
                .cloudrun_normalizer_socket_path
                .as_deref()
                .ok_or(Error::Forbidden)?;
            let observed = runner_local_with_peer(
                socket,
                service
                    .config
                    .cloudrun_normalizer_peer_uid
                    .ok_or(Error::Configuration)?,
                service.config.cloudrun_normalizer_socket_gid,
                "/v1/normalize/cloud-run-delete-preconditions",
                &json!({}),
            )?;
            let object = observed.as_object().ok_or(Error::Request)?;
            let expected = [
                "target",
                "expected_service_uid",
                "expected_current_image",
                "expected_generation",
                "expected_etag",
                "expected_serving_revision",
            ];
            if object.len() != expected.len()
                || expected.iter().any(|key| !object.contains_key(*key))
            {
                return Err(Error::Request);
            }
            let uid = observed["expected_service_uid"]
                .as_str()
                .ok_or(Error::Request)?
                .to_owned();
            let mut legacy = observed.clone();
            legacy
                .as_object_mut()
                .ok_or(Error::Request)?
                .remove("expected_service_uid");
            let before = parse_cloudrun_preconditions(&legacy, &body["native_request"])?;
            let before = veraxiv_adapter_sdk::cloudrun_deletion::DeletionPreconditions {
                service_uid: uid,
                current_image: before.current_image,
                generation: before.generation,
                etag: before.etag,
                serving_revision: before.serving_revision,
            };
            let action = veraxiv_adapter_sdk::cloudrun_deletion::normalize(
                &body["native_request"],
                &before,
                &normalization,
            )
            .map_err(|_| Error::Request)?;
            return Ok(json!({"action_intent":action}));
        }
        if matches!(normalizer_id, "gcp-cloud-run" | "gcp-cloud-run-rollback") {
            let socket = service
                .config
                .cloudrun_normalizer_socket_path
                .as_deref()
                .ok_or(Error::Forbidden)?;
            let observed = runner_local_with_peer(
                socket,
                service
                    .config
                    .cloudrun_normalizer_peer_uid
                    .unwrap_or_else(|| unsafe { libc::geteuid() }),
                service.config.cloudrun_normalizer_socket_gid,
                "/v1/normalize/cloud-run-preconditions",
                &json!({}),
            )?;
            let preconditions = parse_cloudrun_preconditions(&observed, &body["native_request"])?;
            let normalize = if normalizer_id == "gcp-cloud-run-rollback" {
                normalize_cloud_run_rollback
            } else {
                normalize_cloud_run_promote
            };
            let action = normalize(&body["native_request"], &preconditions, &normalization)
                .map_err(|_| Error::Request)?;
            return Ok(json!({"action_intent":action}));
        }
        let action = match normalizer_id {
            "github-merge" => normalize_github_merge(&body["native_request"], &normalization),
            "github-merge-environment" => veraxiv_adapter_sdk::github_merge::normalize(
                &body["native_request"],
                &normalization,
            ),
            _ => unreachable!("normalizer ID checked above"),
        }
        .map_err(|_| Error::Request)?;
        return Ok(json!({"action_intent":action}));
    }
    if request.path == "/v1/actions" {
        let obj = body.as_object().ok_or(Error::Request)?;
        if obj.len() != 2 || !obj.contains_key("intent") || !obj.contains_key("decision_envelope") {
            return Err(Error::Request);
        }
        let intent = &body["intent"];
        if intent["action_type"] == "code.release" {
            let release = service
                .config
                .evaluation
                .as_ref()
                .and_then(|evaluation| evaluation.evidence.as_ref())
                .and_then(|evidence| evidence.github_release.as_ref())
                .ok_or(Error::Configuration)?;
            veraxiv_adapter_sdk::github_release::check_action(intent, &release.profile, Utc::now())
                .map_err(|_| Error::Forbidden)?;
        }
        if intent["action_type"] == "secret.read" {
            veraxiv_adapter_sdk::application_secret::check_action(
                intent,
                service
                    .config
                    .application_secret
                    .as_ref()
                    .ok_or(Error::Configuration)?,
            )
            .map_err(|_| Error::Forbidden)?;
        }
        let key = format!(
            "{}:{}",
            intent["normalizer_id"].as_str().ok_or(Error::Request)?,
            intent["normalizer_version"]
                .as_str()
                .ok_or(Error::Request)?
        );
        let binding = service.config.adapters.get(&key).ok_or(Error::Forbidden)?;
        let adapter = AdapterBinding {
            adapter_id: binding.adapter_id.clone(),
            version: binding.version.clone(),
            audience: binding.audience.clone(),
        };
        let action_id = service.authority.record_evaluated_action(
            &mut identity,
            &context,
            intent,
            &body["decision_envelope"],
            &adapter,
        )?;
        Ok(json!({"action_id":action_id,"status":"EVALUATED"}))
    } else if let Some(action_id) = request
        .path
        .strip_prefix("/v1/actions/")
        .and_then(|p| p.strip_suffix("/execute"))
    {
        if body.as_object().is_none_or(|obj| {
            obj.len() != 2
                || !obj.contains_key("schema_version")
                || !obj.contains_key("idempotency_key")
        }) {
            return Err(Error::Request);
        }
        // Public S20/S22 proposals are stored in the control proposal ledger,
        // while the S06 claim core consumes its own immutable action table.
        // Bridge them only here, in the Rust gateway: load the persisted,
        // signature-verified evaluation; require ALLOW; then let the existing
        // registration path recheck identity, delegation and active policy.
        // No caller-supplied intent, decision, adapter or outcome crosses this
        // boundary. A failed later claim leaves only an inert registered action.
        if let Some(evaluation) = &service.config.evaluation {
            let projection = identity
                .current_projection(
                    &context,
                    &json!({"schema_version":"1.0"}),
                    &fresh_id().map_err(|_| Error::Random)?,
                )
                .map_err(|_| Error::Authentication)?;
            let tenant = projection["tenant_id"]
                .as_str()
                .ok_or(Error::Authentication)?;
            let principal = projection["principal_id"]
                .as_str()
                .ok_or(Error::Authentication)?;
            if tenant != context.tenant_hint() || principal != context.principal_hint() {
                return Err(Error::Authentication);
            }
            let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis())
                .ok_or(Error::Expired)?;
            let mut evaluation_db =
                postgres::Client::connect(&evaluation.database_dsn, postgres::NoTls)
                    .map_err(|_| Error::Storage)?;
            if let Some(published) = read_published_evaluation(
                &mut evaluation_db,
                tenant,
                action_id,
                principal,
                &service.evaluation_decision_keys,
                evaluation.p256_enabled,
                now,
            )
            .map_err(|_| Error::InvalidDecision)?
            {
                if published["state"] != "ALLOW" || published["expired"] != false {
                    return Err(Error::Forbidden);
                }
                let intent = &published["normalized_intent"];
                let decision = &published["decision"];
                if intent["action_id"].as_str() != Some(action_id) {
                    return Err(Error::InvalidDecision);
                }
                let key = format!(
                    "{}:{}",
                    intent["normalizer_id"].as_str().ok_or(Error::Request)?,
                    intent["normalizer_version"]
                        .as_str()
                        .ok_or(Error::Request)?
                );
                let binding = service.config.adapters.get(&key).ok_or(Error::Forbidden)?;
                let adapter = AdapterBinding {
                    adapter_id: binding.adapter_id.clone(),
                    version: binding.version.clone(),
                    audience: binding.audience.clone(),
                };
                service.authority.record_evaluated_action(
                    &mut identity,
                    &context,
                    intent,
                    decision,
                    &adapter,
                )?;
            }
        }
        let result = service.authority.admit(
            &mut identity,
            &context,
            action_id,
            &body,
            AdmissionSigning {
                signer: service.authorization_signer.as_ref(),
                issuer: &service.config.authorization_issuer,
                key_id: &service.config.authorization_key_id,
                ttl_ms: service.config.admission_ttl_ms,
                p256_enabled: service.config.authorization_p256_enabled,
            },
        )?;
        let dispatch = dispatch_local(&service.config, &result.authorization_id)?;
        let operation_response = json!({
            "schema_version":"1.0",
            "operation_id":result.claim_id,
            "action_id":result.action_id,
            "state":{
                "schema_version":"1.0",
                "tenant_id":context.tenant_hint(),
                "action_id":result.action_id,
                "action_version":2,
                "lifecycle":"EVALUATING",
                "authorization":"ALLOW",
                "execution":"CLAIMED",
                "reconciliation":"NOT_STARTED",
                "normalization_complete":true,
                "receipt":"NOT_ISSUED"
            }
        });
        veraxiv_contracts::validate("operation-response", &operation_response)
            .map_err(|_| Error::InvalidDecision)?;
        Ok(json!({
            "action_id":result.action_id,
            "claim_id":result.claim_id,
            "authorization_id":result.authorization_id,
            "status":dispatch["status"],
            "result":dispatch["result"],
            "adapter_permission":false,
            "operation_response":operation_response
        }))
    } else {
        Err(Error::Request)
    }
}

// Raw values never enter handle()'s JSON response type or ordinary /execute.
fn handle_secret_read(
    service: &Service,
    request: &HttpRequest,
    entry: Option<veraxiv_continuity_client::Result<OperationEntry>>,
) -> Result<(veraxiv_evidence::application_secret::SecretPacket, Instant), Error> {
    if !service.config.application_secret_delivery_enabled {
        return Err(Error::Configuration);
    }
    let action_id = request
        .path
        .strip_prefix("/v1/actions/")
        .and_then(|p| p.strip_suffix("/read-secret"))
        .filter(|id| valid_action_id(id))
        .ok_or(Error::Request)?;
    if request.method != "POST"
        || request.path.matches('/').count() != 4
        || request.body.len() > 16384
    {
        return Err(Error::Request);
    }
    let body = veraxiv_crypto::parse(&request.body).map_err(|_| Error::Request)?;
    veraxiv_contracts::validate("execute-request", &body).map_err(|_| Error::Request)?;
    let token =
        bearer_assertion(&[request.authorization.as_str()]).map_err(|_| Error::Authentication)?;
    let mut identity = connect_workload_identity(service, entry)?;
    let context = identity
        .authenticate(
            &service.config.profile_id,
            token,
            &fresh_id().map_err(|_| Error::Random)?,
            service.config.clock_uncertainty_seconds,
        )
        .map_err(|_| Error::Authentication)?;
    let projection = identity
        .current_projection(
            &context,
            &json!({"schema_version":"1.0"}),
            &fresh_id().map_err(|_| Error::Random)?,
        )
        .map_err(|_| Error::Authentication)?;
    let field = |name: &str| projection[name].as_str().ok_or(Error::Authentication);
    let tenant = field("tenant_id")?;
    let principal = field("principal_id")?;
    if tenant != context.tenant_hint() || principal != context.principal_hint() {
        return Err(Error::Authentication);
    }
    let evaluation = service
        .config
        .evaluation
        .as_ref()
        .ok_or(Error::Configuration)?;
    let mut evaluation_db = postgres::Client::connect(&evaluation.database_dsn, postgres::NoTls)
        .map_err(|_| Error::Storage)?;
    let published = read_published_evaluation(
        &mut evaluation_db,
        tenant,
        action_id,
        principal,
        &service.evaluation_decision_keys,
        evaluation.p256_enabled,
        Utc::now(),
    )
    .map_err(|_| Error::InvalidDecision)?
    .ok_or(Error::NotFound)?;
    if published["state"] != "ALLOW" || published["expired"] != false {
        return Err(Error::Forbidden);
    }
    let intent = &published["normalized_intent"];
    let profile = service
        .config
        .application_secret
        .as_ref()
        .ok_or(Error::Configuration)?;
    veraxiv_adapter_sdk::application_secret::check_action(intent, profile)
        .map_err(|_| Error::Forbidden)?;
    if intent["action_id"] != action_id
        || intent["tenant_id"] != tenant
        || intent["principal_id"] != principal
        || intent["agent_id"] != field("agent_id")?
        || intent["agent_instance_id"] != field("instance_id")?
    {
        return Err(Error::Forbidden);
    }
    let binding = AdapterBinding {
        adapter_id: "native-application-secret-read".into(),
        version: "1.0".into(),
        audience: "veraxiv-application-secret-adapter".into(),
    };
    service.authority.record_evaluated_action(
        &mut identity,
        &context,
        intent,
        &published["decision"],
        &binding,
    )?;
    let admission = service.authority.admit_application_secret(
        &mut identity,
        &context,
        action_id,
        &body,
        AdmissionSigning {
            signer: service.authorization_signer.as_ref(),
            issuer: &service.config.authorization_issuer,
            key_id: &service.config.authorization_key_id,
            ttl_ms: service.config.admission_ttl_ms,
            p256_enabled: service.config.authorization_p256_enabled,
        },
    )?;
    let expires = DateTime::parse_from_rfc3339(
        admission.authorization_envelope["payload"]["expires_at"]
            .as_str()
            .ok_or(Error::InvalidDecision)?,
    )
    .map_err(|_| Error::InvalidDecision)?
    .with_timezone(&Utc);
    let remaining = (expires - Utc::now())
        .to_std()
        .map_err(|_| Error::Expired)?;
    if remaining.is_zero() || remaining > Duration::from_secs(30) {
        return Err(Error::Expired);
    }
    let deadline = Instant::now() + remaining;
    let mut runner = veraxiv_crypto::local_ipc::connect_verified(
        &service.config.runner_socket_path,
        service.config.runner_peer_uid.ok_or(Error::Configuration)?,
        service.config.runner_socket_gid,
    )
    .map_err(|_| Error::Forbidden)?;
    veraxiv_evidence::application_secret_transport::request_http(
        &mut runner,
        &admission.authorization_id,
        deadline,
    )
    .map_err(|_| Error::Storage)?;
    let reference = veraxiv_evidence::application_secret::SecretVersionRef {
        secret_id: profile.version_ref.secret_id.clone(),
        version_id: profile.version_ref.version_id.clone(),
        object_digest: profile.version_ref.object_digest.clone(),
    };
    let packet = veraxiv_evidence::application_secret_transport::receive_http(
        &mut runner,
        &reference,
        deadline,
    )
    .map_err(|_| Error::Storage)?;
    // Reuse the opaque authenticated context, never authenticate the spent JWT
    // again. Final SQL locks include the exact credential and original instance.
    let current = identity
        .current_projection(
            &context,
            &json!({"schema_version":"1.0"}),
            &fresh_id().map_err(|_| Error::Random)?,
        )
        .map_err(|_| Error::Authentication)?;
    for name in [
        "tenant_id",
        "principal_id",
        "agent_id",
        "instance_id",
        "credential_id",
    ] {
        if current[name] != projection[name] {
            return Err(Error::Authentication);
        }
    }
    let mut db = postgres::Client::connect(&service.config.runtime_dsn, postgres::NoTls)
        .map_err(|_| Error::Storage)?;
    let mut tx = db.transaction().map_err(|_| Error::Storage)?;
    tx.batch_execute("SET LOCAL lock_timeout='2s';SET LOCAL statement_timeout='3s'")
        .map_err(|_| Error::Storage)?;
    tx.query_one("SELECT set_config('veraxiv.tenant_id',$1,true)", &[&tenant])
        .map_err(|_| Error::Storage)?;
    let row: Value = tx
        .query_one(
            "SELECT vrx_execution_private.lock_application_secret_admission($1,$2,true)",
            &[&tenant, &admission.authorization_id],
        )
        .map_err(|_| Error::Forbidden)?
        .get(0);
    veraxiv_execution::application_secret_admission::verify(
        &row,
        &admission.authorization_id,
        tenant,
        profile,
        evaluation.p256_enabled,
        std::slice::from_ref(service.authorization_signer.trusted_key()),
        &service.evaluation_decision_keys,
    )
    .map_err(|_| Error::Forbidden)?;
    if row["intent"] != *intent || Instant::now() >= deadline {
        return Err(Error::Forbidden);
    }
    tx.execute("INSERT INTO vrx_execution.application_secret_releases(tenant_id,authorization_id,credential_id,principal_id,agent_id,instance_id) VALUES($1,$2,$3,$4,$5,$6)",&[&tenant,&admission.authorization_id,&field("credential_id")?,&principal,&field("agent_id")?,&field("instance_id")?]).map_err(|_|Error::Forbidden)?;
    tx.commit().map_err(|_| Error::Storage)?;
    if Instant::now() >= deadline {
        return Err(Error::Expired);
    }
    Ok((packet, deadline))
}

fn dispatch_local(config: &Config, authorization_id: &str) -> Result<Value, Error> {
    runner_local_with_peer(
        &config.runner_socket_path,
        config
            .runner_peer_uid
            .unwrap_or_else(|| unsafe { libc::geteuid() }),
        config.runner_socket_gid,
        "/v1/dispatch",
        &json!({"authorization_id":authorization_id}),
    )
}

fn runner_local(socket_path: &str, endpoint: &str, payload: &Value) -> Result<Value, Error> {
    runner_local_with_peer(
        socket_path,
        unsafe { libc::geteuid() },
        None,
        endpoint,
        payload,
    )
}

fn runner_local_with_peer(
    socket_path: &str,
    owner: u32,
    group: Option<u32>,
    endpoint: &str,
    payload: &Value,
) -> Result<Value, Error> {
    if !matches!(
        endpoint,
        "/v1/dispatch"
            | "/v1/normalize/postgres"
            | "/v1/review/postgres-payload"
            | "/v1/normalize/iam-role-grant"
            | "/v1/normalize/cloud-run-preconditions"
            | "/v1/normalize/cloud-run-delete-preconditions"
            | "/v1/normalize/cloud-run-create-preconditions"
            | "/v1/normalize/kubernetes-preconditions"
            | "/v1/observe/cloud-run-state"
    ) {
        return Err(Error::Forbidden);
    }
    veraxiv_crypto::local_ipc::verify(socket_path, owner, group).map_err(|_| Error::Forbidden)?;
    let mut stream = UnixStream::connect(socket_path).map_err(|_| Error::Storage)?;
    if !allowed_peer(&stream, &[owner]) {
        return Err(Error::Forbidden);
    }
    set_socket_timeouts(&stream)?;
    let body = serde_json::to_vec(payload).map_err(|_| Error::Request)?;
    if body.len() > MAX_REQUEST_BYTES {
        return Err(Error::Request);
    }
    let head = format!(
        "POST {endpoint} HTTP/1.1\r\nHost: local\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(&body))
        .map_err(|_| Error::Storage)?;
    // Go's HTTP server treats peer EOF as cancellation of the request context.
    // Content-Length already frames this request; keep the observer's provider
    // read alive until its Connection: close response finishes.
    if endpoint != "/v1/normalize/kubernetes-preconditions" {
        stream
            .shutdown(std::net::Shutdown::Write)
            .map_err(|_| Error::Storage)?;
    }
    let mut response = Vec::new();
    Read::by_ref(&mut stream)
        .take((MAX_REQUEST_BYTES + 16_385) as u64)
        .read_to_end(&mut response)
        .map_err(|_| Error::Storage)?;
    if response.len() > MAX_REQUEST_BYTES + 16_384 {
        return Err(Error::Request);
    }
    let split = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(Error::Request)?
        + 4;
    let head = std::str::from_utf8(&response[..split]).map_err(|_| Error::Request)?;
    if !head.starts_with("HTTP/1.1 200 ") {
        return Err(Error::Conflict);
    }
    serde_json::from_slice(&response[split..]).map_err(|_| Error::Request)
}
fn respond(stream: &mut UnixStream, code: u16, payload: &Value) {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match code {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        409 => "Conflict",
        412 => "Precondition Failed",
        422 => "Unprocessable Content",
        _ => "Service Unavailable",
    };
    let header = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        body.len()
    );
    let _ = stream.set_write_timeout(Some(Duration::from_secs(IO_TIMEOUT_SECONDS)));
    let _ = stream
        .write_all(header.as_bytes())
        .and_then(|_| stream.write_all(&body));
}
fn listen(path: &str, group: Option<u32>) -> Result<UnixListener, Error> {
    veraxiv_crypto::local_ipc::bind(path, unsafe { libc::geteuid() }, group)
        .map_err(|_| Error::Configuration)
}
fn set_socket_timeouts(stream: &UnixStream) -> Result<(), Error> {
    use std::os::fd::AsRawFd;
    let timeout = libc::timeval {
        tv_sec: IO_TIMEOUT_SECONDS as libc::time_t,
        tv_usec: 0,
    };
    for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        // SAFETY: timeout points to a fully initialized timeval of the exact
        // size required by SO_RCVTIMEO/SO_SNDTIMEO for this socket.
        let result = unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&timeout as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(Error::Storage);
        }
    }
    Ok(())
}
fn run() -> Result<(), Error> {
    let config_path = env::args().nth(1).ok_or(Error::Configuration)?;
    if env::args().nth(2).is_some() {
        return Err(Error::Configuration);
    }
    let service = Arc::new(build_service(load_config(&config_path)?)?);
    let listener = listen(&service.config.socket_path, service.config.socket_gid)?;
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        if set_socket_timeouts(&stream).is_err() {
            respond(&mut stream, 503, &json!({"error":"request_denied"}));
            continue;
        }
        if !allowed_peer(&stream, &service.config.allowed_uids) {
            respond(&mut stream, 403, &json!({"error":"forbidden"}));
            continue;
        }
        let current = active.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        if current >= service.config.maximum_connections {
            active.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            respond(&mut stream, 503, &json!({"error":"capacity_exhausted"}));
            continue;
        }
        let entry = service.identity_workload_continuity.as_ref().map(|_| OperationEntry::capture());
        let service = Arc::clone(&service);
        let thread_active = Arc::clone(&active);
        let spawned = std::thread::Builder::new()
            .name("veraxiv-gateway-request".into())
            .spawn(move || {
                let started = Instant::now();
                let (operation, code, payload) = match read_request(&mut stream) {
                    Ok(request) => {
                        let operation = gateway_telemetry::classify(&request.method, &request.path);
                        if request.path.ends_with("/read-secret") {
                            let code=match handle_secret_read(&service,&request,entry) {
                                Ok((packet,deadline))=>{
                                    // A partial/lost response never triggers a retry or a JSON
                                    // fallback after bytes have started. The release is spent.
                                    let _=veraxiv_evidence::application_secret_transport::send_value_http(&mut stream,&packet,deadline);
                                    200
                                }
                                Err(error)=>{eprintln!("secret read rejected: {error:?}");let code=status(error);respond(&mut stream,code,&json!({"error":"request_denied"}));code}
                            };
                            gateway_telemetry::record(service.config.telemetry_path.as_deref(),&operation,code,started);
                            thread_active.fetch_sub(1,std::sync::atomic::Ordering::AcqRel);
                            return;
                        }
                        match handle(&service, request, entry) {
                            Ok(value) => (operation, 200, value),
                            Err(error) => {
                                // Keep the client response deliberately opaque while retaining the
                                // typed failure for local operator diagnostics. Error variants contain
                                // no request values, bearer material, or tenant/action identifiers.
                                eprintln!("gateway request rejected: {error:?}");
                                (operation, status(error), json!({"error":"request_denied"}))
                            }
                        }
                    }
                    Err(error) => {
                        eprintln!("gateway request rejected: {error:?}");
                        (
                            gateway_telemetry::classify("", ""),
                            status(error),
                            json!({"error":"request_denied"}),
                        )
                    }
                };
                gateway_telemetry::record(
                    service.config.telemetry_path.as_deref(),
                    &operation,
                    code,
                    started,
                );
                respond(&mut stream, code, &payload);
                thread_active.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            });
        if spawned.is_err() {
            active.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
    }
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("gateway startup failed: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    fn github_review_task_fixture() -> (Value, GitHubReviewTargetConfig) {
        let t = GitHubReviewTargetConfig {
            owner: "veraxiv".into(),
            repository: "platform".into(),
            pr_number: 42,
            base_branch: "main".into(),
            environment: "sandbox".into(),
        };
        let i = json!({"action_type":"code.merge","normalizer_id":"github-merge","normalizer_version":"1.1","resource":{"provider":"github","type":"pull_request","owner":"veraxiv","repository":"platform","pr_number":42,"base_branch":"main","environment":"sandbox"},"parameters":{"head_commit":"c".repeat(40),"merge_method":"squash"}});
        (i, t)
    }
    #[test]
    fn github_review_task_requires_exact_opt_in_target_and_r4() {
        let (i, t) = github_review_task_fixture();
        assert!(local_github_review_task_allowed(&i, Some(&t), true, "R4"));
        assert!(!local_github_review_task_allowed(&i, Some(&t), false, "R4"));
        assert!(!local_github_review_task_allowed(&i, Some(&t), true, "R1"));
        assert!(!local_github_review_task_allowed(&i, None, true, "R4"));
    }
    #[test]
    fn github_review_task_never_infers_missing_legacy_environment() {
        let (mut i, t) = github_review_task_fixture();
        i["normalizer_version"] = json!("1.0");
        i["resource"].as_object_mut().unwrap().remove("environment");
        assert!(!local_github_review_task_allowed(&i, Some(&t), true, "R4"));
    }
    #[test]
    fn github_review_task_rejects_other_repository_pr_branch_or_environment() {
        let (i, t) = github_review_task_fixture();
        for (f, v) in [
            ("repository", json!("other")),
            ("pr_number", json!(43)),
            ("base_branch", json!("other")),
            ("environment", json!("production")),
            ("extra", json!("injected")),
        ] {
            let mut bad = i.clone();
            bad["resource"][f] = v;
            assert!(!local_github_review_task_allowed(
                &bad,
                Some(&t),
                true,
                "R4"
            ));
        }
    }
    #[test]
    fn github_review_task_rejects_moving_or_zero_head() {
        let (i, t) = github_review_task_fixture();
        for h in ["main".to_owned(), "0".repeat(40), "c".repeat(39)] {
            let mut bad = i.clone();
            bad["parameters"]["head_commit"] = json!(h);
            assert!(!local_github_review_task_allowed(
                &bad,
                Some(&t),
                true,
                "R4"
            ));
        }
    }
    #[test]
    fn github_review_target_is_closed_bounded_and_sandbox_only() {
        let (_, mut t) = github_review_task_fixture();
        assert!(valid_github_review_target(&t));
        t.environment = "production".into();
        assert!(!valid_github_review_target(&t));
        t.environment = "sandbox".into();
        t.pr_number = 9007199254740992;
        assert!(!valid_github_review_target(&t));
        assert!(serde_json::from_value::<GitHubReviewTargetConfig>(json!({"owner":"a","repository":"b","pr_number":1,"base_branch":"main","environment":"sandbox","token":"private"})).is_err());
    }
    fn release_tag_intent_fixture() -> Value {
        serde_json::from_str(include_str!(
            "../../../../tests/product/fixtures/github-new-release-intent.json"
        ))
        .unwrap()
    }
    #[test]
    fn release_tag_delegation_facts_derive_exact_target_commit_and_artifact() {
        let action = release_tag_intent_fixture();
        let action_digest =
            veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(&action).unwrap());
        let result = delegation_facts(&action, &action_digest).unwrap();
        let facts = &result["facts"];
        assert_eq!(facts["release_tag"], action["resource"]["tag"]);
        assert_eq!(
            facts["release_commit_sha"],
            action["parameters"]["expected_merge_commit"]
        );
        assert_eq!(
            facts["release_artifact_digest"],
            action["artifact_refs"][0]["digest"]
        );
        assert_eq!(facts["action_digest"], action_digest);
        assert_eq!(
            facts["resource_id"],
            veraxiv_action_domains::delegation_resource_id("code.release", &action["resource"])
                .unwrap()
        );
    }
    #[test]
    fn release_tag_delegation_facts_refuse_an_artifact_swap() {
        let mut action = release_tag_intent_fixture();
        action["parameters"]["artifact_digest"] = json!(format!("sha256:{}", "e".repeat(64)));
        assert!(delegation_facts(&action, &format!("sha256:{}", "a".repeat(64))).is_err());
    }
    #[test]
    fn release_tag_delegation_facts_refuse_caller_resource_aliases() {
        let mut action = release_tag_intent_fixture();
        action["resource"]["id"] = json!("caller-approved-alias");
        assert!(delegation_facts(&action, &format!("sha256:{}", "a".repeat(64))).is_err());
    }
    #[test]
    fn release_tag_delegation_facts_refuse_moving_or_malformed_targets() {
        for field in ["tag", "commit", "head"] {
            let mut action = release_tag_intent_fixture();
            match field {
                "tag" => action["resource"]["tag"] = json!("v1.lock"),
                "commit" => action["parameters"]["expected_merge_commit"] = json!("main"),
                _ => action["parameters"]["expected_pr_head_commit"] = json!("refs/heads/main"),
            };
            assert!(
                delegation_facts(&action, &format!("sha256:{}", "a".repeat(64))).is_err(),
                "{field}"
            );
        }
    }
    #[test]
    fn release_tag_delegation_facts_schema_requires_every_release_dimension() {
        let action = release_tag_intent_fixture();
        let facts = delegation_facts(&action, &format!("sha256:{}", "a".repeat(64))).unwrap();
        for field in [
            "release_tag",
            "release_commit_sha",
            "release_artifact_digest",
        ] {
            let mut changed = facts.clone();
            changed["facts"].as_object_mut().unwrap().remove(field);
            assert!(
                veraxiv_contracts::validate("delegation-validation-request", &changed).is_err(),
                "{field}"
            );
        }
    }
    use super::*;
    fn azure_task_fixture() -> (Value, AzureArtifactTargetConfig) {
        let target = AzureArtifactTargetConfig {
            account: "ownedaccount".into(),
            container: "artifacts".into(),
            environment: "sandbox".into(),
        };
        let digest = format!("sha256:{}", "a".repeat(64));
        (
            json!({"action_type":"artifact.publish","normalizer_id":"azure-blob-publish","normalizer_version":"1.0","parameters":{"content_digest":digest},"resource":{"provider":"azure","type":"blob_container","account":"ownedaccount","container":"artifacts","environment":"sandbox"},"artifact_refs":[{"id":"artifact","digest":digest}]}),
            target,
        )
    }
    #[test]
    fn local_azure_task_requires_explicit_opt_in_and_installed_target() {
        let (i, t) = azure_task_fixture();
        assert!(local_azure_task_allowed(&i, Some(&t), true, "R4"));
        assert!(!local_azure_task_allowed(&i, Some(&t), false, "R4"));
        assert!(!local_azure_task_allowed(&i, None, true, "R4"));
    }
    #[test]
    fn local_azure_task_requires_r4_and_sandbox() {
        let (i, mut t) = azure_task_fixture();
        assert!(!local_azure_task_allowed(&i, Some(&t), true, "R1"));
        t.environment = "production".into();
        let mut changed = i.clone();
        changed["resource"]["environment"] = json!("production");
        assert!(!local_azure_task_allowed(&changed, Some(&t), true, "R4"));
    }
    #[test]
    fn local_azure_task_refuses_destination_and_resource_extension() {
        let (i, t) = azure_task_fixture();
        for field in [
            "provider",
            "type",
            "account",
            "container",
            "environment",
            "extra",
        ] {
            let mut changed = i.clone();
            changed["resource"][field] = json!("other");
            assert!(
                !local_azure_task_allowed(&changed, Some(&t), true, "R4"),
                "{field}"
            );
        }
    }
    #[test]
    fn local_azure_task_refuses_operation_or_normalizer_substitution() {
        let (i, t) = azure_task_fixture();
        for field in ["action_type", "normalizer_id", "normalizer_version"] {
            let mut changed = i.clone();
            changed[field] = json!("other");
            assert!(
                !local_azure_task_allowed(&changed, Some(&t), true, "R4"),
                "{field}"
            );
        }
    }
    #[test]
    fn local_azure_task_refuses_artifact_substitution_missing_digest_and_expansion() {
        let (i, t) = azure_task_fixture();
        for refs in [
            json!([]),
            json!([{"id":"artifact","digest":format!("sha256:{}","b".repeat(64))}]),
            json!([i["artifact_refs"][0].clone(), i["artifact_refs"][0].clone()]),
        ] {
            let mut changed = i.clone();
            changed["artifact_refs"] = refs;
            assert!(!local_azure_task_allowed(&changed, Some(&t), true, "R4"));
        }
        let mut changed = i.clone();
        changed["parameters"] = json!({});
        assert!(!local_azure_task_allowed(&changed, Some(&t), true, "R4"));
    }
    fn key_history_fixture() -> Value {
        let public = SigningKey::from_bytes(&[91u8; 32])
            .verifying_key()
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        json!({"tenant_id":"tenant-history","issuer":"history-issuer","kind":"policy-decision","key_id":"history-key","algorithm":"Ed25519","public_key_hex":public,"not_before":"2026-01-01T00:00:00.000Z","not_after":"2027-01-01T00:00:00.000Z"})
    }
    #[test]
    fn gateway_key_history_legacy_fields_default_without_inventing_invalidation() {
        let key: KeyConfig = serde_json::from_value(key_history_fixture()).unwrap();
        let keys = configured_keys(&[key]).unwrap();
        assert_eq!(keys.len(), 1);
        assert!(keys[0].retired_at.is_none());
        assert!(keys[0].invalid_from.is_none());
        assert!(!keys[0].entire_history_invalid);
    }
    #[test]
    fn gateway_key_history_preserves_retirement_and_invalidation_facts() {
        let mut input = key_history_fixture();
        input["retired_at"] = json!("2026-10-13T00:00:00.000Z");
        input["invalid_from"] = json!("2026-10-12T00:00:00.000Z");
        input["entire_history_invalid"] = json!(true);
        let key: KeyConfig = serde_json::from_value(input).unwrap();
        let keys = configured_keys(&[key]).unwrap();
        assert_eq!(
            keys[0].retired_at,
            Some(timestamp("2026-10-13T00:00:00.000Z").unwrap())
        );
        assert_eq!(
            keys[0].invalid_from,
            Some(timestamp("2026-10-12T00:00:00.000Z").unwrap())
        );
        assert!(keys[0].entire_history_invalid);
    }
    #[test]
    fn gateway_key_history_malformed_window_or_cutoff_refuses() {
        for field in ["retired_at", "invalid_from", "not_before", "not_after"] {
            let mut input = key_history_fixture();
            input[field] = json!("not-a-time");
            let key: KeyConfig = serde_json::from_value(input).unwrap();
            assert!(configured_keys(&[key]).is_err());
        }
    }
    #[test]
    fn gateway_key_history_unknown_fields_and_boolean_coercion_refuse() {
        let mut input = key_history_fixture();
        input["allow_invalid_history"] = json!(true);
        assert!(serde_json::from_value::<KeyConfig>(input).is_err());
        let mut input = key_history_fixture();
        input["entire_history_invalid"] = json!("false");
        assert!(serde_json::from_value::<KeyConfig>(input).is_err());
    }
    #[test]
    fn gateway_key_history_canonical_and_legacy_p256_labels_map_to_same_curve() {
        let secret = p256::ecdsa::SigningKey::from_bytes((&[89u8; 32]).into()).unwrap();
        let public = secret
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        for algorithm in ["P256", "P-256"] {
            let mut input = key_history_fixture();
            input["algorithm"] = json!(algorithm);
            input["public_key_hex"] = json!(public);
            let key: KeyConfig = serde_json::from_value(input).unwrap();
            assert_eq!(
                configured_keys(&[key]).unwrap()[0].algorithm,
                Algorithm::P256
            );
        }
    }
    #[test]
    fn kubernetes_observation_route_reaches_checked_native_socket() {
        use std::os::unix::fs::PermissionsExt;
        let directory = fs::canonicalize("/tmp").unwrap().join(format!(
            "vrx-s34-gateway-{}",
            veraxiv_identity::store::fresh_id().unwrap()
        ));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let socket = directory.join("observer.sock");
        let owner = unsafe { libc::geteuid() };
        let listener =
            veraxiv_crypto::local_ipc::bind(socket.to_str().unwrap(), owner, None).unwrap();
        // Controlled observation wire reply, not a decision/approval fixture.
        let worker = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            let mut peer = loop {
                match listener.accept() {
                    Ok((peer, _)) => break peer,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "registered route never reached its native peer"
                        );
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            peer.set_nonblocking(false).unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut frame = Vec::new();
            loop {
                let mut byte = [0u8; 1];
                peer.read_exact(&mut byte).unwrap();
                frame.push(byte[0]);
                if frame.ends_with(b"\r\n\r\n{}") {
                    break;
                }
            }
            assert!(frame.starts_with(b"POST /v1/normalize/kubernetes-preconditions HTTP/1.1\r\n"));
            assert!(frame.ends_with(b"\r\n\r\n{}"));
            respond(
                &mut peer,
                200,
                &json!({"observed":"distinct-native-wire-value"}),
            );
        });
        let result = runner_local_with_peer(
            socket.to_str().unwrap(),
            owner,
            None,
            "/v1/normalize/kubernetes-preconditions",
            &json!({}),
        );
        let joined = worker.join();
        fs::remove_dir_all(directory).unwrap();
        joined.unwrap();
        assert_eq!(
            result.unwrap(),
            json!({"observed":"distinct-native-wire-value"})
        );
    }
    use std::os::unix::net::UnixStream;

    fn disposable_task_intent() -> Value {
        json!({"action_type":"database.write","normalizer_id":"postgres-destructive-sql","normalizer_version":"1.0",
        "resource":{"provider":"postgres","database":"veraxiv_disposable","schema":"app","table":"sessions","id":"app.sessions","environment":"sandbox"},"parameters":{"operation":"delete_rows"}})
    }
    fn kube_task() -> (Value, veraxiv_adapter_sdk::kubernetes::KubernetesTarget) {
        let packet: Value = serde_json::from_str(include_str!(
            "../../../../packages/sdk-go/testdata/kubernetes-normalization.json"
        ))
        .unwrap();
        let intent = packet["response"]["proposal"].clone();
        let resource = &intent["resource"];
        let target=serde_json::from_value(json!({"cluster_id":resource["cluster_id"],"namespace":resource["namespace"],"deployment":resource["deployment"],"uid":resource["uid"],"environment":resource["environment"],"container":intent["parameters"]["container"],"image_repository":intent["parameters"]["image_repository"]})).unwrap();
        (intent, target)
    }
    #[test]
    fn local_kubernetes_task_requires_private_opt_in_and_r4() {
        let (intent, target) = kube_task();
        assert!(local_kubernetes_task_allowed(
            &intent,
            Some(&target),
            true,
            "R4"
        ));
        assert!(!local_kubernetes_task_allowed(
            &intent,
            Some(&target),
            false,
            "R4"
        ));
        assert!(!local_kubernetes_task_allowed(
            &intent,
            Some(&target),
            true,
            "R1"
        ));
    }
    #[test]
    fn local_kubernetes_task_requires_an_installed_target() {
        let (intent, _) = kube_task();
        assert!(!local_kubernetes_task_allowed(&intent, None, true, "R4"));
    }
    #[test]
    fn local_kubernetes_task_binds_each_target_dimension() {
        let (intent, target) = kube_task();
        for field in [
            "provider",
            "type",
            "cluster_id",
            "namespace",
            "deployment",
            "uid",
            "environment",
        ] {
            let mut altered = intent.clone();
            altered["resource"][field] = json!("other");
            assert!(!local_kubernetes_task_allowed(
                &altered,
                Some(&target),
                true,
                "R4"
            ));
        }
    }
    #[test]
    fn local_kubernetes_task_binds_container_and_repository() {
        let (intent, target) = kube_task();
        for field in ["container", "image_repository"] {
            let mut altered = intent.clone();
            altered["parameters"][field] = json!("other");
            assert!(!local_kubernetes_task_allowed(
                &altered,
                Some(&target),
                true,
                "R4"
            ));
        }
    }
    #[test]
    fn local_kubernetes_task_refuses_action_or_normalizer_substitution() {
        let (intent, target) = kube_task();
        for field in ["action_type", "normalizer_id", "normalizer_version"] {
            let mut altered = intent.clone();
            altered[field] = json!("other");
            assert!(!local_kubernetes_task_allowed(
                &altered,
                Some(&target),
                true,
                "R4"
            ));
        }
    }
    #[test]
    fn local_kubernetes_task_cannot_enable_a_production_target() {
        let (mut intent, mut target) = kube_task();
        intent["resource"]["environment"] = json!("production");
        target.environment = "production".into();
        assert!(!local_kubernetes_task_allowed(
            &intent,
            Some(&target),
            true,
            "R4"
        ));
    }
    #[test]
    fn local_postgres_task_requires_explicit_configuration() {
        assert!(!local_task_action_allowed(
            &disposable_task_intent(),
            false,
            "R4"
        ));
    }
    #[test]
    fn local_postgres_task_accepts_only_r4_example() {
        assert!(local_task_action_allowed(
            &disposable_task_intent(),
            true,
            "R4"
        ));
        assert!(!local_task_action_allowed(
            &disposable_task_intent(),
            true,
            "R1"
        ));
    }
    #[test]
    fn local_postgres_task_refuses_drop() {
        let mut v = disposable_task_intent();
        v["action_type"] = json!("database.delete");
        v["parameters"]["operation"] = json!("drop_table");
        assert!(!local_task_action_allowed(&v, true, "R4"));
    }
    #[test]
    fn local_postgres_task_refuses_other_target() {
        for field in [
            "database",
            "schema",
            "table",
            "id",
            "environment",
            "provider",
        ] {
            let mut v = disposable_task_intent();
            v["resource"][field] = json!("other");
            assert!(!local_task_action_allowed(&v, true, "R4"));
        }
    }
    #[test]
    fn local_postgres_task_refuses_other_normalizer() {
        let mut v = disposable_task_intent();
        v["normalizer_id"] = json!("github-merge");
        assert!(!local_task_action_allowed(&v, true, "R4"));
    }
    #[test]
    fn local_postgres_task_preserves_original_conformance() {
        assert!(local_task_action_allowed(
            &json!({"action_type":"local.conformance"}),
            false,
            "R1"
        ));
    }

    fn parse(raw: &[u8]) -> Result<HttpRequest, Error> {
        let (mut client, mut server) = UnixStream::pair().map_err(|_| Error::Storage)?;
        client.write_all(raw).map_err(|_| Error::Storage)?;
        drop(client);
        read_request(&mut server)
    }

    #[test]
    fn parses_one_bounded_http_request_with_exact_body() {
        let raw = b"POST /v1/actions HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer a.b.c\r\nContent-Length: 2\r\n\r\n{}";
        let request = parse(raw).expect("valid request");
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/v1/actions");
        assert_eq!(request.authorization, "Bearer a.b.c");
        assert_eq!(request.body, b"{}");
    }

    #[test]
    fn rejects_duplicate_authorization_headers() {
        let raw = b"POST /v1/actions HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer a.b.c\r\nAuthorization: Bearer d.e.f\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(parse(raw).err(), Some(Error::Authentication));
    }

    #[test]
    fn rejects_duplicate_content_length_headers() {
        let raw = b"POST /v1/actions HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer a.b.c\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(parse(raw).err(), Some(Error::Request));
    }

    #[test]
    fn rejects_chunked_framing_and_surplus_body_bytes() {
        let chunked = b"POST /v1/actions HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer a.b.c\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n";
        let surplus = b"POST /v1/actions HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer a.b.c\r\nContent-Length: 2\r\n\r\n{}x";
        assert_eq!(parse(chunked).err(), Some(Error::Request));
        assert_eq!(parse(surplus).err(), Some(Error::Request));
    }

    #[test]
    fn rejects_oversized_bodies_and_non_http11_requests() {
        let too_large = format!(
            "POST /v1/actions HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer a.b.c\r\nContent-Length: {}\r\n\r\n",
            MAX_REQUEST_BYTES + 1
        );
        let wrong_version = b"POST /v1/actions HTTP/1.0\r\nHost: local\r\nAuthorization: Bearer a.b.c\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(parse(too_large.as_bytes()).err(), Some(Error::Request));
        assert_eq!(parse(wrong_version).err(), Some(Error::Request));
    }

    #[test]
    fn accepts_only_bounded_action_ids_for_evaluation_paths() {
        assert!(valid_action_id("action-1:revision.2"));
        assert!(!valid_action_id("../other"));
        assert!(!valid_action_id("_leading"));
        assert!(!valid_action_id(&"a".repeat(129)));
    }

    #[test]
    fn cloudrun_observation_is_exact_and_bound_to_requested_target() {
        let native = json!({"project":"sandbox-a","region":"us-central1","service":"api"});
        let observation = json!({
            "target":{"project":"sandbox-a","location":"us-central1","service":"api"},
            "expected_current_image":format!("us-central1-docker.pkg.dev/sandbox-a/app/api@sha256:{}", "a".repeat(64)),
            "expected_generation":"7",
            "expected_etag":"etag-7",
            "expected_serving_revision":"api-00006-old"
        });
        let parsed = parse_cloudrun_preconditions(&observation, &native).unwrap();
        assert_eq!(parsed.generation, "7");
        assert_eq!(parsed.serving_revision, "api-00006-old");

        let mut wrong_target = observation.clone();
        wrong_target["target"]["project"] = json!("other-project");
        assert_eq!(
            parse_cloudrun_preconditions(&wrong_target, &native).err(),
            Some(Error::Forbidden)
        );

        let mut extra_field = observation.clone();
        extra_field["caller_claim"] = json!(true);
        assert_eq!(
            parse_cloudrun_preconditions(&extra_field, &native).err(),
            Some(Error::Request)
        );
    }

    #[test]
    fn evaluation_http_handoff_is_bodyless() {
        let request = parse(b"POST /v1/actions/action-1/evaluate HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer a.b.c\r\nContent-Length: 0\r\n\r\n").unwrap();
        assert_eq!(request.path, "/v1/actions/action-1/evaluate");
        assert!(request.body.is_empty());
        let with_body = parse(b"POST /v1/actions/action-1/evaluate HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer a.b.c\r\nContent-Length: 2\r\n\r\n{}").unwrap();
        assert!(!with_body.body.is_empty());
    }

    #[test]
    fn immutable_intent_lifetime_is_enforced_before_reevaluation() {
        let now = timestamp("2026-10-10T10:35:45Z").unwrap();
        let valid =
            json!({"created_at":"2026-10-10T10:34:31Z","expires_at":"2026-10-10T10:36:31Z"});
        assert_eq!(require_live_intent(&valid, now), Ok(()));
        let mut expired = valid.clone();
        expired["expires_at"] = json!("2026-10-10T10:35:31Z");
        assert_eq!(require_live_intent(&expired, now), Err(Error::Expired));
        expired["expires_at"] = json!("2026-10-10T10:35:45Z");
        assert_eq!(require_live_intent(&expired, now), Err(Error::Expired));
        let mut future = valid.clone();
        future["created_at"] = json!("2026-10-10T10:35:46Z");
        assert_eq!(require_live_intent(&future, now), Err(Error::Expired));
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove("expires_at");
        assert_eq!(
            require_live_intent(&missing, now),
            Err(Error::InvalidDecision)
        );
        let mut inverted = valid;
        inverted["expires_at"] = json!("2026-10-10T10:34:30Z");
        assert_eq!(require_live_intent(&inverted, now), Err(Error::Expired));
    }
}

#[cfg(test)]
mod local_application_secret_task_tests {
    use super::*;
    fn fixture() -> (Value, veraxiv_adapter_sdk::application_secret::Profile) {
        let profile:veraxiv_adapter_sdk::application_secret::Profile=serde_json::from_value(json!({"namespace":"workspace-data","environment":"sandbox","version_ref":{"secret_id":"secret-a","version_id":format!("sv-{}","a".repeat(32)),"object_digest":format!("sha256:{}","b".repeat(64))},"allowed_purposes":["ticket-context"],"allowed_principals":["local-agent-principal"]})).unwrap();
        let refs =
            json!([{"id":"local-product-task","digest":format!("sha256:{}","c".repeat(64))}]);
        let empty = json!([]);
        let now = Utc::now();
        let context = veraxiv_adapter_sdk::NormalizationContext {
            action_id: "secret-task-a",
            tenant_id: "tenant-local",
            organization_id: "org-local",
            principal_id: "local-agent-principal",
            agent_id: Some("local-agent"),
            agent_instance_id: Some("instance-a"),
            idempotency_key: "secret-task-a",
            created_at: now,
            expires_at: now + chrono::Duration::minutes(5),
            delegation_chain: &refs,
            task_refs: &refs,
            artifact_refs: &empty,
            context_refs: &empty,
        };
        let intent = veraxiv_adapter_sdk::application_secret::normalize(
            &json!({"secret_id":"secret-a","purpose":"ticket-context"}),
            &profile,
            &context,
        )
        .unwrap();
        let mut intent = intent;
        intent.as_object_mut().unwrap().retain(|key, _| {
            [
                "schema_version",
                "action_type",
                "resource",
                "parameters",
                "delegation_chain",
                "task_refs",
                "artifact_refs",
                "context_refs",
                "normalizer_id",
                "normalizer_version",
                "idempotency_key",
                "agent_id",
                "agent_instance_id",
            ]
            .contains(&key.as_str())
        });
        (intent, profile)
    }
    #[test]
    fn local_secret_task_requires_explicit_opt_in_private_profile_and_r4() {
        let (i, p) = fixture();
        assert!(local_application_secret_task_allowed(
            &i,
            "local-agent-principal",
            Some(&p),
            true,
            "R4"
        ));
        assert!(!local_application_secret_task_allowed(
            &i,
            "local-agent-principal",
            Some(&p),
            false,
            "R4"
        ));
        assert!(!local_application_secret_task_allowed(
            &i,
            "local-agent-principal",
            None,
            true,
            "R4"
        ));
        assert!(!local_application_secret_task_allowed(
            &i,
            "local-agent-principal",
            Some(&p),
            true,
            "R1"
        ));
    }
    #[test]
    fn local_secret_task_refuses_action_or_normalizer_substitution() {
        let (i, p) = fixture();
        for field in ["action_type", "normalizer_id", "normalizer_version"] {
            let mut v = i.clone();
            v[field] = json!("other");
            assert!(!local_application_secret_task_allowed(
                &v,
                "local-agent-principal",
                Some(&p),
                true,
                "R4"
            ));
        }
    }
    #[test]
    fn local_secret_task_pins_version_digest_purpose_and_source_configuration() {
        let (i, p) = fixture();
        for field in [
            "version_id",
            "object_digest",
            "purpose",
            "source_configuration_reference",
        ] {
            let mut v = i.clone();
            v["parameters"][field] = json!("other");
            assert!(!local_application_secret_task_allowed(
                &v,
                "local-agent-principal",
                Some(&p),
                true,
                "R4"
            ));
        }
    }
    #[test]
    fn local_secret_task_preserves_original_recipient_and_no_plaintext_fields() {
        let (i, p) = fixture();
        let mut v = i.clone();
        v["parameters"]["recipient_principal_id"] = json!("other");
        assert!(!local_application_secret_task_allowed(
            &v,
            "local-agent-principal",
            Some(&p),
            true,
            "R4"
        ));
        let mut v = i;
        v["parameters"]["plaintext"] = json!("SYNTHETIC_FORBIDDEN");
        assert!(!local_application_secret_task_allowed(
            &v,
            "local-agent-principal",
            Some(&p),
            true,
            "R4"
        ));
    }
    #[test]
    fn local_secret_task_cannot_enable_production_or_changed_allowlists() {
        let (i, mut p) = fixture();
        p.environment = "production".into();
        assert!(!local_application_secret_task_allowed(
            &i,
            "local-agent-principal",
            Some(&p),
            true,
            "R4"
        ));
        p.environment = "sandbox".into();
        p.allowed_purposes.push("other".into());
        assert!(!local_application_secret_task_allowed(
            &i,
            "local-agent-principal",
            Some(&p),
            true,
            "R4"
        ));
    }
}

#[cfg(test)]
mod release_source_policy_tests {
    use super::*;
    fn action() -> Value {
        serde_json::from_str(include_str!(
            "../../../../tests/product/fixtures/github-new-release-intent.json"
        ))
        .unwrap()
    }
    #[test]
    fn release_source_policy_requires_a_private_installed_profile() {
        assert!(!release_source_policy_matches(
            &action(),
            &["release.readiness"],
            false
        ));
        assert!(release_source_policy_matches(
            &action(),
            &["release.readiness"],
            true
        ));
    }
    #[test]
    fn release_source_policy_cannot_omit_source_evidence_even_with_other_facts() {
        for facts in [
            vec![],
            vec!["ci.result"],
            vec!["artifact.provenance", "task.requirements"],
        ] {
            assert!(!release_source_policy_matches(&action(), &facts, true));
        }
    }
    #[test]
    fn release_source_policy_cannot_substitute_similar_or_advisory_fact_names() {
        for fact in [
            "release.ready",
            "release.readiness.advisory",
            "Release.Readiness",
            "model.signal",
        ] {
            assert!(!release_source_policy_matches(&action(), &[fact], true));
        }
    }
    #[test]
    fn release_source_policy_accepts_additional_requirements_without_weakening_source_requirement()
    {
        assert!(release_source_policy_matches(
            &action(),
            &["release.readiness", "task.requirements", "qa.result"],
            true
        ));
        assert!(!release_source_policy_matches(
            &action(),
            &["release.readiness", "release.readiness"],
            true
        ));
    }
    #[test]
    fn release_source_policy_does_not_change_other_action_contracts() {
        for action_type in ["code.merge", "secret.read", "local.conformance"] {
            assert!(release_source_policy_matches(
                &json!({"action_type":action_type}),
                &[],
                false
            ));
        }
    }
}

#[cfg(test)]
mod managed_merge_source_policy_tests {
    use super::*;
    fn intent() -> Value {
        json!({"action_type":"code.merge","normalizer_id":"github-merge","normalizer_version":"1.1"})
    }
    fn adapters() -> HashMap<String, AdapterConfig> {
        HashMap::from([(
            "github-merge:1.1".into(),
            AdapterConfig {
                adapter_id: "github-merge".into(),
                version: "1.1".into(),
                audience: "veraxiv-github-managed-merge-adapter".into(),
            },
        )])
    }
    #[test]
    fn exact_private_selection_requires_the_managed_version_and_audience() {
        assert!(managed_merge_selected(&adapters(), &intent()));
        assert!(!managed_merge_selected(&HashMap::new(), &intent()));
    }
    #[test]
    fn review_only_legacy_and_other_adapter_selection_are_not_promoted() {
        for field in ["audience", "version", "adapter_id"] {
            let mut a = adapters();
            let c = a.get_mut("github-merge:1.1").unwrap();
            match field {
                "audience" => c.audience = "veraxiv-github-adapter".into(),
                "version" => c.version = "1.0".into(),
                _ => c.adapter_id = "github-new-release-tag".into(),
            };
            assert!(!managed_merge_selected(&a, &intent()));
        }
    }
    #[test]
    fn workload_cannot_change_action_type_or_normalizer_to_select_source() {
        for field in ["action_type", "normalizer_id", "normalizer_version"] {
            let mut a = intent();
            a[field] = json!("other");
            assert!(!managed_merge_selected(&adapters(), &a));
        }
    }
    #[test]
    fn selected_managed_source_cannot_omit_its_installed_roots() {
        assert!(!managed_merge_source_policy_matches(
            true,
            &["github.merge.readiness"],
            false
        ));
        assert!(managed_merge_source_policy_matches(
            true,
            &["github.merge.readiness"],
            true
        ));
    }
    #[test]
    fn selected_managed_policy_requires_exactly_one_original_source_fact() {
        for required in [
            vec![],
            vec!["github.merge.readiness", "github.merge.readiness"],
            vec!["ci.result", "artifact.provenance"],
        ] {
            assert!(!managed_merge_source_policy_matches(true, &required, true));
        }
    }
    #[test]
    fn similarly_named_advisory_model_or_release_facts_cannot_substitute() {
        for fact in [
            "github.merge.readiness.advisory",
            "github.readiness",
            "release.readiness",
            "model.signal",
            "GitHub.Merge.Readiness",
        ] {
            assert!(!managed_merge_source_policy_matches(true, &[fact], true));
        }
    }
    #[test]
    fn extra_required_facts_remain_required_and_review_selection_keeps_existing_behavior() {
        assert!(managed_merge_source_policy_matches(
            true,
            &["github.merge.readiness", "task.requirements", "qa.result"],
            true
        ));
        assert!(managed_merge_source_policy_matches(false, &[], false));
        assert!(managed_merge_source_policy_matches(
            false,
            &["task.requirements"],
            false
        ));
    }
}

#[cfg(test)]
mod managed_merge_task_attachment_tests {
    use super::*;
    fn fixture() -> (Value, GitHubManagedMergeEvidenceConfig) {
        let mut p: Value = serde_json::from_str(include_str!(
            "../../../../tests/product/fixtures/github-managed-merge-credential-target.json"
        ))
        .unwrap();
        p["metadata"]["target"]["tenant_id"] = json!("tenant-local");
        p["metadata"]["target"]["organization_id"] = json!("org-local");
        p["metadata"]["target"]["environment"] = json!("sandbox");
        let source:GitHubManagedMergeEvidenceConfig=serde_json::from_value(json!({"profile":p["metadata"],"source":{"issuer":"source-a","key_id":"key-a","source_id":"source-a","collector_identity":"collector-a","maximum_ttl_seconds":60},"configuration":{"writer_profile_path":"/private/writer.json","observer_profile_path":"/private/observer.json","trust_path":"/private/trust.json"}})).unwrap();
        let refs=[veraxiv_adapter_sdk::github_merge_profile::RuntimeRole::Writer,veraxiv_adapter_sdk::github_merge_profile::RuntimeRole::Observer].into_iter().map(|r|json!({"id":source.profile.context_reference_id(r).unwrap(),"digest":format!("sha256:{}","b".repeat(64))})).collect::<Vec<_>>();
        (
            json!({"action_type":"code.merge","normalizer_id":"github-merge","normalizer_version":"1.1","resource":{"provider":"github","type":"pull_request","owner":"veraxiv","repository":"platform","pr_number":42,"base_branch":"main","environment":"sandbox"},"parameters":{"head_commit":"c".repeat(40),"merge_method":"merge"},"context_refs":refs}),
            source,
        )
    }
    #[test]
    fn exact_local_attachment_requires_explicit_opt_in_installed_profile_and_r4() {
        let (i, s) = fixture();
        assert!(local_managed_merge_task_allowed(&i, Some(&s), true, "R4"));
        assert!(!local_managed_merge_task_allowed(&i, Some(&s), false, "R4"));
        assert!(!local_managed_merge_task_allowed(&i, None, true, "R4"));
        assert!(!local_managed_merge_task_allowed(&i, Some(&s), true, "R1"));
    }
    #[test]
    fn legacy_review_or_other_normalizers_cannot_reuse_attachment() {
        let (i, s) = fixture();
        for field in ["action_type", "normalizer_id", "normalizer_version"] {
            let mut bad = i.clone();
            bad[field] = json!("other");
            assert!(!local_managed_merge_task_allowed(
                &bad,
                Some(&s),
                true,
                "R4"
            ));
        }
    }
    #[test]
    fn attachment_refuses_target_substitution_extra_fields_and_unsafe_pr() {
        let (i, s) = fixture();
        for (field, v) in [
            ("repository", json!("other")),
            ("owner", json!("other")),
            ("base_branch", json!("other")),
            ("environment", json!("production")),
            ("pr_number", json!(0)),
            ("extra", json!("injected")),
        ] {
            let mut bad = i.clone();
            bad["resource"][field] = v;
            assert!(!local_managed_merge_task_allowed(
                &bad,
                Some(&s),
                true,
                "R4"
            ));
        }
    }
    #[test]
    fn attachment_refuses_zero_moving_head_extra_parameters_and_unknown_method() {
        let (i, s) = fixture();
        for (field, v) in [
            ("head_commit", json!("0".repeat(40))),
            ("head_commit", json!("main")),
            ("merge_method", json!("force")),
            ("credential", json!("forbidden")),
        ] {
            let mut bad = i.clone();
            bad["parameters"][field] = v;
            assert!(!local_managed_merge_task_allowed(
                &bad,
                Some(&s),
                true,
                "R4"
            ));
        }
    }
    #[test]
    fn attachment_requires_exact_distinct_role_reference_ids() {
        let (i, s) = fixture();
        for variant in ["missing", "duplicate", "unknown", "extra"] {
            let mut bad = i.clone();
            let refs = bad["context_refs"].as_array_mut().unwrap();
            match variant {
                "missing" => {
                    refs.pop();
                }
                "duplicate" => refs[1] = refs[0].clone(),
                "unknown" => refs[0]["id"] = json!("caller-alias"),
                _ => refs.push(json!({"id":"extra","digest":"sha256:".to_owned()+&"a".repeat(64)})),
            };
            assert!(!local_managed_merge_task_allowed(
                &bad,
                Some(&s),
                true,
                "R4"
            ));
        }
    }
    #[test]
    fn attachment_cannot_promote_unpinned_or_foreign_installed_source() {
        let (i, mut s) = fixture();
        s.profile.writer.credential_public_key_sha256 = None;
        assert!(!local_managed_merge_task_allowed(&i, Some(&s), true, "R4"));
        let (i, mut s) = fixture();
        s.profile.target.tenant_id = "foreign".into();
        assert!(!local_managed_merge_task_allowed(&i, Some(&s), true, "R4"));
    }
}
