//! Verified desired configuration narrows qualified signals. Hosted full-cloud
//! processing additionally requires current tenant consent or the exact native
//! schema redaction profile. Configuration does not activate any provider.
use crate::Error;
use postgres::Client;
use serde::Deserialize;
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use veraxiv_crypto::runtime_configuration::{Category, Failure, Implementation, Privacy};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelConfigurationRoots {
    pub tenant_id: String,
    pub profile_catalog_path: String,
    pub trust_path: String,
}
pub struct Limits {
    pub maximum_context_bytes: usize,
    pub timeout_ms: u64,
    pub redact: bool,
    pub hosted: bool,
    pub profile_id: String,
    pub revision: u64,
    pub witness_digest: String,
}
fn private(path: &str, maximum: u64) -> Result<Vec<u8>, Error> {
    if !Path::new(path).is_absolute() {
        return Err(Error::Configuration);
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::Configuration)?;
    let metadata = file.metadata().map_err(|_| Error::Configuration)?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.len() > maximum
    {
        return Err(Error::Configuration);
    }
    let mut raw = Vec::new();
    file.take(maximum + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Error::Configuration)?;
    if raw.len() as u64 > maximum {
        return Err(Error::Configuration);
    }
    Ok(raw)
}
pub fn limits(
    database: &mut Client,
    configured: &[ModelConfigurationRoots],
    tenant: &str,
    provider: &veraxiv_policy::ActiveDecisionProvider,
) -> Result<Option<Limits>, Error> {
    if configured.is_empty() {
        return Ok(None);
    }
    if configured.len() > 100
        || configured
            .iter()
            .map(|entry| &entry.tenant_id)
            .collect::<std::collections::HashSet<_>>()
            .len()
            != configured.len()
    {
        return Err(Error::Configuration);
    }
    let roots = configured
        .iter()
        .find(|entry| entry.tenant_id == tenant)
        .ok_or(Error::Configuration)?;
    let catalog = private(&roots.profile_catalog_path, 1_048_576)?;
    let profiles = veraxiv_crypto::runtime_configuration::parse_catalog(&catalog, tenant)
        .map_err(|_| Error::Configuration)?;
    let trust = private(&roots.trust_path, 262_144)?;
    let (keys, p256) = veraxiv_crypto::runtime_configuration_witness::parse_trust(&trust, tenant)
        .map_err(|_| Error::Configuration)?;
    let mut selected = None;
    for profile in profiles {
        if profile.category != Category::DecisionModel
            || profile.provider_id.as_deref() != Some(provider.provider_id.as_str())
            || profile.provider_model.as_deref() != Some(provider.model.as_str())
            || profile.provider_version.as_deref() != Some(provider.version.as_str())
        {
            continue;
        }
        let mut transaction = database.transaction().map_err(|_| Error::Storage)?;
        transaction
            .query_one("SELECT set_config('veraxiv.tenant_id',$1,true)", &[&tenant])
            .map_err(|_| Error::Storage)?;
        let raw: Option<String> = transaction
            .query_one(
                "SELECT vrx_control.runtime_configuration_worker_snapshot($1,$2)::text",
                &[&tenant, &profile.profile_id],
            )
            .map_err(|_| Error::Storage)?
            .get(0);
        let Some(raw) = raw else {
            continue;
        };
        let witness = veraxiv_crypto::runtime_configuration_witness::verify(
            raw.as_bytes(),
            tenant,
            &keys,
            p256,
        )
        .map_err(|_| Error::Configuration)?;
        if witness.profile.profile_id != profile.profile_id
            || witness.profile_digest != profile.digest().map_err(|_| Error::Configuration)?
        {
            return Err(Error::Configuration);
        }
        let model = witness
            .configuration
            .model
            .as_ref()
            .ok_or(Error::Configuration)?;
        if model.contract_id.as_deref() != Some(provider.contract_id.as_str())
            || model.contract_version != Some(provider.contract_version)
        {
            continue;
        }
        let local = profile.implementation == Implementation::LocalDecisionModel
            && provider.local_deployment
            && model.privacy_mode == Privacy::LocalOnly
            && witness.configuration.credential_reference.is_none();
        let hosted = matches!(
            profile.implementation,
            Implementation::TypesafeJev
                | Implementation::CloudflareClef
                | Implementation::CloudflareClefFlash
                | Implementation::OpenaiDecisions
        ) && provider.hosted_deployment
            && ((model.privacy_mode == Privacy::FullCloud
                && provider.contract["privacy_mode"] == "FULL_CLOUD")
                || (model.privacy_mode == Privacy::RedactedCloud
                    && matches!(
                        provider.contract["privacy_mode"].as_str(),
                        Some("REDACTED_CLOUD" | "FULL_CLOUD")
                    )
                    && provider.redaction_profile.as_deref()
                        == Some(veraxiv_crypto::model_redaction::PROFILE)))
            && witness.configuration.credential_reference.is_some();
        let profile_json = veraxiv_crypto::canonicalize_value(
            &serde_json::to_value(&profile).map_err(|_| Error::Configuration)?,
        )
        .map_err(|_| Error::Configuration)?;
        let configuration_json = veraxiv_crypto::canonicalize_value(
            &serde_json::to_value(&witness.configuration).map_err(|_| Error::Configuration)?,
        )
        .map_err(|_| Error::Configuration)?;
        let allowed: bool = transaction
            .query_one(
                "SELECT vrx_control.check_runtime_configuration_model($1,$2,$3)",
                &[
                    &tenant,
                    &std::str::from_utf8(&profile_json).map_err(|_| Error::Configuration)?,
                    &std::str::from_utf8(&configuration_json).map_err(|_| Error::Configuration)?,
                ],
            )
            .map_err(|_| Error::Storage)?
            .get(0);
        transaction.commit().map_err(|_| Error::Storage)?;
        if selected.is_some()
            || !witness.configuration.enabled
            || !(local || hosted)
            || !allowed
            || model.failure_behavior != Failure::ErrorFailClosed
        {
            return Err(Error::Configuration);
        }
        selected = Some(Limits {
            redact: model.privacy_mode == Privacy::RedactedCloud,
            hosted,
            profile_id: profile.profile_id,
            revision: witness.revision,
            witness_digest: veraxiv_crypto::raw_digest(
                &veraxiv_crypto::canonicalize_value(
                    &veraxiv_crypto::parse(raw.as_bytes()).map_err(|_| Error::Configuration)?,
                )
                .map_err(|_| Error::Configuration)?,
            ),
            maximum_context_bytes: provider
                .max_context_bytes
                .min(model.maximum_context_bytes as usize),
            timeout_ms: u64::from(model.timeout_ms),
        });
    }
    selected.map(Some).ok_or(Error::Configuration)
}
