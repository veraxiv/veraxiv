//! Native PostgreSQL desired settings. Original workload admission is separate
//! from managed action authorization; an APPLIED observation grants neither.
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
};
use veraxiv_crypto::runtime_configuration::{Category, Implementation};
use veraxiv_identity::store::{IdentityStore, fresh_id};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    pub identity_profile_id: String,
    pub principal_id: String,
    pub instance_id: String,
    pub credential_reference: Option<String>,
    pub profile_path: PathBuf,
    pub trust_path: PathBuf,
    pub replay_key_path: PathBuf,
    #[serde(default)]
    pub read_assertion_path: PathBuf,
    #[serde(default)]
    pub ack_assertion_path: PathBuf,
    #[serde(default)]
    pub health_assertion_path: Option<PathBuf>,
    #[serde(default)]
    pub assertion_source: Option<veraxiv_crypto::original_assertion::Source>,
}
fn valid_source(configuration: &Configuration) -> bool {
    if let Some(source) = &configuration.assertion_source {
        source.validate().is_ok()
            && configuration.read_assertion_path.as_os_str().is_empty()
            && configuration.ack_assertion_path.as_os_str().is_empty()
            && configuration.health_assertion_path.is_none()
    } else {
        configuration.read_assertion_path.is_absolute()
            && configuration.ack_assertion_path.is_absolute()
            && configuration.read_assertion_path != configuration.ack_assertion_path
            && configuration
                .health_assertion_path
                .as_ref()
                .is_none_or(|path| {
                    path.is_absolute()
                        && path != &configuration.read_assertion_path
                        && path != &configuration.ack_assertion_path
                })
    }
}
struct Sensitive(Vec<u8>);
impl Drop for Sensitive {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}
fn private(path: &PathBuf, limit: u64) -> Result<Sensitive, String> {
    let denied = || "runtime_configuration_unavailable".to_string();
    if !path.is_absolute() {
        return Err(denied());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| denied())?;
    let meta = file.metadata().map_err(|_| denied())?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.nlink() != 1
        || meta.mode() & 0o077 != 0
        || meta.len() > limit
    {
        return Err(denied());
    }
    let mut raw = Sensitive(Vec::new());
    file.take(limit + 1)
        .read_to_end(&mut raw.0)
        .map_err(|_| denied())?;
    if raw.0.len() as u64 > limit {
        return Err(denied());
    }
    Ok(raw)
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}
fn authenticate(
    store: &mut IdentityStore,
    configuration: &Configuration,
    path: &PathBuf,
) -> Result<veraxiv_identity::store::AuthenticatedContext, String> {
    let denied = || "runtime_configuration_unavailable".to_string();
    if !valid_source(configuration) {
        return Err(denied());
    }
    let bytes = if let Some(source) = &configuration.assertion_source {
        let mut raw = source.fetch().map_err(|_| denied())?;
        Sensitive(std::mem::take(&mut raw.0))
    } else {
        private(path, 16384)?
    };
    if bytes.0.is_empty()
        || !bytes
            .0
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(b))
    {
        return Err(denied());
    }
    store
        .authenticate(
            &configuration.identity_profile_id,
            std::str::from_utf8(&bytes.0).map_err(|_| denied())?,
            &fresh_id().map_err(|_| denied())?,
            0,
        )
        .map_err(|_| denied())
}
pub struct Admission {
    pub revision: u64,
    pub witness_digest: String,
    pub profile_id: String,
}
pub fn admit(
    configuration: &Configuration,
    runtime_dsn: &str,
    tenant: &str,
    target: &str,
) -> Result<Admission, String> {
    let denied = || "runtime_configuration_unavailable".to_string();
    if unsafe { libc::geteuid() } == 0
        || ![
            configuration.identity_profile_id.as_str(),
            configuration.principal_id.as_str(),
            configuration.instance_id.as_str(),
        ]
        .into_iter()
        .all(identifier)
        || configuration
            .credential_reference
            .as_deref()
            .is_some_and(|id| !identifier(id))
        || !valid_source(configuration)
    {
        return Err(denied());
    }
    let profile = veraxiv_crypto::runtime_configuration::parse_profile(
        &private(&configuration.profile_path, 16384)?.0,
    )
    .map_err(|_| denied())?;
    if profile.category != Category::TargetAdapter
        || profile.implementation != Implementation::PostgresNative
        || profile.tenant_id != tenant
        || profile.runtime_identity != configuration.principal_id
        || profile.managed_target_reference.as_deref() != Some(target)
    {
        return Err(denied());
    }
    let (keys, p256) = veraxiv_crypto::runtime_configuration_witness::parse_trust(
        &private(&configuration.trust_path, 262144)?.0,
        tenant,
    )
    .map_err(|_| denied())?;
    let mut replay = private(&configuration.replay_key_path, 32)?;
    let key: [u8; 32] = replay.0.as_slice().try_into().map_err(|_| denied())?;
    replay.0.fill(0);
    let mut store = IdentityStore::connect(runtime_dsn, key, false).map_err(|_| denied())?;
    let context = authenticate(
        &mut store,
        configuration,
        &configuration.read_assertion_path,
    )?;
    let read = store
        .consume_runtime_configuration(
            &context,
            "read-runtime-configuration",
            &json!({"profile_id":profile.profile_id}),
            &profile,
            &keys,
            p256,
        )
        .map_err(|_| denied())?;
    if read["principal_id"] != configuration.principal_id
        || read["instance_id"] != configuration.instance_id
        || read["tenant_id"] != tenant
    {
        return Err(denied());
    }
    let envelope =
        veraxiv_crypto::canonicalize_value(&read["desired_witness"]).map_err(|_| denied())?;
    let witness =
        veraxiv_crypto::runtime_configuration_witness::verify(&envelope, tenant, &keys, p256)
            .map_err(|_| denied())?;
    if !witness.configuration.enabled
        || witness.configuration.credential_reference != configuration.credential_reference
        || witness
            .configuration
            .target
            .as_ref()
            .is_none_or(|settings| settings.managed_target_reference != target)
    {
        return Err(denied());
    }
    Ok(Admission {
        revision: witness.revision,
        witness_digest: veraxiv_crypto::raw_digest(&envelope),
        profile_id: profile.profile_id,
    })
}

pub fn record_health(
    configuration: &Configuration,
    runtime_dsn: &str,
    tenant: &str,
    admission: &Admission,
    available: bool,
    duration_ms: u64,
) -> Result<(), String> {
    let denied = || "runtime_health_unavailable".to_string();
    if duration_ms > 30000 {
        return Err(denied());
    }
    let path = configuration
        .health_assertion_path
        .clone()
        .unwrap_or_default();
    if !valid_source(configuration)
        || (configuration.assertion_source.is_none() && path.as_os_str().is_empty())
    {
        return Err(denied());
    }
    let profile = veraxiv_crypto::runtime_configuration::parse_profile(
        &private(&configuration.profile_path, 16384)?.0,
    )
    .map_err(|_| denied())?;
    let (keys, p256) = veraxiv_crypto::runtime_configuration_witness::parse_trust(
        &private(&configuration.trust_path, 262144)?.0,
        tenant,
    )
    .map_err(|_| denied())?;
    let mut replay = private(&configuration.replay_key_path, 32)?;
    let key: [u8; 32] = replay.0.as_slice().try_into().map_err(|_| denied())?;
    replay.0.fill(0);
    let mut store = IdentityStore::connect(runtime_dsn, key, false).map_err(|_| denied())?;
    let context = authenticate(&mut store, configuration, &path)?;
    let result=store.consume_runtime_configuration(&context,"record-runtime-health",&json!({"profile_id":admission.profile_id,"revision":admission.revision,"witness_digest":admission.witness_digest,
        "status":if available{"AVAILABLE"}else{"UNAVAILABLE"},"reason_code":if available{"NONE"}else{"TARGET_UNAVAILABLE"},"duration_ms":duration_ms}),&profile,&keys,p256).map_err(|_|denied())?;
    if result["tenant_id"] != tenant
        || result["principal_id"] != configuration.principal_id
        || result["instance_id"] != configuration.instance_id
    {
        return Err(denied());
    }
    Ok(())
}
/// Called after the fixed target client has loaded; does not prove health.
pub fn acknowledge(
    configuration: &Configuration,
    runtime_dsn: &str,
    tenant: &str,
    admission: &Admission,
) -> Result<Value, String> {
    let denied = || "runtime_configuration_unavailable".to_string();
    let profile = veraxiv_crypto::runtime_configuration::parse_profile(
        &private(&configuration.profile_path, 16384)?.0,
    )
    .map_err(|_| denied())?;
    let (keys, p256) = veraxiv_crypto::runtime_configuration_witness::parse_trust(
        &private(&configuration.trust_path, 262144)?.0,
        tenant,
    )
    .map_err(|_| denied())?;
    let mut replay = private(&configuration.replay_key_path, 32)?;
    let key: [u8; 32] = replay.0.as_slice().try_into().map_err(|_| denied())?;
    replay.0.fill(0);
    let mut store = IdentityStore::connect(runtime_dsn, key, false).map_err(|_| denied())?;
    let context = authenticate(&mut store, configuration, &configuration.ack_assertion_path)?;
    let response=store.consume_runtime_configuration(&context,"acknowledge-runtime-configuration",&json!({"profile_id":admission.profile_id,"revision":admission.revision,"witness_digest":admission.witness_digest,"status":"APPLIED","reason_code":"NONE"}),&profile,&keys,p256).map_err(|_|denied())?;
    if response["tenant_id"] != tenant
        || response["principal_id"] != configuration.principal_id
        || response["instance_id"] != configuration.instance_id
    {
        return Err(denied());
    }
    Ok(response)
}
