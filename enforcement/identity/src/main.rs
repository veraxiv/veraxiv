//! Restricted local identity service. No target adapter or ALLOW endpoint.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt, OpenOptionsExt},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use veraxiv_identity::{
    Error, bearer_assertion,
    store::{IdentityStore, Operator, ProfileConfiguration, fresh_id},
};

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    workload_socket: String,
    /// Explicit IPC group for a separate workload client container. Admin IPC
    /// remains owner-only; peer UID authentication is still mandatory.
    #[serde(default)]
    workload_socket_gid: Option<u32>,
    admin_socket: String,
    runtime_dsn: String,
    admin_dsn: String,
    profile_id: String,
    profile: ProfileConfiguration,
    jwks_path: String,
    fresh_until: u64,
    /// Optional operator-owned atomic key/freshness snapshot. Profile pins stay
    /// in service configuration; no request can select a source or deadline.
    #[serde(default)]
    workload_trust_snapshot: Option<WorkloadTrustSource>,
    replay_key: String,
    workload_uids: Vec<u32>,
    admin_uids: Vec<u32>,
    // Explicit subset of admin_uids; no inherited global trust capability.
    trust_uids: Vec<u32>,
    admin_tenants: Vec<String>,
    development_local: bool,
    clock_uncertainty: u64,
    io_timeout_seconds: u64,
    maximum_connections: usize,
    telemetry_path: String,
    #[serde(default)]
    human_admin: Option<veraxiv_identity::human_admin::Configuration>,
    #[serde(default)]
    console_access: Vec<ConsoleRoleWitnessEntry>,
    #[serde(default)]
    channel_reviewers: Vec<ConsoleRoleWitnessEntry>,
    #[serde(default)]
    console_roots: Vec<ConsoleRootWitnessEntry>,
    #[serde(default)]
    membership_invitations: Vec<MembershipWitnessEntry>,
    #[serde(default)]
    console_ownership: Vec<ConsoleOwnershipWitnessEntry>,
    #[serde(default)]
    runtime_configuration: Vec<RuntimeWitnessEntry>,
    #[serde(default)]
    fleet_installation: Vec<veraxiv_identity::fleet_installation::Profile>,
    #[serde(default)]
    organization_retirement: Vec<RetirementWitnessEntry>,

}
#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct WorkloadTrustSource {
    path: String,
    maximum_age_seconds: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkloadTrustSnapshot {
    profile_id: String,
    issuer: String,
    fetched_at: u64,
    fresh_until: u64,
    jwks: Value,
}
#[derive(Deserialize,serde::Serialize)]
#[serde(deny_unknown_fields)]
struct ConsoleRoleWitnessEntry {
    tenant_id:String,trust_path:String,issuer:String,key_id:String,
    #[serde(default)]
    secret_path:String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    managed_signer_profile_path:Option<String>,
}
impl ConsoleRoleWitnessEntry {
    fn custody_valid_for(&self,hosted:bool)->bool {
        match self.managed_signer_profile_path.as_deref(){
            Some(path)=>cfg!(feature="aws-kms") && self.secret_path.is_empty() && Path::new(path).is_absolute() && path!=self.trust_path,
            None=>!hosted && Path::new(&self.secret_path).is_absolute() && self.secret_path!=self.trust_path,
        }
    }
}
fn channel_reviewer_signer(config:&ConsoleRoleWitnessEntry,key:veraxiv_crypto::TrustedKey,p256:bool,development_local:bool)->Result<veraxiv_crypto::approval_channel_binding_witness::WitnessSigner,Error>{
    use veraxiv_crypto::approval_channel_binding_witness::{WitnessSigner,KIND};
    if !config.custody_valid_for(std::env::var("VERAXIV_RUNTIME_MODE").as_deref()==Ok("HOSTED_MANAGED"))
        || (!development_local&&config.managed_signer_profile_path.is_none())
        || key.tenant_id!=config.tenant_id||key.issuer!=config.issuer||key.key_id!=config.key_id||key.kind!=KIND {return Err(Error::Configuration);}
    if let Some(path)=config.managed_signer_profile_path.as_deref(){
        if !p256||key.algorithm!=veraxiv_crypto::Algorithm::P256{return Err(Error::Configuration);}
        #[cfg(feature="aws-kms")]
        {let backend=veraxiv_local_policy_signer::managed_profile::ManagedProfile::pinned_backend(Path::new(path),&key,chrono::Utc::now()).map_err(|_|Error::Configuration)?;
            return WitnessSigner::from_backend(Box::new(backend),key,p256).map_err(|_|Error::Configuration);}
        #[cfg(not(feature="aws-kms"))]
        {let _=path;return Err(Error::Configuration);}
    }
    let mut seed=private_file(&config.secret_path,32)?;
    let result=WitnessSigner::from_secret_bytes(&seed,key,p256);seed.fill(0);result.map_err(|_|Error::Configuration)
}
fn console_role_signer(config:&ConsoleRoleWitnessEntry,key:veraxiv_crypto::TrustedKey,p256:bool)->Result<veraxiv_crypto::console_access_witness::WitnessSigner,Error>{
    if !config.custody_valid_for(std::env::var("VERAXIV_RUNTIME_MODE").as_deref()==Ok("HOSTED_MANAGED"))
        || key.tenant_id!=config.tenant_id || key.issuer!=config.issuer || key.key_id!=config.key_id || key.kind!=veraxiv_crypto::console_access_witness::KIND {return Err(Error::Configuration);}
    if let Some(path)=config.managed_signer_profile_path.as_deref(){
        if !p256 || key.algorithm!=veraxiv_crypto::Algorithm::P256{return Err(Error::Configuration);}
        #[cfg(feature="aws-kms")]
        {let backend=veraxiv_local_policy_signer::managed_profile::ManagedProfile::pinned_backend(Path::new(path),&key,chrono::Utc::now()).map_err(|_|Error::Configuration)?;
            return veraxiv_crypto::console_access_witness::WitnessSigner::from_backend(Box::new(backend),key,p256).map_err(|_|Error::Configuration);}
        #[cfg(not(feature="aws-kms"))]
        {let _=path;return Err(Error::Configuration);}
    }
    let mut seed=private_file(&config.secret_path,32)?;
    let result=veraxiv_crypto::console_access_witness::WitnessSigner::from_secret_bytes(&seed,key,p256);seed.fill(0);
    result.map_err(|_|Error::Configuration)
}
#[derive(Deserialize,serde::Serialize)]
#[serde(deny_unknown_fields)]
struct ConsoleRootWitnessEntry {
    tenant_id:String,trust_path:String,issuer:String,key_id:String,
    #[serde(default)]
    secret_path:String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    managed_signer_profile_path:Option<String>,
}
impl ConsoleRootWitnessEntry {
    fn custody_valid_for(&self,hosted:bool)->bool {
        match self.managed_signer_profile_path.as_deref(){
            Some(path)=>cfg!(feature="aws-kms") && self.secret_path.is_empty() && Path::new(path).is_absolute() && path!=self.trust_path,
            None=>!hosted && Path::new(&self.secret_path).is_absolute() && self.secret_path!=self.trust_path,
        }
    }
}
fn console_root_signer(config:&ConsoleRootWitnessEntry,key:veraxiv_crypto::TrustedKey,p256:bool)->Result<veraxiv_crypto::console_root_witness::WitnessSigner,Error>{
    if !config.custody_valid_for(std::env::var("VERAXIV_RUNTIME_MODE").as_deref()==Ok("HOSTED_MANAGED"))
        || key.tenant_id!=config.tenant_id || key.issuer!=config.issuer || key.key_id!=config.key_id || key.kind!=veraxiv_crypto::console_root_witness::KIND {return Err(Error::Configuration);}
    if let Some(path)=config.managed_signer_profile_path.as_deref(){
        if !p256 || key.algorithm!=veraxiv_crypto::Algorithm::P256{return Err(Error::Configuration);}
        #[cfg(feature="aws-kms")]
        {let backend=veraxiv_local_policy_signer::managed_profile::ManagedProfile::pinned_backend(Path::new(path),&key,chrono::Utc::now()).map_err(|_|Error::Configuration)?;
            return veraxiv_crypto::console_root_witness::WitnessSigner::from_backend(Box::new(backend),key,p256).map_err(|_|Error::Configuration);}
        #[cfg(not(feature="aws-kms"))]
        {let _=path;return Err(Error::Configuration);}
    }
    let mut seed=private_file(&config.secret_path,32)?;
    let result=veraxiv_crypto::console_root_witness::WitnessSigner::from_secret_bytes(&seed,key,p256);seed.fill(0);
    result.map_err(|_|Error::Configuration)
}
#[derive(Deserialize,serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RetirementWitnessEntry {
    tenant_id:String,trust_path:String,issuer:String,key_id:String,
    #[serde(default)]
    secret_path:String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    managed_signer_profile_path:Option<String>,
}
impl RetirementWitnessEntry {
    fn custody_valid_for(&self,hosted:bool)->bool {
        match self.managed_signer_profile_path.as_deref(){
            Some(path)=>cfg!(feature="aws-kms") && self.secret_path.is_empty() && Path::new(path).is_absolute() && path!=self.trust_path,
            None=>!hosted && Path::new(&self.secret_path).is_absolute() && self.secret_path!=self.trust_path,
        }
    }
}
fn retirement_witness_signer(config:&RetirementWitnessEntry,key:veraxiv_crypto::TrustedKey,p256:bool)->Result<veraxiv_crypto::organization_retirement_witness::WitnessSigner,Error>{
    if !config.custody_valid_for(std::env::var("VERAXIV_RUNTIME_MODE").as_deref()==Ok("HOSTED_MANAGED"))
        || key.tenant_id!=config.tenant_id || key.issuer!=config.issuer || key.key_id!=config.key_id || key.kind!=veraxiv_crypto::organization_retirement_witness::KIND {return Err(Error::Configuration);}
    if let Some(path)=config.managed_signer_profile_path.as_deref(){
        if !p256 || key.algorithm!=veraxiv_crypto::Algorithm::P256{return Err(Error::Configuration);}
        #[cfg(feature="aws-kms")]
        {let backend=veraxiv_local_policy_signer::managed_profile::ManagedProfile::pinned_backend(Path::new(path),&key,chrono::Utc::now()).map_err(|_|Error::Configuration)?;
            return veraxiv_crypto::organization_retirement_witness::WitnessSigner::from_backend(Box::new(backend),key,p256).map_err(|_|Error::Configuration);}
        #[cfg(not(feature="aws-kms"))]
        {let _=path;return Err(Error::Configuration);}
    }
    let mut seed=private_file(&config.secret_path,32)?;
    let result=veraxiv_crypto::organization_retirement_witness::WitnessSigner::from_secret_bytes(&seed,key,p256);seed.fill(0);
    result.map_err(|_|Error::Configuration)
}
#[derive(Deserialize,serde::Serialize)]
#[serde(deny_unknown_fields)]
struct MembershipWitnessEntry {
    tenant_id:String,trust_path:String,issuer:String,key_id:String,
    #[serde(default)]
    secret_path:String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    managed_signer_profile_path:Option<String>,
}
impl MembershipWitnessEntry {
    fn custody_valid_for(&self,hosted:bool)->bool {
        match self.managed_signer_profile_path.as_deref(){
            Some(path)=>cfg!(feature="aws-kms") && self.secret_path.is_empty() && Path::new(path).is_absolute() && path!=self.trust_path,
            None=>!hosted && Path::new(&self.secret_path).is_absolute() && self.secret_path!=self.trust_path,
        }
    }
}
fn membership_witness_signer(config:&MembershipWitnessEntry,key:veraxiv_crypto::TrustedKey,p256:bool)->Result<veraxiv_crypto::membership_invitation_witness::WitnessSigner,Error>{
    if !config.custody_valid_for(std::env::var("VERAXIV_RUNTIME_MODE").as_deref()==Ok("HOSTED_MANAGED"))
        || key.tenant_id!=config.tenant_id || key.issuer!=config.issuer || key.key_id!=config.key_id || key.kind!=veraxiv_crypto::membership_invitation_witness::KIND {return Err(Error::Configuration);}
    if let Some(path)=config.managed_signer_profile_path.as_deref(){
        if !p256 || key.algorithm!=veraxiv_crypto::Algorithm::P256{return Err(Error::Configuration);}
        #[cfg(feature="aws-kms")]
        {let backend=veraxiv_local_policy_signer::managed_profile::ManagedProfile::pinned_backend(Path::new(path),&key,chrono::Utc::now()).map_err(|_|Error::Configuration)?;
            return veraxiv_crypto::membership_invitation_witness::WitnessSigner::from_backend(Box::new(backend),key,p256).map_err(|_|Error::Configuration);}
        #[cfg(not(feature="aws-kms"))]
        {let _=path;return Err(Error::Configuration);}
    }
    let mut seed=private_file(&config.secret_path,32)?;
    let result=veraxiv_crypto::membership_invitation_witness::WitnessSigner::from_secret_bytes(&seed,key,p256);seed.fill(0);
    result.map_err(|_|Error::Configuration)
}
#[derive(Deserialize,serde::Serialize)]
#[serde(deny_unknown_fields)]
struct ConsoleOwnershipWitnessEntry {
    tenant_id:String,trust_path:String,issuer:String,key_id:String,
    #[serde(default)]
    secret_path:String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    managed_signer_profile_path:Option<String>,
}
impl ConsoleOwnershipWitnessEntry {
    fn custody_valid_for(&self,hosted:bool)->bool {
        match self.managed_signer_profile_path.as_deref(){
            Some(path)=>cfg!(feature="aws-kms") && self.secret_path.is_empty() && Path::new(path).is_absolute() && path!=self.trust_path,
            None=>!hosted && Path::new(&self.secret_path).is_absolute() && self.secret_path!=self.trust_path,
        }
    }
}
fn console_ownership_signer(config:&ConsoleOwnershipWitnessEntry,key:veraxiv_crypto::TrustedKey,p256:bool)->Result<veraxiv_crypto::console_ownership_witness::WitnessSigner,Error>{
    if !config.custody_valid_for(std::env::var("VERAXIV_RUNTIME_MODE").as_deref()==Ok("HOSTED_MANAGED"))
        || key.tenant_id!=config.tenant_id || key.issuer!=config.issuer || key.key_id!=config.key_id || key.kind!=veraxiv_crypto::console_ownership_witness::KIND {return Err(Error::Configuration);}
    if let Some(path)=config.managed_signer_profile_path.as_deref(){
        if !p256 || key.algorithm!=veraxiv_crypto::Algorithm::P256{return Err(Error::Configuration);}
        #[cfg(feature="aws-kms")]
        {let backend=veraxiv_local_policy_signer::managed_profile::ManagedProfile::pinned_backend(Path::new(path),&key,chrono::Utc::now()).map_err(|_|Error::Configuration)?;
            return veraxiv_crypto::console_ownership_witness::WitnessSigner::from_backend(Box::new(backend),key,p256).map_err(|_|Error::Configuration);}
        #[cfg(not(feature="aws-kms"))]
        {let _=path;return Err(Error::Configuration);}
    }
    let mut seed=private_file(&config.secret_path,32)?;
    let result=veraxiv_crypto::console_ownership_witness::WitnessSigner::from_secret_bytes(&seed,key,p256);seed.fill(0);
    result.map_err(|_|Error::Configuration)
}
#[derive(Deserialize,serde::Serialize)]
#[serde(deny_unknown_fields)]
struct RuntimeWitnessEntry {
    tenant_id:String,profile_catalog_path:String,trust_path:String,issuer:String,key_id:String,
    #[serde(default)]
    secret_path:String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    managed_signer_profile_path:Option<String>,
}
impl RuntimeWitnessEntry {
    fn custody_valid(&self)->bool {
        self.custody_valid_for(std::env::var("VERAXIV_RUNTIME_MODE").as_deref()==Ok("HOSTED_MANAGED"))
    }
    fn custody_valid_for(&self,hosted:bool)->bool {
        match self.managed_signer_profile_path.as_deref() {
            Some(path)=>cfg!(feature="aws-kms") && self.secret_path.is_empty() && Path::new(path).is_absolute()
                && path!=self.trust_path && path!=self.profile_catalog_path,
            None=>Path::new(&self.secret_path).is_absolute() && self.trust_path!=self.secret_path
                && self.profile_catalog_path!=self.secret_path
                && !hosted,
        }
    }
}
fn runtime_witness_signer(config:&RuntimeWitnessEntry,key:veraxiv_crypto::TrustedKey,p256:bool)
    ->Result<veraxiv_crypto::runtime_configuration_witness::WitnessSigner,Error> {
    if !config.custody_valid() || key.tenant_id!=config.tenant_id || key.issuer!=config.issuer
        || key.key_id!=config.key_id || key.kind!=veraxiv_crypto::runtime_configuration_witness::KIND {return Err(Error::Configuration);}
    if let Some(path)=config.managed_signer_profile_path.as_deref() {
        if !p256 || key.algorithm!=veraxiv_crypto::Algorithm::P256 {return Err(Error::Configuration);}
        #[cfg(feature="aws-kms")]
        {
            let backend=veraxiv_local_policy_signer::managed_profile::ManagedProfile::pinned_backend(Path::new(path),&key,chrono::Utc::now()).map_err(|_|Error::Configuration)?;
            return veraxiv_crypto::runtime_configuration_witness::WitnessSigner::from_backend(Box::new(backend),key,p256).map_err(|_|Error::Configuration);
        }
        #[cfg(not(feature="aws-kms"))]
        {let _=path;return Err(Error::Configuration);}
    }
    let mut seed=private_file(&config.secret_path,32)?;
    let signer=veraxiv_crypto::runtime_configuration_witness::WitnessSigner::from_secret_bytes(&seed,key,p256);seed.fill(0);
    signer.map_err(|_|Error::Configuration)
}
impl Configuration {
    /// Reject invalid server policy before opening storage or exposing sockets.
    /// Request-time checks still enforce the current shared trust deadline.
    fn validate(&self, now: u64) -> Result<(), Error> {
        self.profile.policy()?;
        if self.channel_reviewers.len()>100||(!self.channel_reviewers.is_empty()&&self.human_admin.is_none())
            ||self.channel_reviewers.iter().any(|entry|!self.admin_tenants.contains(&entry.tenant_id)
                ||!self.console_access.iter().any(|role|role.tenant_id==entry.tenant_id)
                ||!Path::new(&entry.trust_path).is_absolute()
                ||(!self.development_local&&entry.managed_signer_profile_path.is_none())
                ||!entry.custody_valid_for(std::env::var("VERAXIV_RUNTIME_MODE").as_deref()==Ok("HOSTED_MANAGED")))
            ||self.channel_reviewers.iter().map(|entry|&entry.tenant_id).collect::<std::collections::HashSet<_>>().len()!=self.channel_reviewers.len(){return Err(Error::Configuration);}
        if self.organization_retirement.len()>100||(!self.organization_retirement.is_empty()&&self.human_admin.is_none())
            ||self.organization_retirement.iter().any(|entry|!self.admin_tenants.contains(&entry.tenant_id)||!Path::new(&entry.trust_path).is_absolute()||!entry.custody_valid_for(std::env::var("VERAXIV_RUNTIME_MODE").as_deref()==Ok("HOSTED_MANAGED")))
            ||self.organization_retirement.iter().map(|entry|&entry.tenant_id).collect::<std::collections::HashSet<_>>().len()!=self.organization_retirement.len(){return Err(Error::Configuration);}
        if self.fleet_installation.len()>100||self.fleet_installation.iter().any(|entry|entry.validate().is_err()||!self.admin_tenants.contains(&entry.tenant_id))
            ||self.fleet_installation.iter().map(|entry|(&entry.tenant_id,&entry.principal_id,&entry.agent_id,&entry.issuer)).collect::<std::collections::HashSet<_>>().len()!=self.fleet_installation.len(){return Err(Error::Configuration);}
        if self.console_ownership.len()>100||(!self.console_ownership.is_empty()&&self.human_admin.is_none())
            ||self.console_ownership.iter().any(|item|!self.admin_tenants.contains(&item.tenant_id)
                ||!self.console_roots.iter().any(|root|root.tenant_id==item.tenant_id)
                ||!Path::new(&item.trust_path).is_absolute()||!item.custody_valid_for(std::env::var("VERAXIV_RUNTIME_MODE").as_deref()==Ok("HOSTED_MANAGED")))
            ||self.console_ownership.iter().map(|item|&item.tenant_id).collect::<std::collections::HashSet<_>>().len()!=self.console_ownership.len(){return Err(Error::Configuration);}
        if self.membership_invitations.len()>100||(!self.membership_invitations.is_empty()&&self.human_admin.is_none())
            ||self.membership_invitations.iter().any(|item|!self.admin_tenants.contains(&item.tenant_id)
                ||!self.console_roots.iter().any(|root|root.tenant_id==item.tenant_id)
                ||!Path::new(&item.trust_path).is_absolute()||!item.custody_valid_for(std::env::var("VERAXIV_RUNTIME_MODE").as_deref()==Ok("HOSTED_MANAGED")))
            ||self.membership_invitations.iter().map(|item|&item.tenant_id).collect::<std::collections::HashSet<_>>().len()!=self.membership_invitations.len(){return Err(Error::Configuration);}
        if self.console_roots.len()>100||(!self.console_roots.is_empty()&&self.human_admin.is_none())
            ||self.console_roots.iter().any(|item|!self.admin_tenants.contains(&item.tenant_id)||!Path::new(&item.trust_path).is_absolute()||!item.custody_valid_for(std::env::var("VERAXIV_RUNTIME_MODE").as_deref()==Ok("HOSTED_MANAGED")))
            ||self.console_roots.iter().map(|item|&item.tenant_id).collect::<std::collections::HashSet<_>>().len()!=self.console_roots.len(){return Err(Error::Configuration);}
        if self.runtime_configuration.len()>100 || (!self.runtime_configuration.is_empty()&&self.human_admin.is_none())
            ||self.runtime_configuration.iter().any(|item|!self.admin_tenants.contains(&item.tenant_id)
                ||!Path::new(&item.profile_catalog_path).is_absolute()||!Path::new(&item.trust_path).is_absolute()
                ||!item.custody_valid()||item.profile_catalog_path==item.trust_path)
            ||self.runtime_configuration.iter().map(|item|&item.tenant_id).collect::<std::collections::HashSet<_>>().len()!=self.runtime_configuration.len()
        {return Err(Error::Configuration);}
        if self.console_access.len()>100 || (!self.console_access.is_empty() && self.human_admin.is_none())
            || self.console_access.iter().any(|item| !self.admin_tenants.contains(&item.tenant_id)
                || !Path::new(&item.trust_path).is_absolute()
                || !item.custody_valid_for(std::env::var("VERAXIV_RUNTIME_MODE").as_deref()==Ok("HOSTED_MANAGED")))
            || self.console_access.iter().map(|item| &item.tenant_id).collect::<std::collections::HashSet<_>>().len()!=self.console_access.len()
        { return Err(Error::Configuration); }
        if let Some(human) = &self.human_admin {
            human.validate()?;
            if human.allowed_uids.iter().any(|uid| !self.workload_uids.contains(uid)) {
                return Err(Error::Configuration);
            }
        }
        if self.workload_socket == self.admin_socket
            || self.workload_socket_gid == Some(0)
            || (self.workload_socket_gid.is_some()
                && Path::new(&self.workload_socket).parent() == Path::new(&self.admin_socket).parent())
            || self.admin_uids.is_empty()
            || self.workload_uids.is_empty()
            || self
                .trust_uids
                .iter()
                .any(|uid| !self.admin_uids.contains(uid))
            || self.admin_tenants.is_empty()
            || !(1..=30).contains(&self.io_timeout_seconds)
            || !(1..=128).contains(&self.maximum_connections)
            || self.clock_uncertainty > self.profile.clock_tolerance
            || (self.workload_trust_snapshot.is_none()
                && (self.fresh_until <= now || self.fresh_until > 9_007_199_254_740_991))
            || self.workload_trust_snapshot.as_ref().is_some_and(|source|
                !Path::new(&source.path).is_absolute()
                || !(1..=86_400).contains(&source.maximum_age_seconds)
                || source.path == self.jwks_path
                || source.path == self.telemetry_path)
            || (!self.development_local
                && self
                    .workload_uids
                    .iter()
                    .any(|uid| self.admin_uids.contains(uid)))
        {
            return Err(Error::Configuration);
        }
        Ok(())
    }
    fn workload_trust(&self, now: u64) -> Result<(Vec<u8>, u64), Error> {
        let (jwks, fresh_until) = match &self.workload_trust_snapshot {
            None => (private_file(&self.jwks_path, 65_536)?, self.fresh_until),
            Some(source) => {
                let raw = private_file(&source.path, 131_072)?;
                let parsed = veraxiv_crypto::parse(&raw).map_err(|_| Error::Configuration)?;
                let snapshot: WorkloadTrustSnapshot = serde_json::from_value(parsed)
                    .map_err(|_| Error::Configuration)?;
                if snapshot.profile_id != self.profile_id || snapshot.issuer != self.profile.issuer
                    || snapshot.fetched_at > now
                    || snapshot.fresh_until <= snapshot.fetched_at
                    || snapshot.fresh_until.checked_sub(snapshot.fetched_at)
                        .is_none_or(|age| age > source.maximum_age_seconds)
                {
                    return Err(Error::Configuration);
                }
                let jwks = serde_json::to_vec(&snapshot.jwks).map_err(|_| Error::Configuration)?;
                if jwks.len() > 65_536 { return Err(Error::Configuration); }
                (jwks, snapshot.fresh_until)
            }
        };
        if fresh_until <= now || fresh_until > 9_007_199_254_740_991 {
            return Err(Error::Configuration);
        }
        veraxiv_identity::verification::KeySet::from_jwks(&jwks)?;
        Ok((jwks, fresh_until))
    }
}
fn private_file(path: &str, maximum: usize) -> Result<Vec<u8>, Error> {
    let file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)
        .open(path).map_err(|_| Error::Configuration)?;
    let meta = file.metadata().map_err(|_| Error::Configuration)?;
    // SAFETY: geteuid has no input or memory requirements.
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
        || meta.nlink()!=1
        || meta.len() > maximum as u64
    {
        return Err(Error::Configuration);
    }
    let mut bytes=Vec::new();
    file.take(maximum as u64+1).read_to_end(&mut bytes).map_err(|_| Error::Configuration)?;
    if bytes.len()>maximum { return Err(Error::Configuration); }
    Ok(bytes)
}
fn listener(path: &str, workload_gid: Option<u32>) -> Result<UnixListener, Error> {
    let p = Path::new(path);
    let parent = p.parent().ok_or(Error::Configuration)?;
    let meta = fs::symlink_metadata(parent).map_err(|_| Error::Configuration)?;
    // Parent must be an operator-owned private directory; never remove or
    // replace an existing socket. Peer identity still authenticates admin.
    if !meta.is_dir()
        || meta.uid() != unsafe { libc::geteuid() }
        || match workload_gid {
            Some(gid) => meta.gid() != gid || meta.mode() & 0o777 != 0o710,
            None => meta.mode() & 0o077 != 0,
        }
        || p.exists()
    {
        return Err(Error::Configuration);
    }
    let listener = UnixListener::bind(p).map_err(|_| Error::Storage)?;
    if let Some(gid) = workload_gid {
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(|_| Error::Configuration)?;
        // SAFETY: a valid pathname and unchanged uid; callers explicitly select
        // the workload-only IPC group. Failure never opens a public endpoint.
        if unsafe { libc::chown(name.as_ptr(), u32::MAX, gid) } != 0 {
            return Err(Error::Storage);
        }
    }
    fs::set_permissions(p, fs::Permissions::from_mode(if workload_gid.is_some() { 0o660 } else { 0o600 }))
        .map_err(|_| Error::Storage)?;
    Ok(listener)
}
fn process(
    stream: &UnixStream,
    admin: bool,
    c: &Configuration,
    key: [u8; 32],
    request_id: &str,
) -> Result<Value, Error> {
    let operator = Operator::from_peer(
        stream,
        if admin {
            &c.admin_uids
        } else {
            &c.workload_uids
        },
        &c.admin_tenants,
        if admin { &c.trust_uids } else { &[] },
    )?;
    stream
        .set_read_timeout(Some(Duration::from_secs(c.io_timeout_seconds)))
        .map_err(|_| Error::Storage)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(c.io_timeout_seconds)))
        .map_err(|_| Error::Storage)?;
    let mut input = Vec::new();
    stream
        .take(98_305)
        .read_to_end(&mut input)
        .map_err(|_| Error::Encoding)?;
    if input.len() > 98_304 {
        return Err(Error::Limit);
    }
    let split = input
        .iter()
        .position(|b| *b == b'\n')
        .ok_or(Error::Header)?;
    let header = std::str::from_utf8(&input[..split]).map_err(|_| Error::Header)?;
    let request = veraxiv_crypto::parse(&input[split + 1..]).map_err(|_| Error::Json)?;
    let operation = request["operation"].as_str().ok_or(Error::Claims)?;
    let role_operation=matches!(operation,"grant-role"|"revoke-role");
    let invitation_operation=matches!(operation,"create-membership-invitation"|"accept-membership-invitation"|"revoke-membership-invitation");
    let ownership_operation=matches!(operation,"propose-console-ownership"|"accept-console-ownership");
    let configuration_operation=operation=="configure-runtime";
    let channel_reviewer_operation=operation=="change-channel-reviewer";
    let worker_configuration_operation=matches!(operation,"read-runtime-configuration"|"acknowledge-runtime-configuration"|"record-runtime-health");
    let fleet_installation_operation=operation=="record-policy-installation";
    let fleet_context_operation=operation=="fleet-policy-context";
    if role_operation||configuration_operation||channel_reviewer_operation||invitation_operation||ownership_operation {
        let fields=request.as_object().ok_or(Error::Claims)?;
        if fields.len()!=3 || request["schema_version"]!="1.0" || !fields.contains_key("body")
            || admin || !header.starts_with("Human-Admin: ") { return Err(Error::Forbidden); }
    } else if operation=="bootstrap-console-root" {
        if !admin||!header.starts_with("Human-Admin: ")||request.as_object().is_none_or(|fields|fields.len()!=3)||request["schema_version"]!="1.0"{return Err(Error::Forbidden);}
        let raw=veraxiv_crypto::canonicalize_value(&request["body"]).map_err(|_|Error::Json)?;
        veraxiv_crypto::console_root_witness::parse_request(&raw).map_err(|_|Error::Claims)?;
    } else if operation=="bootstrap-organization" {
        if !admin||header!="Admin"||request.as_object().is_none_or(|fields|fields.len()!=3)||request["schema_version"]!="1.0"{return Err(Error::Forbidden);}
        veraxiv_crypto::organization_lifecycle::bootstrap_request(&request["body"]).map_err(|_|Error::Claims)?;
    } else if operation=="retire-organization" {
        if (admin&&header!="Admin")||(!admin&&!header.starts_with("Human-Admin: "))||request.as_object().is_none_or(|fields|fields.len()!=3)||request["schema_version"]!="1.0"{return Err(Error::Forbidden);}
        veraxiv_crypto::organization_lifecycle::request(&request["body"]).map_err(|_|Error::Claims)?;
    } else if worker_configuration_operation||fleet_installation_operation||fleet_context_operation {
        let fields=request.as_object().ok_or(Error::Claims)?;
        if admin||fields.len()!=3||request["schema_version"]!="1.0"||!request["body"].is_object(){return Err(Error::Forbidden);}
        if fleet_context_operation&&request["body"].as_object().is_none_or(|fields|!fields.is_empty()){return Err(Error::Claims);}
    } else {
        veraxiv_contracts::validate("identity-service-request", &request).map_err(|_| Error::Claims)?;
    }
    if admin&&operation=="bootstrap-console-root" {
        let operator=Operator::from_peer(stream,&c.admin_uids,&c.admin_tenants,&[])?;
        let human=c.human_admin.as_ref().ok_or(Error::Forbidden)?;
        // Root provisioning requires explicit admission to both private peer sets.
        Operator::from_peer(stream,&human.allowed_uids,&c.admin_tenants,&[])?;
        let token=bearer_assertion(&[header.strip_prefix("Human-Admin: ").ok_or(Error::Header)?])?;
        let body=&request["body"];let t=body["tenant_id"].as_str().ok_or(Error::Claims)?;
        let config=c.console_roots.iter().find(|item|item.tenant_id==t).ok_or(Error::Forbidden)?;
        let trust=private_file(&human.jwks_path,65_536)?;
        let proof=human.verify_console_root(token,body,&trust,veraxiv_identity::store::trusted_now()?)?;
        let root=private_file(&config.trust_path,262_144)?;
        let (keys,p256)=veraxiv_crypto::console_root_authority::bootstrap_trust(&root,t).map_err(|_|Error::Trust)?;
        let root_key=keys.iter().find(|key|key.issuer==config.issuer&&key.key_id==config.key_id).ok_or(Error::Trust)?.clone();
        let signer=console_root_signer(config,root_key,p256)?;
        let mut store=IdentityStore::connect(&c.admin_dsn,key,true)?;
        return store.bootstrap_console_root(&operator,proof,body,&signer,&keys,p256,request_id);
    }
    if !admin && header.starts_with("Human-Admin: ") {
        let human = c.human_admin.as_ref().ok_or(Error::Forbidden)?;
        // Authenticate the actual IPC caller separately from the human JWT.
        Operator::from_peer(stream, &human.allowed_uids, &c.admin_tenants, &[])?;
        let token = bearer_assertion(&[header.strip_prefix("Human-Admin: ").ok_or(Error::Header)?])?;
        let trust = private_file(&human.jwks_path, 65_536)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| Error::Clock)?.as_secs();
        let t = request["body"]["tenant_id"].as_str().ok_or(Error::Claims)?;
        let mut store = IdentityStore::connect(&c.admin_dsn, key, true)?;
        if channel_reviewer_operation {
            let config=c.channel_reviewers.iter().find(|entry|entry.tenant_id==t).ok_or(Error::Forbidden)?;
            let proof=human.verify_approval_channel_binding(token,&request["body"],&trust,now)?;
            let (keys,p256)=veraxiv_crypto::approval_channel_binding_witness::parse_trust(&private_file(&config.trust_path,262_144)?,t).map_err(|_|Error::Trust)?;
            let key=keys.iter().find(|key|key.issuer==config.issuer&&key.key_id==config.key_id).ok_or(Error::Trust)?.clone();
            let signer=channel_reviewer_signer(config,key,p256,c.development_local)?;
            let role=c.console_access.iter().find(|entry|entry.tenant_id==t).ok_or(Error::Forbidden)?;
            let (roles,role_p256)=veraxiv_crypto::console_access_witness::parse_trust(&private_file(&role.trust_path,262_144)?,t).map_err(|_|Error::Trust)?;
            return store.change_channel_reviewer(proof,&request["body"],&c.admin_tenants,&signer,&keys,p256,&roles,role_p256);
        }
        if operation=="retire-organization" {
            let config=c.organization_retirement.iter().find(|entry|entry.tenant_id==t).ok_or(Error::Forbidden)?;
            let proof=human.verify_organization_retirement(token,&request["body"],&trust,now)?;
            let operator=if let Some(access)=c.console_access.iter().find(|entry|entry.tenant_id==t){let bytes=private_file(&access.trust_path,262_144)?;let(roles,p256)=veraxiv_crypto::console_access_witness::parse_trust(&bytes,t).map_err(|_|Error::Trust)?;store.human_operator_with_role_history(proof,t,&c.admin_tenants,roles,p256)?}else{store.human_operator(proof,t,&c.admin_tenants)?};
            let bytes=private_file(&config.trust_path,262_144)?;let(keys,p256)=veraxiv_crypto::organization_retirement_witness::parse_trust(&bytes,t).map_err(|_|Error::Trust)?;
            let key=keys.iter().find(|key|key.issuer==config.issuer&&key.key_id==config.key_id).ok_or(Error::Trust)?.clone();
            let signer=retirement_witness_signer(config,key,p256)?;
            return store.retire_organization_human(&operator,&request["body"],&signer,&keys,p256,request_id);
        }
        if ownership_operation {
            let config=c.console_ownership.iter().find(|item|item.tenant_id==t).ok_or(Error::Forbidden)?;
            let proof=human.verify_console_ownership(token,operation,&request["body"],&trust,now)?;
            let bytes=private_file(&config.trust_path,262_144)?;
            let (keys,p256)=veraxiv_crypto::console_ownership_witness::parse_trust(&bytes,t).map_err(|_|Error::Trust)?;
            let trusted=keys.iter().find(|key|key.issuer==config.issuer&&key.key_id==config.key_id).ok_or(Error::Trust)?.clone();
            let signer=console_ownership_signer(config,trusted,p256)?;
            let root_config=c.console_roots.iter().find(|item|item.tenant_id==t).ok_or(Error::Forbidden)?;
            let bytes=private_file(&root_config.trust_path,262_144)?;
            let (roots,root_p256)=veraxiv_crypto::console_root_authority::parse_trust(&bytes,t).map_err(|_|Error::Trust)?;
            return store.change_console_ownership(proof,&request["body"],&c.admin_tenants,&signer,&keys,p256,&roots,root_p256,request_id);
        }
        if invitation_operation {
            let config=c.membership_invitations.iter().find(|item|item.tenant_id==t).ok_or(Error::Forbidden)?;
            let proof=human.verify_membership_invitation(token,operation,&request["body"],&trust,now)?;
            let bytes=private_file(&config.trust_path,262_144)?;
            let (keys,p256)=veraxiv_crypto::membership_invitation_witness::parse_trust(&bytes,t).map_err(|_|Error::Trust)?;
            let trusted=keys.iter().find(|key|key.issuer==config.issuer&&key.key_id==config.key_id).ok_or(Error::Trust)?.clone();
            let signer=membership_witness_signer(config,trusted,p256)?;
            let root_config=c.console_roots.iter().find(|item|item.tenant_id==t).ok_or(Error::Forbidden)?;
            let bytes=private_file(&root_config.trust_path,262_144)?;
            let (roots,root_p256)=veraxiv_crypto::console_root_authority::parse_trust(&bytes,t).map_err(|_|Error::Trust)?;
            return store.change_membership_invitation(proof,&request["body"],&c.admin_tenants,&signer,&keys,p256,&roots,root_p256,request_id);
        }
        if configuration_operation {
            let config=c.runtime_configuration.iter().find(|item|item.tenant_id==t).ok_or(Error::Forbidden)?;
            let catalog=private_file(&config.profile_catalog_path,1_048_576)?;
            let profiles=veraxiv_crypto::runtime_configuration::parse_catalog(&catalog,t).map_err(|_|Error::Configuration)?;
            let profile=profiles.into_iter().find(|profile|request["body"]["profile_id"]==profile.profile_id).ok_or(Error::Forbidden)?;
            let proof=human.verify_runtime_configuration(token,&request["body"],&profile,&trust,now)?;
            let root=private_file(&config.trust_path,262_144)?;
            let (keys,p256)=veraxiv_crypto::runtime_configuration_witness::parse_trust(&root,t).map_err(|_|Error::Trust)?;
            let key=keys.iter().find(|key|key.issuer==config.issuer&&key.key_id==config.key_id).ok_or(Error::Trust)?.clone();
            let signer=runtime_witness_signer(config,key,p256)?;
            let role_history=if let Some(role_config)=c.console_access.iter().find(|item|item.tenant_id==t){
                let raw=private_file(&role_config.trust_path,262_144)?;
                Some(veraxiv_crypto::console_access_witness::parse_trust(&raw,t).map_err(|_|Error::Trust)?)
            }else{None};
            return store.change_runtime_configuration(proof,&request["body"],profile,&c.admin_tenants,&signer,&keys,p256,
                role_history.as_ref().map(|(keys,p256)|(keys.as_slice(),*p256)));
        }
        if role_operation {
            let config=c.console_access.iter().find(|item|item.tenant_id==t).ok_or(Error::Forbidden)?;
            let proof=human.verify_access(token,operation,&request["body"],&trust,now)?;
            let root=private_file(&config.trust_path,262_144)?;
            let (keys,p256)=veraxiv_crypto::console_access_witness::parse_trust(&root,t).map_err(|_| Error::Trust)?;
            let key=keys.iter().find(|key|key.issuer==config.issuer && key.key_id==config.key_id).ok_or(Error::Trust)?.clone();
            let signer=console_role_signer(config,key,p256)?;
            let root_history=if let Some(root_config)=c.console_roots.iter().find(|item|item.tenant_id==t){
                let bytes=private_file(&root_config.trust_path,262_144)?;
                Some(veraxiv_crypto::console_root_authority::parse_trust(&bytes,t).map_err(|_|Error::Trust)?)
            }else{None};
            return store.change_console_access(proof,&request["body"],&c.admin_tenants,&signer,&keys,p256,root_history.as_ref());
        }
        let proof = human.verify(token, operation, &request["body"], &trust, now)?;
        let operator = if let Some(config)=c.console_access.iter().find(|item|item.tenant_id==t) {
            let root=private_file(&config.trust_path,262_144)?;
            let (keys,p256)=veraxiv_crypto::console_access_witness::parse_trust(&root,t).map_err(|_| Error::Trust)?;
            store.human_operator_with_role_history(proof,t,&c.admin_tenants,keys,p256)?
        } else { store.human_operator(proof, t, &c.admin_tenants)? };
        let (result, schema) = match operation {
            "enroll" => (store.enroll(&operator, &request["body"], request_id)?, "identity-enrollment-result"),
            "revoke" => (store.revoke(&operator, &request["body"], request_id)?, "identity-revocation-result"),
            _ => return Err(Error::Forbidden),
        };
        veraxiv_contracts::validate(schema, &result).map_err(|_| Error::Storage)?;
        return Ok(result);
    }
    // Endpoint capability comes from trusted routing before any authentication
    // transaction can consume a token or write identity evidence.
    if (!admin && operation != "identity"&&!worker_configuration_operation&&!fleet_installation_operation&&!fleet_context_operation) || (admin && operation == "identity") {
        return Err(Error::Forbidden);
    }
    let mut store = IdentityStore::connect(
        if admin { &c.admin_dsn } else { &c.runtime_dsn },
        key,
        admin,
    )?;
    if !admin {
        let value = header
            .strip_prefix("Authorization: ")
            .ok_or(Error::Header)?;
        let token = bearer_assertion(&[value])?;
        if operation=="read-runtime-configuration" {
            let context=store.authenticate_runtime_configuration_read(&c.profile_id,token,request_id,c.clock_uncertainty)?;
            let config=c.runtime_configuration.iter().find(|entry|entry.tenant_id==context.tenant_hint()).ok_or(Error::Forbidden)?;
            let catalog=private_file(&config.profile_catalog_path,1_048_576)?;
            let profiles=veraxiv_crypto::runtime_configuration::parse_catalog(&catalog,context.tenant_hint()).map_err(|_|Error::Configuration)?;
            let profile=profiles.iter().find(|entry|Some(entry.profile_id.as_str())==request["body"]["profile_id"].as_str()).ok_or(Error::Forbidden)?;
            let root=private_file(&config.trust_path,262_144)?;
            let(keys,p256)=veraxiv_crypto::runtime_configuration_witness::parse_trust(&root,context.tenant_hint()).map_err(|_|Error::Trust)?;
            return store.read_runtime_configuration(&context,&request["body"],profile,&keys,p256);
        }
        let context = store.authenticate(&c.profile_id, token, request_id, c.clock_uncertainty)?;
        if fleet_context_operation{return store.fleet_policy_context(&context);}
        if fleet_installation_operation {
            let config=c.fleet_installation.iter().find(|entry|entry.tenant_id==context.tenant_hint()&&request["body"]["payload"]["principal_id"]==entry.principal_id&&request["body"]["payload"]["agent_id"]==entry.agent_id&&request["body"]["payload"]["issuer"]==entry.issuer).ok_or(Error::Forbidden)?;
            let bytes=private_file(&config.trust_path,262_144)?;
            let (keys,p256)=veraxiv_crypto::fleet_policy_installation::parse_trust(&bytes,context.tenant_hint()).map_err(|_|Error::Trust)?;
            return store.record_fleet_installation(&context,&request["body"],config,&keys,p256);
        }
        if worker_configuration_operation {
            let config=c.runtime_configuration.iter().find(|entry|entry.tenant_id==context.tenant_hint()).ok_or(Error::Forbidden)?;
            let catalog=private_file(&config.profile_catalog_path,1_048_576)?;
            let profiles=veraxiv_crypto::runtime_configuration::parse_catalog(&catalog,context.tenant_hint()).map_err(|_|Error::Configuration)?;
            let profile=profiles.iter().find(|entry|Some(entry.profile_id.as_str())==request["body"]["profile_id"].as_str()).ok_or(Error::Forbidden)?;
            let root=private_file(&config.trust_path,262_144)?;
            let (keys,p256)=veraxiv_crypto::runtime_configuration_witness::parse_trust(&root,context.tenant_hint()).map_err(|_|Error::Trust)?;
            return store.consume_runtime_configuration(&context,operation,&request["body"],profile,&keys,p256);
        }
        let projection = store.current_projection(&context, &request["body"], request_id)?;
        veraxiv_contracts::validate("identity-projection", &projection)
            .map_err(|_| Error::Storage)?;
        Ok(projection)
    } else {
        if operation == "revoke-assertion" {
            let value = header
                .strip_prefix("Authorization: ")
                .ok_or(Error::Header)?;
            return store.revoke_assertion(
                &operator,
                &c.profile_id,
                bearer_assertion(&[value])?,
                &request["body"],
                request_id,
                c.clock_uncertainty,
            );
        }
        if header != "Admin" {
            return Err(Error::Header);
        }
        let result = match operation {
            "enroll" => store.enroll(&operator, &request["body"], request_id),
            "revoke" => store.revoke(&operator, &request["body"], request_id),
            "retire-organization" => store.retire_organization(&operator,&request["body"],request_id),
            "bootstrap-organization" => store.bootstrap_organization(&operator,&request["body"],request_id),
            "refresh-trust" => {
                let (jwks, fresh_until) = c.workload_trust(veraxiv_identity::store::trusted_now()?)?;
                let expected = request["body"]["expected_revision"]
                    .as_i64()
                    .ok_or(Error::Claims)?;
                store.install_profile(
                    &operator,
                    &c.profile_id,
                    expected,
                    &c.profile,
                    &jwks,
                    fresh_until,
                    request_id,
                )?;
                Ok(json!({"revision":expected+1}))
            }
            _ => Err(Error::Unauthorized),
        }?;
        if operation=="bootstrap-organization"{
            let body=veraxiv_crypto::organization_lifecycle::bootstrap_request(&request["body"]).map_err(|_|Error::Claims)?;
            veraxiv_crypto::organization_lifecycle::bootstrap_result(&result,&body).map_err(|_|Error::Storage)?;
            return Ok(result);
        }
        if operation=="retire-organization"{
            let body=veraxiv_crypto::organization_lifecycle::request(&request["body"]).map_err(|_|Error::Claims)?;
            veraxiv_crypto::organization_lifecycle::result(&result,&body.tenant_id,&body.organization_id).map_err(|_|Error::Storage)?;
            return Ok(result);
        }
        let schema = match operation {
            "enroll" => "identity-enrollment-result",
            "revoke" => "identity-revocation-result",
            "refresh-trust" => "identity-trust-result",
            _ => return Err(Error::Forbidden),
        };
        veraxiv_contracts::validate(schema, &result).map_err(|_| Error::Storage)?;
        Ok(result)
    }
}
fn nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}
fn telemetry(
    c: &Configuration,
    request_id: &str,
    start: u128,
    end: u128,
    result: &Result<Value, Error>,
) {
    let (code, status, tenant) = match result {
        Ok(value) => ("SUCCESS", 1, value.get("tenant_id").and_then(Value::as_str)),
        Err(_) => ("FAIL_CLOSED", 2, None),
    };
    let trace = fresh_id().unwrap_or_default();
    let span = fresh_id().unwrap_or_default();
    let attributes = vec![
        json!({"key":"result","value":{"stringValue":code}}),
        json!({"key":"request_id","value":{"stringValue":request_id}}),
    ];
    // Keep the failure class low-cardinality and sanitized. This lets an
    // operator distinguish transient storage failure from rejected identity
    // without recording a token, claim, SQL detail, or request body.
    let error_class = result.as_ref().err().map(|error| format!("{error:?}"));
    let record = json!({"resourceSpans":[{"scopeSpans":[{"scope":{"name":"veraxiv.identity"},"spans":[{"traceId":trace,"spanId":span.get(..16).unwrap_or(""),"name":"identity.resolve","startTimeUnixNano":start.to_string(),"endTimeUnixNano":end.to_string(),"attributes":attributes,"status":{"code":status}}]}]}],"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"name":"identity.requests","sum":{"aggregationTemporality":1,"isMonotonic":true,"dataPoints":[{"asInt":"1","attributes":[{"key":"result","value":{"stringValue":code}}],"startTimeUnixNano":start.to_string(),"timeUnixNano":end.to_string()}]}}]}]}],"log":{"event":"identity.resolve","request_id":request_id,"tenant_id":tenant,"result":code,"trace_id":trace,"error_class":error_class}});
    // Optional bounded local exporter. Never print input, SQL errors or tokens;
    // exporter loss has no effect on the already determined identity result.
    if let Ok(mut file) = veraxiv_crypto::telemetry::private_append_sink(std::path::Path::new(&c.telemetry_path))
        && let Ok(mut encoded) = serde_json::to_vec(&record)
        && encoded.len() <= 16_384
    {
        encoded.push(b'\n');
        // Serialize before append: independently running verifiers must
        // not interleave the JSON serializer's individual field writes.
        let _ = file.write_all(&encoded);
    }
}
fn run() -> Result<(), Error> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 2 {
        return Err(Error::Configuration);
    }
    let raw = private_file(&args[1], 65_536)?;
    let parsed = veraxiv_crypto::parse(&raw).map_err(|_| Error::Configuration)?;
    let c: Configuration = serde_json::from_value(parsed).map_err(|_| Error::Configuration)?;
    c.validate(veraxiv_identity::store::trusted_now()?)?;
    let key: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&c.replay_key)
        .map_err(|_| Error::Configuration)?
        .try_into()
        .map_err(|_| Error::Configuration)?;
    c.workload_trust(veraxiv_identity::store::trusted_now()?)?;
    veraxiv_crypto::telemetry::private_append_sink(std::path::Path::new(&c.telemetry_path))
        .map_err(|_| Error::Configuration)?;
    // Verify both scoped roles before binding, never silently fall back to the
    // migrator or an in-memory authority when configured storage is unavailable.
    IdentityStore::connect(&c.runtime_dsn, key, false)?;
    IdentityStore::connect(&c.admin_dsn, key, true)?;
    let workload = listener(&c.workload_socket, c.workload_socket_gid)?;
    let admin = listener(&c.admin_socket, None)?;
    let c = Arc::new(c);
    let count = Arc::new(AtomicUsize::new(0));
    let log_lock = Arc::new(Mutex::new(()));
    for (listener, is_admin) in [(workload, false), (admin, true)] {
        let c = Arc::clone(&c);
        let count = Arc::clone(&count);
        let log_lock = Arc::clone(&log_lock);
        std::thread::spawn(move || {
            for connection in listener.incoming() {
                let Ok(mut stream) = connection else {
                    continue;
                };
                if count.fetch_add(1, Ordering::SeqCst) >= c.maximum_connections {
                    count.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                let c = Arc::clone(&c);
                let count = Arc::clone(&count);
                let log_lock = Arc::clone(&log_lock);
                std::thread::spawn(move || {
                    let start = nanos();
                    let id = fresh_id().unwrap_or_else(|_| "unavailable".into());
                    let result = process(&stream, is_admin, &c, key, &id);
                    let response = match &result {
                        Ok(value) => json!({"status":200,"data":value}),
                        Err(error) => {
                            let status = match error {
                                Error::Storage => 503,
                                Error::NotFound => 404,
                                Error::Conflict => 409,
                                Error::Forbidden => 403,
                                _ => 401,
                            };
                            json!({"status":status,"error":{"code":"IDENTITY_UNVERIFIED","message":"Identity request rejected","request_id":id,"retryable":status==503}})
                        }
                    };
                    if let Ok(_guard) = log_lock.lock() {
                        telemetry(&c, &id, start, nanos(), &result);
                    }
                    let _ = writeln!(stream, "{response}");
                    count.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
    }
    loop {
        std::thread::park();
    }
}
fn main() {
    if let Err(error) = run() {
        eprintln!("identity startup: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn channel_reviewer_fixture()->(SnapshotFixture,ConsoleRoleWitnessEntry,veraxiv_crypto::TrustedKey){
        let fixture=SnapshotFixture::new();let path=fixture.directory.join("reviewers.seed");
        let mut file=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();file.write_all(&[104;32]).unwrap();
        let key=veraxiv_crypto::TrustedKey{tenant_id:"tenant-a".into(),issuer:"identity-a".into(),kind:veraxiv_crypto::approval_channel_binding_witness::KIND.into(),key_id:"reviewers-a".into(),algorithm:veraxiv_crypto::Algorithm::Ed25519,
            public_key:ed25519_dalek::SigningKey::from_bytes(&[104;32]).verifying_key().as_bytes().to_vec(),not_before:chrono::Utc::now()-chrono::Duration::days(1),not_after:chrono::Utc::now()+chrono::Duration::days(1),retired_at:None,invalid_from:None,entire_history_invalid:false};
        let config=ConsoleRoleWitnessEntry{tenant_id:"tenant-a".into(),issuer:"identity-a".into(),key_id:"reviewers-a".into(),trust_path:fixture.directory.join("reviewers.roots").to_str().unwrap().into(),secret_path:path.to_str().unwrap().into(),managed_signer_profile_path:None};
        (fixture,config,key)
    }
    #[test]
    fn channel_reviewer_custody_local_private_seed_matches_distinct_root(){let(_fixture,config,key)=channel_reviewer_fixture();let signer=channel_reviewer_signer(&config,key.clone(),false,true).unwrap();assert_eq!(signer.trusted_key().kind,veraxiv_crypto::approval_channel_binding_witness::KIND);assert_eq!(signer.trusted_key().public_key,key.public_key);}
    #[test]
    fn channel_reviewer_custody_nonlocal_seed_and_mixed_backend_refuse(){let(_fixture,mut config,key)=channel_reviewer_fixture();assert!(channel_reviewer_signer(&config,key.clone(),false,false).is_err());config.managed_signer_profile_path=Some("/run/private/managed.json".into());assert!(channel_reviewer_signer(&config,key,false,true).is_err());}
    #[test]
    fn channel_reviewer_custody_wrong_purpose_scope_and_seed_refuse(){let(_fixture,config,key)=channel_reviewer_fixture();for mode in 0..4{let mut changed=key.clone();match mode{0=>changed.kind=veraxiv_crypto::console_access_witness::KIND.into(),1=>changed.tenant_id="tenant-b".into(),2=>changed.issuer="other".into(),_=>changed.key_id="other".into()};assert!(channel_reviewer_signer(&config,changed,false,true).is_err());}fs::write(&config.secret_path,[105;32]).unwrap();assert!(channel_reviewer_signer(&config,key,false,true).is_err());}
    #[test]
    fn channel_reviewer_custody_missing_unsafe_and_symlink_seed_refuse(){let(fixture,mut config,key)=channel_reviewer_fixture();fs::set_permissions(&config.secret_path,fs::Permissions::from_mode(0o644)).unwrap();assert!(channel_reviewer_signer(&config,key.clone(),false,true).is_err());fs::set_permissions(&config.secret_path,fs::Permissions::from_mode(0o600)).unwrap();let link=fixture.directory.join("linked.seed");std::os::unix::fs::symlink(&config.secret_path,&link).unwrap();config.secret_path=link.to_str().unwrap().into();assert!(channel_reviewer_signer(&config,key.clone(),false,true).is_err());config.secret_path=fixture.directory.join("absent.seed").to_str().unwrap().into();assert!(channel_reviewer_signer(&config,key,false,true).is_err());}
    #[test]
    fn channel_reviewer_configuration_refuses_implicit_authority_and_duplicate_tenants(){
        let(_fixture,entry,_)=channel_reviewer_fixture();let mut config=configuration();config.channel_reviewers.push(entry);assert!(config.validate(100).is_err());
        config.development_local=true;
        config.human_admin=Some(veraxiv_identity::human_admin::Configuration{
            profile:serde_json::from_value(serde_json::to_value(&config.profile).unwrap()).unwrap(),required_acr:"mfa".into(),required_amr:"otp".into(),maximum_step_up_age_seconds:120,jwks_path:"/private/human.trust".into(),allowed_uids:vec![1001]});
        assert!(config.validate(100).is_err());
        config.console_access.push(ConsoleRoleWitnessEntry{tenant_id:"tenant-a".into(),issuer:"identity-a".into(),key_id:"roles-a".into(),trust_path:"/private/role.roots".into(),secret_path:"/private/role.seed".into(),managed_signer_profile_path:None});
        assert!(config.validate(100).is_ok());
        let entry:ConsoleRoleWitnessEntry=serde_json::from_value(serde_json::to_value(&config.channel_reviewers[0]).unwrap()).unwrap();config.channel_reviewers.push(entry);assert!(config.validate(100).is_err());
        config.channel_reviewers.pop();config.channel_reviewers[0].tenant_id="tenant-b".into();assert!(config.validate(100).is_err());
    }
    fn runtime_custody_fixture()->(SnapshotFixture,RuntimeWitnessEntry,veraxiv_crypto::TrustedKey) {
        let fixture=SnapshotFixture::new();let path=fixture.directory.join("runtime.seed");
        let mut file=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();file.write_all(&[93;32]).unwrap();
        let key=veraxiv_crypto::TrustedKey{tenant_id:"tenant-a".into(),issuer:"identity-a".into(),kind:veraxiv_crypto::runtime_configuration_witness::KIND.into(),key_id:"runtime-a".into(),algorithm:veraxiv_crypto::Algorithm::Ed25519,
            public_key:ed25519_dalek::SigningKey::from_bytes(&[93;32]).verifying_key().as_bytes().to_vec(),not_before:chrono::Utc::now()-chrono::Duration::days(1),not_after:chrono::Utc::now()+chrono::Duration::days(1),retired_at:None,invalid_from:None,entire_history_invalid:false};
        let config=RuntimeWitnessEntry{tenant_id:"tenant-a".into(),issuer:"identity-a".into(),key_id:"runtime-a".into(),profile_catalog_path:fixture.directory.join("profiles.json").to_str().unwrap().into(),trust_path:fixture.directory.join("roots.json").to_str().unwrap().into(),secret_path:path.to_str().unwrap().into(),managed_signer_profile_path:None};
        (fixture,config,key)
    }
    #[test]
    fn runtime_custody_existing_private_seed_selects_matching_root(){let(_fixture,config,key)=runtime_custody_fixture();assert!(config.custody_valid_for(false));let signer=runtime_witness_signer(&config,key.clone(),false).unwrap();assert_eq!(signer.trusted_key().public_key,key.public_key);}
    #[test]
    fn runtime_custody_hosted_and_mixed_local_selection_refuse(){let(_fixture,mut config,_)=runtime_custody_fixture();assert!(!config.custody_valid_for(true));config.managed_signer_profile_path=Some("/run/private/managed.json".into());assert!(!config.custody_valid_for(false));}
    #[test]
    fn runtime_custody_wrong_private_seed_refuses_without_fallback(){let(_fixture,config,key)=runtime_custody_fixture();fs::write(&config.secret_path,[94u8;32]).unwrap();assert!(runtime_witness_signer(&config,key,false).is_err());}
    #[test]
    fn runtime_custody_public_and_linked_secret_files_refuse(){let(fixture,config,key)=runtime_custody_fixture();fs::set_permissions(&config.secret_path,fs::Permissions::from_mode(0o644)).unwrap();assert!(runtime_witness_signer(&config,key.clone(),false).is_err());fs::set_permissions(&config.secret_path,fs::Permissions::from_mode(0o600)).unwrap();fs::hard_link(&config.secret_path,fixture.directory.join("linked.seed")).unwrap();assert!(runtime_witness_signer(&config,key,false).is_err());}
    #[test]
    fn runtime_custody_foreign_scope_and_unknown_config_fields_refuse(){let(_fixture,config,mut key)=runtime_custody_fixture();key.tenant_id="tenant-b".into();assert!(runtime_witness_signer(&config,key,false).is_err());let mut value=serde_json::to_value(config).unwrap();value["permissions"]=json!(["ALLOW"]);assert!(serde_json::from_value::<RuntimeWitnessEntry>(value).is_err());}
    fn console_custody_fixture()->(SnapshotFixture,ConsoleRoleWitnessEntry,veraxiv_crypto::TrustedKey){
        let(fixture,config,mut key)=runtime_custody_fixture();key.kind=veraxiv_crypto::console_access_witness::KIND.into();
        (fixture,ConsoleRoleWitnessEntry{tenant_id:config.tenant_id,trust_path:config.trust_path,issuer:config.issuer,key_id:config.key_id,secret_path:config.secret_path,managed_signer_profile_path:None},key)
    }
    #[test]
    fn console_custody_local_private_seed_preserves_exact_root(){let(_fixture,config,key)=console_custody_fixture();assert!(config.custody_valid_for(false));let signer=console_role_signer(&config,key.clone(),false).unwrap();assert_eq!(signer.trusted_key().public_key,key.public_key);}
    #[test]
    fn console_custody_hosted_local_and_ambiguous_selection_refuse(){let(_fixture,mut config,_)=console_custody_fixture();assert!(!config.custody_valid_for(true));config.managed_signer_profile_path=Some("/run/private/roles.json".into());assert!(!config.custody_valid_for(false));}
    #[test]
    fn console_custody_wrong_seed_and_shared_file_refuse(){let(_fixture,config,key)=console_custody_fixture();fs::write(&config.secret_path,[97u8;32]).unwrap();assert!(console_role_signer(&config,key.clone(),false).is_err());fs::write(&config.secret_path,[93u8;32]).unwrap();fs::set_permissions(&config.secret_path,fs::Permissions::from_mode(0o644)).unwrap();assert!(console_role_signer(&config,key,false).is_err());}
    #[test]
    fn console_custody_foreign_purpose_and_key_id_refuse(){for mode in 0..2{let(_fixture,config,mut key)=console_custody_fixture();if mode==0{key.kind=veraxiv_crypto::runtime_configuration_witness::KIND.into();}else{key.key_id="foreign-key".into();}assert!(console_role_signer(&config,key,false).is_err());}}
    #[test]
    fn console_custody_unknown_fields_and_non_p256_managed_selection_refuse(){let(_fixture,mut config,key)=console_custody_fixture();let mut value=serde_json::to_value(&config).unwrap();value["role"]=json!("identity_admin");assert!(serde_json::from_value::<ConsoleRoleWitnessEntry>(value).is_err());config.secret_path.clear();config.managed_signer_profile_path=Some("/run/private/roles.json".into());assert!(console_role_signer(&config,key,false).is_err());}
    fn root_custody_fixture()->(SnapshotFixture,ConsoleRootWitnessEntry,veraxiv_crypto::TrustedKey){
        let(fixture,config,mut key)=runtime_custody_fixture();key.kind=veraxiv_crypto::console_root_witness::KIND.into();
        (fixture,ConsoleRootWitnessEntry{tenant_id:config.tenant_id,trust_path:config.trust_path,issuer:config.issuer,key_id:config.key_id,secret_path:config.secret_path,managed_signer_profile_path:None},key)
    }
    #[test]
    fn root_custody_local_private_seed_preserves_exact_root(){let(_fixture,config,key)=root_custody_fixture();assert!(config.custody_valid_for(false));let signer=console_root_signer(&config,key.clone(),false).unwrap();assert_eq!(signer.trusted_key().public_key,key.public_key);}
    #[test]
    fn root_custody_hosted_local_and_ambiguous_selection_refuse(){let(_fixture,mut config,_)=root_custody_fixture();assert!(!config.custody_valid_for(true));config.managed_signer_profile_path=Some("/run/private/roles.json".into());assert!(!config.custody_valid_for(false));}
    #[test]
    fn root_custody_wrong_seed_and_shared_file_refuse(){let(_fixture,config,key)=root_custody_fixture();fs::write(&config.secret_path,[97u8;32]).unwrap();assert!(console_root_signer(&config,key.clone(),false).is_err());fs::write(&config.secret_path,[93u8;32]).unwrap();fs::set_permissions(&config.secret_path,fs::Permissions::from_mode(0o644)).unwrap();assert!(console_root_signer(&config,key,false).is_err());}
    #[test]
    fn root_custody_foreign_purpose_and_key_id_refuse(){for mode in 0..2{let(_fixture,config,mut key)=root_custody_fixture();if mode==0{key.kind=veraxiv_crypto::runtime_configuration_witness::KIND.into();}else{key.key_id="foreign-key".into();}assert!(console_root_signer(&config,key,false).is_err());}}
    #[test]
    fn root_custody_unknown_fields_and_non_p256_managed_selection_refuse(){let(_fixture,mut config,key)=root_custody_fixture();let mut value=serde_json::to_value(&config).unwrap();value["role"]=json!("identity_admin");assert!(serde_json::from_value::<ConsoleRootWitnessEntry>(value).is_err());config.secret_path.clear();config.managed_signer_profile_path=Some("/run/private/roles.json".into());assert!(console_root_signer(&config,key,false).is_err());}
    fn ownership_custody_fixture()->(SnapshotFixture,ConsoleOwnershipWitnessEntry,veraxiv_crypto::TrustedKey){
        let(fixture,config,mut key)=runtime_custody_fixture();key.kind=veraxiv_crypto::console_ownership_witness::KIND.into();
        (fixture,ConsoleOwnershipWitnessEntry{tenant_id:config.tenant_id,trust_path:config.trust_path,issuer:config.issuer,key_id:config.key_id,secret_path:config.secret_path,managed_signer_profile_path:None},key)
    }
    #[test]
    fn ownership_custody_local_private_seed_preserves_exact_root(){let(_fixture,config,key)=ownership_custody_fixture();assert!(config.custody_valid_for(false));let signer=console_ownership_signer(&config,key.clone(),false).unwrap();assert_eq!(signer.trusted_key().public_key,key.public_key);}
    #[test]
    fn ownership_custody_hosted_local_and_ambiguous_selection_refuse(){let(_fixture,mut config,_)=ownership_custody_fixture();assert!(!config.custody_valid_for(true));config.managed_signer_profile_path=Some("/run/private/roles.json".into());assert!(!config.custody_valid_for(false));}
    #[test]
    fn ownership_custody_wrong_seed_and_shared_file_refuse(){let(_fixture,config,key)=ownership_custody_fixture();fs::write(&config.secret_path,[97u8;32]).unwrap();assert!(console_ownership_signer(&config,key.clone(),false).is_err());fs::write(&config.secret_path,[93u8;32]).unwrap();fs::set_permissions(&config.secret_path,fs::Permissions::from_mode(0o644)).unwrap();assert!(console_ownership_signer(&config,key,false).is_err());}
    #[test]
    fn ownership_custody_foreign_purpose_and_key_id_refuse(){for mode in 0..2{let(_fixture,config,mut key)=ownership_custody_fixture();if mode==0{key.kind=veraxiv_crypto::runtime_configuration_witness::KIND.into();}else{key.key_id="foreign-key".into();}assert!(console_ownership_signer(&config,key,false).is_err());}}
    #[test]
    fn ownership_custody_unknown_fields_and_non_p256_managed_selection_refuse(){let(_fixture,mut config,key)=ownership_custody_fixture();let mut value=serde_json::to_value(&config).unwrap();value["role"]=json!("identity_admin");assert!(serde_json::from_value::<ConsoleOwnershipWitnessEntry>(value).is_err());config.secret_path.clear();config.managed_signer_profile_path=Some("/run/private/roles.json".into());assert!(console_ownership_signer(&config,key,false).is_err());}
    fn membership_custody_fixture()->(SnapshotFixture,MembershipWitnessEntry,veraxiv_crypto::TrustedKey){
        let(fixture,config,mut key)=runtime_custody_fixture();key.kind=veraxiv_crypto::membership_invitation_witness::KIND.into();
        (fixture,MembershipWitnessEntry{tenant_id:config.tenant_id,trust_path:config.trust_path,issuer:config.issuer,key_id:config.key_id,secret_path:config.secret_path,managed_signer_profile_path:None},key)
    }
    #[test]
    fn membership_custody_local_private_seed_preserves_exact_root(){let(_fixture,config,key)=membership_custody_fixture();assert!(config.custody_valid_for(false));let signer=membership_witness_signer(&config,key.clone(),false).unwrap();assert_eq!(signer.trusted_key().public_key,key.public_key);}
    #[test]
    fn membership_custody_hosted_local_and_ambiguous_selection_refuse(){let(_fixture,mut config,_)=membership_custody_fixture();assert!(!config.custody_valid_for(true));config.managed_signer_profile_path=Some("/run/private/roles.json".into());assert!(!config.custody_valid_for(false));}
    #[test]
    fn membership_custody_wrong_seed_and_shared_file_refuse(){let(_fixture,config,key)=membership_custody_fixture();fs::write(&config.secret_path,[97u8;32]).unwrap();assert!(membership_witness_signer(&config,key.clone(),false).is_err());fs::write(&config.secret_path,[93u8;32]).unwrap();fs::set_permissions(&config.secret_path,fs::Permissions::from_mode(0o644)).unwrap();assert!(membership_witness_signer(&config,key,false).is_err());}
    #[test]
    fn membership_custody_foreign_purpose_and_key_id_refuse(){for mode in 0..2{let(_fixture,config,mut key)=membership_custody_fixture();if mode==0{key.kind=veraxiv_crypto::runtime_configuration_witness::KIND.into();}else{key.key_id="foreign-key".into();}assert!(membership_witness_signer(&config,key,false).is_err());}}
    #[test]
    fn membership_custody_unknown_fields_and_non_p256_managed_selection_refuse(){let(_fixture,mut config,key)=membership_custody_fixture();let mut value=serde_json::to_value(&config).unwrap();value["role"]=json!("identity_admin");assert!(serde_json::from_value::<MembershipWitnessEntry>(value).is_err());config.secret_path.clear();config.managed_signer_profile_path=Some("/run/private/roles.json".into());assert!(membership_witness_signer(&config,key,false).is_err());}
    fn retirement_custody_fixture()->(SnapshotFixture,RetirementWitnessEntry,veraxiv_crypto::TrustedKey){
        let(fixture,config,mut key)=runtime_custody_fixture();key.kind=veraxiv_crypto::organization_retirement_witness::KIND.into();
        (fixture,RetirementWitnessEntry{tenant_id:config.tenant_id,trust_path:config.trust_path,issuer:config.issuer,key_id:config.key_id,secret_path:config.secret_path,managed_signer_profile_path:None},key)
    }
    #[test]
    fn retirement_custody_local_private_seed_preserves_exact_root(){let(_fixture,config,key)=retirement_custody_fixture();assert!(config.custody_valid_for(false));let signer=retirement_witness_signer(&config,key.clone(),false).unwrap();assert_eq!(signer.trusted_key().public_key,key.public_key);}
    #[test]
    fn retirement_custody_hosted_local_and_ambiguous_selection_refuse(){let(_fixture,mut config,_)=retirement_custody_fixture();assert!(!config.custody_valid_for(true));config.managed_signer_profile_path=Some("/run/private/roles.json".into());assert!(!config.custody_valid_for(false));}
    #[test]
    fn retirement_custody_wrong_seed_and_shared_file_refuse(){let(_fixture,config,key)=retirement_custody_fixture();fs::write(&config.secret_path,[97u8;32]).unwrap();assert!(retirement_witness_signer(&config,key.clone(),false).is_err());fs::write(&config.secret_path,[93u8;32]).unwrap();fs::set_permissions(&config.secret_path,fs::Permissions::from_mode(0o644)).unwrap();assert!(retirement_witness_signer(&config,key,false).is_err());}
    #[test]
    fn retirement_custody_foreign_purpose_and_key_id_refuse(){for mode in 0..2{let(_fixture,config,mut key)=retirement_custody_fixture();if mode==0{key.kind=veraxiv_crypto::runtime_configuration_witness::KIND.into();}else{key.key_id="foreign-key".into();}assert!(retirement_witness_signer(&config,key,false).is_err());}}
    #[test]
    fn retirement_custody_unknown_fields_and_non_p256_managed_selection_refuse(){let(_fixture,mut config,key)=retirement_custody_fixture();let mut value=serde_json::to_value(&config).unwrap();value["role"]=json!("identity_admin");assert!(serde_json::from_value::<RetirementWitnessEntry>(value).is_err());config.secret_path.clear();config.managed_signer_profile_path=Some("/run/private/roles.json".into());assert!(retirement_witness_signer(&config,key,false).is_err());}
    struct SnapshotFixture { directory: std::path::PathBuf, config: Configuration }
    impl Drop for SnapshotFixture {
        fn drop(&mut self) { let _ = fs::remove_dir_all(&self.directory); }
    }
    impl SnapshotFixture {
        fn new() -> Self {
            let directory = std::env::temp_dir().join(format!("veraxiv-trust-{}", fresh_id().unwrap()));
            fs::create_dir(&directory).unwrap();
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
            let mut config = configuration();
            config.workload_trust_snapshot = Some(WorkloadTrustSource {
                path: directory.join("trust.json").to_str().unwrap().into(), maximum_age_seconds: 100,
            });
            Self {directory,config}
        }
        fn value(&self) -> Value {
            // Public-key parsing fixture only; no signature/admission claim.
            let modulus = URL_SAFE_NO_PAD.encode([0xabu8; 256]);
            json!({"profile_id":"local","issuer":"https://issuer.invalid","fetched_at":90,
                "fresh_until":190,"jwks":{"keys":[{"kty":"RSA","alg":"RS256","use":"sig",
                    "kid":"key-1","n":modulus,"e":"AQAB"}]}})
        }
        fn write(&self, raw: &[u8]) {
            let path = &self.config.workload_trust_snapshot.as_ref().unwrap().path;
            let mut file = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path).unwrap();
            file.write_all(raw).unwrap();
        }
    }

    #[test]
    fn snapshot_reads_atomic_key_and_deadline_replacement() {
        let fixture = SnapshotFixture::new();
        fixture.write(&serde_json::to_vec(&fixture.value()).unwrap());
        let (old, deadline) = fixture.config.workload_trust(100).unwrap();
        assert_eq!(deadline,190);
        let mut changed=fixture.value();changed["fetched_at"]=json!(100);changed["fresh_until"]=json!(200);
        changed["jwks"]["keys"][0]["kid"]=json!("key-2");
        let staged=fixture.directory.join("staged.json");
        let mut file=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&staged).unwrap();
        file.write_all(&serde_json::to_vec(&changed).unwrap()).unwrap();file.sync_all().unwrap();drop(file);
        fs::rename(staged,&fixture.config.workload_trust_snapshot.as_ref().unwrap().path).unwrap();
        let (new,deadline)=fixture.config.workload_trust(100).unwrap();assert_eq!(deadline,200);assert_ne!(old,new);
    }
    #[test]
    fn snapshot_rejects_wrong_profile_issuer_and_freshness() {
        let fixture=SnapshotFixture::new();
        for (field,value) in [("profile_id",json!("other")),("issuer",json!("https://other.invalid")),
            ("fetched_at",json!(101)),("fresh_until",json!(100)),("fresh_until",json!(191))] {
            let mut input=fixture.value();input[field]=value;fixture.write(&serde_json::to_vec(&input).unwrap());
            assert!(fixture.config.workload_trust(100).is_err(),"{field}");
        }
    }
    #[test]
    fn snapshot_rejects_duplicate_unknown_fields_and_private_keys() {
        let fixture=SnapshotFixture::new();
        let original=serde_json::to_string(&fixture.value()).unwrap();
        fixture.write(original.replacen('{',"{\"profile_id\":\"local\",",1).as_bytes());
        assert!(fixture.config.workload_trust(100).is_err());
        for private in [false,true] {let mut input=fixture.value();if private {input["jwks"]["keys"][0]["d"]=json!("secret");}else{input["extra"]=json!(true);}
            fixture.write(&serde_json::to_vec(&input).unwrap());assert!(fixture.config.workload_trust(100).is_err());}
    }
    #[test]
    fn snapshot_rejects_shared_permissions_symlink_and_hardlink() {
        let fixture=SnapshotFixture::new();fixture.write(&serde_json::to_vec(&fixture.value()).unwrap());
        let path=&fixture.config.workload_trust_snapshot.as_ref().unwrap().path;
        fs::set_permissions(path,fs::Permissions::from_mode(0o640)).unwrap();assert!(fixture.config.workload_trust(100).is_err());
        fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();
        let second=fixture.directory.join("second.json");fs::hard_link(path,&second).unwrap();assert!(fixture.config.workload_trust(100).is_err());
        fs::remove_file(path).unwrap();std::os::unix::fs::symlink(second,path).unwrap();assert!(fixture.config.workload_trust(100).is_err());
    }
    #[test]
    fn snapshot_missing_or_invalid_source_never_uses_legacy_keys() {
        let mut fixture=SnapshotFixture::new();fixture.config.fresh_until=190;
        let legacy=fixture.directory.join("legacy.json");
        let mut file=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&legacy).unwrap();
        file.write_all(&serde_json::to_vec(&fixture.value()["jwks"]).unwrap()).unwrap();drop(file);
        fixture.config.jwks_path=legacy.to_str().unwrap().into();
        assert!(fixture.config.workload_trust(100).is_err());fixture.write(b"{}");assert!(fixture.config.workload_trust(100).is_err());
        fixture.config.workload_trust_snapshot=None;assert!(fixture.config.workload_trust(100).is_ok());
    }

    fn configuration() -> Configuration {
        serde_json::from_value(json!({
            "workload_socket":"/private/workload.sock", "admin_socket":"/private/admin.sock",
            "runtime_dsn":"", "admin_dsn":"", "profile_id":"local",
            "profile":{"issuer":"https://issuer.invalid", "audience":"workload",
                "authorized_party":"client", "token_type":"JWT", "run_claim":"run",
                "maximum_lifetime":60, "future_skew":2, "clock_tolerance":1},
            "jwks_path":"", "fresh_until":200, "replay_key":"",
            "workload_uids":[1001], "admin_uids":[1002], "trust_uids":[1002], "admin_tenants":["tenant-a"],
            "development_local":false, "clock_uncertainty":0,
            "io_timeout_seconds":5, "maximum_connections":128, "telemetry_path":""
        }))
        .unwrap()
    }

    #[test]
    fn trust_authority_is_explicit_and_scoped_to_admin_peers() {
        let mut c = configuration();
        c.trust_uids.clear();
        assert!(c.validate(100).is_ok()); // tenant-only administration is valid
        c.trust_uids = vec![1001];
        assert!(c.validate(100).is_err());
        c.trust_uids = vec![1002];
        assert!(c.validate(100).is_ok());
        let mut encoded = serde_json::to_value(configuration()).unwrap();
        // Missing explicit allowlist has no backward-compatible allow-all default.
        encoded.as_object_mut().unwrap().remove("trust_uids");
        assert!(serde_json::from_value::<Configuration>(encoded).is_err());
    }

    #[test]
    fn startup_rejects_invalid_issuer_and_clock_policy() {
        let mut c = configuration();
        assert!(c.validate(100).is_ok());
        c.profile.issuer.clear();
        assert!(c.validate(100).is_err());
        c = configuration();
        c.profile.maximum_lifetime = 0;
        assert!(c.validate(100).is_err());
        c = configuration();
        c.clock_uncertainty = 2;
        assert!(c.validate(100).is_err());
    }

    #[test]
    fn startup_rejects_expired_or_unrepresentable_freshness() {
        let mut c = configuration();
        for deadline in [0, 100, 9_007_199_254_740_992, u64::MAX] {
            c.fresh_until = deadline;
            assert!(c.validate(100).is_err());
        }
        c.fresh_until = 101;
        assert!(c.validate(100).is_ok());
    }

    #[test]
    fn startup_requires_explicit_role_separation_and_bounded_connections() {
        let mut c = configuration();
        c.workload_uids = c.admin_uids.clone();
        assert!(c.validate(100).is_err());
        c.development_local = true;
        assert!(c.validate(100).is_ok());
        c.maximum_connections = 129;
        assert!(c.validate(100).is_err());
        c.maximum_connections = 128;
        c.io_timeout_seconds = 0;
        assert!(c.validate(100).is_err());
    }
}
