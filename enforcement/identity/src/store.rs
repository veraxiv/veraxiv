//! PostgreSQL identity authority. No cache or caller identity establishes state.
use crate::{Error, Profile, Result, date, identifier, text, verification::KeySet};
use hmac::{Hmac, Mac};
use crate::continuity_transaction as journal;
use postgres::{Client, NoTls, Row, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileConfiguration {
    pub issuer: String,
    pub audience: String,
    pub authorized_party: String,
    pub token_type: String,
    pub run_claim: String,
    pub maximum_lifetime: u64,
    pub future_skew: u64,
    pub clock_tolerance: u64,
}
impl ProfileConfiguration {
    pub fn policy(&self) -> Result<Profile> {
        Profile::new(
            self.issuer.clone(),
            self.audience.clone(),
            self.authorized_party.clone(),
            self.token_type.clone(),
            self.run_claim.clone(),
            self.maximum_lifetime,
            self.future_skew,
            self.clock_tolerance,
        )
    }
}

/// Opaque identity fact, constructed only after durable acceptance. Never wire
/// deserialize this type. It has no grant, approval or dispatch capability.
pub struct AuthenticatedContext {
    profile_id: String,
    revision: i64,
    key_id: String,
    key_digest: String,
    tenant_id: String,
    binding_id: String,
    credential_id: String,
    generation: i64,
    valid_until: u64,
    organization_id: String,
    principal_id: String,
    agent_id: String,
    instance_id: String,
    operation_clock: Option<std::sync::Arc<veraxiv_continuity_client::ManagedOperation>>,
}
/// A separate opaque result usable only for original runtime configuration
/// reads. It cannot be passed to general identity projection or authority APIs.
pub struct RuntimeConfigurationReadContext(AuthenticatedContext);
impl RuntimeConfigurationReadContext {
    pub fn tenant_hint(&self) -> &str { self.0.tenant_hint() }
}
impl AuthenticatedContext {
    pub fn managed_operation(&self) -> Option<&std::sync::Arc<veraxiv_continuity_client::ManagedOperation>> {
        self.operation_clock.as_ref()
    }
    /// A native composition may only shorten an already authenticated lifetime.
    /// This cannot construct an identity or change its owner/generation. Every
    /// current-state, commit and driver fence observes the same narrowed fact.
    pub fn narrow_valid_until(&mut self, not_after: u64) -> Result<()> {
        if not_after == 0 || not_after > self.valid_until {
            return Err(Error::Time);
        }
        if let Some(clock) = &self.operation_clock {
            clock.narrow_until_ms(i64::try_from(not_after).ok().and_then(|n| n.checked_mul(1000)).ok_or(Error::Time)?)
                .map_err(|_| Error::Clock)?;
        }
        self.valid_until = not_after;
        Ok(())
    }
    pub fn time_bounds_ms(&self) -> Result<(i64, i64)> {
        operation_bounds(&self.operation_clock)
    }
    pub fn now_millis(&self) -> Result<i64> { Ok(self.time_bounds_ms()?.1) }
    fn now_seconds(&self) -> Result<u64> {
        u64::try_from(self.now_millis()?/1000).map_err(|_| Error::Time)
    }
    /// Immutable hints for preparing bytes outside a lock, never current
    /// authority. Every mutation must use with_current to recheck them.
    pub fn principal_hint(&self) -> &str {
        &self.principal_id
    }
    pub fn tenant_hint(&self) -> &str {
        &self.tenant_id
    }
}

pub struct IdentityStore {
    client: Client,
    journal: Option<std::sync::Arc<journal::Journal>>,
    replay_key: [u8; 32],
    operation_clock: Option<std::sync::Arc<veraxiv_continuity_client::ManagedOperation>>,
}
/// In-process composition facts. Constructed only while current authority locks
/// are held; this is not a wire credential or permission to execute.
/// Cloneable time observation handle retaining the SAME original operation.
/// Not identity, permission, a SQL mutation owner or a serialized capability.
#[derive(Clone)]
pub struct CurrentClock {
    operation: Option<std::sync::Arc<veraxiv_continuity_client::ManagedOperation>>,
}
impl CurrentClock {
    pub fn bounds(&self)->Result<(chrono::DateTime<chrono::Utc>,chrono::DateTime<chrono::Utc>)> {
        if let Some(operation)=&self.operation {
            let (lower,upper)=operation.bounds_ms().map_err(|_|Error::Clock)?;
            Ok((chrono::DateTime::from_timestamp_millis(lower).ok_or(Error::Time)?,
                chrono::DateTime::from_timestamp_millis(upper).ok_or(Error::Time)?))
        } else {
            let now=chrono::Utc::now();Ok((now,now))
        }
    }
    /// New record timestamps remain millisecond canonical. Use the lower
    /// endpoint so creation cannot be future-dated by observation uncertainty.
    pub fn issued_at(&self)->Result<chrono::DateTime<chrono::Utc>> {
        chrono::DateTime::from_timestamp_millis(self.bounds()?.0.timestamp_millis()).ok_or(Error::Time)
    }
    pub fn upper(&self)->Result<chrono::DateTime<chrono::Utc>> {Ok(self.bounds()?.1)}
}
pub struct CurrentIdentity<'a> {
    context: &'a AuthenticatedContext,
    trust_expiry: u64,
    commit_deadline_ms: std::cell::Cell<i64>,
}
impl CurrentIdentity<'_> {
    pub fn clock(&self)->CurrentClock {CurrentClock {operation:self.context.operation_clock.clone()}}

    pub fn managed_operation(&self) -> Option<&std::sync::Arc<veraxiv_continuity_client::ManagedOperation>> {
        self.context.operation_clock.as_ref()
    }
    pub fn now_millis(&self) -> Result<i64> { self.context.now_millis() }
    pub fn time_bounds_ms(&self) -> Result<(i64,i64)> { self.context.time_bounds_ms() }
    pub fn require_time_window_ms(&self, not_before: i64, expires: i64) -> Result<()> {
        if let Some(clock) = &self.context.operation_clock {
            clock.require_window(not_before, expires).map_err(|_| Error::Time)
        } else {
            let now = self.now_millis()?;
            if now < not_before || now >= expires { return Err(Error::Time); }
            Ok(())
        }
    }
    /// Downstream authority may only shorten the deadline. The shared commit
    /// owner checks exact milliseconds after the composed operation returns.
    pub fn effective_deadline_ms(&self) -> i64 { self.commit_deadline_ms.get() }
    pub fn require_valid_until_ms(&self, deadline: i64) {
        self.commit_deadline_ms
            .set(self.commit_deadline_ms.get().min(deadline));
    }
    pub fn tenant(&self) -> &str {
        &self.context.tenant_id
    }
    pub fn organization(&self) -> &str {
        &self.context.organization_id
    }
    pub fn principal(&self) -> &str {
        &self.context.principal_id
    }
    pub fn agent(&self) -> &str {
        &self.context.agent_id
    }
    pub fn instance(&self) -> &str {
        &self.context.instance_id
    }
    pub fn binding(&self) -> &str {
        &self.context.binding_id
    }
    pub fn credential(&self)->&str { &self.context.credential_id }
    pub fn generation(&self) -> i64 {
        self.context.generation
    }
    pub fn valid_until(&self) -> u64 {
        self.context.valid_until.min(self.trust_expiry)
    }
    pub fn profile(&self) -> (&str, i64, &str) {
        (
            &self.context.profile_id,
            self.context.revision,
            &self.context.key_digest,
        )
    }
}
/// Administrative authority is derived from kernel peer credentials plus the
/// server's explicit UID and tenant allowlists; never constructed from JSON.
pub struct Operator {
    id: String,
    tenants: Vec<String>,
    administer_trust: bool,
    human: Option<HumanFence>,
}
struct HumanFence {
    proof: crate::human_admin::VerifiedHuman,
    replay_tag: String,
    role_history: Option<(Vec<veraxiv_crypto::TrustedKey>, bool)>,
    role_grant: Option<String>,
}
impl Operator {
    #[cfg(unix)]
    pub fn from_peer(
        stream: &std::os::unix::net::UnixStream,
        allowed_uids: &[u32],
        tenants: &[String],
        trust_uids: &[u32],
    ) -> Result<Self> {
        use std::os::fd::AsRawFd;
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        let uid = {
            let mut uid: libc::uid_t = 0;
            let mut gid: libc::gid_t = 0;
            // SAFETY: valid connected fd, initialized writable uid/gid pointers.
            if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
                return Err(Error::Unauthorized);
            }
            uid
        };
        #[cfg(target_os = "linux")]
        let uid = {
            let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            // SAFETY: cred/len buffers have the documented SO_PEERCRED sizes.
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
                return Err(Error::Unauthorized);
            }
            cred.uid
        };
        if !allowed_uids.contains(&uid)
            || tenants.is_empty()
            || tenants.iter().any(|t| !identifier(t))
        {
            return Err(Error::Unauthorized);
        }
        Ok(Self {
            id: format!("os:{uid}"),
            tenants: tenants.to_vec(),
            administer_trust: trust_uids.contains(&uid),
            human: None,
        })
    }
    /// Authorizes a tenant-scoped trust update from a configured native peer.
    /// Server-owned peer/tenant allowlists and the updater's DB role remain
    /// part of the trust boundary; a human role is not a trust administrator.
    pub fn authorize_tenant_trust(&self,tenant:&str)->Result<()> {
        if !self.administer_trust {return Err(Error::Forbidden);}
        self.permits(tenant)?;self.deadline()
    }
    pub fn authorize_profile_trust(&self) -> Result<()> {
        if !self.administer_trust || self.human.is_some() || self.tenants.is_empty() {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
    pub fn trust_actor_id(&self)->&str { &self.id }
    fn permits(&self, t: &str) -> Result<()> {
        if !self.tenants.iter().any(|a| a == t) {
            return Err(Error::NotFound);
        }
        Ok(())
    }
    fn deadline(&self) -> Result<()> {
        if self.human.as_ref().is_some_and(|f| trusted_now().map_or(true, |now| now >= f.proof.valid_until)) {
            return Err(Error::Time);
        }
        Ok(())
    }
    fn fence(&self, tx: &mut Transaction<'_>, t: &str, operation: &str, digest: &str) -> Result<()> {
        let Some(fence) = &self.human else { return Ok(()); };
        self.deadline()?;
        if fence.proof.operation != operation || fence.proof.request_digest != format!("sha256:{digest}") {
            return Err(Error::Unauthorized);
        }
        let (actor,_,grant) = identity_administrator(tx,&fence.proof.issuer,&fence.proof.subject,t,fence.role_history.as_ref())?;
        if actor != self.id || grant!=fence.role_grant { return Err(Error::Unauthorized); }
        let claimed: bool = sql(tx.query_one("SELECT vrx_control.claim_identity_admin_token($1,$2,$3,$4,$5,$6)", &[&fence.replay_tag,&t,&self.id,&operation,&digest,&(fence.proof.valid_until as i64)]))?.get(0);
        if !claimed { return Err(Error::Replay); }
        self.deadline()
    }
}
pub(crate) fn identity_administrator(
    client: &mut impl postgres::GenericClient, issuer: &str, subject: &str, tenant: &str,
    history: Option<&(Vec<veraxiv_crypto::TrustedKey>,bool)>,
) -> Result<(String,Option<u64>,Option<String>)> {
    let Some((keys,p256))=history else {
        let row=sql(client.query_opt("SELECT principal_id FROM vrx_control.lock_identity_administrator($1,$2,$3)",&[&issuer,&subject,&tenant]))?.ok_or(Error::Unauthorized)?;
        return Ok((row.get(0),None,None));
    };
    let row=sql(client.query_opt("SELECT principal_id,legacy,epoch::text FROM vrx_control.lock_identity_administrator_v2($1,$2,$3)",
        &[&issuer,&subject,&tenant]))?.ok_or(Error::Unauthorized)?;
    let actor:String=row.get(0);
    let legacy:bool=row.get(1);
    let epoch:Option<String>=row.get(2);
    if legacy {
        if epoch.is_some(){return Err(Error::Trust);}
        return Ok((actor,None,None));
    }
    let epoch=epoch.ok_or(Error::Unauthorized)?;
    let epoch:veraxiv_crypto::console_access_witness::Epoch=serde_json::from_value(veraxiv_crypto::parse(epoch.as_bytes()).map_err(|_| Error::Trust)?).map_err(|_| Error::Trust)?;
    let now=chrono::DateTime::from_timestamp(trusted_now()? as i64,0).ok_or(Error::Time)?;
    if epoch.current_role(tenant,&actor,keys,*p256,now).map_err(|_| Error::Trust)?!=Some(veraxiv_crypto::console_access::RequestedRole::IdentityAdmin) {
        return Err(Error::Unauthorized);
    }
    let expiry=chrono::DateTime::parse_from_rfc3339(&epoch.expires_at).map_err(|_| Error::Time)?.timestamp();
    Ok((actor,Some(u64::try_from(expiry).map_err(|_| Error::Time)?),Some(epoch.grant_id)))
}
pub(crate) fn sql<T>(r: std::result::Result<T, postgres::Error>) -> Result<T> {
    r.map_err(|e| {
        if e.code().is_some_and(|code| {
            code.code() == "23505" || code.code() == "23514" || code.code() == "23503"
        }) {
            Error::Conflict
        } else {
            Error::Storage
        }
    })
}
fn operation_bounds(clock: &Option<std::sync::Arc<veraxiv_continuity_client::ManagedOperation>>) -> Result<(i64,i64)> {
    if let Some(clock) = clock {
        clock.bounds_ms().map_err(|_| Error::Clock)
    } else {
        let now=chrono::Utc::now().timestamp_millis(); Ok((now,now))
    }
}
pub(crate) fn operation_seconds(clock: &Option<std::sync::Arc<veraxiv_continuity_client::ManagedOperation>>) -> Result<u64> {
    u64::try_from(operation_bounds(clock)?.1/1000).map_err(|_|Error::Time)
}
pub(crate) fn fence_operation(clock: &Option<std::sync::Arc<veraxiv_continuity_client::ManagedOperation>>, until_seconds:u64) -> Result<()> {
    if let Some(clock)=clock {
        let until=i64::try_from(until_seconds).ok().and_then(|n|n.checked_mul(1000)).ok_or(Error::Time)?;
        clock.narrow_until_ms(until).map_err(|_|Error::Clock)?;
        clock.require_window(0,until).map_err(|_|Error::Time)?;
    }
    Ok(())
}
pub fn trusted_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Clock)
}
pub fn fresh_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| Error::Storage)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
pub(crate) fn instant(seconds: u64) -> Result<String> {
    chrono::DateTime::from_timestamp(i64::try_from(seconds).map_err(|_| Error::Time)?, 0)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        .ok_or(Error::Time)
}
fn epoch(v: &Value, field: &str) -> Result<i64> {
    let time =
        chrono::DateTime::parse_from_rfc3339(text(v, field, 64)?).map_err(|_| Error::Time)?;
    // This local NumericDate store uses exact whole seconds. Never floor a
    // fractional not-before instant into earlier authority.
    if time.timestamp_subsec_nanos() != 0 {
        return Err(Error::Time);
    }
    Ok(time.timestamp())
}
pub(crate) fn tenant(tx: &mut Transaction<'_>, t: &str) -> Result<Row> {
    sql(tx.query_one("SELECT set_config('veraxiv.tenant_id',$1,true)", &[&t]))?;
    sql(tx.query_opt("SELECT * FROM vrx_identity.lock_tenant($1)", &[&t]))?.ok_or(Error::NotFound)
}
pub(crate) fn active(row: &Row) -> Result<()> {
    if row.get::<_, &str>("status") != "active" {
        return Err(Error::Revoked);
    }
    Ok(())
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn audit(
    tx: &mut Transaction<'_>,
    t: &str,
    actor: &str,
    object: &str,
    version: i64,
    generation: i64,
    operation: &str,
    request_id: &str,
) -> Result<String> {
    let event = fresh_id()?;
    let now = trusted_now()? as i64;
    sql(tx.execute(
        "INSERT INTO vrx_identity.identity_events VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)",
        &[
            &t,
            &event,
            &actor,
            &object,
            &version,
            &generation,
            &operation,
            &now,
            &request_id,
        ],
    ))?;
    sql(tx.execute(
        "INSERT INTO vrx_identity.identity_outbox VALUES($1,$2)",
        &[&t, &event],
    ))?;
    Ok(event)
}
fn binding(tx: &mut Transaction<'_>, t: &str, b: &str, now: u64) -> Result<Row> {
    // All relationships include tenant AND organization, enforced by FKs.
    let row = sql(tx.query_opt("SELECT b.*,i.expires_at AS instance_expiry,a.owner_principal_id FROM vrx_identity.workload_bindings b JOIN vrx_identity.agent_instances i USING(tenant_id,organization_id,agent_id,principal_id,instance_id) JOIN vrx_identity.agents a USING(tenant_id,organization_id,agent_id) JOIN vrx_identity.principals p ON p.tenant_id=b.tenant_id AND p.organization_id=b.organization_id AND p.principal_id=b.principal_id JOIN vrx_identity.principals o ON o.tenant_id=a.tenant_id AND o.organization_id=a.organization_id AND o.principal_id=a.owner_principal_id JOIN vrx_identity.organizations g ON g.tenant_id=b.tenant_id AND g.organization_id=b.organization_id WHERE b.tenant_id=$1 AND b.binding_id=$2 AND b.status='active' AND i.status='active' AND a.status='active' AND p.status='active' AND p.principal_type='agent' AND o.status='active' AND o.principal_type IN ('human','service') AND g.status='active' AND b.not_before <= $3 AND i.created_at <= $3 AND b.expires_at > $3 AND i.expires_at > $3", &[&t,&b,&(now as i64)]))?.ok_or(Error::Revoked)?;
    Ok(row)
}
impl IdentityStore {
    fn journal_owner(&mut self)->Result<Option<journal::Owner>> {
        match &self.journal {
            Some(journal)=>Ok(Some(journal.acquire(&mut self.client,self.operation_clock.clone().ok_or(Error::Configuration)?)?)),
            None if self.operation_clock.is_some()=>Err(Error::Configuration),
            None=>Ok(None),
        }
    }
    fn administration_journal_owner(&mut self, tenant_id: &str) -> Result<Option<journal::Owner>> {
        if let Some(journal) = &self.journal {
            journal.require_administration(tenant_id)?;
        }
        self.journal_owner()
    }

    fn context_journal_owner(&mut self,context:&AuthenticatedContext)->Result<Option<journal::Owner>> {
        match (&self.operation_clock,&context.operation_clock) {
            (None,None)=>{},
            (Some(ours),Some(original)) if std::sync::Arc::ptr_eq(ours,original)=>{},
            _=>return Err(Error::Configuration),
        }
        self.journal_owner()
    }
    fn legacy_transaction_allowed(&self)->Result<()> {
        if self.journal.is_some() {return Err(Error::Configuration);}
        Ok(())
    }
    #[cfg(feature="manifest-bound-runtime")]
    pub fn with_current_configuration<T,E:From<Error>>(&mut self,kind:crate::connection_administration::CurrentConfiguration,proof:crate::human_admin::VerifiedHuman,tenant:&str,body:&Value,allowed_tenants:&[String],config:&crate::human_admin::Configuration,token:&str,operation:impl FnOnce(&mut Transaction<'_>,&crate::connection_administration::Authority)->std::result::Result<T,E>)->std::result::Result<T,E>{
        if let Some(journal) = &self.journal {
            if !matches!(kind, crate::connection_administration::CurrentConfiguration::Credential) {
                return Err(Error::Configuration.into());
            }
            journal.require_credential_metadata(tenant)?;
        }
        let owner = self.journal_owner()?;
        crate::connection_administration::with_current_configuration(kind,&mut self.client,&self.replay_key,proof,tenant,body,allowed_tenants,config,token,owner,operation)
    }
    /// Original-human configuration only; no caller-supplied role/tenant fact.
    pub fn with_connection_configuration<T,E:From<Error>>(&mut self,proof:crate::human_admin::VerifiedHuman,
        tenant:&str,body:&Value,allowed_tenants:&[String],role_history:Option<(&[veraxiv_crypto::TrustedKey],bool)>,
        operation:impl FnOnce(&mut Transaction<'_>,&crate::connection_administration::Authority)->std::result::Result<T,E>,
    )->std::result::Result<T,E>{
        crate::connection_administration::with_authority(&mut self.client,&self.replay_key,proof,tenant,body,allowed_tenants,role_history,operation)
    }
    pub fn with_mcp_discovery<T,E:From<Error>>(&mut self,proof:crate::human_admin::VerifiedHuman,
        tenant:&str,body:&Value,allowed_tenants:&[String],roles:Option<(&[veraxiv_crypto::TrustedKey],bool)>,
        operation:impl FnOnce(&mut Transaction<'_>,&crate::connection_administration::Authority)->std::result::Result<T,E>,
    )->std::result::Result<T,E>{
        crate::connection_administration::with_mcp_discovery(&mut self.client,&self.replay_key,proof,tenant,body,allowed_tenants,roles,operation)
    }
    pub fn with_mcp_manifest_enrollment<T,E:From<Error>>(&mut self,proof:crate::human_admin::VerifiedHuman,
        tenant:&str,body:&Value,allowed_tenants:&[String],roles:Option<(&[veraxiv_crypto::TrustedKey],bool)>,
        operation:impl FnOnce(&mut Transaction<'_>,&crate::connection_administration::Authority)->std::result::Result<T,E>,
    )->std::result::Result<T,E>{
        crate::connection_administration::with_mcp_manifest_enrollment(&mut self.client,&self.replay_key,proof,tenant,body,allowed_tenants,roles,operation)
    }
    #[cfg(feature="remote-manifest-db-test")]
    pub fn with_mcp_operator_identity_enrollment<T,E:From<Error>>(&mut self,proof:crate::human_admin::VerifiedHuman,
        tenant:&str,body:&Value,allowed_tenants:&[String],roles:Option<(&[veraxiv_crypto::TrustedKey],bool)>,
        operation:impl FnOnce(&mut Transaction<'_>,&crate::connection_administration::Authority)->std::result::Result<T,E>,
    )->std::result::Result<T,E>{
        crate::connection_administration::with_mcp_operator_identity_enrollment(&mut self.client,&self.replay_key,proof,tenant,body,allowed_tenants,roles,operation)
    }
    pub fn with_gc11_current_identity<T,E:From<Error>>(&mut self,proof:crate::human_admin::VerifiedHuman,tenant:&str,body:&Value,allowed_tenants:&[String],config:&crate::human_admin::Configuration,token:&str,operation:impl FnOnce(&mut Transaction<'_>,&crate::connection_administration::Authority)->std::result::Result<T,E>)->std::result::Result<T,E>{
        crate::connection_administration::with_gc11_current_identity(&mut self.client,&self.replay_key,proof,tenant,body,allowed_tenants,config,token,operation)
    }
    #[cfg(any(feature="remote-manifest-db-test", feature="manifest-bound-runtime"))]
    pub fn with_gc11_current_manifest<T,E:From<Error>>(&mut self,proof:crate::human_admin::VerifiedHuman,tenant:&str,body:&Value,allowed_tenants:&[String],config:&crate::human_admin::Configuration,token:&str,operation:impl FnOnce(&mut Transaction<'_>,&crate::connection_administration::Authority)->std::result::Result<T,E>)->std::result::Result<T,E>{
        crate::connection_administration::with_gc11_current_manifest(&mut self.client,&self.replay_key,proof,tenant,body,allowed_tenants,config,token,operation)
    }
    #[cfg(any(feature="remote-manifest-db-test", feature="manifest-bound-runtime"))]
    pub fn with_gc11_current_discovery<T,E:From<Error>>(&mut self,proof:crate::human_admin::VerifiedHuman,tenant:&str,body:&Value,allowed_tenants:&[String],config:&crate::human_admin::Configuration,token:&str,operation:impl FnOnce(&mut Transaction<'_>,&crate::connection_administration::Authority)->std::result::Result<T,E>)->std::result::Result<T,E>{
        crate::connection_administration::with_gc11_current_discovery(&mut self.client,&self.replay_key,proof,tenant,body,allowed_tenants,config,token,operation)
    }
    pub fn with_budget_configuration<T,E:From<Error>>(&mut self,proof:crate::human_admin::VerifiedHuman,
        tenant:&str,body:&Value,allowed_tenants:&[String],role_history:Option<(&[veraxiv_crypto::TrustedKey],bool)>,
        operation:impl FnOnce(&mut Transaction<'_>,&crate::connection_administration::Authority)->std::result::Result<T,E>,
    )->std::result::Result<T,E>{
        crate::connection_administration::with_budgets(&mut self.client,&self.replay_key,proof,tenant,body,allowed_tenants,role_history,operation)
    }
    pub fn with_operation_configuration<T,E:From<Error>>(&mut self,proof:crate::human_admin::VerifiedHuman,
        tenant:&str,body:&Value,allowed_tenants:&[String],role_history:Option<(&[veraxiv_crypto::TrustedKey],bool)>,
        operation:impl FnOnce(&mut Transaction<'_>,&crate::connection_administration::Authority)->std::result::Result<T,E>,
    )->std::result::Result<T,E>{
        crate::connection_administration::with_operations(&mut self.client,&self.replay_key,proof,tenant,body,allowed_tenants,role_history,operation)
    }
    pub fn with_credential_configuration<T,E:From<Error>>(&mut self,proof:crate::human_admin::VerifiedHuman,
        tenant:&str,body:&Value,allowed_tenants:&[String],role_history:Option<(&[veraxiv_crypto::TrustedKey],bool)>,
        operation:impl FnOnce(&mut Transaction<'_>,&crate::connection_administration::Authority)->std::result::Result<T,E>,
    )->std::result::Result<T,E>{
        self.legacy_transaction_allowed()?;
        crate::connection_administration::with_credentials(&mut self.client,&self.replay_key,proof,tenant,body,allowed_tenants,role_history,operation)
    }
    /// The opaque proof is produced only by native signature/MFA/body verification.
    /// Directory authority is rechecked under locks in the mutation transaction.
    pub fn human_operator(&mut self, proof: crate::human_admin::VerifiedHuman, t: &str, tenants: &[String]) -> Result<Operator> {
        if veraxiv_crypto::community_grant::Operation::parse(&proof.operation).is_ok(){return Err(Error::Forbidden);}
        self.human_operator_inner(proof,t,tenants,None)
    }
    pub fn human_operator_with_role_history(&mut self, proof: crate::human_admin::VerifiedHuman,
        t: &str, tenants: &[String], history: Vec<veraxiv_crypto::TrustedKey>, p256_enabled: bool,
    ) -> Result<Operator> {
        if veraxiv_crypto::community_grant::Operation::parse(&proof.operation).is_ok(){return Err(Error::Forbidden);}
        self.human_operator_inner(proof,t,tenants,Some((history,p256_enabled)))
    }
    fn human_operator_inner(&mut self, mut proof: crate::human_admin::VerifiedHuman, t: &str, tenants: &[String],
        role_history: Option<(Vec<veraxiv_crypto::TrustedKey>,bool)>,
    ) -> Result<Operator> {
        if (! ["enroll", "revoke","retire-organization"].contains(&proof.operation.as_str()) && veraxiv_crypto::community_grant::Operation::parse(&proof.operation).is_err()) || !identifier(t) || !tenants.iter().any(|allowed| allowed == t) || trusted_now()? >= proof.valid_until {
            return Err(Error::Unauthorized);
        }
        let (id,expiry,role_grant)=identity_administrator(&mut self.client,&proof.issuer,&proof.subject,t,role_history.as_ref())?;
        if let Some(expiry)=expiry {proof.valid_until=proof.valid_until.min(expiry);}
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.replay_key).map_err(|_| Error::Configuration)?;
        mac.update(b"veraxiv-human-admin-token-v1\0");
        mac.update(&veraxiv_crypto::canonicalize_value(&json!([proof.issuer,proof.jti])).map_err(|_| Error::Json)?);
        let replay_tag = mac.finalize().into_bytes().iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(Operator { id, tenants: vec![t.to_owned()], administer_trust: false, human: Some(HumanFence { proof, replay_tag, role_history, role_grant }) })
    }
    /// Separate authority path: it cannot produce a general registry Operator.
    #[allow(clippy::too_many_arguments)]
    pub fn change_membership_invitation(&mut self,proof:crate::human_admin::VerifiedHuman,body:&Value,tenants:&[String],signer:&veraxiv_crypto::membership_invitation_witness::WitnessSigner,history:&[veraxiv_crypto::TrustedKey],p256:bool,root_keys:&[veraxiv_crypto::TrustedKey],root_p256:bool,request_id:&str)->Result<Value>{
        self.legacy_transaction_allowed()?;
        crate::membership_invitation::change(&mut self.client,&self.replay_key,proof,body,tenants,signer,history,p256,root_keys,root_p256,request_id)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn change_console_ownership(&mut self,proof:crate::human_admin::VerifiedHuman,body:&Value,tenants:&[String],signer:&veraxiv_crypto::console_ownership_witness::WitnessSigner,history:&[veraxiv_crypto::TrustedKey],p256:bool,roots:&[veraxiv_crypto::TrustedKey],root_p256:bool,request_id:&str)->Result<Value>{
        self.legacy_transaction_allowed()?;
        crate::console_ownership::change(&mut self.client,&self.replay_key,proof,body,tenants,signer,history,p256,roots,root_p256,request_id)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_billing_checkout(&mut self,proof:crate::human_admin::VerifiedHuman,body:&Value,profile:veraxiv_crypto::billing_checkout::Profile,tenants:&[String],signer:&veraxiv_crypto::billing_checkout_authorization::WitnessSigner,history:&[veraxiv_crypto::TrustedKey],p256:bool,roles:&[veraxiv_crypto::TrustedKey],role_p256:bool,terminal_trust:Option<&crate::billing_checkout_resolution::TerminalTrust>)->Result<Value>{
        crate::billing_checkout::authorize(&mut self.client,&self.replay_key,proof,body,profile,tenants,signer,history,p256,roles,role_p256,terminal_trust)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_billing_checkout_read(&mut self,proof:crate::human_admin::VerifiedHuman,body:&Value,profiles:Vec<veraxiv_crypto::billing_checkout::Profile>,tenants:&[String],signer:&veraxiv_crypto::billing_checkout_read_authorization::WitnessSigner,history:&[veraxiv_crypto::TrustedKey],p256:bool,roles:&[veraxiv_crypto::TrustedKey],role_p256:bool,creation_keys:&[veraxiv_crypto::TrustedKey],creation_p256:bool)->Result<Value>{
        crate::billing_checkout_read::authorize(&mut self.client,&self.replay_key,proof,body,profiles,tenants,signer,history,p256,roles,role_p256,creation_keys,creation_p256)
    }
    pub fn consume_billing_checkout(&mut self,proof:crate::human_admin::VerifiedHuman,body:&Value,profile:veraxiv_crypto::billing_checkout::Profile,tenants:&[String],signer:&veraxiv_crypto::billing_checkout_authorization::WitnessSigner,history:&[veraxiv_crypto::TrustedKey],p256:bool,roles:&[veraxiv_crypto::TrustedKey],role_p256:bool,terminal_trust:Option<&crate::billing_checkout_resolution::TerminalTrust>)->Result<Value>{
        crate::billing_checkout::consume(&mut self.client,&self.replay_key,proof,body,profile,tenants,signer,history,p256,roles,role_p256,terminal_trust)
    }
    pub fn consume_billing_portal(&mut self,proof:crate::human_admin::VerifiedHuman,body:&Value,policy:&Value,tenants:&[String],signer:&veraxiv_crypto::billing_portal_authorization::WitnessSigner,history:&[veraxiv_crypto::TrustedKey],p256:bool,roles:&[veraxiv_crypto::TrustedKey],role_p256:bool,bindings:&[veraxiv_crypto::TrustedKey],binding_p256:bool,observed_bindings:Option<(&[veraxiv_crypto::TrustedKey],bool)>)->Result<Value>{
        crate::billing_portal::consume(&mut self.client,&self.replay_key,proof,body,policy,tenants,signer,history,p256,roles,role_p256,bindings,binding_p256,observed_bindings)
    }
    pub fn authorize_billing_portal(&mut self,proof:crate::human_admin::VerifiedHuman,body:&Value,policy:&Value,tenants:&[String],signer:&veraxiv_crypto::billing_portal_authorization::WitnessSigner,history:&[veraxiv_crypto::TrustedKey],p256:bool,roles:&[veraxiv_crypto::TrustedKey],role_p256:bool,bindings:&[veraxiv_crypto::TrustedKey],binding_p256:bool,observed_bindings:Option<(&[veraxiv_crypto::TrustedKey],bool)>)->Result<Value>{
        crate::billing_portal::authorize(&mut self.client,&self.replay_key,proof,body,policy,tenants,signer,history,p256,roles,role_p256,bindings,binding_p256,observed_bindings)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_billing_checkout(&mut self,proof:crate::human_admin::VerifiedHuman,body:&Value,profiles:Vec<veraxiv_crypto::billing_checkout::Profile>,tenants:&[String],signer:&veraxiv_crypto::billing_checkout_resolution_witness::WitnessSigner,history:&[veraxiv_crypto::TrustedKey],p256:bool,roles:&[veraxiv_crypto::TrustedKey],role_p256:bool,observers:&[veraxiv_crypto::TrustedKey],observer_p256:bool,reads:&[veraxiv_crypto::TrustedKey],read_p256:bool)->Result<Value>{
        crate::billing_checkout_resolution::resolve(&mut self.client,&self.replay_key,proof,body,profiles,tenants,signer,history,p256,roles,role_p256,observers,observer_p256,reads,read_p256)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn bind_billing_checkout(&mut self,proof:crate::human_admin::VerifiedHuman,body:&Value,profiles:Vec<veraxiv_crypto::billing_checkout::Profile>,tenants:&[String],signer:&veraxiv_crypto::billing_checkout_binding_witness::WitnessSigner,history:&[veraxiv_crypto::TrustedKey],p256:bool,roles:&[veraxiv_crypto::TrustedKey],role_p256:bool,observers:&[veraxiv_crypto::TrustedKey],observer_p256:bool,reads:&[veraxiv_crypto::TrustedKey],read_p256:bool)->Result<Value>{
        crate::billing_checkout_binding::bind(&mut self.client,&self.replay_key,proof,body,profiles,tenants,signer,history,p256,roles,role_p256,observers,observer_p256,reads,read_p256)
    }
    pub fn bind_billing_account(&mut self,proof:crate::human_admin::VerifiedHuman,body:&Value,profile:veraxiv_crypto::billing_account::Profile,tenants:&[String],signer:&veraxiv_crypto::billing_account_binding::WitnessSigner,history:&[veraxiv_crypto::TrustedKey],p256:bool,role_history:&[veraxiv_crypto::TrustedKey],role_p256:bool)->Result<Value>{
        crate::billing_account::bind(&mut self.client,&self.replay_key,proof,body,profile,tenants,signer,history,p256,role_history,role_p256)
    }
    pub fn change_console_access(
        &mut self, proof: crate::human_admin::VerifiedHuman, body: &Value,
        tenants: &[String], signer: &veraxiv_crypto::console_access_witness::WitnessSigner,
        history: &[veraxiv_crypto::TrustedKey], p256_enabled: bool,
        root_history: Option<&(Vec<veraxiv_crypto::TrustedKey>, bool)>,
    ) -> Result<Value> {
        crate::console_access::change(&mut self.client, &self.replay_key, proof, body, tenants, signer, history, p256_enabled, root_history, self.operation_clock.clone(), self.journal.as_deref())
    }
    #[allow(clippy::too_many_arguments)]
    pub fn change_runtime_configuration(&mut self,proof:crate::human_admin::VerifiedHuman,body:&Value,
        profile:veraxiv_crypto::runtime_configuration::RuntimeProfile,tenants:&[String],
        signer:&veraxiv_crypto::runtime_configuration_witness::WitnessSigner,history:&[veraxiv_crypto::TrustedKey],p256:bool,
        role_history:Option<(&[veraxiv_crypto::TrustedKey],bool)>,
    )->Result<Value>{
        crate::runtime_configuration::change(&mut self.client,&self.replay_key,proof,body,profile,tenants,signer,history,p256,role_history,self.operation_clock.clone(),self.journal.as_deref())
    }
    #[allow(clippy::too_many_arguments)]
    pub fn change_channel_reviewer(&mut self,proof:crate::human_admin::VerifiedHuman,body:&Value,tenants:&[String],
        signer:&veraxiv_crypto::approval_channel_binding_witness::WitnessSigner,history:&[veraxiv_crypto::TrustedKey],p256:bool,
        roles:&[veraxiv_crypto::TrustedKey],role_p256:bool)->Result<Value>{
        let tenant_id = body["tenant_id"].as_str().ok_or(Error::Claims)?;
        let journal_owner = self.administration_journal_owner(tenant_id)?;
        crate::channel_reviewer_administration::change(
            &mut self.client, &self.replay_key, proof, body, tenants, signer, history, p256,
            roles, role_p256, self.operation_clock.clone(), journal_owner,
        )
    }
    /// Current original-workload configuration consumption. Reads and recorded
    /// observations use the opaque native context and tenant authority mutex;
    /// they never authorize a managed action.
    pub fn consume_runtime_configuration(&mut self,context:&AuthenticatedContext,operation:&str,body:&Value,
        profile:&veraxiv_crypto::runtime_configuration::RuntimeProfile,history:&[veraxiv_crypto::TrustedKey],p256:bool)->Result<Value>{
        crate::runtime_configuration::consume(self,context,operation,body,profile,history,p256)
    }
    pub fn read_runtime_configuration(&mut self,context:&RuntimeConfigurationReadContext,body:&Value,
        profile:&veraxiv_crypto::runtime_configuration::RuntimeProfile,history:&[veraxiv_crypto::TrustedKey],p256:bool)->Result<Value>{
        crate::runtime_configuration::read(self,context,body,profile,history,p256)
    }
    pub fn record_fleet_installation(&mut self,context:&AuthenticatedContext,body:&Value,profile:&crate::fleet_installation::Profile,keys:&[veraxiv_crypto::TrustedKey],p256:bool)->Result<Value>{
        crate::fleet_installation::consume(self,context,body,profile,keys,p256)
    }
    /// Original one-use policy-pull identity facts. Credential tag is not its
    /// private derivation key and cannot replay the consumed assertion.
    pub fn fleet_policy_context(&mut self,context:&AuthenticatedContext)->Result<Value>{
        self.with_current(context,|_|Ok(()),|_,current|Ok(json!({"schema_version":"1.0","tenant_id":current.tenant(),"organization_id":current.organization(),"principal_id":current.principal(),"agent_id":current.agent(),"instance_id":current.instance(),"credential_id":current.credential(),"identity_generation":current.generation(),"valid_until":instant(current.valid_until())?})))
    }
    /// Immutable verification preparation only, before authority locking. The
    /// delegation consumer must pin/recheck revision under with_current. This
    /// fixed query does not produce authenticated facts or mutate authority.
    pub fn delegation_verification_snapshot(
        &mut self,
        tenant_id: &str,
        profile_id: &str,
    ) -> Result<(String, i64, String)> {
        let mut tx = sql(self.client.transaction())?;
        sql(tx.query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&tenant_id],
        ))?;
        sql(tx.query_one("SELECT set_config('veraxiv.delegation_contract_version','2.0',true)",&[]))?;
        let row=sql(tx.query_opt("SELECT history,revision,key_digest FROM vrx_delegation.trust WHERE tenant_id=$1 AND profile_id=$2",&[&tenant_id,&profile_id]))?.ok_or(Error::Trust)?;
        let result = (row.get(0), row.get(1), row.get(2));
        sql(tx.commit())?;
        Ok(result)
    }
    /// Trusted Rust composition seam: identity profile locks precede delegation
    /// profile locks, then the SAME tenant mutex used by identity revocation.
    /// Neither closure is reachable through the identity wire protocol. No I/O
    /// outside this database may run in either closure. Returning Err rolls back
    /// both business writes and their evidence; Ok is returned only after commit.
    pub fn with_current<T, E: From<Error>>(
        &mut self,
        context: &AuthenticatedContext,
        lock_delegation_profiles: impl FnOnce(&mut Transaction<'_>) -> std::result::Result<(), E>,
        operation: impl FnOnce(&mut Transaction<'_>, &CurrentIdentity<'_>) -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        self.with_current_inner(context,false,lock_delegation_profiles,operation)
    }
    /// Dedicated native consumed-dispatch seam. Unlike ordinary composition,
    /// permits ONE bounded installed-driver call while current fences remain
    /// held. The caller must have durably consumed its one-use admission first.
    /// Failure after possible send is uncertainty, never permission to replay.
    pub fn with_dispatch_current<T,E:From<Error>>(&mut self,context:&AuthenticatedContext,deadline_ms:i64,
        lock_profiles:impl FnOnce(&mut Transaction<'_>)->std::result::Result<(),E>,
        operation:impl FnOnce(&mut Transaction<'_>,&CurrentIdentity<'_>)->std::result::Result<T,E>)->std::result::Result<T,E>{
        if self.journal.is_some(){return Err(Error::Configuration.into());}
        let now=context.now_millis()?;
        if deadline_ms<=now||deadline_ms>now+30_000{return Err(Error::Time.into());}
        self.with_current_inner(context,false,lock_profiles,|tx,current|{current.require_valid_until_ms(deadline_ms);operation(tx,current)})
    }
    pub(crate) fn with_current_runtime_read<T,E:From<Error>>(&mut self,context:&RuntimeConfigurationReadContext,
        operation:impl FnOnce(&mut Transaction<'_>,&CurrentIdentity<'_>)->std::result::Result<T,E>)->std::result::Result<T,E>{
        self.with_current_inner(&context.0,true,|_|Ok(()),operation)
    }
    fn with_current_inner<T,E:From<Error>>(&mut self,context:&AuthenticatedContext,shared_runtime_read:bool,
        lock_delegation_profiles:impl FnOnce(&mut Transaction<'_>)->std::result::Result<(),E>,
        operation:impl FnOnce(&mut Transaction<'_>,&CurrentIdentity<'_>)->std::result::Result<T,E>)->std::result::Result<T,E>{
        context.now_millis()?;
        let owner=self.context_journal_owner(context)?;
        let mut tx = sql(self.client.transaction())?;
        let capture=journal::capture(owner,&mut tx)?;
        let profile = sql(tx.query_opt(
            if shared_runtime_read {"SELECT * FROM vrx_identity.lock_runtime_read_profile($1)"} else {"SELECT * FROM vrx_identity.lock_profile($1)"},
            &[&context.profile_id],
        ))?
        .ok_or(Error::Trust)?;
        active(&profile)?;
        let keys = KeySet::from_jwks(profile.get::<_, &str>("jwks").as_bytes())?;
        if profile.get::<_, i64>("revision") != context.revision
            || keys.key_digest(&context.key_id) != Some(&context.key_digest)
        {
            return Err(Error::Trust.into());
        }
        lock_delegation_profiles(&mut tx)?;
        let t = if shared_runtime_read {
            sql(tx.query_one("SELECT set_config('veraxiv.tenant_id',$1,true)",&[&context.tenant_id]))?;
            sql(tx.query_opt("SELECT * FROM vrx_identity.lock_runtime_read_tenant($1)",&[&context.tenant_id]))?.ok_or(Error::NotFound)?
        }else{tenant(&mut tx,&context.tenant_id)?};
        let now = context.now_seconds()?;
        active(&t)?;
        if now >= context.valid_until || now >= profile.get::<_, i64>("fresh_until") as u64 {
            return Err(Error::Time.into());
        }
        if t.get::<_, i64>("identity_generation") != context.generation {
            return Err(Error::Revoked.into());
        }
        binding(&mut tx, &context.tenant_id, &context.binding_id, now)?;
        let credential = sql(tx.query_opt("SELECT status FROM vrx_identity.identity_credentials WHERE tenant_id=$1 AND credential_id=$2 AND binding_id=$3 AND expires_at > $4", &[&context.tenant_id,&context.credential_id,&context.binding_id,&(now as i64)]))?.ok_or(Error::Revoked)?;
        active(&credential)?;
        let facts = CurrentIdentity {
            context,
            trust_expiry: profile.get::<_, i64>("fresh_until") as u64,
            commit_deadline_ms: std::cell::Cell::new(
                (context
                    .valid_until
                    .min(profile.get::<_, i64>("fresh_until") as u64) as i64)
                    * 1000,
            ),
        };
        let result = operation(&mut tx, &facts)?;
        // A long operation cannot escape identity or trust expiry at commit.
        if facts.now_millis()? >= facts.commit_deadline_ms.get() {
            return Err(Error::Time.into());
        }
        let prepared=journal::prepare(capture,&mut tx)?;
        if facts.now_millis()? >= facts.commit_deadline_ms.get() {return Err(Error::Time.into());}
        sql(tx.commit())?;
        journal::acknowledge(prepared)?;
        if facts.now_millis()? >= facts.commit_deadline_ms.get() {return Err(Error::Time.into());}
        Ok(result)
    }

    /// Restricted operator composition. The socket host still selects explicit
    /// delegation capabilities and ceilings; tenant scope is kernel-derived.
    pub fn with_operator<T, E: From<Error>>(
        &mut self,
        operator: &Operator,
        tenant_id: &str,
        lock_delegation_profiles: impl FnOnce(&mut Transaction<'_>) -> std::result::Result<(), E>,
        operation: impl FnOnce(&mut Transaction<'_>, i64, &str) -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        if operator.human.is_some() { return Err(Error::Forbidden.into()); }
        operator.permits(tenant_id)?;
        self.legacy_transaction_allowed()?;
        let mut tx = sql(self.client.transaction())?;
        lock_delegation_profiles(&mut tx)?;
        let t = tenant(&mut tx, tenant_id)?;
        active(&t)?;
        let result = operation(&mut tx, t.get("identity_generation"), &operator.id)?;
        sql(tx.commit())?;
        Ok(result)
    }
    /// Closed composition for the separate original-human grant service. This
    /// never returns an Operator; general operator composition still rejects
    /// human proofs. Membership/role/nonce/body/replay and expiry fence the same
    /// transaction as the caller's native grant mutation.
    #[allow(clippy::too_many_arguments)]
    pub fn with_human_grant<T,E:From<Error>>(
        &mut self,proof:crate::human_admin::VerifiedHuman,tenant_id:&str,body:&Value,
        role_history:Vec<veraxiv_crypto::TrustedKey>,p256_enabled:bool,
        lock_delegation:impl FnOnce(&mut Transaction<'_>)->std::result::Result<(),E>,
        mutation:impl FnOnce(&mut Transaction<'_>,&str)->std::result::Result<T,E>,
    )->std::result::Result<T,E>{
        sql(self.client.batch_execute("SET statement_timeout='8s'; SET lock_timeout='5s'"))?;
        let operation=veraxiv_crypto::community_grant::Operation::parse(&proof.operation).map_err(|_|Error::Forbidden)?;
        let request=veraxiv_crypto::community_grant::request(body,operation).map_err(|_|Error::Claims)?;
        if request.tenant_id!=tenant_id{return Err(Error::Unauthorized.into());}
        let digest=veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(body).map_err(|_|Error::Json)?);
        let operator=self.human_operator_inner(proof,tenant_id,&[tenant_id.to_owned()],Some((role_history,p256_enabled)))?;
        self.legacy_transaction_allowed()?;
        let mut tx=sql(self.client.transaction())?;
        lock_delegation(&mut tx)?;
        active(&tenant(&mut tx,tenant_id)?)?;
        operator.fence(&mut tx,tenant_id,operation.name(),digest.strip_prefix("sha256:").ok_or(Error::Claims)?)?;
        let result=mutation(&mut tx,&operator.id)?;
        operator.deadline()?;
        sql(tx.commit())?;
        Ok(result)
    }
    /// Only a private Unix socket PostgreSQL endpoint is supported in this local
    /// slice. Remote deployments must add and qualify TLS, never use NoTls TCP.
    pub fn connect(dsn: &str, replay_key: [u8; 32], administrator: bool) -> Result<Self> {
        Self::connect_expected(dsn,replay_key,if administrator {"vrx_identity_admin"}else{"vrx_identity_runtime"})
    }
    /// Dedicated least-privilege connection-administration login. Not a
    /// general arbitrary-role constructor.
    pub fn connect_connections(dsn:&str,replay_key:[u8;32])->Result<Self>{
        Self::connect_expected(dsn,replay_key,"vrx_connections_native")
    }
    fn connect_expected(dsn:&str,replay_key:[u8;32],role:&str)->Result<Self>{
        let config: postgres::Config = dsn.parse().map_err(|_| Error::Configuration)?;
        if config.get_hosts().is_empty()
            || config
                .get_hosts()
                .iter()
                .any(|h| !matches!(h, postgres::config::Host::Unix(_)))
        {
            return Err(Error::Configuration);
        }
        let mut client = sql(config.connect(NoTls))?;
        let row = sql(client.query_one("SELECT current_user,session_user,rolsuper,rolbypassrls FROM pg_catalog.pg_roles WHERE rolname=current_user", &[]))?;
        if row.get::<_, &str>(0) != role || row.get::<_, &str>(1) != role || row.get::<_, bool>(2) || row.get::<_, bool>(3) {
            return Err(Error::Configuration);
        }
        Ok(Self { client, replay_key, operation_clock: None, journal: None })
    }
    /// New explicit continuity profile only. Establish private witness facts on
    /// this actual native connection before the first identity snapshot. The
    /// projection function must be installed/granted by the closed new profile;
    /// absence is refusal, never fallback to ordinary connect/authenticate.
    pub fn connect_continuity(
        dsn: &str, replay_key: [u8;32],
        configuration: &veraxiv_continuity_client::ClientConfiguration,
        entry: veraxiv_continuity_client::OperationEntry,
    ) -> Result<Self> {
        Self::connect_continuity_writer(dsn, replay_key, configuration, entry, journal::IdentityWriter::Operation)
    }

    pub fn current_operation_seconds(&self) -> Result<u64> {
        operation_seconds(&self.operation_clock)
    }

    pub fn connect_administration_continuity(
        dsn: &str, replay_key: [u8; 32],
        configuration: &veraxiv_continuity_client::ClientConfiguration,
        entry: veraxiv_continuity_client::OperationEntry,
    ) -> Result<Self> {
        Self::connect_continuity_writer(
            dsn, replay_key, configuration, entry, journal::IdentityWriter::Administration,
        )
    }

    pub fn connect_console_access_continuity(
        dsn: &str, replay_key: [u8; 32],
        configuration: &veraxiv_continuity_client::ClientConfiguration,
        entry: veraxiv_continuity_client::OperationEntry,
    ) -> Result<Self> {
        Self::connect_continuity_writer(dsn, replay_key, configuration, entry, journal::IdentityWriter::ConsoleAccess)
    }

    /// Explicit fixed-purpose profile. The dedicated role and peer must be
    /// installed and covered before this path can authenticate or mutate.
    pub fn connect_runtime_configuration_continuity(
        dsn: &str, replay_key: [u8; 32],
        configuration: &veraxiv_continuity_client::ClientConfiguration,
        entry: veraxiv_continuity_client::OperationEntry,
    ) -> Result<Self> {
        Self::connect_continuity_writer(dsn, replay_key, configuration, entry, journal::IdentityWriter::RuntimeConfiguration)
    }

    pub fn connect_profile_continuity(
        dsn: &str,
        replay_key: [u8; 32],
        configuration: &veraxiv_continuity_client::ClientConfiguration,
        entry: veraxiv_continuity_client::OperationEntry,
    ) -> Result<Self> {
        Self::connect_continuity_writer(dsn, replay_key, configuration, entry, journal::IdentityWriter::Profile)
    }

    pub fn connect_credential_continuity(
        dsn: &str,
        replay_key: [u8; 32],
        configuration: &veraxiv_continuity_client::ClientConfiguration,
        entry: veraxiv_continuity_client::OperationEntry,
    ) -> Result<Self> {
        if configuration.calibration_source != veraxiv_continuity_client::clock::CalibrationSource::TrustedExternal {
            return Err(Error::Configuration);
        }
        Self::connect_continuity_writer(
            dsn, replay_key, configuration, entry, journal::IdentityWriter::CredentialMetadata,
        )
    }

    fn connect_continuity_writer(
        dsn: &str, replay_key: [u8; 32],
        configuration: &veraxiv_continuity_client::ClientConfiguration,
        entry: veraxiv_continuity_client::OperationEntry,
        writer: journal::IdentityWriter,
    ) -> Result<Self> {
        let journal = journal::Journal::for_writer(configuration, writer)?;
        let mut store = Self::connect_expected(dsn, replay_key, writer.role())?;
        if matches!(writer, journal::IdentityWriter::ConsoleAccess | journal::IdentityWriter::RuntimeConfiguration | journal::IdentityWriter::Profile | journal::IdentityWriter::Administration | journal::IdentityWriter::CredentialMetadata) {
            sql(store.client.query_one("SELECT vrx_continuity.assert_writer_coverage()", &[]))?;
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Measured {
            identity:veraxiv_continuity_client::binding::DatabaseIdentity,
            marker:Option<veraxiv_continuity_client::binding::Marker>,
            objects:Vec<Option<Value>>,
        }
        let row=sql(store.client.query_one("SELECT vrx_continuity.binding()::text",&[]))?;
        let raw:String=row.try_get(0).map_err(|_|Error::Storage)?;
        if raw.len()>4096 {return Err(Error::Configuration);}
        let measured:Measured=serde_json::from_str(&raw).map_err(|_|Error::Configuration)?;
        if !measured.objects.is_empty() {return Err(Error::Configuration);}
        let marker=measured.marker.ok_or(Error::Configuration)?;
        let clock=configuration.client().and_then(|client|client.enter(entry,&measured.identity,&marker,configuration.maximum_operation_ms))
            .map_err(|_|Error::Clock)?;
        clock.narrow_uncertainty_ms(configuration.maximum_uncertainty_ms).map_err(|_|Error::Clock)?;
        store.journal = Some(std::sync::Arc::new(journal));
        store.operation_clock=Some(std::sync::Arc::new(clock));
        Ok(store)
    }
    /// Reopened session dependencies keep the exact original operation. Fresh
    /// witness verification does not mint a replacement timer or identity.
    pub fn connect_continuity_retained(
        dsn:&str,replay_key:[u8;32],configuration:&veraxiv_continuity_client::ClientConfiguration,
        operation:std::sync::Arc<veraxiv_continuity_client::ManagedOperation>,
    )->Result<Self> {
        operation.remaining_ns().map_err(|_|Error::Clock)?;
        if operation.epoch()!=configuration.binding.epoch {return Err(Error::Configuration);}
        let mut store=Self::connect(dsn,replay_key,false)?;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Measured {
            identity:veraxiv_continuity_client::binding::DatabaseIdentity,
            marker:Option<veraxiv_continuity_client::binding::Marker>,objects:Vec<Option<Value>>,
        }
        let row=sql(store.client.query_one("SELECT vrx_continuity.binding()::text",&[]))?;
        let raw:String=row.try_get(0).map_err(|_|Error::Storage)?;
        if raw.len()>4096 {return Err(Error::Configuration);}
        let measured:Measured=serde_json::from_str(&raw).map_err(|_|Error::Configuration)?;
        if !measured.objects.is_empty() {return Err(Error::Configuration);}
        let marker=measured.marker.ok_or(Error::Configuration)?;
        configuration.client().and_then(|client|client.verify_current(&measured.identity,&marker)).map_err(|_|Error::Clock)?;
        operation.narrow_uncertainty_ms(configuration.maximum_uncertainty_ms).map_err(|_|Error::Clock)?;
        operation.remaining_ns().map_err(|_|Error::Clock)?;
        store.journal=Some(std::sync::Arc::new(journal::Journal::new(configuration)?));
        store.operation_clock=Some(operation);Ok(store)
    }
    fn fingerprint(&self) -> String {
        format!("{:x}", Sha256::digest(self.replay_key))
    }
    fn replay_digest(&self, issuer: &str, jti: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.replay_key).expect("fixed key size");
        mac.update(b"veraxiv:oidc-replay:v1\0");
        for field in [issuer, jti] {
            mac.update(&(field.len() as u64).to_be_bytes());
            mac.update(field.as_bytes());
        }
        mac.finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
    #[allow(clippy::too_many_arguments)]
    pub fn install_profile(
        &mut self,
        operator: &Operator,
        id: &str,
        expected_revision: i64,
        configuration: &ProfileConfiguration,
        jwks: &[u8],
        fresh_until: u64,
        request_id: &str,
    ) -> Result<()> {
        // Global issuer authority is independent of tenant administration.
        // Enforce at the library boundary as well as the socket router.
        if !operator.administer_trust {
            return Err(Error::Forbidden);
        }
        if self.journal.as_ref().is_some_and(|journal| !journal.is_profile_writer()) {
            return Err(Error::Configuration);
        }
        let clock = self.operation_clock.clone();
        let now = || if clock.is_some() { operation_seconds(&clock) } else { trusted_now() };
        if !identifier(id)
            || !identifier(request_id)
            || expected_revision < 0
            || expected_revision == i64::MAX
            || fresh_until <= now()?
            || fresh_until > 9_007_199_254_740_991
            || operator.tenants.is_empty()
        {
            return Err(Error::Configuration);
        }
        configuration.policy()?;
        KeySet::from_jwks(jwks)?;
        let issuer = configuration.issuer.clone();
        let configuration =
            serde_json::to_string(configuration).map_err(|_| Error::Configuration)?;
        let jwks = std::str::from_utf8(jwks).map_err(|_| Error::Configuration)?;
        let fingerprint = self.fingerprint();
        fence_operation(&clock, fresh_until)?;
        let owner = self.journal_owner()?;
        let mut tx = sql(self.client.transaction())?;
        let capture = journal::capture(owner, &mut tx)?;
        let lock = if capture.is_some() {
            "SELECT * FROM vrx_identity.profiles WHERE profile_id=$1 FOR UPDATE"
        } else {
            "SELECT * FROM vrx_identity.lock_profile($1)"
        };
        let row = sql(tx.query_opt(lock, &[&id]))?;
        match row {
            None if expected_revision == 0 => {
                sql(tx.execute(
                    "INSERT INTO vrx_identity.profiles VALUES($1,1,'active',$2,$3,$4,$5,$6)",
                    &[
                        &id,
                        &(fresh_until as i64),
                        &configuration,
                        &jwks,
                        &fingerprint,
                        &issuer,
                    ],
                ))?;
            }
            Some(row)
                if row.get::<_, i64>("revision") == expected_revision
                    && row.get::<_, &str>("replay_key_fingerprint") == fingerprint
                    && row.get::<_, &str>("issuer") == issuer =>
            {
                sql(tx.execute("UPDATE vrx_identity.profiles SET revision=revision+1,status='active',fresh_until=$2,configuration=$3,jwks=$4 WHERE profile_id=$1", &[&id,&(fresh_until as i64),&configuration,&jwks]))?;
            }
            _ => return Err(Error::Conflict),
        }
        let event = fresh_id()?;
        sql(tx.execute(
            "INSERT INTO vrx_identity.profile_events VALUES($1,$2,$3,$4,$5,$6)",
            &[
                &event,
                &id,
                &(expected_revision + 1),
                &operator.id,
                &request_id,
                &(now()? as i64),
            ],
        ))?;
        let prepared = capture.map(|capture| capture.prepare_with_required_changes(&mut tx, true)).transpose()?;
        if clock.is_some() && now()? >= fresh_until {
            return Err(Error::Time);
        }
        sql(tx.commit())?;
        journal::acknowledge(prepared)
    }
    pub fn enroll(
        &mut self,
        operator: &Operator,
        request: &Value,
        request_id: &str,
    ) -> Result<Value> {
        veraxiv_contracts::validate("identity-enrollment", request).map_err(|_| Error::Claims)?;
        let t = text(request, "tenant_id", 128)?;
        operator.permits(t)?;
        let organization = &request["organization"];
        let owner = &request["owner"];
        let principal = &request["principal"];
        let agent = &request["agent"];
        let instance = &request["instance"];
        let b = &request["binding"];
        for value in [organization, owner, principal, agent, instance, b] {
            if value["tenant_id"] != t
                || value["organization_id"] != organization["organization_id"]
                || value["status"] != "active"
            {
                return Err(Error::Claims);
            }
        }
        if !matches!(owner["principal_type"].as_str(), Some("human" | "service"))
            || principal["principal_type"] != "agent"
            || agent["owner_principal_id"] != owner["principal_id"]
            || instance["agent_id"] != agent["agent_id"]
            || instance["principal_id"] != principal["principal_id"]
            || b["agent_id"] != agent["agent_id"]
            || b["principal_id"] != principal["principal_id"]
            || b["instance_id"] != instance["instance_id"]
        {
            return Err(Error::Claims);
        }
        let org = text(organization, "organization_id", 128)?;
        let oid = text(owner, "principal_id", 128)?;
        let pid = text(principal, "principal_id", 128)?;
        let aid = text(agent, "agent_id", 128)?;
        let iid = text(instance, "instance_id", 128)?;
        let bid = text(b, "binding_id", 128)?;
        if oid == pid {
            return Err(Error::Claims);
        }
        let created = epoch(instance, "created_at")?;
        let expires = epoch(instance, "expires_at")?;
        let not_before = epoch(b, "not_before")?;
        let binding_exp = epoch(b, "expires_at")?;
        if created < 0
            || created >= expires
            || not_before < created
            || not_before >= binding_exp
            || binding_exp > expires
            || expires <= self.current_operation_seconds()? as i64
        {
            return Err(Error::Time);
        }
        let expected = date(request, "expected_generation")? as i64;
        let key = text(request, "idempotency_key", 128)?;
        let digest = format!(
            "{:x}",
            Sha256::digest(veraxiv_crypto::canonicalize_value(request).map_err(|_| Error::Json)?)
        );
        let journal_owner = self.administration_journal_owner(t)?;
        let mut tx = sql(self.client.transaction())?;
        let capture = journal::capture(journal_owner, &mut tx)?;
        sql(tx.query_one("SELECT set_config('veraxiv.tenant_id',$1,true)", &[&t]))?;
        let existing = sql(tx.query_opt("SELECT * FROM vrx_identity.lock_tenant($1)", &[&t]))?;
        if existing.is_none() {
            if operator.human.is_some() { return Err(Error::Forbidden); }
            if expected != 0 {
                return Err(Error::Conflict);
            }
            sql(tx.execute(
                "INSERT INTO vrx_identity.tenants(tenant_id) VALUES($1)",
                &[&t],
            ))?;
        }
        let row = tenant(&mut tx, t)?;
        active(&row)?;
        operator.fence(&mut tx, t, "enroll", &digest)?;
        if operator.human.is_some() && (oid != operator.id || owner["principal_type"] != "human") {
            return Err(Error::Forbidden);
        }
        if operator.human.is_some() {
            let current_owner = sql(tx.query_opt("SELECT organization_id FROM vrx_identity.principals WHERE tenant_id=$1 AND principal_id=$2 AND principal_type='human' AND status='active'", &[&t,&oid]))?.ok_or(Error::Forbidden)?;
            if current_owner.get::<_, &str>(0) != org { return Err(Error::Forbidden); }
        }
        if let Some(result) = idempotent(&mut tx, t, &operator.id, "enroll", key, &digest)? {
            operator.deadline()?;
            let prepared = journal::prepare(capture, &mut tx)?;
            operator.deadline()?;
            sql(tx.commit())?;
            journal::acknowledge(prepared)?;
            return Ok(result);
        }
        if existing.is_some() && row.get::<_, i64>("identity_generation") != expected {
            return Err(Error::Conflict);
        }
        // Persistent identities can be reused for a new ephemeral run only if
        // their immutable attributes exactly match. No ON CONFLICT reassignment.
        sql(tx.execute("INSERT INTO vrx_identity.organizations(tenant_id,organization_id) VALUES($1,$2) ON CONFLICT DO NOTHING", &[&t,&org]))?;
        let organization_row=sql(tx.query_one("SELECT status FROM vrx_identity.organizations WHERE tenant_id=$1 AND organization_id=$2", &[&t,&org]))?;
        active(&organization_row)?;
        for (value, id) in [(owner, oid), (principal, pid)] {
            let kind = text(value, "principal_type", 16)?;
            sql(tx.execute("INSERT INTO vrx_identity.principals(tenant_id,organization_id,principal_id,principal_type) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING", &[&t,&org,&id,&kind]))?;
            let row=sql(tx.query_one("SELECT organization_id,principal_type,status FROM vrx_identity.principals WHERE tenant_id=$1 AND principal_id=$2", &[&t,&id]))?;
            active(&row)?;
            if row.get::<_, &str>("organization_id") != org
                || row.get::<_, &str>("principal_type") != kind
            {
                return Err(Error::Conflict);
            }
        }
        let runtime = text(agent, "runtime_type", 32)?;
        let domain = text(agent, "trust_domain", 128)?;
        sql(tx.execute("INSERT INTO vrx_identity.agents(tenant_id,organization_id,agent_id,owner_principal_id,runtime_type,trust_domain) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING", &[&t,&org,&aid,&oid,&runtime,&domain]))?;
        let a = sql(tx.query_one(
            "SELECT * FROM vrx_identity.agents WHERE tenant_id=$1 AND agent_id=$2",
            &[&t, &aid],
        ))?;
        active(&a)?;
        if a.get::<_, &str>("organization_id") != org
            || a.get::<_, &str>("owner_principal_id") != oid
            || a.get::<_, &str>("runtime_type") != runtime
            || a.get::<_, &str>("trust_domain") != domain
        {
            return Err(Error::Conflict);
        }
        sql(tx.execute("INSERT INTO vrx_identity.agent_principal_links VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING", &[&t,&org,&aid,&pid]))?;
        let link=sql(tx.query_one("SELECT principal_id FROM vrx_identity.agent_principal_links WHERE tenant_id=$1 AND agent_id=$2", &[&t,&aid]))?;
        if link.get::<_, &str>(0) != pid {
            return Err(Error::Conflict);
        }
        sql(tx.execute("INSERT INTO vrx_identity.agent_instances(tenant_id,organization_id,agent_id,principal_id,instance_id,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7)", &[&t,&org,&aid,&pid,&iid,&created,&expires]))?;
        let issuer = text(b, "issuer", 2048)?;
        let subject = text(b, "subject", 2048)?;
        let run = text(b, "external_run_id", 128)?;
        let audience = text(b, "audience", 2048)?;
        sql(tx.execute("INSERT INTO vrx_identity.workload_bindings(tenant_id,organization_id,agent_id,principal_id,instance_id,binding_id,issuer,subject,external_run_id,audience,purpose,not_before,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'workload',$11,$12)", &[&t,&org,&aid,&pid,&iid,&bid,&issuer,&subject,&run,&audience,&not_before,&binding_exp]))?;
        sql(tx.execute(
            "SELECT vrx_identity_private.enroll_index($1,$2,$3,$4,'workload',$5,$6)",
            &[&issuer, &subject, &run, &audience, &t, &bid],
        ))?;
        let generation = row.get::<_, i64>("identity_generation") + 1;
        sql(tx.execute("UPDATE vrx_identity.tenants SET identity_generation=$2,version=version+1 WHERE tenant_id=$1", &[&t,&generation]))?;
        let event = audit(
            &mut tx,
            t,
            &operator.id,
            bid,
            1,
            generation,
            "enroll",
            request_id,
        )?;
        let result = json!({"schema_version":"1.0","tenant_id":t,"event_id":event,"identity_generation":generation,"binding_id":bid,"instance_id":iid});
        remember(&mut tx, t, &operator.id, "enroll", key, &digest, &result)?;
        operator.deadline()?;
        let prepared = journal::prepare(capture, &mut tx)?;
        operator.deadline()?;
        sql(tx.commit())?;
        journal::acknowledge(prepared)?;
        Ok(result)
    }
    pub fn revoke(
        &mut self,
        operator: &Operator,
        request: &Value,
        request_id: &str,
    ) -> Result<Value> {
        veraxiv_contracts::validate("identity-revocation-request", request)
            .map_err(|_| Error::Claims)?;
        let t = text(request, "tenant_id", 128)?;
        operator.permits(t)?;
        let kind = text(request, "target_kind", 32)?;
        let id = text(request, "target_id", 128)?;
        let expected = date(request, "expected_version")? as i64;
        let key = text(request, "idempotency_key", 128)?;
        let digest = format!(
            "{:x}",
            Sha256::digest(veraxiv_crypto::canonicalize_value(request).map_err(|_| Error::Json)?)
        );
        let (table, column) = match kind {
            "tenant" => ("tenants", "tenant_id"),
            "principal" => ("principals", "principal_id"),
            "agent" => ("agents", "agent_id"),
            "instance" => ("agent_instances", "instance_id"),
            "binding" => ("workload_bindings", "binding_id"),
            "credential" => ("identity_credentials", "credential_id"),
            _ => return Err(Error::Claims),
        };
        let journal_owner = self.administration_journal_owner(t)?;
        let mut tx = sql(self.client.transaction())?;
        let capture = journal::capture(journal_owner, &mut tx)?;
        let tenant = tenant(&mut tx, t)?;
        active(&tenant)?;
        operator.fence(&mut tx, t, "revoke", &digest)?;
        if operator.human.is_some() {
            let owned = match kind {
                "agent" => sql(tx.query_opt("SELECT agent_id FROM vrx_identity.agents WHERE tenant_id=$1 AND agent_id=$2 AND owner_principal_id=$3 FOR UPDATE", &[&t,&id,&operator.id]))?,
                "instance" => sql(tx.query_opt("SELECT i.instance_id FROM vrx_identity.agent_instances i JOIN vrx_identity.agents a USING(tenant_id,agent_id) WHERE i.tenant_id=$1 AND i.instance_id=$2 AND a.owner_principal_id=$3 FOR UPDATE OF i,a", &[&t,&id,&operator.id]))?,
                _ => return Err(Error::Forbidden),
            };
            if owned.is_none() { return Err(Error::Forbidden); }
        }
        if let Some(result) = idempotent(&mut tx, t, &operator.id, "revoke", key, &digest)? {
            operator.deadline()?;
            let prepared = journal::prepare(capture, &mut tx)?;
            operator.deadline()?;
            sql(tx.commit())?;
            journal::acknowledge(prepared)?;
            return Ok(result);
        }
        active(&tenant)?;
        let generation_assignment = if kind == "tenant" {
            ",identity_generation=identity_generation+1"
        } else {
            ""
        };
        let query = format!(
            "UPDATE vrx_identity.{table} SET status='revoked',version=version+1{generation_assignment} WHERE tenant_id=$1 AND {column}=$2 AND version=$3 AND status <> 'revoked' RETURNING version"
        );
        let row = sql(tx.query_opt(&query, &[&t, &id, &expected]))?.ok_or(Error::NotFound)?;
        let version: i64 = row.get(0);
        let generation = tenant.get::<_, i64>("identity_generation") + 1;
        // Tenant revocation already bumped its version; generation remains in
        // that same update, avoiding a second terminal-state trigger update.
        if kind != "tenant" {
            sql(tx.execute("UPDATE vrx_identity.tenants SET identity_generation=$2,version=version+1 WHERE tenant_id=$1", &[&t,&generation]))?;
        }
        let event = audit(
            &mut tx,
            t,
            &operator.id,
            id,
            version,
            generation,
            "revoke",
            request_id,
        )?;
        let result = json!({"schema_version":"1.0","tenant_id":t,"event_id":event,"target_kind":kind,"target_id":id,"version":version,"identity_generation":generation});
        remember(&mut tx, t, &operator.id, "revoke", key, &digest, &result)?;
        operator.deadline()?;
        let prepared = journal::prepare(capture, &mut tx)?;
        operator.deadline()?;
        sql(tx.commit())?;
        journal::acknowledge(prepared)?;
        Ok(result)
    }
    /// First-owner root requires both the configured private peer and original
    /// body-bound fresh MFA. This result is evidence, not a wire permission.
    #[allow(clippy::too_many_arguments)]
    pub fn bootstrap_console_root(&mut self,operator:&Operator,proof:crate::human_admin::VerifiedHuman,body:&Value,signer:&veraxiv_crypto::console_root_witness::WitnessSigner,keys:&[veraxiv_crypto::TrustedKey],p256:bool,request_id:&str)->Result<Value>{
        if operator.human.is_some()||proof.operation!="bootstrap-console-root"{return Err(Error::Forbidden);}
        let raw=veraxiv_crypto::canonicalize_value(body).map_err(|_|Error::Json)?;
        let request=veraxiv_crypto::console_root_witness::parse_request(&raw).map_err(|_|Error::Claims)?;
        operator.permits(&request.tenant_id)?;
        let request_digest=veraxiv_crypto::raw_digest(&raw);
        if proof.request_digest!=request_digest||trusted_now()?>=proof.valid_until{return Err(Error::Time);}
        let mut mac=Hmac::<Sha256>::new_from_slice(&self.replay_key).map_err(|_|Error::Configuration)?;
        mac.update(b"veraxiv-console-root-token-v1\0");mac.update(&veraxiv_crypto::canonicalize_value(&json!([proof.issuer,proof.jti])).map_err(|_|Error::Json)?);
        let token_tag=format!("sha256:{}",mac.finalize().into_bytes().iter().map(|byte|format!("{byte:02x}")).collect::<String>());
        self.legacy_transaction_allowed()?;
        let mut tx=sql(self.client.transaction())?;
        let current=tenant(&mut tx,&request.tenant_id)?;active(&current)?;
        let principal=sql(tx.query_opt("SELECT p.organization_id FROM vrx_identity.principals p JOIN vrx_identity.organizations o USING(tenant_id,organization_id) WHERE p.tenant_id=$1 AND p.principal_id=$2 AND p.principal_type='human' AND p.status='active' AND o.status='active' FOR SHARE OF p,o",&[&request.tenant_id,&request.principal_id]))?.ok_or(Error::Forbidden)?;
        let organization:String=principal.get(0);
        let hex=request_digest.strip_prefix("sha256:").ok_or(Error::Claims)?;
        if let Some(prior)=idempotent(&mut tx,&request.tenant_id,&operator.id,"bootstrap-console-root",&request.idempotency_key,hex)?{
            let bytes=veraxiv_crypto::canonicalize_value(&prior["witness"]).map_err(|_|Error::Trust)?;
            let witness=veraxiv_crypto::console_root_witness::verify(&bytes,&request.tenant_id,keys,p256).map_err(|_|Error::Trust)?;
            if witness.principal_id!=request.principal_id||witness.organization_id!=organization||witness.identity_issuer!=proof.issuer||witness.identity_subject!=proof.subject||witness.request_digest!=request_digest{return Err(Error::Forbidden);}
            if trusted_now()?>=proof.valid_until{return Err(Error::Time);}sql(tx.commit())?;return Ok(prior);
        }
        let generation=current.get::<_,i64>("identity_generation");
        if u64::try_from(generation).map_err(|_|Error::Storage)?!=request.expected_generation{return Err(Error::Conflict);}
        let now=trusted_now()?;if now>=proof.valid_until{return Err(Error::Time);}
        let key=signer.trusted_key();
        let event=audit(&mut tx,&request.tenant_id,&operator.id,&request.principal_id,1,generation+1,"bootstrap-console-root",request_id)?;
        let witness=veraxiv_crypto::console_root_witness::Witness{schema_version:"1.0".into(),kind:veraxiv_crypto::console_root_witness::KIND.into(),tenant_id:request.tenant_id.clone(),issuer:key.issuer.clone(),key_id:key.key_id.clone(),algorithm:key.algorithm,issued_at:instant(now)?,event_id:event.clone(),principal_id:request.principal_id.clone(),organization_id:organization.clone(),identity_issuer:proof.issuer.clone(),identity_subject:proof.subject.clone(),roles:veraxiv_crypto::console_root_witness::ROLES.iter().map(|role|role.to_string()).collect(),previous_generation:request.expected_generation,identity_generation:request.expected_generation+1,request_digest:request_digest.clone(),authentication_time:instant(proof.authentication_time)?,authentication_valid_until:instant(proof.valid_until)?,authentication_tag:token_tag.clone(),request};
        let signed=signer.sign(&witness,chrono::DateTime::from_timestamp(i64::try_from(now).map_err(|_|Error::Time)?,0).ok_or(Error::Time)?).map_err(|_|Error::Trust)?;
        veraxiv_crypto::console_root_witness::verify(&signed,&witness.tenant_id,keys,p256).map_err(|_|Error::Trust)?;
        let signed_text=std::str::from_utf8(&signed).map_err(|_|Error::Json)?;
        sql(tx.query_one("SELECT vrx_control.commit_console_bootstrap_root($1,$2,$3,$4,$5,$6,$7,$8)",&[&witness.tenant_id,&witness.principal_id,&organization,&proof.issuer,&proof.subject,&generation,&signed_text,&token_tag]))?;
        sql(tx.execute("UPDATE vrx_identity.tenants SET identity_generation=identity_generation+1,version=version+1 WHERE tenant_id=$1",&[&witness.tenant_id]))?;
        let envelope=veraxiv_crypto::parse(&signed).map_err(|_|Error::Json)?;
        let result=json!({"schema_version":"1.0","tenant_id":witness.tenant_id,"principal_id":witness.principal_id,"event_id":event,"status":"ROOT_RECORDED","witness":envelope});
        remember(&mut tx,&witness.tenant_id,&operator.id,"bootstrap-console-root",&witness.request.idempotency_key,hex,&result)?;
        if trusted_now()?>=proof.valid_until{return Err(Error::Time);}sql(tx.commit())?;Ok(result)
    }
    /// Directory bootstrap only: never creates a workload or console authority.
    pub fn bootstrap_organization(&mut self, operator:&Operator, body:&Value, request_id:&str)->Result<Value>{
        if operator.human.is_some(){return Err(Error::Forbidden);}
        let request=veraxiv_crypto::organization_lifecycle::bootstrap_request(body).map_err(|_|Error::Claims)?;
        operator.permits(&request.tenant_id)?;
        let digest=format!("{:x}",Sha256::digest(veraxiv_crypto::canonicalize_value(body).map_err(|_|Error::Json)?));
        let journal_owner = self.administration_journal_owner(&request.tenant_id)?;
        let mut tx = sql(self.client.transaction())?;
        let capture = journal::capture(journal_owner, &mut tx)?;

        sql(tx.query_one("SELECT set_config('veraxiv.tenant_id',$1,true)",&[&request.tenant_id]))?;
        sql(tx.query_one("SELECT pg_advisory_xact_lock(hashtextextended($1,0))",&[&format!("organization-bootstrap:{}",request.tenant_id)]))?;
        let existing=sql(tx.query_opt("SELECT * FROM vrx_identity.lock_tenant($1)",&[&request.tenant_id]))?;
        if existing.is_none(){
            if request.expected_generation!=0{return Err(Error::Conflict);}
            sql(tx.execute("INSERT INTO vrx_identity.tenants(tenant_id) VALUES($1)",&[&request.tenant_id]))?;
        }
        let current=tenant(&mut tx,&request.tenant_id)?;active(&current)?;
        if let Some(result)=idempotent(&mut tx,&request.tenant_id,&operator.id,"bootstrap-organization",&request.idempotency_key,&digest)?{
            veraxiv_crypto::organization_lifecycle::bootstrap_result(&result,&request).map_err(|_|Error::Storage)?;
            let prepared = journal::prepare(capture, &mut tx)?;
            sql(tx.commit())?;
            journal::acknowledge(prepared)?;
            return Ok(result);
        }
        let generation=current.get::<_,i64>("identity_generation");
        if existing.is_some()&&u64::try_from(generation).map_err(|_|Error::Storage)?!=request.expected_generation{return Err(Error::Conflict);}
        if sql(tx.query_opt("SELECT 1 FROM vrx_identity.organizations WHERE tenant_id=$1 AND organization_id=$2",&[&request.tenant_id,&request.organization_id]))?.is_some()
            || sql(tx.query_opt("SELECT 1 FROM vrx_identity.principals WHERE tenant_id=$1 AND principal_id=$2",&[&request.tenant_id,&request.principal_id]))?.is_some(){return Err(Error::Conflict);}
        sql(tx.execute("INSERT INTO vrx_identity.organizations(tenant_id,organization_id) VALUES($1,$2)",&[&request.tenant_id,&request.organization_id]))?;
        sql(tx.execute("INSERT INTO vrx_identity.principals(tenant_id,organization_id,principal_id,principal_type) VALUES($1,$2,$3,'human')",&[&request.tenant_id,&request.organization_id,&request.principal_id]))?;
        let next=generation.checked_add(1).filter(|value|*value<=9007199254740991).ok_or(Error::Limit)?;
        sql(tx.execute("UPDATE vrx_identity.tenants SET identity_generation=$2,version=version+1 WHERE tenant_id=$1",&[&request.tenant_id,&next]))?;
        let event=audit(&mut tx,&request.tenant_id,&operator.id,&request.organization_id,1,next,"bootstrap-organization",request_id)?;
        let result=json!({"schema_version":"1.0","tenant_id":request.tenant_id,"organization_id":request.organization_id,"principal_id":request.principal_id,"organization_version":1,"principal_version":1,"event_id":event,"identity_generation":next,"console_access":"NOT_GRANTED","workload_authority":"NOT_GRANTED"});
        veraxiv_crypto::organization_lifecycle::bootstrap_result(&result,&request).map_err(|_|Error::Storage)?;
        remember(&mut tx,&request.tenant_id,&operator.id,"bootstrap-organization",&request.idempotency_key,&digest,&result)?;
        let prepared = capture
            .map(|capture| capture.prepare_with_required_changes(&mut tx, true))
            .transpose()?;
        sql(tx.commit())?;
        journal::acknowledge(prepared)?;
        Ok(result)
    }
    /// Private configured operator only. Retiring an organization also revokes
    /// its principals so console/role consumers cannot retain human access.
    /// No record is reactivated; tenant generation fences all current grants.
    pub fn retire_organization(&mut self,operator:&Operator,body:&Value,request_id:&str)->Result<Value>{
        if operator.human.is_some(){return Err(Error::Forbidden);}
        let request=veraxiv_crypto::organization_lifecycle::request(body).map_err(|_|Error::Claims)?;
        operator.permits(&request.tenant_id)?;
        let digest=format!("{:x}",Sha256::digest(veraxiv_crypto::canonicalize_value(body).map_err(|_|Error::Json)?));
        let journal_owner = self.administration_journal_owner(&request.tenant_id)?;
        let mut tx = sql(self.client.transaction())?;
        let capture = journal::capture(journal_owner, &mut tx)?;

        let current=tenant(&mut tx,&request.tenant_id)?;active(&current)?;
        operator.fence(&mut tx,&request.tenant_id,"retire-organization",&digest)?;
        if let Some(result)=idempotent(&mut tx,&request.tenant_id,&operator.id,"retire-organization",&request.idempotency_key,&digest)?{
            veraxiv_crypto::organization_lifecycle::result(&result,&request.tenant_id,&request.organization_id).map_err(|_|Error::Storage)?;
            operator.deadline()?;
            let prepared = journal::prepare(capture, &mut tx)?;
            operator.deadline()?;
            sql(tx.commit())?;
            journal::acknowledge(prepared)?;
            return Ok(result);
        }
        let expected=i64::try_from(request.expected_version).map_err(|_|Error::Claims)?;
        let row=sql(tx.query_opt("UPDATE vrx_identity.organizations SET status='revoked',version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND version=$3 AND status<>'revoked' RETURNING version",
            &[&request.tenant_id,&request.organization_id,&expected]))?.ok_or(Error::Conflict)?;
        let version:i64=row.get(0);
        let revoked=sql(tx.execute("UPDATE vrx_identity.principals SET status='revoked',version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND status IN ('active','suspended')",&[&request.tenant_id,&request.organization_id]))?;
        let generation=current.get::<_,i64>("identity_generation").checked_add(1).ok_or(Error::Limit)?;
        sql(tx.execute("UPDATE vrx_identity.tenants SET identity_generation=$2,version=version+1 WHERE tenant_id=$1",&[&request.tenant_id,&generation]))?;
        let event=audit(&mut tx,&request.tenant_id,&operator.id,&request.organization_id,version,generation,"retire-organization",request_id)?;
        let result=json!({"schema_version":"1.0","tenant_id":request.tenant_id,"organization_id":request.organization_id,"status":"REVOKED","event_id":event,
            "version":version,"identity_generation":generation,"revoked_principals":revoked});
        veraxiv_crypto::organization_lifecycle::result(&result,&request.tenant_id,&request.organization_id).map_err(|_|Error::Storage)?;
        remember(&mut tx,&request.tenant_id,&operator.id,"retire-organization",&request.idempotency_key,&digest,&result)?;
        operator.deadline()?;
        let prepared = capture
            .map(|capture| capture.prepare_with_required_changes(&mut tx, true))
            .transpose()?;
        operator.deadline()?;
        sql(tx.commit())?;
        journal::acknowledge(prepared)?;
        Ok(result)
    }
    /// Public original-human capability. Private operator retirement is separate;
    /// absent signing/history cannot downgrade this administrative result.
    pub fn retire_organization_human(&mut self,operator:&Operator,body:&Value,signer:&veraxiv_crypto::organization_retirement_witness::WitnessSigner,history:&[veraxiv_crypto::TrustedKey],p256:bool,request_id:&str)->Result<Value>{
        let fence=operator.human.as_ref().ok_or(Error::Forbidden)?;
        let request=veraxiv_crypto::organization_lifecycle::request(body).map_err(|_|Error::Claims)?;
        operator.permits(&request.tenant_id)?;
        let raw=veraxiv_crypto::canonicalize_value(body).map_err(|_|Error::Json)?;
        let digest=format!("{:x}",Sha256::digest(&raw));
        let operation_clock = self.operation_clock.clone();
        let journal_owner = self.administration_journal_owner(&request.tenant_id)?;
        let mut tx = sql(self.client.transaction())?;
        let capture = journal::capture(journal_owner, &mut tx)?;
        let current=tenant(&mut tx,&request.tenant_id)?;active(&current)?;
        operator.fence(&mut tx,&request.tenant_id,"retire-organization",&digest)?;
        if let Some(result)=idempotent(&mut tx,&request.tenant_id,&operator.id,"retire-organization",&request.idempotency_key,&digest)?{
            let bytes=veraxiv_crypto::canonicalize_value(result.get("witness").ok_or(Error::Trust)?).map_err(|_|Error::Trust)?;
            let witness=veraxiv_crypto::organization_retirement_witness::verify(&bytes,&request.tenant_id,history,p256).map_err(|_|Error::Trust)?;
            if witness.actor_principal_id!=operator.id||witness.request_digest!=format!("sha256:{digest}")||witness.actor_identity_issuer!=fence.proof.issuer||witness.actor_identity_subject!=fence.proof.subject||result["witness_digest"]!=veraxiv_crypto::raw_digest(&bytes){return Err(Error::Trust);}
            operator.deadline()?;
            let prepared = journal::prepare(capture, &mut tx)?;
            operator.deadline()?;
            sql(tx.commit())?;
            journal::acknowledge(prepared)?;
            return Ok(result);
        }
        let expected=i64::try_from(request.expected_version).map_err(|_|Error::Claims)?;
        let row=sql(tx.query_opt("UPDATE vrx_identity.organizations SET status='revoked',version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND version=$3 AND status<>'revoked' RETURNING version",&[&request.tenant_id,&request.organization_id,&expected]))?.ok_or(Error::Conflict)?;
        let version:i64=row.get(0);
        let revoked=sql(tx.execute("UPDATE vrx_identity.principals SET status='revoked',version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND status IN ('active','suspended')",&[&request.tenant_id,&request.organization_id]))?;
        let previous:i64=current.get("identity_generation");let generation=previous.checked_add(1).ok_or(Error::Limit)?;
        sql(tx.execute("UPDATE vrx_identity.tenants SET identity_generation=$2,version=version+1 WHERE tenant_id=$1",&[&request.tenant_id,&generation]))?;
        let event=audit(&mut tx,&request.tenant_id,&operator.id,&request.organization_id,version,generation,"retire-organization",request_id)?;
        let issued = operation_seconds(&operation_clock)?;
        let now=chrono::DateTime::from_timestamp(i64::try_from(issued).map_err(|_|Error::Time)?,0).ok_or(Error::Time)?;
        let key=signer.trusted_key();let witness=veraxiv_crypto::organization_retirement_witness::Witness{schema_version:"1.0".into(),kind:veraxiv_crypto::organization_retirement_witness::KIND.into(),tenant_id:request.tenant_id.clone(),issuer:key.issuer.clone(),key_id:key.key_id.clone(),algorithm:key.algorithm,issued_at:instant(issued)?,event_id:event.clone(),actor_principal_id:operator.id.clone(),actor_identity_issuer:fence.proof.issuer.clone(),actor_identity_subject:fence.proof.subject.clone(),organization_id:request.organization_id.clone(),operation:"RETIRE".into(),previous_version:request.expected_version,version:u64::try_from(version).map_err(|_|Error::Limit)?,previous_generation:u64::try_from(previous).map_err(|_|Error::Limit)?,identity_generation:u64::try_from(generation).map_err(|_|Error::Limit)?,revoked_principals:revoked,request_digest:format!("sha256:{digest}"),authentication_time:instant(fence.proof.authentication_time)?,authentication_valid_until:instant(fence.proof.valid_until)?,authentication_tag:format!("sha256:{}",fence.replay_tag),request:body.clone(),workload_authority:"NONE".into()};
        let envelope=signer.sign(&witness,now).map_err(|_|Error::Trust)?;
        veraxiv_crypto::organization_retirement_witness::verify(&envelope,&request.tenant_id,history,p256).map_err(|_|Error::Trust)?;
        let witness_digest=veraxiv_crypto::raw_digest(&envelope);let encoded=std::str::from_utf8(&envelope).map_err(|_|Error::Json)?;
        sql(tx.execute("INSERT INTO vrx_identity.organization_retirement_statements(tenant_id,event_id,organization_id,request_digest,witness_digest,witness) VALUES($1,$2,$3,$4,$5,$6::text::jsonb)",&[&request.tenant_id,&event,&request.organization_id,&witness.request_digest,&witness_digest,&encoded]))?;
        let result=json!({"schema_version":"1.0","tenant_id":request.tenant_id,"organization_id":request.organization_id,"status":"REVOKED","event_id":event,"version":version,"identity_generation":generation,"revoked_principals":revoked,"witness":veraxiv_crypto::parse(&envelope).map_err(|_|Error::Json)?,"witness_digest":witness_digest});
        remember(&mut tx,&request.tenant_id,&operator.id,"retire-organization",&request.idempotency_key,&digest,&result)?;
        operator.deadline()?;
        let prepared = capture
            .map(|capture| capture.prepare_with_required_changes(&mut tx, true))
            .transpose()?;
        operator.deadline()?;
        sql(tx.commit())?;
        journal::acknowledge(prepared)?;
        Ok(result)
    }
    /// Revoke a cryptographically verified assertion before first presentation.
    /// Exact signed enrollment lookup scopes this tombstone to the operator's
    /// tenants. Raw JWT bytes never enter persistence, responses or audit.
    pub fn revoke_assertion(
        &mut self,
        operator: &Operator,
        profile_id: &str,
        token: &str,
        hints: &Value,
        request_id: &str,
        uncertainty: u64,
    ) -> Result<Value> {
        veraxiv_contracts::validate("identity-credential-revocation", hints)
            .map_err(|_| Error::Claims)?;
        if operator.human.is_some() { return Err(Error::Forbidden); }
        let snapshot = sql(self.client.query_opt(
            "SELECT * FROM vrx_identity.profiles WHERE profile_id=$1",
            &[&profile_id],
        ))?
        .ok_or(Error::Trust)?;
        active(&snapshot)?;
        let config: ProfileConfiguration = serde_json::from_str(snapshot.get("configuration"))
            .map_err(|_| Error::Configuration)?;
        if config.issuer != snapshot.get::<_, &str>("issuer")
            || snapshot.get::<_, &str>("replay_key_fingerprint") != self.fingerprint()
        {
            return Err(Error::Trust);
        }
        let verified = KeySet::from_jwks(snapshot.get::<_, &str>("jwks").as_bytes())?.verify(
            token,
            &config.policy()?,
            trusted_now()?,
            uncertainty,
        )?;
        let claims = verified.claims();
        let subject = text(claims, "sub", 2048)?;
        let run = text(claims, &config.run_claim, 128)?;
        let digest = self.replay_digest(&config.issuer, text(claims, "jti", 128)?);
        let operation_key = text(hints, "idempotency_key", 128)?;
        let operation_digest = format!(
            "{:x}",
            Sha256::digest(
                veraxiv_crypto::canonicalize_value(
                    &json!({"credential_id":digest,"request":hints})
                )
                .map_err(|_| Error::Json)?
            )
        );
        let expected = date(hints, "expected_version")? as i64;
        let revision: i64 = snapshot.get("revision");
        self.legacy_transaction_allowed()?;
        let mut tx = sql(self.client.transaction())?;
        let p = sql(tx.query_opt(
            "SELECT * FROM vrx_identity.lock_profile($1)",
            &[&profile_id],
        ))?
        .ok_or(Error::Trust)?;
        active(&p)?;
        if p.get::<_, i64>("revision") != revision
            || p.get::<_, &str>("replay_key_fingerprint")
                != snapshot.get::<_, &str>("replay_key_fingerprint")
        {
            return Err(Error::Trust);
        }
        let resolved = sql(tx.query_opt(
            "SELECT * FROM vrx_identity_private.resolve_binding($1,$2,$3,$4,'workload')",
            &[&config.issuer, &subject, &run, &config.audience],
        ))?
        .ok_or(Error::NotFound)?;
        let t: String = resolved.get("tenant_id");
        let bid: String = resolved.get("binding_id");
        operator.permits(&t)?;
        let tenant = tenant(&mut tx, &t)?;
        if let Some(result) = idempotent(
            &mut tx,
            &t,
            &operator.id,
            "revoke-assertion",
            operation_key,
            &operation_digest,
        )? {
            sql(tx.commit())?;
            return Ok(result);
        }
        active(&tenant)?;
        let now = trusted_now()?;
        let b = binding(&mut tx, &t, &bid, now)?;
        let expiry = date(claims, "exp")?;
        let credential=sql(tx.query_opt("SELECT version,status,binding_id FROM vrx_identity.identity_credentials WHERE tenant_id=$1 AND credential_id=$2", &[&t,&digest]))?;
        if credential
            .as_ref()
            .map_or(0, |r| r.get::<_, i64>("version"))
            != expected
            || credential.as_ref().is_some_and(|r| {
                r.get::<_, &str>("status") == "revoked" || r.get::<_, &str>("binding_id") != bid
            })
        {
            return Err(Error::Conflict);
        }
        if now >= expiry || now >= p.get::<_, i64>("fresh_until") as u64 {
            return Err(Error::Time);
        }
        for (field, expected) in [
            ("tenant_id", t.as_str()),
            ("organization_id", b.get::<_, &str>("organization_id")),
            ("principal_id", b.get::<_, &str>("principal_id")),
            ("agent_id", b.get::<_, &str>("agent_id")),
            ("agent_instance_id", b.get::<_, &str>("instance_id")),
        ] {
            for values in [claims, hints] {
                if let Some(v) = values.get(field)
                    && v.as_str() != Some(expected)
                {
                    return Err(Error::Unauthorized);
                }
            }
        }
        sql(tx.execute(
            "SELECT vrx_identity_private.revoke_token($1,$2,$3,$4,$5)",
            &[&digest, &t, &bid, &(expiry as i64), &request_id],
        ))?;
        sql(tx.execute("INSERT INTO vrx_identity.identity_credentials VALUES($1,$2,$3,$4,'revoked',1) ON CONFLICT(tenant_id,credential_id) DO UPDATE SET status='revoked',version=vrx_identity.identity_credentials.version+1 WHERE vrx_identity.identity_credentials.status <> 'revoked'", &[&t,&digest,&bid,&(expiry as i64)]))?;
        let generation = tenant.get::<_, i64>("identity_generation") + 1;
        sql(tx.execute("UPDATE vrx_identity.tenants SET identity_generation=$2,version=version+1 WHERE tenant_id=$1", &[&t,&generation]))?;
        let event = audit(
            &mut tx,
            &t,
            &operator.id,
            &digest,
            expected + 1,
            generation,
            "revoke",
            request_id,
        )?;
        let result = json!({"schema_version":"1.0","tenant_id":t,"event_id":event,"target_kind":"credential","target_id":digest,"version":expected+1,"identity_generation":generation});
        remember(
            &mut tx,
            &t,
            &operator.id,
            "revoke-assertion",
            operation_key,
            &operation_digest,
            &result,
        )?;
        sql(tx.commit())?;
        Ok(result)
    }
    pub fn authenticate(
        &mut self,
        profile_id: &str,
        token: &str,
        request_id: &str,
        uncertainty: u64,
    ) -> Result<AuthenticatedContext> {
        self.authenticate_inner(profile_id,token,request_id,uncertainty,false)
    }
    pub fn authenticate_runtime_configuration_read(&mut self,profile_id:&str,token:&str,request_id:&str,uncertainty:u64)->Result<RuntimeConfigurationReadContext>{
        self.authenticate_inner(profile_id,token,request_id,uncertainty,true).map(RuntimeConfigurationReadContext)
    }
    fn authenticate_inner(&mut self,profile_id:&str,token:&str,request_id:&str,uncertainty:u64,shared_runtime_read:bool)->Result<AuthenticatedContext>{
        if !identifier(profile_id) || !identifier(request_id) {
            return Err(Error::Configuration);
        }
        let operation_clock=self.operation_clock.clone();
        let owner=self.journal_owner()?;
        operation_bounds(&operation_clock)?;
        let snapshot = sql(self.client.query_opt(
            "SELECT * FROM vrx_identity.profiles WHERE profile_id=$1",
            &[&profile_id],
        ))?
        .ok_or(Error::Trust)?;
        active(&snapshot)?;
        let configuration: ProfileConfiguration =
            serde_json::from_str(snapshot.get("configuration"))
                .map_err(|_| Error::Configuration)?;
        if configuration.issuer != snapshot.get::<_, &str>("issuer") {
            return Err(Error::Trust);
        }
        let now = operation_seconds(&operation_clock)?;
        if now >= snapshot.get::<_, i64>("fresh_until") as u64
            || snapshot.get::<_, &str>("replay_key_fingerprint") != self.fingerprint()
        {
            return Err(Error::Trust);
        }
        let keys = KeySet::from_jwks(snapshot.get::<_, &str>("jwks").as_bytes())?;
        // Verify both ends: lower for not-before, upper for expiry. The
        // original pure verifier/as-of behavior is otherwise unchanged.
        if let Some(clock)=&operation_clock {
            clock.narrow_uncertainty_ms(configuration.clock_tolerance.saturating_mul(1000).min(60_000)).map_err(|_|Error::Clock)?;
        }
        let effective_uncertainty = if operation_clock.is_some() {
            let (lower,upper) = operation_bounds(&operation_clock)?;
            let width=upper.checked_sub(lower).ok_or(Error::Clock)?;
            let bound_uncertainty=u64::try_from(width).map_err(|_|Error::Clock)?.div_ceil(1000);
            let uncertainty=uncertainty.max(bound_uncertainty);
            keys.verify(token,&configuration.policy()?,u64::try_from(lower/1000).map_err(|_|Error::Time)?,uncertainty)?;
            uncertainty
        } else { uncertainty };
        let verified = keys.verify(token, &configuration.policy()?, operation_seconds(&operation_clock)?, effective_uncertainty)?;
        let claims = verified.claims();
        let subject = text(claims, "sub", 2048)?;
        let run = text(claims, &configuration.run_claim, 128)?;
        let jti = text(claims, "jti", 128)?;
        let credential_id = self.replay_digest(&configuration.issuer, jti);
        let revision: i64 = snapshot.get("revision");
        let mut tx = sql(self.client.transaction())?;
        let capture=journal::capture(owner,&mut tx)?;
        let current = sql(tx.query_opt(
            if shared_runtime_read {"SELECT * FROM vrx_identity.lock_runtime_read_profile($1)"}else{"SELECT * FROM vrx_identity.lock_profile($1)"},
            &[&profile_id],
        ))?
        .ok_or(Error::Trust)?;
        active(&current)?;
        let now = operation_seconds(&operation_clock)?;
        if current.get::<_, i64>("revision") != revision
            || now >= current.get::<_, i64>("fresh_until") as u64
        {
            return Err(Error::Trust);
        }
        let resolved = sql(tx.query_opt(
            "SELECT * FROM vrx_identity_private.resolve_binding($1,$2,$3,$4,'workload')",
            &[
                &configuration.issuer,
                &subject,
                &run,
                &configuration.audience,
            ],
        ))?
        .ok_or(Error::Unauthorized)?;
        let tenant_id: String = resolved.get("tenant_id");
        let binding_id: String = resolved.get("binding_id");
        let t = if shared_runtime_read {
            sql(tx.query_one("SELECT set_config('veraxiv.tenant_id',$1,true)",&[&tenant_id]))?;
            sql(tx.query_opt("SELECT * FROM vrx_identity.lock_runtime_read_tenant($1)",&[&tenant_id]))?.ok_or(Error::NotFound)?
        }else{tenant(&mut tx,&tenant_id)?};
        active(&t)?;
        let now = operation_seconds(&operation_clock)?;
        if now >= current.get::<_, i64>("fresh_until") as u64 {
            return Err(Error::Trust);
        }
        let b = binding(&mut tx, &tenant_id, &binding_id, now)?;
        if b.get::<_, &str>("issuer") != configuration.issuer
            || b.get::<_, &str>("subject") != subject
            || b.get::<_, &str>("external_run_id") != run
            || b.get::<_, &str>("audience") != configuration.audience
        {
            return Err(Error::Unauthorized);
        }
        let valid_until = date(claims, "exp")?
            .min(b.get::<_, i64>("expires_at") as u64)
            .min(b.get::<_, i64>("instance_expiry") as u64);
        if now >= valid_until {
            return Err(Error::Time);
        }
        let context = AuthenticatedContext {
            profile_id: profile_id.into(),
            revision,
            key_id: verified.key_id().into(),
            key_digest: verified.key_digest().into(),
            tenant_id: tenant_id.clone(),
            binding_id: binding_id.clone(),
            credential_id: credential_id.clone(),
            generation: t.get("identity_generation"),
            valid_until,
            organization_id: b.get("organization_id"),
            principal_id: b.get("principal_id"),
            agent_id: b.get("agent_id"),
            instance_id: b.get("instance_id"),
            operation_clock: operation_clock.clone(),
        };
        fence_operation(&operation_clock, valid_until.min(current.get::<_,i64>("fresh_until") as u64))?;
        // Signed identity hints are consistency checks, never authorities.
        check_hints(&context, claims, false)?;
        let consumed: bool = sql(tx.query_one(
            "SELECT vrx_identity_private.consume($1,$2,$3,$4,$5)",
            &[
                &credential_id,
                &tenant_id,
                &binding_id,
                &(date(claims, "exp")? as i64),
                &request_id,
            ],
        ))?
        .get(0);
        if !consumed {
            return Err(Error::Replay);
        }
        sql(tx.execute(
            "INSERT INTO vrx_identity.identity_credentials VALUES($1,$2,$3,$4,'active',1)",
            &[
                &tenant_id,
                &credential_id,
                &binding_id,
                &(valid_until as i64),
            ],
        ))?;
        audit(
            &mut tx,
            &tenant_id,
            &context.principal_id,
            &binding_id,
            1,
            context.generation,
            "authenticate",
            request_id,
        )?;
        fence_operation(&operation_clock, valid_until.min(current.get::<_,i64>("fresh_until") as u64))?;
        let prepared=journal::prepare(capture,&mut tx)?;
        fence_operation(&operation_clock, valid_until.min(current.get::<_,i64>("fresh_until") as u64))?;
        sql(tx.commit())?;
        journal::acknowledge(prepared)?;
        fence_operation(&operation_clock, valid_until.min(current.get::<_,i64>("fresh_until") as u64))?;
        Ok(context)
    }

    /// A protected read and its audit commit under CURRENT shared trust/tenant
    /// locks. It returns a projection, never serializes the opaque context.
    pub fn current_projection(
        &mut self,
        context: &AuthenticatedContext,
        hints: &Value,
        request_id: &str,
    ) -> Result<Value> {
        veraxiv_contracts::validate("identity-hints", hints).map_err(|_| Error::Claims)?;
        check_hints(context, hints, true)?;
        let owner=self.context_journal_owner(context)?;
        let mut tx = sql(self.client.transaction())?;
        let capture=journal::capture(owner,&mut tx)?;
        let profile = sql(tx.query_opt(
            "SELECT * FROM vrx_identity.lock_profile($1)",
            &[&context.profile_id],
        ))?
        .ok_or(Error::Trust)?;
        let now = context.now_seconds()?;
        if now >= context.valid_until {
            return Err(Error::Time);
        }
        active(&profile)?;
        if profile.get::<_, i64>("revision") != context.revision
            || now >= profile.get::<_, i64>("fresh_until") as u64
        {
            return Err(Error::Trust);
        }
        let keys = KeySet::from_jwks(profile.get::<_, &str>("jwks").as_bytes())?;
        if keys.key_digest(&context.key_id) != Some(&context.key_digest) {
            return Err(Error::Trust);
        }
        let t = tenant(&mut tx, &context.tenant_id)?;
        let now = context.now_seconds()?;
        if now >= context.valid_until || now >= profile.get::<_, i64>("fresh_until") as u64 {
            return Err(Error::Time);
        }
        active(&t)?;
        if t.get::<_, i64>("identity_generation") != context.generation {
            return Err(Error::Revoked);
        }
        let b = binding(&mut tx, &context.tenant_id, &context.binding_id, now)?;
        let credential = sql(tx.query_opt("SELECT status FROM vrx_identity.identity_credentials WHERE tenant_id=$1 AND credential_id=$2 AND expires_at > $3", &[&context.tenant_id,&context.credential_id,&(now as i64)]))?.ok_or(Error::Revoked)?;
        active(&credential)?;
        audit(
            &mut tx,
            &context.tenant_id,
            &context.principal_id,
            &context.binding_id,
            b.get("version"),
            context.generation,
            "read",
            request_id,
        )?;
        let result = json!({"schema_version":"1.0","tenant_id":context.tenant_id,"organization_id":context.organization_id,"principal_id":context.principal_id,"agent_id":context.agent_id,"instance_id":context.instance_id,"owner_principal_id":b.get::<_,String>("owner_principal_id"),"credential_id":context.credential_id,"valid_until":instant(context.valid_until)?});
        fence_operation(&context.operation_clock,context.valid_until.min(profile.get::<_,i64>("fresh_until") as u64))?;
        let prepared=journal::prepare(capture,&mut tx)?;
        fence_operation(&context.operation_clock,context.valid_until.min(profile.get::<_,i64>("fresh_until") as u64))?;
        sql(tx.commit())?;
        journal::acknowledge(prepared)?;
        fence_operation(&context.operation_clock,context.valid_until.min(profile.get::<_,i64>("fresh_until") as u64))?;
        Ok(result)
    }
}
fn check_hints(c: &AuthenticatedContext, hints: &Value, _body: bool) -> Result<()> {
    for (field, expected) in [
        ("tenant_id", &c.tenant_id),
        ("organization_id", &c.organization_id),
        ("principal_id", &c.principal_id),
        ("agent_id", &c.agent_id),
        ("agent_instance_id", &c.instance_id),
    ] {
        if let Some(value) = hints.get(field)
            && value.as_str() != Some(expected)
        {
            return Err(Error::Unauthorized);
        }
    }
    for (alias, expected) in [("tenant", &c.tenant_id), ("org", &c.organization_id)] {
        if let Some(value) = hints.get(alias)
            && value.as_str() != Some(expected)
        {
            return Err(Error::Unauthorized);
        }
    }
    Ok(())
}
pub(crate) fn idempotent(
    tx: &mut Transaction<'_>,
    t: &str,
    operator: &str,
    operation: &str,
    key: &str,
    digest: &str,
) -> Result<Option<Value>> {
    let row=sql(tx.query_opt("SELECT request_digest,result FROM vrx_identity.idempotency WHERE tenant_id=$1 AND operator_id=$2 AND operation=$3 AND idempotency_key=$4", &[&t,&operator,&operation,&key]))?;
    if let Some(row) = row {
        if row.get::<_, &str>(0) != digest {
            return Err(Error::Conflict);
        }
        return Ok(Some(
            serde_json::from_str(row.get(1)).map_err(|_| Error::Storage)?,
        ));
    }
    Ok(None)
}
pub(crate) fn remember(
    tx: &mut Transaction<'_>,
    t: &str,
    operator: &str,
    operation: &str,
    key: &str,
    digest: &str,
    result: &Value,
) -> Result<()> {
    let encoded = serde_json::to_string(result).map_err(|_| Error::Json)?;
    sql(tx.execute(
        "INSERT INTO vrx_identity.idempotency VALUES($1,$2,$3,$4,$5,$6)",
        &[&t, &operator, &operation, &key, &digest, &encoded],
    ))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retained_identity_lifetime_can_only_be_narrowed() {
        // Private unit-only construction tests the monotonic method, not
        // authentication. Live IPC checks use actual signed identities/PG.
        let now = chrono::Utc::now().timestamp() as u64;
        let mut context = AuthenticatedContext {
            profile_id: "profile".into(), revision: 1, key_id: "key".into(),
            key_digest: "digest".into(), tenant_id: "tenant".into(),
            binding_id: "binding".into(), credential_id: "credential".into(),
            generation: 1, valid_until: now + 120, organization_id: "org".into(),
            principal_id: "agent-principal".into(), agent_id: "agent".into(),
            instance_id: "instance".into(), operation_clock: None,
        };
        assert!(context.narrow_valid_until(now + 121).is_err());
        assert_eq!(context.valid_until, now + 120);
        context.narrow_valid_until(now + 30).unwrap();
        assert!(context.narrow_valid_until(now + 31).is_err());
        assert!(context.narrow_valid_until(0).is_err());
        assert_eq!(context.valid_until, now + 30);
        assert_eq!(context.tenant_hint(), "tenant");
        assert_eq!(context.principal_hint(), "agent-principal");
    }
    #[test]
    fn fractional_registry_instants_cannot_be_floored_into_authority() {
        assert!(epoch(&json!({"at":"2026-10-06T00:00:00.001Z"}), "at").is_err());
        assert_eq!(
            epoch(&json!({"at":"2026-10-06T00:00:00.000Z"}), "at").unwrap(),
            1791244800
        );
    }
}
