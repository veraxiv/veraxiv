//! Restricted local Unix service. No use-ledger, approval or execute operation.
use crate::{
    Error, Result, integer,
    store::{Authority, keys_with_p256},
    text, validate,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs::{self},
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use veraxiv_crypto::signing::ScopedSigner;
use veraxiv_crypto::{LocalSecret, LocalSigner, TrustedKey};
use veraxiv_identity::{
    bearer_assertion,
    store::{IdentityStore, Operator, fresh_id},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    workload_socket: String,
    admin_socket: String,
    runtime_dsn: String,
    admin_dsn: String,
    identity_profile_id: String,
    replay_key: String,
    tenant_id: String,
    organization_id: String,
    delegation_profile_id: String,
    workload_uids: Vec<u32>,
    admin_uids: Vec<u32>,
    install_uids: Vec<u32>,
    revoke_uids: Vec<u32>,
    trust_uids: Vec<u32>,
    issue_uids: Vec<u32>,
    development_local: bool,
    clock_uncertainty_ms: u64,
    clock_tolerance_ms: u64,
    io_timeout_seconds: u64,
    maximum_connections: usize,
    telemetry_path: String,
    root_ceiling_path: String,
    key_history_path: String,
    trust_fresh_until: String,
    signer_seed_path: Option<String>,
    signer_key_id: Option<String>,
    managed_signer_profile_path: Option<String>,
    #[serde(default)]
    p256_enabled: bool,
}
fn private_file(path: &str, max: usize) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path).map_err(|_| Error::Configuration)?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
        || meta.len() > max as u64
    {
        return Err(Error::Configuration);
    }
    fs::read(path).map_err(|_| Error::Configuration)
}
fn listener(path: &str) -> Result<UnixListener> {
    let p = Path::new(path);
    let parent = p.parent().ok_or(Error::Configuration)?;
    let meta = fs::symlink_metadata(parent).map_err(|_| Error::Configuration)?;
    if !meta.is_dir()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
        || p.exists()
    {
        return Err(Error::Configuration);
    }
    let listener = UnixListener::bind(p).map_err(|_| Error::Storage)?;
    fs::set_permissions(p, fs::Permissions::from_mode(0o600)).map_err(|_| Error::Storage)?;
    Ok(listener)
}
fn parsed_file(path: &str) -> Result<Value> {
    veraxiv_crypto::parse(&private_file(path, 65_536)?).map_err(|_| Error::Configuration)
}
impl Configuration {
    fn authority(&self) -> Result<Authority> {
        Authority::new(
            self.tenant_id.clone(),
            self.organization_id.clone(),
            self.delegation_profile_id.clone(),
            self.clock_uncertainty_ms,
            self.clock_tolerance_ms,
        ).map(|authority|authority.with_p256(self.p256_enabled))
    }
    fn validate(&self) -> Result<()> {
        self.authority()?;
        if self.workload_socket == self.admin_socket
            || self.admin_uids.is_empty()
            || self.workload_uids.is_empty()
            || !(1..=30).contains(&self.io_timeout_seconds)
            || !(1..=128).contains(&self.maximum_connections)
            || [
                &self.install_uids,
                &self.revoke_uids,
                &self.trust_uids,
                &self.issue_uids,
            ]
            .iter()
            .any(|uids| uids.iter().any(|uid| !self.admin_uids.contains(uid)))
            || (!self.development_local
                && self
                    .workload_uids
                    .iter()
                    .any(|uid| self.admin_uids.contains(uid)))
            || (self.signer_seed_path.is_some() || self.managed_signer_profile_path.is_some()) != self.signer_key_id.is_some()
            || (self.signer_seed_path.is_some() && self.managed_signer_profile_path.is_some())
            || (self.managed_signer_profile_path.is_some() && !self.p256_enabled)
            || (self.signer_seed_path.is_some() && std::env::var("VERAXIV_RUNTIME_MODE").as_deref() == Ok("HOSTED_MANAGED"))
        {
            return Err(Error::Configuration);
        }
        validate(
            "delegation-root-authority",
            &parsed_file(&self.root_ceiling_path)?,
        )?;
        keys_with_p256(&parsed_file(&self.key_history_path)?, &self.tenant_id, self.p256_enabled)?;
        if chrono::DateTime::parse_from_rfc3339(&self.trust_fresh_until)
            .map_err(|_| Error::Configuration)?
            .timestamp_millis()
            <= crate::now().timestamp_millis()
        {
            return Err(Error::Configuration);
        }
        Ok(())
    }
    fn signer(&self) -> Result<(Box<dyn ScopedSigner>, TrustedKey)> {
        let id=self.signer_key_id.as_ref().ok_or(Error::Configuration)?;
        let key=keys_with_p256(&parsed_file(&self.key_history_path)?,&self.tenant_id,self.p256_enabled)?.into_iter().find(|key|&key.key_id==id).ok_or(Error::Configuration)?;
        if let Some(path)=&self.managed_signer_profile_path {
            #[cfg(feature="aws-kms")]
            {
                let profile=veraxiv_local_policy_signer::managed_profile::ManagedProfile::read(Path::new(path)).map_err(|_|Error::Configuration)?;
                let signer=profile.signer(&key,crate::now()).map_err(|_|Error::Configuration)?;
                return Ok((Box::new(signer),key));
            }
            #[cfg(not(feature="aws-kms"))]
            { let _=path;return Err(Error::Unsupported); }
        }
        let path=self.signer_seed_path.as_ref().ok_or(Error::Configuration)?;
        let mut seed:[u8;32]=private_file(path,32)?.try_into().map_err(|_|Error::Configuration)?;
        let secret=ed25519_dalek::SigningKey::from_bytes(&seed);seed.fill(0);
        let signer=LocalSigner::new(LocalSecret::Ed25519(secret),key.clone(),false).map_err(|_|Error::Configuration)?;
        Ok((Box::new(signer),key))
    }

}
fn process(
    stream: &UnixStream,
    admin: bool,
    c: &Configuration,
    replay: [u8; 32],
    request_id: &str,
) -> Result<Value> {
    // The selected socket and explicit capability allowlist authenticate routing.
    Operator::from_peer(
        stream,
        if admin {
            &c.admin_uids
        } else {
            &c.workload_uids
        },
        std::slice::from_ref(&c.tenant_id),
        &[],
    )?;
    stream
        .set_read_timeout(Some(Duration::from_secs(c.io_timeout_seconds)))
        .map_err(|_| Error::Storage)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(c.io_timeout_seconds)))
        .map_err(|_| Error::Storage)?;
    let mut raw = Vec::new();
    stream
        .take(1_048_577)
        .read_to_end(&mut raw)
        .map_err(|_| Error::Malformed)?;
    if raw.len() > 1_048_576 {
        return Err(Error::Malformed);
    }
    let split = raw
        .iter()
        .position(|b| *b == b'\n')
        .ok_or(Error::Malformed)?;
    let header = std::str::from_utf8(&raw[..split]).map_err(|_| Error::Malformed)?;
    let request = veraxiv_crypto::parse(&raw[split + 1..]).map_err(|_| Error::Malformed)?;
    validate("delegation-service-request", &request)?;
    let operation = text(&request, "operation")?;
    let body = &request["body"];
    let authority = c.authority()?;
    if admin {
        if header != "Admin" {
            return Err(Error::Forbidden);
        }
        let permitted = match operation {
            "install" => &c.install_uids,
            "admin-revoke" => &c.revoke_uids,
            "refresh-trust" => &c.trust_uids,
            "import" => &c.issue_uids,
            _ => return Err(Error::Forbidden),
        };
        let operator =
            Operator::from_peer(stream, permitted, std::slice::from_ref(&c.tenant_id), &[])?;
        let mut identity = IdentityStore::connect(&c.admin_dsn, replay, true)?;
        match operation {
            "import" => authority.import_operator(
                &mut identity,
                &operator,
                body,
                &parsed_file(&c.root_ceiling_path)?,
            ),
            "install" => authority.install(
                &mut identity,
                &operator,
                body,
                &parsed_file(&c.root_ceiling_path)?,
            ),
            "admin-revoke" => authority.admin_revoke(&mut identity, &operator, body),
            "refresh-trust" => {
                if body["tenant_id"] != c.tenant_id {
                    return Err(Error::Missing);
                }
                let expiry = chrono::DateTime::parse_from_rfc3339(&c.trust_fresh_until)
                    .map_err(|_| Error::Configuration)?
                    .timestamp_millis();
                authority.install_trust(
                    &mut identity,
                    &operator,
                    &parsed_file(&c.key_history_path)?,
                    expiry,
                    integer(body, "expected_revision")?,
                )
            }
            _ => Err(Error::Forbidden),
        }
    } else {
        if !["create", "import", "validate", "inspect", "revoke"].contains(&operation) {
            return Err(Error::Forbidden);
        }
        let token = bearer_assertion(&[header
            .strip_prefix("Authorization: ")
            .ok_or(Error::Identity)?])?;
        let mut identity = IdentityStore::connect(&c.runtime_dsn, replay, false)?;
        let context = identity.authenticate(
            &c.identity_profile_id,
            token,
            request_id,
            c.clock_uncertainty_ms.div_ceil(1000),
        )?;
        match operation {
            "create" => {
                let (signer, key) = c.signer()?;
                authority.create(&mut identity, &context, body, signer.as_ref(), &key)
            }
            "import" => authority.import(&mut identity, &context, body),
            "validate" => authority.validate_current(&mut identity, &context, body),
            "inspect" => authority.inspect(&mut identity, &context, body),
            "revoke" => authority.revoke(&mut identity, &context, body),
            _ => Err(Error::Forbidden),
        }
    }
}
fn nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}
fn telemetry(c: &Configuration, id: &str, start: u128, end: u128, result: &Result<Value>) {
    let outcome = if result.is_ok() {
        "VALID_FACT"
    } else {
        "FAIL_CLOSED"
    };
    let tenant = result
        .as_ref()
        .ok()
        .and_then(|v| v.get("tenant_id"))
        .and_then(Value::as_str);
    let action = result
        .as_ref()
        .ok()
        .and_then(|v| v.get("action_id"))
        .and_then(Value::as_str);
    let trace = fresh_id().unwrap_or_default();
    let span = fresh_id().unwrap_or_default();
    let attr = |k: &str, v: &str| json!({"key":k,"value":{"stringValue":v}});
    let mut attributes = vec![attr("request_id", id), attr("result", outcome)];
    if let Some(t) = tenant {
        attributes.push(attr("tenant_id", t));
    }
    if let Some(a) = action {
        attributes.push(attr("action_id", a));
    }
    let record = json!({"resourceSpans":[{"scopeSpans":[{"scope":{"name":"veraxiv.delegation"},"spans":[{"traceId":trace,"spanId":span.get(..16).unwrap_or(""),"name":"delegation.validate","startTimeUnixNano":start.to_string(),"endTimeUnixNano":end.to_string(),"attributes":attributes,"status":{"code":if result.is_ok(){1}else{2}}}]}]}],"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"name":"delegation.requests","sum":{"aggregationTemporality":1,"isMonotonic":true,"dataPoints":[{"asInt":"1","attributes":[attr("result",outcome)],"startTimeUnixNano":start.to_string(),"timeUnixNano":end.to_string()}]}},{"name":"delegation.duration_ns","histogram":{"aggregationTemporality":1,"dataPoints":[{"count":"1","sum":end.saturating_sub(start) as f64,"bucketCounts":["1"],"explicitBounds":[],"attributes":[attr("result",outcome)],"startTimeUnixNano":start.to_string(),"timeUnixNano":end.to_string()}]}}]}]}],"log":{"event":"delegation.validate","request_id":id,"tenant_id":tenant,"action_id":action,"result":outcome}});
    if let Ok(mut file) = veraxiv_crypto::telemetry::private_append_sink(Path::new(&c.telemetry_path))
        && let Ok(mut bytes) = serde_json::to_vec(&record)
        && bytes.len() <= 16_384
    {
        bytes.push(b'\n');
        let _ = file.write_all(&bytes);
    }
}
pub fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 2 {
        return Err(Error::Configuration);
    }
    let c: Configuration =
        serde_json::from_value(parsed_file(&args[1])?).map_err(|_| Error::Configuration)?;
    c.validate()?;
    let replay: [u8; 32] = URL_SAFE_NO_PAD
        .decode(&c.replay_key)
        .map_err(|_| Error::Configuration)?
        .try_into()
        .map_err(|_| Error::Configuration)?;
    veraxiv_crypto::telemetry::private_append_sink(Path::new(&c.telemetry_path))
        .map_err(|_| Error::Configuration)?;
    if c.signer_seed_path.is_some() || c.managed_signer_profile_path.is_some() {
        c.signer()?;
    }
    IdentityStore::connect(&c.runtime_dsn, replay, false)?;
    IdentityStore::connect(&c.admin_dsn, replay, true)?;
    let workload = listener(&c.workload_socket)?;
    let admin = listener(&c.admin_socket)?;
    let c = Arc::new(c);
    let count = Arc::new(AtomicUsize::new(0));
    for (listener, is_admin) in [(workload, false), (admin, true)] {
        let c = Arc::clone(&c);
        let count = Arc::clone(&count);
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
                std::thread::spawn(move || {
                    let id = fresh_id().unwrap_or_else(|_| "unavailable".into());
                    let start = nanos();
                    let result = process(&stream, is_admin, &c, replay, &id);
                    telemetry(&c, &id, start, nanos(), &result);
                    let response = match result {
                        Ok(data) => json!({"status":200,"data":data}),
                        Err(e) => {
                            let status = match e {
                                Error::Storage | Error::Clock => 503,
                                Error::Missing => 404,
                                Error::Conflict | Error::Replay | Error::Stale => 409,
                                Error::Forbidden => 403,
                                Error::Identity => 401,
                                Error::Malformed => 400,
                                _ => 422,
                            };
                            let code = match e {
                                Error::Signature => "SIGNATURE_INVALID",
                                Error::Expired => "DELEGATION_EXPIRED",
                                Error::Depth => "DELEGATION_DEPTH_EXCEEDED",
                                Error::Missing => "DELEGATION_MISSING",
                                Error::Identity => "IDENTITY_UNVERIFIED",
                                Error::Replay => "REPLAY_DETECTED",
                                _ => "DELEGATION_SCOPE_VIOLATION",
                            };
                            json!({"status":status,"error":{"code":code,"message":"Delegation request rejected","request_id":id,"retryable":status==503}})
                        }
                    };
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
