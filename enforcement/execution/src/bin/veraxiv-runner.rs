//! Unix-socket managed runner for the self-hosted local edition.
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use std::{
    env, fs,
    io::{Read, Write},
    os::unix::{fs::MetadataExt, net::UnixStream},
    time::Duration,
};
use veraxiv_adapter_sdk::{
    AdapterRegistry, AuthorizationExpectation, AuthorizedAction, ManagedAdapter,
    NormalizationContext, ReconciliationStatus, VerifiedExecutionAuthorization,
};
use veraxiv_crypto::{Algorithm, TrustedKey};
use veraxiv_evidence::open_tenant_key_provider;
use veraxiv_postgres_adapter::{
    EncryptedMutationPayloadStore, ManagedPostgresAdapter, PostgresAdapter,
};

const MAX_REQUEST: usize = 1_056_768;
const MAX_BODY: usize = 1_048_576;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    application_secret: Option<veraxiv_execution::application_secret_dispatch::Configuration>,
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
    if c.allowed_uids.is_empty()
        || c.allowed_uids
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != c.allowed_uids.len()
    {
        return Err(die());
    }
    if c.postgres_sql_review_enabled && c.postgres.is_none() {
        return Err(die());
    }
    let authorization = authorization_key(&c)?;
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
    if veraxiv_contracts::validate("action-intent", &action).is_err() {
        return Err(die());
    }
    let postgres_action = matches!(
        action["action_type"].as_str(),
        Some("database.delete" | "database.write")
    );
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
        let c = test_config();
        let key = authorization_key(&c).unwrap();
        assert_eq!(key.algorithm, Algorithm::Ed25519);
        assert_eq!(key.kind, "execution-authorization");
    }
    #[test]
    fn runner_authorization_custody_p256_requires_explicit_enablement() {
        let mut c = test_config();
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
        let mut c = test_config();
        c.public_key_hex = "00".repeat(31);
        assert!(authorization_key(&c).is_err());
        c.authorization_algorithm = "P256".into();
        c.authorization_p256_enabled = true;
        c.public_key_hex = "00".repeat(65);
        assert!(authorization_key(&c).is_err());
    }
    #[test]
    fn runner_authorization_custody_preserves_retirement_and_history_invalidation() {
        let mut c = test_config();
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
        let mut c = test_config();
        c.authorization_algorithm = "invented".into();
        assert!(authorization_key(&c).is_err());
        c.authorization_algorithm = "Ed25519".into();
        c.authorization_retired_at = Some("not-a-time".into());
        assert!(authorization_key(&c).is_err());
    }
    use std::{env, fs, os::unix::fs::PermissionsExt};
    use veraxiv_postgres_adapter::MutationPayloadResolver;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
    fn test_config() -> Config {
        let key = ed25519_dalek::SigningKey::from_bytes(&[111; 32])
            .verifying_key()
            .to_bytes();
        serde_json::from_value(json!({"socket_path":"/run/native/runner.sock","runtime_dsn":"host=/run/database dbname=postgres user=vrx_identity_runtime","tenant_id":"tenant-a","allowed_uids":[21009],"issuer":"execution-root","key_id":"execution-key","public_key_hex":hex(&key),"not_before":"2026-01-01T00:00:00Z","not_after":"2030-01-01T00:00:00Z"})).unwrap()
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
        assert!(!ciphertext
            .windows(sql.len())
            .any(|window| window == sql.as_bytes()));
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
        println!("SQL custody route case: fixed tenant/org/database/environment/normalizer pins refuse substitution");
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
            assert!(parse(&frame(
                path,
                "Content-Type: application/json\r\n",
                "{\"authorization_id\":\"authorization-a\"}"
            ))
            .is_err());
        }
    }
    #[test]
    fn application_secret_http_requires_one_exact_json_content_type() {
        for header in [
            "",
            "Content-Type: text/plain\r\n",
            "Content-Type: application/json\r\nContent-Type: application/json\r\n",
        ] {
            assert!(parse(&frame(
                "/v1/dispatch-secret",
                header,
                "{\"authorization_id\":\"authorization-a\"}"
            ))
            .is_err());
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
        assert!(parse(&frame(
            "/v1/dispatch-secret",
            "Content-Type: application/json\r\n",
            "{\"authorization_id\":\"a\",\"authorization_id\":\"b\"}"
        ))
        .is_err());
    }
    #[test]
    fn application_secret_http_keeps_existing_private_dispatch_framing() {
        assert!(parse(&frame("/v1/dispatch", "", "{}")).is_ok());
    }
}
