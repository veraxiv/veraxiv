//! Opt-in local decision identity and original development-issuer proof delivery.
//! No delegation grant, provider qualification or desired settings are installed.
use super::*;
use std::{
    net::Shutdown,
    os::unix::net::UnixListener,
    sync::atomic::{AtomicBool, Ordering},
};
const ENROLLMENT_PATH: &str = "/run/identity-config/decision-enrollment.json";
const ISSUER_CONFIG: &str = "/run/local-workload/decision-issuer.json";
const SOCKET: &str = "/run/local-decision-issuer/issuer.sock";
const SOCKET_GID: u32 = 21041;
const PRINCIPAL: &str = "local-decision-worker-principal";
const AGENT: &str = "local-decision-worker";
pub struct Identity {
    enrollment: &'static str,
    issuer: &'static str,
    socket: &'static str,
    directory: &'static str,
    group: u32,
    peer: u32,
    principal: &'static str,
    agent: &'static str,
}
const DECISION: Identity = Identity {
    enrollment: ENROLLMENT_PATH,
    issuer: ISSUER_CONFIG,
    socket: SOCKET,
    directory: "/run/local-decision-issuer",
    group: SOCKET_GID,
    peer: 21003,
    principal: PRINCIPAL,
    agent: AGENT,
};
pub const ADVISORY: Identity = Identity {
    enrollment: "/run/identity-config/advisory-enrollment.json",
    issuer: "/run/local-workload/advisory-issuer.json",
    socket: "/run/local-advisory-issuer/issuer.sock",
    directory: "/run/local-advisory-issuer",
    group: 21042,
    peer: 21036,
    principal: "local-advisory-worker-principal",
    agent: "local-advisory-worker",
};
// Local coding hosts deliberately use the existing tutorial agent/run. This
// socket delivers original development-issuer proofs, never target credentials.
const MCP: Identity = Identity {
    enrollment: ENROLLMENT,
    issuer: ISSUER,
    socket: "/run/local-mcp-issuer/issuer.sock",
    directory: "/run/local-mcp-issuer",
    group: 21046,
    peer: 21034,
    principal: "local-agent-principal",
    agent: "local-agent",
};
const SLACK_READER: Identity = Identity {
    enrollment: "/run/identity-config/slack-reader-enrollment.json",
    issuer: "/run/local-workload/slack-reader-issuer.json",
    socket: "/run/local-slack-issuer/issuer.sock",
    directory: "/run/local-slack-issuer",
    group: slack_delivery_profile::BROKER_GROUP,
    peer: slack_delivery_profile::UID,
    principal: slack_delivery_profile::PRINCIPAL,
    agent: "local-slack-reader-agent",
};
pub fn initialize_slack_reader(identity: &Value) -> Result<()> {
    if !slack_delivery_profile::enabled()? {
        return Ok(());
    }
    slack_delivery_profile::require_admission(identity)?;
    let raw = owned(
        Path::new("/run/identity-config/runtime-profiles.json"),
        IDENTITY_UID,
    )?;
    let profile = slack_delivery_profile::profile(&raw)?;
    let enrollment = initialize_identity(&SLACK_READER)?;
    slack_delivery_profile::stage(&profile, &enrollment)
}
pub fn provision_slack_reader() -> Result<()> {
    if !slack_delivery_profile::enabled()? {
        return Err("EXPLICIT_LOCAL_SLACK_READER_REQUIRED".into());
    }
    provision_for(&SLACK_READER)
}
pub fn serve_slack_reader() -> Result<()> {
    if !slack_delivery_profile::enabled()? {
        return Err("EXPLICIT_LOCAL_SLACK_READER_REQUIRED".into());
    }
    serve_for(&SLACK_READER)
}

const TEAMS_READER: Identity = Identity {
    enrollment: "/run/identity-config/teams-reader-enrollment.json",
    issuer: "/run/local-workload/teams-reader-issuer.json",
    socket: "/run/local-teams-issuer/issuer.sock",
    directory: "/run/local-teams-issuer",
    group: teams_delivery_profile::BROKER_GROUP,
    peer: teams_delivery_profile::UID,
    principal: teams_delivery_profile::PRINCIPAL,
    agent: "local-teams-reader-agent",
};
pub fn initialize_teams_reader(identity: &Value) -> Result<()> {
    if !teams_delivery_profile::enabled()? {
        return Ok(());
    }
    teams_delivery_profile::require_admission(identity)?;
    let raw = owned(
        Path::new("/run/identity-config/runtime-profiles.json"),
        IDENTITY_UID,
    )?;
    let profile = teams_delivery_profile::profile(&raw)?;
    let enrollment = initialize_identity(&TEAMS_READER)?;
    teams_delivery_profile::stage(&profile, &enrollment)
}
pub fn provision_teams_reader() -> Result<()> {
    if !teams_delivery_profile::enabled()? {
        return Err("EXPLICIT_LOCAL_TEAMS_READER_REQUIRED".into());
    }
    provision_for(&TEAMS_READER)
}
pub fn serve_teams_reader() -> Result<()> {
    if !teams_delivery_profile::enabled()? {
        return Err("EXPLICIT_LOCAL_TEAMS_READER_REQUIRED".into());
    }
    serve_for(&TEAMS_READER)
}

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

pub fn enrollment(now: i64) -> Result<Value> {
    enrollment_for(now, &DECISION)
}
fn enrollment_for(now: i64, spec: &Identity) -> Result<Value> {
    let mut value = new_enrollment(now)?;
    value["principal"]["principal_id"] = json!(spec.principal);
    value["agent"]["agent_id"] = json!(spec.agent);
    for name in ["instance", "binding"] {
        value[name]["principal_id"] = json!(spec.principal);
        value[name]["agent_id"] = json!(spec.agent);
    }
    value["binding"]["subject"] = json!(spec.agent);
    Ok(value)
}
pub fn initialize() -> Result<()> {
    match env::var("VERAXIV_LOCAL_DECISION_WORKER").as_deref() {
        Err(_) => return Ok(()),
        Ok("typesafe-jev-1.13.0") => (),
        _ => return Err("LOCAL_DECISION_WORKER_PIN_REQUIRED".into()),
    }
    if uid() != 0 {
        return Err("LOCAL_INITIALIZER_REQUIRES_ROOT".into());
    }
    let request = initialize_identity(&DECISION)?;
    project_worker(&request)?;
    Ok(())
}
pub fn initialize_mcp() -> Result<()> {
    match env::var("VERAXIV_LOCAL_MCP") {
        Err(env::VarError::NotPresent) => return Ok(()),
        Ok(value) if value == "original-local-agent" => (),
        _ => return Err("EXPLICIT_LOCAL_MCP_MODE_REQUIRED".into()),
    }
    if uid() != 0 {
        return Err("LOCAL_INITIALIZER_REQUIRES_ROOT".into());
    }
    // Base provisioning owns enrollment and revocation. Do not re-enroll or
    // create an execution grant when enabling a host transport.
    let config = read_json(ISSUER, ISSUER_UID)?;
    if config["subject"] != MCP.agent || config["development_only"] != true {
        return Err("FIXED_WORKER_ISSUER_REQUIRED".into());
    }
    directory(MCP.directory, ISSUER_UID, MCP.group, 0o710)
}
fn issuer_projection(spec: &Identity, request: &Value, base: &Value) -> Result<Value> {
    let mut checked = request.clone();
    checked["expected_generation"] = json!(0);
    veraxiv_contracts::validate("identity-enrollment", &checked)
        .map_err(|_| "WORKER_ENROLLMENT_CHANGED")?;
    if request["tenant_id"] != "tenant-local"
        || request["organization"]["organization_id"] != "org-local"
        || request["principal"]["principal_id"] != spec.principal
        || request["agent"]["agent_id"] != spec.agent
        || request["binding"]["principal_id"] != spec.principal
        || request["binding"]["agent_id"] != spec.agent
        || request["binding"]["subject"] != spec.agent
        || request["binding"]["issuer"] != ISSUER_NAME
        || request["binding"]["audience"] != "veraxiv-local-workload"
        || request["binding"]["purpose"] != "workload"
        || request["binding"]["instance_id"] != request["instance"]["instance_id"]
        || request["instance"]["principal_id"] != spec.principal
        || request["instance"]["agent_id"] != spec.agent
        || base["development_only"] != true
        || !base["key_id"].is_string()
    {
        return Err("WORKER_ENROLLMENT_CHANGED".into());
    }
    Ok(
        json!({"development_only":true,"key_id":base["key_id"],"issuer":ISSUER_NAME,"audience":"veraxiv-local-workload", "subject":spec.agent,"run":request["binding"]["external_run_id"],"not_after":request["binding"]["expires_at"]}),
    )
}
fn initialize_identity(spec: &Identity) -> Result<Value> {
    if uid() != 0 {
        return Err("LOCAL_INITIALIZER_REQUIRES_ROOT".into());
    }
    let now = Utc::now().timestamp();
    let present = |path: &str| -> Result<bool> {
        match fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    };
    let enrolled = present(spec.enrollment)?;
    // A surviving issuer projection identifies a previously initialized run.
    // Partial volume loss must not manufacture a replacement run or silently
    // renew an expired/revoked worker. Restore its original enrollment instead.
    if !enrolled && present(spec.issuer)? {
        return Err("WORKER_ENROLLMENT_RESTORE_REQUIRED".into());
    }
    let request = if enrolled {
        let value = read_json(spec.enrollment, IDENTITY_UID)?;
        if value["principal"]["principal_id"] != spec.principal
            || value["agent"]["agent_id"] != spec.agent
            || value["binding"]["subject"] != spec.agent
        {
            return Err("WORKER_ENROLLMENT_CHANGED".into());
        }
        // Never silently renew/re-enroll a revoked or expired worker.
        if chrono::DateTime::parse_from_rfc3339(required(&value["binding"], "expires_at")?)?
            .timestamp()
            <= now + 120
        {
            return Err("LOCAL_DECISION_WORKER_EXPIRED".into());
        }
        value
    } else {
        let value = enrollment_for(now, spec)?;
        write_json(spec.enrollment, &value, IDENTITY_UID, IDENTITY_UID, false)?;
        value
    };
    let base = read_json(ISSUER, ISSUER_UID)?;
    let config = issuer_projection(spec, &request, &base)?;
    write_json(spec.issuer, &config, ISSUER_UID, ISSUER_UID, true)?;
    directory(spec.directory, ISSUER_UID, spec.group, 0o710)?;
    Ok(request)
}
fn jev_selection(mode: &str) -> Result<(&'static str, &'static str)> {
    match mode {
        "evidence-review" => Ok(("local-typesafe-jev-evidence", "typesafe-jev-evidence")),
        "sandbox" => Ok(("local-typesafe-jev", "typesafe-jev-local")),
        "managed-deployment" => Ok(("local-typesafe-jev-deployment", "typesafe-jev-deployment")),
        _ => Err("EXACT_WORKER_RUNTIME_PROFILE_REQUIRED".into()),
    }
}
fn project_worker(enrollment: &Value) -> Result<()> {
    let mode = match env::var("VERAXIV_LOCAL_JEV_PROFILE") {
        Ok(mode) => mode,
        Err(env::VarError::NotPresent) => "sandbox".into(),
        Err(_) => return Err("EXACT_WORKER_RUNTIME_PROFILE_REQUIRED".into()),
    };
    let (profile_id, provider_id) = jev_selection(&mode)?;
    let catalog = read_json("/run/identity-config/runtime-profiles.json", IDENTITY_UID)?;
    let profiles = veraxiv_crypto::runtime_configuration::parse_catalog(
        &serde_json::to_vec(&catalog)?,
        "tenant-local",
    )
    .map_err(|_| "WORKER_RUNTIME_CATALOG_REQUIRED")?;
    let matches: Vec<_> = profiles
        .iter()
        .filter(|p| p.profile_id == profile_id)
        .collect();
    if matches.len() != 1 {
        return Err("EXACT_WORKER_RUNTIME_PROFILE_REQUIRED".into());
    }
    let profile = matches[0];
    if profile.runtime_identity != PRINCIPAL
        || profile.implementation
            != veraxiv_crypto::runtime_configuration::Implementation::TypesafeJev
        || profile.category != veraxiv_crypto::runtime_configuration::Category::DecisionModel
        || profile.provider_id.as_deref() != Some(provider_id)
        || profile.provider_model.as_deref() != Some("jev-1.13.0")
        || profile.provider_version.as_deref() != Some("jev-1.13.0")
        || profile.allow_no_credential
        || profile.allowed_credential_references != ["typesafe-jev-api-key"]
    {
        return Err("EXACT_WORKER_RUNTIME_PROFILE_REQUIRED".into());
    }
    let credential_source = env::var("VERAXIV_LOCAL_DECISION_CREDENTIAL_SOURCE")?;
    if credential_source != "/run/operator-decision/provider-token" {
        return Err("PRIVATE_WORKER_CREDENTIAL_SOURCE_REQUIRED".into());
    }
    let owner: u32 = env::var("VERAXIV_LOCAL_CONTROL_UID")?.parse()?;
    // Docker Desktop may project the explicitly mounted operator file as root.
    // Only the root initializer accepts it; the worker copy remains UID-owned.
    let mut credential = owned(Path::new(&credential_source), owner)
        .or_else(|_| owned(Path::new(&credential_source), 0))?;
    if credential.is_empty()
        || credential.len() > 8192
        || !credential.iter().all(|b| b.is_ascii_graphic())
    {
        credential.fill(0);
        return Err("PROVIDER_CREDENTIAL_REJECTED".into());
    }
    directory(
        "/run/local-decision-config",
        execution::GATEWAY_UID,
        execution::GATEWAY_UID,
        0o700,
    )?;
    let result = write_private(
        "/run/local-decision-config/provider-token",
        &credential,
        execution::GATEWAY_UID,
        execution::GATEWAY_UID,
        true,
    );
    credential.fill(0);
    result?;
    write_json(
        "/run/local-decision-config/profile.json",
        &serde_json::to_value(profile)?,
        execution::GATEWAY_UID,
        execution::GATEWAY_UID,
        true,
    )?;
    let roots = read_json(
        "/run/identity-config/runtime-configuration-trust.json",
        IDENTITY_UID,
    )?;
    write_json(
        "/run/local-decision-config/runtime-roots.json",
        &roots,
        execution::GATEWAY_UID,
        execution::GATEWAY_UID,
        true,
    )?;
    let mut service = json!({"socket_path":"/run/decision-worker/evaluator.sock","worker":{
        "provider":{"implementation":"TYPESAFE_JEV","model":"jev-1.13.0","version":"jev-1.13.0","cloudflare_account_id":""},
        "provider_id":provider_id,"runtime_configuration":{
            "tenant_id":"tenant-local","profile_id":profile_id,"principal_id":PRINCIPAL,"instance_id":enrollment["instance"]["instance_id"],
            "implementation":"TYPESAFE_JEV","managed_target_reference":"","credential_reference":"typesafe-jev-api-key",
            "identity_socket":"/run/identity-workload/workload.sock","identity_owner":IDENTITY_UID,"identity_group":WORKLOAD_GID,
            "trust_path":"/run/secrets/runtime-roots.json","query_binary":"/usr/local/bin/veraxiv-runtime-configuration-query",
            "check_binary":"/usr/local/bin/veraxiv-runtime-configuration-check",
            "assertion_source":{"socket_path":SOCKET,"owner_uid":ISSUER_UID,"socket_gid":SOCKET_GID,"query_binary":"/usr/local/bin/veraxiv-assertion-query"}},
        "profile_path":"/run/secrets/profile.json","projection_binary":"/usr/local/bin/veraxiv-decision-worker-check","credential_path":"/run/secrets/provider-token"}});
    if mode == "evidence-review" {
        let control_uid: u32 = env::var("VERAXIV_LOCAL_CONTROL_UID")?.parse()?;
        let control_gid: u32 = env::var("VERAXIV_LOCAL_CONTROL_GID")?.parse()?;
        service["mode"] = json!("evidence-review");
        service["socket_gid"] = json!(21043);
        service["peer_uid"] = json!(control_uid);
        write_json(
            "/run/control-config/local-evidence-review.json",
            &json!({"schema_version":"1.0","tenant_id":"tenant-local",
            "profile_id":profile_id,"socket_path":"/run/evidence-review/evaluator.sock","peer_uid":21003,"socket_gid":21043,
            "provider_id":provider_id,"provider_model":"jev-1.13.0","provider_version":"jev-1.13.0"}),
            control_uid,
            control_gid,
            true,
        )?;
    }
    write_json(
        "/run/local-decision-config/service.json",
        &service,
        execution::GATEWAY_UID,
        execution::GATEWAY_UID,
        true,
    )?;
    Ok(())
}
const SUMMARY_MODEL: &str = "ollama/qwen3:0.6b";
const SUMMARY_VERSION: &str =
    "sha256:7df6b6e09427a769808717c0a93cadc4ae99ed4eb8bf5ca557c90846becea435";
fn advisory_profile() -> Value {
    json!({"schema_version":"1.0","tenant_id":"tenant-local","profile_id":"local-qwen-summary",
        "category":"ADVISORY_SUMMARY","implementation":"GENERAL_LLM_SUMMARY","runtime_identity":ADVISORY.principal,
        "managed_target_reference":null,"provider_id":"local-ollama-summary","provider_model":SUMMARY_MODEL,
        "provider_version":SUMMARY_VERSION,"allowed_credential_references":[],"allow_no_credential":true})
}
pub fn initialize_advisory() -> Result<()> {
    match env::var("VERAXIV_LOCAL_ADVISORY_WORKER").as_deref() {
        Err(_) => return Ok(()),
        Ok("qwen3-0.6b") => (),
        _ => return Err("LOCAL_ADVISORY_MODEL_PIN_REQUIRED".into()),
    }
    if uid() != 0 {
        return Err("LOCAL_INITIALIZER_REQUIRES_ROOT".into());
    }
    let catalog = read_json("/run/identity-config/runtime-profiles.json", IDENTITY_UID)?;
    let profiles = veraxiv_crypto::runtime_configuration::parse_catalog(
        &serde_json::to_vec(&catalog)?,
        "tenant-local",
    )
    .map_err(|_| "WORKER_RUNTIME_CATALOG_REQUIRED")?;
    let profile = profiles
        .iter()
        .find(|p| p.profile_id == "local-qwen-summary")
        .ok_or("EXACT_ADVISORY_PROFILE_REQUIRED")?;
    if serde_json::to_value(profile)? != advisory_profile() {
        return Err("EXACT_ADVISORY_PROFILE_REQUIRED".into());
    }
    let enrollment = initialize_identity(&ADVISORY)?;
    let path = "/run/local-advisory-config";
    directory(path, ADVISORY.peer, ADVISORY.peer, 0o700)?;
    write_json(
        &format!("{path}/profile.json"),
        &serde_json::to_value(profile)?,
        ADVISORY.peer,
        ADVISORY.peer,
        true,
    )?;
    let roots = read_json(
        "/run/identity-config/runtime-configuration-trust.json",
        IDENTITY_UID,
    )?;
    write_json(
        &format!("{path}/runtime-roots.json"),
        &roots,
        ADVISORY.peer,
        ADVISORY.peer,
        true,
    )?;
    let control_uid: u32 = env::var("VERAXIV_LOCAL_CONTROL_UID")?.parse()?;
    let control_gid: u32 = env::var("VERAXIV_LOCAL_CONTROL_GID")?.parse()?;
    let service = json!({"mode":"advisory","socket_path":"/run/advisory-worker/evaluator.sock","socket_gid":21038,"peer_uid":control_uid,"worker":{
        "provider":{"implementation":"GENERAL_LLM_SUMMARY","model":SUMMARY_MODEL,"version":SUMMARY_VERSION,"cloudflare_account_id":""},
        "provider_id":"local-ollama-summary","runtime_configuration":{
            "tenant_id":"tenant-local","profile_id":"local-qwen-summary","principal_id":ADVISORY.principal,"instance_id":enrollment["instance"]["instance_id"],
            "implementation":"GENERAL_LLM_SUMMARY","managed_target_reference":"","credential_reference":null,
            "identity_socket":"/run/identity-workload/workload.sock","identity_owner":IDENTITY_UID,"identity_group":WORKLOAD_GID,
            "trust_path":"/run/secrets/runtime-roots.json","query_binary":"/usr/local/bin/veraxiv-runtime-configuration-query",
            "check_binary":"/usr/local/bin/veraxiv-runtime-configuration-check",
            "assertion_source":{"socket_path":ADVISORY.socket,"owner_uid":ISSUER_UID,"socket_gid":ADVISORY.group,"query_binary":"/usr/local/bin/veraxiv-assertion-query"}},
        "profile_path":"/run/secrets/profile.json","projection_binary":"/usr/local/bin/veraxiv-decision-worker-check","credential_path":""}});
    write_json(
        &format!("{path}/service.json"),
        &service,
        ADVISORY.peer,
        ADVISORY.peer,
        true,
    )?;
    write_json(
        "/run/control-config/local-advisory.json",
        &json!({"schema_version":"1.0","tenant_id":"tenant-local",
        "profile_id":"local-qwen-summary","socket_path":"/run/advisory-worker/evaluator.sock","peer_uid":ADVISORY.peer,
        "socket_gid":21038,"provider_id":"local-ollama-summary","provider_model":SUMMARY_MODEL,"provider_version":SUMMARY_VERSION}),
        control_uid,
        control_gid,
        true,
    )?;
    Ok(())
}
pub fn provision() -> Result<()> {
    provision_for(&DECISION)
}
pub fn provision_advisory() -> Result<()> {
    provision_for(&ADVISORY)
}
fn provision_for(spec: &Identity) -> Result<()> {
    if uid() != IDENTITY_UID {
        return Err("IDENTITY_OPERATOR_UID_REQUIRED".into());
    }
    let config = read_json(CONFIG, IDENTITY_UID)?;
    let mut request = read_json(spec.enrollment, IDENTITY_UID)?;
    if request["expected_generation"].is_null() {
        let mut db = postgres::Client::connect(required(&config, "admin_dsn")?, postgres::NoTls)?;
        let mut tx = db.transaction()?;
        tx.batch_execute("SET TRANSACTION READ ONLY")?;
        let role = tx.query_one(
            "SELECT current_user,rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user",
            &[],
        )?;
        if role.get::<_, &str>(0) != "vrx_identity_admin"
            || role.get::<_, bool>(1)
            || role.get::<_, bool>(2)
        {
            return Err("RESTRICTED_ADMIN_ROLE_REQUIRED".into());
        }
        tx.query_one(
            "SELECT set_config('veraxiv.tenant_id','tenant-local',true)",
            &[],
        )?;
        let row=tx.query_one("SELECT identity_generation,status FROM vrx_identity.tenants WHERE tenant_id='tenant-local'",&[])?;
        if row.get::<_, &str>("status") != "active" {
            return Err("INACTIVE_TENANT_NOT_REACTIVATED".into());
        }
        request["expected_generation"] = json!(row.get::<_, i64>("identity_generation"));
        tx.commit()?;
        write_json(spec.enrollment, &request, IDENTITY_UID, IDENTITY_UID, true)?;
    }
    veraxiv_contracts::validate("identity-enrollment", &request)
        .map_err(|_| "INVALID_ENROLLMENT")?;
    admin(&config, "enroll", request)?;
    println!("Separate local worker enrolled; no execution grant or qualification installed.");
    Ok(())
}
fn read_before(
    stream: &mut UnixStream,
    mut bytes: &mut [u8],
    deadline: std::time::Instant,
) -> Result<()> {
    while !bytes.is_empty() {
        let remaining = deadline
            .checked_duration_since(std::time::Instant::now())
            .ok_or("ISSUER_REQUEST_EXPIRED")?;
        stream.set_read_timeout(Some(remaining))?;
        let count = stream.read(bytes)?;
        if count == 0 {
            return Err("ISSUER_REQUEST_TRUNCATED".into());
        }
        bytes = &mut bytes[count..];
    }
    Ok(())
}
fn request(stream: &mut UnixStream) -> Result<()> {
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut size = [0; 4];
    read_before(stream, &mut size, deadline)?;
    let count = u32::from_be_bytes(size) as usize;
    if count == 0 || count > 128 {
        return Err("ISSUER_REQUEST_REJECTED".into());
    }
    let mut raw = vec![0; count];
    read_before(stream, &mut raw, deadline)?;
    let value = veraxiv_crypto::parse(&raw).map_err(|_| "ISSUER_REQUEST_REJECTED")?;
    if value != json!({"schema_version":"1.0","operation":"get-workload-assertion"}) {
        return Err("ISSUER_REQUEST_REJECTED".into());
    }
    stream.set_read_timeout(Some(
        deadline
            .checked_duration_since(std::time::Instant::now())
            .ok_or("ISSUER_REQUEST_EXPIRED")?,
    ))?;
    let mut trailing = [0];
    if stream.read(&mut trailing)? != 0 {
        return Err("ISSUER_REQUEST_REJECTED".into());
    }
    Ok(())
}
fn respond(
    stream: &mut UnixStream,
    peer: u32,
    issue: impl FnOnce() -> Result<String>,
) -> Result<()> {
    if veraxiv_crypto::local_ipc::peer_uid(stream)? != peer {
        return Err("ISSUER_PEER_REJECTED".into());
    }
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    request(stream)?;
    let mut token = issue()?;
    let mut response = serde_json::to_vec(&json!({"schema_version":"1.0","assertion":token}))?;
    // The only response containing the original proof is this private channel.
    let outcome = (|| -> Result<()> {
        stream.write_all(&(response.len() as u32).to_be_bytes())?;
        stream.write_all(&response)?;
        stream.shutdown(Shutdown::Write)?;
        Ok(())
    })();
    response.fill(0);
    unsafe { token.as_bytes_mut().fill(0) };
    outcome
}
pub fn serve() -> Result<()> {
    serve_for(&DECISION)
}
pub fn serve_advisory() -> Result<()> {
    serve_for(&ADVISORY)
}
pub fn serve_mcp() -> Result<()> {
    serve_for(&MCP)
}
fn serve_for(spec: &Identity) -> Result<()> {
    if uid() != ISSUER_UID {
        return Err("LOCAL_ISSUER_UID_REQUIRED".into());
    }
    let config = read_json(spec.issuer, ISSUER_UID)?;
    if config["subject"] != spec.agent
        || config["issuer"] != ISSUER_NAME
        || config["audience"] != "veraxiv-local-workload"
        || config["development_only"] != true
    {
        return Err("FIXED_WORKER_ISSUER_REQUIRED".into());
    }
    let directory = fs::symlink_metadata(spec.directory)?;
    if !directory.is_dir()
        || directory.uid() != ISSUER_UID
        || directory.gid() != spec.group
        || directory.mode() & 0o777 != 0o710
    {
        return Err("PRIVATE_ISSUER_DIRECTORY_REQUIRED".into());
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(Path::new(spec.directory).join("service.lock"))?;
    let meta = lock.metadata()?;
    if !meta.is_file()
        || meta.uid() != ISSUER_UID
        || meta.mode() & 0o777 != 0o600
        || meta.nlink() != 1
        || unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
    {
        return Err("ISSUER_ALREADY_RUNNING".into());
    }
    match fs::symlink_metadata(spec.socket) {
        Ok(_) => {
            veraxiv_crypto::local_ipc::verify(spec.socket, ISSUER_UID, Some(spec.group))?;
            match UnixStream::connect(spec.socket) {
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(spec.socket)?
                }
                _ => return Err("ISSUER_SOCKET_ACTIVE".into()),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    let listener = UnixListener::bind(spec.socket)?;
    chown(Path::new(spec.socket), ISSUER_UID, spec.group)?;
    fs::set_permissions(spec.socket, fs::Permissions::from_mode(0o660))?;
    let original = fs::symlink_metadata(spec.socket)?;
    listener.set_nonblocking(true)?;
    STOP.store(false, Ordering::Relaxed);
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let outcome = (|| -> Result<()> {
        while !STOP.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = respond(&mut stream, spec.peer, || assertion_for(&config));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50))
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    })();
    drop(listener);
    if let Ok(meta) = fs::symlink_metadata(spec.socket) {
        if meta.dev() == original.dev()
            && meta.ino() == original.ino()
            && meta.file_type().is_socket()
        {
            let _ = fs::remove_file(spec.socket);
        }
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    fn framed(raw: &[u8]) -> Vec<u8> {
        let mut out = (raw.len() as u32).to_be_bytes().to_vec();
        out.extend(raw);
        out
    }
    fn exercise(raw: Vec<u8>, peer: u32) -> bool {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let send = std::thread::spawn(move || {
            let _ = client.write_all(&raw);
            let _ = client.shutdown(Shutdown::Write);
            let mut response = Vec::new();
            let _ = client.read_to_end(&mut response);
        });
        let issued = std::cell::Cell::new(false);
        let result = respond(&mut server, peer, || {
            issued.set(true);
            Ok("fixture.original.token".into())
        });
        drop(server);
        send.join().unwrap();
        assert_eq!(result.is_ok(), issued.get());
        issued.get()
    }
    #[test]
    fn distinct_enrollment_has_no_agent_authority_alias() {
        let e = enrollment(1_800_000_000).unwrap();
        assert_eq!(e["principal"]["principal_id"], PRINCIPAL);
        assert_eq!(e["binding"]["subject"], AGENT);
        assert_ne!(e["principal"]["principal_id"], "local-agent-principal");
        assert_eq!(e["agent"]["owner_principal_id"], "local-operator");
        assert!(!e.as_object().unwrap().contains_key("grant"));
    }
    #[test]
    fn jev_profile_selection_is_explicit_closed_and_preserves_sandbox() {
        assert_eq!(
            jev_selection("sandbox").unwrap(),
            ("local-typesafe-jev", "typesafe-jev-local")
        );
        assert_eq!(
            jev_selection("managed-deployment").unwrap(),
            ("local-typesafe-jev-deployment", "typesafe-jev-deployment")
        );
        for mode in ["", "jev-latest", "https://attacker.invalid", "tenant-other"] {
            assert!(jev_selection(mode).is_err());
        }
    }
    #[test]
    fn advisory_identity_and_profile_are_separate_without_credentials() {
        let e = enrollment_for(1_800_000_000, &ADVISORY).unwrap();
        assert_eq!(e["principal"]["principal_id"], ADVISORY.principal);
        assert_ne!(e["principal"]["principal_id"], PRINCIPAL);
        assert_ne!(e["binding"]["subject"], AGENT);
        assert_ne!(ADVISORY.socket, DECISION.socket);
        assert_ne!(ADVISORY.peer, DECISION.peer);
        let raw = serde_json::to_vec(&advisory_profile()).unwrap();
        let p = veraxiv_crypto::runtime_configuration::parse_profile(&raw).unwrap();
        assert!(p.allow_no_credential);
        assert!(p.allowed_credential_references.is_empty());
    }
    #[test]
    fn exact_original_request_is_admitted() {
        assert!(exercise(
            framed(br#"{"schema_version":"1.0","operation":"get-workload-assertion"}"#),
            uid()
        ));
    }
    #[test]
    fn request_cannot_select_subject_or_tenant() {
        for extra in ["subject", "tenant_id"] {
            let v = json!({"schema_version":"1.0","operation":"get-workload-assertion",extra:"attacker"});
            assert!(!exercise(framed(&serde_json::to_vec(&v).unwrap()), uid()));
        }
    }
    #[test]
    fn duplicate_fields_reject_before_issuance() {
        assert!(!exercise(framed(br#"{"schema_version":"1.0","operation":"get-workload-assertion","operation":"get-workload-assertion"}"#),uid()));
    }
    #[test]
    fn trailing_bytes_reject_before_issuance() {
        let mut f = framed(br#"{"schema_version":"1.0","operation":"get-workload-assertion"}"#);
        f.push(0);
        assert!(!exercise(f, uid()));
    }
    #[test]
    fn empty_and_oversized_frames_reject_before_issuance() {
        assert!(!exercise(0u32.to_be_bytes().to_vec(), uid()));
        assert!(!exercise(129u32.to_be_bytes().to_vec(), uid()));
    }
    #[test]
    fn wrong_kernel_peer_rejects_before_issuance() {
        assert!(!exercise(
            framed(br#"{"schema_version":"1.0","operation":"get-workload-assertion"}"#),
            uid() + 1
        ));
    }
}

#[cfg(test)]
mod slack_reader_identity_tests {
    use super::*;
    #[test]
    fn slack_reader_is_a_distinct_original_grantless_enrollment() {
        let request = enrollment_for(Utc::now().timestamp(), &SLACK_READER).unwrap();
        let mut checked = request.clone();
        checked["expected_generation"] = json!(0);
        veraxiv_contracts::validate("identity-enrollment", &checked).unwrap();
        assert_eq!(
            request["principal"]["principal_id"],
            slack_delivery_profile::PRINCIPAL
        );
        assert!(request.get("grant").is_none());
        assert!(request.get("scope").is_none());
        for spec in [&DECISION, &ADVISORY, &MCP] {
            assert_ne!(SLACK_READER.principal, spec.principal);
            assert_ne!(SLACK_READER.peer, spec.peer);
            assert_ne!(SLACK_READER.group, spec.group);
            assert_ne!(SLACK_READER.socket, spec.socket);
        }
    }
    #[test]
    fn original_issuer_projection_preserves_run_and_refuses_another_subject() {
        let request = enrollment_for(Utc::now().timestamp(), &SLACK_READER).unwrap();
        let base = json!({"development_only":true,"key_id":"original-key"});
        let projection = issuer_projection(&SLACK_READER, &request, &base).unwrap();
        assert_eq!(projection["run"], request["binding"]["external_run_id"]);
        assert_eq!(projection["subject"], SLACK_READER.agent);
        let mut wrong = request.clone();
        wrong["binding"]["subject"] = json!("local-agent");
        assert!(issuer_projection(&SLACK_READER, &wrong, &base).is_err());
    }
}
