//! Local product provisioning, separate from the Markdown agent harness.
//! Mutations go through the identity admin protocol; database access is read-only.
#![recursion_limit = "256"]
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{SecondsFormat, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rsa::{
    RsaPrivateKey,
    pkcs1::EncodeRsaPrivateKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding},
    traits::PublicKeyParts,
};
use serde_json::{Value, json};
use std::{
    env,
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::UnixStream,
            process::CommandExt,
        },
    },
    path::Path,
    process::Command,
    time::Duration,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
mod access;
mod agent;
mod application_secret_profile;
mod channel_reviewers;
mod decision_worker;
mod delegation;
mod execution;
mod policy;
mod runtime_configuration;
mod slack_delivery_profile;
mod slack_installation;
mod target;
mod teams_delivery_profile;
mod teams_installation;
const IDENTITY_UID: u32 = 21001;
const ISSUER_UID: u32 = 21008;
const WORKLOAD_GID: u32 = 21010;
const CONFIG: &str = "/run/identity-config/service.json";
const ENROLLMENT: &str = "/run/identity-config/enrollment.json";
const ISSUER: &str = "/run/local-workload/issuer.json";
const KEY: &str = "/run/local-workload/issuer.pem";
const ISSUER_NAME: &str = "https://workload.localhost.invalid/veraxiv-development";

fn uid() -> u32 {
    unsafe { libc::geteuid() }
}
fn random() -> Result<String> {
    let mut bytes = [0; 32];
    getrandom::getrandom(&mut bytes).map_err(|_| "RANDOM_UNAVAILABLE")?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}
fn identifier() -> Result<String> {
    Ok(format!("local-{}", random()?))
}
fn timestamp(seconds: i64) -> Result<String> {
    Ok(chrono::DateTime::from_timestamp(seconds, 0)
        .ok_or("INVALID_TIME")?
        .to_rfc3339_opts(SecondsFormat::Millis, true))
}
fn owned(path: &Path, owner: u32) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file()
        || meta.uid() != owner
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
        || meta.len() > 98_304
    {
        return Err("PRIVATE_FILE_REQUIRED".into());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let opened = file.metadata()?;
    if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
        return Err("FILE_CHANGED".into());
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(98_305)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 98_304 {
        return Err("FILE_TOO_LARGE".into());
    }
    Ok(bytes)
}
fn read_json(path: &str, owner: u32) -> Result<Value> {
    veraxiv_crypto::parse(&owned(Path::new(path), owner)?).map_err(|_| "INVALID_CONFIG".into())
}
fn chown(path: &Path, owner: u32, group: u32) -> Result<()> {
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    if unsafe { libc::chown(path.as_ptr(), owner, group) } != 0 {
        return Err("OWNERSHIP_FAILED".into());
    }
    Ok(())
}
fn directory(path: &str, owner: u32, group: u32, mode: u32) -> Result<()> {
    let p = Path::new(path);
    if !p.exists() {
        fs::create_dir(p)?;
    }
    let meta = fs::symlink_metadata(p)?;
    if !meta.is_dir() || ![0, owner].contains(&meta.uid()) {
        return Err("UNSAFE_DIRECTORY".into());
    }
    chown(p, owner, group)?;
    fs::set_permissions(p, fs::Permissions::from_mode(mode))?;
    Ok(())
}
fn write_private(path: &str, bytes: &[u8], owner: u32, group: u32, replace: bool) -> Result<()> {
    let path = Path::new(path);
    if fs::symlink_metadata(path).is_ok() {
        owned(path, owner)?;
        if !replace {
            return Err("EXISTING_MATERIAL_PRESERVED".into());
        }
    }
    let temporary = path.with_extension(format!("new-{}", identifier()?));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        chown(&temporary, owner, group)?;
        fs::rename(&temporary, path)?;
        OpenOptions::new()
            .read(true)
            .open(path.parent().ok_or("INVALID_PATH")?)?
            .sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
fn write_json(path: &str, value: &Value, owner: u32, group: u32, replace: bool) -> Result<()> {
    write_private(path, &serde_json::to_vec(value)?, owner, group, replace)
}
fn required<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value[name].as_str().ok_or_else(|| "INVALID_CONFIG".into())
}

fn initialize() -> Result<()> {
    if uid() != 0 {
        return Err("LOCAL_INITIALIZER_REQUIRES_ROOT".into());
    }
    let slack_reader = slack_delivery_profile::enabled()?;
    let teams_reader = teams_delivery_profile::enabled()?;
    let control_uid: u32 = env::var("VERAXIV_LOCAL_CONTROL_UID")?.parse()?;
    let control_gid: u32 = env::var("VERAXIV_LOCAL_CONTROL_GID")?.parse()?;
    if control_uid == 0
        || control_uid == application_secret_profile::UID
        || (21001..=21008).contains(&control_uid)
    {
        return Err("CONTROL_UID_MUST_BE_DISTINCT".into());
    }
    if slack_reader && control_uid == slack_delivery_profile::UID {
        return Err("CONTROL_UID_MUST_BE_DISTINCT".into());
    }
    if teams_reader && control_uid == teams_delivery_profile::UID {
        return Err("CONTROL_UID_MUST_BE_DISTINCT".into());
    }
    if control_uid == slack_installation::UID {
        return Err("CONTROL_UID_MUST_BE_DISTINCT".into());
    }
    if control_gid == 0 {
        return Err("NON_ROOT_CONTROL_GROUP_REQUIRED".into());
    }
    let initialize_lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/run/identity-config/initialize.lock")?;
    let lock_metadata = initialize_lock.metadata()?;
    if !lock_metadata.is_file() || lock_metadata.uid() != 0 || lock_metadata.mode() & 0o777 != 0o600
    {
        return Err("UNSAFE_INITIALIZER_LOCK".into());
    }
    if unsafe { libc::flock(initialize_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("LOCAL_INITIALIZER_ALREADY_RUNNING".into());
    }
    policy::initialize(control_uid, control_gid)?;
    directory("/run/identity-config", IDENTITY_UID, IDENTITY_UID, 0o700)?;
    let console_access = access::initialize(control_uid, control_gid)?;
    let channel_reviewers = channel_reviewers::initialize(control_uid, control_gid)?;
    let runtime_configuration = runtime_configuration::initialize(control_uid, control_gid)?;
    let mut workload_uids = vec![control_uid, IDENTITY_UID];
    if let Ok(configured) = env::var("VERAXIV_LOCAL_RUNTIME_WORKLOAD_UIDS") {
        if configured.len() > 2048 {
            return Err("RUNTIME_WORKLOAD_UIDS_INVALID".into());
        }
        for text in configured.split(',').filter(|value| !value.is_empty()) {
            let uid: u32 = text.parse().map_err(|_| "RUNTIME_WORKLOAD_UIDS_INVALID")?;
            if uid == 0 || workload_uids.contains(&uid) || workload_uids.len() >= 100 {
                return Err("RUNTIME_WORKLOAD_UIDS_INVALID".into());
            }
            workload_uids.push(uid);
        }
    }
    directory("/run/identity-admin", IDENTITY_UID, IDENTITY_UID, 0o700)?;
    directory("/run/identity-workload", IDENTITY_UID, WORKLOAD_GID, 0o710)?;
    directory("/run/local-workload", ISSUER_UID, ISSUER_UID, 0o700)?;
    let private_key = if Path::new(KEY).exists() {
        RsaPrivateKey::from_pkcs8_pem(std::str::from_utf8(&owned(Path::new(KEY), ISSUER_UID)?)?)?
    } else {
        let key = RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 3072)?;
        write_private(
            KEY,
            key.to_pkcs8_pem(LineEnding::LF)?.as_bytes(),
            ISSUER_UID,
            ISSUER_UID,
            false,
        )?;
        key
    };
    let key_id = if Path::new(ISSUER).exists() {
        required(&read_json(ISSUER, ISSUER_UID)?, "key_id")?.to_owned()
    } else {
        identifier()?
    };
    let jwks = json!({"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":key_id,
        "n":URL_SAFE_NO_PAD.encode(private_key.n().to_bytes_be()),"e":URL_SAFE_NO_PAD.encode(private_key.e().to_bytes_be())}]});
    write_json(
        "/run/identity-config/jwks.json",
        &jwks,
        IDENTITY_UID,
        IDENTITY_UID,
        true,
    )?;
    let now = Utc::now().timestamp();
    let replay_key = if Path::new(CONFIG).exists() {
        required(&read_json(CONFIG, IDENTITY_UID)?, "replay_key")?.to_owned()
    } else {
        random()?
    };
    let enrollment = if Path::new(ENROLLMENT).exists() {
        let previous = read_json(ENROLLMENT, IDENTITY_UID)?;
        if chrono::DateTime::parse_from_rfc3339(required(&previous["instance"], "expires_at")?)?
            .timestamp()
            > now + 120
        {
            previous
        } else {
            new_enrollment(now)?
        }
    } else {
        new_enrollment(now)?
    };
    write_json(ENROLLMENT, &enrollment, IDENTITY_UID, IDENTITY_UID, true)?;
    write_json(
        ISSUER,
        &json!({"development_only":true,"key_id":key_id,"issuer":ISSUER_NAME,
        "audience":"veraxiv-local-workload","subject":"local-agent","run":enrollment["binding"]["external_run_id"],
        "not_after":enrollment["binding"]["expires_at"]}),
        ISSUER_UID,
        ISSUER_UID,
        true,
    )?;
    let mut config = json!({"workload_socket":"/run/identity-workload/workload.sock","workload_socket_gid":WORKLOAD_GID,
        "admin_socket":"/run/identity-admin/admin.sock",
        "runtime_dsn":"host=/run/veraxiv-postgres dbname=veraxiv user=vrx_identity_runtime",
        "admin_dsn":"host=/run/veraxiv-postgres dbname=veraxiv user=vrx_identity_admin",
        "profile_id":"veraxiv-local-workload","profile":{"issuer":ISSUER_NAME,"audience":"veraxiv-local-workload",
            "authorized_party":"veraxiv-local-agent","token_type":"JWT","run_claim":"run",
            "maximum_lifetime":120,"future_skew":2,"clock_tolerance":1},
        "jwks_path":"/run/identity-config/jwks.json","fresh_until":now+604800,"replay_key":replay_key,
        "workload_uids":workload_uids,"admin_uids":[IDENTITY_UID],"trust_uids":[IDENTITY_UID],
        "admin_tenants":["tenant-local"],"development_local":true,"clock_uncertainty":0,
        "io_timeout_seconds":5,"maximum_connections":64,"telemetry_path":"/run/identity-config/telemetry.jsonl",
        "console_access":[console_access],
        "runtime_configuration":runtime_configuration.into_iter().collect::<Vec<_>>(),
        "human_admin":{"profile":{"issuer":env::var("VERAXIV_LOCAL_HUMAN_ISSUER")?,"audience":"veraxiv-console",
            "authorized_party":"veraxiv-console","token_type":"JWT","run_claim":"sid",
            "maximum_lifetime":600,"future_skew":2,"clock_tolerance":1},
            "required_acr":"1","required_amr":"otp","maximum_step_up_age_seconds":300,
            "jwks_path":"/run/identity-config/human-trust.json","allowed_uids":[control_uid]}});
    if let Some(entry) = channel_reviewers {
        config["channel_reviewers"] = json!([entry]);
    }
    write_json(CONFIG, &config, IDENTITY_UID, IDENTITY_UID, true)?;
    write_json(
        "/run/identity-config/operator.json",
        &json!({"service":"identity",
        "socket_path":"/run/identity-admin/admin.sock","expected_peer_uid":IDENTITY_UID,
        "allowed_tenants":["tenant-local"]}),
        IDENTITY_UID,
        IDENTITY_UID,
        true,
    )?;
    delegation::initialize(&config)?;
    decision_worker::initialize_slack_reader(&config)?;
    decision_worker::initialize_teams_reader(&config)?;
    slack_installation::initialize(control_uid)?;
    teams_installation::initialize(control_uid)?;
    execution::initialize(&config, control_uid)?;
    if !Path::new("/run/identity-config/telemetry.jsonl").exists() {
        write_private(
            "/run/identity-config/telemetry.jsonl",
            b"",
            IDENTITY_UID,
            IDENTITY_UID,
            false,
        )?;
    }
    decision_worker::initialize()?;
    decision_worker::initialize_advisory()?;
    decision_worker::initialize_mcp()?;
    println!("Local workload identity configuration prepared; keys and replay boundary preserved.");
    Ok(())
}
fn new_enrollment(now: i64) -> Result<Value> {
    let run = identifier()?;
    let base = json!({"schema_version":"1.0","tenant_id":"tenant-local","organization_id":"org-local","status":"active"});
    let object = |fields: Value| {
        let mut result = base.clone();
        result
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        result
    };
    Ok(
        json!({"schema_version":"1.0","tenant_id":"tenant-local","expected_generation":null,"idempotency_key":identifier()?,
        "organization":object(json!({"version":1})),
        "owner":object(json!({"principal_id":"local-operator","principal_type":"human"})),
        "principal":object(json!({"principal_id":"local-agent-principal","principal_type":"agent"})),
        "agent":object(json!({"agent_id":"local-agent","owner_principal_id":"local-operator","runtime_type":"custom","trust_domain":"local-development"})),
        "instance":object(json!({"instance_id":format!("instance-{run}"),"agent_id":"local-agent","principal_id":"local-agent-principal",
            "created_at":timestamp(now-1)?,"expires_at":timestamp(now+2592000)?})),
        "binding":object(json!({"binding_id":format!("binding-{run}"),"agent_id":"local-agent","principal_id":"local-agent-principal",
            "instance_id":format!("instance-{run}"),"issuer":ISSUER_NAME,"subject":"local-agent","external_run_id":run,
            "audience":"veraxiv-local-workload","purpose":"workload","version":1,"not_before":timestamp(now-1)?,"expires_at":timestamp(now+2592000)?}))}),
    )
}
fn exchange(path: &str, header: &str, operation: &str, body: Value) -> Result<Value> {
    let mut socket = UnixStream::connect(path)?;
    socket.set_read_timeout(Some(Duration::from_secs(10)))?;
    socket.set_write_timeout(Some(Duration::from_secs(10)))?;
    write!(
        socket,
        "{header}\n{}",
        json!({"schema_version":"1.0","operation":operation,"body":body})
    )?;
    socket.shutdown(std::net::Shutdown::Write)?;
    let mut response = Vec::new();
    socket.take(98_305).read_to_end(&mut response)?;
    if response.len() > 98_304 {
        return Err("RESPONSE_TOO_LARGE".into());
    }
    veraxiv_crypto::parse(&response).map_err(|_| "INVALID_SERVICE_RESPONSE".into())
}
fn admin(config: &Value, operation: &str, body: Value) -> Result<Value> {
    admin_for(config, IDENTITY_UID, operation, body)
}
fn admin_for(config: &Value, owner: u32, operation: &str, body: Value) -> Result<Value> {
    let path = Path::new(required(config, "admin_socket")?);
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_socket() || meta.uid() != owner || meta.mode() & 0o077 != 0 {
        return Err("UNTRUSTED_ADMIN_SOCKET".into());
    }
    let response = exchange(
        path.to_str().ok_or("INVALID_PATH")?,
        "Admin",
        operation,
        body,
    )?;
    if response["status"] != 200 {
        return Err("IDENTITY_ADMIN_REJECTED".into());
    }
    Ok(response["data"].clone())
}
fn provision() -> Result<()> {
    if uid() != IDENTITY_UID {
        return Err("IDENTITY_OPERATOR_UID_REQUIRED".into());
    }
    let config = read_json(CONFIG, IDENTITY_UID)?;
    let mut database = postgres::Client::connect(required(&config, "admin_dsn")?, postgres::NoTls)?;
    let mut tx = database.transaction()?;
    tx.batch_execute("SET TRANSACTION READ ONLY")?;
    let role = tx.query_one("SELECT current_user,rolsuper,rolbypassrls FROM pg_catalog.pg_roles WHERE rolname=current_user", &[])?;
    if role.get::<_, &str>(0) != "vrx_identity_admin"
        || role.get::<_, bool>(1)
        || role.get::<_, bool>(2)
    {
        return Err("RESTRICTED_ADMIN_ROLE_REQUIRED".into());
    }
    let row = tx.query_opt(
        "SELECT revision,status FROM vrx_identity.profiles WHERE profile_id=$1",
        &[&required(&config, "profile_id")?],
    )?;
    let revision = match row {
        Some(row) if row.get::<_, &str>("status") == "active" => row.get::<_, i64>("revision"),
        Some(_) => return Err("DISABLED_TRUST_NOT_REACTIVATED".into()),
        None => 0,
    };
    tx.query_one(
        "SELECT set_config('veraxiv.tenant_id','tenant-local',true)",
        &[],
    )?;
    let tenant = tx.query_opt("SELECT identity_generation,status FROM vrx_identity.tenants WHERE tenant_id='tenant-local'", &[])?;
    let generation = match tenant {
        Some(row) if row.get::<_, &str>("status") == "active" => {
            row.get::<_, i64>("identity_generation")
        }
        Some(_) => return Err("INACTIVE_TENANT_NOT_REACTIVATED".into()),
        None => 0,
    };
    tx.commit()?;
    admin(
        &config,
        "refresh-trust",
        json!({"expected_revision":revision}),
    )?;
    let mut enrollment = read_json(ENROLLMENT, IDENTITY_UID)?;
    if enrollment["expected_generation"].is_null() {
        enrollment["expected_generation"] = json!(generation);
        write_json(ENROLLMENT, &enrollment, IDENTITY_UID, IDENTITY_UID, true)?;
    }
    veraxiv_contracts::validate("identity-enrollment", &enrollment)
        .map_err(|_| "INVALID_ENROLLMENT")?;
    admin(&config, "enroll", enrollment)?;
    println!(
        "Local agent enrolled through identity authority; execution permission has not been granted."
    );
    Ok(())
}
fn workload_assertion() -> Result<String> {
    if uid() != ISSUER_UID {
        return Err("LOCAL_ISSUER_UID_REQUIRED".into());
    }
    let config = read_json(ISSUER, ISSUER_UID)?;
    assertion_for(&config)
}
fn assertion_for(config: &Value) -> Result<String> {
    if config["development_only"] != true {
        return Err("DEVELOPMENT_ISSUER_REQUIRED".into());
    }
    let now = Utc::now().timestamp();
    let not_after =
        chrono::DateTime::parse_from_rfc3339(required(&config, "not_after")?)?.timestamp();
    if not_after <= now + 60 {
        return Err("LOCAL_INSTANCE_EXPIRED".into());
    }
    let mut private_pem = owned(Path::new(KEY), ISSUER_UID)?;
    let private = RsaPrivateKey::from_pkcs8_pem(std::str::from_utf8(&private_pem)?)?;
    private_pem.fill(0);
    let private_der = private.to_pkcs1_der()?;
    let key = EncodingKey::from_rsa_der(private_der.as_bytes());
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(required(&config, "key_id")?.to_owned());
    header.typ = Some("JWT".into());
    let claims = json!({"iss":required(&config,"issuer")?,"aud":required(&config,"audience")?,
        "sub":required(&config,"subject")?,"azp":"veraxiv-local-agent","run":required(&config,"run")?,
        "iat":now,"exp":now+60,"jti":identifier()?});
    Ok(jsonwebtoken::encode(&header, &claims, &key)?)
}
fn assertion() -> Result<()> {
    println!("{}", workload_assertion()?);
    Ok(())
}
fn serve() -> Result<()> {
    serve_config(CONFIG, IDENTITY_UID, "/usr/local/bin/veraxiv-identity")
}
fn serve_config(config_path: &str, owner: u32, binary: &str) -> Result<()> {
    if uid() != owner {
        return Err("SERVICE_UID_REQUIRED".into());
    }
    let config = read_json(config_path, owner)?;
    let lock_path = Path::new(config_path)
        .parent()
        .ok_or("INVALID_PATH")?
        .join("service.lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock_path)?;
    let meta = lock.metadata()?;
    if !meta.is_file() || meta.uid() != uid() || meta.mode() & 0o077 != 0 {
        return Err("UNSAFE_LOCK".into());
    }
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("IDENTITY_ALREADY_RUNNING".into());
    }
    let fields: &[&str] = if config["socket_path"].is_string() {
        &["socket_path"]
    } else if config["workload_socket"].is_string() {
        &["workload_socket", "admin_socket"]
    } else {
        &[]
    };
    for &field in fields {
        let path = Path::new(required(&config, field)?);
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                let group_field = if field == "socket_path" {
                    "socket_gid"
                } else {
                    "workload_socket_gid"
                };
                let expected = if field != "admin_socket" && config[group_field].is_u64() {
                    0o660
                } else {
                    0o600
                };
                if !meta.file_type().is_socket()
                    || meta.uid() != uid()
                    || meta.mode() & 0o777 != expected
                {
                    return Err("UNSAFE_STALE_SOCKET".into());
                }
                if expected == 0o660 && config[group_field].as_u64() != Some(u64::from(meta.gid()))
                {
                    return Err("UNSAFE_STALE_SOCKET_GROUP".into());
                }
                match UnixStream::connect(path) {
                    Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                        fs::remove_file(path)?
                    }
                    _ => return Err("SOCKET_STILL_ACTIVE".into()),
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
    }
    // Keep the ownership lock through exec and the entire daemon lifetime.
    if unsafe { libc::fcntl(lock.as_raw_fd(), libc::F_SETFD, 0) } != 0 {
        return Err("LOCK_TRANSFER_FAILED".into());
    }
    let mut command = Command::new(binary);
    command.arg(config_path);
    if binary == "/usr/local/bin/veraxiv-receipt-worker" {
        command.arg("--watch");
    }
    let error = command.exec();
    Err(error.into())
}
fn ready() -> Result<()> {
    let config = read_json(CONFIG, IDENTITY_UID)?;
    let response = exchange(
        required(&config, "workload_socket")?,
        "Authorization: Bearer readiness",
        "identity",
        json!({"schema_version":"1.0"}),
    )?;
    if response["status"] != 401 {
        return Err("IDENTITY_NOT_READY".into());
    }
    Ok(())
}
fn ready_delegation() -> Result<()> {
    let config = read_json(delegation::CONFIG_PATH, delegation::UID)?;
    let response = exchange(
        required(&config, "workload_socket")?,
        "Authorization: Bearer readiness",
        "inspect",
        json!({"schema_version":"1.0","leaf_id":"readiness"}),
    )?;
    if response["status"] != 401 {
        return Err("DELEGATION_NOT_READY".into());
    }
    Ok(())
}
fn ready_execution(path: &str, owner: u32) -> Result<()> {
    if uid() != owner {
        return Err("SERVICE_UID_REQUIRED".into());
    }
    let config = read_json(path, owner)?;
    let group = config["socket_gid"]
        .as_u64()
        .map(u32::try_from)
        .transpose()?;
    veraxiv_crypto::local_ipc::verify(required(&config, "socket_path")?, owner, group)?;
    let mut database =
        postgres::Client::connect(required(&config, "runtime_dsn")?, postgres::NoTls)?;
    let role = database.query_one("SELECT current_user,rolsuper,rolbypassrls FROM pg_catalog.pg_roles WHERE rolname=current_user", &[])?;
    let expected_role =
        if owner == application_secret_profile::UID && path == application_secret_profile::CONFIG {
            "vrx_secret_runtime"
        } else {
            "vrx_identity_runtime"
        };
    if role.get::<_, &str>(0) != expected_role || role.get::<_, bool>(1) || role.get::<_, bool>(2) {
        return Err("RESTRICTED_RUNTIME_ROLE_REQUIRED".into());
    }
    let _ = UnixStream::connect(required(&config, "socket_path")?)?;
    Ok(())
}
fn run() -> Result<()> {
    if env::var("VERAXIV_LOCAL_BOOTSTRAP").as_deref() != Ok("development-only") {
        return Err("EXPLICIT_LOCAL_MODE_REQUIRED".into());
    }
    let arguments: Vec<String> = env::args().collect();
    if !(2..=3).contains(&arguments.len()) {
        return Err("COMMAND_REQUIRED".into());
    }
    if matches!(
        arguments[1].as_str(),
        "normalize-postgres"
            | "propose"
            | "evaluate"
            | "decision"
            | "state"
            | "execute"
            | "target"
            | "register-task"
            | "task-digest"
    ) {
        return agent::run(&arguments[1], arguments.get(2).map(String::as_str));
    }
    if arguments.len() != 2 {
        return Err("UNEXPECTED_ARGUMENT".into());
    }
    match arguments[1].as_str() {
        "application-secret-scope" | "application-secret-catalog" => {
            let source = application_secret_profile::load()?
                .ok_or("PRIVATE_APPLICATION_SECRET_PROFILE_REQUIRED")?;
            let value = if arguments[1] == "application-secret-scope" {
                application_secret_profile::scope(&source)?
            } else {
                json!({"tenant_id":"tenant-local","profiles":[application_secret_profile::runtime_profile(&source)?]})
            };
            println!("{}", serde_json::to_string(&value)?);
            Ok(())
        }
        "serve-secret-custodian" => serve_config(
            application_secret_profile::CONFIG,
            application_secret_profile::UID,
            "/usr/local/bin/veraxiv-secret-custodian",
        ),
        "ready-secret-custodian" => ready_execution(
            application_secret_profile::CONFIG,
            application_secret_profile::UID,
        ),
        "initialize" => initialize(),
        "provision" => provision(),
        "assertion" => assertion(),
        "serve" => serve(),
        "ready" => ready(),
        "provision-slack-reader" => decision_worker::provision_slack_reader(),
        "provision-slack-installation" => slack_installation::provision(),
        "provision-teams-installation" => teams_installation::provision(),
        "provision-teams-reader" => decision_worker::provision_teams_reader(),
        "serve-teams-reader-issuer" => decision_worker::serve_teams_reader(),
        "serve-slack-reader-issuer" => decision_worker::serve_slack_reader(),
        "provision-decision-worker" => decision_worker::provision(),
        "serve-decision-issuer" => decision_worker::serve(),
        "provision-advisory-worker" => decision_worker::provision_advisory(),
        "serve-advisory-issuer" => decision_worker::serve_advisory(),
        "serve-mcp-issuer" => decision_worker::serve_mcp(),
        "provision-delegation" => delegation::provision(),
        "serve-delegation" => serve_config(
            delegation::CONFIG_PATH,
            delegation::UID,
            "/usr/local/bin/veraxiv-delegation",
        ),
        "ready-delegation" => ready_delegation(),
        "serve-gateway" => serve_config(
            execution::GATEWAY_CONFIG,
            execution::GATEWAY_UID,
            "/usr/local/bin/veraxiv-gateway",
        ),
        "serve-runner" => serve_config(
            execution::RUNNER_CONFIG,
            execution::RUNNER_UID,
            "/usr/local/bin/veraxiv-runner",
        ),
        "ready-gateway" => ready_execution(execution::GATEWAY_CONFIG, execution::GATEWAY_UID),
        "ready-runner" => ready_execution(execution::RUNNER_CONFIG, execution::RUNNER_UID),
        "serve-log" => serve_config(
            execution::LOG_CONFIG,
            execution::LOG_UID,
            "/usr/local/bin/veraxiv-logd",
        ),
        "ready-log" => ready_execution(execution::LOG_CONFIG, execution::LOG_UID),
        "serve-receipts" => serve_config(
            execution::RECEIPT_CONFIG,
            execution::RECEIPT_UID,
            "/usr/local/bin/veraxiv-receipt-worker",
        ),
        _ => Err("UNKNOWN_LOCAL_IDENTITY_COMMAND".into()),
    }
}
fn main() {
    if let Err(error) = run() {
        // Only bounded internal-style codes; never print OS/SQL/token details.
        let code = error.to_string();
        if !code.is_empty()
            && code.len() <= 96
            && code
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        {
            eprintln!("LOCAL_PRODUCT_OPERATION_FAILED: {code}");
        } else {
            eprintln!(
                "LOCAL_PRODUCT_OPERATION_FAILED: check local configuration, ownership, service availability and authority state"
            );
        }
        std::process::exit(1);
    }
}
