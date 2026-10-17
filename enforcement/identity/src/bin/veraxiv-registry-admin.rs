//! Explicit private operator client. It cannot authenticate as a web session,
//! manufacture grants, install policy, or bypass service-side authority checks.
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    env,
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        net::UnixStream,
    },
    path::Path,
    time::Duration,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    service: String,
    socket_path: String,
    expected_peer_uid: u32,
    allowed_tenants: Vec<String>,
}
fn run() -> Result<(), &'static str> {
    let uid = unsafe { libc::geteuid() };
    if uid == 0 {
        return Err("NON_ROOT_OPERATOR_REQUIRED");
    }
    let args: Vec<String> = env::args().skip(1).collect();
    let [path, operation] = args.as_slice() else {
        return Err("PRIVATE_CONFIG_AND_OPERATION_REQUIRED");
    };
    if !Path::new(path).is_absolute() {
        return Err("PRIVATE_OPERATOR_CONFIG_REQUIRED");
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| "OPERATOR_CONFIG_UNAVAILABLE")?;
    let metadata = file.metadata().map_err(|_| "OPERATOR_CONFIG_UNAVAILABLE")?;
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.mode() & 0o077 != 0
        || metadata.len() > 16_384
    {
        return Err("OPERATOR_CONFIG_REJECTED");
    }
    let mut raw = Vec::new();
    file.take(16_385)
        .read_to_end(&mut raw)
        .map_err(|_| "OPERATOR_CONFIG_UNAVAILABLE")?;
    if raw.len() > 16_384 {
        return Err("OPERATOR_CONFIG_LIMIT");
    }
    let config: Config = serde_json::from_value(
        veraxiv_crypto::parse(&raw).map_err(|_| "OPERATOR_CONFIG_REJECTED")?,
    )
    .map_err(|_| "OPERATOR_CONFIG_REJECTED")?;
    let safe = |value: &str| {
        !value.is_empty()
            && value.len() <= 128
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    };
    if config.expected_peer_uid != uid
        || config.allowed_tenants.is_empty()
        || config.allowed_tenants.len() > 128
        || config.allowed_tenants.iter().any(|tenant| !safe(tenant))
        || !Path::new(&config.socket_path).is_absolute()
        || config.socket_path.len() > 100
    {
        return Err("OPERATOR_CONFIG_REJECTED");
    }
    let (request_schema, result_schema) = match (config.service.as_str(), operation.as_str()) {
        ("identity", "enroll") => ("identity-service-request", "identity-enrollment-result"),
        ("identity", "revoke") => ("identity-service-request", "identity-revocation-result"),
        ("identity", "bootstrap-organization") => ("internal-organization-bootstrap", "internal-organization-bootstrap"),
        ("identity", "retire-organization") => (
            "internal-organization-retirement",
            "internal-organization-retirement",
        ),
        ("delegation", "install" | "import" | "admin-revoke") => {
            ("delegation-service-request", "delegation-mutation-result")
        }
        _ => return Err("OPERATOR_OPERATION_UNSUPPORTED"),
    };
    let mut input = Vec::new();
    std::io::stdin()
        .take(262_145)
        .read_to_end(&mut input)
        .map_err(|_| "OPERATOR_INPUT_UNAVAILABLE")?;
    if input.is_empty() || input.len() > 262_144 {
        return Err("OPERATOR_INPUT_LIMIT");
    }
    let body = veraxiv_crypto::parse(&input).map_err(|_| "OPERATOR_INPUT_REJECTED")?;
    let tenant_value = match (config.service.as_str(), operation.as_str()) {
        ("delegation", "install") => &body["object"]["tenant_id"],
        ("delegation", "import") => &body["envelope"]["payload"]["tenant_id"],
        _ => &body["tenant_id"],
    };
    let tenant = tenant_value
        .as_str()
        .ok_or("OPERATOR_TENANT_REQUIRED")?
        .to_owned();
    if !config
        .allowed_tenants
        .iter()
        .any(|allowed| allowed == &tenant)
    {
        return Err("OPERATOR_TENANT_FORBIDDEN");
    }
    let request = json!({"schema_version":"1.0","operation":operation,"body":body});
    if request_schema == "internal-organization-bootstrap" {
        veraxiv_crypto::organization_lifecycle::bootstrap_request(&request["body"])
            .map_err(|_| "OPERATOR_INPUT_REJECTED")?;
    } else if request_schema == "internal-organization-retirement" {
        veraxiv_crypto::organization_lifecycle::request(&request["body"])
            .map_err(|_| "OPERATOR_INPUT_REJECTED")?;
    } else {
        veraxiv_contracts::validate(request_schema, &request)
            .map_err(|_| "OPERATOR_INPUT_REJECTED")?;
    }
    veraxiv_crypto::local_ipc::verify(&config.socket_path, config.expected_peer_uid, None)
        .map_err(|_| "OPERATOR_SOCKET_REJECTED")?;
    let mut stream =
        UnixStream::connect(&config.socket_path).map_err(|_| "OPERATOR_SERVICE_UNAVAILABLE")?;
    if veraxiv_crypto::local_ipc::peer_uid(&stream).map_err(|_| "OPERATOR_SOCKET_REJECTED")?
        != config.expected_peer_uid
    {
        return Err("OPERATOR_SOCKET_REJECTED");
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|_| "OPERATOR_SERVICE_UNAVAILABLE")?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|_| "OPERATOR_SERVICE_UNAVAILABLE")?;
    let encoded =
        veraxiv_crypto::canonicalize_value(&request).map_err(|_| "OPERATOR_INPUT_REJECTED")?;
    stream
        .write_all(b"Admin\n")
        .and_then(|_| stream.write_all(&encoded))
        .map_err(|_| "OPERATOR_RESPONSE_UNKNOWN")?;
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(|_| "OPERATOR_RESPONSE_UNKNOWN")?;
    let mut response = Vec::new();
    stream
        .take(1_048_577)
        .read_to_end(&mut response)
        .map_err(|_| "OPERATOR_RESPONSE_UNKNOWN")?;
    if response.len() > 1_048_576 {
        return Err("OPERATOR_RESPONSE_UNKNOWN");
    }
    let value = veraxiv_crypto::parse(&response).map_err(|_| "OPERATOR_RESPONSE_UNKNOWN")?;
    if value["status"] != 200 {
        return Err("OPERATOR_SERVICE_REJECTED");
    }
    if value.as_object().is_none_or(|fields| fields.len() != 2) {
        return Err("OPERATOR_RESPONSE_UNKNOWN");
    }
    let data = &value["data"];
    if result_schema == "internal-organization-bootstrap" {
        let parsed = veraxiv_crypto::organization_lifecycle::bootstrap_request(&request["body"])
            .map_err(|_| "OPERATOR_INPUT_REJECTED")?;
        veraxiv_crypto::organization_lifecycle::bootstrap_result(data, &parsed)
            .map_err(|_| "OPERATOR_RESPONSE_UNKNOWN")?;
    } else if result_schema == "internal-organization-retirement" {
        let parsed = veraxiv_crypto::organization_lifecycle::request(&request["body"])
            .map_err(|_| "OPERATOR_INPUT_REJECTED")?;
        veraxiv_crypto::organization_lifecycle::result(data, &tenant, &parsed.organization_id)
            .map_err(|_| "OPERATOR_RESPONSE_UNKNOWN")?;
        if data["version"].as_u64() != parsed.expected_version.checked_add(1) {
            return Err("OPERATOR_RESPONSE_UNKNOWN");
        }
    } else {
        veraxiv_contracts::validate(result_schema, data)
            .map_err(|_| "OPERATOR_RESPONSE_UNKNOWN")?;
    }
    if data["tenant_id"] != tenant {
        return Err("OPERATOR_RESPONSE_UNKNOWN");
    }
    println!(
        "{} {} recorded for tenant {}",
        config.service, operation, tenant
    );
    // Only validated public identifiers/digests are printed; no envelope/body.
    for field in [
        "event_id",
        "object_id",
        "instance_id",
        "binding_id",
        "digest",
        "identity_generation",
        "delegation_generation",
        "version",
        "status",
    ] {
        if let Some(value) = data.get(field) {
            match value {
                Value::String(value) => println!("{field}: {value}"),
                Value::Number(value) => println!("{field}: {value}"),
                _ => return Err("OPERATOR_RESPONSE_UNKNOWN"),
            }
        }
    }
    Ok(())
}
fn main() {
    if let Err(code) = run() {
        eprintln!("{code}");
        if code == "OPERATOR_RESPONSE_UNKNOWN" {
            eprintln!(
                "The request may have committed. Reconcile stored state; do not blindly retry a protected change."
            );
        }
        std::process::exit(1);
    }
}
