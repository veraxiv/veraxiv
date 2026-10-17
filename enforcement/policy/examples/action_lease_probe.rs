//! Disposable-PostgreSQL acceptance probe for Rust-owned outbox leasing.
//! Lease tokens are written only to an owner-only temporary file, never stdout.
use chrono::{Duration, Utc};
use serde_json::json;
use std::{env, fs, os::unix::fs::PermissionsExt};
use veraxiv_policy::lease_action_proposal;

fn required(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("missing {name}"))
}

fn run() -> Result<(), String> {
    let dsn = required("VERAXIV_LEASE_DATABASE_URL");
    let tenant = required("VERAXIV_LEASE_TENANT_ID");
    let action = required("VERAXIV_LEASE_ACTION_ID");
    let principal = required("VERAXIV_LEASE_PRINCIPAL_ID");
    let owner = required("VERAXIV_LEASE_OWNER");
    let output_path = required("VERAXIV_LEASE_OUTPUT_FILE");
    let mut db = postgres::Client::connect(&dsn, postgres::NoTls)
        .map_err(|error| format!("database: {error}"))?;
    let lease = lease_action_proposal(
        &mut db,
        &tenant,
        &action,
        &principal,
        &owner,
        Utc::now(),
        Duration::seconds(30),
    )
    .map_err(|error| format!("lease: {error:?}"))?;
    let output = json!({
        "tenant_id":lease.tenant_id,
        "action_id":lease.action_id,
        "event_id":lease.event_id,
        "principal_id":lease.principal_id,
        "request_digest":lease.request_digest,
        "lease_owner":lease.lease_owner,
        "lease_token":lease.lease_token,
        "lease_until":lease.lease_until,
        "attempt":lease.attempt,
        "intent":lease.intent,
    });
    fs::write(
        &output_path,
        serde_json::to_vec(&output).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    fs::set_permissions(output_path, fs::Permissions::from_mode(0o600))
        .map_err(|error| error.to_string())?;
    println!("{{\"status\":\"leased\",\"attempt\":{}}}", lease.attempt);
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("S22_LEASE_REJECTED: {error}");
        std::process::exit(1);
    }
}
