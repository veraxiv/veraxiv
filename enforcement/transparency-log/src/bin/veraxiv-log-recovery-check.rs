//! Private read-only restored-log audit. No restore, promotion, signing or dispatch operation.
use postgres::{IsolationLevel, NoTls};
use serde::Deserialize;
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use veraxiv_transparency_log::recovery::{
    RecoveredCheckpoint, RecoveredEntry, RecoveryContext, verify_recovered_history,
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecurityCatalogBaseline {
    path: String,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    runtime_dsn: String,
    tenant_id: String,
    log_id: String,
    receipt_key_history_file: String,
    checkpoint_key_history_file: String,
    baseline_checkpoint_file: String,
    #[serde(default)]
    security_catalog_baseline: Option<SecurityCatalogBaseline>,
    #[serde(default)]
    p256_enabled: bool,
}
fn private_read(path: &Path, maximum: usize) -> Result<Vec<u8>, &'static str> {
    if !path.is_absolute() || std::fs::canonicalize(path).map_err(|_| "FILE_UNAVAILABLE")? != path {
        return Err("FILE_UNAVAILABLE");
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "FILE_UNAVAILABLE")?;
    let meta = file.metadata().map_err(|_| "FILE_UNAVAILABLE")?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
        || meta.len() < 2
        || meta.len() > maximum as u64
    {
        return Err("FILE_PERMISSIONS_OR_LIMIT");
    }
    let mut bytes = Vec::new();
    file.take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "FILE_UNAVAILABLE")?;
    if bytes.len() > maximum {
        return Err("FILE_PERMISSIONS_OR_LIMIT");
    }
    Ok(bytes)
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}
fn run(path: &Path) -> Result<(), &'static str> {
    let bytes = private_read(path, 65536)?;
    let config: Configuration =
        serde_json::from_value(veraxiv_crypto::parse(&bytes).map_err(|_| "CONFIG_INVALID")?)
            .map_err(|_| "CONFIG_INVALID")?;
    if config.runtime_dsn.is_empty()
        || config.runtime_dsn.len() > 8192
        || !identifier(&config.tenant_id)
        || !identifier(&config.log_id)
    {
        return Err("CONFIG_INVALID");
    }
    let mut keys = veraxiv_crypto::history::trusted_history(
        &private_read(Path::new(&config.receipt_key_history_file), 65536)?,
        &config.tenant_id,
        "execution-receipt",
        config.p256_enabled,
    )
    .map_err(|_| "TRUST_INVALID")?;
    keys.extend(
        veraxiv_crypto::history::trusted_history(
            &private_read(Path::new(&config.checkpoint_key_history_file), 65536)?,
            &config.tenant_id,
            "log-checkpoint",
            config.p256_enabled,
        )
        .map_err(|_| "TRUST_INVALID")?,
    );
    let baseline = private_read(
        Path::new(&config.baseline_checkpoint_file),
        veraxiv_crypto::MAX_BYTES,
    )?;
    let security_baseline = config
        .security_catalog_baseline
        .as_ref()
        .map(|expected| {
            let bytes = private_read(
                Path::new(&expected.path),
                veraxiv_transparency_log::security_catalog::MAX_CATALOG_BYTES,
            )?;
            veraxiv_transparency_log::security_catalog::check_pin(&bytes, &expected.sha256)?;
            Ok::<_, &'static str>((bytes, expected.sha256.clone()))
        })
        .transpose()?;
    let connection: postgres::Config = config
        .runtime_dsn
        .parse()
        .map_err(|_| "DATABASE_CONFIGURATION_INVALID")?;
    let hosts = connection.get_hosts();
    if hosts.len() != 1
        || connection.get_options().is_some()
        || connection.get_user() != Some("vrx_log_recovery_reader")
    {
        return Err("READ_ONLY_RECOVERY_ROLE_REQUIRED");
    }
    match &hosts[0] {
        postgres::config::Host::Unix(path)
            if path.is_absolute()
                && std::fs::canonicalize(path).map_err(|_| "DATABASE_CONFIGURATION_INVALID")?
                    == *path => {}
        _ => return Err("PRIVATE_DATABASE_SOCKET_REQUIRED"),
    }
    let mut client = connection
        .connect(NoTls)
        .map_err(|_| "DATABASE_UNAVAILABLE")?;
    let role=client.query_one("SELECT current_user,r.rolsuper,r.rolbypassrls,current_database(),r.rolcreatedb,r.rolcreaterole,r.rolreplication FROM pg_catalog.pg_roles r WHERE r.rolname=current_user",&[]).map_err(|_|"DATABASE_UNAVAILABLE")?;
    let database: String = role.get(3);
    let suffix = database
        .strip_prefix("veraxiv_restore_")
        .ok_or("RESTORE_TARGET_REQUIRED")?;
    if suffix.is_empty()
        || suffix.len() > 40
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        || role.get::<_, String>(0) != "vrx_log_recovery_reader"
        || role.get::<_, bool>(1)
        || role.get::<_, bool>(2)
        || role.get::<_, bool>(4)
        || role.get::<_, bool>(5)
        || role.get::<_, bool>(6)
    {
        return Err("READ_ONLY_RECOVERY_ROLE_REQUIRED");
    }
    let mut tx = client
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .map_err(|_| "DATABASE_UNAVAILABLE")?;
    tx.query_one(
        "SELECT pg_catalog.set_config('veraxiv.tenant_id',$1,true)",
        &[&config.tenant_id],
    )
    .map_err(|_| "DATABASE_UNAVAILABLE")?;
    let guarded:i64=tx.query_one("SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='vrx_log' AND c.relname IN ('entries','checkpoints','logs') AND c.relrowsecurity AND c.relforcerowsecurity",&[]).map_err(|_|"DATABASE_UNAVAILABLE")?.get(0);
    if guarded != 3 {
        return Err("RECOVERY_TENANT_GUARDS_REQUIRED");
    }
    if let Some((bytes, digest)) = &security_baseline {
        veraxiv_transparency_log::security_catalog::compare(&mut tx, bytes, digest)?;
    }
    let size=tx.query_one("SELECT count(*),COALESCE(sum(octet_length(envelope)),0)::bigint FROM vrx_log.entries WHERE tenant_id=$1 AND log_id=$2",&[&config.tenant_id,&config.log_id]).map_err(|_|"DATABASE_UNAVAILABLE")?;
    let checkpoint_size=tx.query_one("SELECT count(*),COALESCE(sum(octet_length(envelope)),0)::bigint FROM vrx_log.checkpoints WHERE tenant_id=$1 AND log_id=$2",&[&config.tenant_id,&config.log_id]).map_err(|_|"DATABASE_UNAVAILABLE")?;
    if size.get::<_, i64>(0) > 65536
        || checkpoint_size.get::<_, i64>(0) > 65536
        || size
            .get::<_, i64>(1)
            .checked_add(checkpoint_size.get::<_, i64>(1))
            .filter(|total| *total <= 128 * 1024 * 1024)
            .is_none()
    {
        return Err("RECOVERY_LIMIT");
    }
    let rows=tx.query("SELECT tree_size,receipt_id,receipt_digest,leaf_hash,envelope FROM vrx_log.entries WHERE tenant_id=$1 AND log_id=$2 ORDER BY tree_size",&[&config.tenant_id,&config.log_id]).map_err(|_|"DATABASE_UNAVAILABLE")?;
    let entries = rows
        .into_iter()
        .map(|row| {
            Ok(RecoveredEntry {
                tree_size: u64::try_from(row.get::<_, i64>(0)).map_err(|_| "RECOVERY_INVALID")?,
                receipt_id: row.get(1),
                receipt_digest: row.get(2),
                leaf_hash: row.get(3),
                envelope: row.get(4),
            })
        })
        .collect::<Result<Vec<_>, &'static str>>()?;
    let rows=tx.query("SELECT tree_size,root_hash,envelope FROM vrx_log.checkpoints WHERE tenant_id=$1 AND log_id=$2 ORDER BY tree_size",&[&config.tenant_id,&config.log_id]).map_err(|_|"DATABASE_UNAVAILABLE")?;
    let checkpoints = rows
        .into_iter()
        .map(|row| {
            Ok(RecoveredCheckpoint {
                tree_size: u64::try_from(row.get::<_, i64>(0)).map_err(|_| "RECOVERY_INVALID")?,
                root_hash: row.get(1),
                envelope: row.get(2),
            })
        })
        .collect::<Result<Vec<_>, &'static str>>()?;
    let report = verify_recovered_history(
        &entries,
        &checkpoints,
        &baseline,
        RecoveryContext {
            tenant_id: &config.tenant_id,
            log_id: &config.log_id,
            keys: &keys,
            p256_enabled: config.p256_enabled,
        },
    )
    .map_err(|_| "RECOVERED_HISTORY_INVALID_OR_ROLLED_BACK")?;
    tx.commit().map_err(|_| "DATABASE_UNAVAILABLE")?;
    println!(
        "recovered_history_validated entries={} checkpoints={} baseline_tree_size={} tree_size={} live_authority=NONE",
        report.entries, report.checkpoints, report.baseline_tree_size, report.tree_size
    );
    Ok(())
}
fn main() {
    let mut args = std::env::args_os().skip(1);
    let Some(path) = args.next() else {
        eprintln!("recovery.audit: CONFIG_REQUIRED");
        std::process::exit(2)
    };
    if args.next().is_some() {
        eprintln!("recovery.audit: INVALID_ARGUMENTS");
        std::process::exit(2)
    }
    if let Err(code) = run(Path::new(&path)) {
        eprintln!("recovery.audit: {code}");
        std::process::exit(1)
    }
}
