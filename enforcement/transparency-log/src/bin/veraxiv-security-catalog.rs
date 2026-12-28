//! Independently retained catalog metadata baseline. Never restores/promotes authority.
use postgres::{IsolationLevel, NoTls};
use serde::Deserialize;
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::Duration,
};
use veraxiv_transparency_log::security_catalog::{MAX_CATALOG_BYTES, check_pin, compare, snapshot};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    runtime_dsn: String,
    expected_database: String,
    baseline_file: String,
    #[serde(default)]
    expected_sha256: Option<String>,
}
fn private_parent(path: &Path) -> Result<(), &'static str> {
    if !path.is_absolute() {
        return Err("PRIVATE_FILE_REQUIRED");
    }
    let parent = path.parent().ok_or("PRIVATE_FILE_REQUIRED")?;
    if std::fs::canonicalize(parent).map_err(|_| "PRIVATE_FILE_REQUIRED")? != parent {
        return Err("PRIVATE_FILE_REQUIRED");
    }
    let metadata = std::fs::symlink_metadata(parent).map_err(|_| "PRIVATE_FILE_REQUIRED")?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err("PRIVATE_FILE_REQUIRED");
    };
    Ok(())
}
fn private_read(path: &Path, maximum: usize) -> Result<Vec<u8>, &'static str> {
    private_parent(path)?;
    if std::fs::canonicalize(path).map_err(|_| "PRIVATE_FILE_REQUIRED")? != path {
        return Err("PRIVATE_FILE_REQUIRED");
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "PRIVATE_FILE_REQUIRED")?;
    let metadata = file.metadata().map_err(|_| "PRIVATE_FILE_REQUIRED")?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.len() < 2
        || metadata.len() > maximum as u64
    {
        return Err("PRIVATE_FILE_REQUIRED");
    }
    let mut raw = Vec::new();
    file.take(maximum as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "PRIVATE_FILE_REQUIRED")?;
    if raw.len() > maximum {
        return Err("PRIVATE_FILE_REQUIRED");
    };
    Ok(raw)
}
fn run(mode: &str, path: &Path) -> Result<(), &'static str> {
    let raw = private_read(path, 65536)?;
    let config: Configuration =
        serde_json::from_value(veraxiv_crypto::parse(&raw).map_err(|_| "CONFIG_INVALID")?)
            .map_err(|_| "CONFIG_INVALID")?;
    if !["capture", "check"].contains(&mode)
        || config.runtime_dsn.len() > 8192
        || config.runtime_dsn.is_empty()
        || config.expected_database.is_empty()
        || config.expected_database.len() > 63
        || !config
            .expected_database
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        || Path::new(&config.baseline_file) == path
    {
        return Err("CONFIG_INVALID");
    }
    private_parent(Path::new(&config.baseline_file))?;
    let baseline = if mode == "check" {
        let digest = config
            .expected_sha256
            .as_deref()
            .ok_or("SECURITY_BASELINE_PIN_REQUIRED")?;
        let bytes = private_read(Path::new(&config.baseline_file), MAX_CATALOG_BYTES)?;
        check_pin(&bytes, digest)?;
        Some(bytes)
    } else {
        if config.expected_sha256.is_some() {
            return Err("CAPTURE_REQUIRES_NEW_UNPINNED_BASELINE");
        }
        if Path::new(&config.baseline_file)
            .try_exists()
            .map_err(|_| "PRIVATE_FILE_REQUIRED")?
        {
            return Err("BASELINE_ALREADY_EXISTS");
        };
        None
    };
    let mut connection: postgres::Config = config
        .runtime_dsn
        .parse()
        .map_err(|_| "DATABASE_CONFIGURATION_INVALID")?;
    if connection.get_user() != Some("vrx_log_recovery_reader")
        || connection.get_options().is_some()
        || connection.get_hosts().len() != 1
        || connection.get_dbname() != Some(config.expected_database.as_str())
    {
        return Err("READ_ONLY_CATALOG_ROLE_REQUIRED");
    }
    match &connection.get_hosts()[0] {
        postgres::config::Host::Unix(socket)
            if socket.is_absolute()
                && std::fs::canonicalize(socket)
                    .map_err(|_| "PRIVATE_DATABASE_SOCKET_REQUIRED")?
                    == *socket =>
        {
            ()
        }
        _ => return Err("PRIVATE_DATABASE_SOCKET_REQUIRED"),
    }
    connection.connect_timeout(Duration::from_secs(3));
    let mut client = connection
        .connect(NoTls)
        .map_err(|_| "DATABASE_UNAVAILABLE")?;
    let role=client.query_one("SELECT current_user,session_user,current_database(),r.rolsuper,r.rolbypassrls,r.rolcreatedb,r.rolcreaterole,r.rolreplication FROM pg_catalog.pg_roles r WHERE r.rolname=current_user",&[]).map_err(|_|"DATABASE_UNAVAILABLE")?;
    if role.get::<_, String>(0) != "vrx_log_recovery_reader"
        || role.get::<_, String>(1) != "vrx_log_recovery_reader"
        || role.get::<_, String>(2) != config.expected_database
        || (3..8).any(|column| role.get::<_, bool>(column))
    {
        return Err("READ_ONLY_CATALOG_ROLE_REQUIRED");
    }
    let mut tx = client
        .build_transaction()
        .read_only(true)
        .isolation_level(IsolationLevel::RepeatableRead)
        .start()
        .map_err(|_| "DATABASE_UNAVAILABLE")?;
    if let Some(baseline) = baseline {
        compare(
            &mut tx,
            &baseline,
            config.expected_sha256.as_deref().unwrap(),
        )?;
        tx.commit().map_err(|_| "DATABASE_UNAVAILABLE")?;
        println!(
            "security_catalog_matches expected_sha256={} live_authority=NONE",
            config.expected_sha256.as_deref().unwrap()
        );
    } else {
        let catalog = snapshot(&mut tx)?;
        tx.commit().map_err(|_| "DATABASE_UNAVAILABLE")?;
        // Source configuration is rechecked before writing a new independent artifact.
        if private_read(path, 65536)? != raw {
            return Err("CONFIGURATION_CHANGED");
        };
        private_parent(Path::new(&config.baseline_file))?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&config.baseline_file)
            .map_err(|_| "BASELINE_CREATE_FAILED")?;
        file.write_all(&catalog)
            .map_err(|_| "BASELINE_WRITE_FAILED")?;
        file.sync_all().map_err(|_| "BASELINE_DURABILITY_UNKNOWN")?;
        let directory = std::fs::File::open(Path::new(&config.baseline_file).parent().unwrap())
            .map_err(|_| "BASELINE_DURABILITY_UNKNOWN")?;
        directory
            .sync_all()
            .map_err(|_| "BASELINE_DURABILITY_UNKNOWN")?;
        println!(
            "security_catalog_captured bytes={} sha256={} live_authority=NONE",
            catalog.len(),
            veraxiv_crypto::raw_digest(&catalog)
        );
    }
    Ok(())
}
fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 2 {
        eprintln!("security.catalog: INVALID_ARGUMENTS");
        std::process::exit(2)
    }
    let Some(mode) = args[0].to_str() else {
        eprintln!("security.catalog: INVALID_ARGUMENTS");
        std::process::exit(2)
    };
    if let Err(code) = run(mode, Path::new(&args[1])) {
        eprintln!("security.catalog: {code}");
        std::process::exit(1)
    }
}
