//! Scheduled read-only target health, never an execution or collector claim.
use serde::Deserialize;
use serde_json::json;
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    state_directory: PathBuf,
    poll_seconds: u64,
    targets: Vec<Target>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    id: String,
    socket_path: String,
    expected_peer_uid: u32,
    socket_gid: Option<u32>,
    interval_seconds: u64,
}
fn private_directory(path: &std::path::Path, uid: u32) -> Result<(), ()> {
    let meta = fs::symlink_metadata(path).map_err(|_| ())?;
    if !path.is_absolute() || !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o777 != 0o700 {
        return Err(());
    }
    Ok(())
}
fn run() -> Result<(), ()> {
    let uid = unsafe { libc::geteuid() };
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [path] = args.as_slice() else {
        return Err(());
    };
    if uid == 0 || !PathBuf::from(path).is_absolute() {
        return Err(());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| ())?;
    let meta = file.metadata().map_err(|_| ())?;
    if !meta.is_file()
        || meta.uid() != uid
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
        || meta.len() > 65536
    {
        return Err(());
    }
    let mut raw = Vec::new();
    file.take(65537).read_to_end(&mut raw).map_err(|_| ())?;
    if raw.len() > 65536 {
        return Err(());
    }
    let config: Config =
        serde_json::from_value(veraxiv_crypto::parse(&raw).map_err(|_| ())?).map_err(|_| ())?;
    if !(5..=60).contains(&config.poll_seconds)
        || config.targets.is_empty()
        || config.targets.len() > 32
    {
        return Err(());
    }
    let mut ids = std::collections::HashSet::new();
    for target in &config.targets {
        if target.id.is_empty()
            || target.id.len() > 128
            || !target
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            || !ids.insert(&target.id)
            || !std::path::Path::new(&target.socket_path).is_absolute()
            || target.expected_peer_uid == 0
            || target.socket_gid == Some(0)
            || !(30..=3600).contains(&target.interval_seconds)
        {
            return Err(());
        }
    }
    private_directory(&config.state_directory, uid)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(config.state_directory.join("health.lock"))
        .map_err(|_| ())?;
    let meta = lock.metadata().map_err(|_| ())?;
    if !meta.is_file()
        || meta.uid() != uid
        || meta.nlink() != 1
        || meta.mode() & 0o077 != 0
        || unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
    {
        return Err(());
    }
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let mut due = vec![Instant::now(); config.targets.len()];
    while !STOP.load(Ordering::Relaxed) {
        private_directory(&config.state_directory, uid)?;
        for (index, target) in config.targets.iter().enumerate() {
            if STOP.load(Ordering::Relaxed) {
                break;
            }
            if Instant::now() < due[index] {
                continue;
            }
            let start = Instant::now();
            let result = veraxiv_crypto::runtime_health_probe::probe(
                &target.socket_path,
                target.expected_peer_uid,
                target.socket_gid,
            );
            let value = json!({"schema_version":"1.0","target_id":target.id,"observed_at":chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis,true),
    "source":"PRIVATE_PROBE_TRANSPORT","transport_confirmed":result.is_ok(),"reported":result.unwrap_or(json!({"recorded":false,"status":"UNKNOWN"})),"duration_ms":start.elapsed().as_millis()});
            let path = config.state_directory.join(format!("{}.json", target.id));
            let temporary = path.with_extension("next");
            // Conservative crash handling: never overwrite an unexplained partial file.
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&temporary)
                .map_err(|_| ())?;
            let bytes = veraxiv_crypto::canonicalize_value(&value).map_err(|_| ())?;
            file.write_all(&bytes)
                .and_then(|()| file.sync_all())
                .map_err(|_| ())?;
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if !meta.is_file()
                    || meta.uid() != uid
                    || meta.nlink() != 1
                    || meta.mode() & 0o077 != 0
                {
                    return Err(());
                }
            }
            fs::rename(&temporary, &path).map_err(|_| ())?;
            std::fs::File::open(&config.state_directory)
                .and_then(|file| file.sync_all())
                .map_err(|_| ())?;
            due[index] = Instant::now() + Duration::from_secs(target.interval_seconds);
        }
        for _ in 0..config.poll_seconds * 10 {
            if STOP.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    Ok(())
}
fn main() {
    if run().is_err() {
        eprintln!("RUNTIME_HEALTH_WORKER_UNAVAILABLE");
        std::process::exit(1);
    }
}
