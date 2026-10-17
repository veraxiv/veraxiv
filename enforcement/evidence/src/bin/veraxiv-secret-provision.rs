//! Explicit local application-data provisioner, not a read authorization or
//! runtime installer. Value bytes enter on stdin and never appear in output.
#[cfg(unix)]
mod unix {
    use serde::{Deserialize, Serialize};
    use std::{
        fs,
        fs::OpenOptions,
        io::{Read, Write},
        os::unix::{
            fs::{MetadataExt, OpenOptionsExt},
            io::AsRawFd,
        },
        path::{Path, PathBuf},
        time::{Duration, Instant},
    };
    use veraxiv_evidence::{
        application_secret::{SecretProvisioner, SecretVersionRef},
        open_tenant_key_provider,
    };
    use zeroize::Zeroizing;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Profile {
        schema_version: String,
        tenant_id: String,
        secret_id: String,
        source_class: String,
        object_directory: PathBuf,
        key_provider_path: PathBuf,
    }
    #[derive(Serialize)]
    struct Provisioned {
        schema_version: &'static str,
        source_class: &'static str,
        tenant_id: String,
        version_ref: SecretVersionRef,
        authority: &'static str,
        runtime_installation: &'static str,
    }
    fn private_profile(path: &Path) -> Result<Profile, ()> {
        let parent = path.parent().ok_or(())?;
        let metadata = fs::symlink_metadata(parent).map_err(|_| ())?;
        if !path.is_absolute()
            || !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o7777 != 0o700
            || fs::canonicalize(parent).map_err(|_| ())? != parent
        {
            return Err(());
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| ())?;
        let metadata = file.metadata().map_err(|_| ())?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.nlink() != 1
            || ![0o400, 0o600].contains(&(metadata.mode() & 0o7777))
            || metadata.len() > 16384
        {
            return Err(());
        }
        let mut raw = Vec::new();
        file.take(16385).read_to_end(&mut raw).map_err(|_| ())?;
        if raw.len() > 16384 {
            return Err(());
        }
        veraxiv_crypto::parse(&raw).map_err(|_| ())?;
        let profile: Profile = serde_json::from_slice(&raw).map_err(|_| ())?;
        if profile.schema_version != "1.0" || profile.source_class != "APPLICATION_DATA" {
            return Err(());
        }
        Ok(profile)
    }
    fn input() -> Result<Zeroizing<Vec<u8>>, ()> {
        let deadline = Instant::now() + Duration::from_secs(10);
        let stdin = std::io::stdin();
        let mut input = stdin.lock();
        let mut bytes = Zeroizing::new(Vec::new());
        loop {
            let remaining = deadline.checked_duration_since(Instant::now()).ok_or(())?;
            let mut descriptor = libc::pollfd {
                fd: input.as_raw_fd(),
                events: libc::POLLIN | libc::POLLHUP,
                revents: 0,
            };
            let ready = unsafe {
                libc::poll(
                    &mut descriptor,
                    1,
                    remaining.as_millis().min(i32::MAX as u128) as i32,
                )
            };
            if ready < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(());
            }
            if ready == 0 || descriptor.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
                return Err(());
            }
            let mut chunk = Zeroizing::new([0u8; 4096]);
            let count = match input.read(chunk.as_mut()) {
                Ok(count) => count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(()),
            };
            if count == 0 {
                if bytes.is_empty() {
                    return Err(());
                }
                return Ok(bytes);
            }
            if bytes.len() + count > 16384 {
                return Err(());
            }
            bytes.extend_from_slice(&chunk[..count]);
        }
    }
    pub fn run() -> Result<(), ()> {
        if unsafe { libc::geteuid() } == 0
            || std::env::var("VERAXIV_RUNTIME_MODE").as_deref() != Ok("LOCAL_SANDBOX")
        {
            return Err(());
        }
        veraxiv_evidence::application_secret::disable_process_core_dumps().map_err(|_| ())?;
        let args: Vec<_> = std::env::args_os().collect();
        if args.len() != 2 {
            return Err(());
        }
        let profile = private_profile(Path::new(&args[1]))?;
        let bytes = input()?;
        let keys = open_tenant_key_provider(&profile.key_provider_path).map_err(|_| ())?;
        let provisioner =
            SecretProvisioner::open(&profile.object_directory, profile.tenant_id.clone(), keys)
                .map_err(|_| ())?;
        let version_ref = provisioner
            .provision(&profile.secret_id, &bytes)
            .map_err(|_| ())?;
        let output = Provisioned {
            schema_version: "1.0",
            source_class: "APPLICATION_DATA",
            tenant_id: profile.tenant_id,
            version_ref,
            authority: "NONE",
            runtime_installation: "NOT_INSTALLED",
        };
        let raw = serde_json::to_vec(&output).map_err(|_| ())?;
        let mut stdout = std::io::stdout().lock();
        stdout
            .write_all(&raw)
            .and_then(|_| stdout.write_all(b"\n"))
            .and_then(|_| stdout.flush())
            .map_err(|_| ())
    }
}
fn main() -> std::process::ExitCode {
    #[cfg(unix)]
    if unix::run().is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("APPLICATION_SECRET_PROVISION_REFUSED");
    std::process::ExitCode::FAILURE
}
