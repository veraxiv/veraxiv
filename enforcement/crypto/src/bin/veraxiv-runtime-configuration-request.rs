//! Canonical configuration draft only; no authentication, signing or mutation.
use std::{
    env,
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
fn run() -> Result<(), ()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let (path, profile_only) = match args.as_slice() {
        [path] => (path, false),
        [path, mode] if mode == "profile" => (path, true),
        _ => return Err(()),
    };
    if !Path::new(path).is_absolute() {
        return Err(());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| ())?;
    let metadata = file.metadata().map_err(|_| ())?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.len() > 16_384
    {
        return Err(());
    }
    let mut raw = Vec::new();
    file.take(16_385).read_to_end(&mut raw).map_err(|_| ())?;
    let profile = veraxiv_crypto::runtime_configuration::parse_profile(&raw).map_err(|_| ())?;
    if profile_only {
        let bytes=veraxiv_crypto::canonicalize_value(&serde_json::json!({"profile_digest":profile.digest().map_err(|_|())?,"profile":profile})).map_err(|_|())?;
        return std::io::stdout().write_all(&bytes).map_err(|_| ());
    }
    raw.clear();
    std::io::stdin()
        .take(8193)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    veraxiv_crypto::runtime_configuration::parse_request(&raw, &profile).map_err(|_| ())?;
    let bytes = veraxiv_crypto::canonicalize_value(&veraxiv_crypto::parse(&raw).map_err(|_| ())?)
        .map_err(|_| ())?;
    std::io::stdout().write_all(&bytes).map_err(|_| ())
}
fn main() {
    if run().is_err() {
        eprintln!("RUNTIME_CONFIGURATION_REQUEST_INVALID");
        std::process::exit(1);
    }
}
