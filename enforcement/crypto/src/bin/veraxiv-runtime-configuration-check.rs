//! Read-only administrative witness verification; never an applied-state claim.
use std::{
    env,
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};
fn run() -> Result<(), ()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [path, tenant, profile] = args.as_slice() else {
        return Err(());
    };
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
        || metadata.len() > 262_144
    {
        return Err(());
    }
    let mut raw = Vec::new();
    file.take(262_145).read_to_end(&mut raw).map_err(|_| ())?;
    let (keys, p256) =
        veraxiv_crypto::runtime_configuration_witness::parse_trust(&raw, tenant).map_err(|_| ())?;
    raw.clear();
    std::io::stdin()
        .take(32_769)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    if raw.len() > 32_768 {
        return Err(());
    }
    let witness = veraxiv_crypto::runtime_configuration_witness::verify(&raw, tenant, &keys, p256)
        .map_err(|_| ())?;
    if witness.profile.profile_id != *profile {
        return Err(());
    }
    let envelope = veraxiv_crypto::parse(&raw).map_err(|_| ())?;
    let digest =
        veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(&envelope).map_err(|_| ())?);
    let bytes = veraxiv_crypto::canonicalize_value(
        &serde_json::json!({"facts":witness,"witness_digest":digest}),
    )
    .map_err(|_| ())?;
    std::io::stdout().write_all(&bytes).map_err(|_| ())
}
fn main() {
    if run().is_err() {
        eprintln!("RUNTIME_CONFIGURATION_UNVERIFIED");
        std::process::exit(1);
    }
}
