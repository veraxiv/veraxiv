//! Independent purpose/tenant verification with operator-owned public roots.
//! A valid witness alone is not current routing or administrative authority.
use std::{
    env,
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
fn run() -> Result<(), ()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [path, tenant] = args.as_slice() else {
        return Err(());
    };
    let path = Path::new(path);
    if !path.is_absolute() {
        return Err(());
    }
    let parent = std::fs::symlink_metadata(path.parent().ok_or(())?).map_err(|_| ())?;
    let uid = unsafe { libc::geteuid() };
    if !parent.is_dir() || parent.uid() != uid || parent.mode() & 0o077 != 0 {
        return Err(());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| ())?;
    let metadata = file.metadata().map_err(|_| ())?;
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.len() > 262_144
    {
        return Err(());
    }
    let mut trust = Vec::new();
    file.take(262_145).read_to_end(&mut trust).map_err(|_| ())?;
    let (keys, p256) =
        veraxiv_crypto::approval_channel_binding_witness::parse_trust(&trust, tenant)
            .map_err(|_| ())?;
    let mut raw = Vec::new();
    std::io::stdin()
        .take(16_385)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    let facts = veraxiv_crypto::approval_channel_binding_witness::verify(&raw, tenant, &keys, p256)
        .map_err(|_| ())?;
    let envelope = veraxiv_crypto::parse(&raw).map_err(|_| ())?;
    let digest =
        veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(&envelope).map_err(|_| ())?);
    let output = veraxiv_crypto::canonicalize_value(
        &serde_json::json!({"facts":facts,"witness_digest":digest}),
    )
    .map_err(|_| ())?;
    std::io::stdout().write_all(&output).map_err(|_| ())
}
fn main() {
    if run().is_err() {
        eprintln!("CHANNEL_REVIEWER_UNVERIFIED");
        std::process::exit(1);
    }
}
