//! Read-only signed original-human retirement facts, never a role or permit.
use std::{
    env,
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};
fn run() -> Result<(), ()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [path, tenant, organization] = args.as_slice() else {
        return Err(());
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| ())?;
    let meta = file.metadata().map_err(|_| ())?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
        || meta.len() > 262144
    {
        return Err(());
    }
    let mut raw = Vec::new();
    file.take(262145).read_to_end(&mut raw).map_err(|_| ())?;
    let (keys, p256) = veraxiv_crypto::organization_retirement_witness::parse_trust(&raw, tenant)
        .map_err(|_| ())?;
    raw.clear();
    std::io::stdin()
        .take(65537)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    let facts = veraxiv_crypto::organization_retirement_witness::verify(&raw, tenant, &keys, p256)
        .map_err(|_| ())?;
    if facts.organization_id != *organization {
        return Err(());
    }
    let bytes = veraxiv_crypto::canonicalize_value(&serde_json::to_value(facts).map_err(|_| ())?)
        .map_err(|_| ())?;
    std::io::stdout().write_all(&bytes).map_err(|_| ())
}
fn main() {
    if run().is_err() {
        eprintln!("ORGANIZATION_RETIREMENT_UNVERIFIED");
        std::process::exit(1);
    }
}
