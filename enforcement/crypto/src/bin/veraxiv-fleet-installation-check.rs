//! Read-only independent producer-bound installation observation facts.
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
    if !Path::new(path).is_absolute() {
        return Err(());
    }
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
    let mut trust = Vec::new();
    file.take(262145).read_to_end(&mut trust).map_err(|_| ())?;
    let mut raw = Vec::new();
    std::io::stdin()
        .take(16385)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    let facts = veraxiv_crypto::fleet_policy_installation::verify_bound(&raw, tenant, &trust)
        .map_err(|_| ())?;
    let canonical =
        veraxiv_crypto::canonicalize_value(&veraxiv_crypto::parse(&raw).map_err(|_| ())?)
            .map_err(|_| ())?;
    let output = veraxiv_crypto::canonicalize_value(
        &serde_json::json!({"facts":facts,"witness_digest":veraxiv_crypto::raw_digest(&canonical)}),
    )
    .map_err(|_| ())?;
    std::io::stdout().write_all(&output).map_err(|_| ())
}
fn main() {
    if run().is_err() {
        eprintln!("FLEET_INSTALLATION_UNVERIFIED");
        std::process::exit(1);
    }
}
