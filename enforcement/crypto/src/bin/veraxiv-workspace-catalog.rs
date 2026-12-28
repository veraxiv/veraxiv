//! Canonical public slot metadata, not a root or an allocation permission.
use std::io::{Read, Write};
fn main() {
    if run().is_err() {
        eprintln!("WORKSPACE_CATALOG_REJECTED");
        std::process::exit(1);
    }
}
fn run() -> Result<(), ()> {
    if std::env::args().len() != 1 {
        return Err(());
    }
    let mut raw = Vec::new();
    std::io::stdin()
        .take(65537)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    let catalog = veraxiv_crypto::workspace_provisioning::parse_catalog(&raw).map_err(|_| ())?;
    let bytes = veraxiv_crypto::canonicalize_value(&serde_json::to_value(catalog).map_err(|_| ())?)
        .map_err(|_| ())?;
    std::io::stdout().write_all(&bytes).map_err(|_| ())
}
