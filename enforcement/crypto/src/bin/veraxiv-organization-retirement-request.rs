//! Canonical closed organization retirement intent; no authority granted.
use std::io::{Read, Write};
fn run() -> Result<(), ()> {
    if std::env::args().len() != 1 {
        return Err(());
    }
    let mut raw = Vec::new();
    std::io::stdin()
        .take(4097)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    if raw.len() > 4096 {
        return Err(());
    }
    let value = veraxiv_crypto::parse(&raw).map_err(|_| ())?;
    veraxiv_crypto::organization_lifecycle::request(&value).map_err(|_| ())?;
    std::io::stdout()
        .write_all(&veraxiv_crypto::canonicalize_value(&value).map_err(|_| ())?)
        .map_err(|_| ())
}
fn main() {
    if run().is_err() {
        eprintln!("ORGANIZATION_RETIREMENT_REQUEST_REJECTED");
        std::process::exit(1);
    }
}
