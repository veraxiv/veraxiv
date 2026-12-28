//! Closed first-owner intent canonicalization; no root or permission granted.
use std::io::{Read, Write};
fn main() {
    if run().is_err() {
        eprintln!("CONSOLE_ROOT_REQUEST_REJECTED");
        std::process::exit(1);
    }
}
fn run() -> Result<(), ()> {
    if std::env::args().len() != 1 {
        return Err(());
    }
    let mut raw = Vec::new();
    std::io::stdin()
        .take(4097)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    veraxiv_crypto::console_root_witness::parse_request(&raw).map_err(|_| ())?;
    let bytes = veraxiv_crypto::canonicalize_value(&veraxiv_crypto::parse(&raw).map_err(|_| ())?)
        .map_err(|_| ())?;
    std::io::stdout().write_all(&bytes).map_err(|_| ())
}
