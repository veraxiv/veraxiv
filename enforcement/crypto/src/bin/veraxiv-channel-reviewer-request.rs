//! Canonical inert draft only; no authentication, signing or mutation.
use std::io::{Read, Write};
fn run() -> Result<(), ()> {
    if std::env::args().len() != 1 {
        return Err(());
    }
    let mut raw = Vec::new();
    std::io::stdin()
        .take(8193)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    let request = veraxiv_crypto::approval_channel_binding::parse_request(&raw).map_err(|_| ())?;
    let value = serde_json::to_value(request).map_err(|_| ())?;
    std::io::stdout()
        .write_all(&veraxiv_crypto::canonicalize_value(&value).map_err(|_| ())?)
        .map_err(|_| ())
}
fn main() {
    if run().is_err() {
        eprintln!("CHANNEL_REVIEWER_REQUEST_INVALID");
        std::process::exit(1);
    }
}
