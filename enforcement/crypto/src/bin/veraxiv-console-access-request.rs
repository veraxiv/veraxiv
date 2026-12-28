//! Canonical draft validation only; no directory, token, signing or mutation.
use std::io::{Read, Write};
fn run() -> Result<Vec<u8>, ()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [operation] = args.as_slice() else {
        return Err(());
    };
    let operation = veraxiv_crypto::console_access::Operation::parse(operation).map_err(|_| ())?;
    let mut raw = Vec::new();
    std::io::stdin()
        .take(8193)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    veraxiv_crypto::console_access::parse_request(&raw, operation, chrono::Utc::now())
        .map_err(|_| ())?;
    veraxiv_crypto::canonicalize(&raw).map_err(|_| ())
}
fn main() {
    match run() {
        Ok(raw) => {
            if std::io::stdout().write_all(&raw).is_err() {
                std::process::exit(1);
            }
        }
        Err(()) => {
            eprintln!("CONSOLE_ACCESS_REQUEST_INVALID");
            std::process::exit(1);
        }
    }
}
