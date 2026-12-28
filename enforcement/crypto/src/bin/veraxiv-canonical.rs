//! Bounded developer/offline canonicalization utility. No execution path.
use std::io::{Read, Write};
fn run() -> veraxiv_crypto::Result<Vec<u8>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut raw = Vec::new();
    std::io::stdin()
        .take((veraxiv_crypto::MAX_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|_| veraxiv_crypto::Error::Json)?;
    match args.as_slice() {
        [] => veraxiv_crypto::canonicalize(&raw),
        [kind] => Ok(veraxiv_crypto::object_digest(kind, &raw)?.into_bytes()),
        [flag, kind] if flag == "--v2" => {
            Ok(veraxiv_crypto::object_digest_v2(kind, &raw)?.into_bytes())
        }
        _ => Err(veraxiv_crypto::Error::Domain),
    }
}
fn main() {
    match run() {
        Ok(bytes) => {
            if std::io::stdout().write_all(&bytes).is_err() {
                std::process::exit(1);
            }
        }
        Err(error) => {
            eprintln!("{{\"operation\":\"crypto.canonicalize\",\"code\":\"{error}\"}}");
            std::process::exit(1);
        }
    }
}
