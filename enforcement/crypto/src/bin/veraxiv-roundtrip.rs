//! Offline catalog validation transport; has no dispatch or signing keys.
use std::io::{self, Read};
fn main() {
    let result = (|| {
        let name = std::env::args()
            .nth(1)
            .ok_or(veraxiv_crypto::Error::Schema)?;
        let mut raw = Vec::new();
        io::stdin()
            .take((veraxiv_crypto::MAX_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|_| veraxiv_crypto::Error::Json)?;
        let value = veraxiv_crypto::parse(&raw)?;
        let result = veraxiv_contracts::roundtrip(&name, &value)
            .map_err(|_| veraxiv_crypto::Error::Schema)?;
        veraxiv_crypto::canonicalize_value(&result)
    })();
    match result {
        Ok(bytes) => {
            use std::io::Write;
            if io::stdout().write_all(&bytes).is_err() {
                std::process::exit(1);
            }
        }
        Err(code) => {
            eprintln!("{{\"operation\":\"validate\",\"code\":\"{code}\"}}");
            std::process::exit(1);
        }
    }
}
