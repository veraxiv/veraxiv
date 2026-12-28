//! Offline catalog validation transport; has no dispatch or signing keys.
use std::io::{self, Read};
fn main() {
    let result = (|| {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let mut raw = Vec::new();
        io::stdin()
            .take((veraxiv_crypto::MAX_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|_| veraxiv_crypto::Error::Json)?;
        let value = veraxiv_crypto::parse(&raw)?;
        match args.as_slice() {
            [flag, tenant] if flag == "--context" => {
                veraxiv_crypto::generic_contracts::validate_context(tenant, &value)?
            }
            [flag, reader, writer] if flag == "--compat" => {
                veraxiv_crypto::generic_contracts::check_compatibility(reader, writer, &value)?
            }
            [name] => veraxiv_contracts::validate(name, &value)
                .map_err(|_| veraxiv_crypto::Error::Schema)?,
            _ => return Err(veraxiv_crypto::Error::Schema),
        }
        veraxiv_crypto::canonicalize(&raw)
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
