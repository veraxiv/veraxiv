//! Canonical closed ownership intent; neither identity nor permission.
use std::{
    env,
    io::{Read, Write},
};
fn run() -> Result<(), ()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [operation] = args.as_slice() else {
        return Err(());
    };
    let mut raw = Vec::new();
    std::io::stdin()
        .take(8193)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    if raw.len() > 8192 {
        return Err(());
    }
    match operation.as_str() {
        "propose-console-ownership" => {
            veraxiv_crypto::console_ownership::parse_proposal(&raw).map_err(|_| ())?;
        }
        "accept-console-ownership" => {
            veraxiv_crypto::console_ownership::parse_acceptance(&raw).map_err(|_| ())?;
        }
        _ => return Err(()),
    }
    let value = veraxiv_crypto::parse(&raw).map_err(|_| ())?;
    let bytes = veraxiv_crypto::canonicalize_value(&value).map_err(|_| ())?;
    std::io::stdout().write_all(&bytes).map_err(|_| ())
}
fn main() {
    if run().is_err() {
        eprintln!("CONSOLE_OWNERSHIP_REQUEST_REJECTED");
        std::process::exit(1);
    }
}
