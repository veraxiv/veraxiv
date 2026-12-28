//! Canonical closed invitation intent, never authority or a mutation.
use std::{
    env,
    io::{Read, Write},
};
fn run() -> Result<(), ()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [operation] = args.as_slice() else {
        return Err(());
    };
    let operation =
        veraxiv_crypto::membership_invitation::Operation::parse(operation).map_err(|_| ())?;
    let mut raw = Vec::new();
    std::io::stdin()
        .take(8193)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    if raw.len() > 8192 {
        return Err(());
    }
    if operation == veraxiv_crypto::membership_invitation::Operation::Create {
        veraxiv_crypto::membership_invitation::parse_create(&raw, chrono::Utc::now())
            .map_err(|_| ())?;
    } else {
        veraxiv_crypto::membership_invitation::parse_transition(&raw).map_err(|_| ())?;
    }
    let source = veraxiv_crypto::parse(&raw).map_err(|_| ())?;
    let bytes = veraxiv_crypto::canonicalize_value(&source).map_err(|_| ())?;
    std::io::stdout().write_all(&bytes).map_err(|_| ())
}
fn main() {
    if run().is_err() {
        eprintln!("MEMBERSHIP_INVITATION_REQUEST_REJECTED");
        std::process::exit(1);
    }
}
