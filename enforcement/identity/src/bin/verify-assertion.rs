//! Diagnostic crypto verifier. Never produces authenticated registry context.
use serde::Deserialize;
use std::{fs, io::Read};
use veraxiv_identity::{
    Error,
    store::{ProfileConfiguration, trusted_now},
    verification::KeySet,
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    profile: ProfileConfiguration,
    jwks: serde_json::Value,
    clock_uncertainty: u64,
}
fn run() -> Result<(), Error> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 2 {
        return Err(Error::Configuration);
    }
    let data = fs::read(&args[1]).map_err(|_| Error::Configuration)?;
    if data.len() > 65_536 {
        return Err(Error::Limit);
    }
    let config: Configuration =
        serde_json::from_value(veraxiv_crypto::parse(&data).map_err(|_| Error::Configuration)?)
            .map_err(|_| Error::Configuration)?;
    let mut token = Vec::new();
    std::io::stdin()
        .take(16_385)
        .read_to_end(&mut token)
        .map_err(|_| Error::Encoding)?;
    let token = std::str::from_utf8(&token).map_err(|_| Error::Encoding)?;
    let jwks = serde_json::to_vec(&config.jwks).map_err(|_| Error::Configuration)?;
    KeySet::from_jwks(&jwks)?.verify(
        token,
        &config.profile.policy()?,
        trusted_now()?,
        config.clock_uncertainty,
    )?;
    println!("{{\"signature_valid\":true,\"authenticated\":false}}");
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("assertion rejected: {error}");
        std::process::exit(1);
    }
}
