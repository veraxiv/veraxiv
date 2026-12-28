//! Explicit local transaction test driver. Requires private runtime DB/replay
//! credentials. Not installed by the service; does not authorize or send targets.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use std::{
    io::Read,
    os::unix::fs::{MetadataExt, PermissionsExt},
};
use veraxiv_delegation::{Error, Result, store::Authority};
use veraxiv_identity::store::{IdentityStore, fresh_id};
fn run() -> Result<Value> {
    let path = std::env::args().nth(1).ok_or(Error::Configuration)?;
    let meta = std::fs::symlink_metadata(&path).map_err(|_| Error::Configuration)?;
    if !meta.is_file()
        || meta.permissions().mode() & 0o077 != 0
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.len() > 65_536
    {
        return Err(Error::Configuration);
    }
    let config = veraxiv_crypto::parse(&std::fs::read(path).map_err(|_| Error::Configuration)?)
        .map_err(|_| Error::Configuration)?;
    let string = |k: &str| config[k].as_str().ok_or(Error::Configuration);
    let authority = Authority::new(
        string("tenant_id")?.into(),
        string("organization_id")?.into(),
        string("delegation_profile_id")?.into(),
        0,
        0,
    )?;
    let key: [u8; 32] = URL_SAFE_NO_PAD
        .decode(string("replay_key")?)
        .map_err(|_| Error::Configuration)?
        .try_into()
        .map_err(|_| Error::Configuration)?;
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(1_048_577)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Malformed)?;
    let request = veraxiv_crypto::parse(&bytes).map_err(|_| Error::Malformed)?;
    let mut identity = IdentityStore::connect(string("runtime_dsn")?, key, false)?;
    let context = identity.authenticate(
        string("identity_profile_id")?,
        request["token"].as_str().ok_or(Error::Malformed)?,
        &fresh_id()?,
        0,
    )?;
    // Optional synchronization exercises stale opaque contexts without exposing
    // a serialized current-authority credential or adding production endpoints.
    if let Some(ready) = request["ready_file"].as_str() {
        use std::io::Write;
        let mut ready = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(ready)
            .map_err(|_| Error::Storage)?;
        ready
            .write_all(b"identity authenticated")
            .map_err(|_| Error::Storage)?;
        let go = request["go_file"].as_str().ok_or(Error::Malformed)?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !std::path::Path::new(go).exists() {
            if std::time::Instant::now() >= deadline {
                return Err(Error::Storage);
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    authority.with_claim(&mut identity, &context, |claim| {
        let leaf = request["leaf_id"].as_str().ok_or(Error::Malformed)?;
        let fence = request["fence"].as_i64().ok_or(Error::Malformed)?;
        match request["operation"].as_str() {
            Some("reserve") => claim.reserve(leaf, &request["facts"], fence),
            Some("consume") => claim.consume(leaf, &request["facts"], fence),
            Some("release") => claim.cancel_before_admission(&request["facts"], fence),
            Some("rollback") => {
                claim.reserve(leaf, &request["facts"], fence)?;
                Err(Error::Storage)
            }
            _ => Err(Error::Forbidden),
        }
    })
}
fn main() {
    let response = match run() {
        Ok(v) => json!({"status":200,"data":v}),
        Err(e) => json!({"status":422,"error":e.to_string()}),
    };
    println!("{response}");
}
