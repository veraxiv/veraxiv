//! One-send checked provisioning transport. It confirms no ownership itself;
//! control must verify recorded current root/membership against private trust.
use std::{
    env,
    io::{Read, Write},
    time::Duration,
};
struct Sensitive(Vec<u8>);
impl Drop for Sensitive {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}
fn run() -> Result<Vec<u8>, u8> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [path, owner, group] = args.as_slice() else {
        return Err(2);
    };
    let owner = owner.parse::<u32>().map_err(|_| 2u8)?;
    let group = if group == "private" {
        None
    } else {
        Some(group.parse::<u32>().map_err(|_| 2u8)?)
    };
    let mut input = Sensitive(Vec::new());
    std::io::stdin()
        .take(24577)
        .read_to_end(&mut input.0)
        .map_err(|_| 2u8)?;
    if input.0.len() > 24576 {
        return Err(2);
    }
    let split = input.0.iter().position(|byte| *byte == b'\n').ok_or(2u8)?;
    let header = std::str::from_utf8(&input.0[..split]).map_err(|_| 2u8)?;
    let token = header
        .strip_prefix("Provisioning-Caller: Bearer ")
        .ok_or(2u8)?;
    if token.is_empty()
        || token.len() > 16384
        || token
            .bytes()
            .any(|byte| !byte.is_ascii_alphanumeric() && !b"._-".contains(&byte))
    {
        return Err(2);
    }
    let frame = veraxiv_crypto::parse(&input.0[split + 1..]).map_err(|_| 2u8)?;
    if frame.as_object().is_none_or(|fields| fields.len() != 3)
        || frame["schema_version"] != "1.0"
        || frame["operation"] != "provision-first-owner"
    {
        return Err(2);
    }
    let raw = veraxiv_crypto::canonicalize_value(&frame["body"]).map_err(|_| 2u8)?;
    let request = veraxiv_crypto::console_root_witness::parse_request(&raw).map_err(|_| 2u8)?;
    let mut stream =
        veraxiv_crypto::local_ipc::connect_verified(path, owner, group).map_err(|_| 3u8)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|_| 3u8)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|_| 3u8)?;
    stream.write_all(&input.0).map_err(|_| 3u8)?;
    input.0.fill(0);
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(|_| 3u8)?;
    let mut raw = Vec::new();
    stream.take(16385).read_to_end(&mut raw).map_err(|_| 3u8)?;
    if raw.len() > 16384 {
        return Err(3);
    }
    let result = veraxiv_crypto::parse(&raw).map_err(|_| 3u8)?;
    let data = &result["data"];
    if result["status"] != 200
        || result.as_object().is_none_or(|fields| fields.len() != 2)
        || data.as_object().is_none_or(|fields| fields.len() != 9)
        || data["schema_version"] != "1.0"
        || data["tenant_id"] != request.tenant_id
        || data["principal_id"] != request.principal_id
        || data["status"] != "ROOT_RECORDED"
        || data["identity_generation"] != request.expected_generation + 1
        || data["workload_authority"] != "NOT_GRANTED"
        || !data["event_id"].is_string()
    {
        return Err(3);
    }
    let witness = veraxiv_crypto::canonicalize_value(&data["witness"]).map_err(|_| 3u8)?;
    if data["root_digest"] != veraxiv_crypto::raw_digest(&witness) {
        return Err(3);
    }
    veraxiv_crypto::canonicalize_value(&result).map_err(|_| 3u8)
}
fn main() {
    match run() {
        Ok(raw) => {
            if std::io::stdout().write_all(&raw).is_err() {
                std::process::exit(3);
            }
        }
        Err(code) => {
            eprintln!("PROVISIONING_QUERY_UNCONFIRMED");
            std::process::exit(i32::from(code));
        }
    }
}
