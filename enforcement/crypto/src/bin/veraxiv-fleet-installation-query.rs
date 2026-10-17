//! Checked one-send original workload installation observation ingestion.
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
        return Err(3);
    };
    let owner = owner.parse::<u32>().map_err(|_| 3u8)?;
    let group = if group == "private" {
        None
    } else {
        Some(group.parse::<u32>().map_err(|_| 3u8)?)
    };
    let mut input = Sensitive(Vec::new());
    std::io::stdin()
        .take(49153)
        .read_to_end(&mut input.0)
        .map_err(|_| 2u8)?;
    if input.0.len() > 49152 {
        return Err(2);
    }
    let newline = input.0.iter().position(|byte| *byte == b'\n').ok_or(2u8)?;
    let header = std::str::from_utf8(&input.0[..newline]).map_err(|_| 2u8)?;
    let token = header.strip_prefix("Authorization: Bearer ").ok_or(2u8)?;
    if token.is_empty()
        || token.len() > 16384
        || token
            .bytes()
            .any(|byte| !byte.is_ascii_alphanumeric() && !b"._-".contains(&byte))
    {
        return Err(2);
    }
    let request = veraxiv_crypto::parse(&input.0[newline + 1..]).map_err(|_| 2u8)?;
    if request.as_object().is_none_or(|fields| fields.len() != 3)
        || request["schema_version"] != "1.0"
        || request["operation"] != "record-policy-installation"
        || request["body"]
            .as_object()
            .is_none_or(|fields| fields.len() != 2)
    {
        return Err(2);
    }
    let body = &request["body"];
    let facts: veraxiv_crypto::fleet_policy_installation::Witness =
        serde_json::from_value(body["payload"].clone()).map_err(|_| 2u8)?;
    facts.validate().map_err(|_| 2u8)?;
    if body["signature"]
        .as_str()
        .is_none_or(|value| value.len() != 86)
    {
        return Err(2);
    }
    let witness = veraxiv_crypto::canonicalize_value(body).map_err(|_| 2u8)?;
    if witness.len() > 16384 {
        return Err(2);
    }
    let expected_digest = veraxiv_crypto::raw_digest(&witness);
    let mut stream =
        veraxiv_crypto::local_ipc::connect_verified(path, owner, group).map_err(|_| 3u8)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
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
    stream.take(8193).read_to_end(&mut raw).map_err(|_| 3u8)?;
    if raw.len() > 8192 {
        return Err(3);
    }
    let result = veraxiv_crypto::parse(&raw).map_err(|_| 3u8)?;
    if result["status"] == 401 || result["status"] == 403 {
        return Err(2);
    }
    let data = &result["data"];
    if result["status"] != 200
        || result.as_object().is_none_or(|fields| fields.len() != 2)
        || data.as_object().is_none_or(|fields| fields.len() != 6)
        || data["schema_version"] != "1.0"
        || data["tenant_id"] != facts.tenant_id
        || data["event_id"] != facts.event_id
        || data["witness_digest"] != expected_digest
        || data["status"] != "OBSERVATION_RECORDED"
        || data["authority"] != "NONE"
    {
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
            eprintln!("FLEET_INSTALLATION_SUBMISSION_UNCONFIRMED");
            std::process::exit(i32::from(code));
        }
    }
}
