//! Checked one-send original workload context for policy distribution only.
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
fn id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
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
        .take(24577)
        .read_to_end(&mut input.0)
        .map_err(|_| 2u8)?;
    if input.0.len() > 24576 {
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
        || request["operation"] != "fleet-policy-context"
        || request["body"]
            .as_object()
            .is_none_or(|fields| !fields.is_empty())
    {
        return Err(2);
    }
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
        || data.as_object().is_none_or(|fields| fields.len() != 9)
        || data["schema_version"] != "1.0"
        || [
            "tenant_id",
            "organization_id",
            "principal_id",
            "agent_id",
            "instance_id",
            "credential_id",
        ]
        .iter()
        .any(|field| data[*field].as_str().is_none_or(|value| !id(value)))
        || data["identity_generation"]
            .as_u64()
            .is_none_or(|value| value == 0 || value > 9_007_199_254_740_991)
    {
        return Err(3);
    }
    let expiry = chrono::DateTime::parse_from_rfc3339(data["valid_until"].as_str().ok_or(3u8)?)
        .map_err(|_| 3u8)?;
    if expiry <= chrono::Utc::now() {
        return Err(2);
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
            eprintln!("FLEET_POLICY_CONTEXT_UNVERIFIED");
            std::process::exit(i32::from(code));
        }
    }
}
