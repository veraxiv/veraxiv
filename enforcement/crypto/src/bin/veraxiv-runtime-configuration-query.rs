//! Private desired-configuration read/ack transport. No admin or dispatch.
use std::{
    env,
    io::{Read, Write},
    path::Path,
    time::Duration,
};
struct Sensitive(Vec<u8>);
impl Drop for Sensitive {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}
fn query() -> Result<Vec<u8>, u8> {
    if unsafe { libc::geteuid() } == 0 {
        return Err(3);
    }
    let args: Vec<String> = env::args().skip(1).collect();
    let [path, owner, group] = args.as_slice() else {
        return Err(3);
    };
    let owner: u32 = owner.parse().map_err(|_| 3_u8)?;
    let group = if group == "private" {
        None
    } else {
        Some(group.parse::<u32>().map_err(|_| 3_u8)?)
    };
    if owner == 0 || group == Some(0) || !Path::new(path).is_absolute() || path.len() > 100 {
        return Err(3);
    }
    let mut input = Sensitive(Vec::new());
    std::io::stdin()
        .take(98_305)
        .read_to_end(&mut input.0)
        .map_err(|_| 3_u8)?;
    if input.0.is_empty() || input.0.len() > 98_304 {
        return Err(2);
    }
    let newline = input
        .0
        .iter()
        .position(|value| *value == b'\n')
        .ok_or(2_u8)?;
    let header = &input.0[..newline];
    let prefix = b"Authorization: Bearer ";
    if !header.starts_with(prefix)
        || header.len() <= prefix.len()
        || header.len() > prefix.len() + 16_384
        || !header[prefix.len()..].iter().all(|value| {
            value.is_ascii_alphanumeric() || matches!(*value, b'.' | b'_' | b'~' | b'-')
        })
    {
        return Err(2);
    }
    let request = veraxiv_crypto::parse(&input.0[newline + 1..]).map_err(|_| 2_u8)?;
    let operation = request["operation"].as_str().ok_or(2_u8)?;
    let fields = request.as_object().ok_or(2_u8)?;
    let body = request["body"].as_object().ok_or(2_u8)?;
    let id = |value: &serde_json::Value| {
        value.as_str().is_some_and(|text| {
            !text.is_empty()
                && text.len() <= 128
                && text.as_bytes()[0].is_ascii_alphanumeric()
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
        })
    };
    if fields.len() != 3
        || request["schema_version"] != "1.0"
        || !id(&request["body"]["profile_id"])
        || !matches!(
            operation,
            "read-runtime-configuration"
                | "acknowledge-runtime-configuration"
                | "record-runtime-health"
        )
        || (operation == "read-runtime-configuration" && body.len() != 1)
        || (operation == "record-runtime-health"
            && (body.len() != 6
                || request["body"]["revision"]
                    .as_u64()
                    .is_none_or(|v| v == 0 || v > 9_007_199_254_740_991)
                || !matches!(
                    request["body"]["status"].as_str(),
                    Some("AVAILABLE" | "UNAVAILABLE" | "DEGRADED")
                )
                || !matches!(
                    request["body"]["reason_code"].as_str(),
                    Some(
                        "NONE"
                            | "CREDENTIAL_UNAVAILABLE"
                            | "TARGET_UNAVAILABLE"
                            | "RATE_LIMITED"
                            | "TIMEOUT"
                            | "CONFIGURATION_REJECTED"
                            | "MODEL_VISIBILITY_UNKNOWN"
                    )
                )
                || request["body"]["duration_ms"]
                    .as_u64()
                    .is_none_or(|v| v > 30_000)
                || request["body"]["witness_digest"]
                    .as_str()
                    .is_none_or(|text| {
                        text.len() != 71
                            || !text.starts_with("sha256:")
                            || !text.as_bytes()[7..]
                                .iter()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
                    })))
        || (operation == "acknowledge-runtime-configuration"
            && (body.len() != 5
                || request["body"]["revision"]
                    .as_u64()
                    .is_none_or(|v| v == 0 || v > 9_007_199_254_740_991)
                || !matches!(
                    request["body"]["status"].as_str(),
                    Some("APPLIED" | "REJECTED")
                )
                || !matches!(
                    request["body"]["reason_code"].as_str(),
                    Some(
                        "NONE"
                            | "PROFILE_MISMATCH"
                            | "CREDENTIAL_UNAVAILABLE"
                            | "IMPLEMENTATION_UNAVAILABLE"
                            | "CONFIGURATION_REJECTED"
                    )
                )
                || request["body"]["witness_digest"]
                    .as_str()
                    .is_none_or(|text| {
                        text.len() != 71
                            || !text.starts_with("sha256:")
                            || !text.as_bytes()[7..]
                                .iter()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
                    })))
    {
        return Err(2);
    }
    veraxiv_crypto::local_ipc::verify(path, owner, group).map_err(|_| 3_u8)?;
    let mut stream =
        veraxiv_crypto::local_ipc::connect_verified(path, owner, group).map_err(|_| 3_u8)?;
    if veraxiv_crypto::local_ipc::peer_uid(&stream).map_err(|_| 3_u8)? != owner {
        return Err(3);
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| 3_u8)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|_| 3_u8)?;
    stream.write_all(&input.0).map_err(|_| 3_u8)?;
    input.0.fill(0);
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(|_| 3_u8)?;
    let mut raw = Vec::new();
    stream
        .take(98_305)
        .read_to_end(&mut raw)
        .map_err(|_| 3_u8)?;
    if raw.len() > 98_304 {
        return Err(3);
    }
    let response = veraxiv_crypto::parse(&raw).map_err(|_| 3_u8)?;
    if response["status"] == 401 || response["status"] == 403 {
        return Err(2);
    }
    if response["status"] != 200 || response.as_object().is_none_or(|object| object.len() != 2) {
        return Err(3);
    }
    let data = response["data"].as_object().ok_or(3_u8)?;
    if response["data"]["schema_version"] != "1.0"
        || response["data"]["profile_id"] != request["body"]["profile_id"]
        || !id(&response["data"]["tenant_id"])
        || !id(&response["data"]["principal_id"])
        || !id(&response["data"]["instance_id"])
        || response["data"]["revision"]
            .as_u64()
            .is_none_or(|v| v == 0 || v > 9_007_199_254_740_991)
        || response["data"]["witness_digest"]
            .as_str()
            .is_none_or(|text| {
                text.len() != 71
                    || !text.starts_with("sha256:")
                    || !text.as_bytes()[7..]
                        .iter()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
            })
        || (operation != "read-runtime-configuration"
            && response["data"]["witness_digest"] != request["body"]["witness_digest"])
        || (operation == "read-runtime-configuration"
            && (data.len() != 8 || !response["data"]["desired_witness"].is_object()))
        || (operation == "record-runtime-health"
            && (data.len() != 13
                || !matches!(
                    response["data"]["probe_scope"].as_str(),
                    Some("TARGET_READ" | "LOCAL_MODEL_INVENTORY" | "HOSTED_MODEL_METADATA")
                )
                || response["data"]["status"] != request["body"]["status"]
                || response["data"]["reason_code"] != request["body"]["reason_code"]
                || response["data"]["duration_ms"] != request["body"]["duration_ms"]
                || response["data"]["revision"] != request["body"]["revision"]
                || response["data"]["observed_at"].as_str().is_none()
                || response["data"]["valid_until"].as_str().is_none()))
        || (operation == "acknowledge-runtime-configuration"
            && (data.len() != 11
                || response["data"]["status"] != request["body"]["status"]
                || response["data"]["reason_code"] != request["body"]["reason_code"]
                || response["data"]["revision"] != request["body"]["revision"]
                || response["data"]["observed_at"].as_str().is_none()
                || response["data"]["valid_until"].as_str().is_none()))
    {
        return Err(3);
    }
    veraxiv_crypto::canonicalize_value(&response).map_err(|_| 3_u8)
}
fn main() {
    match query() {
        Ok(output) => {
            if std::io::stdout().write_all(&output).is_err() {
                std::process::exit(3);
            }
        }
        Err(code) => {
            eprintln!("RUNTIME_CONFIGURATION_QUERY_REJECTED");
            std::process::exit(i32::from(code));
        }
    }
}
