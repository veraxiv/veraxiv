//! Single-operation private identity transport. No admin or dispatch protocol.
use std::{
    env,
    io::{Read, Write},
    os::unix::net::UnixStream,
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
    veraxiv_contracts::validate("identity-service-request", &request).map_err(|_| 2_u8)?;
    if request["operation"] != "identity" {
        return Err(2);
    }
    veraxiv_crypto::local_ipc::verify(path, owner, group).map_err(|_| 3_u8)?;
    let mut stream = UnixStream::connect(path).map_err(|_| 3_u8)?;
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
    veraxiv_contracts::validate("identity-projection", &response["data"]).map_err(|_| 3_u8)?;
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
            eprintln!("IDENTITY_QUERY_REJECTED");
            std::process::exit(i32::from(code));
        }
    }
}
