//! Advisory-only checked private RPC. No bearer, execution operation or secret.
use std::{
    env,
    io::{Read, Write},
    net::Shutdown,
    path::Path,
    time::Duration,
};
fn run() -> Result<Vec<u8>, ()> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() != 3 && args.len() != 4 {
        return Err(());
    }
    let path = &args[0];
    let owner = &args[1];
    let group = &args[2];
    let health = args.get(3).is_some_and(|mode| mode == "health");
    let review = args.get(3).is_some_and(|mode| mode == "review");
    if args.len() == 4 && !health && !review {
        return Err(());
    }
    let owner: u32 = owner.parse().map_err(|_| ())?;
    let group: u32 = group.parse().map_err(|_| ())?;
    if owner == 0 || group == 0 || !Path::new(path).is_absolute() {
        return Err(());
    }
    let mut raw = Vec::new();
    std::io::stdin()
        .take(65537)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    if raw.is_empty() || raw.len() > 65536 {
        return Err(());
    }
    let request = veraxiv_crypto::parse(&raw).map_err(|_| ())?;
    let object = request.as_object().ok_or(())?;
    if request["schema_version"] != if review { "1.1" } else { "1.0" }
        || (health && (object.len() != 2 || request["operation"] != "probe-model-health"))
        || (!health && !review && (object.len() != 5 || !request["source"].is_object()))
        || (review && (object.len() != 7 || !request["input"].is_object()))
    {
        return Err(());
    }
    let mut stream =
        veraxiv_crypto::local_ipc::connect_verified(path, owner, Some(group)).map_err(|_| ())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(35)))
        .map_err(|_| ())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|_| ())?;
    stream
        .write_all(&(raw.len() as u32).to_be_bytes())
        .map_err(|_| ())?;
    stream.write_all(&raw).map_err(|_| ())?;
    raw.fill(0);
    stream.shutdown(Shutdown::Write).map_err(|_| ())?;
    let mut size = [0u8; 4];
    stream.read_exact(&mut size).map_err(|_| ())?;
    let size = u32::from_be_bytes(size) as usize;
    if size == 0 || size > 16384 {
        return Err(());
    }
    let mut output = vec![0; size];
    stream.read_exact(&mut output).map_err(|_| ())?;
    let value = veraxiv_crypto::parse(&output).map_err(|_| ())?;
    if health {
        if value.as_object().ok_or(())?.len() != 2
            || !matches!(
                value["status"].as_str(),
                Some("AVAILABLE" | "UNAVAILABLE" | "DEGRADED" | "UNKNOWN")
            )
            || value["recorded"].as_bool() != Some(value["status"] != "UNKNOWN")
        {
            return Err(());
        }
    } else if review {
        if value.as_object().ok_or(())?.len() != 12
            || value["schema_version"] != "1.0"
            || value["kind"] != "ADVISORY_EVIDENCE_UNVERIFIED"
            || value["authorization"] != "NONE"
            || value["tenant_id"] != request["tenant_id"]
            || value["source_digest"] != request["input_digest"]
        {
            return Err(());
        }
    } else if value.as_object().ok_or(())?.len() != 11
        || value["schema_version"] != "1.0"
        || value["kind"] != "ADVISORY_UNVERIFIED"
        || value["tenant_id"] != request["tenant_id"]
        || value["source_digest"] != request["source_digest"]
    {
        return Err(());
    }
    veraxiv_crypto::canonicalize_value(&value).map_err(|_| ())
}
fn main() {
    match run() {
        Ok(raw) => {
            if std::io::stdout().write_all(&raw).is_err() {
                std::process::exit(1)
            }
        }
        Err(()) => {
            eprintln!("ADVISORY_UNAVAILABLE");
            std::process::exit(1)
        }
    }
}
