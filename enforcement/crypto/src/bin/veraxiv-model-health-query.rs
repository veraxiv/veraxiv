//! Explicit read-only model metadata probe over the worker's private socket.
//! No stdin, bearer, model selector, inference request or execution operation.
use std::os::unix::net::UnixStream;
use std::{
    env,
    io::{Read, Write},
    net::Shutdown,
    path::Path,
    time::{Duration, Instant},
};

fn read_exact_until(
    stream: &mut UnixStream,
    mut output: &mut [u8],
    deadline: Instant,
) -> Result<(), ()> {
    while !output.is_empty() {
        let remaining = deadline.checked_duration_since(Instant::now()).ok_or(())?;
        if remaining.is_zero() {
            return Err(());
        }
        stream.set_read_timeout(Some(remaining)).map_err(|_| ())?;
        let count = stream.read(output).map_err(|_| ())?;
        if count == 0 {
            return Err(());
        }
        output = &mut output[count..];
    }
    if Instant::now() >= deadline {
        return Err(());
    }
    Ok(())
}
fn run() -> Result<Vec<u8>, ()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [path, owner] = args.as_slice() else {
        return Err(());
    };
    let owner: u32 = owner.parse().map_err(|_| ())?;
    // Decision workers accept only their actual UID. Group membership is not
    // authority; this tool cannot reach the advisory control-group socket.
    if owner == 0 || unsafe { libc::geteuid() } != owner || !Path::new(path).is_absolute() {
        return Err(());
    }
    let mut stream =
        veraxiv_crypto::local_ipc::connect_verified(path, owner, None).map_err(|_| ())?;
    let raw = br#"{"schema_version":"1.0","operation":"probe-model-health"}"#;
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|_| ())?;
    stream
        .write_all(&(raw.len() as u32).to_be_bytes())
        .map_err(|_| ())?;
    stream.write_all(raw).map_err(|_| ())?;
    stream.shutdown(Shutdown::Write).map_err(|_| ())?;
    let deadline = Instant::now() + Duration::from_secs(35);
    let mut size = [0u8; 4];
    read_exact_until(&mut stream, &mut size, deadline)?;
    let size = u32::from_be_bytes(size) as usize;
    if size == 0 || size > 256 {
        return Err(());
    }
    let mut output = vec![0; size];
    read_exact_until(&mut stream, &mut output, deadline)?;
    let value = veraxiv_crypto::parse(&output).map_err(|_| ())?;
    if value.as_object().ok_or(())?.len() != 2
        || !matches!(
            value["status"].as_str(),
            Some("AVAILABLE" | "UNAVAILABLE" | "DEGRADED" | "UNKNOWN")
        )
        || value["recorded"].as_bool() != Some(value["status"] != "UNKNOWN")
    {
        return Err(());
    }
    veraxiv_crypto::canonicalize_value(&value).map_err(|_| ())
}
fn main() {
    match run() {
        Ok(raw) => {
            if std::io::stdout().write_all(&raw).is_err() {
                std::process::exit(1);
            }
        }
        Err(()) => {
            eprintln!("MODEL_METADATA_UNCONFIRMED");
            std::process::exit(1);
        }
    }
}
