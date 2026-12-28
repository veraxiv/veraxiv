//! Dedicated checked-peer original-workload value client. Stdout is a private
//! pipe to the public proxy, never a JSON report, log or reusable result token.
use serde::Deserialize;
use serde_json::Value;
use std::{
    io::{Read, Write},
    os::fd::AsRawFd,
    time::{Duration, Instant},
};
use veraxiv_evidence::{
    application_secret::disable_process_core_dumps, application_secret_transport as transport,
};
use zeroize::{Zeroize, Zeroizing};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    action_id: String,
    authorization: String,
    execute_request: Value,
}
impl Drop for Request {
    fn drop(&mut self) {
        self.authorization.zeroize();
    }
}
fn input(deadline: Instant) -> Result<Zeroizing<Vec<u8>>, ()> {
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut bytes = Zeroizing::new(Vec::new());
    loop {
        let remaining = deadline.checked_duration_since(Instant::now()).ok_or(())?;
        let mut descriptor = libc::pollfd {
            fd: input.as_raw_fd(),
            events: libc::POLLIN | libc::POLLHUP,
            revents: 0,
        };
        let ready = unsafe {
            libc::poll(
                &mut descriptor,
                1,
                remaining
                    .as_millis()
                    .saturating_add(1)
                    .min(i32::MAX as u128) as i32,
            )
        };
        if ready < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if ready <= 0
            || descriptor.revents & (libc::POLLERR | libc::POLLNVAL) != 0
            || Instant::now() >= deadline
        {
            return Err(());
        }
        let mut chunk = Zeroizing::new([0u8; 4096]);
        let count = input.read(chunk.as_mut()).map_err(|_| ())?;
        if count == 0 {
            return if bytes.is_empty() { Err(()) } else { Ok(bytes) };
        }
        if bytes.len() + count > 49152 {
            return Err(());
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
}
fn run() -> Result<(), u8> {
    let uid = unsafe { libc::geteuid() };
    if !cfg!(target_os = "linux")
        || uid == 0
        || std::env::var("VERAXIV_RUNTIME_MODE").as_deref() != Ok("LOCAL_SANDBOX")
    {
        return Err(3);
    }
    disable_process_core_dumps().map_err(|_| 3)?;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [path, owner, group] = args.as_slice() else {
        return Err(3);
    };
    let owner: u32 = owner.parse().map_err(|_| 3)?;
    let group: u32 = group.parse().map_err(|_| 3)?;
    if owner == 0 || owner == uid || group == 0 {
        return Err(3);
    }
    let started = Instant::now();
    let deadline = started + Duration::from_secs(30);
    let raw = input(started + Duration::from_secs(5)).map_err(|_| 3)?;
    let request: Request =
        serde_json::from_value(veraxiv_crypto::parse(&raw).map_err(|_| 3)?).map_err(|_| 3)?;
    // Exact input grammar is checked before any bearer leaves the child.
    veraxiv_contracts::validate("execute-request", &request.execute_request).map_err(|_| 3)?;
    let mut stream =
        veraxiv_crypto::local_ipc::connect_verified(path, owner, Some(group)).map_err(|_| 3)?;
    transport::send_original_read_request(
        &mut stream,
        &request.action_id,
        &request.authorization,
        &request.execute_request,
        deadline,
    )
    .map_err(|_| 3)?;
    let value =
        transport::receive_value_http(&mut stream, deadline).map_err(|error| match error {
            veraxiv_evidence::Error::Identity => 2,
            veraxiv_evidence::Error::Trust => 4,
            veraxiv_evidence::Error::Conflict => 5,
            veraxiv_evidence::Error::NotFound => 6,
            _ => 3,
        })?;
    if Instant::now() >= deadline {
        return Err(3);
    }
    std::io::stdout().write_all(value.as_bytes()).map_err(|_| 3)
}
fn main() {
    if let Err(code) = run() {
        eprintln!("APPLICATION_SECRET_QUERY_REFUSED");
        std::process::exit(i32::from(code));
    }
}
