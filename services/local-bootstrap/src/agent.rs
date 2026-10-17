//! Operator-invoked local workload client. It never evaluates policy itself.
use super::*;
use std::net::TcpStream;

fn input(schema: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::io::stdin().take(1_048_577).read_to_end(&mut bytes)?;
    if bytes.len() > 1_048_576 {
        return Err("REQUEST_TOO_LARGE".into());
    }
    let value = veraxiv_crypto::parse(&bytes).map_err(|_| "INVALID_REQUEST_JSON")?;
    if schema == "task-reference" {
        let object = value.as_object().ok_or("INVALID_TASK_REFERENCE")?;
        if object.len() != 3
            || value["schema_version"] != "1.0"
            || !value["task_id"].is_string()
            || !value["document"].is_object()
        {
            return Err("INVALID_TASK_REFERENCE".into());
        }
    } else {
        veraxiv_contracts::validate(schema, &value).map_err(|_| "INVALID_REQUEST_SCHEMA")?;
    }
    Ok(bytes)
}

fn response_body(response: &[u8]) -> Result<(u16, Vec<u8>)> {
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("INVALID_HTTP_RESPONSE")?;
    if split > 16_384 {
        return Err("HTTP_HEADERS_TOO_LARGE".into());
    }
    let head = std::str::from_utf8(&response[..split])?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or("INVALID_HTTP_RESPONSE")?;
    let fields: Vec<_> = status_line.split_whitespace().collect();
    if fields.len() < 2 || fields[0] != "HTTP/1.1" {
        return Err("INVALID_HTTP_RESPONSE".into());
    }
    let status: u16 = fields[1].parse()?;
    let mut length = None;
    let mut chunked = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or("INVALID_HTTP_HEADER")?;
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err("DUPLICATE_HTTP_LENGTH".into());
            }
            length = Some(value.trim().parse::<usize>()?);
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.trim().eq_ignore_ascii_case("chunked") {
                return Err("INVALID_HTTP_ENCODING".into());
            }
            chunked = true;
        }
    }
    let body = &response[split + 4..];
    if chunked {
        if length.is_some() {
            return Err("AMBIGUOUS_HTTP_RESPONSE".into());
        }
        let mut remaining = body;
        let mut decoded = Vec::new();
        loop {
            let line_end = remaining
                .windows(2)
                .position(|window| window == b"\r\n")
                .ok_or("INVALID_HTTP_CHUNK")?;
            let size_line = std::str::from_utf8(&remaining[..line_end])?;
            if size_line.is_empty()
                || size_line.len() > 8
                || !size_line.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err("INVALID_HTTP_CHUNK".into());
            }
            let size = usize::from_str_radix(size_line, 16)?;
            remaining = &remaining[line_end + 2..];
            if size == 0 {
                if remaining != b"\r\n" {
                    return Err("UNEXPECTED_HTTP_TRAILER".into());
                }
                break;
            }
            if size > 1_048_576 - decoded.len()
                || remaining.len() < size + 2
                || &remaining[size..size + 2] != b"\r\n"
            {
                return Err("INVALID_HTTP_CHUNK".into());
            }
            decoded.extend_from_slice(&remaining[..size]);
            remaining = &remaining[size + 2..];
        }
        Ok((status, decoded))
    } else {
        if length != Some(body.len()) {
            return Err("INVALID_HTTP_LENGTH".into());
        }
        Ok((status, body.to_vec()))
    }
}

pub fn run(command: &str, action: Option<&str>) -> Result<()> {
    if uid() != ISSUER_UID {
        return Err("LOCAL_ISSUER_UID_REQUIRED".into());
    }
    if command == "task-digest" {
        if action.is_some() {
            return Err("UNEXPECTED_ARGUMENT".into());
        }
        let request = veraxiv_crypto::parse(&input("task-reference")?)
            .map_err(|_| "INVALID_TASK_REFERENCE")?;
        let bytes = veraxiv_crypto::canonicalize_value(&request["document"])
            .map_err(|_| "INVALID_TASK_REFERENCE")?;
        println!(
            "{}",
            serde_json::to_string_pretty(
                &json!({"id":request["task_id"],"digest":veraxiv_crypto::raw_digest(&bytes)})
            )?
        );
        return Ok(());
    }
    if command == "target" {
        if action.is_some() {
            return Err("UNEXPECTED_ARGUMENT".into());
        }
        let path = Path::new("/run/local-target/delegation.json");
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_file()
            || meta.uid() != delegation::UID
            || meta.gid() != ISSUER_UID
            || meta.mode() & 0o777 != 0o640
            || meta.len() > 16384
        {
            return Err("INVALID_LOCAL_DESCRIPTOR".into());
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        let opened = file.metadata()?;
        if opened.dev() != meta.dev() || opened.ino() != meta.ino() {
            return Err("LOCAL_DESCRIPTOR_CHANGED".into());
        }
        let mut bytes = Vec::new();
        file.take(16385).read_to_end(&mut bytes)?;
        let value = veraxiv_crypto::parse(&bytes).map_err(|_| "INVALID_LOCAL_DESCRIPTOR")?;
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(());
    }
    let (method, path, body) = if command == "normalize-postgres" {
        if action.is_some() {
            return Err("UNEXPECTED_ARGUMENT".into());
        }
        let mut bytes = Vec::new();
        std::io::stdin().take(32769).read_to_end(&mut bytes)?;
        if bytes.len() > 32768 {
            return Err("REQUEST_TOO_LARGE".into());
        }
        veraxiv_crypto::parse(&bytes).map_err(|_| "INVALID_REQUEST_JSON")?;
        (
            "POST",
            "/v1/actions/normalize/postgres-destructive-sql".to_owned(),
            bytes,
        )
    } else if command == "propose" {
        if action.is_some() {
            return Err("UNEXPECTED_ARGUMENT".into());
        }
        ("POST", "/v1/actions".to_owned(), input("action-proposal")?)
    } else {
        let id = action.ok_or("ACTION_ID_REQUIRED")?;
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
        {
            return Err("INVALID_ACTION_ID".into());
        }
        match command {
            "evaluate" => ("POST", format!("/v1/actions/{id}/evaluate"), Vec::new()),
            "decision" => ("GET", format!("/v1/actions/{id}/decision"), Vec::new()),
            "state" => ("GET", format!("/v1/actions/{id}"), Vec::new()),
            "execute" => (
                "POST",
                format!("/v1/actions/{id}/execute"),
                input("execute-request")?,
            ),
            "register-task" => (
                "POST",
                format!("/v1/actions/{id}/task-reference"),
                input("task-reference")?,
            ),
            _ => return Err("UNKNOWN_AGENT_COMMAND".into()),
        }
    };
    let host = env::var("VERAXIV_LOCAL_CONTROL_HOST")?;
    if !host.starts_with("localhost:")
        || host[10..].parse::<u16>().ok().is_none_or(|port| port == 0)
    {
        return Err("LOCAL_CONTROL_HOST_REQUIRED".into());
    }
    // Internal Compose endpoint is fixed; this development issuer is never sent
    // to a caller-supplied host, redirect, public endpoint, or provider adapter.
    let mut socket = TcpStream::connect("control:8080")?;
    socket.set_read_timeout(Some(Duration::from_secs(35)))?;
    socket.set_write_timeout(Some(Duration::from_secs(10)))?;
    let token = workload_assertion()?;
    let header = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    socket.write_all(header.as_bytes())?;
    socket.write_all(&body)?;
    let mut response = Vec::new();
    socket.take(1_065_985).read_to_end(&mut response)?;
    if response.len() > 1_065_984 {
        return Err("RESPONSE_TOO_LARGE".into());
    }
    let (status, body) = response_body(&response)?;
    let value = veraxiv_crypto::parse(&body).map_err(|_| "INVALID_RESPONSE_JSON")?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    if !(200..300).contains(&status) {
        return Err("CONTROL_API_REJECTED_REQUEST".into());
    }
    Ok(())
}
