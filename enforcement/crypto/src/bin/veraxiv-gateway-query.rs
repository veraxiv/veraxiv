//! Closed HTTP-over-private-Unix client; verifies peer before any bearer bytes.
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
fn exchange() -> Result<Vec<u8>, ()> {
    if unsafe { libc::geteuid() } == 0 {
        return Err(());
    }
    let arguments: Vec<String> = env::args().skip(1).collect();
    let [path, owner, group, seconds] = arguments.as_slice() else {
        return Err(());
    };
    let owner = owner.parse::<u32>().map_err(|_| ())?;
    let group = if group == "private" {
        None
    } else {
        Some(group.parse::<u32>().map_err(|_| ())?)
    };
    let seconds = seconds.parse::<u64>().map_err(|_| ())?;
    if owner == 0
        || group == Some(0)
        || ![30, 120].contains(&seconds)
        || !Path::new(path).is_absolute()
        || path.len() > 100
    {
        return Err(());
    }
    let mut input = Sensitive(Vec::new());
    std::io::stdin()
        .take(1_073_153)
        .read_to_end(&mut input.0)
        .map_err(|_| ())?;
    if input.0.len() > 1_073_152 {
        return Err(());
    }
    let boundary = input
        .0
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .ok_or(())?;
    if boundary > 24_576 {
        return Err(());
    }
    let header = std::str::from_utf8(&input.0[..boundary]).map_err(|_| ())?;
    let lines: Vec<&str> = header.split("\r\n").collect();
    let request: Vec<&str> = lines.first().ok_or(())?.split(' ').collect();
    let [method, target, version] = request.as_slice() else {
        return Err(());
    };
    let segments: Vec<&str> = target.split('/').collect();
    let [empty, api, actions, action, operation] = segments.as_slice() else {
        return Err(());
    };
    let identifier = !action.is_empty()
        && action.len() <= 128
        && action.as_bytes()[0].is_ascii_alphanumeric()
        && action
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'));
    if *empty != ""
        || *api != "v1"
        || *actions != "actions"
        || !identifier
        || *version != "HTTP/1.1"
        || !((*method == "POST"
            && *action == "normalize"
            && matches!(
                *operation,
                "postgres-destructive-sql"
                    | "kubernetes-deployment-image"
                    | "gcp-cloud-run-delete"
                    | "gcp-cloud-run-create"
                    | "native-application-secret-read"
                    | "github-new-release-tag"
                    | "github-merge-environment"
                    | "azure-blob-publish"
            ))
            || (*method == "GET" && *operation == "decision")
            || (*method == "POST"
                && [
                    "evaluate",
                    "task-reference",
                    "collect-cloud-run-state",
                    "execute",
                    "approvals",
                    "review-postgres-original",
                    "approval-delivery-context",
                    "github-approval-delivery-context",
                ]
                .contains(operation)))
    {
        return Err(());
    }
    if (seconds == 120) != (*operation == "execute") {
        return Err(());
    }
    let reviewed = *method == "POST" && *operation == "approvals" && lines.len() == 8;
    let expected_lines = if reviewed {
        8
    } else if *method == "POST" {
        6
    } else {
        5
    };
    if lines.len() != expected_lines
        || lines[1] != "Host: veraxiv-rust"
        || lines[expected_lines - 1] != "Connection: close"
    {
        return Err(());
    }
    let token = lines[2].strip_prefix("Authorization: Bearer ").ok_or(())?;
    if token.is_empty()
        || token.len() > 16_384
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'~' | b'-'))
    {
        return Err(());
    }
    let length_index = if *method == "POST" {
        let content_index = if reviewed { 5 } else { 3 };
        if reviewed {
            for (index, prefix) in [
                (3, "X-Veraxiv-Reviewed-Action: "),
                (4, "X-Veraxiv-Reviewed-Decision: "),
            ] {
                let digest = lines[index].strip_prefix(prefix).ok_or(())?;
                if digest.len() != 71
                    || !digest.starts_with("sha256:")
                    || !digest[7..]
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                {
                    return Err(());
                }
            }
        }
        if lines[content_index] != "Content-Type: application/json" {
            return Err(());
        }
        content_index + 1
    } else {
        3
    };
    let length_text = lines[length_index]
        .strip_prefix("Content-Length: ")
        .ok_or(())?;
    if length_text.is_empty()
        || !length_text.bytes().all(|byte| byte.is_ascii_digit())
        || (length_text.len() > 1 && length_text.starts_with('0'))
    {
        return Err(());
    }
    let length = length_text.parse::<usize>().map_err(|_| ())?;
    if length > 1_048_576
        || length != input.0.len() - boundary - 4
        || (*method == "GET" && length != 0)
    {
        return Err(());
    }
    if length > 0 {
        veraxiv_crypto::parse(&input.0[boundary + 4..]).map_err(|_| ())?;
    }
    veraxiv_crypto::local_ipc::verify(path, owner, group).map_err(|_| ())?;
    let mut stream = UnixStream::connect(path).map_err(|_| ())?;
    if veraxiv_crypto::local_ipc::peer_uid(&stream).map_err(|_| ())? != owner {
        return Err(());
    }
    stream
        .set_read_timeout(Some(Duration::from_secs(seconds)))
        .map_err(|_| ())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|_| ())?;
    stream.write_all(&input.0).map_err(|_| ())?;
    input.0.fill(0);
    stream.shutdown(std::net::Shutdown::Write).map_err(|_| ())?;
    let mut response = Vec::new();
    stream
        .take(1_048_577)
        .read_to_end(&mut response)
        .map_err(|_| ())?;
    if response.is_empty() || response.len() > 1_048_576 {
        return Err(());
    }
    Ok(response)
}
fn main() {
    match exchange() {
        Ok(response) => {
            if std::io::stdout().write_all(&response).is_err() {
                std::process::exit(3);
            }
        }
        Err(()) => {
            eprintln!("GATEWAY_QUERY_UNAVAILABLE");
            std::process::exit(3);
        }
    }
}
