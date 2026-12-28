//! Optional, bounded OTLP/JSON request telemetry for the Rust gateway.
//!
//! The host owns the destination. This file sink is intended for an owner-only
//! local collector/forwarder; failures never alter gateway authorization.
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAX_RECORD_BYTES: usize = 16_384;
const MAX_SINK_BYTES: u64 = 64 * 1024 * 1024;
static FILE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

#[derive(Clone, Debug)]
pub struct RequestOperation {
    pub name: &'static str,
}

fn safe_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

/// Classify a request into a closed operation vocabulary. Raw paths and query
/// strings are never exported.
pub fn classify(method: &str, path: &str) -> RequestOperation {
    let route_path = path.split('?').next().unwrap_or(path);
    let action = route_path
        .strip_prefix("/v1/actions/")
        .and_then(|rest| rest.split('/').next())
        .filter(|id| safe_id(id));
    let route = if route_path == "/v1/actions" && method == "POST" {
        "action.propose"
    } else if action.is_some() && route_path.ends_with("/evaluate") && method == "POST" {
        "policy.evaluate"
    } else if action.is_some() && route_path.ends_with("/execute") && method == "POST" {
        "execution.start"
    } else if action.is_some() && route_path.ends_with("/approvals") && method == "POST" {
        "approval.submit"
    } else if action.is_some() && route_path.ends_with("/decision") && method == "GET" {
        "decision.read"
    } else if action.is_some() && route_path.split('/').count() == 4 && method == "GET" {
        "action.read"
    } else {
        "gateway.other"
    };
    RequestOperation { name: route }
}

fn nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn attr(key: &str, value: &str) -> Value {
    json!({"key":key,"value":{"stringValue":value}})
}

// Reuse the authority services' no-follow/nonblocking, owner-private,
// single-link descriptor/path identity checks. Creation is exclusive so a
// concurrent substitution can never turn an optional append into a FIFO wait.
fn open_sink(path: &Path) -> std::io::Result<std::fs::File> {
    if !private_parent(path) {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(path)
            {
                Ok(file) => drop(file),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
        Ok(_) => (),
    }
    veraxiv_crypto::telemetry::private_append_sink(path)
}

fn private_parent(path: &Path) -> bool {
    path.is_absolute()
        && path.parent().is_some_and(|parent| {
            fs::symlink_metadata(parent).is_ok_and(|meta| {
                meta.is_dir()
                    && meta.uid() == unsafe { libc::geteuid() }
                    && meta.mode() & 0o077 == 0
            })
        })
}

/// Validate without creating or reading history. A missing sink is created
/// exclusively at emission; an existing file must satisfy private append rules.
pub fn validate_path(path: Option<&str>) -> bool {
    let Some(path) = path else { return true };
    let path = Path::new(path);
    if !private_parent(path) {
        return false;
    }
    match fs::symlink_metadata(path) {
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
        Ok(_) => veraxiv_crypto::telemetry::private_append_sink(path).is_ok(),
    }
}

/// Emit one correlated OTLP span, log, and delta metric. File and encoding
/// errors are intentionally best effort and do not affect the request result.
pub fn record(path: Option<&str>, operation: &RequestOperation, status: u16, elapsed: Instant) {
    let Some(path) = path else { return };
    if !Path::new(path).is_absolute() {
        return;
    }
    let mut ids = [0u8; 24];
    if getrandom::getrandom(&mut ids).is_err()
        || ids[..16].iter().all(|byte| *byte == 0)
        || ids[16..].iter().all(|byte| *byte == 0)
    {
        return;
    }
    let trace_id = hex(&ids[..16]);
    let span_id = hex(&ids[16..]);
    let request_id = trace_id.clone();
    let result = if (200..300).contains(&status) {
        "REQUEST_COMPLETED"
    } else {
        "REQUEST_FAILED"
    };
    let status_class = match status {
        200..=299 => "2xx",
        400..=499 => "4xx",
        _ => "5xx",
    };
    let end = nanos();
    let duration = elapsed.elapsed().as_secs_f64();
    let start = end.saturating_sub((duration * 1_000_000_000.0) as u128);
    let trace_attributes = vec![
        attr("operation", operation.name),
        attr("result", result),
        attr("request_id", &request_id),
    ];
    let metric_attributes = vec![
        attr("operation", operation.name),
        attr("status_class", status_class),
    ];
    let resource = json!({"attributes":[attr("service.name","veraxiv-gateway")]});
    let scope = json!({"name":"veraxiv.gateway","version":"0.1.0"});
    let bounds = [0.001, 0.01, 0.1, 1.0, 10.0];
    let mut buckets = [0u64; 6];
    let bucket = bounds
        .iter()
        .position(|bound| duration <= *bound)
        .unwrap_or(5);
    buckets[bucket] = 1;
    let records = [
        json!({"resourceSpans":[{"resource":resource,"scopeSpans":[{"scope":scope,"spans":[{"traceId":trace_id,"spanId":span_id,"name":operation.name,"kind":1,"startTimeUnixNano":start.to_string(),"endTimeUnixNano":end.to_string(),"attributes":trace_attributes,"status":{"code":if result=="REQUEST_COMPLETED"{1}else{2}}}]}]}]}),
        json!({"resourceLogs":[{"resource":resource,"scopeLogs":[{"scope":scope,"logRecords":[{"timeUnixNano":end.to_string(),"observedTimeUnixNano":end.to_string(),"severityNumber":if result=="REQUEST_COMPLETED"{9}else{17},"severityText":if result=="REQUEST_COMPLETED"{"INFO"}else{"ERROR"},"body":{"stringValue":operation.name},"attributes":[attr("operation",operation.name),attr("result",result),attr("request_id",&request_id)],"traceId":trace_id,"spanId":span_id}]}]}]}),
        json!({"resourceMetrics":[{"resource":resource,"scopeMetrics":[{"scope":scope,"metrics":[{"name":"veraxiv.gateway.requests","unit":"{request}","sum":{"aggregationTemporality":1,"isMonotonic":true,"dataPoints":[{"attributes":metric_attributes,"startTimeUnixNano":start.to_string(),"timeUnixNano":end.to_string(),"asInt":"1"}]}},{"name":"veraxiv.gateway.duration","unit":"s","histogram":{"aggregationTemporality":1,"dataPoints":[{"attributes":metric_attributes,"startTimeUnixNano":start.to_string(),"timeUnixNano":end.to_string(),"count":"1","sum":duration,"explicitBounds":bounds,"bucketCounts":buckets.map(|count|count.to_string()),"min":duration,"max":duration}]}}]}]}]}),
    ];
    let Ok(_guard) = FILE_LOCK.get_or_init(|| Mutex::new(())).lock() else {
        return;
    };
    let Ok(mut file) = open_sink(Path::new(path)) else {
        return;
    };
    let Ok(metadata) = file.metadata() else {
        return;
    };
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.len() > MAX_SINK_BYTES
    {
        return;
    }
    let mut sink_bytes = metadata.len();
    for record in records {
        let Ok(mut bytes) = serde_json::to_vec(&record) else {
            return;
        };
        if bytes.len() > MAX_RECORD_BYTES
            || sink_bytes.saturating_add(bytes.len() as u64 + 1) > MAX_SINK_BYTES
        {
            return;
        }
        bytes.push(b'\n');
        if file.write_all(&bytes).is_err() {
            return;
        }
        sink_bytes += bytes.len() as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct SinkFixture {
        directory: std::path::PathBuf,
        path: std::path::PathBuf,
    }
    impl SinkFixture {
        fn new() -> Self {
            let mut bytes = [0u8; 16];
            getrandom::getrandom(&mut bytes).unwrap();
            let directory = std::env::temp_dir().join(format!("vrx-gateway-sink-{}", hex(&bytes)));
            fs::create_dir(&directory).unwrap();
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
            let path = directory.join("events.jsonl");
            Self { directory, path }
        }
        fn emit(&self) {
            record(
                self.path.to_str(),
                &classify("POST", "/v1/actions"),
                403,
                Instant::now(),
            );
        }
        fn valid(&self) -> bool {
            validate_path(self.path.to_str())
        }
    }
    impl Drop for SinkFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    #[test]
    fn sink_creates_private_file_and_emits_correlated_three_signal_records() {
        let fixture = SinkFixture::new();
        assert!(fixture.valid());
        assert!(
            !fixture.path.exists(),
            "startup must not create telemetry history"
        );
        fixture.emit();
        let metadata = fs::metadata(&fixture.path).unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert_eq!(metadata.nlink(), 1);
        let records: Vec<Value> = fs::read_to_string(&fixture.path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(records.len(), 3);
        let span = &records[0]["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        let log = &records[1]["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
        assert_eq!(span["traceId"], log["traceId"]);
        assert_eq!(span["spanId"], log["spanId"]);
        assert_eq!(span["name"], "action.propose");
        assert_eq!(span["status"]["code"], 2);
        assert!(records[2]["resourceMetrics"].is_array());
    }

    #[test]
    fn hard_link_sink_refuses_startup_and_does_not_modify_original() {
        let fixture = SinkFixture::new();
        let original = fixture.directory.join("private-state");
        fs::write(&original, b"immutable-private-state").unwrap();
        fs::set_permissions(&original, fs::Permissions::from_mode(0o600)).unwrap();
        fs::hard_link(&original, &fixture.path).unwrap();
        assert!(!fixture.valid());
        fixture.emit();
        assert_eq!(fs::read(&original).unwrap(), b"immutable-private-state");
    }

    #[test]
    fn replacement_fifo_cannot_block_optional_gateway_recording() {
        let fixture = SinkFixture::new();
        fixture.emit();
        assert!(fixture.valid());
        fs::remove_file(&fixture.path).unwrap();
        let path = std::ffi::CString::new(fixture.path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        assert!(!fixture.valid());
        let started = Instant::now();
        fixture.emit();
        assert!(started.elapsed().as_secs_f64() < 1.0);
        assert!(!fs::metadata(&fixture.path).unwrap().is_file());
    }

    #[test]
    fn replacement_symlink_never_receives_gateway_records() {
        let fixture = SinkFixture::new();
        fixture.emit();
        fs::remove_file(&fixture.path).unwrap();
        let original = fixture.directory.join("private-state");
        fs::write(&original, b"unchanged").unwrap();
        fs::set_permissions(&original, fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&original, &fixture.path).unwrap();
        assert!(!fixture.valid());
        fixture.emit();
        assert_eq!(fs::read(original).unwrap(), b"unchanged");
    }

    #[test]
    fn symlink_parent_and_public_parent_refuse_without_creating_history() {
        let fixture = SinkFixture::new();
        let alias = fixture.directory.join("alias");
        std::os::unix::fs::symlink(&fixture.directory, &alias).unwrap();
        let indirect = alias.join("events.jsonl");
        assert!(!validate_path(indirect.to_str()));
        record(
            indirect.to_str(),
            &classify("POST", "/v1/actions"),
            200,
            Instant::now(),
        );
        assert!(!fixture.path.exists());
        fs::set_permissions(&fixture.directory, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!fixture.valid());
        fixture.emit();
        assert!(!fixture.path.exists());
    }

    #[test]
    fn public_file_or_directory_sink_refuses_and_preserves_existing_content() {
        let fixture = SinkFixture::new();
        fs::write(&fixture.path, b"existing").unwrap();
        fs::set_permissions(&fixture.path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!fixture.valid());
        fixture.emit();
        assert_eq!(fs::read(&fixture.path).unwrap(), b"existing");
        fs::remove_file(&fixture.path).unwrap();
        fs::create_dir(&fixture.path).unwrap();
        assert!(!fixture.valid());
        fixture.emit();
        assert_eq!(fs::read_dir(&fixture.path).unwrap().count(), 0);
    }

    #[test]
    fn classifier_uses_closed_route_names_and_never_exports_query_strings() {
        let operation = classify("POST", "/v1/actions/action-01/evaluate?token=secret");
        assert_eq!(operation.name, "policy.evaluate");
        let unknown = classify("GET", "/unrecognized/path?secret=yes");
        assert_eq!(unknown.name, "gateway.other");
    }

    #[test]
    fn invalid_action_path_is_not_copied_to_telemetry_context() {
        let operation = classify("POST", "/v1/actions/unsafe%0aheader/evaluate");
        assert_eq!(operation.name, "gateway.other");
    }

    #[test]
    fn telemetry_sink_stops_at_its_size_ceiling() {
        let directory = std::env::temp_dir().join(format!(
            "veraxiv-gateway-telemetry-{}-{}",
            std::process::id(),
            nanos()
        ));
        fs::create_dir(&directory).expect("private telemetry test directory");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
            .expect("private directory mode");
        let path = directory.join("events.jsonl");
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .expect("telemetry test sink");
        file.set_len(MAX_SINK_BYTES).expect("sparse sink at cap");
        drop(file);

        let path_string = path.to_str().expect("UTF-8 test path");
        record(
            Some(path_string),
            &classify("GET", "/v1/actions/action-1"),
            200,
            Instant::now(),
        );

        assert_eq!(
            fs::metadata(&path).expect("sink metadata").len(),
            MAX_SINK_BYTES
        );
        fs::remove_file(path).expect("remove test sink");
        fs::remove_dir(directory).expect("remove test directory");
    }
}
