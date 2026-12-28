//! Allowlisted OTLP/JSON instrumentation. No payload/key material is exported.
//! Host owns exporter transport, tenant access and retention. Optional telemetry
//! is separate from mandatory evidence persistence and never changes crypto facts.
use crate::{Error, KINDS, LocalSigner, Result, TrustedKey};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Open an existing private operational append sink without reading its history.
/// This is not a configuration, key or protected-evidence parser. The host owns
/// log retention; file growth alone must not prevent an authority restart.
#[cfg(unix)]
pub fn private_append_sink(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let reject = || std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    let owner = unsafe { libc::geteuid() };
    if !path.is_absolute() {
        return Err(reject());
    }
    let parent = std::fs::symlink_metadata(path.parent().ok_or_else(reject)?)?;
    if !parent.is_dir() || parent.uid() != owner || parent.mode() & 0o077 != 0 {
        return Err(reject());
    }
    let file = std::fs::OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    let current = std::fs::symlink_metadata(path)?;
    if !meta.is_file()
        || meta.uid() != owner
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
        || current.dev() != meta.dev()
        || current.ino() != meta.ino()
        || current.file_type().is_symlink()
    {
        return Err(reject());
    }
    Ok(file)
}

#[cfg(all(test, unix))]
mod private_append_sink_tests {
    use super::private_append_sink;
    use std::{
        fs,
        io::Write,
        os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
        path::PathBuf,
    };
    struct Fixture {
        directory: PathBuf,
        path: PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            let mut random = [0u8; 16];
            getrandom::getrandom(&mut random).unwrap();
            let name = random
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            let directory = std::env::temp_dir().join(format!("veraxiv-s52-sink-{name}"));
            fs::create_dir(&directory).unwrap();
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
            let path = directory.join("telemetry.jsonl");
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            Self { directory, path }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }
    #[test]
    fn large_existing_log_starts_and_appends_without_truncating_history() {
        let fixture = Fixture::new();
        let content = vec![b'x'; 1_119_637];
        fs::write(&fixture.path, &content).unwrap();
        private_append_sink(&fixture.path)
            .unwrap()
            .write_all(b"\nnew-record\n")
            .unwrap();
        let actual = fs::read(&fixture.path).unwrap();
        assert_eq!(&actual[..content.len()], &content);
        assert_eq!(&actual[content.len()..], b"\nnew-record\n");
    }
    #[test]
    fn symlink_sink_is_refused_without_changing_destination() {
        let fixture = Fixture::new();
        let link = fixture.directory.join("link");
        symlink(&fixture.path, &link).unwrap();
        assert!(private_append_sink(&link).is_err());
        assert_eq!(fs::metadata(&fixture.path).unwrap().len(), 0);
    }
    #[test]
    fn multiple_link_sink_is_refused() {
        let fixture = Fixture::new();
        fs::hard_link(&fixture.path, fixture.directory.join("link")).unwrap();
        assert!(private_append_sink(&fixture.path).is_err());
    }
    #[test]
    fn public_file_or_directory_cannot_be_a_private_sink() {
        let fixture = Fixture::new();
        fs::set_permissions(&fixture.path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(private_append_sink(&fixture.path).is_err());
        fs::set_permissions(&fixture.path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&fixture.directory, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(private_append_sink(&fixture.path).is_err());
    }
    #[test]
    fn missing_directory_or_fifo_is_refused_without_waiting_for_a_reader() {
        use std::os::unix::ffi::OsStrExt;
        let fixture = Fixture::new();
        assert!(private_append_sink(&fixture.directory.join("missing")).is_err());
        assert!(private_append_sink(&fixture.directory).is_err());
        let fifo = fixture.directory.join("fifo");
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let start = std::time::Instant::now();
        assert!(private_append_sink(&fifo).is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }
    #[test]
    fn replacing_sink_with_a_symlink_after_validation_is_refused_on_next_append() {
        let fixture = Fixture::new();
        drop(private_append_sink(&fixture.path).unwrap());
        let original = fixture.directory.join("original");
        fs::rename(&fixture.path, &original).unwrap();
        symlink(&original, &fixture.path).unwrap();
        assert!(private_append_sink(&fixture.path).is_err());
        assert_eq!(fs::metadata(&original).unwrap().len(), 0);
    }
}

#[derive(Clone, Copy)]
pub enum Signal {
    Traces,
    Metrics,
    Logs,
}
impl Signal {
    pub fn path(self) -> &'static str {
        match self {
            Self::Traces => "/v1/traces",
            Self::Metrics => "/v1/metrics",
            Self::Logs => "/v1/logs",
        }
    }
}
/// A host adapter sends this bounded OTLP/JSON body to its configured collector.
/// Export must be nonblocking or deadline-bounded. Library catches errors/panics;
/// a host that aborts or blocks forever is outside this isolation guarantee.
pub trait Exporter: Send + Sync {
    fn export(&self, signal: Signal, body: &[u8]) -> std::result::Result<(), ExportError>;
}
#[derive(Debug)]
pub struct ExportError;

/// Values come only from the authenticated host context, never parsed payload.
/// Syntactic validation prevents log injection; it does not authenticate an ID.
pub struct Correlation {
    request_id: String,
    tenant_id: Option<String>,
    action_id: Option<String>,
}
fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}
impl Correlation {
    pub fn request(request_id: &str) -> Result<Self> {
        if !valid_id(request_id) {
            return Err(Error::Metadata);
        }
        Ok(Self {
            request_id: request_id.into(),
            tenant_id: None,
            action_id: None,
        })
    }
    pub fn from_authenticated_context(
        request_id: &str,
        tenant_id: &str,
        action_id: Option<&str>,
    ) -> Result<Self> {
        let mut c = Self::request(request_id)?;
        if !valid_id(tenant_id) || action_id.is_some_and(|s| !valid_id(s)) {
            return Err(Error::Metadata);
        }
        c.tenant_id = Some(tenant_id.into());
        c.action_id = action_id.map(str::to_owned);
        Ok(c)
    }
}
#[derive(Clone, Copy)]
enum Operation {
    Canonicalize,
    Sign,
    Verify,
}
impl Operation {
    fn name(self) -> &'static str {
        match self {
            Self::Canonicalize => "crypto.canonicalize",
            Self::Sign => "crypto.sign",
            Self::Verify => "crypto.verify",
        }
    }
}
fn attr(key: &str, value: &str) -> Value {
    json!({"key":key,"value":{"stringValue":value}})
}
fn nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub struct InstrumentedCrypto<'a> {
    exporter: &'a dyn Exporter,
    dropped: AtomicU64,
}
impl<'a> InstrumentedCrypto<'a> {
    pub fn new(exporter: &'a dyn Exporter) -> Self {
        Self {
            exporter,
            dropped: AtomicU64::new(0),
        }
    }
    pub fn dropped_exports(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
    fn export(&self, signal: Signal, value: Value) {
        let Ok(body) = serde_json::to_vec(&value) else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        // Bound optional telemetry allocation independently of hostile input.
        if body.len() > 16384
            || !matches!(
                catch_unwind(AssertUnwindSafe(|| self.exporter.export(signal, &body))),
                Ok(Ok(()))
            )
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn record<T>(
        &self,
        op: Operation,
        kind: Option<&str>,
        c: &Correlation,
        f: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let start = nanos();
        let clock = Instant::now();
        let result = f();
        let elapsed = clock.elapsed();
        let end = start.saturating_add(elapsed.as_nanos());
        let code = result.as_ref().err().map_or("OK".into(), |e| e.to_string());
        let kind = kind.filter(|k| KINDS.contains(k)).unwrap_or("UNSPECIFIED");
        let labels = vec![
            attr("operation", op.name()),
            attr("kind", kind),
            attr("profile", "RFC8785-Veraxiv-v1"),
            attr("code", &code),
        ];
        let mut attributes = labels.clone();
        attributes.push(attr("request_id", &c.request_id));
        if let Some(id) = &c.tenant_id {
            attributes.push(attr("tenant_id", id));
        }
        if let Some(id) = &c.action_id {
            attributes.push(attr("action_id", id));
        }
        let resource = json!({"attributes":[attr("service.name","veraxiv-crypto")]});
        let scope = json!({"name":"veraxiv.crypto","version":"0.1.0"});
        let mut ids = [0u8; 24];
        if getrandom::getrandom(&mut ids).is_ok()
            && ids[..16].iter().any(|b| *b != 0)
            && ids[16..].iter().any(|b| *b != 0)
        {
            let trace_id = hex(&ids[..16]);
            let span_id = hex(&ids[16..]);
            self.export(Signal::Traces,json!({"resourceSpans":[{"resource":resource,"scopeSpans":[{"scope":scope,"spans":[{"traceId":trace_id,"spanId":span_id,"name":op.name(),"kind":1,"startTimeUnixNano":start.to_string(),"endTimeUnixNano":end.to_string(),"attributes":attributes,"status":{"code":if result.is_ok(){1}else{2}}}]}]}]}));
            self.export(Signal::Logs,json!({"resourceLogs":[{"resource":resource,"scopeLogs":[{"scope":scope,"logRecords":[{"timeUnixNano":end.to_string(),"observedTimeUnixNano":end.to_string(),"severityNumber":if result.is_ok(){9}else{17},"severityText":if result.is_ok(){"INFO"}else{"ERROR"},"body":{"stringValue":op.name()},"attributes":attributes,"traceId":trace_id,"spanId":span_id}]}]}]}));
        } else {
            self.dropped.fetch_add(2, Ordering::Relaxed);
        }
        let seconds = elapsed.as_secs_f64();
        let bounds = [0.0001, 0.001, 0.01, 0.1, 1.0, 10.0];
        let mut buckets = [0u64; 7];
        let bucket = bounds.iter().position(|b| seconds <= *b).unwrap_or(6);
        buckets[bucket] = 1;
        self.export(Signal::Metrics,json!({"resourceMetrics":[{"resource":resource,"scopeMetrics":[{"scope":scope,"metrics":[
            {"name":"veraxiv.crypto.operations","unit":"{operation}","sum":{"aggregationTemporality":1,"isMonotonic":true,"dataPoints":[{"attributes":labels,"startTimeUnixNano":start.to_string(),"timeUnixNano":end.to_string(),"asInt":"1"}]}},
            {"name":"veraxiv.crypto.duration","unit":"s","histogram":{"aggregationTemporality":1,"dataPoints":[{"attributes":labels,"startTimeUnixNano":start.to_string(),"timeUnixNano":end.to_string(),"count":"1","sum":seconds,"explicitBounds":bounds,"bucketCounts":buckets.map(|n| n.to_string()),"min":seconds,"max":seconds}]}}
        ]}]}]}));
        result
    }
    pub fn canonicalize(&self, raw: &[u8], c: &Correlation) -> Result<Vec<u8>> {
        self.record(Operation::Canonicalize, None, c, || {
            crate::canonicalize(raw)
        })
    }
    pub fn sign(
        &self,
        signer: &LocalSigner,
        raw: &[u8],
        now: DateTime<Utc>,
        c: &Correlation,
    ) -> Result<Vec<u8>> {
        self.record(Operation::Sign, Some(&signer.key.kind), c, || {
            signer.sign(raw, now)
        })
    }
    pub fn verify(
        &self,
        raw: &[u8],
        expected_kind: &str,
        trusted_tenant: &str,
        keys: &[TrustedKey],
        p256_enabled: bool,
        c: &Correlation,
    ) -> Result<crate::SignatureFacts> {
        self.record(Operation::Verify, Some(expected_kind), c, || {
            crate::verify_envelope(raw, expected_kind, trusted_tenant, keys, p256_enabled)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use std::sync::Mutex;
    struct Capture(Mutex<Vec<Value>>);
    impl Exporter for Capture {
        fn export(&self, _: Signal, body: &[u8]) -> std::result::Result<(), ExportError> {
            self.0
                .lock()
                .unwrap()
                .push(serde_json::from_slice(body).unwrap());
            Ok(())
        }
    }
    struct Unavailable;
    impl Exporter for Unavailable {
        fn export(&self, _: Signal, _: &[u8]) -> std::result::Result<(), ExportError> {
            Err(ExportError)
        }
    }
    #[test]
    fn outages_preserve_success_and_failure() {
        let exporter = Unavailable;
        let crypto = InstrumentedCrypto::new(&exporter);
        let c = Correlation::request("request").unwrap();
        assert_eq!(crypto.canonicalize(b"{}", &c).unwrap(), b"{}");
        assert_eq!(
            crypto.canonicalize(b"NaN", &c).unwrap_err(),
            crate::canonicalize(b"NaN").unwrap_err()
        );
        assert_eq!(crypto.dropped_exports(), 6);
    }
    #[test]
    fn metric_series_ignore_high_cardinality_context_and_redact_input() {
        let exporter = Capture(Mutex::new(Vec::new()));
        let crypto = InstrumentedCrypto::new(&exporter);
        for i in 0..1000 {
            let c = Correlation::from_authenticated_context(
                &format!("req-{i}"),
                &format!("tenant-{i}"),
                Some(&format!("action-{i}")),
            )
            .unwrap();
            crypto
                .canonicalize(br#"{"secret":"SECRET-CANARY"}"#, &c)
                .unwrap();
        }
        let records = exporter.0.lock().unwrap();
        let mut series = std::collections::HashSet::new();
        for v in records.iter() {
            assert!(!v.to_string().contains("SECRET-CANARY"));
            if let Some(metrics) = v
                .pointer("/resourceMetrics/0/scopeMetrics/0/metrics")
                .and_then(Value::as_array)
            {
                for metric in metrics {
                    let point = metric
                        .pointer("/sum/dataPoints/0")
                        .or_else(|| metric.pointer("/histogram/dataPoints/0"))
                        .unwrap();
                    let attrs = &point["attributes"];
                    assert!(!attrs.to_string().contains("tenant-"));
                    assert!(!attrs.to_string().contains("action-"));
                    series.insert(format!("{}{}", metric["name"], attrs));
                }
            }
        }
        assert_eq!(series.len(), 2);
        assert_eq!(crypto.dropped_exports(), 0);
        assert!(Correlation::from_authenticated_context("req", "tenant\nsecret", None).is_err());
    }
    struct FileExporter(std::path::PathBuf);
    impl Exporter for FileExporter {
        fn export(&self, signal: Signal, body: &[u8]) -> std::result::Result<(), ExportError> {
            use std::io::Write;
            let data: Value = serde_json::from_slice(body).map_err(|_| ExportError)?;
            let record = json!([signal.path(), data]);
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(&self.0)
                .map_err(|_| ExportError)?;
            writeln!(file, "{record}").map_err(|_| ExportError)
        }
    }
    #[test]
    fn otlp_export_integration() {
        // Unit runs capture OTLP in memory; acceptance supplies a real file
        // exporter transport through a child process. No collector claim.
        let path = std::env::var_os("VERAXIV_TEST_OTLP_OUTPUT").map(std::path::PathBuf::from);
        let capture = Capture(Mutex::new(Vec::new()));
        let file = path.map(FileExporter);
        let exporter: &dyn Exporter = file.as_ref().map_or(&capture as &dyn Exporter, |e| e);
        let crypto = InstrumentedCrypto::new(exporter);
        let c = Correlation::from_authenticated_context(
            "request-1",
            "fixture-tenant",
            Some("action-1"),
        )
        .unwrap();
        crypto
            .canonicalize(br#"{"token":"SECRET-CANARY"}"#, &c)
            .unwrap();
        assert!(
            crypto
                .canonicalize(
                    br#"{"token":"SECRET-CANARY","token":false}"#,
                    &Correlation::request("request-2").unwrap()
                )
                .is_err()
        );
        let fixtures = crate::parse(include_bytes!(
            "../../../packages/contracts/fixtures/signatures/vectors.json"
        ))
        .unwrap();
        let vector = &fixtures["vectors"][0];
        let payload = &vector["envelope"]["payload"];
        let now = DateTime::parse_from_rfc3339(payload["issued_at"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc);
        let key = TrustedKey {
            tenant_id: "fixture-tenant".into(),
            issuer: "fixture-log".into(),
            kind: "log-checkpoint".into(),
            key_id: payload["key_id"].as_str().unwrap().into(),
            algorithm: crate::Algorithm::Ed25519,
            public_key: URL_SAFE_NO_PAD
                .decode(vector["public_key"].as_str().unwrap())
                .unwrap(),
            not_before: now,
            not_after: now + chrono::Duration::days(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        let seed: Vec<u8> = vector["public_test_seed"]
            .as_str()
            .unwrap()
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|h| u8::from_str_radix(std::str::from_utf8(h).unwrap(), 16).unwrap())
            .collect();
        let seed: [u8; 32] = seed.try_into().unwrap();
        let signer = LocalSigner::new(
            crate::LocalSecret::Ed25519(ed25519_dalek::SigningKey::from_bytes(&seed)),
            key.clone(),
            false,
        )
        .unwrap();
        let envelope = crypto
            .sign(&signer, &serde_json::to_vec(payload).unwrap(), now, &c)
            .unwrap();
        crypto
            .verify(
                &envelope,
                "log-checkpoint",
                "fixture-tenant",
                std::slice::from_ref(&key),
                false,
                &c,
            )
            .unwrap();
        assert!(
            crypto
                .verify(
                    &envelope,
                    "log-checkpoint",
                    "foreign",
                    std::slice::from_ref(&key),
                    false,
                    &Correlation::request("request-3").unwrap()
                )
                .is_err()
        );
        assert_eq!(crypto.dropped_exports(), 0);
    }
}
