//! RFC8785 and domain-separated cryptographic facts. These primitives never
//! authenticate a principal, consume a permit, or authorize a managed action.
//! Schema bindings must be qualified before use at an execution boundary.
pub mod advisory_evidence;
pub mod connection_configuration;
pub mod connection_configuration_witness;
pub mod custody;
pub mod generic_contracts;
pub mod history;
pub mod signing;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
    signature::Verifier as _,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, fmt};

pub mod advisory_summary;
pub mod approval_channel_binding;
pub mod approval_channel_binding_witness;
pub mod choice_decision;
pub mod console_access;
pub mod console_access_witness;
pub mod console_ownership;
pub mod console_ownership_witness;
pub mod console_root_authority;
pub mod console_root_witness;
pub mod decision_worker;
pub mod fleet_policy_installation;
pub mod local_ipc;
pub mod membership_invitation;
pub mod membership_invitation_witness;
pub mod model_redaction;
pub mod organization_lifecycle;
pub mod organization_retirement_witness;
pub mod original_assertion;
pub mod runtime_configuration;
pub mod runtime_configuration_witness;
pub mod runtime_health_probe;
pub mod score_decision;
pub mod telemetry;
pub mod workspace_provisioning;

pub const MAX_BYTES: usize = 1_048_576;
const MAX_DEPTH: usize = 32;
const MAX_VALUES: usize = 16_384;
const MAX_STRING: usize = 65_536;
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;
pub const KINDS: &[&str] = &[
    "mcp-stdio-server-manifest",
    "mcp-remote-server-manifest",
    "mcp-operator-server-identity",
    "mcp-stdio-handoff",
    "docker-cleanup-handoff",
    "workspace-run-handoff",
    "budget-configuration-change",
    "action-intent",
    "delegation-grant",
    "policy-bundle",
    "policy-activation",
    "policy-decision",
    "decision-evaluation",
    "approval-record",
    "execution-authorization",
    "execution-admission",
    "evidence-record",
    "execution-receipt",
    "operation-observation",
    "generic-receipt-disclosure",
    "log-checkpoint",
];

/// Diagnostics deliberately contain no input text or secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Json,
    DuplicateKey,
    Limit,
    Number,
    Domain,
    Metadata,
    Schema,
    Encoding,
    Key,
    Trust,
    Issuance,
    Retired,
    Signature,
    Algorithm,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

/// Byte-first parser: duplicated escaped names cannot be erased into a map.
struct Parser<'a> {
    raw: &'a [u8],
    pos: usize,
    values: usize,
}
impl Parser<'_> {
    fn whitespace(&mut self) {
        while self
            .raw
            .get(self.pos)
            .is_some_and(|c| b" \r\n\t".contains(c))
        {
            self.pos += 1;
        }
    }
    fn string(&mut self) -> Result<String> {
        let start = self.pos;
        self.pos += 1;
        while let Some(&b) = self.raw.get(self.pos) {
            self.pos += 1;
            if b == b'\\' {
                self.pos += 1;
            } else if b == b'"' {
                let s: String =
                    serde_json::from_slice(&self.raw[start..self.pos]).map_err(|_| Error::Json)?;
                if s.len() > MAX_STRING {
                    return Err(Error::Limit);
                }
                return Ok(s);
            }
            if self.pos > self.raw.len() {
                return Err(Error::Json);
            }
        }
        Err(Error::Json)
    }
    fn take(&mut self, expected: u8) -> Result<()> {
        self.whitespace();
        if self.raw.get(self.pos) != Some(&expected) {
            return Err(Error::Json);
        }
        self.pos += 1;
        Ok(())
    }
    fn value(&mut self, depth: usize) -> Result<Value> {
        self.whitespace();
        self.values += 1;
        if self.values > MAX_VALUES {
            return Err(Error::Limit);
        }
        match self.raw.get(self.pos).copied().ok_or(Error::Json)? {
            b'{' => {
                if depth >= MAX_DEPTH {
                    return Err(Error::Limit);
                }
                self.pos += 1;
                self.whitespace();
                let mut map = Map::new();
                if self.raw.get(self.pos) == Some(&b'}') {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                loop {
                    self.whitespace();
                    if self.raw.get(self.pos) != Some(&b'"') {
                        return Err(Error::Json);
                    }
                    let key = self.string()?;
                    if map.contains_key(&key) {
                        return Err(Error::DuplicateKey);
                    }
                    if map.len() >= 256 {
                        return Err(Error::Limit);
                    }
                    self.take(b':')?;
                    let value = self.value(depth + 1)?;
                    map.insert(key, value);
                    self.whitespace();
                    match self.raw.get(self.pos) {
                        Some(b'}') => {
                            self.pos += 1;
                            break;
                        }
                        Some(b',') => self.pos += 1,
                        _ => return Err(Error::Json),
                    }
                }
                Ok(Value::Object(map))
            }
            b'[' => {
                if depth >= MAX_DEPTH {
                    return Err(Error::Limit);
                }
                self.pos += 1;
                self.whitespace();
                let mut values = Vec::new();
                if self.raw.get(self.pos) == Some(&b']') {
                    self.pos += 1;
                    return Ok(Value::Array(values));
                }
                loop {
                    if values.len() >= 1024 {
                        return Err(Error::Limit);
                    }
                    values.push(self.value(depth + 1)?);
                    self.whitespace();
                    match self.raw.get(self.pos) {
                        Some(b']') => {
                            self.pos += 1;
                            break;
                        }
                        Some(b',') => self.pos += 1,
                        _ => return Err(Error::Json),
                    }
                }
                Ok(Value::Array(values))
            }
            b'"' => Ok(Value::String(self.string()?)),
            _ => {
                let start = self.pos;
                while self
                    .raw
                    .get(self.pos)
                    .is_some_and(|b| !b" \r\n\t,]}".contains(b))
                {
                    self.pos += 1;
                }
                let v: Value =
                    serde_json::from_slice(&self.raw[start..self.pos]).map_err(|_| Error::Json)?;
                if let Value::Number(n) = &v {
                    let f = n.as_f64().ok_or(Error::Number)?;
                    if !f.is_finite() || (f.fract() == 0.0 && f.abs() > MAX_SAFE_INTEGER) {
                        return Err(Error::Number);
                    }
                }
                if !v.is_null() && !v.is_boolean() && !v.is_number() {
                    return Err(Error::Json);
                }
                Ok(v)
            }
        }
    }
}

pub fn parse(raw: &[u8]) -> Result<Value> {
    if raw.len() > MAX_BYTES {
        return Err(Error::Limit);
    }
    std::str::from_utf8(raw).map_err(|_| Error::Json)?;
    let mut parser = Parser {
        raw,
        pos: 0,
        values: 0,
    };
    let value = parser.value(0)?;
    parser.whitespace();
    if parser.pos != raw.len() {
        return Err(Error::Json);
    }
    Ok(value)
}

fn render(value: &Value, out: &mut Vec<u8>) -> Result<()> {
    match value {
        Value::Null => out.extend(b"null"),
        Value::Bool(v) => out.extend(if *v {
            b"true".as_slice()
        } else {
            b"false".as_slice()
        }),
        Value::Number(n) => {
            let f = n.as_f64().ok_or(Error::Number)?;
            let mut buffer = ryu_js::Buffer::new();
            out.extend(buffer.format_finite(f).as_bytes());
        }
        Value::String(s) => out.extend(serde_json::to_vec(s).map_err(|_| Error::Json)?),
        Value::Array(values) => {
            out.push(b'[');
            for (i, v) in values.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                render(v, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push(b'{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                out.extend(serde_json::to_vec(key).map_err(|_| Error::Json)?);
                out.push(b':');
                render(&map[*key], out)?;
            }
            out.push(b'}');
        }
    }
    if out.len() > MAX_BYTES {
        return Err(Error::Limit);
    }
    Ok(())
}

pub fn canonicalize(raw: &[u8]) -> Result<Vec<u8>> {
    let value = parse(raw)?;
    let mut out = Vec::new();
    render(&value, &mut out)?;
    Ok(out)
}
/// Native objects still pass the same resource and binary64 profile.
pub fn canonicalize_value(value: &Value) -> Result<Vec<u8>> {
    canonicalize(&serde_json::to_vec(value).map_err(|_| Error::Json)?)
}
pub fn raw_digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

/// Receipt-compatible evidence commitment: canonical signed envelopes sorted
/// by evidence ID, with RFC6962 leaf/node framing. This computes a commitment;
/// callers must independently verify signatures, tenant and content digests.
pub fn evidence_envelope_root(records: &[Value]) -> Result<String> {
    if records.len() > 1024 {
        return Err(Error::Limit);
    }
    let mut ordered = std::collections::BTreeMap::new();
    let mut total = 0usize;
    for record in records {
        veraxiv_contracts::validate("evidence-record-envelope", record)
            .map_err(|_| Error::Schema)?;
        let id = record["payload"]["evidence_id"]
            .as_str()
            .ok_or(Error::Metadata)?;
        let canonical = canonicalize_value(record)?;
        total = total
            .checked_add(canonical.len())
            .filter(|size| *size <= MAX_BYTES)
            .ok_or(Error::Limit)?;
        if ordered.insert(id, canonical).is_some() {
            return Err(Error::Metadata);
        }
    }
    if ordered.is_empty() {
        return Ok(raw_digest(b""));
    }
    let hashes: Vec<[u8; 32]> = ordered
        .values()
        .map(|bytes| {
            let mut hash = Sha256::new();
            hash.update([0]);
            hash.update(bytes);
            hash.finalize().into()
        })
        .collect();
    fn root(leaves: &[[u8; 32]]) -> [u8; 32] {
        if leaves.len() == 1 {
            return leaves[0];
        }
        let split = 1usize << (usize::BITS - 1 - (leaves.len() - 1).leading_zeros());
        let mut hash = Sha256::new();
        hash.update([1]);
        hash.update(root(&leaves[..split]));
        hash.update(root(&leaves[split..]));
        hash.finalize().into()
    }
    let digest = root(&hashes);
    Ok(format!(
        "sha256:{}",
        digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ))
}
pub fn message(kind: &str, raw: &[u8]) -> Result<Vec<u8>> {
    if !KINDS.contains(&kind) {
        return Err(Error::Domain);
    }
    let mut m = format!("veraxiv:{kind}:v1\0").into_bytes();
    m.extend(canonicalize(raw)?);
    Ok(m)
}
pub fn object_digest(kind: &str, raw: &[u8]) -> Result<String> {
    // These unsigned authority snapshots share framing, but are deliberately
    // absent from KINDS: they cannot enter signer/envelope verification.
    if [
        "delegation-root-authority",
        "delegation-agent-ceiling",
        "delegation-state",
        "approval-evidence-snapshot",
    ]
    .contains(&kind)
    {
        let mut framed = format!("veraxiv:{kind}:v1\0").into_bytes();
        framed.extend(canonicalize(raw)?);
        return Ok(raw_digest(&framed));
    }
    Ok(raw_digest(&message(kind, raw)?))
}

/// Explicit v2 commitment. Existing v1 framing/signers remain unchanged.
/// Callers must validate the record and current authority separately.
pub fn object_digest_v2(kind: &str, raw: &[u8]) -> Result<String> {
    if !veraxiv_contracts::is_v2_record_kind(kind) {
        return Err(Error::Domain);
    }
    let value = parse(raw)?;
    if value.get("schema_version").and_then(Value::as_str) != Some("2.0")
        || value.get("kind").and_then(Value::as_str) != Some(kind)
    {
        return Err(Error::Metadata);
    }
    let mut message = format!("veraxiv:{kind}:v2\0").into_bytes();
    message.extend(canonicalize(raw)?);
    Ok(raw_digest(&message))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Algorithm {
    Ed25519,
    P256,
}

/// Independently configured trust, not data extracted from a proof bundle.
#[derive(Clone)]
pub struct TrustedKey {
    pub tenant_id: String,
    pub issuer: String,
    pub kind: String,
    pub key_id: String,
    pub algorithm: Algorithm,
    pub public_key: Vec<u8>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub retired_at: Option<DateTime<Utc>>,
    pub invalid_from: Option<DateTime<Utc>>,
    pub entire_history_invalid: bool,
}
impl TrustedKey {
    fn issuance(&self, time: DateTime<Utc>) -> Result<()> {
        if self.entire_history_invalid
            || time < self.not_before
            || time >= self.not_after
            || self.retired_at.is_some_and(|cutoff| time >= cutoff)
            || self.invalid_from.is_some_and(|cutoff| time >= cutoff)
        {
            return Err(Error::Issuance);
        }
        Ok(())
    }
}
/// No live eligibility is returned. Downstream runtime owns expiry, replay,
/// grant ancestry, current revocation, policy and atomic admission checks.
#[derive(Debug, Serialize)]
pub struct SignatureFacts {
    pub object_digest: String,
    pub kind: String,
    pub key_id: String,
    pub tenant_id: String,
    pub issuer: String,
    pub schema_version: String,
    pub algorithm: Algorithm,
    pub issued_at: String,
}

/// Private catalog implementation supplied by the host. T01's Rust generated
/// seam. Only unit tests can substitute fixture validation.
trait ContractValidator {
    fn validate(&self, kind: &str, value: &Value) -> Result<()>;
}
fn metadata<'a>(
    payload: &'a Value,
    key: &TrustedKey,
    validator: &impl ContractValidator,
) -> Result<(&'a str, DateTime<Utc>)> {
    if !KINDS.contains(&key.kind.as_str()) {
        return Err(Error::Domain);
    }
    validator.validate(&key.kind, payload)?;
    let text = |name| {
        payload
            .get(name)
            .and_then(Value::as_str)
            .ok_or(Error::Metadata)
    };
    if text("schema_version")? != "1.0"
        || text("kind")? != key.kind
        || text("tenant_id")? != key.tenant_id
        || text("issuer")? != key.issuer
        || text("key_id")? != key.key_id
    {
        return Err(Error::Trust);
    }
    let alg = match key.algorithm {
        Algorithm::Ed25519 => "Ed25519",
        Algorithm::P256 => "P256",
    };
    if text("algorithm")? != alg {
        return Err(Error::Algorithm);
    }
    let issued = text("issued_at")?;
    if issued.len() != 24 || !issued.ends_with('Z') || issued.as_bytes()[19] != b'.' {
        return Err(Error::Metadata);
    }
    let time = DateTime::parse_from_rfc3339(issued)
        .map_err(|_| Error::Metadata)?
        .with_timezone(&Utc);
    key.issuance(time)?;
    Ok((alg, time))
}

/// Verify catalog-selected structural and local semantic constraints before
/// verifying cryptographic facts. No request can replace the validator.
pub fn verify_envelope(
    raw: &[u8],
    expected_kind: &str,
    trusted_tenant: &str,
    keys: &[TrustedKey],
    p256_enabled: bool,
) -> Result<SignatureFacts> {
    validate_history(keys)?;
    verify_envelope_with_validator(
        raw,
        expected_kind,
        trusted_tenant,
        keys,
        p256_enabled,
        &CatalogValidator,
    )
}
struct CatalogValidator;
impl ContractValidator for CatalogValidator {
    fn validate(&self, kind: &str, value: &Value) -> Result<()> {
        veraxiv_contracts::validate(kind, value).map_err(|_| Error::Schema)
    }
}

fn verify_envelope_with_validator(
    raw: &[u8],
    expected_kind: &str,
    trusted_tenant: &str,
    keys: &[TrustedKey],
    p256_enabled: bool,
    validator: &impl ContractValidator,
) -> Result<SignatureFacts> {
    let envelope = parse(raw)?;
    let map = envelope.as_object().ok_or(Error::Schema)?;
    if map.len() != 2 {
        return Err(Error::Schema);
    }
    let payload = map.get("payload").ok_or(Error::Schema)?;
    let signature_text = map
        .get("signature")
        .and_then(Value::as_str)
        .ok_or(Error::Encoding)?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature_text)
        .map_err(|_| Error::Encoding)?;
    if signature.len() != 64 || URL_SAFE_NO_PAD.encode(&signature) != signature_text {
        return Err(Error::Encoding);
    }
    let mut matches = keys.iter().filter(|k| {
        k.kind == expected_kind
            && k.tenant_id == trusted_tenant
            && payload.get("issuer").and_then(Value::as_str) == Some(&k.issuer)
            && payload.get("key_id").and_then(Value::as_str) == Some(&k.key_id)
    });
    let key = matches.next().ok_or(Error::Trust)?;
    if matches.next().is_some() {
        return Err(Error::Trust);
    }
    let (_, issued_at) = metadata(payload, key, validator)?;
    let raw_payload = serde_json::to_vec(payload).map_err(|_| Error::Json)?;
    let m = message(expected_kind, &raw_payload)?;
    match key.algorithm {
        Algorithm::Ed25519 => {
            let bytes: [u8; 32] = key
                .public_key
                .as_slice()
                .try_into()
                .map_err(|_| Error::Key)?;
            let public = VerifyingKey::from_bytes(&bytes).map_err(|_| Error::Key)?;
            let sig =
                ed25519_dalek::Signature::from_slice(&signature).map_err(|_| Error::Encoding)?;
            public
                .verify_strict(&m, &sig)
                .map_err(|_| Error::Signature)?;
        }
        Algorithm::P256 => {
            if !p256_enabled {
                return Err(Error::Algorithm);
            }
            if key.public_key.len() != 65 || key.public_key[0] != 4 {
                return Err(Error::Key);
            }
            let public =
                P256VerifyingKey::from_sec1_bytes(&key.public_key).map_err(|_| Error::Key)?;
            let sig = P256Signature::from_slice(&signature).map_err(|_| Error::Encoding)?;
            if sig.normalize_s().is_some() {
                return Err(Error::Signature);
            }
            public.verify(&m, &sig).map_err(|_| Error::Signature)?;
        }
    }
    Ok(SignatureFacts {
        object_digest: raw_digest(&m),
        kind: expected_kind.into(),
        key_id: key.key_id.clone(),
        tenant_id: key.tenant_id.clone(),
        issuer: key.issuer.clone(),
        schema_version: "1.0".into(),
        algorithm: key.algorithm,
        issued_at: issued_at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    })
}

/// Explicit in-memory signer. No default key, filesystem lookup or fixture
/// fallback. Production key custody belongs to later KMS/isolated-host work.
pub enum LocalSecret {
    Ed25519(SigningKey),
    P256(P256SigningKey),
}
pub struct LocalSigner {
    secret: LocalSecret,
    key: TrustedKey,
}
impl LocalSigner {
    pub fn new(secret: LocalSecret, key: TrustedKey, p256_enabled: bool) -> Result<Self> {
        validate_history(std::slice::from_ref(&key))?;
        let matches = match &secret {
            LocalSecret::Ed25519(s) => {
                key.algorithm == Algorithm::Ed25519
                    && s.verifying_key().as_bytes().as_slice() == key.public_key
            }
            LocalSecret::P256(s) => {
                p256_enabled
                    && key.algorithm == Algorithm::P256
                    && s.verifying_key().to_encoded_point(false).as_bytes() == key.public_key
            }
        };
        if !matches {
            return Err(Error::Key);
        }
        Ok(Self { secret, key })
    }
    /// Public trust metadata for checking that a signing capability is bound
    /// to the intended tenant, issuer, purpose, key id, and algorithm.
    pub fn trusted_key(&self) -> &TrustedKey {
        &self.key
    }
    /// Sign only a catalog-valid immutable payload under the configured key.
    pub fn sign(&self, raw: &[u8], now: DateTime<Utc>) -> Result<Vec<u8>> {
        self.sign_with_validator(raw, now, &CatalogValidator)
    }
    fn sign_with_validator(
        &self,
        raw: &[u8],
        now: DateTime<Utc>,
        validator: &impl ContractValidator,
    ) -> Result<Vec<u8>> {
        let payload = parse(raw)?;
        let (_, issued) = metadata(&payload, &self.key, validator)?;
        // Signing uses injected trusted time; a caller cannot backdate a retired key.
        if issued != now || self.key.retired_at.is_some_and(|r| now >= r) {
            return Err(Error::Retired);
        }
        self.key.issuance(now)?;
        let m = message(&self.key.kind, raw)?;
        let bytes = match &self.secret {
            LocalSecret::Ed25519(key) => key.sign(&m).to_bytes().to_vec(),
            LocalSecret::P256(key) => {
                let sig: P256Signature = key.sign(&m);
                sig.normalize_s().unwrap_or(sig).to_bytes().to_vec()
            }
        };
        canonicalize_value(
            &serde_json::json!({"payload": payload, "signature": URL_SAFE_NO_PAD.encode(bytes)}),
        )
    }
}

/// Reject key-id reuse/ambiguity before accepting configured public history.
pub fn validate_history(keys: &[TrustedKey]) -> Result<()> {
    let mut seen = HashSet::new();
    for key in keys {
        if !seen.insert((&key.tenant_id, &key.issuer, &key.kind, &key.key_id))
            || key.not_before >= key.not_after
            || [key.retired_at, key.invalid_from]
                .into_iter()
                .flatten()
                .any(|cutoff| cutoff < key.not_before || cutoff >= key.not_after)
            || !KINDS.contains(&key.kind.as_str())
        {
            return Err(Error::Trust);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn duplicates() {
        for raw in [
            br#"{"a":1,"\u0061":2}"#.as_slice(),
            br#"{"x":{"k":1,"k":2}}"#,
        ] {
            assert_eq!(parse(raw), Err(Error::DuplicateKey));
        }
    }
    #[test]
    fn malformed() {
        for raw in [
            b"NaN".as_slice(),
            b"1e999",
            b"9007199254740993",
            br#""\ud800""#,
            b"{}{}",
            b"\xef\xbb\xbf{}",
        ] {
            assert!(parse(raw).is_err());
        }
    }
    #[test]
    fn canonical_numeric() {
        assert_eq!(
            canonicalize(b"[-0.0,0.000001,0.0000001,333333333.33333329]").unwrap(),
            b"[0,0.000001,1e-7,333333333.3333333]"
        );
    }
    #[test]
    fn utf16() {
        assert_eq!(
            String::from_utf8(canonicalize("{\"\\ue000\":1,\"😀\":2}".as_bytes()).unwrap())
                .unwrap(),
            "{\"😀\":2,\"\":1}"
        );
    }
    #[test]
    fn domains() {
        assert_ne!(
            object_digest("policy-decision", b"{}").unwrap(),
            object_digest("approval-record", b"{}").unwrap()
        );
        assert!(object_digest("approval-evidence-snapshot", b"{}").is_ok());
        assert_eq!(
            message("approval-evidence-snapshot", b"{}"),
            Err(Error::Domain)
        );
        assert_eq!(message("unknown", b"{}"), Err(Error::Domain));
    }
    #[test]
    fn limits() {
        assert_eq!(parse(&vec![b' '; MAX_BYTES + 1]), Err(Error::Limit));
        let raw = format!("{}0{}", "[".repeat(33), "]".repeat(33));
        assert_eq!(parse(raw.as_bytes()), Err(Error::Limit));
    }
}

#[cfg(test)]
mod signature_tests {
    use super::*;
    struct FixtureValidator;
    impl ContractValidator for FixtureValidator {
        fn validate(&self, kind: &str, value: &Value) -> Result<()> {
            let map = value.as_object().ok_or(Error::Schema)?;
            let fields = [
                "schema_version",
                "kind",
                "tenant_id",
                "issuer",
                "algorithm",
                "key_id",
                "issued_at",
                "action_digest",
            ];
            if map.len() != fields.len()
                || fields.iter().any(|f| !map.contains_key(*f))
                || value["kind"] != kind
            {
                return Err(Error::Schema);
            }
            Ok(())
        }
    }
    fn instant(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }
    fn payload(algorithm: Algorithm) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"schema_version":"1.0","kind":"policy-decision","tenant_id":"tenant-a","issuer":"evaluator","algorithm":algorithm,"key_id":"test-only-key","issued_at":"2026-10-06T00:00:00.000Z","action_digest":raw_digest(b"immutable test-only action")})).unwrap()
    }
    fn key(algorithm: Algorithm, public_key: Vec<u8>) -> TrustedKey {
        TrustedKey {
            tenant_id: "tenant-a".into(),
            issuer: "evaluator".into(),
            kind: "policy-decision".into(),
            key_id: "test-only-key".into(),
            algorithm,
            public_key,
            not_before: instant("2026-10-01T00:00:00.000Z"),
            not_after: instant("2026-11-01T00:00:00.000Z"),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        }
    }
    fn ed() -> (LocalSigner, TrustedKey) {
        let secret = SigningKey::from_bytes(&[7; 32]);
        let k = key(
            Algorithm::Ed25519,
            secret.verifying_key().as_bytes().to_vec(),
        );
        (
            LocalSigner::new(LocalSecret::Ed25519(secret), k.clone(), false).unwrap(),
            k,
        )
    }
    #[test]
    fn ed25519_mutation_and_trust() {
        let (signer, k) = ed();
        let bytes = signer
            .sign_with_validator(
                &payload(Algorithm::Ed25519),
                instant("2026-10-06T00:00:00.000Z"),
                &FixtureValidator,
            )
            .unwrap();
        assert!(
            verify_envelope_with_validator(
                &bytes,
                "policy-decision",
                "tenant-a",
                std::slice::from_ref(&k),
                false,
                &FixtureValidator
            )
            .is_ok()
        );
        assert!(
            verify_envelope_with_validator(
                &bytes,
                "approval-record",
                "tenant-a",
                std::slice::from_ref(&k),
                false,
                &FixtureValidator
            )
            .is_err()
        );
        assert!(
            verify_envelope_with_validator(
                &bytes,
                "policy-decision",
                "tenant-b",
                std::slice::from_ref(&k),
                false,
                &FixtureValidator
            )
            .is_err()
        );
        assert!(
            verify_envelope_with_validator(
                &bytes,
                "policy-decision",
                "tenant-a",
                &[],
                false,
                &FixtureValidator
            )
            .is_err()
        );
        let mut value = parse(&bytes).unwrap();
        value["payload"]["action_digest"] = Value::String(raw_digest(b"changed"));
        assert_eq!(
            verify_envelope_with_validator(
                &serde_json::to_vec(&value).unwrap(),
                "policy-decision",
                "tenant-a",
                &[k],
                false,
                &FixtureValidator
            )
            .unwrap_err(),
            Error::Signature
        );
    }
    #[test]
    fn rotation_and_compromise() {
        let (signer, mut k) = ed();
        let now = instant("2026-10-06T00:00:00.000Z");
        let signed = signer
            .sign_with_validator(&payload(Algorithm::Ed25519), now, &FixtureValidator)
            .unwrap();
        k.retired_at = Some(now + chrono::Duration::milliseconds(1));
        assert!(
            verify_envelope_with_validator(
                &signed,
                "policy-decision",
                "tenant-a",
                std::slice::from_ref(&k),
                false,
                &FixtureValidator
            )
            .is_ok()
        );
        let retired = LocalSigner::new(
            LocalSecret::Ed25519(SigningKey::from_bytes(&[7; 32])),
            k.clone(),
            false,
        )
        .unwrap();
        assert_eq!(
            retired.sign_with_validator(
                &payload(Algorithm::Ed25519),
                now + chrono::Duration::milliseconds(1),
                &FixtureValidator
            ),
            Err(Error::Retired)
        );
        k.invalid_from = Some(now);
        assert_eq!(
            verify_envelope_with_validator(
                &signed,
                "policy-decision",
                "tenant-a",
                &[k],
                false,
                &FixtureValidator
            )
            .unwrap_err(),
            Error::Issuance
        );
    }
    #[test]
    fn issuance_boundaries() {
        let (signer, mut k) = ed();
        let now = instant("2026-10-06T00:00:00.000Z");
        let signed = signer
            .sign_with_validator(&payload(Algorithm::Ed25519), now, &FixtureValidator)
            .unwrap();
        k.not_before = now;
        assert!(
            verify_envelope_with_validator(
                &signed,
                "policy-decision",
                "tenant-a",
                std::slice::from_ref(&k),
                false,
                &FixtureValidator
            )
            .is_ok()
        );
        k.not_after = now;
        assert_eq!(
            verify_envelope_with_validator(
                &signed,
                "policy-decision",
                "tenant-a",
                &[k],
                false,
                &FixtureValidator
            )
            .unwrap_err(),
            Error::Issuance
        );
    }
    #[test]
    fn p256_explicit_fixed_low_s() {
        let secret = P256SigningKey::from_bytes((&[9u8; 32]).into()).unwrap();
        let k = key(
            Algorithm::P256,
            secret
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
        );
        let signer = LocalSigner::new(LocalSecret::P256(secret), k.clone(), true).unwrap();
        let bytes = signer
            .sign_with_validator(
                &payload(Algorithm::P256),
                instant("2026-10-06T00:00:00.000Z"),
                &FixtureValidator,
            )
            .unwrap();
        assert!(
            verify_envelope_with_validator(
                &bytes,
                "policy-decision",
                "tenant-a",
                std::slice::from_ref(&k),
                true,
                &FixtureValidator
            )
            .is_ok()
        );
        assert_eq!(
            verify_envelope_with_validator(
                &bytes,
                "policy-decision",
                "tenant-a",
                std::slice::from_ref(&k),
                false,
                &FixtureValidator
            )
            .unwrap_err(),
            Error::Algorithm
        );
        let mut envelope = parse(&bytes).unwrap();
        let signature = URL_SAFE_NO_PAD
            .decode(envelope["signature"].as_str().unwrap())
            .unwrap();
        let sig = P256Signature::from_slice(&signature).unwrap();
        envelope["signature"] = Value::String(URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes()));
        assert_eq!(
            verify_envelope_with_validator(
                &serde_json::to_vec(&envelope).unwrap(),
                "policy-decision",
                "tenant-a",
                std::slice::from_ref(&k),
                true,
                &FixtureValidator
            )
            .unwrap_err(),
            Error::Encoding
        );
        // Complement low s with n-s without accepting an alternate encoding.
        let order: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
            0xfc, 0x63, 0x25, 0x51,
        ];
        let mut high = signature.clone();
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let n = order[i] as i16 - signature[32 + i] as i16 - borrow;
            high[32 + i] = n as u8;
            borrow = i16::from(n < 0);
        }
        envelope["signature"] = Value::String(URL_SAFE_NO_PAD.encode(high));
        assert_eq!(
            verify_envelope_with_validator(
                &serde_json::to_vec(&envelope).unwrap(),
                "policy-decision",
                "tenant-a",
                &[k],
                true,
                &FixtureValidator
            )
            .unwrap_err(),
            Error::Signature
        );
    }
    #[test]
    fn noncanonical_signature_and_history() {
        let (signer, k) = ed();
        let bytes = signer
            .sign_with_validator(
                &payload(Algorithm::Ed25519),
                instant("2026-10-06T00:00:00.000Z"),
                &FixtureValidator,
            )
            .unwrap();
        let mut envelope = parse(&bytes).unwrap();
        envelope["signature"] =
            Value::String(format!("{}=", envelope["signature"].as_str().unwrap()));
        assert_eq!(
            verify_envelope_with_validator(
                &serde_json::to_vec(&envelope).unwrap(),
                "policy-decision",
                "tenant-a",
                std::slice::from_ref(&k),
                false,
                &FixtureValidator
            )
            .unwrap_err(),
            Error::Encoding
        );
        assert_eq!(validate_history(&[k.clone(), k]), Err(Error::Trust));
    }
    #[test]
    fn independent_rfc8032_vector() {
        fn hex(s: &str) -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        }
        // RFC8032 section 7.1 TEST 1, empty message. Public test material only.
        let seed: [u8; 32] =
            hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
                .try_into()
                .unwrap();
        let key = SigningKey::from_bytes(&seed);
        assert_eq!(
            key.verifying_key().as_bytes().as_slice(),
            hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        );
        assert_eq!(
            key.sign(b"").to_bytes().as_slice(),
            hex(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            )
        );
        assert_eq!(
            raw_digest(b"abc"),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}

#[cfg(test)]
mod catalog_signature_tests {
    use super::*;
    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-10-06T00:00:00.000Z")
            .unwrap()
            .with_timezone(&Utc)
    }
    fn signer(algorithm: Algorithm) -> (LocalSigner, TrustedKey) {
        let secret = match algorithm {
            Algorithm::Ed25519 => LocalSecret::Ed25519(SigningKey::from_bytes(&[7; 32])),
            Algorithm::P256 => {
                LocalSecret::P256(P256SigningKey::from_bytes((&[9; 32]).into()).unwrap())
            }
        };
        let public_key = match &secret {
            LocalSecret::Ed25519(k) => k.verifying_key().as_bytes().to_vec(),
            LocalSecret::P256(k) => k
                .verifying_key()
                .to_encoded_point(false)
                .as_bytes()
                .to_vec(),
        };
        let key = TrustedKey {
            tenant_id: "tenant".into(),
            issuer: "log".into(),
            kind: "log-checkpoint".into(),
            key_id: "test-only-key".into(),
            algorithm,
            public_key,
            not_before: now(),
            not_after: now() + chrono::Duration::days(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        (LocalSigner::new(secret, key.clone(), true).unwrap(), key)
    }
    fn payload(algorithm: Algorithm) -> Value {
        serde_json::json!({"schema_version":"1.0", "tenant_id":"tenant", "kind":"log-checkpoint", "issuer":"log", "algorithm":algorithm, "key_id":"test-only-key", "issued_at":"2026-10-06T00:00:00.000Z", "timestamp":"2026-10-06T00:00:00.000Z", "log_id":"local", "tree_size":0, "root_hash":raw_digest(b"")})
    }
    #[test]
    fn public_catalog_sign_and_verify_both_algorithms() {
        for algorithm in [Algorithm::Ed25519, Algorithm::P256] {
            let (signer, key) = signer(algorithm);
            let signed = signer
                .sign(&serde_json::to_vec(&payload(algorithm)).unwrap(), now())
                .unwrap();
            assert!(
                verify_envelope(
                    &signed,
                    "log-checkpoint",
                    "tenant",
                    std::slice::from_ref(&key),
                    true
                )
                .is_ok()
            );
            assert!(
                verify_envelope(
                    &signed,
                    "log-checkpoint",
                    "other-tenant",
                    std::slice::from_ref(&key),
                    true
                )
                .is_err()
            );
            assert!(
                verify_envelope(
                    &signed,
                    "policy-decision",
                    "tenant",
                    std::slice::from_ref(&key),
                    true
                )
                .is_err()
            );
            assert!(
                verify_envelope(
                    &signed,
                    "log-checkpoint",
                    "tenant",
                    &[key.clone(), key.clone()],
                    true
                )
                .is_err()
            );
            let mut altered = parse(&signed).unwrap();
            altered["payload"]["tree_size"] = Value::from(1);
            assert_eq!(
                verify_envelope(
                    &serde_json::to_vec(&altered).unwrap(),
                    "log-checkpoint",
                    "tenant",
                    std::slice::from_ref(&key),
                    true
                )
                .unwrap_err(),
                Error::Signature
            );
        }
    }
    #[test]
    fn public_signer_rejects_missing_and_unknown_fields() {
        let (signer, _) = signer(Algorithm::Ed25519);
        let mut p = payload(Algorithm::Ed25519);
        p["allowed"] = Value::Bool(true);
        assert_eq!(
            signer.sign(&serde_json::to_vec(&p).unwrap(), now()),
            Err(Error::Schema)
        );
        p.as_object_mut().unwrap().remove("allowed");
        p.as_object_mut().unwrap().remove("root_hash");
        assert_eq!(
            signer.sign(&serde_json::to_vec(&p).unwrap(), now()),
            Err(Error::Schema)
        );
        assert_eq!(signer.sign(b"{}", now()), Err(Error::Schema));
    }
}

#[cfg(test)]
mod independent_envelope_vectors {
    use super::*;
    #[test]
    fn openssl_vectors_and_local_signer_interoperate() {
        let fixtures = parse(include_bytes!(
            "../../../packages/contracts/fixtures/signatures/vectors.json"
        ))
        .unwrap();
        for vector in fixtures["vectors"].as_array().unwrap() {
            let envelope = &vector["envelope"];
            let payload = &envelope["payload"];
            let algorithm: Algorithm = serde_json::from_value(vector["algorithm"].clone()).unwrap();
            let now = DateTime::parse_from_rfc3339(payload["issued_at"].as_str().unwrap())
                .unwrap()
                .with_timezone(&Utc);
            let key = TrustedKey {
                tenant_id: "fixture-tenant".into(),
                issuer: "fixture-log".into(),
                kind: "log-checkpoint".into(),
                key_id: payload["key_id"].as_str().unwrap().into(),
                algorithm,
                public_key: URL_SAFE_NO_PAD
                    .decode(vector["public_key"].as_str().unwrap())
                    .unwrap(),
                not_before: now,
                not_after: now + chrono::Duration::days(1),
                retired_at: None,
                invalid_from: None,
                entire_history_invalid: false,
            };
            let bytes = serde_json::to_vec(envelope).unwrap();
            let facts = verify_envelope(
                &bytes,
                "log-checkpoint",
                "fixture-tenant",
                std::slice::from_ref(&key),
                true,
            )
            .unwrap();
            assert_eq!(
                facts.object_digest,
                vector["object_digest"].as_str().unwrap()
            );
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
            let secret = match algorithm {
                Algorithm::Ed25519 => LocalSecret::Ed25519(SigningKey::from_bytes(&seed)),
                Algorithm::P256 => {
                    LocalSecret::P256(P256SigningKey::from_bytes((&seed).into()).unwrap())
                }
            };
            let signer = LocalSigner::new(secret, key.clone(), true).unwrap();
            let signed = signer
                .sign(&serde_json::to_vec(payload).unwrap(), now)
                .unwrap();
            if let Some(path) = std::env::var_os("VERAXIV_TEST_SIGNED_OUTPUT") {
                use std::io::Write;
                let record = serde_json::json!({"algorithm":algorithm,"public_key":vector["public_key"],"envelope":parse(&signed).unwrap()});
                let mut file = std::fs::OpenOptions::new()
                    .append(true)
                    .create(true)
                    .open(path)
                    .unwrap();
                writeln!(file, "{record}").unwrap();
            }
            verify_envelope(
                &signed,
                "log-checkpoint",
                "fixture-tenant",
                std::slice::from_ref(&key),
                true,
            )
            .unwrap();
            if algorithm == Algorithm::Ed25519 {
                assert_eq!(parse(&signed).unwrap()["signature"], envelope["signature"]);
            }
        }
    }
}

pub mod billing_account;
pub mod billing_account_binding;

pub mod billing_checkout;
pub mod billing_checkout_authorization;
pub mod billing_checkout_binding;
pub mod billing_checkout_binding_witness;
pub mod billing_checkout_observation;
pub mod billing_checkout_observation_witness;
pub mod billing_checkout_read;
pub mod billing_checkout_read_authorization;
pub mod billing_portal;
pub mod billing_portal_authorization;

pub mod billing_checkout_resolution;
pub mod billing_checkout_resolution_witness;

pub mod billing_financial_configuration;
pub mod billing_financial_observation;
pub mod billing_financial_qualification;
pub mod billing_financial_qualification_configuration;
pub mod billing_financial_subscription;
pub mod billing_stripe_financial;
pub mod community_grant;

pub mod credential_configuration;
pub mod credential_configuration_witness;

pub mod operation_pack;

pub mod operation_configuration;
pub mod operation_configuration_witness;

pub mod v2;
