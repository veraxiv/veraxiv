//! Independently configured, catalog-valid historical public roots.
use crate::{Algorithm, DateTime, Error, Result, TrustedKey, Utc};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::Value;
/// Reject removal, revival, key-id reuse and deadline extension across complete
/// histories. This validates a chain; it does not establish who installed it.
pub fn require_monotonic_history(old:&[TrustedKey],new:&[TrustedKey])->Result<()> {
    fn not_extended(old:Option<DateTime<Utc>>,new:Option<DateTime<Utc>>)->bool {
        match (old,new) {(None,_)=>true,(Some(a),Some(b))=>b<=a,(Some(_),None)=>false}
    }
    for (index,key) in new.iter().enumerate() {
        if key.algorithm==Algorithm::P256 && (key.public_key.len()!=65 || key.public_key.first()!=Some(&4)) {return Err(Error::Trust);}
        if new[..index].iter().any(|other|other.algorithm==key.algorithm && other.public_key==key.public_key
            && (other.tenant_id!=key.tenant_id || other.issuer!=key.issuer || other.kind!=key.kind || other.key_id!=key.key_id)) {return Err(Error::Trust);}
    }
    for previous in old {
        let current=new.iter().find(|key|key.tenant_id==previous.tenant_id && key.issuer==previous.issuer && key.kind==previous.kind && key.key_id==previous.key_id).ok_or(Error::Trust)?;
        if current.algorithm!=previous.algorithm || current.public_key!=previous.public_key || current.not_before!=previous.not_before || current.not_after>previous.not_after
            || !not_extended(previous.retired_at,current.retired_at) || !not_extended(previous.invalid_from,current.invalid_from)
            || (previous.entire_history_invalid && !current.entire_history_invalid) {return Err(Error::Trust);}
    }
    Ok(())
}
pub fn trusted_history(
    raw: &[u8],
    tenant: &str,
    purpose: &str,
    p256_enabled: bool,
) -> Result<Vec<TrustedKey>> {
    let history = crate::parse(raw)?;
    veraxiv_contracts::validate(
        if purpose=="docker-cleanup-handoff" {"docker-cleanup-handoff-key-history"}
        else if purpose=="mcp-stdio-server-manifest" {"mcp-stdio-manifest-key-history"}
        else if purpose=="mcp-remote-server-manifest" {"mcp-remote-manifest-key-history"}
        else if purpose=="mcp-operator-server-identity" {"mcp-operator-server-identity-key-history"}
        else if purpose=="mcp-stdio-handoff" {"mcp-stdio-handoff-key-history"}
        else if purpose=="operation-observation" {"workspace-observer-key-history"}
        else if purpose == "workspace-run-handoff" { "workspace-handoff-key-history" }
        else if purpose == "budget-configuration-change" {
            "generic-budget-key-history"
        } else {
            "key-history"
        },
        &history,
    )
    .map_err(|_| Error::Schema)?;
    if history["tenant_id"] != tenant || history["purpose"] != purpose {
        return Err(Error::Trust);
    }
    let text = |value: &Value, name: &str| {
        value
            .get(name)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or(Error::Metadata)
    };
    let instant = |value: &Value, name: &str| {
        DateTime::parse_from_rfc3339(&text(value, name)?)
            .map(|at| at.with_timezone(&Utc))
            .map_err(|_| Error::Metadata)
    };
    let issuer = text(&history, "issuer")?;
    let mut keys = Vec::new();
    for key in history["keys"].as_array().ok_or(Error::Schema)? {
        let algorithm = match key["algorithm"].as_str() {
            Some("Ed25519") => Algorithm::Ed25519,
            Some("P256") if p256_enabled => Algorithm::P256,
            _ => return Err(Error::Algorithm),
        };
        let public_text = text(key, "public_key")?;
        let public_key = URL_SAFE_NO_PAD
            .decode(&public_text)
            .map_err(|_| Error::Encoding)?;
        if URL_SAFE_NO_PAD.encode(&public_key) != public_text {
            return Err(Error::Encoding);
        }
        let key = TrustedKey {
            tenant_id: tenant.into(),
            issuer: issuer.clone(),
            kind: purpose.into(),
            key_id: text(key, "key_id")?,
            algorithm,
            public_key,
            not_before: instant(key, "not_before")?,
            not_after: instant(key, "not_after")?,
            retired_at: key
                .get("retired_at")
                .map(|_| instant(key, "retired_at"))
                .transpose()?,
            invalid_from: key
                .get("invalid_from")
                .map(|_| instant(key, "invalid_from"))
                .transpose()?,
            entire_history_invalid: key["entire_history_invalid"]
                .as_bool()
                .ok_or(Error::Metadata)?,
        };
        crate::signing::validate_scoped_key(&key, p256_enabled)?;
        keys.push(key);
    }
    crate::validate_history(&keys)?;
    Ok(keys)
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn fixture() -> (Value, Value) {
        let vectors = crate::parse(include_bytes!(
            "../../../packages/contracts/fixtures/signatures/vectors.json"
        ))
        .unwrap();
        let vector = vectors["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["algorithm"] == "P256")
            .unwrap();
        (
            json!({"schema_version":"1.0","tenant_id":"fixture-tenant","issuer":"fixture-log","purpose":"log-checkpoint","keys":[{"key_id":vector["envelope"]["payload"]["key_id"],"algorithm":"P256","public_key":vector["public_key"],"not_before":"2026-10-01T00:00:00.000Z","not_after":"2027-10-01T00:00:00.000Z","entire_history_invalid":false}]}),
            vector["envelope"].clone(),
        )
    }
    fn read(value: &Value, enabled: bool) -> Result<Vec<TrustedKey>> {
        trusted_history(
            &serde_json::to_vec(value).unwrap(),
            "fixture-tenant",
            "log-checkpoint",
            enabled,
        )
    }
    #[test]
    fn independently_signed_vector_verifies_under_catalog_history() {
        let (history, envelope) = fixture();
        let keys = read(&history, true).unwrap();
        assert!(
            crate::verify_envelope(
                &serde_json::to_vec(&envelope).unwrap(),
                "log-checkpoint",
                "fixture-tenant",
                &keys,
                true
            )
            .is_ok()
        );
    }
    #[test]
    fn algorithm_selection_is_explicit_and_public_curve_is_checked() {
        let (mut history, _) = fixture();
        assert!(read(&history, false).is_err());
        let mut invalid = [0; 65];
        invalid[0] = 4;
        history["keys"][0]["public_key"] = json!(URL_SAFE_NO_PAD.encode(invalid));
        assert!(read(&history, true).is_err());
    }
    #[test]
    fn tenant_purpose_duplicate_and_unknown_authority_refuse() {
        let (history, _) = fixture();
        for mode in 0..4 {
            let mut changed = history.clone();
            match mode {
                0 => changed["tenant_id"] = json!("other"),
                1 => changed["purpose"] = json!("approval-record"),
                2 => {
                    let duplicate = changed["keys"][0].clone();
                    changed["keys"].as_array_mut().unwrap().push(duplicate);
                }
                _ => changed["permissions"] = json!(["ALLOW"]),
            }
            assert!(read(&changed, true).is_err());
        }
    }
    #[test]
    fn retirement_preserves_prior_signature_but_invalidation_does_not() {
        let (mut history, envelope) = fixture();
        let issued =
            DateTime::parse_from_rfc3339(envelope["payload"]["issued_at"].as_str().unwrap())
                .unwrap()
                .with_timezone(&Utc);
        history["keys"][0]["retired_at"] = json!(
            (issued + chrono::Duration::seconds(1))
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        );
        let bytes = serde_json::to_vec(&envelope).unwrap();
        assert!(
            crate::verify_envelope(
                &bytes,
                "log-checkpoint",
                "fixture-tenant",
                &read(&history, true).unwrap(),
                true
            )
            .is_ok()
        );
        history["keys"][0]["entire_history_invalid"] = json!(true);
        assert!(
            crate::verify_envelope(
                &bytes,
                "log-checkpoint",
                "fixture-tenant",
                &read(&history, true).unwrap(),
                true
            )
            .is_err()
        );
    }
    #[test]
    fn malformed_duplicate_json_and_history_cutoffs_refuse() {
        let (mut history, _) = fixture();
        assert!(
            trusted_history(
                br#"{"tenant_id":"fixture-tenant","tenant_id":"fixture-tenant"}"#,
                "fixture-tenant",
                "log-checkpoint",
                true
            )
            .is_err()
        );
        history["keys"][0]["invalid_from"] = history["keys"][0]["not_after"].clone();
        assert!(read(&history, true).is_err());
        history["keys"][0]["invalid_from"] = json!(null);
        assert!(read(&history, true).is_err());
    }
}
