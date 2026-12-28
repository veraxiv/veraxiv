//! Historical source-access observation, never client receipt/use or permission.
use chrono::{DateTime, Utc};
use serde_json::Value;
use veraxiv_crypto::{canonicalize_value, raw_digest};
const DENIED: &str = "APPLICATION_SECRET_OBSERVATION_INVALID";
pub struct Observation {
    pub audit_digest: String,
    pub release_claimed: bool,
}
/// Historical configuration fact, never permission. No wire constructor or
/// public fields: the receipt worker obtains this from independent roots.
#[derive(Clone)]
pub struct VerifiedConfiguration {
    binding: String,
}
fn configuration_binding(intent: &Value, audit: &Value) -> Result<String, &'static str> {
    let mut bytes = b"veraxiv:application-secret-configuration-observation:v1\0".to_vec();
    bytes.extend(canonicalize_value(&serde_json::json!({"intent":intent,"claim":audit["claim"],"witness":audit["configuration_witness"]})).map_err(|_|DENIED)?);
    Ok(raw_digest(&bytes))
}
pub fn verify_configuration(
    intent: &Value,
    authorization_id: &str,
    audit: &Value,
    keys: &[veraxiv_crypto::TrustedKey],
    p256: bool,
) -> Result<VerifiedConfiguration, &'static str> {
    let tenant = intent["tenant_id"].as_str().ok_or(DENIED)?;
    let claim = &audit["claim"];
    if intent["action_type"] != "secret.read"
        || claim["tenant_id"] != tenant
        || claim["authorization_id"] != authorization_id
    {
        return Err(DENIED);
    }
    let raw = canonicalize_value(&audit["configuration_witness"]).map_err(|_| DENIED)?;
    let witness = veraxiv_crypto::runtime_configuration_witness::verify(&raw, tenant, keys, p256)
        .map_err(|_| DENIED)?;
    if witness.profile.implementation
        != veraxiv_crypto::runtime_configuration::Implementation::ApplicationSecretNative
        || witness.profile.category
            != veraxiv_crypto::runtime_configuration::Category::TargetAdapter
        || claim["configuration_witness_digest"] != raw_digest(&raw)
        || claim["configuration_profile_id"] != witness.profile.profile_id
        || claim["configuration_revision"].as_u64() != Some(witness.revision)
        || claim["configuration_profile_digest"] != witness.profile_digest
        || claim["configuration_target_reference"]
            != intent["parameters"]["source_configuration_reference"]
        || witness.profile.managed_target_reference.as_deref()
            != claim["configuration_target_reference"].as_str()
        || !witness.configuration.enabled
        || witness.configuration.credential_reference.is_some()
        || witness.configuration.model.is_some()
        || time(&serde_json::json!(witness.issued_at))? > time(&claim["claimed_at"])?
    {
        return Err(DENIED);
    }
    Ok(VerifiedConfiguration {
        binding: configuration_binding(intent, audit)?,
    })
}
/// Refuse arbitrary result fields before hashing or signing metadata. In
/// particular an injected plaintext field must not become public evidence.
pub fn metadata_result_valid(intent: &Value, result: &Value) -> bool {
    let unknown = serde_json::json!({"target":"application-secret","secret_access":{"status":"UNKNOWN"},"delivery_status":"NOT_ATTESTED"});
    if result == &unknown {
        return true;
    }
    let expected = serde_json::json!({"target":"application-secret","secret_access":{"status":"SOURCE_ACCESSED","secret_id":intent["resource"]["secret_id"],"version_id":intent["parameters"]["version_id"],"object_digest":intent["parameters"]["object_digest"],"purpose":intent["parameters"]["purpose"],"recipient_principal_id":intent["principal_id"]},"delivery_status":"NOT_ATTESTED"});
    result == &expected
}
fn time(value: &Value) -> Result<DateTime<Utc>, &'static str> {
    DateTime::parse_from_rfc3339(value.as_str().ok_or(DENIED)?)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| DENIED)
}
pub fn reconcile(
    intent: &Value,
    authorization_id: &str,
    result: &Value,
    audit: &Value,
    now: DateTime<Utc>,
    configuration: &VerifiedConfiguration,
) -> Result<Observation, &'static str> {
    if configuration.binding != configuration_binding(intent, audit)? {
        return Err(DENIED);
    }
    if intent["action_type"] != "secret.read"
        || intent["normalizer_id"] != "native-application-secret-read"
        || intent["normalizer_version"] != "1.0"
    {
        return Err(DENIED);
    }
    let reference = serde_json::json!({"secret_id":intent["resource"]["secret_id"],"version_id":intent["parameters"]["version_id"],"object_digest":intent["parameters"]["object_digest"]});
    veraxiv_contracts::validate("application-secret-version-ref", &reference)
        .map_err(|_| DENIED)?;
    let expected = serde_json::json!({"target":"application-secret","secret_access":{"status":"SOURCE_ACCESSED","secret_id":reference["secret_id"],"version_id":reference["version_id"],"object_digest":reference["object_digest"],"purpose":intent["parameters"]["purpose"],"recipient_principal_id":intent["principal_id"]},"delivery_status":"NOT_ATTESTED"});
    if result != &expected
        || intent["parameters"]["recipient_principal_id"] != intent["principal_id"]
        || intent["parameters"]["data_class"] != "APPLICATION_DATA"
        || intent["parameters"]["delivery_mode"] != "ORIGINAL_WORKLOAD_ONCE"
    {
        return Err(DENIED);
    }
    let claim = &audit["claim"];
    let access = &audit["access"];
    let release = &audit["release"];
    for row in [claim, access] {
        if row["tenant_id"] != intent["tenant_id"] || row["authorization_id"] != authorization_id {
            return Err(DENIED);
        }
    }
    for (column, value) in [
        ("secret_id", &reference["secret_id"]),
        ("version_id", &reference["version_id"]),
        ("object_digest", &reference["object_digest"]),
        ("purpose", &intent["parameters"]["purpose"]),
        ("recipient_principal_id", &intent["principal_id"]),
    ] {
        if claim[column] != *value {
            return Err(DENIED);
        }
    }
    let claimed = time(&claim["claimed_at"])?;
    let accessed = time(&access["accessed_at"])?;
    let expiry = time(&audit["admission_expires_at"])?;
    if accessed < claimed || accessed > now || claimed >= expiry || accessed >= expiry {
        return Err(DENIED);
    }
    let release_claimed = !release.is_null();
    if release_claimed {
        for (column, value) in [
            ("tenant_id", &intent["tenant_id"]),
            ("principal_id", &intent["principal_id"]),
            ("agent_id", &intent["agent_id"]),
            ("instance_id", &intent["agent_instance_id"]),
        ] {
            if release[column] != *value {
                return Err(DENIED);
            }
        }
        let at = time(&release["claimed_at"])?;
        if release["authorization_id"] != authorization_id
            || release["credential_id"]
                .as_str()
                .is_none_or(|id| id.is_empty() || id.len() > 128)
            || at < accessed
            || at > now
            || at >= expiry
        {
            return Err(DENIED);
        }
    }
    let digest = raw_digest(&canonicalize_value(audit).map_err(|_| DENIED)?);
    Ok(Observation {
        audit_digest: digest,
        release_claimed,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    mod setting_fixture {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/application-secret-source-witness.rs"
        ));
    }
    fn fixture() -> (Value, Value, Value, VerifiedConfiguration) {
        let stamp = |seconds: i64| {
            (Utc::now() + chrono::Duration::seconds(seconds))
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        };
        let digest = format!("sha256:{}", "a".repeat(64));
        let version = format!("sv-{}", "b".repeat(32));
        let mut intent = json!({"tenant_id":"tenant-a","principal_id":"principal-a","agent_id":"agent-a","agent_instance_id":"instance-a","action_type":"secret.read","normalizer_id":"native-application-secret-read","normalizer_version":"1.0","resource":{"secret_id":"secret-a"},"parameters":{"version_id":version,"object_digest":digest,"purpose":"ticket-context","recipient_principal_id":"principal-a","data_class":"APPLICATION_DATA","delivery_mode":"ORIGINAL_WORKLOAD_ONCE"}});
        let result = json!({"target":"application-secret","secret_access":{"status":"SOURCE_ACCESSED","secret_id":"secret-a","version_id":version,"object_digest":digest,"purpose":"ticket-context","recipient_principal_id":"principal-a"},"delivery_status":"NOT_ATTESTED"});
        let mut audit = json!({"claim":{"tenant_id":"tenant-a","authorization_id":"auth-a","secret_id":"secret-a","version_id":version,"object_digest":digest,"purpose":"ticket-context","recipient_principal_id":"principal-a","claimed_at":stamp(-3)},"access":{"tenant_id":"tenant-a","authorization_id":"auth-a","accessed_at":stamp(-2)},"release":{"tenant_id":"tenant-a","authorization_id":"auth-a","principal_id":"principal-a","agent_id":"agent-a","instance_id":"instance-a","credential_id":"credential-a","claimed_at":stamp(-1)},"admission_expires_at":stamp(20)});
        let source:veraxiv_adapter_sdk::application_secret::Profile=serde_json::from_value(json!({"namespace":"workspace-data","environment":"sandbox","version_ref":{"secret_id":"secret-a","version_id":version,"object_digest":digest},"allowed_purposes":["ticket-context"],"allowed_principals":["principal-a"]})).unwrap();
        let setting = setting_fixture::signed(&source, "source-a");
        intent["parameters"]["source_configuration_reference"] =
            json!(source.configuration_target().unwrap());
        audit["claim"]["configuration_profile_id"] = json!(setting.profile.profile_id);
        audit["claim"]["configuration_revision"] = json!(1);
        audit["claim"]["configuration_profile_digest"] = json!(setting.profile.digest().unwrap());
        audit["claim"]["configuration_target_reference"] =
            json!(source.configuration_target().unwrap());
        audit["claim"]["configuration_witness_digest"] =
            json!(raw_digest(&canonicalize_value(&setting.witness).unwrap()));
        audit["configuration_witness"] = setting.witness;
        let verified = verify_configuration(
            &intent,
            "auth-a",
            &audit,
            std::slice::from_ref(&setting.key),
            false,
        )
        .unwrap();
        (intent, result, audit, verified)
    }
    #[test]
    fn receipt_requires_its_own_configuration_trust_and_original_binding() {
        let (intent, _, audit, _) = fixture();
        let source: veraxiv_adapter_sdk::application_secret::Profile = serde_json::from_value(json!({"namespace":"workspace-data","environment":"sandbox","version_ref":{"secret_id":"secret-a","version_id":intent["parameters"]["version_id"],"object_digest":intent["parameters"]["object_digest"]},"allowed_purposes":["ticket-context"],"allowed_principals":["principal-a"]})).unwrap();
        let setting = setting_fixture::signed(&source, "source-a");
        let keys = [setting.key];
        assert!(verify_configuration(&intent, "auth-a", &audit, &[], false).is_err());
        for field in [
            "configuration_profile_id",
            "configuration_revision",
            "configuration_profile_digest",
            "configuration_target_reference",
            "configuration_witness_digest",
        ] {
            let mut changed = audit.clone();
            changed["claim"][field] = json!("substituted");
            assert!(
                verify_configuration(&intent, "auth-a", &changed, &keys, false).is_err(),
                "{field}"
            );
        }
        let mut changed = intent.clone();
        changed["parameters"]["source_configuration_reference"] =
            json!(format!("application-secret-{}", "c".repeat(64)));
        assert!(verify_configuration(&changed, "auth-a", &audit, &keys, false).is_err());
        let mut changed = audit.clone();
        changed["configuration_witness"]["payload"]["configuration"]["enabled"] = json!(false);
        assert!(verify_configuration(&intent, "auth-a", &changed, &keys, false).is_err());
        assert!(
            verify_configuration(&intent, "other-authorization", &audit, &keys, false).is_err()
        );
    }
    #[test]
    fn exact_historical_source_access_and_release_are_independently_observed() {
        let (i, r, a, p) = fixture();
        let observed = reconcile(&i, "auth-a", &r, &a, Utc::now(), &p).unwrap();
        assert!(observed.release_claimed);
        assert_eq!(
            observed.audit_digest,
            raw_digest(&canonicalize_value(&a).unwrap())
        );
    }
    #[test]
    fn source_access_does_not_imply_delivery_or_release() {
        let (i, r, mut a, p) = fixture();
        a["release"] = Value::Null;
        assert!(
            !reconcile(&i, "auth-a", &r, &a, Utc::now(), &p)
                .unwrap()
                .release_claimed
        );
        let mut invented = r.clone();
        invented["delivery_status"] = json!("DELIVERED");
        assert!(reconcile(&i, "auth-a", &invented, &a, Utc::now(), &p).is_err());
    }
    #[test]
    fn status_selected_success_or_plaintext_result_fields_cannot_reconcile() {
        let (i, r, a, p) = fixture();
        for field in ["value", "plaintext", "reconciled", "reconciliation_status"] {
            let mut changed = r.clone();
            changed[field] = json!("SYNTHETIC_UNTRUSTED");
            assert!(reconcile(&i, "auth-a", &changed, &a, Utc::now(), &p).is_err());
        }
        let mut changed = r;
        changed["secret_access"]["status"] = json!("UNKNOWN");
        assert!(reconcile(&i, "auth-a", &changed, &a, Utc::now(), &p).is_err());
    }
    #[test]
    fn substituted_source_tenant_version_digest_or_purpose_cannot_reconcile() {
        let (i, r, a, p) = fixture();
        for field in [
            "tenant_id",
            "authorization_id",
            "secret_id",
            "version_id",
            "object_digest",
            "purpose",
            "recipient_principal_id",
        ] {
            let mut changed = a.clone();
            changed["claim"][field] = json!("other");
            assert!(
                reconcile(&i, "auth-a", &r, &changed, Utc::now(), &p).is_err(),
                "{field}"
            );
        }
    }
    #[test]
    fn release_must_belong_to_original_actor_and_follow_access_before_expiry() {
        let (i, r, a, p) = fixture();
        for field in [
            "principal_id",
            "agent_id",
            "instance_id",
            "authorization_id",
            "credential_id",
        ] {
            let mut changed = a.clone();
            changed["release"][field] = json!("");
            assert!(
                reconcile(&i, "auth-a", &r, &changed, Utc::now(), &p).is_err(),
                "{field}"
            );
        }
        for field in ["claimed_at", "accessed_at"] {
            let mut changed = a.clone();
            let group = if field == "claimed_at" {
                "release"
            } else {
                "access"
            };
            changed[group][field] =
                json!((Utc::now() + chrono::Duration::seconds(60)).to_rfc3339());
            assert!(reconcile(&i, "auth-a", &r, &changed, Utc::now(), &p).is_err());
        }
    }
}
