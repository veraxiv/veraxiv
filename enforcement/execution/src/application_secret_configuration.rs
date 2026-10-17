//! Current original-MFA protected desired source setting. This narrows custody;
//! it never replaces original workload identity, policy, grant or admission.
use serde::Deserialize;
use serde_json::Value;
use std::path::PathBuf;
use veraxiv_crypto::runtime_configuration::{Category, Implementation};
const DENIED: &str = "APPLICATION_SECRET_CONFIGURATION_DENIED";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigurationRoots {
    pub profile_path: PathBuf,
    pub trust_path: PathBuf,
}
#[derive(PartialEq, Eq)]
pub struct Admission {
    pub profile_id: String,
    pub revision: i64,
    pub profile_digest: String,
    pub target_reference: String,
    pub witness_digest: String,
}
pub fn current(
    tx: &mut postgres::Transaction<'_>,
    tenant: &str,
    admission: &Admission,
) -> Result<(), &'static str> {
    let valid: bool = tx
        .query_one(
            "SELECT vrx_control.lock_application_secret_configuration($1,$2,$3,$4,$5)",
            &[
                &tenant,
                &admission.profile_id,
                &admission.revision,
                &admission.profile_digest,
                &admission.target_reference,
            ],
        )
        .map_err(|_| DENIED)?
        .get(0);
    if !valid {
        return Err(DENIED);
    }
    Ok(())
}
pub fn admit(
    tx: &mut postgres::Transaction<'_>,
    tenant: &str,
    source: &veraxiv_adapter_sdk::application_secret::Profile,
    roots: &ConfigurationRoots,
    forbidden_public_keys: &[&[u8]],
) -> Result<Admission, &'static str> {
    let raw = veraxiv_evidence::worker_config::read_private_file(&roots.profile_path, 16384)
        .map_err(|_| DENIED)?;
    let profile = veraxiv_crypto::runtime_configuration::parse_profile(&raw).map_err(|_| DENIED)?;
    let target = source.configuration_target().map_err(|_| DENIED)?;
    if profile.category != Category::TargetAdapter
        || profile.implementation != Implementation::ApplicationSecretNative
        || profile.tenant_id != tenant
        || profile.managed_target_reference.as_deref() != Some(target.as_str())
        || !profile.allow_no_credential
        || !profile.allowed_credential_references.is_empty()
    {
        return Err(DENIED);
    }
    let trust = veraxiv_evidence::worker_config::read_private_file(&roots.trust_path, 262144)
        .map_err(|_| DENIED)?;
    let (keys, p256) = veraxiv_crypto::runtime_configuration_witness::parse_trust(&trust, tenant)
        .map_err(|_| DENIED)?;
    if keys.iter().any(|key| {
        forbidden_public_keys
            .iter()
            .any(|public| *public == key.public_key.as_slice())
    }) {
        return Err(DENIED);
    }
    let snapshot: Option<Value> = tx
        .query_one(
            "SELECT vrx_control.runtime_configuration_worker_snapshot($1,$2)",
            &[&tenant, &profile.profile_id],
        )
        .map_err(|_| DENIED)?
        .get(0);
    let raw = veraxiv_crypto::canonicalize_value(&snapshot.ok_or(DENIED)?).map_err(|_| DENIED)?;
    let admission = verify_snapshot(tenant, source, &profile, &raw, &keys, p256)?;
    current(tx, tenant, &admission)?;
    Ok(admission)
}

/// Signature/profile check only. Custody must additionally lock the current
/// head; this historical metadata result is not current permission.
pub fn verify_snapshot(
    tenant: &str,
    source: &veraxiv_adapter_sdk::application_secret::Profile,
    profile: &veraxiv_crypto::runtime_configuration::RuntimeProfile,
    raw: &[u8],
    keys: &[veraxiv_crypto::TrustedKey],
    p256: bool,
) -> Result<Admission, &'static str> {
    let target = source.configuration_target().map_err(|_| DENIED)?;
    if profile.category != Category::TargetAdapter
        || profile.implementation != Implementation::ApplicationSecretNative
        || profile.tenant_id != tenant
        || profile.managed_target_reference.as_deref() != Some(target.as_str())
    {
        return Err(DENIED);
    }
    let witness = veraxiv_crypto::runtime_configuration_witness::verify(&raw, tenant, &keys, p256)
        .map_err(|_| DENIED)?;
    if chrono::DateTime::parse_from_rfc3339(&witness.issued_at)
        .map_err(|_| DENIED)?
        .with_timezone(&chrono::Utc)
        > chrono::Utc::now()
    {
        return Err(DENIED);
    }
    let digest = profile.digest().map_err(|_| DENIED)?;
    if witness.profile_digest != digest
        || witness.profile.profile_id != profile.profile_id
        || !witness.configuration.enabled
        || witness.configuration.credential_reference.is_some()
        || witness.configuration.model.is_some()
        || witness
            .configuration
            .target
            .as_ref()
            .is_none_or(|settings| settings.managed_target_reference != target)
    {
        return Err(DENIED);
    }
    let revision = i64::try_from(witness.revision).map_err(|_| DENIED)?;
    Ok(Admission {
        profile_id: profile.profile_id.clone(),
        revision,
        profile_digest: digest,
        target_reference: target,
        witness_digest: veraxiv_crypto::raw_digest(&raw),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    mod fixture {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/application-secret-source-witness.rs"
        ));
    }
    fn source() -> veraxiv_adapter_sdk::application_secret::Profile {
        serde_json::from_value(json!({"namespace":"workspace-data","environment":"sandbox","version_ref":{"secret_id":"secret-a","version_id":format!("sv-{}","a".repeat(32)),"object_digest":format!("sha256:{}","b".repeat(64))},"allowed_purposes":["ticket-context"],"allowed_principals":["principal-a"]})).unwrap()
    }
    fn check(
        source: &veraxiv_adapter_sdk::application_secret::Profile,
        f: &fixture::Fixture,
    ) -> Result<Admission, &'static str> {
        verify_snapshot(
            "tenant-a",
            source,
            &f.profile,
            &veraxiv_crypto::canonicalize_value(&f.witness).unwrap(),
            std::slice::from_ref(&f.key),
            false,
        )
    }
    #[test]
    fn exact_signed_protected_setting_binds_the_private_source_metadata_profile() {
        let s = source();
        let f = fixture::signed(&s, "source-a");
        let result = check(&s, &f).unwrap();
        assert_eq!(result.target_reference, s.configuration_target().unwrap());
        assert_eq!(
            result.witness_digest,
            veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize_value(&f.witness).unwrap())
        );
        assert_eq!(result.revision, 1);
    }
    #[test]
    fn changed_source_version_digest_purpose_or_recipient_cannot_reuse_a_setting() {
        for field in ["version", "digest", "purpose", "recipient"] {
            let mut s = source();
            let f = fixture::signed(&s, "source-a");
            match field {
                "version" => s.version_ref.version_id = format!("sv-{}", "c".repeat(32)),
                "digest" => s.version_ref.object_digest = format!("sha256:{}", "c".repeat(64)),
                "purpose" => s.allowed_purposes = vec!["other-purpose".into()],
                _ => s.allowed_principals = vec!["other-principal".into()],
            };
            assert!(check(&s, &f).is_err(), "{field}");
        }
    }
    #[test]
    fn altered_signed_payload_and_foreign_tenant_do_not_create_source_authority() {
        let s = source();
        let mut f = fixture::signed(&s, "source-a");
        f.witness["payload"]["configuration"]["enabled"] = json!(false);
        assert!(check(&s, &f).is_err());
        let f = fixture::signed(&s, "source-a");
        assert!(
            verify_snapshot(
                "tenant-b",
                &s,
                &f.profile,
                &veraxiv_crypto::canonicalize_value(&f.witness).unwrap(),
                std::slice::from_ref(&f.key),
                false
            )
            .is_err()
        );
    }
    #[test]
    fn valid_signature_on_disabled_setting_is_still_unavailable() {
        let s = source();
        let mut f = fixture::signed(&s, "source-a");
        let mut payload: veraxiv_crypto::runtime_configuration_witness::Witness =
            serde_json::from_value(f.witness["payload"].clone()).unwrap();
        payload.configuration.enabled = false;
        payload.request_digest = veraxiv_crypto::raw_digest(
            &veraxiv_crypto::canonicalize_value(
                &serde_json::to_value(&payload.configuration).unwrap(),
            )
            .unwrap(),
        );
        let now = chrono::DateTime::parse_from_rfc3339(&payload.issued_at)
            .unwrap()
            .with_timezone(&chrono::Utc);
        f.witness = veraxiv_crypto::parse(&f.signer.sign(&payload, now).unwrap()).unwrap();
        assert!(check(&s, &f).is_err());
    }
    #[test]
    fn wrong_public_key_and_invalidated_setting_history_refuse() {
        let s = source();
        let mut f = fixture::signed(&s, "source-a");
        f.key.public_key = ed25519_dalek::SigningKey::from_bytes(&[87; 32])
            .verifying_key()
            .to_bytes()
            .to_vec();
        assert!(check(&s, &f).is_err());
        let mut f = fixture::signed(&s, "source-a");
        f.key.entire_history_invalid = true;
        assert!(check(&s, &f).is_err());
    }
}
