//! Opt-in local source wiring. Installs metadata and public roots only: never
//! plaintext, private source keys, enabled desired settings, decisions or MFA.
use super::*;
use veraxiv_adapter_sdk::application_secret::Profile;
use veraxiv_crypto::runtime_configuration::RuntimeProfile;
pub const UID: u32 = 21040;
pub const CONFIG: &str = "/run/application-secret-config/service.json";
pub fn parse(raw: &[u8]) -> Result<Profile> {
    if raw.len() > 16384 {
        return Err("LOCAL_SECRET_PROFILE_LIMIT".into());
    }
    let value = veraxiv_crypto::parse(raw).map_err(|_| "LOCAL_SECRET_PROFILE_INVALID")?;
    if value.as_object().is_none_or(|o| o.len() != 2) || value["schema_version"] != "1.0" {
        return Err("LOCAL_SECRET_PROFILE_INVALID".into());
    }
    let source: Profile = serde_json::from_value(value["source"].clone())
        .map_err(|_| "LOCAL_SECRET_PROFILE_INVALID")?;
    source
        .validate()
        .map_err(|_| "LOCAL_SECRET_PROFILE_INVALID")?;
    if source.environment != "sandbox" || source.allowed_principals != ["local-agent-principal"] {
        return Err("LOCAL_SECRET_SANDBOX_RECIPIENT_REQUIRED".into());
    }
    Ok(source)
}
pub fn load() -> Result<Option<Profile>> {
    if env::var("VERAXIV_LOCAL_TARGET_PROFILE").as_deref() != Ok("application-secret-disposable") {
        return Ok(None);
    }
    if uid() != 0 {
        return Err("LOCAL_INITIALIZER_UID_REQUIRED".into());
    }
    let path = env::var("VERAXIV_LOCAL_APPLICATION_SECRET_PROFILE_FILE")
        .map_err(|_| "PRIVATE_APPLICATION_SECRET_PROFILE_REQUIRED")?;
    if !Path::new(&path).is_absolute() || fs::canonicalize(&path)? != Path::new(&path) {
        return Err("PRIVATE_APPLICATION_SECRET_PROFILE_REQUIRED".into());
    }
    Ok(Some(parse(&owned(Path::new(&path), 0)?)?))
}
pub fn resource(source: &Profile) -> Value {
    json!({"provider":"veraxiv_private","type":"application_secret","namespace":source.namespace,"secret_id":source.version_ref.secret_id,"environment":source.environment})
}
pub fn scope(source: &Profile) -> Result<Value> {
    runtime_profile(source)?;
    let resource = veraxiv_action_domains::application_secret::resource_id(&resource(source))
        .map_err(|_| "LOCAL_SECRET_PROFILE_INVALID")?;
    Ok(
        json!({"actions":["secret.read"],"resources":[resource],"tasks":["local-product-task"],"environments":["sandbox"],"constraints":[{"type":"secret_read","purposes":source.allowed_purposes,"version_ids":[source.version_ref.version_id],"recipient_principal_ids":source.allowed_principals}]}),
    )
}
pub fn runtime_profile(source: &Profile) -> Result<RuntimeProfile> {
    source
        .validate()
        .map_err(|_| "LOCAL_SECRET_PROFILE_INVALID")?;
    if source.environment != "sandbox" || source.allowed_principals != ["local-agent-principal"] {
        return Err("LOCAL_SECRET_SANDBOX_RECIPIENT_REQUIRED".into());
    }
    let profile: RuntimeProfile = serde_json::from_value(
        json!({"schema_version":"1.0","tenant_id":"tenant-local","profile_id":"local-application-secret","category":"TARGET_ADAPTER","implementation":"APPLICATION_SECRET_NATIVE","runtime_identity":"local-secret-custodian","managed_target_reference":source.configuration_target().map_err(|_|"LOCAL_SECRET_PROFILE_INVALID")?,"provider_id":null,"provider_model":null,"provider_version":null,"allowed_credential_references":[],"allow_no_credential":true}),
    )?;
    profile
        .validate()
        .map_err(|_| "LOCAL_SECRET_PROFILE_INVALID")?;
    Ok(profile)
}
pub fn configure(source: &Profile, gateway: &mut Value, runner: &mut Value) -> Result<()> {
    runtime_profile(source)?;
    if gateway["tenant_id"] != "tenant-local"
        || gateway["organization_id"] != "org-local"
        || !gateway["approval"].is_object()
        || !gateway["evaluation"].is_object()
        || runner["tenant_id"] != "tenant-local"
    {
        return Err("LOCAL_SECRET_ORIGINAL_AUTHORITY_REQUIRED".into());
    }
    let decision_keys = gateway["decision_keys"]
        .as_array()
        .filter(|keys| !keys.is_empty())
        .ok_or("LOCAL_SECRET_PUBLIC_TRUST_REQUIRED")?
        .iter()
        .map(public_key)
        .collect::<Result<Vec<_>>>()?;
    gateway["adapters"] = json!({"native-application-secret-read:1.0":{"adapter_id":"native-application-secret-read","version":"1.0","audience":"veraxiv-application-secret-adapter"}});
    gateway["application_secret"] = serde_json::to_value(source)?;
    gateway["application_secret_delivery_enabled"] = json!(true);
    gateway["evaluation"]["risk_tier"] = json!("R4");
    gateway["evaluation"]["task_reference_collector"]["allow_local_application_secret_tasks"] =
        json!(true);
    runner["local_conformance_enabled"] = json!(false);
    runner["application_secret"] = json!({"profile":source,"custodian_socket_path":"/run/application-secret-custodian/custodian.sock","custodian_uid":UID,"custodian_gid":21041,"gateway_uid":execution::GATEWAY_UID,"decision_keys":decision_keys,"p256_enabled":false});
    Ok(())
}
pub(super) fn public_key(input: &Value) -> Result<Value> {
    let text = required(input, "public_key_hex")?;
    if text.len() != 64 {
        return Err("LOCAL_SECRET_PUBLIC_TRUST_INVALID".into());
    }
    let bytes = (0..64)
        .step_by(2)
        .map(|o| u8::from_str_radix(&text[o..o + 2], 16))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut key = input.clone();
    let fields = key
        .as_object_mut()
        .ok_or("LOCAL_SECRET_PUBLIC_TRUST_INVALID")?;
    fields.remove("public_key_hex");
    fields.insert("public_key".into(), json!(URL_SAFE_NO_PAD.encode(bytes)));
    fields.insert("retired_at".into(), Value::Null);
    fields.insert("invalid_from".into(), Value::Null);
    fields.insert("entire_history_invalid".into(), json!(false));
    Ok(key)
}
pub fn initialize_custody(source: &Profile, gateway: &Value, authorization: &Value) -> Result<()> {
    let profile = runtime_profile(source)?;
    let catalog = owned(
        Path::new("/run/identity-config/runtime-profiles.json"),
        IDENTITY_UID,
    )?;
    let profiles = veraxiv_crypto::runtime_configuration::parse_catalog(&catalog, "tenant-local")
        .map_err(|_| "LOCAL_SECRET_PROTECTED_CATALOG_REQUIRED")?;
    if !profiles
        .iter()
        .any(|p| p.profile_id == profile.profile_id && p.digest().ok() == profile.digest().ok())
    {
        return Err("LOCAL_SECRET_PROTECTED_CATALOG_REQUIRED".into());
    }
    let trust = read_json(
        "/run/identity-config/runtime-configuration-trust.json",
        IDENTITY_UID,
    )?;
    directory("/run/application-secret-config", UID, UID, 0o700)?;
    directory("/run/application-secret-custodian", UID, 21041, 0o710)?;
    write_json(
        "/run/application-secret-config/runtime-profile.json",
        &serde_json::to_value(&profile)?,
        UID,
        UID,
        true,
    )?;
    write_json(
        "/run/application-secret-config/configuration-trust.json",
        &trust,
        UID,
        UID,
        true,
    )?;
    let config = json!({"runtime_dsn":"host=/run/veraxiv-postgres dbname=veraxiv user=vrx_secret_runtime","tenant_id":"tenant-local","socket_path":"/run/application-secret-custodian/custodian.sock","socket_gid":21041,"runner_uid":execution::RUNNER_UID,"object_directory":"/run/application-secret-data/objects","key_provider_path":"/run/application-secret-data/keys","profile":source,"authorization_keys":[public_key(authorization)?],"decision_keys":[public_key(&gateway["decision_keys"][0])?],"source_configuration":{"profile_path":"/run/application-secret-config/runtime-profile.json","trust_path":"/run/application-secret-config/configuration-trust.json"},"p256_enabled":false});
    write_json(CONFIG, &config, UID, UID, true)?;
    write_json(
        "/run/receipt-config/application-secret-configuration-trust.json",
        &trust,
        execution::RECEIPT_UID,
        execution::RECEIPT_UID,
        true,
    )?;
    let mut receipt = read_json(execution::RECEIPT_CONFIG, execution::RECEIPT_UID)?;
    receipt["application_secret_configuration_trust_path"] =
        json!("/run/receipt-config/application-secret-configuration-trust.json");
    write_json(
        execution::RECEIPT_CONFIG,
        &receipt,
        execution::RECEIPT_UID,
        execution::RECEIPT_UID,
        true,
    )?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn value() -> Value {
        json!({"schema_version":"1.0","source":{"namespace":"workspace-data","environment":"sandbox","version_ref":{"secret_id":"secret-a","version_id":format!("sv-{}","a".repeat(32)),"object_digest":format!("sha256:{}","b".repeat(64))},"allowed_purposes":["ticket-context"],"allowed_principals":["local-agent-principal"]}})
    }
    fn source() -> Profile {
        parse(&serde_json::to_vec(&value()).unwrap()).unwrap()
    }
    fn services() -> (Value, Value) {
        (
            json!({"tenant_id":"tenant-local","organization_id":"org-local","approval":{"issuer":"https://original-issuer"},"evaluation":{},"decision_keys":[{"tenant_id":"tenant-local","issuer":"local-decision","kind":"policy-decision","key_id":"decision-a","algorithm":"Ed25519","public_key_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","not_before":"2026-01-01T00:00:00.000Z","not_after":"2027-01-01T00:00:00.000Z"}]}),
            json!({"tenant_id":"tenant-local","local_conformance_enabled":true}),
        )
    }
    #[test]
    fn local_profile_rejects_identity_credentials_paths_and_non_sandbox() {
        for field in ["tenant_id", "credential_file", "object_directory"] {
            let mut v = value();
            v[field] = json!("override");
            assert!(parse(&serde_json::to_vec(&v).unwrap()).is_err());
        }
        let mut v = value();
        v["source"]["environment"] = json!("production");
        assert!(parse(&serde_json::to_vec(&v).unwrap()).is_err());
    }
    #[test]
    fn local_profile_pins_original_local_workload_recipient() {
        let mut v = value();
        v["source"]["allowed_principals"] = json!(["other"]);
        assert!(parse(&serde_json::to_vec(&v).unwrap()).is_err());
    }
    #[test]
    fn local_scope_has_exact_native_resource_purpose_version_and_recipient() {
        let p = source();
        let s = scope(&p).unwrap();
        assert_eq!(s["actions"], json!(["secret.read"]));
        assert_eq!(
            s["resources"][0],
            veraxiv_action_domains::application_secret::resource_id(&resource(&p)).unwrap()
        );
        assert_eq!(
            s["constraints"][0]["version_ids"],
            json!([p.version_ref.version_id])
        );
        assert_eq!(s["constraints"][0]["purposes"], json!(["ticket-context"]));
        assert_eq!(
            s["constraints"][0]["recipient_principal_ids"],
            json!(["local-agent-principal"])
        );
        assert!(target::same_scope(&json!({"scope":target::scope(false)}), &s).is_err());
    }
    #[test]
    fn runtime_profile_binds_exact_metadata_without_credentials_or_model() {
        let p = source();
        let r = runtime_profile(&p).unwrap();
        assert_eq!(
            r.managed_target_reference,
            Some(p.configuration_target().unwrap())
        );
        assert!(r.allowed_credential_references.is_empty());
        assert!(r.provider_model.is_none());
        let mut changed = p;
        changed.allowed_purposes.push("other".into());
        assert_ne!(
            runtime_profile(&changed).unwrap().digest().unwrap(),
            r.digest().unwrap()
        );
    }
    #[test]
    fn local_wiring_preserves_original_mfa_and_separates_source_peer() {
        let (mut g, mut r) = services();
        configure(&source(), &mut g, &mut r).unwrap();
        assert_eq!(g["approval"]["issuer"], "https://original-issuer");
        assert_eq!(g["evaluation"]["risk_tier"], "R4");
        assert_eq!(
            g["adapters"]["native-application-secret-read:1.0"]["adapter_id"],
            "native-application-secret-read"
        );
        assert_eq!(g["application_secret_delivery_enabled"], true);
        assert_eq!(r["application_secret"]["custodian_uid"], UID);
        assert_ne!(
            r["application_secret"]["custodian_uid"],
            r["application_secret"]["gateway_uid"]
        );
        assert_eq!(r["local_conformance_enabled"], false);
        assert!(r["application_secret"]["decision_keys"][0]["public_key"].is_string());
        assert!(
            r["application_secret"]["decision_keys"][0]
                .get("public_key_hex")
                .is_none()
        );
    }
    #[test]
    fn no_source_wiring_without_original_tenant_and_mfa_configuration() {
        for field in ["tenant_id", "organization_id", "approval", "evaluation"] {
            let (mut g, mut r) = services();
            g[field] = Value::Null;
            assert!(configure(&source(), &mut g, &mut r).is_err());
        }
    }
}
