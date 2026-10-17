//! Inactive public Teams metadata installation. The peer cannot activate a
//! desired configuration, read a provider token or grant any human permission.
use super::*;
use veraxiv_crypto::runtime_configuration::RuntimeProfile;
pub const UID: u32 = 21064;
const STAGED: &str = "/run/teams-installation-config/installation.json";
const INVALID: &str = "LOCAL_TEAMS_INSTALLATION_INVALID";
fn checked(raw: &[u8], profile: &RuntimeProfile) -> Result<Value> {
    if raw.len() > 12288 {
        return Err(INVALID.into());
    }
    let value = veraxiv_crypto::parse(raw).map_err(|_| INVALID)?;
    let object = value.as_object().ok_or(INVALID)?;
    if object.len() != 3
        || !["schema_version", "installation_id", "destination"]
            .iter()
            .all(|key| object.contains_key(*key))
        || value["schema_version"] != "1.0"
    {
        return Err(INVALID.into());
    }
    let installation = required(&value, "installation_id")?;
    if installation.is_empty()
        || installation.len() > 128
        || !installation.as_bytes()[0].is_ascii_alphanumeric()
        || !installation
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
    {
        return Err(INVALID.into());
    }
    let target = teams_delivery_profile::reference(
        &serde_json::to_vec(&value["destination"])?,
        "tenant-local",
    )?;
    let selected = teams_delivery_profile::profile(&serde_json::to_vec(
        &json!({"tenant_id":"tenant-local","profiles":[profile]}),
    )?)?;
    if selected.managed_target_reference.as_deref() != Some(target.as_str()) {
        return Err(INVALID.into());
    }
    Ok(
        json!({"schema_version":"1.0","installation_id":installation,"metadata":value["destination"],"profile":selected}),
    )
}
pub fn initialize(control_uid: u32) -> Result<()> {
    let path = match env::var("VERAXIV_LOCAL_TEAMS_INSTALLATION_FILE") {
        Err(env::VarError::NotPresent) => return Ok(()),
        Ok(path) if !path.is_empty() => path,
        _ => return Err(INVALID.into()),
    };
    if uid() != 0
        || env::var("VERAXIV_RUNTIME_MODE").as_deref() != Ok("LOCAL_SANDBOX")
        || !teams_delivery_profile::enabled()?
        || !Path::new(&path).is_absolute()
        || fs::canonicalize(&path)? != Path::new(&path)
    {
        return Err(INVALID.into());
    }
    let raw = owned(Path::new(&path), control_uid).or_else(|_| owned(Path::new(&path), 0))?;
    let catalog = owned(
        Path::new("/run/identity-config/runtime-profiles.json"),
        IDENTITY_UID,
    )?;
    let staged = checked(&raw, &teams_delivery_profile::profile(&catalog)?)?;
    directory("/run/teams-installation-config", UID, UID, 0o700)?;
    write_json(STAGED, &staged, UID, UID, true)
}
pub fn provision() -> Result<()> {
    if uid() != UID
        || env::var("VERAXIV_RUNTIME_MODE").as_deref() != Ok("LOCAL_SANDBOX")
        || !teams_delivery_profile::enabled()?
    {
        return Err("LOCAL_TEAMS_INSTALLATION_PEER_REQUIRED".into());
    }
    let value = read_json(STAGED, UID)?;
    let object = value.as_object().ok_or(INVALID)?;
    if object.len() != 4
        || !["schema_version", "installation_id", "metadata", "profile"]
            .iter()
            .all(|key| object.contains_key(*key))
        || value["schema_version"] != "1.0"
    {
        return Err(INVALID.into());
    }
    let profile = teams_delivery_profile::profile(&serde_json::to_vec(
        &json!({"tenant_id":"tenant-local","profiles":[value["profile"]]}),
    )?)?;
    let current = checked(
        &serde_json::to_vec(
            &json!({"schema_version":"1.0","installation_id":value["installation_id"],"destination":value["metadata"]}),
        )?,
        &profile,
    )?;
    let installation = required(&current, "installation_id")?;
    let text = serde_json::to_string(&current["metadata"])?;
    let digest = profile.digest()?;
    let mut database = postgres::Config::new();
    database.host("/run/veraxiv-postgres").port(5432).dbname("veraxiv").user("vrx_teams_installation_provisioner")
        .connect_timeout(Duration::from_secs(3)).options("-c statement_timeout=5000 -c lock_timeout=2000 -c idle_in_transaction_session_timeout=10000");
    let mut client = database.connect(postgres::NoTls)?;
    let result: String = client
        .query_one(
            "SELECT vrx_control.install_local_teams_metadata($1,$2::text::jsonb,$3,$4)",
            &[
                &installation,
                &text,
                &digest,
                &profile.managed_target_reference,
            ],
        )?
        .try_get(0)?;
    let (status, generation) = result.split_once(':').ok_or(INVALID)?;
    if !matches!(status, "DISCONNECTED" | "ACTIVE")
        || !generation
            .parse::<u64>()
            .is_ok_and(|v| v >= 1 && v <= 9_007_199_254_740_991)
    {
        return Err(INVALID.into());
    }
    println!("Local Teams installation: {result}");
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn source() -> Value {
        let mut vector: Value = serde_json::from_slice(include_bytes!(
            "../../../tests/product/fixtures/teams-destination-reference.json"
        ))
        .unwrap();
        vector["metadata"]["tenant_id"] = json!("tenant-local");
        json!({"schema_version":"1.0","installation_id":"owned-teams","destination":vector["metadata"]})
    }
    fn profile_value() -> Value {
        let target = teams_delivery_profile::reference(
            &serde_json::to_vec(&source()["destination"]).unwrap(),
            "tenant-local",
        )
        .unwrap();
        json!({"schema_version":"1.0","tenant_id":"tenant-local","profile_id":"local-teams-review","category":"APPROVAL_CHANNEL","implementation":"TEAMS_APPROVAL_DELIVERY","runtime_identity":"local-teams-runtime","managed_target_reference":target,"provider_id":null,"provider_model":null,"provider_version":null,"allowed_credential_references":["teams-token-v1"],"allow_no_credential":false})
    }
    fn profile(v: &Value) -> Result<RuntimeProfile> {
        teams_delivery_profile::profile(&serde_json::to_vec(
            &json!({"tenant_id":"tenant-local","profiles":[v]}),
        )?)
    }
    fn check(v: &Value) -> Result<Value> {
        checked(&serde_json::to_vec(v)?, &profile(&profile_value())?)
    }
    #[test]
    fn teams_installation_binds_only_exact_native_catalog_public_metadata() {
        let value = check(&source()).unwrap();
        assert_eq!(value["metadata"], source()["destination"]);
        assert_eq!(value["profile"], profile_value());
        assert_eq!(value.as_object().unwrap().len(), 4);
        assert!(value.get("enabled").is_none());
        assert!(value.get("credential_file").is_none());
    }
    #[test]
    fn teams_installation_rejects_changed_conversation_app_and_tenant() {
        for (field, value) in [
            ("tenant_id", "tenant-b"),
            ("conversation_id", "19:other@thread.v2"),
            ("app_id", "66666666-4444-3333-2222-111111111111"),
        ] {
            let mut s = source();
            s["destination"][field] = json!(value);
            assert!(check(&s).is_err());
        }
    }
    #[test]
    fn teams_installation_profile_must_name_the_teams_worker_and_finite_credentials() {
        for (field, value) in [
            ("profile_id", json!("other")),
            ("runtime_identity", json!("local-slack-runtime")),
            ("implementation", json!("SLACK_APPROVAL_DELIVERY")),
            ("category", json!("TARGET_ADAPTER")),
            ("allow_no_credential", json!(true)),
        ] {
            let mut p = profile_value();
            p[field] = value;
            assert!(profile(&p).is_err());
        }
    }
    #[test]
    fn teams_installation_rejects_caller_authority_secrets_urls_and_unsafe_ids() {
        for (field, value) in [
            ("token", json!("private")),
            ("tenant_id", json!("other")),
            ("enabled", json!(true)),
            ("database_url", json!("postgres://other")),
            ("installation_id", json!("../other")),
        ] {
            let mut s = source();
            s[field] = value;
            assert!(check(&s).is_err());
        }
    }
    #[test]
    fn teams_installation_refuses_duplicate_and_unbounded_input_before_staging() {
        let p = profile(&profile_value()).unwrap();
        let raw = serde_json::to_string(&source()).unwrap().replace(
            "\"installation_id\":",
            "\"installation_id\":\"other\",\"installation_id\":",
        );
        assert!(checked(raw.as_bytes(), &p).is_err());
        assert!(checked(&vec![b' '; 12289], &p).is_err());
    }
    #[test]
    fn teams_installation_cannot_use_an_unrelated_destination_profile() {
        let mut p = profile_value();
        p["managed_target_reference"] = json!(format!("teams-review-{}", "b".repeat(64)));
        let p = profile(&p).unwrap();
        assert!(checked(&serde_json::to_vec(&source()).unwrap(), &p).is_err());
    }
}
