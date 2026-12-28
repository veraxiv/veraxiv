//! Public metadata installation only. No credentials or desired-state mutation.
use super::*;
use veraxiv_crypto::runtime_configuration::RuntimeProfile;
pub const UID: u32 = 21061;
const STAGED: &str = "/run/slack-installation-config/installation.json";
const INVALID: &str = "LOCAL_SLACK_INSTALLATION_INVALID";

fn metadata(raw: &[u8]) -> Result<Value> {
    if raw.len() > 8192 {
        return Err(INVALID.into());
    }
    let m = veraxiv_crypto::parse(raw).map_err(|_| INVALID)?;
    veraxiv_contracts::validate_against_schema(&json!({"type":"object","additionalProperties":false,
        "required":["schema_version","installation_id","team_id","channel_id","bot_id","console_url"],
        "properties":{
            "schema_version":{"const":"1.0"},
            "installation_id":{"type":"string","minLength":1,"maxLength":128},
            "team_id":{"type":"string","minLength":3,"maxLength":128},
            "channel_id":{"type":"string","minLength":3,"maxLength":128},
            "bot_id":{"type":"string","minLength":3,"maxLength":128},
            "console_url":{"type":"string","minLength":1,"maxLength":2048}
        }}), &m).map_err(|_| INVALID)?;
    let id = required(&m, "installation_id")?;
    if !id.as_bytes()[0].is_ascii_alphanumeric()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
    {
        return Err(INVALID.into());
    }
    for (field, prefix) in [("team_id", b'T'), ("channel_id", b'C'), ("bot_id", b'B')] {
        let value = required(&m, field)?.as_bytes();
        if value[0] != prefix
            || !value[1..]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return Err(INVALID.into());
        }
    }
    let text = required(&m, "console_url")?;
    let url = url::Url::parse(text).map_err(|_| INVALID)?;
    if url.as_str() != text
        || url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(INVALID.into());
    }
    let host = url.host_str().ok_or(INVALID)?;
    if host.is_empty()
        || !host.as_bytes()[0].is_ascii_alphanumeric()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        || !url
            .path()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~:@%/".contains(&b))
    {
        return Err(INVALID.into());
    }
    Ok(m)
}

fn target(m: &Value) -> Result<String> {
    let canonical =
        veraxiv_crypto::canonicalize_value(&json!({"schema_version":"1.0","provider":"slack",
        "tenant_id":"tenant-local","team_id":m["team_id"],"channel_id":m["channel_id"],
        "bot_id":m["bot_id"],"console_url":m["console_url"]}))?;
    Ok(format!(
        "slack-review-{}",
        veraxiv_crypto::raw_digest(&canonical)
            .strip_prefix("sha256:")
            .ok_or(INVALID)?
    ))
}

fn checked(raw: &[u8], profile: &RuntimeProfile) -> Result<Value> {
    let m = metadata(raw)?;
    // Reuse the original catalog validation rather than trusting a staged shape.
    let installed = slack_delivery_profile::profile(&serde_json::to_vec(
        &json!({"tenant_id":"tenant-local","profiles":[profile]}),
    )?)?;
    if installed.managed_target_reference != Some(target(&m)?) {
        return Err(INVALID.into());
    }
    Ok(json!({"schema_version":"1.0","metadata":m,"profile":installed}))
}

pub fn initialize(control_uid: u32) -> Result<()> {
    let path = match env::var("VERAXIV_LOCAL_SLACK_INSTALLATION_FILE") {
        Err(env::VarError::NotPresent) => return Ok(()),
        Ok(path) if !path.is_empty() => path,
        _ => return Err(INVALID.into()),
    };
    if uid() != 0
        || env::var("VERAXIV_RUNTIME_MODE").as_deref() != Ok("LOCAL_SANDBOX")
        || !slack_delivery_profile::enabled()?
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
    let staged = checked(&raw, &slack_delivery_profile::profile(&catalog)?)?;
    directory("/run/slack-installation-config", UID, UID, 0o700)?;
    write_json(STAGED, &staged, UID, UID, true)
}

pub fn provision() -> Result<()> {
    if uid() != UID
        || env::var("VERAXIV_RUNTIME_MODE").as_deref() != Ok("LOCAL_SANDBOX")
        || !slack_delivery_profile::enabled()?
    {
        return Err("LOCAL_SLACK_INSTALLATION_PEER_REQUIRED".into());
    }
    let v = read_json(STAGED, UID)?;
    let obj = v.as_object().ok_or(INVALID)?;
    if obj.len() != 3
        || !["schema_version", "metadata", "profile"]
            .iter()
            .all(|k| obj.contains_key(*k))
        || v["schema_version"] != "1.0"
    {
        return Err(INVALID.into());
    }
    let profile = slack_delivery_profile::profile(&serde_json::to_vec(
        &json!({"tenant_id":"tenant-local","profiles":[v["profile"]]}),
    )?)?;
    let checked = checked(&serde_json::to_vec(&v["metadata"])?, &profile)?;
    let mut db = postgres::Config::new();
    db.host("/run/veraxiv-postgres").port(5432).dbname("veraxiv").user("vrx_slack_installation_provisioner")
        .connect_timeout(Duration::from_secs(3)).options("-c statement_timeout=5000 -c lock_timeout=2000 -c idle_in_transaction_session_timeout=10000");
    let mut client = db.connect(postgres::NoTls)?;
    // JSON remains a typed parameter; neither SQL identifiers nor the DSN come
    // from operator metadata. No provider credential is read by this process.
    let text = serde_json::to_string(&checked["metadata"])?;
    let digest = profile.digest()?;
    let result: String = client
        .query_one(
            "SELECT vrx_control.install_local_slack_metadata($1::text::jsonb,$2,$3)",
            &[&text, &digest, &profile.managed_target_reference],
        )?
        .try_get(0)?;
    if !result.starts_with("DISCONNECTED:") && !result.starts_with("ACTIVE:") {
        return Err(INVALID.into());
    }
    println!("Local Slack installation: {result}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn m() -> Value {
        json!({"schema_version":"1.0","installation_id":"local-channel","team_id":"T123","channel_id":"C123","bot_id":"B123","console_url":"https://console.example.invalid/console"})
    }
    fn p() -> RuntimeProfile {
        let target = target(&m()).unwrap();
        slack_delivery_profile::profile(&serde_json::to_vec(&json!({"tenant_id":"tenant-local","profiles":[{"schema_version":"1.0","tenant_id":"tenant-local","profile_id":"local-slack-review","category":"APPROVAL_CHANNEL","implementation":"SLACK_APPROVAL_DELIVERY","runtime_identity":"local-slack-runtime","managed_target_reference":target,"provider_id":null,"provider_model":null,"provider_version":null,"allowed_credential_references":["credential-v1"],"allow_no_credential":false}]})).unwrap()).unwrap()
    }
    #[test]
    fn exact_metadata_binds_installed_profile_without_credentials() {
        let v = checked(&serde_json::to_vec(&m()).unwrap(), &p()).unwrap();
        assert_eq!(v["metadata"], m());
        assert_eq!(v.as_object().unwrap().len(), 3);
        assert_eq!(
            v["profile"]["managed_target_reference"],
            target(&m()).unwrap()
        );
    }
    #[test]
    fn identity_credential_and_activation_injection_refuse() {
        for k in [
            "tenant_id",
            "principal_id",
            "token",
            "credential_file",
            "enabled",
            "database",
        ] {
            let mut m = m();
            m[k] = json!("injected");
            assert!(metadata(&serde_json::to_vec(&m).unwrap()).is_err(), "{k}");
        }
    }
    #[test]
    fn duplicate_missing_wrong_type_and_oversized_metadata_refuse() {
        let mut duplicate = serde_json::to_string(&m()).unwrap();
        duplicate.pop();
        duplicate.push_str(r#","schema_version":"1.0"}"#);
        assert!(metadata(duplicate.as_bytes()).is_err());
        for k in [
            "installation_id",
            "team_id",
            "channel_id",
            "bot_id",
            "console_url",
        ] {
            let mut v = m();
            v.as_object_mut().unwrap().remove(k);
            assert!(metadata(&serde_json::to_vec(&v).unwrap()).is_err());
            v = m();
            v[k] = json!(7);
            assert!(metadata(&serde_json::to_vec(&v).unwrap()).is_err());
        }
        assert!(metadata(&vec![b' '; 8193]).is_err());
    }
    #[test]
    fn ambiguous_noncanonical_and_non_https_urls_refuse() {
        for url in [
            "http://console.invalid/",
            "https://CONSOLE.invalid/",
            "https://console.invalid",
            "https://console.invalid:443/",
            "https://console.invalid/a/../b",
            "https://user@console.invalid/",
            "https://console.invalid/?x=1",
            "https://console.invalid/#review",
            "https://[::1]/",
        ] {
            let mut v = m();
            v["console_url"] = json!(url);
            assert!(metadata(&serde_json::to_vec(&v).unwrap()).is_err(), "{url}");
        }
    }
    #[test]
    fn destination_substitution_refuses() {
        for (k, v) in [
            ("team_id", "T999"),
            ("channel_id", "C999"),
            ("bot_id", "B999"),
            ("console_url", "https://other.invalid/console"),
        ] {
            let mut m = m();
            m[k] = json!(v);
            assert!(checked(&serde_json::to_vec(&m).unwrap(), &p()).is_err());
        }
    }
    #[test]
    fn profile_identity_digest_and_target_are_native_validated() {
        let mut wrong = p();
        wrong.runtime_identity = "other".into();
        assert!(checked(&serde_json::to_vec(&m()).unwrap(), &wrong).is_err());
        let mut wrong = p();
        wrong.managed_target_reference = Some(format!("slack-review-{}", "f".repeat(64)));
        assert!(checked(&serde_json::to_vec(&m()).unwrap(), &wrong).is_err());
    }
}
