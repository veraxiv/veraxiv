//! Public Teams destination contract only. A digest is neither an authenticated
//! installation nor permission to send. No credential or network IO lives here.
use super::*;
const INVALID: &str = "TEAMS_DESTINATION_METADATA_INVALID";
pub const PROFILE: &str = "local-teams-review";
pub const PRINCIPAL: &str = "local-teams-runtime";
pub const UID: u32 = 21062;
pub const BROKER_GROUP: u32 = 21063;
fn enabled_value(value: Option<&str>) -> Result<bool> {
    match value {
        None => Ok(false),
        Some("teams-review-1.0") => Ok(true),
        _ => Err("EXPLICIT_LOCAL_TEAMS_READER_REQUIRED".into()),
    }
}
pub fn enabled() -> Result<bool> {
    match env::var("VERAXIV_LOCAL_TEAMS_READER") {
        Ok(value) => enabled_value(Some(&value)),
        Err(env::VarError::NotPresent) => enabled_value(None),
        Err(_) => Err("EXPLICIT_LOCAL_TEAMS_READER_REQUIRED".into()),
    }
}
pub fn profile(raw: &[u8]) -> Result<veraxiv_crypto::runtime_configuration::RuntimeProfile> {
    use veraxiv_crypto::runtime_configuration::{Category, Implementation, parse_catalog};
    let mut profiles = parse_catalog(raw, "tenant-local").map_err(|_| INVALID)?;
    let index = profiles
        .iter()
        .position(|p| p.profile_id == PROFILE)
        .ok_or(INVALID)?;
    let selected = profiles.remove(index);
    if selected.runtime_identity != PRINCIPAL
        || selected.category != Category::ApprovalChannel
        || selected.implementation != Implementation::TeamsApprovalDelivery
    {
        return Err(INVALID.into());
    }
    Ok(selected)
}
pub fn require_admission(identity: &Value) -> Result<()> {
    if !identity["workload_uids"]
        .as_array()
        .is_some_and(|uids| uids.contains(&json!(UID)))
    {
        return Err("LOCAL_TEAMS_READER_ADMISSION_REQUIRED".into());
    }
    Ok(())
}
pub fn configuration(
    profile: &veraxiv_crypto::runtime_configuration::RuntimeProfile,
    enrollment: &Value,
) -> Result<Value> {
    let selected = self::profile(&serde_json::to_vec(
        &json!({"tenant_id":"tenant-local","profiles":[profile]}),
    )?)?;
    if enrollment["tenant_id"] != "tenant-local"
        || enrollment["principal"]["principal_id"] != PRINCIPAL
        || enrollment["instance"]["principal_id"] != PRINCIPAL
    {
        return Err(INVALID.into());
    }
    let instance = required(&enrollment["instance"], "instance_id")?;
    if !identifier(instance) {
        return Err(INVALID.into());
    }
    Ok(
        json!({"schema_version":"1.0","tenant_id":"tenant-local","profile_id":PROFILE,"profile_digest":selected.digest()?,"principal_id":PRINCIPAL,"instance_id":instance,
        "managed_target_reference":selected.managed_target_reference,"credential_references":selected.allowed_credential_references,
        "trust_path":"/run/teams-reader-config/runtime-trust.json","reviewer_trust_path":"/run/teams-reader-config/channel-reviewers-trust.json",
        "assertion_source":{"binary":"/usr/local/bin/veraxiv-assertion-query","socketPath":"/run/local-teams-issuer/issuer.sock","peerUid":ISSUER_UID,"socketGid":BROKER_GROUP},
        "identity_source":{"binary":"/usr/local/bin/veraxiv-runtime-configuration-query","socketPath":"/run/identity-workload/workload.sock","peerUid":IDENTITY_UID,"socketGid":WORKLOAD_GID},
        "gateway_socket":"/run/gateway-workload/gateway.sock","gateway_peer_uid":execution::GATEWAY_UID,"gateway_socket_gid":21011}),
    )
}
pub fn stage(
    profile: &veraxiv_crypto::runtime_configuration::RuntimeProfile,
    enrollment: &Value,
) -> Result<()> {
    let value = configuration(profile, enrollment)?;
    let roots = read_json(
        "/run/identity-config/runtime-configuration-trust.json",
        IDENTITY_UID,
    )?;
    // Managed Teams dispatch always requires purpose-specific reviewer roots.
    let reviewer_roots = read_json(
        "/run/identity-config/channel-reviewers-trust.json",
        IDENTITY_UID,
    )?;
    veraxiv_crypto::approval_channel_binding_witness::parse_trust(
        &serde_json::to_vec(&reviewer_roots)?,
        "tenant-local",
    )
    .map_err(|_| "CHANNEL_REVIEWER_ROOT_INVALID")?;
    directory("/run/teams-reader-config", UID, UID, 0o700)?;
    write_json(
        "/run/teams-reader-config/runtime-trust.json",
        &roots,
        UID,
        UID,
        true,
    )?;
    write_json(
        "/run/teams-reader-config/channel-reviewers-trust.json",
        &reviewer_roots,
        UID,
        UID,
        true,
    )?;
    write_json(
        "/run/teams-reader-config/identity.json",
        &value,
        UID,
        UID,
        true,
    )
}
pub fn configure_gateway(gateway: &mut Value) -> Result<()> {
    if gateway["tenant_id"] != "tenant-local" || gateway["organization_id"] != "org-local" {
        return Err(INVALID.into());
    }
    let uids = gateway["allowed_uids"].as_array_mut().ok_or(INVALID)?;
    if !uids.contains(&json!(UID)) {
        uids.push(json!(UID));
    }
    if gateway.get("approval_delivery_principal_ids").is_none() {
        gateway["approval_delivery_principal_ids"] = json!([]);
    }
    let readers = gateway["approval_delivery_principal_ids"]
        .as_array_mut()
        .ok_or(INVALID)?;
    if !readers.contains(&json!(PRINCIPAL)) {
        readers.push(json!(PRINCIPAL));
    }
    Ok(())
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}
fn guid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}
pub fn reference(raw: &[u8], tenant: &str) -> Result<String> {
    if raw.len() > 8192 || !identifier(tenant) {
        return Err(INVALID.into());
    }
    let value = veraxiv_crypto::parse(raw).map_err(|_| INVALID)?;
    let fields = value.as_object().ok_or(INVALID)?;
    let names = [
        "schema_version",
        "provider",
        "tenant_id",
        "teams_tenant_id",
        "app_id",
        "bot_id",
        "conversation_id",
        "service_url",
        "console_url",
    ];
    if fields.len() != names.len()
        || names
            .iter()
            .any(|name| !fields.get(*name).is_some_and(Value::is_string))
        || value["schema_version"] != "1.0"
        || value["provider"] != "teams"
        || value["tenant_id"] != tenant
    {
        return Err(INVALID.into());
    }
    let microsoft = required(&value, "teams_tenant_id")?;
    let app = required(&value, "app_id")?;
    let conversation = required(&value, "conversation_id")?;
    let console = required(&value, "console_url")?;
    let parsed = url::Url::parse(console).map_err(|_| INVALID)?;
    if !guid(microsoft)
        || !guid(app)
        || value["bot_id"] != format!("28:{app}")
        || conversation.is_empty()
        || conversation.len() > 1024
        || !conversation.as_bytes()[0].is_ascii_alphanumeric()
        || !conversation
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:@;=+,-".contains(&b))
        || value["service_url"] != "https://smba.trafficmanager.net/teams/"
        || console.len() > 2048
        || parsed.as_str() != console
        || parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.host_str().is_none_or(|host| {
            host.is_empty()
                || !host.as_bytes()[0].is_ascii_alphanumeric()
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        })
        || !console
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:/_~@%".contains(&b))
    {
        return Err(INVALID.into());
    }
    let canonical = veraxiv_crypto::canonicalize_value(&value).map_err(|_| INVALID)?;
    let digest = veraxiv_crypto::raw_digest(&canonical);
    Ok(format!(
        "teams-review-{}",
        digest.strip_prefix("sha256:").ok_or(INVALID)?
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn vector() -> Value {
        serde_json::from_slice(include_bytes!(
            "../../../tests/product/fixtures/teams-destination-reference.json"
        ))
        .unwrap()
    }
    fn check(v: &Value) -> Result<String> {
        reference(&serde_json::to_vec(v)?, "tenant-a")
    }
    #[test]
    fn teams_reference_matches_independent_typescript_canonical_vector() {
        let v = vector();
        assert_eq!(
            check(&v["metadata"]).unwrap(),
            v["reference"].as_str().unwrap()
        );
    }
    #[test]
    fn teams_reference_changes_for_each_owned_destination() {
        let v = vector();
        let metadata = &v["metadata"];
        let original = check(metadata).unwrap();
        for (field, value) in [
            ("teams_tenant_id", "22222222-2222-3333-4444-555555555555"),
            ("conversation_id", "19:other@thread.v2"),
            ("console_url", "https://console.example.invalid/other"),
        ] {
            let mut changed = metadata.clone();
            changed[field] = json!(value);
            assert_ne!(check(&changed).unwrap(), original);
        }
        let mut other = metadata.clone();
        other["app_id"] = json!("66666666-4444-3333-2222-111111111111");
        other["bot_id"] = json!("28:66666666-4444-3333-2222-111111111111");
        assert_ne!(check(&other).unwrap(), original);
    }
    #[test]
    fn teams_reference_rejects_foreign_tenant_secret_and_authority_fields() {
        let v = vector();
        for field in [
            "access_token",
            "action_secret",
            "credential_file",
            "permission",
        ] {
            let mut changed = v["metadata"].clone();
            changed[field] = json!("injected");
            assert!(check(&changed).is_err());
        }
        assert!(reference(&serde_json::to_vec(&v["metadata"]).unwrap(), "tenant-b").is_err());
    }
    #[test]
    fn teams_reference_rejects_malformed_bot_identifiers_and_conversations() {
        let v = vector();
        for (field, value) in [
            ("teams_tenant_id", "not-a-guid"),
            ("bot_id", "28:other"),
            ("conversation_id", "19:other/../channel"),
            ("conversation_id", "19:other\r\nheader"),
        ] {
            let mut changed = v["metadata"].clone();
            changed[field] = json!(value);
            assert!(check(&changed).is_err());
        }
        let mut changed = v["metadata"].clone();
        changed["conversation_id"] = json!("x".repeat(1025));
        assert!(check(&changed).is_err());
    }
    #[test]
    fn teams_reference_rejects_wrong_host_noncanonical_urls_and_duplicate_json() {
        let v = vector();
        for (field, value) in [
            ("service_url", "https://attacker.invalid/"),
            ("service_url", "https://smba.trafficmanager.net/teams"),
            (
                "console_url",
                "https://user:pass@console.example.invalid/console",
            ),
            (
                "console_url",
                "https://console.example.invalid/a/../console",
            ),
            (
                "console_url",
                "https://console.example.invalid/console?hidden=true",
            ),
        ] {
            let mut changed = v["metadata"].clone();
            changed[field] = json!(value);
            assert!(check(&changed).is_err());
        }
        let raw = serde_json::to_string(&v["metadata"])
            .unwrap()
            .replace("\"tenant_id\":", "\"tenant_id\":\"other\",\"tenant_id\":");
        assert!(reference(raw.as_bytes(), "tenant-a").is_err());
        assert!(reference(&vec![b' '; 8193], "tenant-a").is_err());
    }
}

#[cfg(test)]
mod reader_tests {
    use super::*;
    fn installed() -> Value {
        json!({"schema_version":"1.0","tenant_id":"tenant-local","profile_id":PROFILE,"category":"APPROVAL_CHANNEL","implementation":"TEAMS_APPROVAL_DELIVERY","runtime_identity":PRINCIPAL,"managed_target_reference":format!("teams-review-{}","a".repeat(64)),"provider_id":null,"provider_model":null,"provider_version":null,"allowed_credential_references":["teams-token-v1"],"allow_no_credential":false})
    }
    fn catalog(p: &Value) -> Vec<u8> {
        serde_json::to_vec(&json!({"tenant_id":"tenant-local","profiles":[p]})).unwrap()
    }
    fn enrollment() -> Value {
        json!({"tenant_id":"tenant-local","principal":{"principal_id":PRINCIPAL},"instance":{"principal_id":PRINCIPAL,"instance_id":"owned-instance"}})
    }
    #[test]
    fn teams_reader_requires_explicit_exact_opt_in() {
        assert!(!enabled_value(None).unwrap());
        assert!(enabled_value(Some("teams-review-1.0")).unwrap());
        for value in ["", "true", "slack-review-1.0", "1"] {
            assert!(enabled_value(Some(value)).is_err());
        }
    }
    #[test]
    fn teams_reader_projects_public_identity_profile_and_fixed_checked_clients_only() {
        let p = profile(&catalog(&installed())).unwrap();
        let c = configuration(&p, &enrollment()).unwrap();
        assert_eq!(c["profile_digest"], p.digest().unwrap());
        assert_eq!(c["principal_id"], PRINCIPAL);
        assert_eq!(c["assertion_source"]["socketGid"], BROKER_GROUP);
        assert_eq!(
            c["assertion_source"]["socketPath"],
            "/run/local-teams-issuer/issuer.sock"
        );
        for field in [
            "access_token",
            "action_secret",
            "credential_file",
            "enabled",
            "grant",
            "scope",
        ] {
            assert!(c.get(field).is_none());
        }
    }
    #[test]
    fn teams_reader_requires_its_own_tenant_principal_and_instance() {
        let p = profile(&catalog(&installed())).unwrap();
        for mutate in [0, 1, 2, 3] {
            let mut e = enrollment();
            match mutate {
                0 => e["tenant_id"] = json!("other"),
                1 => e["principal"]["principal_id"] = json!("local-slack-runtime"),
                2 => e["instance"]["principal_id"] = json!("other"),
                _ => e["instance"]["instance_id"] = json!("../other"),
            };
            assert!(configuration(&p, &e).is_err());
        }
    }
    #[test]
    fn teams_reader_cannot_use_slack_or_another_runtime_profile() {
        for (field, value) in [
            ("profile_id", "other"),
            ("runtime_identity", "local-slack-runtime"),
            ("category", "TARGET_ADAPTER"),
            ("implementation", "SLACK_APPROVAL_DELIVERY"),
            ("tenant_id", "other"),
        ] {
            let mut p = installed();
            p[field] = json!(value);
            assert!(profile(&catalog(&p)).is_err());
        }
    }
    #[test]
    fn teams_reader_kernel_admission_is_explicit_and_does_not_inherit_another_uid() {
        for identity in [json!({}), json!({"workload_uids":[0,21003,21059]})] {
            assert!(require_admission(&identity).is_err());
        }
        assert!(require_admission(&json!({"workload_uids":[UID]})).is_ok());
    }
    #[test]
    fn teams_reader_gateway_scope_is_narrow_repeatable_and_preserves_existing_authority() {
        let mut g = json!({"tenant_id":"tenant-local","organization_id":"org-local","allowed_uids":[21003],"approval_delivery_principal_ids":["existing"],"evaluation":{"risk_tier":"R4"},"approval":{"issuer":"https://original.invalid"},"azure_target":{"account":"owned"}});
        let original = g.clone();
        configure_gateway(&mut g).unwrap();
        configure_gateway(&mut g).unwrap();
        assert_eq!(g["allowed_uids"], json!([21003, UID]));
        assert_eq!(
            g["approval_delivery_principal_ids"],
            json!(["existing", PRINCIPAL])
        );
        for field in ["evaluation", "approval", "azure_target"] {
            assert_eq!(g[field], original[field]);
        }
        g["tenant_id"] = json!("other");
        assert!(configure_gateway(&mut g).is_err());
    }
}
