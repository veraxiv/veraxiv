//! Explicit local grantless channel reader. No credentials, desired enable,
//! provider worker or action/delegation authority is installed here.
use super::*;
use veraxiv_crypto::runtime_configuration::{Category, Implementation, RuntimeProfile};
pub const UID: u32 = 21059;
pub const BROKER_GROUP: u32 = 21060;
pub const PROFILE: &str = "local-slack-review";
pub const PRINCIPAL: &str = "local-slack-runtime";
const INVALID: &str = "LOCAL_SLACK_READER_PROFILE_INVALID";
pub fn enabled() -> Result<bool> {
    match env::var("VERAXIV_LOCAL_SLACK_READER") {
        Err(env::VarError::NotPresent) => Ok(false),
        Ok(value) if value == "slack-review-1.0" => Ok(true),
        _ => Err("EXPLICIT_LOCAL_SLACK_READER_REQUIRED".into()),
    }
}
pub fn profile(raw: &[u8]) -> Result<RuntimeProfile> {
    let mut profiles = veraxiv_crypto::runtime_configuration::parse_catalog(raw, "tenant-local")
        .map_err(|_| INVALID)?;
    let index = profiles
        .iter()
        .position(|p| p.profile_id == PROFILE)
        .ok_or(INVALID)?;
    let profile = profiles.remove(index);
    if profile.runtime_identity != PRINCIPAL
        || profile.category != Category::ApprovalChannel
        || profile.implementation != Implementation::SlackApprovalDelivery
    {
        return Err(INVALID.into());
    }
    Ok(profile)
}
pub fn require_admission(identity: &Value) -> Result<()> {
    if !identity["workload_uids"]
        .as_array()
        .is_some_and(|rows| rows.contains(&json!(UID)))
    {
        return Err("LOCAL_SLACK_READER_ADMISSION_REQUIRED".into());
    }
    Ok(())
}
pub fn configuration(profile: &RuntimeProfile, enrollment: &Value) -> Result<Value> {
    profile.validate().map_err(|_| INVALID)?;
    if profile.profile_id != PROFILE
        || profile.tenant_id != "tenant-local"
        || profile.runtime_identity != PRINCIPAL
        || profile.category != Category::ApprovalChannel
        || profile.implementation != Implementation::SlackApprovalDelivery
        || enrollment["tenant_id"] != "tenant-local"
        || enrollment["principal"]["principal_id"] != PRINCIPAL
        || enrollment["instance"]["principal_id"] != PRINCIPAL
    {
        return Err(INVALID.into());
    }
    let instance = required(&enrollment["instance"], "instance_id")?;
    veraxiv_contracts::validate_against_schema(&json!({"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]*$"}),&json!(instance)).map_err(|_|INVALID)?;
    Ok(
        json!({"schema_version":"1.0","tenant_id":"tenant-local","profile_id":PROFILE,"profile_digest":profile.digest().map_err(|_|INVALID)?,"principal_id":PRINCIPAL,"instance_id":instance,
  "managed_target_reference":profile.managed_target_reference,"credential_references":profile.allowed_credential_references,
  "trust_path":"/run/slack-reader-config/runtime-trust.json",
  "assertion_source":{"binary":"/usr/local/bin/veraxiv-assertion-query","socketPath":"/run/local-slack-issuer/issuer.sock","peerUid":ISSUER_UID,"socketGid":BROKER_GROUP},
  "identity_source":{"binary":"/usr/local/bin/veraxiv-runtime-configuration-query","socketPath":"/run/identity-workload/workload.sock","peerUid":IDENTITY_UID,"socketGid":WORKLOAD_GID},
  "gateway_socket":"/run/gateway-workload/gateway.sock","gateway_peer_uid":execution::GATEWAY_UID,"gateway_socket_gid":21011}),
    )
}
pub fn stage(profile: &RuntimeProfile, enrollment: &Value) -> Result<()> {
    let value = configuration(profile, enrollment)?;
    let roots = read_json(
        "/run/identity-config/runtime-configuration-trust.json",
        IDENTITY_UID,
    )?;
    directory("/run/slack-reader-config", UID, UID, 0o700)?;
    write_json(
        "/run/slack-reader-config/runtime-trust.json",
        &roots,
        UID,
        UID,
        true,
    )?;
    // Optional purpose-specific public roots only. Never stage the native seed.
    stage_reviewer_roots(
        "/run/identity-config/channel-reviewers-trust.json",
        "/run/slack-reader-config/channel-reviewers-trust.json",
        IDENTITY_UID,
        UID,
        UID,
    )?;
    write_json(
        "/run/slack-reader-config/identity.json",
        &value,
        UID,
        UID,
        true,
    )
}
fn stage_reviewer_roots(source: &str, target: &str, owner: u32, uid: u32, gid: u32) -> Result<()> {
    match fs::symlink_metadata(source) {
        Ok(_) => {
            let roots = read_json(source, owner)?;
            veraxiv_crypto::approval_channel_binding_witness::parse_trust(
                &serde_json::to_vec(&roots)?,
                "tenant-local",
            )
            .map_err(|_| "CHANNEL_REVIEWER_ROOT_INVALID")?;
            write_json(target, &roots, uid, gid, true)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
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
#[cfg(test)]
mod tests {
    use super::*;
    struct RootsFixture {
        root: std::path::PathBuf,
        source: String,
        target: String,
        uid: u32,
        gid: u32,
    }
    impl RootsFixture {
        fn new() -> Self {
            let root = env::temp_dir().join(format!(
                "veraxiv-reviewer-projection-{}",
                identifier().unwrap()
            ));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            Self {
                source: root.join("roots.json").to_str().unwrap().into(),
                target: root.join("projected.json").to_str().unwrap().into(),
                root,
                uid: unsafe { libc::geteuid() },
                gid: unsafe { libc::getegid() },
            }
        }
        fn roots(&self) -> Value {
            let now = Utc::now().timestamp();
            json!({"tenant_id":"tenant-local","p256_enabled":false,"keys":[{"tenant_id":"tenant-local","issuer":"owned-reviewer-root","kind":"approval-channel-reviewer-change","key_id":"owned-key","algorithm":"Ed25519","public_key":URL_SAFE_NO_PAD.encode(ed25519_dalek::SigningKey::from_bytes(&[7;32]).verifying_key().as_bytes()),"not_before":timestamp(now-60).unwrap(),"not_after":timestamp(now+300).unwrap(),"retired_at":null,"invalid_from":null,"entire_history_invalid":false}]})
        }
        fn write(&self, roots: &Value) {
            write_json(&self.source, roots, self.uid, self.gid, false).unwrap();
        }
        fn stage(&self) -> Result<()> {
            stage_reviewer_roots(&self.source, &self.target, self.uid, self.uid, self.gid)
        }
    }
    impl Drop for RootsFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
    #[test]
    fn reviewer_projection_absent_opt_in_creates_no_file() {
        let f = RootsFixture::new();
        f.stage().unwrap();
        assert!(!Path::new(&f.target).exists());
    }
    #[test]
    fn reviewer_projection_copies_only_public_roots_and_is_repeatable() {
        let f = RootsFixture::new();
        let roots = f.roots();
        f.write(&roots);
        f.stage().unwrap();
        f.stage().unwrap();
        assert_eq!(read_json(&f.target, f.uid).unwrap(), roots);
        assert_eq!(
            fs::metadata(&f.target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(
            !fs::read_to_string(&f.target)
                .unwrap()
                .contains("secret_path")
        );
    }
    #[test]
    fn reviewer_projection_wrong_tenant_or_purpose_cannot_replace_reader_roots() {
        for field in ["tenant_id", "kind"] {
            let f = RootsFixture::new();
            let roots = f.roots();
            f.write(&roots);
            f.stage().unwrap();
            let mut changed = roots.clone();
            changed["keys"][0][field] = json!("other");
            write_json(&f.source, &changed, f.uid, f.gid, true).unwrap();
            assert!(f.stage().is_err());
            assert_eq!(read_json(&f.target, f.uid).unwrap(), roots);
        }
    }
    #[test]
    fn reviewer_projection_refuses_unsafe_source_modes_links_and_dangling_links() {
        let f = RootsFixture::new();
        f.write(&f.roots());
        fs::set_permissions(&f.source, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(f.stage().is_err());
        let f = RootsFixture::new();
        std::os::unix::fs::symlink(f.root.join("missing"), &f.source).unwrap();
        assert!(f.stage().is_err());
        let f = RootsFixture::new();
        f.write(&f.roots());
        fs::hard_link(&f.source, f.root.join("linked")).unwrap();
        assert!(f.stage().is_err());
    }
    #[test]
    fn reviewer_projection_rejects_unsafe_destination_without_changing_source() {
        let f = RootsFixture::new();
        let roots = f.roots();
        f.write(&roots);
        std::os::unix::fs::symlink(&f.source, &f.target).unwrap();
        assert!(f.stage().is_err());
        assert_eq!(read_json(&f.source, f.uid).unwrap(), roots);
    }
    fn installed() -> Value {
        json!({"schema_version":"1.0","tenant_id":"tenant-local","profile_id":PROFILE,"category":"APPROVAL_CHANNEL","implementation":"SLACK_APPROVAL_DELIVERY","runtime_identity":PRINCIPAL,"managed_target_reference":format!("slack-review-{}","a".repeat(64)),"provider_id":null,"provider_model":null,"provider_version":null,"allowed_credential_references":["credential-a"],"allow_no_credential":false})
    }
    fn catalog(p: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({"tenant_id":"tenant-local","profiles":[p]})).unwrap()
    }
    fn enrollment() -> Value {
        json!({"tenant_id":"tenant-local","principal":{"principal_id":PRINCIPAL},"instance":{"principal_id":PRINCIPAL,"instance_id":"owned-instance"}})
    }
    #[test]
    fn exact_channel_catalog_and_configuration_have_no_credential_material() {
        let p = profile(&catalog(installed())).unwrap();
        let c = configuration(&p, &enrollment()).unwrap();
        assert_eq!(c["principal_id"], PRINCIPAL);
        assert_eq!(c["profile_digest"], p.digest().unwrap());
        for field in [
            "token",
            "secret",
            "credential_file",
            "grant",
            "scope",
            "enabled",
            "desired_witness",
        ] {
            assert!(c.get(field).is_none());
        }
    }
    #[test]
    fn missing_substituted_and_model_catalogs_refuse() {
        for (field, value) in [
            ("profile_id", json!("other")),
            ("tenant_id", json!("other")),
            ("runtime_identity", json!("local-agent-principal")),
            ("category", json!("DECISION_MODEL")),
            ("implementation", json!("AZURE_BLOB")),
        ] {
            let mut p = installed();
            p[field] = value;
            assert!(profile(&catalog(p)).is_err());
        }
    }
    #[test]
    fn current_identity_admission_is_explicit() {
        for identity in [json!({}), json!({"workload_uids":[0,21003]})] {
            assert!(require_admission(&identity).is_err());
        }
        assert!(require_admission(&json!({"workload_uids":[UID]})).is_ok());
    }
    #[test]
    fn configuration_refuses_substituted_enrollment() {
        let p = profile(&catalog(installed())).unwrap();
        for field in ["principal", "instance"] {
            let mut e = enrollment();
            e[field]["principal_id"] = json!("other");
            assert!(configuration(&p, &e).is_err());
        }
        let mut e = enrollment();
        e["tenant_id"] = json!("other");
        assert!(configuration(&p, &e).is_err());
    }
    #[test]
    fn gateway_reader_installation_preserves_existing_authority_and_is_idempotent() {
        let mut g = json!({"tenant_id":"tenant-local","organization_id":"org-local","allowed_uids":[21003],"approval_delivery_principal_ids":["existing-reader"],"evaluation":{"risk_tier":"R4"},"approval":{"issuer":"https://original.invalid"},"azure_target":{"account":"ownedaccount"}});
        let before = g.clone();
        configure_gateway(&mut g).unwrap();
        configure_gateway(&mut g).unwrap();
        for field in ["evaluation", "approval", "azure_target"] {
            assert_eq!(g[field], before[field]);
        }
        assert_eq!(g["allowed_uids"], json!([21003, UID]));
        assert_eq!(
            g["approval_delivery_principal_ids"],
            json!(["existing-reader", PRINCIPAL])
        );
        let mut wrong = g.clone();
        wrong["tenant_id"] = json!("other");
        assert!(configure_gateway(&mut wrong).is_err());
    }
}
