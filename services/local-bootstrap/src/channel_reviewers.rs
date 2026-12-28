//! Explicit local-only reviewer administration roots. No mapping, role, provider
//! installation or approval is created. Existing private material is preserved.
use super::*;
const SECRET: &str = "/run/identity-config/channel-reviewers.seed";
const TRUST: &str = "/run/identity-config/channel-reviewers-trust.json";
const PUBLIC: &str = "/run/control-config/channel-reviewers-trust.json";
struct Seed([u8; 32]);
impl Drop for Seed {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}
fn enabled(value: Option<&str>) -> Result<bool> {
    match value {
        None | Some("0") => Ok(false),
        Some("1") => Ok(true),
        _ => Err("CHANNEL_REVIEWER_OPT_IN_INVALID".into()),
    }
}
fn exists(path: &str) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn material(
    secret: &str,
    trust_path: &str,
    public_path: &str,
    owner: u32,
    group: u32,
    control_uid: u32,
    control_gid: u32,
) -> Result<Value> {
    let existing = exists(secret)?;
    if existing != exists(trust_path)? {
        return Err("CHANNEL_REVIEWER_MATERIAL_INCOMPLETE_RESTORE_REQUIRED".into());
    }
    let (seed, trust) = if existing {
        let mut raw = owned(Path::new(secret), owner)?;
        if raw.len() != 32 {
            raw.fill(0);
            return Err("CHANNEL_REVIEWER_SEED_INVALID".into());
        }
        let mut seed = Seed([0; 32]);
        seed.0.copy_from_slice(&raw);
        raw.fill(0);
        (seed, read_json(trust_path, owner)?)
    } else {
        let mut seed = Seed([0; 32]);
        getrandom::getrandom(&mut seed.0).map_err(|_| "RANDOM_UNAVAILABLE")?;
        let now = Utc::now().timestamp();
        let trust = json!({"tenant_id":"tenant-local","p256_enabled":false,"keys":[{
            "tenant_id":"tenant-local","issuer":"veraxiv-local-channel-reviewers","kind":"approval-channel-reviewer-change","key_id":identifier()?,
            "algorithm":"Ed25519","public_key":URL_SAFE_NO_PAD.encode(ed25519_dalek::SigningKey::from_bytes(&seed.0).verifying_key().as_bytes()),
            "not_before":timestamp(now)?,"not_after":timestamp(now+31_536_000)?,"retired_at":null,"invalid_from":null,"entire_history_invalid":false}]});
        write_private(secret, &seed.0, owner, group, false)?;
        write_json(trust_path, &trust, owner, group, false)?;
        (seed, trust)
    };
    let (keys, p256) = veraxiv_crypto::approval_channel_binding_witness::parse_trust(
        &serde_json::to_vec(&trust)?,
        "tenant-local",
    )
    .map_err(|_| "CHANNEL_REVIEWER_ROOT_INVALID")?;
    if p256 {
        return Err("CHANNEL_REVIEWER_LOCAL_CURVE_INVALID".into());
    }
    let public = ed25519_dalek::SigningKey::from_bytes(&seed.0).verifying_key();
    let matching: Vec<_> = keys
        .iter()
        .filter(|key| {
            key.algorithm == veraxiv_crypto::Algorithm::Ed25519
                && key.public_key.as_slice() == public.as_bytes()
        })
        .collect();
    if matching.len() != 1 {
        return Err("CHANNEL_REVIEWER_KEY_SCOPE_MISMATCH".into());
    }
    let key = matching[0];
    veraxiv_crypto::signing::validate_witness_signing_key(key, Utc::now(), false)
        .map_err(|_| "CHANNEL_REVIEWER_KEY_NOT_CURRENT")?;
    write_json(public_path, &trust, control_uid, control_gid, true)?;
    Ok(
        json!({"tenant_id":"tenant-local","trust_path":trust_path,"secret_path":secret,"issuer":key.issuer,"key_id":key.key_id}),
    )
}

pub fn initialize(control_uid: u32, control_gid: u32) -> Result<Option<Value>> {
    let flag = match env::var("VERAXIV_LOCAL_CHANNEL_REVIEWERS") {
        Ok(value) => Some(value),
        Err(env::VarError::NotPresent) => None,
        Err(_) => return Err("CHANNEL_REVIEWER_OPT_IN_INVALID".into()),
    };
    if !enabled(flag.as_deref())? {
        return Ok(None);
    }
    Ok(Some(material(
        SECRET,
        TRUST,
        PUBLIC,
        IDENTITY_UID,
        IDENTITY_UID,
        control_uid,
        control_gid,
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture {
        root: std::path::PathBuf,
        secret: String,
        trust: String,
        public: String,
        uid: u32,
        gid: u32,
    }
    impl Fixture {
        fn new() -> Self {
            let root = env::temp_dir().join(format!(
                "veraxiv-reviewer-material-{}",
                identifier().unwrap()
            ));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            Self {
                secret: root.join("seed").to_str().unwrap().into(),
                trust: root.join("trust").to_str().unwrap().into(),
                public: root.join("public").to_str().unwrap().into(),
                root,
                uid: unsafe { libc::geteuid() },
                gid: unsafe { libc::getegid() },
            }
        }
        fn initialize(&self) -> Result<Value> {
            material(
                &self.secret,
                &self.trust,
                &self.public,
                self.uid,
                self.gid,
                self.uid,
                self.gid,
            )
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
    #[test]
    fn channel_reviewers_explicit_opt_in_refuses_unknown_values() {
        assert!(!enabled(None).unwrap());
        assert!(!enabled(Some("0")).unwrap());
        assert!(enabled(Some("1")).unwrap());
        for value in ["", "true", "yes", "2"] {
            assert!(enabled(Some(value)).is_err());
        }
    }
    #[test]
    fn channel_reviewers_create_separate_private_seed_and_public_projection_then_preserve() {
        let f = Fixture::new();
        let entry = f.initialize().unwrap();
        let seed = owned(Path::new(&f.secret), f.uid).unwrap();
        let roots = owned(Path::new(&f.trust), f.uid).unwrap();
        assert_eq!(seed.len(), 32);
        assert_eq!(owned(Path::new(&f.public), f.uid).unwrap(), roots);
        assert_eq!(entry["tenant_id"], "tenant-local");
        assert_eq!(entry.as_object().unwrap().len(), 5);
        let repeated = f.initialize().unwrap();
        assert_eq!(repeated, entry);
        assert_eq!(owned(Path::new(&f.secret), f.uid).unwrap(), seed);
        assert_eq!(owned(Path::new(&f.trust), f.uid).unwrap(), roots);
        assert!(
            !serde_json::to_string(&entry)
                .unwrap()
                .contains(&URL_SAFE_NO_PAD.encode(seed))
        );
    }
    #[test]
    fn channel_reviewers_partial_material_requires_restore_without_replacement() {
        let f = Fixture::new();
        write_private(&f.secret, &[7; 32], f.uid, f.gid, false).unwrap();
        assert!(f.initialize().is_err());
        assert_eq!(owned(Path::new(&f.secret), f.uid).unwrap(), [7; 32]);
        assert!(!Path::new(&f.trust).exists());
        let f = Fixture::new();
        write_json(&f.trust, &json!({}), f.uid, f.gid, false).unwrap();
        assert!(f.initialize().is_err());
        assert!(!Path::new(&f.secret).exists());
    }
    #[test]
    fn channel_reviewers_mismatched_seed_or_purpose_refuses_and_preserves_material() {
        let f = Fixture::new();
        f.initialize().unwrap();
        write_private(&f.secret, &[8; 32], f.uid, f.gid, true).unwrap();
        assert!(f.initialize().is_err());
        assert_eq!(owned(Path::new(&f.secret), f.uid).unwrap(), [8; 32]);
        let f = Fixture::new();
        f.initialize().unwrap();
        let mut roots = read_json(&f.trust, f.uid).unwrap();
        roots["keys"][0]["kind"] = json!("console-access-change");
        write_json(&f.trust, &roots, f.uid, f.gid, true).unwrap();
        assert!(f.initialize().is_err());
        assert_eq!(read_json(&f.trust, f.uid).unwrap(), roots);
    }
    #[test]
    fn channel_reviewers_unsafe_links_modes_and_dangling_material_are_not_overwritten() {
        let f = Fixture::new();
        f.initialize().unwrap();
        fs::set_permissions(&f.secret, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(f.initialize().is_err());
        let f = Fixture::new();
        std::os::unix::fs::symlink(f.root.join("absent"), &f.secret).unwrap();
        assert!(f.initialize().is_err());
        assert!(
            fs::symlink_metadata(&f.secret)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let f = Fixture::new();
        f.initialize().unwrap();
        fs::hard_link(&f.secret, f.root.join("linked")).unwrap();
        assert!(f.initialize().is_err());
    }
    #[test]
    fn channel_reviewers_retired_root_refuses_without_regeneration_or_public_replacement() {
        let f = Fixture::new();
        f.initialize().unwrap();
        let seed = owned(Path::new(&f.secret), f.uid).unwrap();
        let projection = owned(Path::new(&f.public), f.uid).unwrap();
        let mut roots = read_json(&f.trust, f.uid).unwrap();
        roots["keys"][0]["retired_at"] = json!(timestamp(Utc::now().timestamp()).unwrap());
        write_json(&f.trust, &roots, f.uid, f.gid, true).unwrap();
        assert!(f.initialize().is_err());
        assert_eq!(owned(Path::new(&f.secret), f.uid).unwrap(), seed);
        assert_eq!(owned(Path::new(&f.public), f.uid).unwrap(), projection);
    }
}
