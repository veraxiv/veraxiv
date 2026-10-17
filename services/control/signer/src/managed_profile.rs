//! Closed private operator custody profiles; request bodies cannot define trust.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use p256::ecdsa::VerifyingKey;
use serde::Deserialize;
use std::{
    collections::HashSet,
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use veraxiv_crypto::{Algorithm, TrustedKey};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedProfile {
    schema_version: String,
    pub tenant_id: String,
    pub issuer: String,
    pub region: String,
    pub p256_enabled: bool,
    keys: Vec<ManagedKey>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedKey {
    pub kind: String,
    pub key_id: String,
    pub key_arn: String,
    public_key: String,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    retired_at: Option<DateTime<Utc>>,
    invalid_from: Option<DateTime<Utc>>,
    entire_history_invalid: bool,
}
pub struct ProfilePinnedBackend {
    path:std::path::PathBuf,
    expected:TrustedKey,
    region:String,
    arn:String,
    inner:Box<dyn veraxiv_crypto::signing::P256SigningBackend>,
}
impl ProfilePinnedBackend {
    fn current(&self)->veraxiv_crypto::Result<()> {
        let profile=ManagedProfile::read(&self.path).map_err(|_|veraxiv_crypto::Error::Key)?;
        let key=profile.matching_key(&self.expected,Utc::now()).map_err(|_|veraxiv_crypto::Error::Key)?;
        if profile.region!=self.region || key.key_arn!=self.arn {return Err(veraxiv_crypto::Error::Key);}
        Ok(())
    }
}
impl veraxiv_crypto::signing::P256SigningBackend for ProfilePinnedBackend {
    fn sign_digest(&self,digest:[u8;32])->veraxiv_crypto::Result<Vec<u8>> {
        self.current()?;
        let signature=self.inner.sign_digest(digest)?;
        self.current()?;
        Ok(signature)
    }
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}
impl ManagedProfile {
    /// Current match against independently provisioned public trust. This is
    /// configuration admission only; it neither signs nor grants authority.
    pub fn validate_expected(&self, expected:&TrustedKey, now:DateTime<Utc>)->Result<(),&'static str>{
        self.matching_key(expected,now).map(|_|())
    }
    /// Private profile continuity for typed administrative witnesses. Public
    /// history is independently supplied; no backend response creates trust.
    pub fn pinned_backend(path:&Path,expected:&TrustedKey,now:DateTime<Utc>)->Result<ProfilePinnedBackend,&'static str> {
        let profile=Self::read(path)?;
        let selected=profile.matching_key(expected,now)?;
        let arn=selected.key_arn.clone();
        let inner=profile.backend(expected,now)?;
        Ok(ProfilePinnedBackend{path:path.to_path_buf(),expected:expected.clone(),region:profile.region,arn,inner:Box::new(inner)})
    }
    pub fn read(path: &Path) -> Result<Self, &'static str> {
        if !path.is_absolute()
            || std::fs::canonicalize(path).map_err(|_| "CUSTODY_CONFIG_UNAVAILABLE")? != path
        {
            return Err("CUSTODY_CONFIG_UNAVAILABLE");
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| "CUSTODY_CONFIG_UNAVAILABLE")?;
        let meta = file.metadata().map_err(|_| "CUSTODY_CONFIG_UNAVAILABLE")?;
        if !meta.is_file()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o777 != 0o600
            || meta.nlink() != 1
            || meta.len() < 2
            || meta.len() > 65536
        {
            return Err("CUSTODY_CONFIG_PERMISSIONS");
        }
        let mut bytes = Vec::new();
        file.take(65537)
            .read_to_end(&mut bytes)
            .map_err(|_| "CUSTODY_CONFIG_UNAVAILABLE")?;
        if bytes.len() > 65536 {
            return Err("CUSTODY_CONFIG_LIMIT");
        }
        let profile: Self = serde_json::from_value(
            veraxiv_crypto::parse(&bytes).map_err(|_| "CUSTODY_CONFIG_INVALID")?,
        )
        .map_err(|_| "CUSTODY_CONFIG_INVALID")?;
        profile.validate()?;
        Ok(profile)
    }
    fn validate(&self) -> Result<(), &'static str> {
        if self.schema_version != "1.0"
            || !self.p256_enabled
            || !identifier(&self.tenant_id)
            || !identifier(&self.issuer)
            || self.region.is_empty()
            || self.region.len() > 32
            || !self
                .region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || self.keys.is_empty()
            || self.keys.len() > 64
        {
            return Err("CUSTODY_CONFIG_INVALID");
        }
        let mut ids = HashSet::new();
        let mut arns = HashSet::new();
        let mut public = HashSet::new();
        let mut history = Vec::new();
        for key in &self.keys {
            if key.kind != self.keys[0].kind {
                return Err("CUSTODY_PURPOSE_MIXED");
            }
            if !identifier(&key.key_id) || !ids.insert(&key.key_id) || !arns.insert(&key.key_arn) {
                return Err("CUSTODY_KEY_REUSE");
            }
            let parts: Vec<_> = key.key_arn.split(':').collect();
            if parts.len() != 6
                || parts[0] != "arn"
                || !["aws", "aws-cn", "aws-us-gov"].contains(&parts[1])
                || parts[2] != "kms"
                || parts[3] != self.region
                || parts[4].len() != 12
                || !parts[4].bytes().all(|b| b.is_ascii_digit())
            {
                return Err("CUSTODY_KEY_INVALID");
            }
            let id = parts[5].strip_prefix("key/").ok_or("CUSTODY_KEY_INVALID")?;
            if id.len() != 36
                || !id.bytes().enumerate().all(|(i, b)| {
                    if [8, 13, 18, 23].contains(&i) {
                        b == b'-'
                    } else {
                        b.is_ascii_hexdigit()
                    }
                })
            {
                return Err("CUSTODY_KEY_INVALID");
            }
            if [
                Some(key.not_before),
                Some(key.not_after),
                key.retired_at,
                key.invalid_from,
            ]
            .into_iter()
            .flatten()
            .any(|at| at.timestamp_subsec_nanos() % 1_000_000 != 0)
            {
                return Err("CUSTODY_HISTORY_INVALID");
            }
            let trusted = self.trusted(key)?;
            if !public.insert(trusted.public_key.clone()) {
                return Err("CUSTODY_KEY_REUSE");
            }
            history.push(trusted);
        }
        if veraxiv_crypto::KINDS.contains(&self.keys[0].kind.as_str()) {
            veraxiv_crypto::validate_history(&history).map_err(|_| "CUSTODY_HISTORY_INVALID")
        } else {
            for key in &history {veraxiv_crypto::signing::validate_witness_key(key,self.p256_enabled).map_err(|_| "CUSTODY_HISTORY_INVALID")?;}
            Ok(())
        }
    }
    pub fn trusted(&self, key: &ManagedKey) -> Result<TrustedKey, &'static str> {
        let bytes = URL_SAFE_NO_PAD
            .decode(&key.public_key)
            .map_err(|_| "CUSTODY_KEY_INVALID")?;
        if URL_SAFE_NO_PAD.encode(&bytes) != key.public_key {
            return Err("CUSTODY_KEY_INVALID");
        }
        let public = VerifyingKey::from_sec1_bytes(&bytes)
            .map_err(|_| "CUSTODY_KEY_INVALID")?
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        Ok(TrustedKey {
            tenant_id: self.tenant_id.clone(),
            issuer: self.issuer.clone(),
            kind: key.kind.clone(),
            key_id: key.key_id.clone(),
            algorithm: Algorithm::P256,
            public_key: public,
            not_before: key.not_before,
            not_after: key.not_after,
            retired_at: key.retired_at,
            invalid_from: key.invalid_from,
            entire_history_invalid: key.entire_history_invalid,
        })
    }
    pub fn select(
        &self,
        kind: &str,
        key_id: &str,
        now: DateTime<Utc>,
    ) -> Result<&ManagedKey, &'static str> {
        self.validate()?;
        let key = self
            .keys
            .iter()
            .find(|key| key.kind == kind && key.key_id == key_id)
            .ok_or("CUSTODY_KEY_NOT_CONFIGURED")?;
        if key.entire_history_invalid
            || now < key.not_before
            || now >= key.not_after
            || key.retired_at.is_some_and(|at| now >= at)
            || key.invalid_from.is_some_and(|at| now >= at)
        {
            return Err("CUSTODY_KEY_INACTIVE");
        }
        Ok(key)
    }
    /// Compare every public trust/history field against a separately configured verifier root.
    pub fn matching_key(
        &self,
        expected: &TrustedKey,
        now: DateTime<Utc>,
    ) -> Result<&ManagedKey, &'static str> {
        let key = self.select(&expected.kind, &expected.key_id, now)?;
        let actual = self.trusted(key)?;
        if actual.tenant_id != expected.tenant_id
            || actual.issuer != expected.issuer
            || actual.kind != expected.kind
            || actual.key_id != expected.key_id
            || actual.algorithm != expected.algorithm
            || actual.public_key != expected.public_key
            || actual.not_before != expected.not_before
            || actual.not_after != expected.not_after
            || actual.retired_at != expected.retired_at
            || actual.invalid_from != expected.invalid_from
            || actual.entire_history_invalid != expected.entire_history_invalid
        {
            return Err("CUSTODY_TRUST_MISMATCH");
        }
        Ok(key)
    }
    pub fn signer(
        &self,
        expected: &TrustedKey,
        now: DateTime<Utc>,
    ) -> Result<
        veraxiv_crypto::signing::CheckedP256Signer<crate::aws_kms::AwsKmsP256Backend>,
        &'static str,
    > {
        let backend=self.backend(expected,now)?;
        veraxiv_crypto::signing::CheckedP256Signer::new(backend,expected.clone(),self.p256_enabled)
            .map_err(|_| "CUSTODY_KEY_INVALID")
    }
    /// Same checked private selection, for a separately typed witness signer.
    pub fn backend(&self, expected:&TrustedKey, now:DateTime<Utc>) -> Result<crate::aws_kms::AwsKmsP256Backend,&'static str> {
        let key = self.matching_key(expected, now)?;
        let client = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|_| "SIGN_RUNTIME")?
                        .block_on(crate::aws_kms::configured_client(&self.region))
                })
                .join()
                .map_err(|_| "SIGN_RUNTIME")?
        })?;
        crate::aws_kms::AwsKmsP256Backend::new(client, key.key_arn.clone()).map_err(|_| "CUSTODY_KEY_INVALID")
    }
    pub fn public_metadata(&self) -> Result<Vec<u8>, &'static str> {
        self.validate()?;
        if !veraxiv_crypto::KINDS.contains(&self.keys[0].kind.as_str()) {
            return Err("WITNESS_METADATA_REQUIRES_INDEPENDENT_TRUST_PROFILE");
        }
        self.validate()?;
        let stamp = |at: DateTime<Utc>| at.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let history: Vec<_> = self.keys.iter().map(|key| {
            let trusted=self.trusted(key)?;
            let mut value=serde_json::json!({"key_id":trusted.key_id,"algorithm":"P256","public_key":URL_SAFE_NO_PAD.encode(trusted.public_key),"not_before":stamp(trusted.not_before),"not_after":stamp(trusted.not_after),"entire_history_invalid":trusted.entire_history_invalid});
            if let Some(at)=trusted.retired_at {value["retired_at"]=serde_json::json!(stamp(at));}
            if let Some(at)=trusted.invalid_from {value["invalid_from"]=serde_json::json!(stamp(at));}
            Ok(value)
        }).collect::<Result<_, &'static str>>()?;
        let value = serde_json::json!({"schema_version":"1.0","tenant_id":self.tenant_id,"issuer":self.issuer,"purpose":self.keys[0].kind,"keys":history});
        veraxiv_contracts::validate("key-history", &value)
            .map_err(|_| "CUSTODY_HISTORY_INVALID")?;
        serde_json::to_vec(&value).map_err(|_| "CUSTODY_CONFIG_INVALID")
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use serde_json::{Value, json};
    struct WitnessProfileFixture{directory:std::path::PathBuf,path:std::path::PathBuf,value:Value,key:TrustedKey,calls:std::sync::Arc<std::sync::atomic::AtomicUsize>}
    impl Drop for WitnessProfileFixture{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.directory);}}
    impl WitnessProfileFixture{
        fn new()->Self{
            use std::os::unix::fs::PermissionsExt;
            static SEQUENCE:std::sync::atomic::AtomicUsize=std::sync::atomic::AtomicUsize::new(0);
            let directory=std::fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("veraxiv-runtime-profile-{}-{}",std::process::id(),SEQUENCE.fetch_add(1,std::sync::atomic::Ordering::SeqCst)));
            std::fs::create_dir(&directory).unwrap();std::fs::set_permissions(&directory,std::fs::Permissions::from_mode(0o700)).unwrap();
            let mut value=value();for item in value["keys"].as_array_mut().unwrap(){item["kind"]=json!(veraxiv_crypto::runtime_configuration_witness::KIND);}
            let profile=parse(value.clone()).unwrap();let key=profile.trusted(&profile.keys[0]).unwrap();
            let path=directory.join("managed.json");std::fs::write(&path,serde_json::to_vec(&value).unwrap()).unwrap();std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o600)).unwrap();
            Self{directory,path,value,key,calls:std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0))}
        }
        fn pinned(&self,alter:bool)->ProfilePinnedBackend{
            ProfilePinnedBackend{path:self.path.clone(),expected:self.key.clone(),region:"us-east-1".into(),arn:self.value["keys"][0]["key_arn"].as_str().unwrap().into(),inner:Box::new(WitnessProfileBackend{calls:self.calls.clone(),path:alter.then_some(self.path.clone())})}
        }
        fn sign(&self,alter:bool)->veraxiv_crypto::Result<Vec<u8>>{veraxiv_crypto::signing::sign_p256_message(&self.pinned(alter),&self.key,b"scoped administrative profile continuity fixture",Utc::now(),true)}
    }
    struct WitnessProfileBackend{calls:std::sync::Arc<std::sync::atomic::AtomicUsize>,path:Option<std::path::PathBuf>}
    impl veraxiv_crypto::signing::P256SigningBackend for WitnessProfileBackend{
        fn sign_digest(&self,digest:[u8;32])->veraxiv_crypto::Result<Vec<u8>>{
            use p256::ecdsa::signature::hazmat::PrehashSigner;
            self.calls.fetch_add(1,std::sync::atomic::Ordering::SeqCst);
            if let Some(path)=&self.path{std::fs::remove_file(path).unwrap();}
            let signature:p256::ecdsa::Signature=SigningKey::from_bytes((&[1u8;32]).into()).unwrap().sign_prehash(&digest).unwrap();Ok(signature.to_der().as_bytes().to_vec())
        }
    }
    #[test]
    fn witness_profile_current_actual_signature_and_separate_domain(){let fixture=WitnessProfileFixture::new();assert!(fixture.sign(false).is_ok());assert_eq!(fixture.calls.load(std::sync::atomic::Ordering::SeqCst),1);assert!(veraxiv_crypto::validate_history(&[fixture.key.clone()]).is_err());}
    #[test]
    fn witness_profile_removed_before_call_refuses(){let fixture=WitnessProfileFixture::new();std::fs::remove_file(&fixture.path).unwrap();assert!(fixture.sign(false).is_err());assert_eq!(fixture.calls.load(std::sync::atomic::Ordering::SeqCst),0);}
    #[test]
    fn witness_profile_retirement_and_invalidation_refuse_before_call(){for field in ["retired_at","invalid_from"]{let fixture=WitnessProfileFixture::new();let mut value=fixture.value.clone();value["keys"][0][field]=json!((Utc::now()-chrono::Duration::seconds(1)).to_rfc3339_opts(chrono::SecondsFormat::Millis,true));std::fs::write(&fixture.path,serde_json::to_vec(&value).unwrap()).unwrap();assert!(fixture.sign(false).is_err());assert_eq!(fixture.calls.load(std::sync::atomic::Ordering::SeqCst),0);}}
    #[test]
    fn witness_profile_arn_rebinding_refuses_before_call(){let fixture=WitnessProfileFixture::new();let mut value=fixture.value.clone();value["keys"][0]["key_arn"]=json!("arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000003");std::fs::write(&fixture.path,serde_json::to_vec(&value).unwrap()).unwrap();assert!(fixture.sign(false).is_err());assert_eq!(fixture.calls.load(std::sync::atomic::Ordering::SeqCst),0);}
    #[test]
    fn witness_profile_changed_during_backend_discards_signature(){let fixture=WitnessProfileFixture::new();assert!(fixture.sign(true).is_err());assert_eq!(fixture.calls.load(std::sync::atomic::Ordering::SeqCst),1);}
    fn value() -> Value {
        let key = |seed: u8, kind: &str, id: &str| json!({"kind":kind,"key_id":id,"key_arn":format!("arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-{:012}",seed),"public_key":URL_SAFE_NO_PAD.encode(SigningKey::from_bytes((&[seed;32]).into()).unwrap().verifying_key().to_encoded_point(false).as_bytes()),"not_before":(Utc::now()-chrono::Duration::seconds(60)).to_rfc3339_opts(chrono::SecondsFormat::Millis,true),"not_after":(Utc::now()+chrono::Duration::minutes(10)).to_rfc3339_opts(chrono::SecondsFormat::Millis,true),"retired_at":null,"invalid_from":null,"entire_history_invalid":false});
        json!({"schema_version":"1.0","tenant_id":"tenant-custody","issuer":"custodian","region":"us-east-1","p256_enabled":true,"keys":[key(1,"log-checkpoint","log-current"),key(2,"log-checkpoint","log-previous")]})
    }
    fn parse(value: Value) -> Result<ManagedProfile, &'static str> {
        let profile: ManagedProfile =
            serde_json::from_value(value).map_err(|_| "CUSTODY_CONFIG_INVALID")?;
        profile.validate()?;
        Ok(profile)
    }
    #[test]
    fn distinct_actual_public_roots_select_only_exact_configured_purpose() {
        let profile = parse(value()).unwrap();
        let key = profile
            .select("log-checkpoint", "log-current", Utc::now())
            .unwrap();
        assert_eq!(profile.trusted(key).unwrap().tenant_id, "tenant-custody");
        assert!(
            profile
                .select("delegation-grant", "log-current", Utc::now())
                .is_err()
        );
        let metadata = veraxiv_crypto::parse(&profile.public_metadata().unwrap()).unwrap();
        assert_eq!(metadata["keys"].as_array().unwrap().len(), 2);
        assert!(
            !String::from_utf8(profile.public_metadata().unwrap())
                .unwrap()
                .contains("key_arn")
        );
    }
    #[test]
    fn private_profile_cannot_combine_signing_purposes() {
        let mut bad = value();
        bad["keys"][1]["kind"] = json!("delegation-grant");
        assert!(parse(bad).is_err());
    }
    #[test]
    fn independent_verifier_root_must_match_scope_public_key_and_history() {
        let profile = parse(value()).unwrap();
        let expected = profile
            .trusted(
                profile
                    .select("log-checkpoint", "log-current", Utc::now())
                    .unwrap(),
            )
            .unwrap();
        assert!(profile.matching_key(&expected, Utc::now()).is_ok());
        for mode in 0..8 {
            let mut bad = expected.clone();
            match mode {
                0 => bad.tenant_id = "other".into(),
                1 => bad.issuer = "other".into(),
                2 => bad.kind = "delegation-grant".into(),
                3 => bad.key_id = "unknown".into(),
                4 => bad.public_key.fill(0),
                5 => bad.not_after += chrono::Duration::seconds(1),
                6 => bad.retired_at = Some(Utc::now()),
                _ => bad.entire_history_invalid = true,
            }
            assert!(profile.matching_key(&bad, Utc::now()).is_err());
        }
    }
    #[test]
    fn reuse_of_identifier_arn_or_public_material_refuses() {
        for field in ["key_id", "key_arn", "public_key"] {
            let mut bad = value();
            bad["keys"][1][field] = bad["keys"][0][field].clone();
            assert!(parse(bad).is_err());
        }
    }
    #[test]
    fn wrong_region_alias_invalid_public_and_disabled_algorithm_refuse() {
        for mode in 0..4 {
            let mut bad = value();
            match mode {
                0 => bad["region"] = json!("us-west-2"),
                1 => {
                    bad["keys"][0]["key_arn"] =
                        json!("arn:aws:kms:us-east-1:123456789012:alias/customer")
                }
                2 => bad["keys"][0]["public_key"] = json!(URL_SAFE_NO_PAD.encode([0; 65])),
                _ => bad["p256_enabled"] = json!(false),
            }
            assert!(parse(bad).is_err());
        }
    }
    #[test]
    fn current_retirement_invalidation_and_expiry_prevent_backdated_selection() {
        for mode in 0..4 {
            let mut bad = value();
            match mode {
                0 => {
                    bad["keys"][0]["retired_at"] = json!(
                        (Utc::now() - chrono::Duration::seconds(1))
                            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                    )
                }
                1 => {
                    bad["keys"][0]["invalid_from"] = json!(
                        (Utc::now() - chrono::Duration::seconds(1))
                            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                    )
                }
                2 => {
                    bad["keys"][0]["not_after"] = json!(
                        (Utc::now() - chrono::Duration::seconds(1))
                            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                    )
                }
                _ => bad["keys"][0]["entire_history_invalid"] = json!(true),
            }
            let profile = parse(bad).unwrap();
            assert!(
                profile
                    .select("log-checkpoint", "log-current", Utc::now())
                    .is_err()
            );
        }
    }
    #[test]
    fn unknown_authority_fields_and_invalid_history_refuse() {
        let mut bad = value();
        bad["permissions"] = json!(["ALLOW"]);
        assert!(parse(bad).is_err());
        let mut bad = value();
        bad["keys"][0]["not_before"] = bad["keys"][0]["not_after"].clone();
        assert!(parse(bad).is_err());
    }
    #[test]
    fn real_private_file_read_rejects_shared_hardlinked_and_duplicate_profiles() {
        use std::os::unix::fs::PermissionsExt;
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "veraxiv-managed-profile-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
        std::fs::create_dir(&root).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        let path = root.join("profile.json");
        std::fs::write(&path, serde_json::to_vec(&value()).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(ManagedProfile::read(&path).is_ok());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(ManagedProfile::read(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = root.join("link.json");
        std::fs::hard_link(&path, &link).unwrap();
        assert!(ManagedProfile::read(&path).is_err());
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(ManagedProfile::read(&link).is_err());
        std::fs::remove_file(&link).unwrap();
        let duplicate = serde_json::to_string(&value()).unwrap().replacen(
            "\"tenant_id\":\"tenant-custody\"",
            "\"tenant_id\":\"tenant-custody\",\"tenant_id\":\"other\"",
            1,
        );
        std::fs::write(&path, duplicate).unwrap();
        assert!(ManagedProfile::read(&path).is_err());
    }
}
