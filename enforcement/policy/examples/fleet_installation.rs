//! Runnable private-config runtime example. First stdin line is a bounded
//! distribution packet; later lines are bounded local policy inputs. Keep this
//! process alive to retain the installed engine. No managed action is executed.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::{
    fs::OpenOptions,
    io::{BufRead, BufReader, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use veraxiv_crypto::{Algorithm, TrustedKey, fleet_policy_installation::WitnessSigner};
use veraxiv_policy::fleet_installation::{InstalledPolicyRuntime, RuntimeSubjectPins};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    tenant_id: String,
    issuer: String,
    kind: String,
    key_id: String,
    algorithm: Algorithm,
    public_key: String,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    retired_at: Option<DateTime<Utc>>,
    invalid_from: Option<DateTime<Utc>>,
    entire_history_invalid: bool,
}
impl Key {
    fn trusted(self, tenant: &str, kind: &str) -> Result<TrustedKey, ()> {
        let public_key = URL_SAFE_NO_PAD.decode(&self.public_key).map_err(|_| ())?;
        if self.tenant_id != tenant
            || self.kind != kind
            || self.not_before >= self.not_after
            || URL_SAFE_NO_PAD.encode(&public_key) != self.public_key
        {
            return Err(());
        }
        Ok(TrustedKey {
            tenant_id: self.tenant_id,
            issuer: self.issuer,
            kind: self.kind,
            key_id: self.key_id,
            algorithm: self.algorithm,
            public_key,
            not_before: self.not_before,
            not_after: self.not_after,
            retired_at: self.retired_at,
            invalid_from: self.invalid_from,
            entire_history_invalid: self.entire_history_invalid,
        })
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    subject: RuntimeSubjectPins,
    bundle_keys: Vec<Key>,
    activation_keys: Vec<Key>,
    installation_trust_path: String,
    #[serde(default)]
    installation_seed_path: String,
    #[serde(default)]
    managed_signer_profile_path: Option<String>,
    issuer: String,
    key_id: String,
    p256_enabled: bool,
    opa_binary: Option<String>,
    opa_private_directory: Option<String>,
}
fn private(path: &str, limit: u64) -> Result<Vec<u8>, ()> {
    if !Path::new(path).is_absolute() {
        return Err(());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| ())?;
    let meta = file.metadata().map_err(|_| ())?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o777 != 0o600
        || meta.nlink() != 1
        || meta.len() > limit
    {
        return Err(());
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() as u64 > limit {
        return Err(());
    }
    Ok(bytes)
}
fn line(reader: &mut impl BufRead, maximum: u64) -> Result<Vec<u8>, ()> {
    let mut bytes = Vec::new();
    reader
        .take(maximum + 1)
        .read_until(b'\n', &mut bytes)
        .map_err(|_| ())?;
    if bytes.len() as u64 > maximum {
        return Err(());
    }
    Ok(bytes)
}
fn witness_signer(
    seed_path: &str,
    managed_path: Option<&str>,
    key: TrustedKey,
    p256: bool,
    config_path: &str,
    trust_path: &str,
    hosted: bool,
) -> Result<WitnessSigner, ()> {
    if let Some(path) = managed_path {
        if !seed_path.is_empty()
            || !Path::new(path).is_absolute()
            || path == config_path
            || path == trust_path
            || !p256
            || key.algorithm != Algorithm::P256
        {
            return Err(());
        }
        #[cfg(feature = "aws-kms")]
        {
            let backend =
                veraxiv_local_policy_signer::managed_profile::ManagedProfile::pinned_backend(
                    Path::new(path),
                    &key,
                    Utc::now(),
                )
                .map_err(|_| ())?;
            return WitnessSigner::from_backend(Box::new(backend), key, true).map_err(|_| ());
        }
        #[cfg(not(feature = "aws-kms"))]
        {
            let _ = path;
            return Err(());
        }
    }
    if hosted || seed_path == config_path || seed_path == trust_path {
        return Err(());
    }
    let mut seed = private(seed_path, 32)?;
    let result = WitnessSigner::from_secret_bytes(&seed, key, p256);
    seed.fill(0);
    result.map_err(|_| ())
}
fn run() -> Result<(), ()> {
    if unsafe { libc::geteuid() } == 0 {
        return Err(());
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [path] = args.as_slice() else {
        return Err(());
    };
    let configuration: Configuration =
        serde_json::from_value(veraxiv_crypto::parse(&private(path, 262144)?).map_err(|_| ())?)
            .map_err(|_| ())?;
    if configuration.bundle_keys.is_empty()
        || configuration.bundle_keys.len() > 128
        || configuration.activation_keys.is_empty()
        || configuration.activation_keys.len() > 128
        || [
            configuration.opa_binary.as_ref(),
            configuration.opa_private_directory.as_ref(),
        ]
        .iter()
        .flatten()
        .any(|path| !Path::new(path).is_absolute())
    {
        return Err(());
    }
    let tenant = &configuration.subject.tenant_id;
    let bundle_keys = configuration
        .bundle_keys
        .into_iter()
        .map(|key| key.trusted(tenant, "policy-bundle"))
        .collect::<Result<Vec<_>, _>>()?;
    let activation_keys = configuration
        .activation_keys
        .into_iter()
        .map(|key| key.trusted(tenant, "policy-activation"))
        .collect::<Result<Vec<_>, _>>()?;
    let (keys, p256) = veraxiv_crypto::fleet_policy_installation::parse_trust(
        &private(&configuration.installation_trust_path, 262144)?,
        tenant,
    )
    .map_err(|_| ())?;
    if p256 != configuration.p256_enabled {
        return Err(());
    }
    let key = keys
        .into_iter()
        .find(|key| key.issuer == configuration.issuer && key.key_id == configuration.key_id)
        .ok_or(())?;
    let signer = witness_signer(
        &configuration.installation_seed_path,
        configuration.managed_signer_profile_path.as_deref(),
        key,
        p256,
        path,
        &configuration.installation_trust_path,
        std::env::var("VERAXIV_RUNTIME_MODE").as_deref() == Ok("HOSTED_MANAGED"),
    )?;
    let mut input = BufReader::new(std::io::stdin().lock());
    let packet = line(&mut input, 4_194_304)?;
    let now = DateTime::from_timestamp(Utc::now().timestamp(), 0).ok_or(())?;
    let (runtime, subject) = InstalledPolicyRuntime::from_distribution(
        &packet,
        &configuration.subject,
        &bundle_keys,
        &activation_keys,
        p256,
        configuration.opa_binary.as_deref().map(Path::new),
        configuration
            .opa_private_directory
            .as_deref()
            .map(Path::new),
        now,
    )
    .map_err(|_| ())?;
    let report = runtime
        .signed_observation(
            &subject,
            &signer,
            DateTime::from_timestamp(Utc::now().timestamp(), 0).ok_or(())?,
        )
        .map_err(|_| ())?;
    // Late custody or concurrent independent trust retirement cannot publish
    // a fresh installation report, even though a historical signature is valid.
    let (current_keys, current_p256) = veraxiv_crypto::fleet_policy_installation::parse_trust(
        &private(&configuration.installation_trust_path, 262144)?,
        tenant,
    )
    .map_err(|_| ())?;
    if current_p256 != p256 {
        return Err(());
    }
    let current = veraxiv_crypto::fleet_policy_installation::verify(
        &report,
        tenant,
        &current_keys,
        current_p256,
    )
    .map_err(|_| ())?;
    let finished = Utc::now();
    current.current_at(finished).map_err(|_| ())?;
    let key = current_keys
        .iter()
        .find(|key| key.issuer == current.issuer && key.key_id == current.key_id)
        .ok_or(())?;
    veraxiv_crypto::signing::validate_witness_signing_key(key, finished, current_p256)
        .map_err(|_| ())?;
    let mut output = std::io::stdout().lock();
    output.write_all(&report).map_err(|_| ())?;
    output.write_all(b"\n").map_err(|_| ())?;
    output.flush().map_err(|_| ())?;
    loop {
        let raw = line(&mut input, 65536)?;
        if raw.is_empty() {
            break;
        }
        let request = veraxiv_crypto::parse(&raw).map_err(|_| ())?;
        let result = runtime.evaluate(&request).map_err(|_| ())?;
        let value = serde_json::json!({"kind":"LOCAL_POLICY_RESULT","outcome":result.outcome(),"authority":"NONE"});
        output
            .write_all(&veraxiv_crypto::canonicalize_value(&value).map_err(|_| ())?)
            .map_err(|_| ())?;
        output.write_all(b"\n").map_err(|_| ())?;
        output.flush().map_err(|_| ())?;
    }
    Ok(())
}
fn main() {
    if run().is_err() {
        eprintln!("FLEET_RUNTIME_EXAMPLE_UNAVAILABLE");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod custody_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    struct Fixture {
        directory: std::path::PathBuf,
        seed: String,
        key: TrustedKey,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }
    impl Fixture {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let directory = std::fs::canonicalize(std::env::temp_dir())
                .unwrap()
                .join(format!(
                    "veraxiv-fleet-custody-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                ));
            std::fs::create_dir(&directory).unwrap();
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
            let path = directory.join("seed.bin");
            std::fs::write(&path, [73u8; 32]).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let now = Utc::now();
            let key = TrustedKey {
                tenant_id: "tenant-a".into(),
                issuer: "runtime-a".into(),
                kind: veraxiv_crypto::fleet_policy_installation::KIND.into(),
                key_id: "installation-key".into(),
                algorithm: Algorithm::Ed25519,
                public_key: ed25519_dalek::SigningKey::from_bytes(&[73u8; 32])
                    .verifying_key()
                    .as_bytes()
                    .to_vec(),
                not_before: now - chrono::Duration::days(1),
                not_after: now + chrono::Duration::days(1),
                retired_at: None,
                invalid_from: None,
                entire_history_invalid: false,
            };
            Self {
                directory,
                seed: path.to_str().unwrap().into(),
                key,
            }
        }
    }
    #[test]
    fn local_existing_seed_preserves_exact_independent_root() {
        let f = Fixture::new();
        let signer = witness_signer(
            &f.seed,
            None,
            f.key.clone(),
            false,
            "/private/config.json",
            "/private/trust.json",
            false,
        )
        .unwrap();
        assert_eq!(signer.trusted_key().public_key, f.key.public_key);
    }
    #[test]
    fn hosted_seed_only_custody_refuses() {
        let f = Fixture::new();
        assert!(
            witness_signer(
                &f.seed,
                None,
                f.key.clone(),
                false,
                "/private/config.json",
                "/private/trust.json",
                true
            )
            .is_err()
        );
    }
    #[test]
    fn mixed_custody_disabled_curve_or_shared_managed_path_refuse() {
        for mode in 0..3 {
            let f = Fixture::new();
            let seed = if mode == 0 { f.seed.as_str() } else { "" };
            let profile = if mode == 2 {
                "/private/trust.json"
            } else {
                "/private/managed.json"
            };
            assert!(
                witness_signer(
                    seed,
                    Some(profile),
                    f.key.clone(),
                    false,
                    "/private/config.json",
                    "/private/trust.json",
                    false
                )
                .is_err()
            );
        }
    }
    #[test]
    fn wrong_seed_and_public_permissions_refuse() {
        for mode in 0..2 {
            let f = Fixture::new();
            if mode == 0 {
                std::fs::write(&f.seed, [74u8; 32]).unwrap()
            } else {
                std::fs::set_permissions(&f.seed, std::fs::Permissions::from_mode(0o644)).unwrap()
            }
            assert!(
                witness_signer(
                    &f.seed,
                    None,
                    f.key.clone(),
                    false,
                    "/private/config.json",
                    "/private/trust.json",
                    false
                )
                .is_err()
            );
        }
    }
    #[test]
    fn wrong_purpose_or_shared_local_config_path_refuse() {
        for mode in 0..2 {
            let mut f = Fixture::new();
            if mode == 0 {
                f.key.kind = "policy-decision".into()
            }
            let config = if mode == 1 {
                f.seed.as_str()
            } else {
                "/private/config.json"
            };
            assert!(
                witness_signer(
                    &f.seed,
                    None,
                    f.key.clone(),
                    false,
                    config,
                    "/private/trust.json",
                    false
                )
                .is_err()
            );
        }
    }
}
