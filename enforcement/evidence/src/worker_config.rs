//! Private inputs and independent public trust for operator-configured workers.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use veraxiv_crypto::{Algorithm, TrustedKey, validate_history};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicTrustInput {
    pub tenant_id: String,
    pub issuer: String,
    pub kind: String,
    pub key_id: String,
    pub algorithm: Algorithm,
    pub public_key: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub retired_at: Option<DateTime<Utc>>,
    pub invalid_from: Option<DateTime<Utc>>,
    pub entire_history_invalid: bool,
}

pub fn public_trust(
    inputs: Vec<PublicTrustInput>,
    tenant: &str,
    kind: &str,
    p256_enabled: bool,
) -> Result<Vec<TrustedKey>, &'static str> {
    if inputs.is_empty() || inputs.len() > 128 {
        return Err("PUBLIC_TRUST_REQUIRED");
    }
    let mut keys = Vec::with_capacity(inputs.len());
    for input in inputs {
        let key = URL_SAFE_NO_PAD
            .decode(&input.public_key)
            .map_err(|_| "PUBLIC_TRUST_INVALID")?;
        if input.tenant_id != tenant
            || input.kind != kind
            || URL_SAFE_NO_PAD.encode(&key) != input.public_key
            || input.issuer.is_empty()
            || input.key_id.is_empty()
            || input.not_before >= input.not_after
            || match input.algorithm {
                Algorithm::Ed25519 => key.len() != 32,
                Algorithm::P256 => !p256_enabled || ![33, 65].contains(&key.len()),
            }
        {
            return Err("PUBLIC_TRUST_INVALID");
        }
        keys.push(TrustedKey {
            tenant_id: input.tenant_id,
            issuer: input.issuer,
            kind: input.kind,
            key_id: input.key_id,
            algorithm: input.algorithm,
            public_key: key,
            not_before: input.not_before,
            not_after: input.not_after,
            retired_at: input.retired_at,
            invalid_from: input.invalid_from,
            entire_history_invalid: input.entire_history_invalid,
        });
    }
    validate_history(&keys).map_err(|_| "PUBLIC_TRUST_INVALID")?;
    Ok(keys)
}

pub fn read_private_file(path: &Path, maximum: u64) -> Result<Vec<u8>, &'static str> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "PRIVATE_INPUT_UNAVAILABLE")?;
    let metadata = file.metadata().map_err(|_| "PRIVATE_INPUT_UNAVAILABLE")?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.len() > maximum
    {
        return Err("PRIVATE_INPUT_REJECTED");
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "PRIVATE_INPUT_UNAVAILABLE")?;
    if bytes.len() as u64 > maximum {
        return Err("PRIVATE_INPUT_LIMIT");
    }
    Ok(bytes)
}

#[cfg(test)]
mod private_input_tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
        path::PathBuf,
    };
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let mut nonce = [0u8; 16];
            getrandom::getrandom(&mut nonce).unwrap();
            let name: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
            let path = std::env::temp_dir().join(format!("veraxiv-private-input-{name}"));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
        fn file(&self) -> PathBuf {
            let path = self.0.join("profile");
            fs::write(&path, b"bounded-private-profile").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            path
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn owned_private_regular_profile_is_read_with_exact_limit() {
        let fixture = Fixture::new();
        let path = fixture.file();
        assert_eq!(
            read_private_file(&path, 23).unwrap(),
            b"bounded-private-profile"
        );
    }
    #[test]
    fn oversized_profile_is_refused_before_returning_bytes() {
        let fixture = Fixture::new();
        assert!(read_private_file(&fixture.file(), 22).is_err());
    }
    #[test]
    fn group_or_world_readable_profile_is_refused() {
        let fixture = Fixture::new();
        let path = fixture.file();
        for mode in [0o640, 0o604] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(read_private_file(&path, 100).is_err());
        }
    }
    #[test]
    fn symlink_cannot_substitute_for_private_profile() {
        let fixture = Fixture::new();
        let path = fixture.file();
        let link = fixture.0.join("alias");
        symlink(path, &link).unwrap();
        assert!(read_private_file(&link, 100).is_err());
    }
    #[test]
    fn hardlinked_profile_is_not_an_isolated_private_input() {
        let fixture = Fixture::new();
        let path = fixture.file();
        fs::hard_link(&path, fixture.0.join("alias")).unwrap();
        assert!(read_private_file(&path, 100).is_err());
    }
    #[test]
    fn fifo_profile_is_refused_without_waiting_for_a_writer() {
        let fixture = Fixture::new();
        let path = fixture.0.join("pipe");
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let started = std::time::Instant::now();
        assert!(read_private_file(&path, 100).is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }
}
