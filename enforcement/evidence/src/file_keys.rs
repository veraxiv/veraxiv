//! Local/private-deployment key provider. Keys are provisioned out of band;
//! this module never generates, logs, caches, or falls back to key material.
use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::{
    fs,
    fs::OpenOptions,
    io::Read,
    path::{Path, PathBuf},
};

/// Reads one raw 256-bit key per tenant from an owner-only directory. This is a
/// local/private profile provider, not a replacement for KMS/HSM custody.
pub struct OwnerFileTenantKeyProvider {
    root: PathBuf,
}

impl OwnerFileTenantKeyProvider {
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref();
        let metadata = fs::symlink_metadata(root).map_err(|_| Error::Configuration)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(Error::Configuration);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: geteuid has no pointer arguments or memory requirements.
            let owner = unsafe { libc::geteuid() };
            if metadata.uid() != owner || metadata.mode() & 0o077 != 0 {
                return Err(Error::Configuration);
            }
        }
        #[cfg(not(unix))]
        return Err(Error::Configuration);
        Ok(Self { root: root.into() })
    }

    fn tenant_prefix(&self, tenant_id: &str) -> Result<String> {
        if tenant_id.is_empty()
            || tenant_id.len() > 128
            || !tenant_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
        {
            return Err(Error::Configuration);
        }
        let tenant_hash = Sha256::digest(tenant_id.as_bytes());
        let file = tenant_hash
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        Ok(format!("tenant-{file}"))
    }

    fn legacy_path(&self, tenant_id: &str) -> Result<PathBuf> {
        Ok(self
            .root
            .join(format!("{}.key", self.tenant_prefix(tenant_id)?)))
    }

    fn versioned_path(&self, tenant_id: &str, key_id: &str) -> Result<PathBuf> {
        validate_key_id(key_id)?;
        Ok(self
            .root
            .join(format!("{}.{key_id}.key", self.tenant_prefix(tenant_id)?)))
    }

    fn active_path(&self, tenant_id: &str) -> Result<PathBuf> {
        Ok(self
            .root
            .join(format!("{}.active", self.tenant_prefix(tenant_id)?)))
    }

    fn read_key_file(&self, path: &Path) -> Result<[u8; 32]> {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
            let mut file = options.open(path).map_err(|_| Error::Configuration)?;
            let metadata = file.metadata().map_err(|_| Error::Configuration)?;
            // SAFETY: geteuid has no pointer arguments or memory requirements.
            if !metadata.is_file()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.nlink() != 1
                || metadata.mode() & 0o077 != 0
                || metadata.len() != 32
            {
                return Err(Error::Configuration);
            }
            let mut key = [0_u8; 32];
            file.read_exact(&mut key)
                .map_err(|_| Error::Configuration)?;
            Ok(key)
        }
        #[cfg(not(unix))]
        {
            let _ = (options, path);
            Err(Error::Configuration)
        }
    }

    fn read_active_key_id(&self, tenant_id: &str) -> Result<Option<String>> {
        let path = self.active_path(tenant_id)?;
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
            options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
            let mut file = match options.open(&path) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(_) => return Err(Error::Configuration),
            };
            let metadata = file.metadata().map_err(|_| Error::Configuration)?;
            // SAFETY: geteuid has no pointer arguments or memory requirements.
            if !metadata.is_file()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.nlink() != 1
                || metadata.mode() & 0o077 != 0
                || metadata.len() == 0
                || metadata.len() > 65
            {
                return Err(Error::Configuration);
            }
            let mut bytes = Vec::with_capacity(metadata.len() as usize);
            file.read_to_end(&mut bytes)
                .map_err(|_| Error::Configuration)?;
            if bytes.last() == Some(&b'\n') {
                bytes.pop();
            }
            let key_id = std::str::from_utf8(&bytes)
                .map_err(|_| Error::Configuration)?
                .to_string();
            validate_key_id(&key_id)?;
            Ok(Some(key_id))
        }
        #[cfg(not(unix))]
        {
            let _ = (options, path);
            Err(Error::Configuration)
        }
    }
}

impl super::TenantKeyProvider for OwnerFileTenantKeyProvider {
    fn key_for_tenant(&self, tenant_id: &str) -> Result<[u8; 32]> {
        let key_id = self.active_key_id(tenant_id)?;
        self.key_for_tenant_key_id(tenant_id, &key_id)
    }

    fn active_key_id(&self, tenant_id: &str) -> Result<String> {
        if let Some(key_id) = self.read_active_key_id(tenant_id)? {
            // Fail configuration immediately if the marker points to a missing key.
            let _ = self.key_for_tenant_key_id(tenant_id, &key_id)?;
            return Ok(key_id);
        }
        // Backward compatibility for the original one-file-per-tenant layout.
        let _ = self.read_key_file(&self.legacy_path(tenant_id)?)?;
        Ok("legacy".into())
    }

    fn key_for_tenant_key_id(&self, tenant_id: &str, key_id: &str) -> Result<[u8; 32]> {
        if key_id == "legacy" {
            self.read_key_file(&self.legacy_path(tenant_id)?)
        } else {
            self.read_key_file(&self.versioned_path(tenant_id, key_id)?)
        }
    }
}

fn validate_key_id(key_id: &str) -> Result<()> {
    if key_id.is_empty()
        || key_id.len() > 64
        || !key_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
    {
        return Err(Error::Configuration);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TenantKeyProvider;
    use getrandom::getrandom;
    use std::{fs::OpenOptions, path::PathBuf};

    fn root() -> PathBuf {
        let mut random = [0_u8; 16];
        getrandom(&mut random).unwrap();
        let suffix = random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let root = std::env::temp_dir().join(format!("veraxiv-tenant-key-{suffix}"));
        fs::create_dir(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        }
        root
    }

    fn write_key(root: &Path, tenant: &str, key: &[u8]) {
        let provider = OwnerFileTenantKeyProvider { root: root.into() };
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(provider.legacy_path(tenant).unwrap()).unwrap();
        std::io::Write::write_all(&mut file, key).unwrap();
    }

    #[test]
    fn reads_only_exact_owner_private_tenant_key_files() {
        let root = root();
        let expected = [0x5a; 32];
        write_key(&root, "tenant-a", &expected);
        let provider = OwnerFileTenantKeyProvider::open(&root).unwrap();
        assert_eq!(provider.key_for_tenant("tenant-a").unwrap(), expected);
        assert_eq!(
            provider.key_for_tenant("tenant-b"),
            Err(Error::Configuration)
        );
        assert_eq!(
            provider.key_for_tenant("../tenant-a"),
            Err(Error::Configuration)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_symlinked_root_or_key_file_and_wrong_length() {
        let root = root();
        let provider = OwnerFileTenantKeyProvider::open(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(OwnerFileTenantKeyProvider::open(&root).is_err());
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let key_path = provider.legacy_path("tenant-a").unwrap();
        fs::write(&key_path, [0x33; 31]).unwrap();
        assert_eq!(
            provider.key_for_tenant("tenant-a"),
            Err(Error::Configuration)
        );
        fs::remove_file(&key_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let target = root.join("target");
            fs::write(&target, [0x44; 32]).unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
            fs::hard_link(&target, &key_path).unwrap();
            assert_eq!(
                provider.key_for_tenant("tenant-a"),
                Err(Error::Configuration)
            );
            fs::remove_file(&key_path).unwrap();
            symlink(&target, &key_path).unwrap();
            assert_eq!(
                provider.key_for_tenant("tenant-a"),
                Err(Error::Configuration)
            );
            let link = root.with_extension("link");
            symlink(&root, &link).unwrap();
            assert!(OwnerFileTenantKeyProvider::open(&link).is_err());
            fs::remove_file(link).unwrap();
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn provisioned_tenant_key_encrypts_and_decrypts_blob_storage() {
        let key_root = root();
        write_key(&key_root, "tenant-a", &[0x6c; 32]);
        let keys = std::sync::Arc::new(OwnerFileTenantKeyProvider::open(&key_root).unwrap());
        let object_root = root();
        let objects = crate::BlobStore::open(&object_root, keys).unwrap();
        let payload = b"encrypted tenant evidence";
        let digest = format!("sha256:{:x}", Sha256::digest(payload));
        objects.put("tenant-a", &digest, payload).unwrap();
        assert_eq!(objects.get("tenant-a", &digest).unwrap().unwrap(), payload);
        assert!(objects.get("tenant-b", &digest).unwrap().is_none());
        fs::remove_dir_all(object_root).unwrap();
        fs::remove_dir_all(key_root).unwrap();
    }

    #[test]
    fn active_key_marker_selects_versioned_key_and_retains_legacy_access() {
        let root = root();
        let legacy = [0x31; 32];
        let version_one = [0x41; 32];
        let version_two = [0x51; 32];
        write_key(&root, "tenant-a", &legacy);
        let provider = OwnerFileTenantKeyProvider { root: root.clone() };
        write_versioned_key(&provider, "tenant-a", "key-2026-01", &version_one);
        write_versioned_key(&provider, "tenant-a", "key-2026-02", &version_two);
        write_active(&provider, "tenant-a", "key-2026-01");

        let provider = OwnerFileTenantKeyProvider::open(&root).unwrap();
        assert_eq!(provider.active_key_id("tenant-a").unwrap(), "key-2026-01");
        assert_eq!(provider.key_for_tenant("tenant-a").unwrap(), version_one);
        assert_eq!(
            provider
                .key_for_tenant_key_id("tenant-a", "legacy")
                .unwrap(),
            legacy
        );
        assert_eq!(
            provider
                .key_for_tenant_key_id("tenant-a", "key-2026-02")
                .unwrap(),
            version_two
        );

        fs::remove_file(provider.active_path("tenant-a").unwrap()).unwrap();
        assert_eq!(provider.active_key_id("tenant-a").unwrap(), "legacy");
        write_active(&provider, "tenant-a", "legacy");
        assert_eq!(provider.active_key_id("tenant-a").unwrap(), "legacy");
        assert_eq!(provider.key_for_tenant("tenant-a").unwrap(), legacy);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn active_marker_rejects_missing_or_unsafe_versioned_key() {
        let root = root();
        let provider = OwnerFileTenantKeyProvider { root: root.clone() };
        write_active(&provider, "tenant-a", "missing");
        let provider = OwnerFileTenantKeyProvider::open(&root).unwrap();
        assert_eq!(
            provider.active_key_id("tenant-a"),
            Err(Error::Configuration)
        );
        assert_eq!(
            provider.key_for_tenant_key_id("tenant-a", "../escape"),
            Err(Error::Configuration)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn owner_file_provider_rewraps_legacy_blob_with_operator_provisioned_active_key() {
        let key_root = root();
        let object_root = root();
        let restored_root = root();
        write_key(&key_root, "tenant-a", &[0x31; 32]);
        let provisioner = OwnerFileTenantKeyProvider {
            root: key_root.clone(),
        };
        write_versioned_key(&provisioner, "tenant-a", "key-2026-02", &[0x62; 32]);

        let old_provider =
            std::sync::Arc::new(OwnerFileTenantKeyProvider::open(&key_root).unwrap());
        let old_objects = crate::BlobStore::open(&object_root, old_provider).unwrap();
        let payload = b"rewrap uses provisioned key files";
        let digest = format!("sha256:{:x}", Sha256::digest(payload));
        old_objects.put("tenant-a", &digest, payload).unwrap();
        let tenant_hash = Sha256::digest(b"tenant-a")
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let object_name = format!(
            "{tenant_hash}-{}.vxb",
            digest.strip_prefix("sha256:").unwrap()
        );
        fs::copy(
            object_root.join(&object_name),
            restored_root.join(&object_name),
        )
        .unwrap();
        drop(old_objects);

        write_active(&provisioner, "tenant-a", "key-2026-02");
        let keys = std::sync::Arc::new(OwnerFileTenantKeyProvider::open(&key_root).unwrap());
        let objects = crate::BlobStore::open(&object_root, keys).unwrap();
        assert_eq!(objects.rotate_tenant_key("tenant-a").unwrap(), 1);
        assert_eq!(objects.get("tenant-a", &digest).unwrap().unwrap(), payload);
        let tenant_hash = Sha256::digest(b"tenant-a")
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let object_name = format!(
            "{tenant_hash}-{}.vxb",
            digest.strip_prefix("sha256:").unwrap()
        );
        let framed = fs::read(object_root.join(object_name)).unwrap();
        assert_eq!(&framed[..4], b"VXB2");
        assert_eq!(&framed[5..16], b"key-2026-02");

        // A separately restored pre-rotation object remains readable while the old
        // key is retained, even though the active marker now points at the new key.
        let restore_keys =
            std::sync::Arc::new(OwnerFileTenantKeyProvider::open(&key_root).unwrap());
        let restored = crate::BlobStore::open(&restored_root, restore_keys).unwrap();
        assert_eq!(restored.get("tenant-a", &digest).unwrap().unwrap(), payload);

        fs::remove_dir_all(object_root).unwrap();
        fs::remove_dir_all(restored_root).unwrap();
        fs::remove_dir_all(key_root).unwrap();
    }

    fn write_versioned_key(
        provider: &OwnerFileTenantKeyProvider,
        tenant: &str,
        key_id: &str,
        key: &[u8],
    ) {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(provider.versioned_path(tenant, key_id).unwrap())
            .unwrap();
        std::io::Write::write_all(&mut file, key).unwrap();
    }

    fn write_active(provider: &OwnerFileTenantKeyProvider, tenant: &str, key_id: &str) {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(provider.active_path(tenant).unwrap()).unwrap();
        std::io::Write::write_all(&mut file, key_id.as_bytes()).unwrap();
        std::io::Write::write_all(&mut file, b"\n").unwrap();
    }
}
