use crate::{Error, MAX_EVIDENCE_BYTES, Result};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce, aead::Aead};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::{Zeroize, Zeroizing};

const MAGIC_V1: &[u8; 4] = b"VXB1";
const MAGIC_V2: &[u8; 4] = b"VXB2";

/// The host supplies tenant-specific encryption keys from its configured key
/// boundary (local secret file for development, KMS/HSM in a later profile).
/// This crate never creates, persists, or falls back to a key.
pub trait TenantKeyProvider: Send + Sync {
    fn key_for_tenant(&self, tenant_id: &str) -> Result<[u8; 32]>;

    /// Existing providers remain legacy-compatible until they expose versioned keys.
    fn active_key_id(&self, _tenant_id: &str) -> Result<String> {
        Ok("legacy".into())
    }

    /// Historical keys must remain available until every dependent object is rewrapped.
    fn key_for_tenant_key_id(&self, tenant_id: &str, key_id: &str) -> Result<[u8; 32]> {
        if key_id == "legacy" {
            self.key_for_tenant(tenant_id)
        } else {
            Err(Error::Configuration)
        }
    }
}

/// Content-addressed, tenant-separated encrypted blob storage. Metadata remains
/// in PostgreSQL; object bytes are written before metadata, so a failed database
/// commit can leave only an unreachable orphan, never a dangling index row.
pub struct BlobStore {
    root: PathBuf,
    keys: Arc<dyn TenantKeyProvider>,
    read_only: bool,
}
impl BlobStore {
    pub fn open(root: impl AsRef<Path>, keys: Arc<dyn TenantKeyProvider>) -> Result<Self> {
        let root = root.as_ref();
        fs::create_dir_all(root).map_err(|_| Error::Storage)?;
        let metadata = fs::symlink_metadata(root).map_err(|_| Error::Storage)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(Error::Configuration);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root, fs::Permissions::from_mode(0o700))
                .map_err(|_| Error::Storage)?;
        }
        Ok(Self {
            root: root.to_path_buf(),
            keys,
            read_only: false,
        })
    }

    /// Open an existing private encrypted cache without changing a read-only
    /// mount's metadata or creating missing directories.
    pub fn open_read_only(root: impl AsRef<Path>, keys: Arc<dyn TenantKeyProvider>) -> Result<Self> {
        let root = root.as_ref();
        let metadata = fs::symlink_metadata(root).map_err(|_| Error::Storage)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() { return Err(Error::Configuration); }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o777 != 0o700 {
                return Err(Error::Configuration);
            }
        }
        #[cfg(not(unix))]
        return Err(Error::Configuration);
        Ok(Self { root: root.into(), keys, read_only: true })
    }

    pub fn put(&self, tenant: &str, digest: &str, plaintext: &[u8]) -> Result<()> {
        if self.read_only { return Err(Error::Configuration); }
        if plaintext.len() > MAX_EVIDENCE_BYTES || content_digest(plaintext) != digest {
            return Err(Error::Digest);
        }
        let path = self.path(tenant, digest)?;
        let key_id = self.keys.active_key_id(tenant)?;
        validate_key_id(&key_id)?;
        let key = Zeroizing::new(self.keys.key_for_tenant_key_id(tenant, &key_id)?);
        let cipher =
            XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| Error::Configuration)?;
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).map_err(|_| Error::Storage)?;
        let nonce = xnonce_from_bytes(&nonce).ok_or(Error::Storage)?;
        let encrypted = cipher
            .encrypt(
                &nonce,
                chacha20poly1305::aead::Payload {
                    msg: plaintext,
                    aad: associated_data(tenant, digest, &key_id).as_bytes(),
                },
            )
            .map_err(|_| Error::Storage)?;
        let key_id_bytes = key_id.as_bytes();
        let mut framed = Vec::with_capacity(
            MAGIC_V2.len() + 1 + key_id_bytes.len() + nonce.len() + encrypted.len(),
        );
        framed.extend_from_slice(MAGIC_V2);
        framed.push(key_id_bytes.len() as u8);
        framed.extend_from_slice(key_id_bytes);
        framed.extend_from_slice(&nonce[..]);
        framed.extend_from_slice(&encrypted);

        let mut temp_name = [0u8; 16];
        getrandom::getrandom(&mut temp_name).map_err(|_| Error::Storage)?;
        let temp = self.root.join(format!(".tmp-{}", hex(&temp_name)));
        let mut file = create_private_new(&temp).map_err(|_| Error::Storage)?;
        file.write_all(&framed).map_err(|_| Error::Storage)?;
        file.sync_all().map_err(|_| Error::Storage)?;
        drop(file);
        match fs::hard_link(&temp, &path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let existing = self.get(tenant, digest)?.ok_or(Error::Storage)?;
                if existing != plaintext {
                    let _ = fs::remove_file(&temp);
                    return Err(Error::Tampered);
                }
            }
            Err(_) => {
                let _ = fs::remove_file(&temp);
                return Err(Error::Storage);
            }
        }
        fs::remove_file(temp).map_err(|_| Error::Storage)?;
        File::open(&self.root)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| Error::Storage)?;
        Ok(())
    }

    /// Re-encrypt every content object for one tenant under its currently active
    /// key. This is resumable: a failure may leave a mixture of key versions, all
    /// of which remain readable as long as old keys are retained.
    pub fn rotate_tenant_key(&self, tenant: &str) -> Result<usize> {
        if self.read_only { return Err(Error::Configuration); }
        let tenant_prefix = format!("{}-", hex(&Sha256::digest(tenant.as_bytes())));
        let active_key_id = self.keys.active_key_id(tenant)?;
        validate_key_id(&active_key_id)?;
        let active_key = Zeroizing::new(self.keys.key_for_tenant_key_id(tenant, &active_key_id)?);
        let mut rotated = 0usize;
        for entry in fs::read_dir(&self.root).map_err(|_| Error::Storage)? {
            let entry = entry.map_err(|_| Error::Storage)?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(suffix) = name
                .strip_prefix(&tenant_prefix)
                .and_then(|value| value.strip_suffix(".vxb"))
            else {
                continue;
            };
            let digest = format!("sha256:{suffix}");
            let path = self.path(tenant, &digest)?;
            let stored_key_id = stored_key_id(&path)?;
            if stored_key_id == active_key_id {
                continue;
            }
            let plaintext = self.get(tenant, &digest)?.ok_or(Error::Tampered)?;
            self.replace_encrypted(
                &path,
                tenant,
                &digest,
                &active_key_id,
                &active_key,
                &plaintext,
            )?;
            rotated = rotated.checked_add(1).ok_or(Error::Limit)?;
        }
        if self.keys.active_key_id(tenant)? != active_key_id {
            return Err(Error::Conflict);
        }
        Ok(rotated)
    }

    fn replace_encrypted(
        &self,
        path: &Path,
        tenant: &str,
        digest: &str,
        key_id: &str,
        key: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<()> {
        let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Configuration)?;
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).map_err(|_| Error::Storage)?;
        let nonce = xnonce_from_bytes(&nonce).ok_or(Error::Storage)?;
        let encrypted = cipher
            .encrypt(
                &nonce,
                chacha20poly1305::aead::Payload {
                    msg: plaintext,
                    aad: associated_data(tenant, digest, key_id).as_bytes(),
                },
            )
            .map_err(|_| Error::Storage)?;
        let key_id_bytes = key_id.as_bytes();
        let mut framed = Vec::with_capacity(
            MAGIC_V2.len() + 1 + key_id_bytes.len() + nonce.len() + encrypted.len(),
        );
        framed.extend_from_slice(MAGIC_V2);
        framed.push(key_id_bytes.len() as u8);
        framed.extend_from_slice(key_id_bytes);
        framed.extend_from_slice(&nonce[..]);
        framed.extend_from_slice(&encrypted);
        let mut temp_name = [0u8; 16];
        getrandom::getrandom(&mut temp_name).map_err(|_| Error::Storage)?;
        let temp = self.root.join(format!(".tmp-{}", hex(&temp_name)));
        let mut file = create_private_new(&temp).map_err(|_| Error::Storage)?;
        file.write_all(&framed).map_err(|_| Error::Storage)?;
        file.sync_all().map_err(|_| Error::Storage)?;
        drop(file);
        let metadata = fs::symlink_metadata(path).map_err(|_| Error::Storage)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            let _ = fs::remove_file(&temp);
            return Err(Error::Tampered);
        }
        fs::rename(&temp, path).map_err(|_| {
            let _ = fs::remove_file(&temp);
            Error::Storage
        })?;
        File::open(&self.root)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| Error::Storage)?;
        Ok(())
    }

    /// `None` is explicit absence (retention/deletion); malformed framing,
    /// wrong-key authentication, or changed bytes are tamper errors.
    pub fn get(&self, tenant: &str, digest: &str) -> Result<Option<Vec<u8>>> {
        self.get_internal(tenant, digest, MAX_EVIDENCE_BYTES, false)
    }

    /// Private custody consumers may impose a smaller bound before allocating
    /// or decrypting a blob; the ordinary evidence API retains its old limit.
    pub(crate) fn get_private_bounded(&self, tenant: &str, digest: &str, maximum: usize) -> Result<Option<Vec<u8>>> {
        self.get_internal(tenant, digest, maximum, true)
    }
    fn get_internal(&self, tenant: &str, digest: &str, maximum: usize, private: bool) -> Result<Option<Vec<u8>>> {
        if maximum == 0 || maximum > MAX_EVIDENCE_BYTES { return Err(Error::Malformed); }
        let path = self.path(tenant, digest)?;
        let mut file = match open_read_nofollow(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Error::Storage),
        };
        let metadata = file.metadata().map_err(|_| Error::Storage)?;
        if !metadata.is_file() || metadata.len() > (maximum + 128) as u64 {
            return Err(Error::Tampered);
        }
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid()!=unsafe{libc::geteuid()} || metadata.nlink()!=1 || ![0o400,0o600].contains(&(metadata.mode()&0o7777)) {return Err(Error::Tampered);}
        }
        #[cfg(not(unix))]
        if private {return Err(Error::Configuration);}
        let mut framed = Vec::with_capacity(metadata.len() as usize);
        file.read_to_end(&mut framed).map_err(|_| Error::Storage)?;
        if framed.len() < MAGIC_V1.len() + 24 + 16 {
            return Err(Error::Tampered);
        }
        let (key_id, nonce_offset, aad) = if framed.starts_with(MAGIC_V1) {
            (
                "legacy".to_string(),
                4usize,
                associated_data_v1(tenant, digest),
            )
        } else if framed.starts_with(MAGIC_V2) {
            let key_len = *framed.get(4).ok_or(Error::Tampered)? as usize;
            if key_len == 0 || key_len > 64 || framed.len() < 5 + key_len + 24 + 16 {
                return Err(Error::Tampered);
            }
            let key_id = std::str::from_utf8(&framed[5..5 + key_len])
                .map_err(|_| Error::Tampered)?
                .to_string();
            validate_key_id(&key_id).map_err(|_| Error::Tampered)?;
            let aad = associated_data(tenant, digest, &key_id);
            (key_id, 5 + key_len, aad)
        } else {
            return Err(Error::Tampered);
        };
        let nonce =
            xnonce_from_bytes(&framed[nonce_offset..nonce_offset + 24]).ok_or(Error::Tampered)?;
        let ciphertext = &framed[nonce_offset + 24..];
        let key = Zeroizing::new(self.keys.key_for_tenant_key_id(tenant, &key_id)?);
        let cipher =
            XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| Error::Configuration)?;
        let mut plaintext = cipher
            .decrypt(
                &nonce,
                chacha20poly1305::aead::Payload {
                    msg: ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| Error::Tampered)?;
        if plaintext.len() > maximum || content_digest(&plaintext) != digest {
            plaintext.zeroize();
            return Err(Error::Tampered);
        }
        Ok(Some(plaintext))
    }

    /// Permanently remove one tenant-bound content object. The caller must first
    /// establish that its signed retention deadline has elapsed and persist the
    /// resulting audit transition. Missing objects are idempotent success so a
    /// failed audit write can be safely retried after the bytes are gone.
    pub fn delete_expired(&self, tenant: &str, digest: &str) -> Result<bool> {
        if self.read_only { return Err(Error::Configuration); }
        let path = self.path(tenant, digest)?;
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err(Error::Storage),
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(Error::Tampered);
        }
        fs::remove_file(&path).map_err(|_| Error::Storage)?;
        File::open(&self.root)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| Error::Storage)?;
        Ok(true)
    }

    fn path(&self, tenant: &str, digest: &str) -> Result<PathBuf> {
        let hex_digest = digest.strip_prefix("sha256:").ok_or(Error::Malformed)?;
        if tenant.is_empty()
            || tenant.len() > 128
            || !tenant
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
            || hex_digest.len() != 64
            || !hex_digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(Error::Malformed);
        }
        let tenant_hash = Sha256::digest(tenant.as_bytes());
        Ok(self
            .root
            .join(format!("{}-{hex_digest}.vxb", hex(&tenant_hash))))
    }
}

// chacha20poly1305 0.10 exposes GenericArray 0.14 nonce types. Its dependency
// enables the crate-wide deprecation notice while 0.10 still requires this API;
// keep that compatibility allowance isolated to the exact-length conversion.
#[allow(deprecated)]
fn xnonce_from_bytes(bytes: &[u8]) -> Option<XNonce> {
    let exact: &[u8; 24] = bytes.try_into().ok()?;
    Some(XNonce::clone_from_slice(exact))
}

fn content_digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}
fn associated_data(tenant: &str, digest: &str, key_id: &str) -> String {
    format!("veraxiv:evidence:v2\0{tenant}\0{digest}\0{key_id}")
}
fn associated_data_v1(tenant: &str, digest: &str) -> String {
    format!("veraxiv:evidence:v1\0{tenant}\0{digest}")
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
fn stored_key_id(path: &Path) -> Result<String> {
    let mut file = open_read_nofollow(path).map_err(|_| Error::Storage)?;
    let mut prefix = [0u8; 69];
    let count = file.read(&mut prefix).map_err(|_| Error::Storage)?;
    if count >= 4 && &prefix[..4] == MAGIC_V1 {
        return Ok("legacy-v1".into());
    }
    if count < 6 || &prefix[..4] != MAGIC_V2 {
        return Err(Error::Tampered);
    }
    let key_len = prefix[4] as usize;
    if key_len == 0 || key_len > 64 || count < 5 + key_len {
        return Err(Error::Tampered);
    }
    let key_id = std::str::from_utf8(&prefix[5..5 + key_len])
        .map_err(|_| Error::Tampered)?
        .to_string();
    validate_key_id(&key_id).map_err(|_| Error::Tampered)?;
    Ok(key_id)
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn create_private_new(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    options.open(path)
}
fn open_read_nofollow(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    }
    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::HashMap,
        fs,
        sync::{Arc, Mutex},
    };

    struct Keys;
    impl TenantKeyProvider for Keys {
        fn key_for_tenant(&self, tenant: &str) -> Result<[u8; 32]> {
            let mut key = [0u8; 32];
            for (slot, byte) in key.iter_mut().zip(Sha256::digest(tenant.as_bytes())) {
                *slot = byte;
            }
            Ok(key)
        }
    }
    struct VersionedKeys {
        active: Mutex<String>,
        keys: HashMap<String, [u8; 32]>,
    }
    impl TenantKeyProvider for VersionedKeys {
        fn key_for_tenant(&self, tenant: &str) -> Result<[u8; 32]> {
            let key_id = self.active_key_id(tenant)?;
            self.key_for_tenant_key_id(tenant, &key_id)
        }
        fn active_key_id(&self, _tenant: &str) -> Result<String> {
            Ok(self.active.lock().unwrap().clone())
        }
        fn key_for_tenant_key_id(&self, _tenant: &str, key_id: &str) -> Result<[u8; 32]> {
            self.keys.get(key_id).copied().ok_or(Error::Configuration)
        }
    }
    fn versioned_store(root: &Path) -> (BlobStore, Arc<VersionedKeys>) {
        let keys = Arc::new(VersionedKeys {
            active: Mutex::new("key-a".into()),
            keys: HashMap::from([
                ("key-a".into(), [0x11; 32]),
                ("key-b".into(), [0x22; 32]),
                ("legacy".into(), [0x11; 32]),
            ]),
        });
        (BlobStore::open(root, keys.clone()).unwrap(), keys)
    }
    fn store() -> (PathBuf, BlobStore) {
        let mut random = [0u8; 12];
        getrandom::getrandom(&mut random).unwrap();
        let root = std::env::temp_dir().join(format!("veraxiv-evidence-{}", hex(&random)));
        let store = BlobStore::open(&root, Arc::new(Keys)).unwrap();
        (root, store)
    }
    fn digest(bytes: &[u8]) -> String {
        content_digest(bytes)
    }

    #[test]
    fn encrypted_blob_round_trips_and_is_not_plaintext_on_disk() {
        let (root, store) = store();
        let content = b"private build attestation";
        store.put("tenant-a", &digest(content), content).unwrap();
        let path = store.path("tenant-a", &digest(content)).unwrap();
        let bytes = fs::read(path).unwrap();
        assert!(!bytes.windows(content.len()).any(|window| window == content));
        assert_eq!(
            store.get("tenant-a", &digest(content)).unwrap().unwrap(),
            content
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn another_tenant_cannot_resolve_the_same_object() {
        let (root, store) = store();
        let content = b"tenant-bound";
        let digest = digest(content);
        store.put("tenant-a", &digest, content).unwrap();
        assert!(store.get("tenant-b", &digest).unwrap().is_none());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn ciphertext_tampering_is_rejected() {
        let (root, store) = store();
        let content = b"integrity protected";
        let digest = digest(content);
        store.put("tenant-a", &digest, content).unwrap();
        let path = store.path("tenant-a", &digest).unwrap();
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(path, bytes).unwrap();
        assert_eq!(store.get("tenant-a", &digest), Err(Error::Tampered));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn blob_digest_mismatch_is_rejected_before_write() {
        let (root, store) = store();
        assert_eq!(
            store.put("tenant-a", &digest(b"expected"), b"different"),
            Err(Error::Digest)
        );
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn missing_object_is_explicit_absence() {
        let (root, store) = store();
        assert!(
            store
                .get("tenant-a", &digest(b"missing"))
                .unwrap()
                .is_none()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn expired_object_deletion_is_tenant_scoped_durable_and_idempotent() {
        let (root, store) = store();
        let content = b"retention-bound object";
        let digest = digest(content);
        store.put("tenant-a", &digest, content).unwrap();
        assert!(!store.delete_expired("tenant-b", &digest).unwrap());
        assert_eq!(store.get("tenant-a", &digest).unwrap().unwrap(), content);
        assert!(store.delete_expired("tenant-a", &digest).unwrap());
        assert_eq!(store.get("tenant-a", &digest).unwrap(), None);
        assert!(!store.delete_expired("tenant-a", &digest).unwrap());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn key_rotation_rewraps_objects_resumably_without_losing_reads() {
        let (root, _) = store();
        let (store, keys) = versioned_store(&root);
        let first = b"rotation keeps evidence readable";
        let second = b"another immutable evidence object";
        let first_digest = digest(first);
        let second_digest = digest(second);
        store.put("tenant-a", &first_digest, first).unwrap();
        store.put("tenant-a", &second_digest, second).unwrap();
        *keys.active.lock().unwrap() = "key-b".into();

        assert_eq!(
            store.get("tenant-a", &first_digest).unwrap().unwrap(),
            first
        );
        assert_eq!(store.rotate_tenant_key("tenant-a").unwrap(), 2);
        assert_eq!(
            store.get("tenant-a", &first_digest).unwrap().unwrap(),
            first
        );
        assert_eq!(
            store.get("tenant-a", &second_digest).unwrap().unwrap(),
            second
        );
        assert_eq!(
            stored_key_id(&store.path("tenant-a", &first_digest).unwrap()).unwrap(),
            "key-b"
        );
        assert_eq!(store.rotate_tenant_key("tenant-a").unwrap(), 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn legacy_v1_ciphertext_remains_readable_and_can_be_rotated() {
        let (root, _) = store();
        let (store, keys) = versioned_store(&root);
        let plaintext = b"legacy evidence survives key migration";
        let digest = digest(plaintext);
        let key = [0x11; 32];
        let cipher = XChaCha20Poly1305::new_from_slice(&key).unwrap();
        let nonce = [0x73; 24];
        let encrypted = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                chacha20poly1305::aead::Payload {
                    msg: plaintext,
                    aad: associated_data_v1("tenant-a", &digest).as_bytes(),
                },
            )
            .unwrap();
        let mut framed = MAGIC_V1.to_vec();
        framed.extend_from_slice(&nonce);
        framed.extend_from_slice(&encrypted);
        fs::write(store.path("tenant-a", &digest).unwrap(), framed).unwrap();
        assert_eq!(store.get("tenant-a", &digest).unwrap().unwrap(), plaintext);

        // The legacy key is still available while the active key moves forward.
        *keys.active.lock().unwrap() = "key-b".into();
        assert_eq!(store.rotate_tenant_key("tenant-a").unwrap(), 1);
        assert_eq!(store.get("tenant-a", &digest).unwrap().unwrap(), plaintext);
        fs::remove_dir_all(root).unwrap();
    }
}
