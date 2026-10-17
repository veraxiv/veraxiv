//! Private application-data custody only. No authorization, public delivery,
//! generic evidence registration, model export or managed credential resolver.
use crate::{BlobStore, Error, Result, TenantKeyProvider};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
};
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"veraxiv:application-secret-payload:v1";
const MAGIC: &[u8; 4] = b"VXS1";
pub const MAX_SECRET_VALUE_BYTES: usize = 16 * 1024;
const MAX_VALUE: usize = MAX_SECRET_VALUE_BYTES;
pub const MAX_SECRET_PACKET_BYTES: usize = 4 + 32 + 2 + 128 + 2 + 35 + 4 + MAX_VALUE;
const MAX_PACKET: usize = MAX_SECRET_PACKET_BYTES;

/// Apply in each native process before handling an application-secret value.
/// This affects only the current process, not machine/user configuration.
pub fn disable_process_core_dumps() -> Result<()> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
        return Err(Error::Configuration);
    }
    #[cfg(target_os = "linux")]
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(Error::Configuration);
    }
    Ok(())
}

/// Metadata contains a salted packet commitment, never a raw value digest.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecretVersionRef {
    pub secret_id: String,
    pub version_id: String,
    pub object_digest: String,
}
impl SecretVersionRef {
    pub fn validate(&self) -> Result<()> {
        let version = self
            .version_id
            .strip_prefix("sv-")
            .ok_or(Error::Malformed)?;
        let digest = self
            .object_digest
            .strip_prefix("sha256:")
            .ok_or(Error::Malformed)?;
        if !identifier(&self.secret_id)
            || version.len() != 32
            || !lower_hex(version)
            || digest.len() != 64
            || !lower_hex(digest)
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }
}
/// Intentionally has no Debug, Display, Serialize or implicit dereference.
/// This clears this owned buffer on drop, not every caller/OS/compiler copy.
pub struct SecretBytes(Zeroizing<Vec<u8>>);
impl SecretBytes {
    pub(crate) fn from_response(bytes: Vec<u8>) -> Result<Self> {
        let bytes = Zeroizing::new(bytes);
        if bytes.is_empty() || bytes.len() > MAX_VALUE {
            return Err(Error::Malformed);
        }
        Ok(Self(bytes))
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// A checked content-bound private transport packet, not permission. The salt
/// stays inside native custody/runner/gateway transport and out of public logs.
/// No Debug/Display/Serialize or implicit dereference is implemented.
pub struct SecretPacket {
    packet: Zeroizing<Vec<u8>>,
    value: std::ops::Range<usize>,
}
impl SecretPacket {
    pub fn from_bytes(reference: &SecretVersionRef, bytes: Vec<u8>) -> Result<Self> {
        let packet = Zeroizing::new(bytes);
        reference.validate()?;
        if packet.len() > MAX_PACKET
            || veraxiv_crypto::raw_digest(&packet) != reference.object_digest
        {
            return Err(Error::Tampered);
        }
        let mut cursor = 0;
        if take(&packet, &mut cursor, 4)? != MAGIC {
            return Err(Error::Tampered);
        }
        take(&packet, &mut cursor, 32)?;
        let id_length = u16::from_be_bytes(
            take(&packet, &mut cursor, 2)?
                .try_into()
                .map_err(|_| Error::Tampered)?,
        ) as usize;
        if id_length > 128
            || take(&packet, &mut cursor, id_length)? != reference.secret_id.as_bytes()
        {
            return Err(Error::Tampered);
        }
        let version_length = u16::from_be_bytes(
            take(&packet, &mut cursor, 2)?
                .try_into()
                .map_err(|_| Error::Tampered)?,
        ) as usize;
        if version_length != 35
            || take(&packet, &mut cursor, version_length)? != reference.version_id.as_bytes()
        {
            return Err(Error::Tampered);
        }
        let size = u32::from_be_bytes(
            take(&packet, &mut cursor, 4)?
                .try_into()
                .map_err(|_| Error::Tampered)?,
        ) as usize;
        if size == 0 || size > MAX_VALUE {
            return Err(Error::Tampered);
        }
        let start = cursor;
        take(&packet, &mut cursor, size)?;
        if cursor != packet.len() {
            return Err(Error::Tampered);
        }
        Ok(Self {
            packet,
            value: start..cursor,
        })
    }
    pub fn packet_bytes(&self) -> &[u8] {
        &self.packet
    }
    /// Caller must separately establish current original-recipient authority.
    pub fn value_bytes(&self) -> &[u8] {
        &self.packet[self.value.clone()]
    }
}

struct PurposeKeys(Arc<dyn TenantKeyProvider>);
impl PurposeKeys {
    fn derive(&self, tenant: &str, key_id: &str) -> Result<[u8; 32]> {
        let source = Zeroizing::new(self.0.key_for_tenant_key_id(tenant, key_id)?);
        let mut output = [0u8; 32];
        Hkdf::<Sha256>::new(Some(DOMAIN), source.as_ref())
            .expand(tenant.as_bytes(), &mut output)
            .map_err(|_| Error::Configuration)?;
        Ok(output)
    }
}
impl TenantKeyProvider for PurposeKeys {
    fn key_for_tenant(&self, tenant: &str) -> Result<[u8; 32]> {
        self.derive(tenant, &self.0.active_key_id(tenant)?)
    }
    fn active_key_id(&self, tenant: &str) -> Result<String> {
        self.0.active_key_id(tenant)
    }
    fn key_for_tenant_key_id(&self, tenant: &str, key_id: &str) -> Result<[u8; 32]> {
        self.derive(tenant, key_id)
    }
}

struct Source {
    tenant: String,
    root: PathBuf,
    identity: (u64, u64),
    blobs: BlobStore,
}
impl Source {
    fn open(
        root: &Path,
        tenant: String,
        keys: Arc<dyn TenantKeyProvider>,
        read_only: bool,
    ) -> Result<Self> {
        if !identifier(&tenant) {
            return Err(Error::Configuration);
        }
        let identity = private_root(root)?;
        let keys = Arc::new(PurposeKeys(keys));
        let blobs = if read_only {
            BlobStore::open_read_only(root, keys)?
        } else {
            BlobStore::open(root, keys)?
        };
        let source = Self {
            tenant,
            root: root.into(),
            identity,
            blobs,
        };
        source.check()?;
        Ok(source)
    }
    fn check(&self) -> Result<()> {
        if private_root(&self.root)? != self.identity {
            return Err(Error::Configuration);
        }
        Ok(())
    }
}
/// Separate provisioning surface. Accepts explicit application-data bytes,
/// never file paths, provider credentials or caller-selected version aliases.
pub struct SecretProvisioner(Source);
impl SecretProvisioner {
    pub fn open(
        root: impl AsRef<Path>,
        trusted_tenant: String,
        keys: Arc<dyn TenantKeyProvider>,
    ) -> Result<Self> {
        Ok(Self(Source::open(
            root.as_ref(),
            trusted_tenant,
            keys,
            false,
        )?))
    }
    pub fn provision(&self, secret_id: &str, value: &[u8]) -> Result<SecretVersionRef> {
        if !identifier(secret_id) || value.is_empty() || value.len() > MAX_VALUE {
            return Err(Error::Malformed);
        }
        self.0.check()?;
        let mut version = [0u8; 16];
        let mut salt = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut version).map_err(|_| Error::Storage)?;
        getrandom::getrandom(salt.as_mut()).map_err(|_| Error::Storage)?;
        let version_id = format!("sv-{}", hex(&version));
        let mut packet = Zeroizing::new(Vec::with_capacity(MAX_PACKET));
        packet.extend_from_slice(MAGIC);
        packet.extend_from_slice(salt.as_ref());
        packet.extend_from_slice(&(secret_id.len() as u16).to_be_bytes());
        packet.extend_from_slice(secret_id.as_bytes());
        packet.extend_from_slice(&(version_id.len() as u16).to_be_bytes());
        packet.extend_from_slice(version_id.as_bytes());
        packet.extend_from_slice(&(value.len() as u32).to_be_bytes());
        packet.extend_from_slice(value);
        let object_digest = veraxiv_crypto::raw_digest(&packet);
        self.0.blobs.put(&self.0.tenant, &object_digest, &packet)?;
        self.0.check()?;
        Ok(SecretVersionRef {
            secret_id: secret_id.into(),
            version_id,
            object_digest,
        })
    }
}
/// No provisioning, rewrite, rewrap or deletion operation on the runtime reader.
/// Native callers must establish current exact authorization before invoking it.
pub struct SecretReader(Source);
impl SecretReader {
    pub fn open(
        root: impl AsRef<Path>,
        trusted_tenant: String,
        keys: Arc<dyn TenantKeyProvider>,
    ) -> Result<Self> {
        Ok(Self(Source::open(
            root.as_ref(),
            trusted_tenant,
            keys,
            true,
        )?))
    }
    pub fn read_exact(&self, reference: &SecretVersionRef) -> Result<SecretBytes> {
        let packet = self.read_packet_exact(reference)?;
        Ok(SecretBytes(Zeroizing::new(packet.value_bytes().to_vec())))
    }
    pub fn read_packet_exact(&self, reference: &SecretVersionRef) -> Result<SecretPacket> {
        reference.validate()?;
        self.0.check()?;
        let bytes = self
            .0
            .blobs
            .get_private_bounded(&self.0.tenant, &reference.object_digest, MAX_PACKET)?
            .ok_or(Error::NotFound)?;
        let packet = SecretPacket::from_bytes(reference, bytes)?;
        self.0.check()?;
        Ok(packet)
    }
}
fn private_root(root: &Path) -> Result<(u64, u64)> {
    let meta = fs::symlink_metadata(root).map_err(|_| Error::Configuration)?;
    if !root.is_absolute()
        || meta.file_type().is_symlink()
        || !meta.is_dir()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o7777 != 0o700
        || fs::canonicalize(root).map_err(|_| Error::Configuration)? != root
    {
        return Err(Error::Configuration);
    }
    Ok((meta.dev(), meta.ino()))
}
fn take<'a>(packet: &'a [u8], cursor: &mut usize, length: usize) -> Result<&'a [u8]> {
    let end = cursor
        .checked_add(length)
        .filter(|end| *end <= packet.len())
        .ok_or(Error::Tampered)?;
    let value = &packet[*cursor..end];
    *cursor = end;
    Ok(value)
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}
fn lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        time::Instant,
    };
    const VALUE: &[u8] = b"SYNTHETIC_APPLICATION_DATA_ONLY";
    struct Keys {
        reads: AtomicUsize,
        fail: AtomicBool,
    }
    impl TenantKeyProvider for Keys {
        fn key_for_tenant(&self, _: &str) -> Result<[u8; 32]> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                return Err(Error::Unavailable);
            }
            Ok([37; 32])
        }
    }
    struct Fixture {
        base: PathBuf,
        root: PathBuf,
        keys: Arc<Keys>,
    }
    impl Fixture {
        fn new() -> Self {
            let mut random = [0u8; 16];
            getrandom::getrandom(&mut random).unwrap();
            let base = fs::canonicalize(std::env::temp_dir())
                .unwrap()
                .join(format!("vrx-secret-{}", hex(&random)));
            fs::create_dir(&base).unwrap();
            fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
            let root = base.join("objects");
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            Self {
                base,
                root,
                keys: Arc::new(Keys {
                    reads: AtomicUsize::new(0),
                    fail: AtomicBool::new(false),
                }),
            }
        }
        fn provisioner(&self) -> SecretProvisioner {
            SecretProvisioner::open(&self.root, "tenant-a".into(), self.keys.clone()).unwrap()
        }
        fn reader(&self) -> SecretReader {
            SecretReader::open(&self.root, "tenant-a".into(), self.keys.clone()).unwrap()
        }
        fn path(&self, r: &SecretVersionRef, tenant: &str) -> PathBuf {
            self.root.join(format!(
                "{:x}-{}.vxb",
                Sha256::digest(tenant.as_bytes()),
                &r.object_digest[7..]
            ))
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }
    #[test]
    fn transport_packet_roundtrips_maximum_binary_value_without_exposing_salt() {
        let f = Fixture::new();
        let value: Vec<u8> = (0..MAX_VALUE).map(|n| (n % 256) as u8).collect();
        let reference = f.provisioner().provision(&"x".repeat(128), &value).unwrap();
        let packet = f.reader().read_packet_exact(&reference).unwrap();
        assert_eq!(packet.packet_bytes().len(), MAX_PACKET);
        let received =
            SecretPacket::from_bytes(&reference, packet.packet_bytes().to_vec()).unwrap();
        assert_eq!(received.value_bytes(), value);
        assert_ne!(received.packet_bytes(), received.value_bytes());
    }
    #[test]
    fn transport_packet_rejects_modified_salt_header_or_value_under_original_commitment() {
        let f = Fixture::new();
        let reference = f.provisioner().provision("secret-a", VALUE).unwrap();
        let packet = f.reader().read_packet_exact(&reference).unwrap();
        for offset in [0, 4, 35, 36, packet.packet_bytes().len() - 1] {
            let mut changed = packet.packet_bytes().to_vec();
            changed[offset] ^= 1;
            assert!(SecretPacket::from_bytes(&reference, changed).is_err());
        }
    }
    #[test]
    fn transport_packet_rejects_other_logical_id_and_version_even_with_same_digest() {
        let f = Fixture::new();
        let reference = f.provisioner().provision("secret-a", VALUE).unwrap();
        let packet = f.reader().read_packet_exact(&reference).unwrap();
        let mut other = reference.clone();
        other.secret_id = "secret-b".into();
        assert!(SecretPacket::from_bytes(&other, packet.packet_bytes().to_vec()).is_err());
        other = reference.clone();
        other.version_id = format!("sv-{}", "f".repeat(32));
        if other.version_id == reference.version_id {
            other.version_id = format!("sv-{}", "0".repeat(32));
        }
        assert!(SecretPacket::from_bytes(&other, packet.packet_bytes().to_vec()).is_err());
    }
    #[test]
    fn transport_packet_checks_complete_framing_even_with_recomputed_commitment() {
        let f = Fixture::new();
        let reference = f.provisioner().provision("secret-a", VALUE).unwrap();
        let packet = f.reader().read_packet_exact(&reference).unwrap();
        for length in [0, 4, 36, 38, packet.packet_bytes().len() - 1] {
            let changed = packet.packet_bytes()[..length].to_vec();
            let mut other = reference.clone();
            other.object_digest = veraxiv_crypto::raw_digest(&changed);
            assert!(SecretPacket::from_bytes(&other, changed).is_err());
        }
        for size in [packet.packet_bytes().len() + 1, MAX_PACKET + 1] {
            let mut changed = packet.packet_bytes().to_vec();
            changed.resize(size, 0);
            let mut other = reference.clone();
            other.object_digest = veraxiv_crypto::raw_digest(&changed);
            assert!(SecretPacket::from_bytes(&other, changed).is_err());
        }
    }
    #[test]
    fn transport_packet_refuses_authenticated_invalid_declared_lengths() {
        let f = Fixture::new();
        let reference = f.provisioner().provision("secret-a", VALUE).unwrap();
        let packet = f.reader().read_packet_exact(&reference).unwrap();
        let version_offset = 38 + reference.secret_id.len();
        let value_offset = version_offset + 2 + reference.version_id.len();
        for (offset, replacement) in [
            (36, vec![0, 0]),
            (36, vec![0, 129]),
            (version_offset, vec![0, 34]),
            (value_offset, 0u32.to_be_bytes().to_vec()),
            (
                value_offset,
                ((MAX_VALUE + 1) as u32).to_be_bytes().to_vec(),
            ),
            (
                value_offset,
                ((VALUE.len() - 1) as u32).to_be_bytes().to_vec(),
            ),
        ] {
            let mut changed = packet.packet_bytes().to_vec();
            changed[offset..offset + replacement.len()].copy_from_slice(&replacement);
            let mut other = reference.clone();
            other.object_digest = veraxiv_crypto::raw_digest(&changed);
            assert!(SecretPacket::from_bytes(&other, changed).is_err());
        }
    }
    #[test]
    fn exact_private_version_roundtrips_binary_value_and_retains_only_ciphertext() {
        let f = Fixture::new();
        let reference = f.provisioner().provision("secret-a", VALUE).unwrap();
        let reader = f.reader();
        let value = reader.read_exact(&reference).unwrap();
        assert_eq!(value.as_bytes(), VALUE);
        let bytes = fs::read(f.path(&reference, "tenant-a")).unwrap();
        assert!(!bytes.windows(VALUE.len()).any(|w| w == VALUE));
        assert_eq!(
            fs::metadata(f.path(&reference, "tenant-a"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    #[test]
    fn equal_values_have_distinct_opaque_versions_and_salted_commitments() {
        let f = Fixture::new();
        let writer = f.provisioner();
        let a = writer.provision("secret-a", VALUE).unwrap();
        let b = writer.provision("secret-a", VALUE).unwrap();
        assert_ne!(a.version_id, b.version_id);
        assert_ne!(a.object_digest, b.object_digest);
        assert_ne!(a.object_digest, veraxiv_crypto::raw_digest(VALUE));
        assert_ne!(b.object_digest, veraxiv_crypto::raw_digest(VALUE));
        assert_eq!(f.reader().read_exact(&a).unwrap().as_bytes(), VALUE);
        assert_eq!(f.reader().read_exact(&b).unwrap().as_bytes(), VALUE);
    }
    #[test]
    fn changed_logical_id_or_version_cannot_select_another_payload() {
        let f = Fixture::new();
        let original = f.provisioner().provision("secret-a", VALUE).unwrap();
        let reader = f.reader();
        let mut changed = original.clone();
        changed.secret_id = "secret-b".into();
        assert!(reader.read_exact(&changed).is_err());
        changed = original.clone();
        changed.version_id = format!("sv-{}", "a".repeat(32));
        assert!(reader.read_exact(&changed).is_err());
        assert_eq!(reader.read_exact(&original).unwrap().as_bytes(), VALUE);
    }
    #[test]
    fn generic_evidence_and_foreign_tenant_ciphertext_cannot_be_repurposed() {
        let f = Fixture::new();
        let reference = f.provisioner().provision("secret-a", VALUE).unwrap();
        let generic = BlobStore::open_read_only(&f.root, f.keys.clone()).unwrap();
        assert!(generic.get("tenant-a", &reference.object_digest).is_err());
        let foreign = f.path(&reference, "tenant-b");
        fs::copy(f.path(&reference, "tenant-a"), &foreign).unwrap();
        fs::set_permissions(&foreign, fs::Permissions::from_mode(0o600)).unwrap();
        let reader = SecretReader::open(&f.root, "tenant-b".into(), f.keys.clone()).unwrap();
        assert!(reader.read_exact(&reference).is_err());
    }
    #[test]
    fn missing_keys_do_not_fall_back_or_rewrite_the_ciphertext() {
        let f = Fixture::new();
        let reference = f.provisioner().provision("secret-a", VALUE).unwrap();
        let before = fs::read(f.path(&reference, "tenant-a")).unwrap();
        f.keys.fail.store(true, Ordering::SeqCst);
        assert!(f.reader().read_exact(&reference).is_err());
        assert_eq!(fs::read(f.path(&reference, "tenant-a")).unwrap(), before);
        f.keys.fail.store(false, Ordering::SeqCst);
        assert_eq!(f.reader().read_exact(&reference).unwrap().as_bytes(), VALUE);
    }
    #[test]
    fn invalid_inputs_are_rejected_before_key_access_or_new_objects() {
        let f = Fixture::new();
        let writer = f.provisioner();
        for id in ["", "../secret", "secret/a", "secret a"] {
            assert!(writer.provision(id, VALUE).is_err());
        }
        assert!(writer.provision("secret-a", &[]).is_err());
        assert!(
            writer
                .provision("secret-a", &vec![0u8; MAX_VALUE + 1])
                .is_err()
        );
        let reader = f.reader();
        for r in [
            SecretVersionRef {
                secret_id: "../secret".into(),
                version_id: format!("sv-{}", "a".repeat(32)),
                object_digest: format!("sha256:{}", "a".repeat(64)),
            },
            SecretVersionRef {
                secret_id: "secret-a".into(),
                version_id: "latest".into(),
                object_digest: format!("sha256:{}", "a".repeat(64)),
            },
        ] {
            assert!(reader.read_exact(&r).is_err());
        }
        assert_eq!(f.keys.reads.load(Ordering::SeqCst), 0);
        assert_eq!(fs::read_dir(&f.root).unwrap().count(), 0);
    }
    #[test]
    fn public_symlink_and_replaced_roots_fail_before_keys() {
        let f = Fixture::new();
        let reader = f.reader();
        let reference = SecretVersionRef {
            secret_id: "secret-a".into(),
            version_id: format!("sv-{}", "a".repeat(32)),
            object_digest: format!("sha256:{}", "a".repeat(64)),
        };
        fs::set_permissions(&f.root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(reader.read_exact(&reference).is_err());
        assert!(SecretReader::open(&f.root, "tenant-a".into(), f.keys.clone()).is_err());
        fs::set_permissions(&f.root, fs::Permissions::from_mode(0o700)).unwrap();
        let link = f.base.join("link");
        symlink(&f.root, &link).unwrap();
        assert!(SecretReader::open(link, "tenant-a".into(), f.keys.clone()).is_err());
        fs::rename(&f.root, f.base.join("retired")).unwrap();
        fs::create_dir(&f.root).unwrap();
        fs::set_permissions(&f.root, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(reader.read_exact(&reference).is_err());
        assert_eq!(f.keys.reads.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn public_hardlinked_symlink_or_fifo_objects_refuse_without_blocking() {
        let f = Fixture::new();
        let reference = f.provisioner().provision("secret-a", VALUE).unwrap();
        let path = f.path(&reference, "tenant-a");
        let reader = f.reader();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(reader.read_exact(&reference).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let link = f.base.join("linked");
        fs::hard_link(&path, &link).unwrap();
        assert!(reader.read_exact(&reference).is_err());
        fs::remove_file(link).unwrap();
        let saved = f.base.join("saved");
        fs::rename(&path, &saved).unwrap();
        symlink(&saved, &path).unwrap();
        assert!(reader.read_exact(&reference).is_err());
        fs::remove_file(&path).unwrap();
        let cpath = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
        let start = Instant::now();
        assert!(reader.read_exact(&reference).is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
        fs::remove_file(&path).unwrap();
        fs::rename(saved, &path).unwrap();
        assert_eq!(reader.read_exact(&reference).unwrap().as_bytes(), VALUE);
    }
    #[test]
    fn authenticated_but_malformed_packets_do_not_release_data() {
        let f = Fixture::new();
        let writer = f.provisioner();
        let original = writer.provision("secret-a", VALUE).unwrap();
        let packet = writer
            .0
            .blobs
            .get("tenant-a", &original.object_digest)
            .unwrap()
            .unwrap();
        let reader = f.reader();
        for kind in ["magic", "truncated", "trailing"] {
            let mut bad = packet.clone();
            match kind {
                "magic" => bad[0] ^= 1,
                "truncated" => {
                    bad.pop();
                }
                _ => bad.push(0),
            };
            let mut reference = original.clone();
            reference.object_digest = veraxiv_crypto::raw_digest(&bad);
            writer
                .0
                .blobs
                .put("tenant-a", &reference.object_digest, &bad)
                .unwrap();
            assert!(reader.read_exact(&reference).is_err());
        }
    }
    #[test]
    fn ciphertext_size_is_bounded_before_key_acquisition() {
        let f = Fixture::new();
        let reference = f.provisioner().provision("secret-a", VALUE).unwrap();
        let path = f.path(&reference, "tenant-a");
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_len((MAX_PACKET + 129) as u64)
            .unwrap();
        f.keys.reads.store(0, Ordering::SeqCst);
        assert!(f.reader().read_exact(&reference).is_err());
        assert_eq!(f.keys.reads.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn key_derivation_is_separate_for_tenants_and_generic_evidence() {
        let f = Fixture::new();
        let keys = PurposeKeys(f.keys.clone());
        let a = keys.key_for_tenant("tenant-a").unwrap();
        let b = keys.key_for_tenant("tenant-b").unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [37; 32]);
        assert_eq!(a, keys.key_for_tenant_key_id("tenant-a", "legacy").unwrap());
    }
    #[test]
    fn historical_key_ids_remain_exact_and_missing_history_cannot_fall_back() {
        use std::sync::Mutex;
        struct Rotating {
            active: Mutex<String>,
            historical: AtomicBool,
        }
        impl TenantKeyProvider for Rotating {
            fn key_for_tenant(&self, tenant: &str) -> Result<[u8; 32]> {
                self.key_for_tenant_key_id(tenant, &self.active_key_id(tenant)?)
            }
            fn active_key_id(&self, _: &str) -> Result<String> {
                Ok(self.active.lock().unwrap().clone())
            }
            fn key_for_tenant_key_id(&self, _: &str, id: &str) -> Result<[u8; 32]> {
                match id {
                    "key-a" if self.historical.load(Ordering::SeqCst) => Ok([21; 32]),
                    "key-b" => Ok([22; 32]),
                    _ => Err(Error::Unavailable),
                }
            }
        }
        let f = Fixture::new();
        let keys = Arc::new(Rotating {
            active: Mutex::new("key-a".into()),
            historical: AtomicBool::new(true),
        });
        let writer = SecretProvisioner::open(&f.root, "tenant-a".into(), keys.clone()).unwrap();
        let first = writer.provision("secret-a", VALUE).unwrap();
        *keys.active.lock().unwrap() = "key-b".into();
        let second = writer
            .provision("secret-a", b"SYNTHETIC_NEXT_VALUE")
            .unwrap();
        let reader = SecretReader::open(&f.root, "tenant-a".into(), keys.clone()).unwrap();
        assert_eq!(reader.read_exact(&first).unwrap().as_bytes(), VALUE);
        assert_eq!(
            reader.read_exact(&second).unwrap().as_bytes(),
            b"SYNTHETIC_NEXT_VALUE"
        );
        keys.historical.store(false, Ordering::SeqCst);
        assert!(reader.read_exact(&first).is_err());
        assert!(reader.read_exact(&second).is_ok());
    }
    #[test]
    fn root_replacement_during_key_read_refuses_the_decrypted_value() {
        struct Swapping {
            root: PathBuf,
            old: PathBuf,
        }
        impl TenantKeyProvider for Swapping {
            fn key_for_tenant(&self, _: &str) -> Result<[u8; 32]> {
                fs::rename(&self.root, &self.old).map_err(|_| Error::Storage)?;
                fs::create_dir(&self.root).map_err(|_| Error::Storage)?;
                fs::set_permissions(&self.root, fs::Permissions::from_mode(0o700))
                    .map_err(|_| Error::Storage)?;
                Ok([37; 32])
            }
        }
        let f = Fixture::new();
        let reference = f.provisioner().provision("secret-a", VALUE).unwrap();
        let reader = SecretReader::open(
            &f.root,
            "tenant-a".into(),
            Arc::new(Swapping {
                root: f.root.clone(),
                old: f.base.join("during-read"),
            }),
        )
        .unwrap();
        assert!(reader.read_exact(&reference).is_err());
    }
}
