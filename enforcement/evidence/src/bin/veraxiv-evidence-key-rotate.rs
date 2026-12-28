use std::{env, path::PathBuf, process::ExitCode};
use veraxiv_evidence::{BlobStore, open_tenant_key_provider};

fn main() -> ExitCode {
    match run(env::args_os().skip(1).collect()) {
        Ok(count) => {
            println!("rewrapped_objects={count}");
            ExitCode::SUCCESS
        }
        Err(CliError::Usage) => {
            eprintln!(
                "usage: veraxiv-evidence-key-rotate <key-provider-directory-or-config> <object-directory> <tenant-id>"
            );
            ExitCode::from(2)
        }
        Err(CliError::Operation) => {
            eprintln!(
                "key rotation failed; verify the configured key provider, permissions, KMS access, and object directory"
            );
            ExitCode::FAILURE
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum CliError {
    Usage,
    Operation,
}

fn run(args: Vec<std::ffi::OsString>) -> Result<usize, CliError> {
    if args.len() != 3 {
        return Err(CliError::Usage);
    }
    let key_provider_path = PathBuf::from(&args[0]);
    let object_directory = PathBuf::from(&args[1]);
    let tenant_id = args[2].to_str().ok_or(CliError::Usage)?;
    let keys = open_tenant_key_provider(key_provider_path).map_err(|_| CliError::Operation)?;
    let store = BlobStore::open(object_directory, keys).map_err(|_| CliError::Operation)?;
    store
        .rotate_tenant_key(tenant_id)
        .map_err(|_| CliError::Operation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{fs, io::Write, sync::Arc};
    use veraxiv_evidence::OwnerFileTenantKeyProvider;

    #[test]
    fn command_requires_exact_paths_and_utf8_tenant_id() {
        assert!(run(vec![]).is_err());
        assert!(run(vec!["keys".into(), "objects".into()]).is_err());
        assert!(
            run(vec![
                "keys".into(),
                "objects".into(),
                "tenant/invalid".into()
            ])
            .is_err()
        );
        assert!(
            run(vec![
                "keys".into(),
                "objects".into(),
                std::ffi::OsString::from_vec(vec![0xff])
            ])
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn command_rewraps_legacy_objects_using_active_file_key() {
        use std::os::unix::fs::PermissionsExt;
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random).unwrap();
        let suffix = random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let root = env::temp_dir().join(format!("veraxiv-key-rotate-cli-{suffix}"));
        let keys_root = root.join("keys");
        let objects_root = root.join("objects");
        fs::create_dir_all(&keys_root).unwrap();
        fs::create_dir_all(&objects_root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&keys_root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&objects_root, fs::Permissions::from_mode(0o700)).unwrap();

        let tenant = "tenant-cli";
        let hash = Sha256::digest(tenant.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        write_private(&keys_root.join(format!("tenant-{hash}.key")), &[0x37; 32]);
        write_private(
            &keys_root.join(format!("tenant-{hash}.key-next.key")),
            &[0x73; 32],
        );
        let keys = Arc::new(OwnerFileTenantKeyProvider::open(&keys_root).unwrap());
        let store = BlobStore::open(&objects_root, keys).unwrap();
        let payload = b"CLI rotation fixture";
        let digest = format!("sha256:{:x}", Sha256::digest(payload));
        store.put(tenant, &digest, payload).unwrap();
        drop(store);
        write_private(
            &keys_root.join(format!("tenant-{hash}.active")),
            b"key-next\n",
        );

        assert_eq!(
            run(vec![
                keys_root.clone().into(),
                objects_root.clone().into(),
                tenant.into()
            ])
            .unwrap(),
            1
        );
        let keys = Arc::new(OwnerFileTenantKeyProvider::open(&keys_root).unwrap());
        let store = BlobStore::open(&objects_root, keys).unwrap();
        assert_eq!(store.get(tenant, &digest).unwrap().unwrap(), payload);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    fn write_private(path: &std::path::Path, bytes: &[u8]) {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(bytes).unwrap();
    }

    #[cfg(unix)]
    use std::os::unix::ffi::OsStringExt;
}
