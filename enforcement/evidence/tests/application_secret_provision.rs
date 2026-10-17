#![cfg(unix)]
//! Actual local CLI/private file provider/ciphertext checks. No live authority,
//! hosted provider, runtime installation or original identity proof is claimed.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};
use veraxiv_evidence::{
    application_secret::{SecretReader, SecretVersionRef},
    open_tenant_key_provider,
};
const VALUE: &[u8] = b"SYNTHETIC_LOCAL_APPLICATION_PAYLOAD";
struct Fixture {
    base: PathBuf,
    root: PathBuf,
    keys: PathBuf,
    profile: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        assert_ne!(
            unsafe { libc::geteuid() },
            0,
            "local provisioning checks require a nonroot owner"
        );
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random).unwrap();
        let name = random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let base = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("vrx-secret-cli-{name}"));
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let root = base.join("objects");
        let keys = base.join("keys");
        for path in [&root, &keys] {
            fs::create_dir(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let profile = base.join("profile.json");
        let f = Self {
            base,
            root,
            keys,
            profile,
        };
        let key = f
            .keys
            .join(format!("tenant-{:x}.key", Sha256::digest(b"tenant-a")));
        fs::write(&key, [41u8; 32]).unwrap();
        fs::set_permissions(key, fs::Permissions::from_mode(0o600)).unwrap();
        f.write(f.config());
        f
    }
    fn config(&self) -> Value {
        json!({"schema_version":"1.0","tenant_id":"tenant-a","secret_id":"secret-a","source_class":"APPLICATION_DATA","object_directory":self.root,"key_provider_path":self.keys})
    }
    fn write(&self, v: Value) {
        self.raw(&serde_json::to_vec(&v).unwrap());
    }
    fn raw(&self, raw: &[u8]) {
        fs::write(&self.profile, raw).unwrap();
        fs::set_permissions(&self.profile, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fn command(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_veraxiv-secret-provision"));
        c.arg(&self.profile)
            .env("VERAXIV_RUNTIME_MODE", "LOCAL_SANDBOX")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }
    fn run(&self, bytes: &[u8]) -> Output {
        self.run_command(self.command(), bytes)
    }
    fn run_command(&self, mut command: Command, bytes: &[u8]) -> Output {
        let mut child = command.spawn().unwrap();
        let mut input = child.stdin.take().unwrap();
        let _ = input.write_all(bytes);
        drop(input);
        let end = Instant::now() + Duration::from_secs(3);
        loop {
            if child.try_wait().unwrap().is_some() {
                return child.wait_with_output().unwrap();
            }
            if Instant::now() > end {
                let _ = child.kill();
                let _ = child.wait();
                panic!("owned provisioner exceeded its task deadline");
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
    fn read(&self, output: &Output) -> Vec<u8> {
        assert!(output.status.success(), "local CLI must succeed");
        assert!(output.stderr.is_empty());
        let metadata: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(metadata["authority"], "NONE");
        assert_eq!(metadata["runtime_installation"], "NOT_INSTALLED");
        assert!(!output.stdout.windows(VALUE.len()).any(|w| w == VALUE));
        let reference: SecretVersionRef =
            serde_json::from_value(metadata["version_ref"].clone()).unwrap();
        let reader = SecretReader::open(
            &self.root,
            "tenant-a".into(),
            open_tenant_key_provider(&self.keys).unwrap(),
        )
        .unwrap();
        reader.read_exact(&reference).unwrap().as_bytes().to_vec()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}
fn refused(output: Output) {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"APPLICATION_SECRET_PROVISION_REFUSED\n");
}
#[test]
fn actual_cli_provisions_ciphertext_via_private_local_key_without_runtime_authority() {
    let f = Fixture::new();
    let output = f.run(VALUE);
    assert_eq!(f.read(&output), VALUE);
    for file in fs::read_dir(&f.root).unwrap() {
        let bytes = fs::read(file.unwrap().path()).unwrap();
        assert!(!bytes.windows(VALUE.len()).any(|w| w == VALUE));
    }
}
#[test]
fn repeated_explicit_provisions_create_distinct_versions_not_an_alias_overwrite() {
    let f = Fixture::new();
    let first = f.run(VALUE);
    let second = f.run(VALUE);
    assert_eq!(f.read(&first), VALUE);
    assert_eq!(f.read(&second), VALUE);
    let a: Value = serde_json::from_slice(&first.stdout).unwrap();
    let b: Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_ne!(a["version_ref"], b["version_ref"]);
    assert_eq!(fs::read_dir(&f.root).unwrap().count(), 2);
}
#[test]
fn hosted_unset_unknown_modes_refuse_before_any_provision() {
    let f = Fixture::new();
    for mode in [None, Some("HOSTED_MANAGED"), Some("unknown")] {
        let mut command = f.command();

        if let Some(mode) = mode {
            command.env("VERAXIV_RUNTIME_MODE", mode);
        } else {
            command.env_remove("VERAXIV_RUNTIME_MODE");
        }
        refused(f.run_command(command, VALUE));
    }
    assert_eq!(fs::read_dir(&f.root).unwrap().count(), 0);
}
#[test]
fn duplicate_unknown_managed_credential_and_null_profile_fields_refuse() {
    let f = Fixture::new();
    let raw = serde_json::to_string(&f.config()).unwrap();
    f.raw(
        raw.replacen('{', "{\"tenant_id\":\"hidden\",", 1)
            .as_bytes(),
    );
    refused(f.run(VALUE));
    for (field, value) in [
        ("source_class", json!("MANAGED_CREDENTIAL")),
        ("tenant_id", Value::Null),
        ("schema_version", json!("2.0")),
        ("value", json!("SYNTHETIC_HIDDEN_INPUT")),
    ] {
        let mut profile = f.config();
        profile[field] = value;
        f.write(profile);
        refused(f.run(VALUE));
    }
    assert_eq!(fs::read_dir(&f.root).unwrap().count(), 0);
}
#[test]
fn public_hardlinked_symlink_and_fifo_profiles_refuse_promptly() {
    let f = Fixture::new();
    fs::set_permissions(&f.profile, fs::Permissions::from_mode(0o644)).unwrap();
    refused(f.run(VALUE));
    fs::set_permissions(&f.profile, fs::Permissions::from_mode(0o600)).unwrap();
    let link = f.base.join("hardlink.json");
    fs::hard_link(&f.profile, &link).unwrap();
    refused(f.run(VALUE));
    fs::remove_file(link).unwrap();
    let saved = f.base.join("saved.json");
    fs::rename(&f.profile, &saved).unwrap();
    symlink(&saved, &f.profile).unwrap();
    refused(f.run(VALUE));
    fs::remove_file(&f.profile).unwrap();
    let path = std::ffi::CString::new(f.profile.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    refused(f.run(VALUE));
    assert_eq!(fs::read_dir(&f.root).unwrap().count(), 0);
}
#[test]
fn empty_and_oversized_value_never_creates_a_source_object() {
    let f = Fixture::new();
    refused(f.run(&[]));
    refused(f.run(&vec![b'x'; 16385]));
    assert_eq!(fs::read_dir(&f.root).unwrap().count(), 0);
}
#[test]
fn missing_private_key_and_rejected_source_root_cannot_create_an_unencrypted_fallback() {
    let f = Fixture::new();
    for file in fs::read_dir(&f.keys).unwrap() {
        fs::remove_file(file.unwrap().path()).unwrap();
    }
    refused(f.run(VALUE));
    assert_eq!(fs::read_dir(&f.root).unwrap().count(), 0);
    let separate = Fixture::new();
    fs::set_permissions(&separate.root, fs::Permissions::from_mode(0o755)).unwrap();
    refused(separate.run(VALUE));
    assert_eq!(
        fs::metadata(&separate.root).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(fs::read_dir(&separate.root).unwrap().count(), 0);
}
#[test]
fn extra_value_argument_is_not_an_input_channel() {
    let f = Fixture::new();
    let mut command = f.command();
    command.arg("SYNTHETIC_FORBIDDEN_ARG");
    let output = f.run_command(command, VALUE);
    refused(output);
    assert_eq!(fs::read_dir(&f.root).unwrap().count(), 0);
}

#[test]
fn linked_or_special_local_key_files_cannot_block_or_select_a_fallback() {
    let f = Fixture::new();
    let prefix = format!("tenant-{:x}", Sha256::digest(b"tenant-a"));
    let key = f.keys.join(format!("{prefix}.key"));
    assert_eq!(f.read(&f.run(VALUE)), VALUE);
    let linked = f.base.join("key-backup");
    fs::hard_link(&key, &linked).unwrap();
    refused(f.run(VALUE));
    fs::remove_file(linked).unwrap();
    fs::remove_file(&key).unwrap();
    let name = std::ffi::CString::new(key.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    refused(f.run(VALUE));
    fs::remove_file(&key).unwrap();
    let active = f.keys.join(format!("{prefix}.active"));
    let name = std::ffi::CString::new(active.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    refused(f.run(VALUE));
    fs::remove_file(&active).unwrap();
    let versioned = f.keys.join(format!("{prefix}.key-a.key"));
    fs::write(&versioned, [42u8; 32]).unwrap();
    fs::set_permissions(&versioned, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&active, b"key-a\n").unwrap();
    fs::set_permissions(&active, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(f.read(&f.run(VALUE)), VALUE);
    let before = fs::read_dir(&f.root).unwrap().count();
    let linked = f.base.join("active-backup");
    fs::hard_link(&active, linked).unwrap();
    refused(f.run(VALUE));
    assert_eq!(fs::read_dir(&f.root).unwrap().count(), before);
}

#[test]
fn nonlocal_mode_is_rejected_without_waiting_for_input_eof() {
    let f = Fixture::new();
    let mut command = f.command();
    command.env("VERAXIV_RUNTIME_MODE", "HOSTED_MANAGED");
    let mut child = command.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    let _ = input.write_all(VALUE);
    let end = Instant::now() + Duration::from_secs(1);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > end {
            let _ = child.kill();
            let _ = child.wait();
            panic!("nonlocal mode must refuse before reading stdin");
        }
        thread::sleep(Duration::from_millis(10));
    }
    refused(child.wait_with_output().unwrap());
    drop(input);
    assert_eq!(fs::read_dir(&f.root).unwrap().count(), 0);
}
