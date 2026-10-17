//! Explicit owned-database fixture. No browser MFA, target execution or vendor claim.
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use ed25519_dalek::SigningKey;
use postgres::{Client, NoTls};
use serde_json::{Value, json};
use std::{os::unix::net::UnixStream, path::PathBuf, sync::Arc};
use veraxiv_crypto::{
    Algorithm, LocalSecret, LocalSigner, TrustedKey, canonicalize_value, raw_digest,
};
use veraxiv_evidence::{
    BlobStore, CollectorProfile, EvidenceDraft, EvidenceStore, SigningMetadata, TenantKeyProvider,
    TrustClass,
};
use veraxiv_identity::store::{
    AuthenticatedContext, IdentityStore, Operator, ProfileConfiguration, fresh_id,
};
struct Keys;
impl TenantKeyProvider for Keys {
    fn key_for_tenant(&self, _: &str) -> veraxiv_evidence::Result<[u8; 32]> {
        Ok([171; 32])
    }
}
struct Fixture {
    root: PathBuf,
    tenant: String,
    identity: IdentityStore,
    context: AuthenticatedContext,
    replica: EvidenceStore,
    blobs: Arc<BlobStore>,
    collector: CollectorProfile,
    key: TrustedKey,
    signer: LocalSigner,
    envelope: Vec<u8>,
    content: Vec<u8>,
    migrator: String,
    runtime: String,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).unwrap();
    }
}
fn format(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(SecondsFormat::Millis, true)
}
impl Fixture {
    fn new(case: &str) -> Self {
        let path = std::env::var("VERAXIV_CACHE_REPLICATION_FIXTURE")
            .expect("owned fixture configuration required");
        let input =
            veraxiv_evidence::worker_config::read_private_file(std::path::Path::new(&path), 262144)
                .unwrap();
        let config = veraxiv_crypto::parse(&input).unwrap();
        let runtime = config["runtime_dsn"].as_str().unwrap().to_owned();
        let migrator = config["migrator_dsn"].as_str().unwrap().to_owned();
        let tenant = format!("cache-{}", case);
        let profile_id = format!("cache-{}", case);
        let replay = [172; 32];
        let (uid_peer, _other) = UnixStream::pair().unwrap();
        let uid = unsafe { libc::geteuid() };
        let operator = Operator::from_peer(&uid_peer, &[uid], &[tenant.clone()], &[uid]).unwrap();
        let mut administrator =
            IdentityStore::connect(config["admin_dsn"].as_str().unwrap(), replay, true).unwrap();
        let mut policy: ProfileConfiguration =
            serde_json::from_value(config["profile"].clone()).unwrap();
        policy.issuer = format!("{}/{}", policy.issuer, case);
        let now = DateTime::from_timestamp(Utc::now().timestamp(), 0).unwrap();
        administrator
            .install_profile(
                &operator,
                &profile_id,
                0,
                &policy,
                &serde_json::to_vec(&config["jwks"]).unwrap(),
                (now + Duration::minutes(10)).timestamp() as u64,
                &fresh_id().unwrap(),
            )
            .unwrap();
        let shared = json!({"schema_version":"1.0","tenant_id":tenant,"organization_id":"org-cache","status":"active"});
        let mut organization = shared.clone();
        organization["version"] = json!(1);
        let mut owner = shared.clone();
        owner["principal_id"] = json!("cache-owner");
        owner["principal_type"] = json!("human");
        let mut principal = shared.clone();
        principal["principal_id"] = json!("cache-agent-principal");
        principal["principal_type"] = json!("agent");
        let mut agent = shared.clone();
        agent["agent_id"] = json!("cache-agent");
        agent["owner_principal_id"] = json!("cache-owner");
        agent["runtime_type"] = json!("custom");
        agent["trust_domain"] = json!("owned-fixture");
        let mut instance = shared.clone();
        instance["principal_id"] = json!("cache-agent-principal");
        instance["agent_id"] = json!("cache-agent");
        instance["instance_id"] = json!("cache-run");
        instance["created_at"] = json!(format(now - Duration::seconds(5)));
        instance["expires_at"] = json!(format(now + Duration::minutes(10)));
        let mut binding = shared.clone();
        for field in ["principal_id", "agent_id", "instance_id"] {
            binding[field] = instance[field].clone();
        }
        binding["binding_id"] = json!("cache-binding");
        binding["issuer"] = json!(policy.issuer);
        binding["subject"] = json!(format!("cache-{}", case));
        binding["external_run_id"] = json!("cache-run");
        binding["audience"] = json!(policy.audience);
        binding["purpose"] = json!("workload");
        binding["version"] = json!(1);
        binding["not_before"] = json!(format(now - Duration::seconds(5)));
        binding["expires_at"] = json!(format(now + Duration::minutes(10)));
        administrator.enroll(&operator,&json!({"schema_version":"1.0","tenant_id":tenant,"expected_generation":0,"idempotency_key":fresh_id().unwrap(),"organization":organization,"owner":owner,"principal":principal,"agent":agent,"instance":instance,"binding":binding}),&fresh_id().unwrap()).unwrap();
        let mut identity = IdentityStore::connect(&runtime, replay, false).unwrap();
        let context = identity
            .authenticate(
                &profile_id,
                config["tokens"][case].as_str().unwrap(),
                &fresh_id().unwrap(),
                0,
            )
            .unwrap();
        let root = std::path::Path::new(&path)
            .parent()
            .unwrap()
            .join(format!("cache-{}", case));
        let source = EvidenceStore::new(Arc::new(
            BlobStore::open(root.join("source"), Arc::new(Keys)).unwrap(),
        ));
        let blobs = Arc::new(BlobStore::open(root.join("replica"), Arc::new(Keys)).unwrap());
        let replica = EvidenceStore::new(blobs.clone());
        let signing = SigningKey::from_bytes(&[173; 32]);
        let key = TrustedKey {
            tenant_id: tenant.clone(),
            issuer: "cache-fixture-source".into(),
            kind: "evidence-record".into(),
            key_id: "cache-fixture-key".into(),
            algorithm: Algorithm::Ed25519,
            public_key: signing.verifying_key().as_bytes().to_vec(),
            not_before: now - Duration::minutes(1),
            not_after: now + Duration::hours(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        let signer = LocalSigner::new(LocalSecret::Ed25519(signing), key.clone(), false).unwrap();
        let collector = CollectorProfile::configured(
            "cache-fixture-source".into(),
            "cache-fixture-collector".into(),
            TrustClass::FirstPartyObserved,
            vec!["cache.fixture".into()],
            vec!["cache-agent-principal".into()],
            300,
        )
        .unwrap();
        let content = br#"{"synthetic":"cache-copy-test","authority":false}"#.to_vec();
        let envelope = source
            .ingest(
                &mut identity,
                &context,
                &collector,
                &SigningMetadata {
                    issuer: key.issuer.clone(),
                    key_id: key.key_id.clone(),
                    algorithm: "Ed25519".into(),
                },
                &signer,
                EvidenceDraft {
                    evidence_id: "cache-evidence".into(),
                    evidence_type: "cache.fixture".into(),
                    observed_at: now,
                    expires_at: now + Duration::minutes(4),
                    related_actions: vec![],
                    related_tasks: vec![],
                    related_artifacts: vec![],
                    content: content.clone(),
                },
            )
            .unwrap();
        Self {
            root,
            tenant,
            identity,
            context,
            replica,
            blobs,
            collector,
            key,
            signer,
            envelope,
            content,
            migrator,
            runtime,
        }
    }
    fn copy(&mut self) -> veraxiv_evidence::Result<veraxiv_evidence::VerifiedEvidence> {
        self.replica.replicate_signed_cache(
            &mut self.identity,
            &self.context,
            &self.collector,
            &[self.key.clone()],
            false,
            &self.envelope,
            &self.content,
        )
    }
    fn query(&self) -> Client {
        Client::connect(&self.migrator, NoTls).unwrap()
    }
    fn empty(&self) {
        assert!(
            self.blobs
                .get(&self.tenant, &raw_digest(&self.content))
                .unwrap()
                .is_none()
        );
    }
    fn change(&mut self, field: &str, value: Value) {
        let record = veraxiv_crypto::parse(&self.envelope).unwrap();
        let mut payload = record["payload"].clone();
        payload[field] = value;
        self.envelope = veraxiv_crypto::signing::ScopedSigner::sign(
            &self.signer,
            &canonicalize_value(&payload).unwrap(),
            DateTime::parse_from_rfc3339(payload["issued_at"].as_str().unwrap())
                .unwrap()
                .with_timezone(&Utc),
        )
        .unwrap();
    }
}
#[test]
fn cache_pg_original_workload_copies_only_committed_fact_without_metadata_change() {
    let mut f = Fixture::new("copy");
    f.empty();
    assert!(
        f.replica
            .import_signed(
                &mut f.identity,
                &f.context,
                &f.collector,
                &[f.key.clone()],
                false,
                &f.envelope,
                &f.content
            )
            .is_err()
    );
    let before: String = f
        .query()
        .query_one(
            "SELECT row_to_json(r)::text FROM vrx_evidence.records r WHERE tenant_id=$1",
            &[&f.tenant],
        )
        .unwrap()
        .get(0);
    let evidence = f.copy().unwrap();
    assert_eq!(
        f.blobs
            .get(&f.tenant, evidence.content_digest())
            .unwrap()
            .unwrap(),
        f.content
    );
    f.copy().unwrap();
    let after: String = f
        .query()
        .query_one(
            "SELECT row_to_json(r)::text FROM vrx_evidence.records r WHERE tenant_id=$1",
            &[&f.tenant],
        )
        .unwrap()
        .get(0);
    assert_eq!(before, after);
}
#[test]
fn cache_pg_missing_metadata_is_not_imported_or_created() {
    let mut f = Fixture::new("missing");
    f.change("evidence_id", json!("not-committed"));
    assert!(f.copy().is_err());
    f.empty();
    assert_eq!(
        f.query()
            .query_one(
                "SELECT count(*) FROM vrx_evidence.records WHERE tenant_id=$1",
                &[&f.tenant]
            )
            .unwrap()
            .get::<_, i64>(0),
        1
    );
}
#[test]
fn cache_pg_valid_signature_cannot_replace_committed_record() {
    let mut f = Fixture::new("changed");
    f.change("related_actions", json!(["another-action"]));
    assert!(f.copy().is_err());
    f.empty();
}
#[test]
fn cache_pg_unavailable_record_cannot_be_repopulated() {
    let mut f = Fixture::new("unavailable");
    f.query()
        .execute(
            "UPDATE vrx_evidence.records SET availability='UNAVAILABLE' WHERE tenant_id=$1",
            &[&f.tenant],
        )
        .unwrap();
    assert!(f.copy().is_err());
    f.empty();
}
#[test]
fn cache_pg_revoked_identity_cannot_copy_previously_signed_fact() {
    let mut f = Fixture::new("revoked");
    f.query().execute("UPDATE vrx_identity.principals SET status='revoked',version=version+1 WHERE tenant_id=$1 AND principal_id='cache-agent-principal'",&[&f.tenant]).unwrap();
    assert!(f.copy().is_err());
    f.empty();
}
#[test]
fn cache_pg_retention_lock_serializes_copy_and_current_availability() {
    let mut f = Fixture::new("race");
    f.runtime
        .push_str(" application_name=cache-replication-race");
    f.identity = IdentityStore::connect(&f.runtime, [172; 32], false).unwrap();
    let mut admin = f.query();
    let mut tx = admin.transaction().unwrap();
    let lock = format!("evidence-object:{}:{}", f.tenant, raw_digest(&f.content));
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
        &[&lock],
    )
    .unwrap();
    tx.execute(
        "UPDATE vrx_evidence.records SET availability='UNAVAILABLE' WHERE tenant_id=$1",
        &[&f.tenant],
    )
    .unwrap();
    let worker = std::thread::spawn(move || {
        let result = f.copy();
        (result, f)
    });
    let mut waiting = false;
    for _ in 0..100 {
        let seen:i64=tx.query_one("SELECT count(*) FROM pg_stat_activity WHERE application_name='cache-replication-race' AND wait_event='advisory'",&[]).unwrap().get(0);
        if seen == 1 {
            waiting = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    tx.commit().unwrap();
    let (result, f) = worker.join().unwrap();
    assert!(
        waiting,
        "copy must wait for the actual retention object lock"
    );
    assert!(result.is_err());
    f.empty();
}

fn private_file(path: &std::path::Path, bytes: &[u8]) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
}
fn importer_pipe(f: &mut Fixture, case: &str, wrong_peer: bool) -> (std::process::Output, bool) {
    use base64::Engine;
    use std::io::{Read, Write};
    use std::os::unix::{
        fs::{MetadataExt, PermissionsExt},
        net::UnixListener,
    };
    let config_path = std::env::var("VERAXIV_CACHE_REPLICATION_FIXTURE").unwrap();
    let config: Value = serde_json::from_slice(&std::fs::read(config_path).unwrap()).unwrap();
    let broker = f.root.join("broker");
    std::fs::create_dir(&broker).unwrap();
    std::fs::set_permissions(&broker, std::fs::Permissions::from_mode(0o710)).unwrap();
    // macOS directories inherit their parent's group; bind pins an explicit
    // nonzero service group independently of that inheritance.
    let broker_path = std::ffi::CString::new(broker.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(
        unsafe { libc::chown(broker_path.as_ptr(), libc::uid_t::MAX, libc::getegid()) },
        0
    );
    let socket = broker.join("proof.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let gid = std::fs::metadata(&socket).unwrap().gid();
    let socket_text = socket.to_str().unwrap();
    assert!(
        socket_text.len() <= 100,
        "owned proof path length: {}",
        socket_text.len()
    );
    veraxiv_crypto::local_ipc::verify(socket_text, unsafe { libc::geteuid() }, Some(gid))
        .expect("owned proof socket shape");
    let token = config["import_tokens"][case].as_str().unwrap().to_owned();
    let server = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                        .unwrap();
                    let mut size = [0; 4];
                    if stream.read_exact(&mut size).is_err() {
                        return false;
                    }
                    let length = u32::from_be_bytes(size) as usize;
                    assert!(length < 1024);
                    let mut raw = vec![0; length];
                    stream.read_exact(&mut raw).unwrap();
                    assert_eq!(
                        veraxiv_crypto::parse(&raw).unwrap(),
                        json!({"schema_version":"1.0","operation":"get-workload-assertion"})
                    );
                    let mut trailing = [0; 1];
                    assert_eq!(
                        stream.read(&mut trailing).unwrap(),
                        0,
                        "proof request must half-close after its exact frame"
                    );
                    assert!(
                        token.split('.').count() == 3
                            && token
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
                        "synthetic proof must match wire alphabet"
                    );
                    let mut packet =
                        canonicalize_value(&json!({"schema_version":"1.0","assertion":token}))
                            .unwrap();
                    stream
                        .write_all(&(packet.len() as u32).to_be_bytes())
                        .unwrap();
                    stream.write_all(&packet).unwrap();
                    packet.fill(0);
                    stream.shutdown(std::net::Shutdown::Write).unwrap();
                    return true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() > deadline {
                        return false;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => panic!("owned proof listener: {e}"),
            }
        }
    });
    let keys = f.root.join("keys");
    std::fs::create_dir(&keys).unwrap();
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700)).unwrap();
    private_file(
        &keys.join(format!(
            "tenant-{}.key",
            &raw_digest(f.tenant.as_bytes())[7..]
        )),
        &[171; 32],
    );
    let replay = f.root.join("replay.key");
    private_file(&replay, &[172; 32]);
    let key = json!({"tenant_id":f.tenant,"issuer":f.key.issuer,"kind":"evidence-record","key_id":f.key.key_id,"algorithm":"Ed25519","public_key":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&f.key.public_key),"not_before":format(f.key.not_before),"not_after":format(f.key.not_after),"retired_at":null,"invalid_from":null,"entire_history_invalid":false});
    let private = f.root.join("importer.json");
    let uid = unsafe { libc::geteuid() };
    private_file(&private,&canonicalize_value(&json!({"cache_existing_only":true,"runtime_dsn":f.runtime,"profile_id":f.tenant,"expected_tenant_id":f.tenant,"replay_key_path":replay,"tenant_key_provider_path":keys,"object_root":f.root.join("replica"),"collector":{"source_id":"cache-fixture-source","collector_identity":"cache-fixture-collector","trust_class":"first_party_observed","allowed_types":["cache.fixture"],"authorized_principals":["cache-agent-principal"],"maximum_ttl_seconds":300},"trusted_keys":[key],"p256_enabled":false,"assertion_source":{"socket_path":socket,"owner_uid":if wrong_peer {uid+1}else{uid},"socket_gid":gid}})).unwrap());
    // Same importer wire frame as the collector's separately checked encoder.
    let mut packet=canonicalize_value(&json!({"envelope":veraxiv_crypto::parse(&f.envelope).unwrap(),"content_bytes":f.content.len()})).unwrap();
    packet.push(b'\n');
    packet.extend_from_slice(&f.content);
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_veraxiv-evidence-import"))
        .arg(&private)
        .env("VERAXIV_RUNTIME_MODE", "LOCAL_SANDBOX")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&packet).unwrap();
    packet.fill(0);
    let output = child.wait_with_output().unwrap();
    (output, server.join().unwrap())
}
#[test]
fn cache_pg_private_pipe_obtains_fresh_original_proof_and_copies_fact() {
    let mut f = Fixture::new("pipe");
    let (output, fetched) = importer_pipe(&mut f, "pipe", false);
    assert!(
        output.status.success(),
        "native importer must succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(fetched);
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("Imported signed evidence cache-evidence")
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("synthetic"));
    assert_eq!(
        f.blobs
            .get(&f.tenant, &raw_digest(&f.content))
            .unwrap()
            .unwrap(),
        f.content
    );
}
#[test]
fn cache_pg_private_pipe_cannot_create_missing_metadata() {
    let mut f = Fixture::new("pipe-missing");
    f.change("evidence_id", json!("not-committed"));
    let (output, fetched) = importer_pipe(&mut f, "pipe-missing", false);
    assert!(!output.status.success());
    assert!(fetched);
    assert!(String::from_utf8_lossy(&output.stderr).contains("SIGNED_EVIDENCE_IMPORT_REJECTED"));
    f.empty();
}
#[test]
fn cache_pg_private_pipe_rejects_wrong_kernel_peer_without_proof() {
    let mut f = Fixture::new("pipe-peer");
    let (output, fetched) = importer_pipe(&mut f, "pipe-peer", true);
    assert!(!output.status.success());
    assert!(!fetched);
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("ORIGINAL_WORKLOAD_ASSERTION_UNAVAILABLE")
    );
    f.empty();
}
