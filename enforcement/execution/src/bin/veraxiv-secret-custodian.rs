//! Private application-data custody. No public route, generic evidence export,
//! caller-selected source or reusable download token. One durable source claim.
#[cfg(test)]
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;
use std::{
    env,
    os::unix::net::UnixStream,
    path::PathBuf,
    time::{Duration, Instant},
};
use veraxiv_adapter_sdk::application_secret::Profile;
use veraxiv_crypto::{TrustedKey, local_ipc};
#[cfg(test)]
use veraxiv_crypto::{canonicalize_value, raw_digest};
use veraxiv_evidence::{
    application_secret::{
        SecretPacket, SecretReader, SecretVersionRef, disable_process_core_dumps,
    },
    application_secret_transport as transport, open_tenant_key_provider,
    worker_config::{PublicTrustInput, public_trust, read_private_file},
};
#[path = "secret_custodian/continuity.rs"]
mod continuity;

const DENIED: &str = "APPLICATION_SECRET_READ_DENIED";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    source_configuration:
        Option<veraxiv_execution::application_secret_configuration::ConfigurationRoots>,
    runtime_dsn: String,
    tenant_id: String,
    socket_path: String,
    socket_gid: u32,
    runner_uid: u32,
    object_directory: PathBuf,
    key_provider_path: PathBuf,
    profile: Profile,
    authorization_keys: Vec<PublicTrustInput>,
    decision_keys: Vec<PublicTrustInput>,
    #[serde(default)]
    p256_enabled: bool,
}
struct Custodian {
    config: Config,
    authorization: Vec<TrustedKey>,
    decision: Vec<TrustedKey>,
    source: SecretReader,
}
fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, &'static str> {
    v[key].as_str().ok_or(DENIED)
}

fn verify(
    row: &Value,
    id: &str,
    c: &Config,
    authorization: &[TrustedKey],
    decisions: &[TrustedKey],
) -> Result<Instant, &'static str> {
    veraxiv_execution::application_secret_admission::verify(
        row,
        id,
        &c.tenant_id,
        &c.profile,
        c.p256_enabled,
        authorization,
        decisions,
    )
}

fn lock(tx: &mut postgres::Transaction<'_>, c: &Config, id: &str) -> Result<Value, &'static str> {
    tx.batch_execute("SET LOCAL lock_timeout='2s';SET LOCAL statement_timeout='3s'")
        .map_err(|_| DENIED)?;
    tx.query_one(
        "SELECT set_config('veraxiv.tenant_id',$1,true)",
        &[&c.tenant_id],
    )
    .map_err(|_| DENIED)?;
    Ok(tx
        .query_one(
            "SELECT vrx_execution_private.lock_application_secret_admission($1,$2,false)",
            &[&c.tenant_id, &id],
        )
        .map_err(|_| DENIED)?
        .get(0))
}
impl Custodian {
    fn read(&self, id: &str) -> Result<(SecretPacket, Instant), &'static str> {
        let c = &self.config;
        let mut database: postgres::Config = c.runtime_dsn.parse().map_err(|_| DENIED)?;
        database.connect_timeout(Duration::from_secs(3));
        let mut db = database.connect(postgres::NoTls).map_err(|_| DENIED)?;
        let profile = continuity::load(&c.tenant_id)?;
        let roots = c.source_configuration.as_ref().ok_or(DENIED)?;
        let forbidden: Vec<&[u8]> = self.authorization.iter().chain(&self.decision)
            .map(|key| key.public_key.as_slice()).collect();
        let (row, deadline, configuration, reference) = continuity::store(
            &mut db, profile.as_ref(), &c.tenant_id, id, continuity::CLAIM, |tx| {
                let row = lock(tx, c, id)?;
                let deadline = verify(&row, id, c, &self.authorization, &self.decision)?;
                let configuration = veraxiv_execution::application_secret_configuration::admit(
                    tx,
                    &c.tenant_id,
                    &c.profile,
                    roots,
                    &forbidden,
                )?;
                let reference = SecretVersionRef {
                    secret_id: c.profile.version_ref.secret_id.clone(),
                    version_id: c.profile.version_ref.version_id.clone(),
                    object_digest: c.profile.version_ref.object_digest.clone(),
                };
                let purpose = text(&row["intent"]["parameters"], "purpose")?;
                let recipient = text(&row, "principal_id")?;
                // Commit the fence BEFORE source I/O. There is deliberately no ON CONFLICT
                // retry: a crash/failure leaves the consumed read spent, never downloadable.
                tx.execute("INSERT INTO vrx_execution.application_secret_claims(tenant_id,authorization_id,secret_id,version_id,object_digest,purpose,recipient_principal_id,configuration_profile_id,configuration_revision,configuration_profile_digest,configuration_target_reference,configuration_witness_digest) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",&[&c.tenant_id,&id,&reference.secret_id,&reference.version_id,&reference.object_digest,&purpose,&recipient,&configuration.profile_id,&configuration.revision,&configuration.profile_digest,&configuration.target_reference,&configuration.witness_digest]).map_err(|_|DENIED)?;
                Ok((row, deadline, configuration, reference))
            },
        )?;
        if Instant::now() >= deadline {
            return Err(DENIED);
        }
        let packet = continuity::store(
            &mut db, profile.as_ref(), &c.tenant_id, id, continuity::ACCESS, |tx| {
                let current = lock(tx, c, id)?;
                verify(&current, id, c, &self.authorization, &self.decision)?;
                let current_configuration = veraxiv_execution::application_secret_configuration::admit(
                    tx,
                    &c.tenant_id,
                    &c.profile,
                    roots,
                    &forbidden,
                )?;
                if current_configuration != configuration {
                    return Err(DENIED);
                }
                if current != row || Instant::now() >= deadline {
                    return Err(DENIED);
                }
                let packet = self
                    .source
                    .read_packet_exact(&reference)
                    .map_err(|_| DENIED)?;
                let current = lock(tx, c, id)?;
                verify(&current, id, c, &self.authorization, &self.decision)?;
                let current_configuration = veraxiv_execution::application_secret_configuration::admit(
                    tx,
                    &c.tenant_id,
                    &c.profile,
                    roots,
                    &forbidden,
                )?;
                if current_configuration != configuration {
                    return Err(DENIED);
                }
                if current != row || Instant::now() >= deadline {
                    return Err(DENIED);
                }
                tx.execute("INSERT INTO vrx_execution.application_secret_accesses(tenant_id,authorization_id) VALUES($1,$2)",&[&c.tenant_id,&id]).map_err(|_|DENIED)?;
                Ok(packet)
            },
        )?;
        if Instant::now() >= deadline {
            return Err(DENIED);
        }
        Ok((packet, deadline))
    }
    fn handle(&self, mut stream: UnixStream) {
        if local_ipc::peer_uid(&stream).ok() != Some(self.config.runner_uid) {
            return;
        }
        let result = (|| {
            let id =
                transport::receive_request(&mut stream, Instant::now() + Duration::from_secs(3))
                    .map_err(|_| DENIED)?;
            self.read(&id)
        })();
        if let Ok((packet, deadline)) = result {
            let _ = transport::send(&mut stream, &packet, deadline);
        }
        // All failures close the private connection without serializing source data.
    }
}
fn validate_config(c: &Config, uid: u32) -> Result<(), &'static str> {
    if uid == 0
        || c.runner_uid == 0
        || c.runner_uid == uid
        || c.socket_gid == 0
        || c.tenant_id.is_empty()
        || c.tenant_id.len() > 128
    {
        return Err(DENIED);
    }
    c.profile.validate().map_err(|_| DENIED)?;
    let db: postgres::Config = c.runtime_dsn.parse().map_err(|_| DENIED)?;
    if db.get_user() != Some("vrx_secret_runtime")
        || db.get_password().is_some()
        || db.get_hosts().len() != 1
        || !matches!(&db.get_hosts()[0], postgres::config::Host::Unix(_))
    {
        return Err(DENIED);
    }
    Ok(())
}
fn run() -> Result<(), &'static str> {
    // Raw data delivery has no same-UID/macOS qualification escape hatch.
    if !cfg!(target_os = "linux")
        || env::var("VERAXIV_RUNTIME_MODE").as_deref() != Ok("LOCAL_SANDBOX")
    {
        return Err(DENIED);
    }
    let uid = unsafe { libc::geteuid() };
    if uid == 0 {
        return Err(DENIED);
    }
    disable_process_core_dumps().map_err(|_| DENIED)?;
    let mut args = env::args_os();
    args.next();
    let path = PathBuf::from(args.next().ok_or(DENIED)?);
    if args.next().is_some() {
        return Err(DENIED);
    }
    let raw = read_private_file(&path, 65536).map_err(|_| DENIED)?;
    let mut c: Config = serde_json::from_value(veraxiv_crypto::parse(&raw).map_err(|_| DENIED)?)
        .map_err(|_| DENIED)?;
    validate_config(&c, uid)?;
    let authorization = public_trust(
        std::mem::take(&mut c.authorization_keys),
        &c.tenant_id,
        "execution-authorization",
        c.p256_enabled,
    )
    .map_err(|_| DENIED)?;
    let decision = public_trust(
        std::mem::take(&mut c.decision_keys),
        &c.tenant_id,
        "policy-decision",
        c.p256_enabled,
    )
    .map_err(|_| DENIED)?;
    if authorization.is_empty()
        || decision.is_empty()
        || authorization
            .iter()
            .any(|a| decision.iter().any(|d| a.public_key == d.public_key))
    {
        return Err(DENIED);
    }
    let source = SecretReader::open(
        &c.object_directory,
        c.tenant_id.clone(),
        open_tenant_key_provider(&c.key_provider_path).map_err(|_| DENIED)?,
    )
    .map_err(|_| DENIED)?;
    let listener = local_ipc::bind(&c.socket_path, uid, Some(c.socket_gid)).map_err(|_| DENIED)?;
    let service = Custodian {
        config: c,
        authorization,
        decision,
        source,
    };
    for connection in listener.incoming() {
        service.handle(connection.map_err(|_| DENIED)?);
    }
    Ok(())
}
fn main() {
    if run().is_err() {
        eprintln!("{DENIED}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use veraxiv_crypto::{Algorithm, LocalSecret, LocalSigner};
    fn signer(kind: &str, seed: u8) -> LocalSigner {
        let secret = SigningKey::from_bytes(&[seed; 32]);
        let now = Utc::now();
        LocalSigner::new(
            LocalSecret::Ed25519(secret.clone()),
            TrustedKey {
                tenant_id: "tenant-a".into(),
                issuer: format!("{kind}-issuer"),
                kind: kind.into(),
                key_id: format!("{kind}-key"),
                algorithm: Algorithm::Ed25519,
                public_key: secret.verifying_key().to_bytes().to_vec(),
                not_before: now - chrono::Duration::minutes(1),
                not_after: now + chrono::Duration::minutes(5),
                retired_at: None,
                invalid_from: None,
                entire_history_invalid: false,
            },
            false,
        )
        .unwrap()
    }
    pub(super) fn sign(s: &LocalSigner, mut payload: Value) -> Value {
        let key = s.trusted_key();
        payload["issuer"] = json!(key.issuer);
        payload["key_id"] = json!(key.key_id);
        payload["algorithm"] = json!("Ed25519");
        let issued = DateTime::parse_from_rfc3339(payload["issued_at"].as_str().unwrap())
            .unwrap()
            .with_timezone(&Utc);
        serde_json::from_slice(
            &s.sign(&canonicalize_value(&payload).unwrap(), issued)
                .unwrap(),
        )
        .unwrap()
    }
    pub(super) fn fixture(seconds: i64) -> (Config, Value, LocalSigner, LocalSigner) {
        let now = Utc::now()
            - if seconds < 0 {
                chrono::Duration::seconds(10)
            } else {
                chrono::Duration::milliseconds(10)
            };
        let issued = now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let expires = (now + chrono::Duration::seconds(seconds.abs()))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let digest = format!("sha256:{}", "a".repeat(64));
        let version = format!("sv-{}", "b".repeat(32));
        let profile = json!({"namespace":"workspace-data","environment":"sandbox","version_ref":{"secret_id":"secret-a","version_id":version,"object_digest":digest},"allowed_purposes":["ticket-context"],"allowed_principals":["principal-a"]});
        let config:Config=serde_json::from_value(json!({"runtime_dsn":"host=/run/postgresql user=vrx_secret_runtime dbname=veraxiv","tenant_id":"tenant-a","socket_path":"/run/secret/source.sock","socket_gid":22002,"runner_uid":22003,"object_directory":"/run/private/objects","key_provider_path":"/run/private/keys","profile":profile,"authorization_keys":[],"decision_keys":[]})).unwrap();
        let mut intent = json!({"schema_version":"1.0","kind":"action-intent","tenant_id":"tenant-a","organization_id":"org-a","principal_id":"principal-a","agent_id":"agent-a","agent_instance_id":"instance-a","action_id":"read-a","action_type":"secret.read","normalizer_id":"native-application-secret-read","normalizer_version":"1.0","idempotency_key":"read-a","created_at":issued,"expires_at":expires,"resource":{"provider":"veraxiv_private","type":"application_secret","namespace":"workspace-data","secret_id":"secret-a","environment":"sandbox"},"parameters":{"version_id":version,"object_digest":digest,"purpose":"ticket-context","recipient_principal_id":"principal-a","data_class":"APPLICATION_DATA","delivery_mode":"ORIGINAL_WORKLOAD_ONCE"},"task_refs":[{"id":"ticket-a","digest":digest}],"artifact_refs":[],"context_refs":[],"delegation_chain":[{"id":"grant-a","digest":digest}]});
        intent["parameters"]["source_configuration_reference"] =
            json!(config.profile.configuration_target().unwrap());
        veraxiv_contracts::validate("action-intent", &intent).unwrap();
        let mut action_frame = b"veraxiv:action-intent:v1\0".to_vec();
        action_frame.extend(canonicalize_value(&intent).unwrap());
        let action_digest = raw_digest(&action_frame);
        let target = raw_digest(&canonicalize_value(&intent["resource"]).unwrap());
        let precondition = raw_digest(&canonicalize_value(&intent["parameters"]).unwrap());
        let authorization = signer("execution-authorization", 81);
        let decision = signer("policy-decision", 82);
        let decision_envelope = sign(
            &decision,
            json!({"schema_version":"1.0","kind":"policy-decision","tenant_id":"tenant-a","issued_at":issued,"expires_at":expires,"decision_id":"decision-a","action_id":"read-a","action_digest":action_digest,"principal_id":"principal-a","agent_id":"agent-a","agent_instance_id":"instance-a","policy_bundle_digest":digest,"activation_generation":1,"delegation_state_digest":digest,"delegation_generation":1,"evidence_root":digest,"signal_refs":[],"outcome":"ALLOW","reason_codes":[],"matched_rules":["synthetic-secret-read"],"required_obligations":[],"risk_tier":"R4","nonce":URL_SAFE_NO_PAD.encode([17;32])}),
        );
        let decision_digest = raw_digest(&canonicalize_value(&decision_envelope).unwrap());
        let nonce = URL_SAFE_NO_PAD.encode([18; 32]);
        let authorization_envelope = sign(
            &authorization,
            json!({"schema_version":"1.0","kind":"execution-authorization","tenant_id":"tenant-a","issued_at":issued,"expires_at":expires,"authorization_id":"authorization-a","action_id":"read-a","action_digest":action_digest,"decision_id":"decision-a","decision_digest":decision_digest,"adapter_id":"native-application-secret-read","adapter_version":"1.0","audience":"veraxiv-application-secret-adapter","allowed_target_digest":target,"precondition_digest":precondition,"allowed_uses":1,"dispatch_generation":1,"fence":1,"nonce":nonce}),
        );
        let row = json!({"intent":intent,"authorization_envelope":authorization_envelope,"decision_envelope":decision_envelope,"principal_id":"principal-a","agent_id":"agent-a","instance_id":"instance-a","action_id":"read-a","action_digest":action_digest,"decision_id":"decision-a","decision_digest":decision_digest,"target_digest":target,"precondition_digest":precondition,"nonce":nonce,"dispatch_generation":1,"fence":1,"policy_bundle_digest":digest,"activation_generation":1,"expires_at":expires});
        (config, row, authorization, decision)
    }
    fn check(
        c: &Config,
        row: &Value,
        a: &LocalSigner,
        d: &LocalSigner,
    ) -> Result<Instant, &'static str> {
        verify(
            row,
            "authorization-a",
            c,
            std::slice::from_ref(a.trusted_key()),
            std::slice::from_ref(d.trusted_key()),
        )
    }
    #[test]
    fn exact_independently_signed_action_and_decision_yield_bounded_deadline() {
        let (c, row, a, d) = fixture(20);
        let deadline = check(&c, &row, &a, &d).unwrap();
        assert!(deadline > Instant::now());
        assert!(deadline < Instant::now() + Duration::from_secs(20));
    }
    #[test]
    fn changed_packet_reference_or_recipient_cannot_reuse_authorization() {
        for field in [
            "version_id",
            "object_digest",
            "purpose",
            "recipient_principal_id",
        ] {
            let (c, mut row, a, d) = fixture(20);
            row["intent"]["parameters"][field] = json!("changed");
            assert!(check(&c, &row, &a, &d).is_err(), "{field}");
        }
    }
    #[test]
    fn every_durable_admission_binding_is_checked_against_the_signature() {
        for field in [
            "nonce",
            "action_digest",
            "decision_id",
            "decision_digest",
            "target_digest",
            "precondition_digest",
            "dispatch_generation",
            "fence",
            "principal_id",
            "agent_id",
            "instance_id",
        ] {
            let (c, mut row, a, d) = fixture(20);
            row[field] = if ["dispatch_generation", "fence"].contains(&field) {
                json!(2)
            } else {
                json!("changed")
            };
            assert!(check(&c, &row, &a, &d).is_err(), "{field}");
        }
    }
    #[test]
    fn substituted_signature_or_trust_key_cannot_release_packet() {
        let (c, row, a, d) = fixture(20);
        let other = signer("execution-authorization", 83);
        assert!(check(&c, &row, &other, &d).is_err());
        let other = signer("policy-decision", 84);
        assert!(check(&c, &row, &a, &other).is_err());
        let mut altered = row.clone();
        altered["authorization_envelope"]["signature"] = json!(URL_SAFE_NO_PAD.encode([0; 64]));
        assert!(check(&c, &altered, &a, &d).is_err());
    }
    #[test]
    fn expired_and_excessive_signed_deadlines_are_not_renewed() {
        for seconds in [-1, 60] {
            let (c, row, a, d) = fixture(seconds);
            assert!(check(&c, &row, &a, &d).is_err());
        }
        let (c, mut row, a, d) = fixture(20);
        row["expires_at"] = json!(
            (Utc::now() - chrono::Duration::seconds(1))
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
        );
        assert!(check(&c, &row, &a, &d).is_err());
    }
    #[test]
    fn source_profile_and_process_database_boundaries_refuse_unsafe_selection() {
        let (mut c, _, _, _) = fixture(20);
        assert!(validate_config(&c, 22004).is_ok());
        for uid in [0, 22003] {
            assert!(validate_config(&c, uid).is_err());
        }
        for dsn in [
            "host=localhost user=vrx_secret_runtime",
            "host=/run/postgresql user=postgres",
            "host=/run/postgresql user=vrx_secret_runtime password=synthetic",
        ] {
            c.runtime_dsn = dsn.into();
            assert!(validate_config(&c, 22004).is_err());
        }
        let (mut c, _, _, _) = fixture(20);
        c.profile.allowed_purposes.clear();
        assert!(validate_config(&c, 22004).is_err());
    }
}

#[cfg(all(test, feature = "acceptance"))]
mod custody_database_acceptance {
    mod source_setting_fixture {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/application-secret-source-witness.rs"
        ));
    }
    use super::*;
    use serde_json::json;
    use std::{fs, os::unix::fs::PermissionsExt, sync::Arc};
    use veraxiv_evidence::{OwnerFileTenantKeyProvider, application_secret::SecretProvisioner};
    #[test]
    fn actual_signed_custody_reads_once_and_keeps_failed_reads_spent() {
        let dsn =
            env::var("VERAXIV_S33_SECRET_OWNED_DSN").expect("owned S33 source fixture required");
        let parsed: postgres::Config = dsn.parse().unwrap();
        assert_eq!(parsed.get_user(), Some("custody_task_migrator"));
        assert!(
            matches!(&parsed.get_hosts()[0],postgres::config::Host::Unix(path) if path.to_string_lossy().contains("vrx-s51-log-"))
        );
        let mut db = parsed.connect(postgres::NoTls).unwrap();
        let directory = fs::canonicalize(env::temp_dir())
            .unwrap()
            .join(format!("vrx-s33-secret-native-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let keys = directory.join("keys");
        fs::create_dir(&keys).unwrap();
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
        use sha2::{Digest, Sha256};
        let key_path = keys.join(format!("tenant-{:x}.key", Sha256::digest(b"tenant-a")));
        fs::write(&key_path, [23u8; 32]).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let objects = directory.join("objects");
        fs::create_dir(&objects).unwrap();
        fs::set_permissions(&objects, fs::Permissions::from_mode(0o700)).unwrap();
        let provider = Arc::new(OwnerFileTenantKeyProvider::open(&keys).unwrap());
        let reference = SecretProvisioner::open(&objects, "tenant-a".into(), provider.clone())
            .unwrap()
            .provision("secret-a", b"SYNTHETIC_NATIVE_SOURCE_VALUE")
            .unwrap();
        let object = objects.join(format!(
            "{:x}-{}.vxb",
            Sha256::digest(b"tenant-a"),
            &reference.object_digest[7..]
        ));
        let encrypted = fs::read(&object).unwrap();
        assert!(
            !encrypted
                .windows(b"SYNTHETIC_NATIVE_SOURCE_VALUE".len())
                .any(|part| part == b"SYNTHETIC_NATIVE_SOURCE_VALUE")
        );
        for scenario in [
            "success",
            "wrong-signature",
            "wrong-purpose",
            "tampered-source",
            "revoked-identity",
            "absent-source-setting",
            "disabled-source-setting",
            "tampered-source-setting",
        ] {
            db.batch_execute("TRUNCATE vrx_execution.actions,vrx_execution.dispatch_admissions,vrx_execution.application_secret_claims,vrx_execution.application_secret_accesses,vrx_execution.application_secret_releases CASCADE;UPDATE public.secret_fixture_authority SET identity_ok=true,delegation_generation=1,policy_ok=true").unwrap();
            let (mut c, mut row, a, d) = super::tests::fixture(25);
            c.runtime_dsn = dsn.replace("user=custody_task_migrator", "user=vrx_secret_runtime");
            c.object_directory = objects.clone();
            c.key_provider_path = keys.clone();
            c.profile.version_ref = veraxiv_adapter_sdk::application_secret::VersionRef {
                secret_id: reference.secret_id.clone(),
                version_id: reference.version_id.clone(),
                object_digest: reference.object_digest.clone(),
            };
            row["intent"]["parameters"]["version_id"] = json!(reference.version_id);
            row["intent"]["parameters"]["object_digest"] = json!(reference.object_digest);
            row["intent"]["parameters"]["source_configuration_reference"] =
                json!(c.profile.configuration_target().unwrap());
            let mut action_frame = b"veraxiv:action-intent:v1\0".to_vec();
            action_frame.extend(canonicalize_value(&row["intent"]).unwrap());
            let action_digest = raw_digest(&action_frame);
            row["action_digest"] = json!(action_digest);
            row["precondition_digest"] = json!(raw_digest(
                &canonicalize_value(&row["intent"]["parameters"]).unwrap()
            ));
            let mut decision = row["decision_envelope"]["payload"].clone();
            decision["action_digest"] = json!(action_digest);
            row["decision_envelope"] = super::tests::sign(&d, decision);
            row["decision_digest"] = json!(raw_digest(
                &canonicalize_value(&row["decision_envelope"]).unwrap()
            ));
            let mut auth = row["authorization_envelope"]["payload"].clone();
            for field in ["action_digest", "decision_digest", "precondition_digest"] {
                auth[field] = row[field].clone();
            }
            row["authorization_envelope"] = super::tests::sign(&a, auth);
            if scenario == "wrong-signature" {
                row["authorization_envelope"]["signature"] = json!("A".repeat(86));
            }
            if scenario == "wrong-purpose" {
                c.profile.allowed_purposes = vec!["other-purpose".into()];
            }
            if scenario == "tampered-source" {
                let mut changed = encrypted.clone();
                let end = changed.len() - 1;
                changed[end] ^= 1;
                fs::write(&object, changed).unwrap();
            }
            if scenario == "revoked-identity" {
                db.batch_execute("UPDATE public.secret_fixture_authority SET identity_ok=false")
                    .unwrap();
            }
            let configuration_id = format!("native-source-{scenario}");
            let mut setting = source_setting_fixture::signed(&c.profile, &configuration_id);
            if scenario == "disabled-source-setting" {
                let mut payload: veraxiv_crypto::runtime_configuration_witness::Witness =
                    serde_json::from_value(setting.witness["payload"].clone()).unwrap();
                payload.configuration.enabled = false;
                payload.request_digest = raw_digest(
                    &canonicalize_value(&serde_json::to_value(&payload.configuration).unwrap())
                        .unwrap(),
                );
                let issued = DateTime::parse_from_rfc3339(&payload.issued_at)
                    .unwrap()
                    .with_timezone(&Utc);
                setting.witness =
                    veraxiv_crypto::parse(&setting.signer.sign(&payload, issued).unwrap()).unwrap();
            }
            if scenario == "tampered-source-setting" {
                setting.witness["signature"] = json!("A".repeat(86));
            }
            let profile_path = directory.join(format!("{scenario}-source-profile.json"));
            let trust_path = directory.join(format!("{scenario}-source-trust.json"));
            fs::write(&profile_path, serde_json::to_vec(&setting.profile).unwrap()).unwrap();
            fs::write(&trust_path, serde_json::to_vec(&setting.trust).unwrap()).unwrap();
            for path in [&profile_path, &trust_path] {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
            }
            c.source_configuration = Some(
                veraxiv_execution::application_secret_configuration::ConfigurationRoots {
                    profile_path,
                    trust_path,
                },
            );
            if scenario != "absent-source-setting" {
                db.execute("INSERT INTO vrx_control.runtime_configuration_revisions VALUES('tenant-a',$1,1,$2,$3,$4)",&[&configuration_id,&setting.profile.digest().unwrap(),&setting.witness["payload"]["configuration"],&setting.witness]).unwrap();
                db.execute(
                    "INSERT INTO vrx_control.runtime_configuration_heads VALUES('tenant-a',$1,1)",
                    &[&configuration_id],
                )
                .unwrap();
            }
            db.execute(
                "INSERT INTO vrx_execution.actions VALUES('tenant-a','read-a',$1,$2,$3,1)",
                &[
                    &row["intent"],
                    &row["decision_envelope"],
                    &row["policy_bundle_digest"].as_str().unwrap(),
                ],
            )
            .unwrap();
            row["tenant_id"] = json!("tenant-a");
            row["authorization_id"] = json!("authorization-a");
            row["status"] = json!("CONSUMED");
            row["identity_generation"] = json!(1);
            row["delegation_generation"] = json!(1);
            row["binding_id"] = json!("binding-a");
            row["adapter_id"] = json!("native-application-secret-read");
            row["adapter_version"] = json!("1.0");
            row["audience"] = json!("veraxiv-application-secret-adapter");
            row["consumed_at"] = json!(Utc::now().to_rfc3339());
            db.execute("INSERT INTO vrx_execution.dispatch_admissions SELECT (jsonb_populate_record(NULL::vrx_execution.dispatch_admissions,$1)).*",&[&row]).unwrap();
            let service = Custodian {
                config: c,
                authorization: vec![a.trusted_key().clone()],
                decision: vec![d.trusted_key().clone()],
                source: SecretReader::open(&objects, "tenant-a".into(), provider.clone()).unwrap(),
            };
            let result = service.read("authorization-a");
            if scenario == "success" {
                let (packet, deadline) = result.unwrap();
                assert_eq!(packet.value_bytes(), b"SYNTHETIC_NATIVE_SOURCE_VALUE");
                assert!(deadline > Instant::now());
                assert!(service.read("authorization-a").is_err());
            } else {
                assert!(result.is_err(), "{scenario}");
            }
            let claims: i64 = db
                .query_one(
                    "SELECT count(*) FROM vrx_execution.application_secret_claims",
                    &[],
                )
                .unwrap()
                .get(0);
            let accesses: i64 = db
                .query_one(
                    "SELECT count(*) FROM vrx_execution.application_secret_accesses",
                    &[],
                )
                .unwrap()
                .get(0);
            assert_eq!(
                claims,
                if matches!(scenario, "success" | "tampered-source") {
                    1
                } else {
                    0
                },
                "{scenario}"
            );
            assert_eq!(
                accesses,
                if scenario == "success" { 1 } else { 0 },
                "{scenario}"
            );
            if scenario == "tampered-source" {
                fs::write(&object, &encrypted).unwrap();
                assert!(service.read("authorization-a").is_err());
            }
            println!("native custody case passed: {scenario}");
        }
    }
}
