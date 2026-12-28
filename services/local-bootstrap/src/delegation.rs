use super::*;
use ed25519_dalek::SigningKey;
use veraxiv_crypto::{Algorithm as SigningAlgorithm, LocalSecret, LocalSigner, TrustedKey};

pub const UID: u32 = 21002;
pub const CONFIG_PATH: &str = "/run/delegation-config/service.json";
const ROOT_PATH: &str = "/run/delegation-config/root.json";
const CEILING_PATH: &str = "/run/delegation-config/ceiling.json";
const HISTORY_PATH: &str = "/run/delegation-config/history.json";
const SEED_PATH: &str = "/run/delegation-config/signing.seed";
const GRANT_PATH: &str = "/run/delegation-config/grant.json";
const GRANT_ISSUER: &str = "veraxiv-local-delegation";

fn valid_until(value: &Value) -> Result<i64> {
    Ok(chrono::DateTime::parse_from_rfc3339(required(value, "expires_at")?)?.timestamp())
}
fn persistent_object(
    path: &str,
    now: i64,
    create: impl FnOnce() -> Result<Value>,
) -> Result<Value> {
    if Path::new(path).exists() {
        let previous = read_json(path, UID)?;
        if valid_until(&previous)? > now + 120 {
            return Ok(previous);
        }
    }
    let object = create()?;
    write_json(path, &object, UID, UID, true)?;
    Ok(object)
}
pub fn initialize(identity: &Value) -> Result<()> {
    directory("/run/delegation-config", UID, UID, 0o700)?;
    directory("/run/delegation-admin", UID, UID, 0o700)?;
    directory("/run/delegation-workload", UID, UID, 0o700)?;
    directory("/run/local-target", UID, ISSUER_UID, 0o750)?;
    let seed: [u8; 32] = if Path::new(SEED_PATH).exists() {
        owned(Path::new(SEED_PATH), UID)?
            .try_into()
            .map_err(|_| "INVALID_DELEGATION_SEED")?
    } else {
        let mut seed = [0; 32];
        getrandom::getrandom(&mut seed).map_err(|_| "RANDOM_UNAVAILABLE")?;
        write_private(SEED_PATH, &seed, UID, UID, false)?;
        seed
    };
    let now = Utc::now().timestamp();
    let history = if Path::new(HISTORY_PATH).exists() {
        read_json(HISTORY_PATH, UID)?
    } else {
        let history = json!({"schema_version":"1.0","tenant_id":"tenant-local","issuer":GRANT_ISSUER,
            "purpose":"delegation-grant","keys":[{"key_id":identifier()?,"algorithm":"Ed25519",
            "public_key":URL_SAFE_NO_PAD.encode(SigningKey::from_bytes(&seed).verifying_key().as_bytes()),
            "not_before":timestamp(now-60)?,"not_after":timestamp(now+31536000)?,"entire_history_invalid":false}]});
        write_json(HISTORY_PATH, &history, UID, UID, false)?;
        history
    };
    let scope = target::configured_scope()?;
    for path in [ROOT_PATH, CEILING_PATH] {
        if Path::new(path).exists() {
            target::same_scope(&read_json(path, UID)?, &scope)?;
        }
    }
    let root = persistent_object(ROOT_PATH, now, || {
        Ok(json!({"schema_version":"1.0","tenant_id":"tenant-local",
        "organization_id":"org-local","authority_id":identifier()?,"issuer_principal_id":"local-operator",
        "scope":scope,"not_before":timestamp(now-1)?,"expires_at":timestamp(now+2592000)?,
        "max_uses":1000,"max_depth":2,"allow_redelegation":true,"installed_at":timestamp(now-1)?}))
    })?;
    let ceiling = persistent_object(CEILING_PATH, now, || {
        Ok(json!({"schema_version":"1.0","tenant_id":"tenant-local",
        "organization_id":"org-local","ceiling_id":identifier()?,"agent_id":"local-agent","scope":scope,
        "not_before":root["not_before"],"expires_at":root["expires_at"]}))
    })?;
    let grant = persistent_object(GRANT_PATH, now, || {
        Ok(json!({"grant_id":identifier()?,"nonce":random()?,
        "issued_at":timestamp(now)?,"not_before":timestamp(now)?,"expires_at":timestamp((now+86400).min(valid_until(&root)?).min(valid_until(&ceiling)?))?}))
    })?;
    let _ = grant; // Persist the immutable issuance timestamps and nonce before any service mutation.
    write_json(
        "/run/delegation-config/operator.json",
        &json!({"service":"delegation",
        "socket_path":"/run/delegation-admin/admin.sock","expected_peer_uid":UID,
        "allowed_tenants":["tenant-local"]}),
        UID,
        UID,
        true,
    )?;
    let config = json!({"workload_socket":"/run/delegation-workload/workload.sock","admin_socket":"/run/delegation-admin/admin.sock",
        "runtime_dsn":identity["runtime_dsn"],"admin_dsn":identity["admin_dsn"],
        "identity_profile_id":identity["profile_id"],"replay_key":identity["replay_key"],
        "tenant_id":"tenant-local","organization_id":"org-local","delegation_profile_id":"veraxiv-local-delegation",
        "workload_uids":[UID],"admin_uids":[UID],"install_uids":[UID],"revoke_uids":[UID],"trust_uids":[UID],"issue_uids":[UID],
        "development_local":true,"clock_uncertainty_ms":0,"clock_tolerance_ms":0,"io_timeout_seconds":5,
        "maximum_connections":32,"telemetry_path":"/run/delegation-config/telemetry.jsonl",
        "root_ceiling_path":ROOT_PATH,"key_history_path":HISTORY_PATH,"trust_fresh_until":timestamp(now+604800)?,
        "signer_seed_path":SEED_PATH,"signer_key_id":history["keys"][0]["key_id"]});
    write_json(CONFIG_PATH, &config, UID, UID, true)?;
    if !Path::new("/run/delegation-config/telemetry.jsonl").exists() {
        write_private(
            "/run/delegation-config/telemetry.jsonl",
            b"",
            UID,
            UID,
            false,
        )?;
    }
    Ok(())
}
pub fn provision() -> Result<()> {
    if uid() != UID {
        return Err("DELEGATION_OPERATOR_UID_REQUIRED".into());
    }
    let config = read_json(CONFIG_PATH, UID)?;
    let root = read_json(ROOT_PATH, UID)?;
    let ceiling = read_json(CEILING_PATH, UID)?;
    let grant = read_json(GRANT_PATH, UID)?;
    let history = read_json(HISTORY_PATH, UID)?;
    let mut database = postgres::Client::connect(required(&config, "admin_dsn")?, postgres::NoTls)?;
    let mut tx = database.transaction()?;
    tx.batch_execute("SET TRANSACTION READ ONLY")?;
    let role = tx.query_one("SELECT current_user,rolsuper,rolbypassrls FROM pg_catalog.pg_roles WHERE rolname=current_user", &[])?;
    if role.get::<_, &str>(0) != "vrx_identity_admin"
        || role.get::<_, bool>(1)
        || role.get::<_, bool>(2)
    {
        return Err("RESTRICTED_ADMIN_ROLE_REQUIRED".into());
    }
    tx.query_one(
        "SELECT set_config('veraxiv.tenant_id','tenant-local',true)",
        &[],
    )?;
    let revision = tx.query_opt("SELECT revision FROM vrx_delegation.trust WHERE tenant_id='tenant-local' AND profile_id=$1",
        &[&required(&config,"delegation_profile_id")?])?.map(|row| row.get::<_,i64>(0)).unwrap_or(0);
    for (table, id) in [
        ("roots", required(&root, "authority_id")?),
        ("ceilings", required(&ceiling, "ceiling_id")?),
        ("grants", required(&grant, "grant_id")?),
    ] {
        let statement = format!(
            "SELECT status FROM vrx_delegation.{table} WHERE tenant_id='tenant-local' AND id=$1"
        );
        if let Some(row) = tx.query_opt(&statement, &[&id])? {
            if row.get::<_, &str>(0) != "active" {
                return Err("REVOKED_LOCAL_AUTHORITY_NOT_REACTIVATED".into());
            }
        }
    }
    let previous_ceiling = tx.query_opt("SELECT id,version,payload FROM vrx_delegation.ceilings WHERE tenant_id='tenant-local' AND agent_id='local-agent' AND status='active'", &[])?;
    let expired_ceiling = if let Some(row) = previous_ceiling {
        let id: String = row.get(0);
        if id != required(&ceiling, "ceiling_id")? {
            let payload = veraxiv_crypto::parse(row.get::<_, String>(2).as_bytes())
                .map_err(|_| "INVALID_STORED_CEILING")?;
            if valid_until(&payload)? > Utc::now().timestamp() {
                return Err("ACTIVE_CEILING_CONFLICT".into());
            }
            Some((id, row.get::<_, i64>(1)))
        } else {
            None
        }
    } else {
        None
    };
    tx.commit()?;
    admin_for(
        &config,
        UID,
        "refresh-trust",
        json!({"schema_version":"1.0","tenant_id":"tenant-local","expected_revision":revision}),
    )?;
    if let Some((id, version)) = expired_ceiling {
        admin_for(
            &config,
            UID,
            "admin-revoke",
            json!({"schema_version":"1.0","tenant_id":"tenant-local",
            "target_kind":"ceiling","target_id":id,"expected_version":version,"idempotency_key":format!("expire-{id}")}),
        )?;
    }
    let installed = admin_for(
        &config,
        UID,
        "install",
        json!({"schema_version":"1.0","object":root,
        "idempotency_key":format!("root-{}",required(&root,"authority_id")?)}),
    )?;
    admin_for(
        &config,
        UID,
        "install",
        json!({"schema_version":"1.0","object":ceiling,
        "idempotency_key":format!("ceiling-{}",required(&ceiling,"ceiling_id")?)}),
    )?;
    let metadata = &history["keys"][0];
    let seed: [u8; 32] = owned(Path::new(SEED_PATH), UID)?
        .try_into()
        .map_err(|_| "INVALID_DELEGATION_SEED")?;
    let key = TrustedKey {
        tenant_id: "tenant-local".into(),
        issuer: GRANT_ISSUER.into(),
        kind: "delegation-grant".into(),
        key_id: required(metadata, "key_id")?.into(),
        algorithm: SigningAlgorithm::Ed25519,
        public_key: URL_SAFE_NO_PAD.decode(required(metadata, "public_key")?)?,
        not_before: chrono::DateTime::parse_from_rfc3339(required(metadata, "not_before")?)?
            .with_timezone(&Utc),
        not_after: chrono::DateTime::parse_from_rfc3339(required(metadata, "not_after")?)?
            .with_timezone(&Utc),
        retired_at: None,
        invalid_from: None,
        entire_history_invalid: false,
    };
    let signer = LocalSigner::new(
        LocalSecret::Ed25519(SigningKey::from_bytes(&seed)),
        key,
        false,
    )?;
    let envelope_path = "/run/delegation-config/grant-envelope.json";
    let previous_envelope = if Path::new(envelope_path).exists() {
        Some(read_json(envelope_path, UID)?)
    } else {
        None
    };
    let envelope = if let Some(previous) =
        previous_envelope.filter(|value| value["payload"]["grant_id"] == grant["grant_id"])
    {
        previous
    } else {
        let now = Utc::now().timestamp();
        let payload = json!({"schema_version":"1.0","kind":"delegation-grant","tenant_id":"tenant-local","issuer":GRANT_ISSUER,
        "algorithm":"Ed25519","key_id":metadata["key_id"],"grant_id":grant["grant_id"],"issuer_principal_id":"local-operator",
        "subject_principal_id":"local-agent-principal","issued_at":timestamp(now)?,"not_before":timestamp(now)?,
        "expires_at":grant["expires_at"],"max_uses":100,"max_depth":1,"allow_redelegation":false,"nonce":grant["nonce"],
        "scope":root["scope"],"ancestry":{"type":"root","root_authority":{"id":root["authority_id"],"digest":installed["digest"]}}});
        let envelope = veraxiv_crypto::parse(&signer.sign(
            &serde_json::to_vec(&payload)?,
            chrono::DateTime::from_timestamp(now, 0).ok_or("INVALID_TIME")?,
        )?)?;
        write_json(envelope_path, &envelope, UID, UID, true)?;
        envelope
    };
    let imported = admin_for(
        &config,
        UID,
        "import",
        json!({"schema_version":"1.0","envelope":envelope,
        "idempotency_key":format!("grant-{}",required(&grant,"grant_id")?)}),
    )?;
    let descriptor = json!({"development_only":true,"tenant_id":"tenant-local","organization_id":"org-local",
        "principal_id":"local-agent-principal","agent_id":"local-agent","target_id":root["scope"]["resources"][0],
        "task_id":"local-product-task","grant_id":grant["grant_id"],"grant_digest":imported["digest"],"expires_at":grant["expires_at"]});
    let path = Path::new("/run/local-target/delegation.json");
    let temporary = path.with_extension(format!("new-{}", identifier()?));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)?;
    file.write_all(&serde_json::to_vec(&descriptor)?)?;
    file.sync_all()?;
    chown(&temporary, UID, ISSUER_UID)?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o640))?;
    fs::rename(&temporary, path)?;
    println!(
        "Local development delegation installed through authority: exact sandbox target scope, 100 uses, no redelegation."
    );
    Ok(())
}
