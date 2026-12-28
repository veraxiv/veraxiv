use super::*;
use ed25519_dalek::SigningKey;

pub const GATEWAY_UID: u32 = 21003;
pub const RUNNER_UID: u32 = 21004;
pub const GATEWAY_CONFIG: &str = "/run/gateway-config/service.json";
pub const RUNNER_CONFIG: &str = "/run/runner-config/service.json";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
pub(super) fn seed(path: &str, owner: u32) -> Result<[u8; 32]> {
    if Path::new(path).exists() {
        return owned(Path::new(path), owner)?
            .try_into()
            .map_err(|_| "INVALID_SEED".into());
    }
    let mut seed = [0; 32];
    getrandom::getrandom(&mut seed).map_err(|_| "RANDOM_UNAVAILABLE")?;
    write_private(path, &seed, owner, owner, false)?;
    Ok(seed)
}
fn trusted(config: &Value, kind: &str, prefix: &str) -> Result<Value> {
    let seed: [u8; 32] = URL_SAFE_NO_PAD
        .decode(required(config, &format!("{prefix}_seed"))?)?
        .try_into()
        .map_err(|_| "INVALID_POLICY_SEED")?;
    Ok(
        json!({"tenant_id":config["tenant_id"],"issuer":config["issuer"],"kind":kind,
        "key_id":config[format!("{prefix}_key_id")],"algorithm":"Ed25519",
        "public_key_hex":hex(SigningKey::from_bytes(&seed).verifying_key().as_bytes()),
        "not_before":config["not_before"],"not_after":config["not_after"]}),
    )
}

/// Local custody only. Bootstrap installs no policy decision or execution admission.
pub fn initialize(identity: &Value, control_uid: u32) -> Result<()> {
    directory("/run/gateway-config", GATEWAY_UID, GATEWAY_UID, 0o700)?;
    directory("/run/gateway-workload", GATEWAY_UID, 21011, 0o710)?;
    directory("/run/runner-config", RUNNER_UID, RUNNER_UID, 0o700)?;
    directory("/run/runner-workload", RUNNER_UID, 21012, 0o710)?;
    directory(
        "/run/gateway-config/policy-runtime",
        GATEWAY_UID,
        GATEWAY_UID,
        0o700,
    )?;
    let authorization_seed = seed("/run/gateway-config/authorization.seed", GATEWAY_UID)?;
    let decision_seed = seed("/run/gateway-config/decision.seed", GATEWAY_UID)?;
    let evidence_seed = seed("/run/gateway-config/evidence.seed", GATEWAY_UID)?;
    let approval_seed = seed("/run/gateway-config/approval.seed", GATEWAY_UID)?;
    directory(
        "/run/gateway-config/evidence-keys",
        GATEWAY_UID,
        GATEWAY_UID,
        0o700,
    )?;
    directory(
        "/run/gateway-config/evidence-objects",
        GATEWAY_UID,
        GATEWAY_UID,
        0o700,
    )?;
    let tenant_digest = veraxiv_crypto::raw_digest(b"tenant-local");
    let encryption_key = format!(
        "/run/gateway-config/evidence-keys/tenant-{}.key",
        &tenant_digest[7..]
    );
    let _ = seed(&encryption_key, GATEWAY_UID)?;
    let signing_seeds = [
        authorization_seed,
        decision_seed,
        evidence_seed,
        approval_seed,
    ];
    if signing_seeds
        .iter()
        .enumerate()
        .any(|(index, seed)| signing_seeds[index + 1..].contains(seed))
    {
        return Err("DISTINCT_SIGNING_KEYS_REQUIRED".into());
    }
    let now = Utc::now().timestamp();
    let authority = if Path::new("/run/gateway-config/key-metadata.json").exists() {
        read_json("/run/gateway-config/key-metadata.json", GATEWAY_UID)?
    } else {
        let value = json!({"authorization_key_id":identifier()?,"decision_key_id":identifier()?,"evidence_key_id":identifier()?,
            "not_before":timestamp(now-60)?,"not_after":timestamp(now+31536000)?});
        write_json(
            "/run/gateway-config/key-metadata.json",
            &value,
            GATEWAY_UID,
            GATEWAY_UID,
            false,
        )?;
        value
    };
    let mut authority = authority;
    if !authority["evidence_key_id"].is_string() {
        authority["evidence_key_id"] = json!(identifier()?);
        write_json(
            "/run/gateway-config/key-metadata.json",
            &authority,
            GATEWAY_UID,
            GATEWAY_UID,
            true,
        )?;
    }
    if !authority["approval_key_id"].is_string() {
        authority["approval_key_id"] = json!(identifier()?);
        write_json(
            "/run/gateway-config/key-metadata.json",
            &authority,
            GATEWAY_UID,
            GATEWAY_UID,
            true,
        )?;
    }
    let human_issuer = env::var("VERAXIV_LOCAL_HUMAN_ISSUER")?;
    if !human_issuer.starts_with("https://") {
        return Err("HTTPS_HUMAN_ISSUER_REQUIRED".into());
    }
    let control_owner: u32 = env::var("VERAXIV_LOCAL_CONTROL_UID")?.parse()?;
    let policy = read_json("/run/control-config/policy-signer.json", control_owner)?;
    let decision = json!({"tenant_id":"tenant-local","issuer":"veraxiv-local-decisions","kind":"policy-decision",
        "key_id":authority["decision_key_id"],"algorithm":"Ed25519",
        "public_key_hex":hex(SigningKey::from_bytes(&decision_seed).verifying_key().as_bytes()),
        "not_before":authority["not_before"],"not_after":authority["not_after"]});
    let replay = URL_SAFE_NO_PAD.decode(required(identity, "replay_key")?)?;
    let mut gateway = json!({"socket_path":"/run/gateway-workload/gateway.sock","socket_gid":21011,
        "runner_socket_path":"/run/runner-workload/runner.sock","runner_peer_uid":RUNNER_UID,"runner_socket_gid":21012,
        "telemetry_path":"/run/gateway-config/telemetry.jsonl","runtime_dsn":identity["runtime_dsn"],
        "replay_key_hex":hex(&replay),"profile_id":identity["profile_id"],"profile":identity["profile"],
        "clock_uncertainty_seconds":0,"tenant_id":"tenant-local","organization_id":"org-local",
        "delegation_profile_id":"veraxiv-local-delegation","delegation_uncertainty_ms":0,"delegation_tolerance_ms":0,
        "claim_ttl_ms":30000,"admission_ttl_ms":10000,"authorization_signing_seed_hex":hex(&authorization_seed),
        "authorization_issuer":"veraxiv-local-execution","authorization_key_id":authority["authorization_key_id"],
        "maximum_connections":32,"decision_p256_enabled":false,"decision_keys":[decision],
        "allowed_uids":[control_uid,GATEWAY_UID],
        "approval":{"database_dsn":"host=/run/veraxiv-postgres dbname=veraxiv user=vrx_approval_runtime",
            "issuer":human_issuer,"audience":"veraxiv-console","authorized_party":"veraxiv-console","token_type":"JWT",
            "session_claim":"sid","max_lifetime_seconds":600,"future_skew_seconds":2,"clock_tolerance_seconds":1,
            "required_acr":"1","required_amr":"otp","max_step_up_age_seconds":300,
            "jwks":{"keys":[]},"jwks_path":"/run/gateway-config/human-trust.json",
            "signers":[{"tenant_id":"tenant-local","issuer":"veraxiv-local-approvals","key_id":authority["approval_key_id"],"seed_hex":hex(&approval_seed)}]},
        "adapters":{"local-conformance:1.0":{"adapter_id":"conformance","version":"1.0","audience":"adapter:local"}},
        "evaluation":{"database_dsn":"host=/run/veraxiv-postgres dbname=veraxiv user=vrx_evaluation_runtime",
            "bundle_keys":[trusted(&policy,"policy-bundle","bundle")?],
            "activation_keys":[trusted(&policy,"policy-activation","activation")?],
            "decision_signing_seed_hex":hex(&decision_seed),"decision_issuer":"veraxiv-local-decisions",
            "decision_key_id":authority["decision_key_id"],"opa_binary":"/usr/local/bin/opa",
            "private_directory":"/run/gateway-config/policy-runtime","lease_owner":"veraxiv-local-gateway",
            "lease_ttl_ms":15000,"risk_tier":"R1","p256_enabled":false,
            "task_reference_collector":{"seed_hex":hex(&evidence_seed),"key_id":authority["evidence_key_id"],
                "issuer":"veraxiv-local-task-references","principal_id":"local-agent-principal"},
            "evidence":{"object_directory":"/run/gateway-config/evidence-objects","key_provider_path":"/run/gateway-config/evidence-keys",
                "p256_enabled":false,"trusted_keys":[{"tenant_id":"tenant-local","issuer":"veraxiv-local-task-references",
                    "kind":"evidence-record","key_id":authority["evidence_key_id"],"algorithm":"Ed25519",
                    "public_key_hex":hex(SigningKey::from_bytes(&evidence_seed).verifying_key().as_bytes()),
                    "not_before":authority["not_before"],"not_after":authority["not_after"]}]}}});
    if target::postgres()? {
        gateway["adapters"] = json!({"postgres-destructive-sql:1.0":{"adapter_id":"postgres-destructive","version":"1.0","audience":"veraxiv-postgres-adapter"}});
        gateway["evaluation"]["risk_tier"] = json!("R4");
        gateway["evaluation"]["task_reference_collector"]["allow_local_postgres_tasks"] =
            json!(true);
    }
    let mut runner = json!({"socket_path":"/run/runner-workload/runner.sock","socket_gid":21012,
        "runtime_dsn":identity["runtime_dsn"],"tenant_id":"tenant-local","allowed_uids":[GATEWAY_UID,RUNNER_UID],
        "dispatch_enabled":true,"local_conformance_enabled":true,"issuer":"veraxiv-local-execution","key_id":authority["authorization_key_id"],
        "public_key_hex":hex(SigningKey::from_bytes(&authorization_seed).verifying_key().as_bytes()),
        "not_before":authority["not_before"],"not_after":authority["not_after"]});
    if target::postgres()? {
        directory("/run/runner-config/payloads", RUNNER_UID, RUNNER_UID, 0o700)?;
        directory(
            "/run/runner-config/payload-keys",
            RUNNER_UID,
            RUNNER_UID,
            0o700,
        )?;
        let key = format!(
            "/run/runner-config/payload-keys/tenant-{}.key",
            &veraxiv_crypto::raw_digest(b"tenant-local")[7..]
        );
        let _ = seed(&key, RUNNER_UID)?;
        runner["local_conformance_enabled"] = json!(false);
        runner["postgres"] = json!({"connection_config":"host=/run/target-postgres dbname=veraxiv_disposable user=vrx_target_runner",
            "database":"veraxiv_disposable","environment":"sandbox","organization_id":"org-local",
            "payload_root":"/run/runner-config/payloads","key_provider_path":"/run/runner-config/payload-keys"});
    }
    let sql_review = match env::var("VERAXIV_LOCAL_SQL_REVIEW_ENABLED").as_deref() {
        Ok("true") => true,
        Ok("false") | Err(_) => false,
        _ => return Err("INVALID_SQL_REVIEW_PROFILE".into()),
    };
    if sql_review {
        if !target::postgres()? {
            return Err("SQL_REVIEW_REQUIRES_POSTGRES_TARGET".into());
        }
        let audit_seed = seed("/run/gateway-config/sql-review.seed", GATEWAY_UID)?;
        if signing_seeds.contains(&audit_seed) {
            return Err("DISTINCT_SIGNING_KEYS_REQUIRED".into());
        }
        if !authority["sql_review_key_id"].is_string() {
            authority["sql_review_key_id"] = json!(identifier()?);
            write_json(
                "/run/gateway-config/key-metadata.json",
                &authority,
                GATEWAY_UID,
                GATEWAY_UID,
                true,
            )?;
        }
        gateway["approval"]["sql_review_signer"] = json!({"tenant_id":"tenant-local","issuer":"veraxiv-local-sql-review","key_id":authority["sql_review_key_id"],"seed_hex":hex(&audit_seed)});
        gateway["evaluation"]["evidence"]["trusted_keys"].as_array_mut().ok_or("INVALID_EVIDENCE_TRUST")?.push(json!({"tenant_id":"tenant-local","issuer":"veraxiv-local-sql-review","kind":"evidence-record","key_id":authority["sql_review_key_id"],"algorithm":"Ed25519","public_key_hex":hex(SigningKey::from_bytes(&audit_seed).verifying_key().as_bytes()),"not_before":authority["not_before"],"not_after":authority["not_after"]}));
        runner["postgres_sql_review_enabled"] = json!(true);
    }
    if slack_delivery_profile::enabled()? {
        slack_delivery_profile::configure_gateway(&mut gateway)?;
    }
    if teams_delivery_profile::enabled()? {
        teams_delivery_profile::configure_gateway(&mut gateway)?;
    }
    let application_secret = application_secret_profile::load()?;
    if let Some(source) = &application_secret {
        application_secret_profile::configure(source, &mut gateway, &mut runner)?;
    }
    write_json(GATEWAY_CONFIG, &gateway, GATEWAY_UID, GATEWAY_UID, true)?;
    write_json(RUNNER_CONFIG, &runner, RUNNER_UID, RUNNER_UID, true)?;
    let receipt_approval_keys = json!([{"tenant_id":"tenant-local","issuer":"veraxiv-local-approvals","kind":"approval-record",
        "key_id":authority["approval_key_id"],"algorithm":"Ed25519",
        "public_key_hex":hex(SigningKey::from_bytes(&approval_seed).verifying_key().as_bytes()),
        "not_before":authority["not_before"],"not_after":authority["not_after"]}]);
    initialize_receipts(
        &authority,
        &gateway["evaluation"]["evidence"]["trusted_keys"],
        &receipt_approval_keys,
    )?;
    if let Some(source) = &application_secret {
        let authorization = json!({"tenant_id":"tenant-local","issuer":runner["issuer"],"kind":"execution-authorization","key_id":runner["key_id"],"algorithm":"Ed25519","public_key_hex":runner["public_key_hex"],"not_before":runner["not_before"],"not_after":runner["not_after"]});
        application_secret_profile::initialize_custody(source, &gateway, &authorization)?;
    }
    let receipt = read_json(RECEIPT_CONFIG, RECEIPT_UID)?;
    let log = read_json(LOG_CONFIG, LOG_UID)?;
    let mut public_keys = vec![
        trusted(&policy, "policy-bundle", "bundle")?,
        trusted(&policy, "policy-activation", "activation")?,
        gateway["decision_keys"][0].clone(),
    ];
    public_keys.extend(
        gateway["evaluation"]["evidence"]["trusted_keys"]
            .as_array()
            .ok_or("INVALID_EVIDENCE_TRUST")?
            .iter()
            .cloned(),
    );
    public_keys.push(json!({"tenant_id":"tenant-local","issuer":"veraxiv-local-approvals","kind":"approval-record",
        "key_id":authority["approval_key_id"],"algorithm":"Ed25519",
        "public_key_hex":hex(SigningKey::from_bytes(&approval_seed).verifying_key().as_bytes()),
        "not_before":authority["not_before"],"not_after":authority["not_after"]}));
    public_keys.push(json!({"tenant_id":"tenant-local","issuer":receipt["issuer"],"kind":"execution-receipt",
        "key_id":receipt["key_id"],"algorithm":"Ed25519","public_key_hex":log["receipt_keys"][0]["public_key_hex"],
        "not_before":receipt["not_before"],"not_after":receipt["not_after"]}));
    public_keys.push(json!({"tenant_id":"tenant-local","issuer":receipt["checkpoint_issuer"],"kind":"log-checkpoint",
        "key_id":receipt["checkpoint_key_id"],"algorithm":"Ed25519","public_key_hex":receipt["checkpoint_public_key_hex"],
        "not_before":receipt["checkpoint_not_before"],"not_after":receipt["checkpoint_not_after"]}));
    if public_keys.iter().enumerate().any(|(index, key)| {
        public_keys[index + 1..]
            .iter()
            .any(|other| key["public_key_hex"] == other["public_key_hex"])
    }) {
        return Err("DISTINCT_PUBLIC_SIGNING_KEYS_REQUIRED".into());
    }
    for key in &mut public_keys {
        let text = required(key, "public_key_hex")?;
        if text.len() != 64 {
            return Err("INVALID_PUBLIC_KEY".into());
        }
        let bytes = (0..text.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&text[offset..offset + 2], 16))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        key["public_key"] = json!(URL_SAFE_NO_PAD.encode(bytes));
        key.as_object_mut()
            .ok_or("INVALID_PUBLIC_KEY")?
            .remove("public_key_hex");
        key["retired_at"] = Value::Null;
        key["invalid_from"] = Value::Null;
        key["entire_history_invalid"] = json!(false);
    }
    let delegation_config = read_json(delegation::CONFIG_PATH, delegation::UID)?;
    let history = read_json(
        required(&delegation_config, "key_history_path")?,
        delegation::UID,
    )?;
    if history["tenant_id"] != "tenant-local"
        || history["issuer"] != "veraxiv-local-delegation"
        || history["purpose"] != "delegation-grant"
    {
        return Err("INVALID_DELEGATION_PUBLIC_TRUST".into());
    }
    let history_keys = history["keys"]
        .as_array()
        .filter(|keys| !keys.is_empty() && keys.len() <= 64)
        .ok_or("INVALID_DELEGATION_PUBLIC_TRUST")?;
    for key in history_keys {
        let mut key = key.clone();
        let object = key
            .as_object_mut()
            .ok_or("INVALID_DELEGATION_PUBLIC_TRUST")?;
        object.insert("tenant_id".into(), json!("tenant-local"));
        object.insert("issuer".into(), history["issuer"].clone());
        object.insert("kind".into(), json!("delegation-grant"));
        object.entry("retired_at").or_insert(Value::Null);
        object.entry("invalid_from").or_insert(Value::Null);
        object
            .entry("entire_history_invalid")
            .or_insert(json!(false));
        public_keys.push(key);
    }
    if public_keys.iter().enumerate().any(|(index, key)| {
        public_keys[index + 1..]
            .iter()
            .any(|other| key["public_key"] == other["public_key"])
    }) {
        return Err("DISTINCT_PUBLIC_SIGNING_KEYS_REQUIRED".into());
    }
    let trust = json!({"tenant_id":"tenant-local","p256_enabled":false,"require_transparency":true,"keys":public_keys});
    let control_gid: u32 = env::var("VERAXIV_LOCAL_CONTROL_GID")?.parse()?;
    write_json(
        "/run/control-config/receipt-trust.json",
        &trust,
        control_uid,
        control_gid,
        true,
    )?;
    let approval_keys: Vec<Value> = public_keys
        .iter()
        .filter(|key| key["kind"] == "approval-record")
        .cloned()
        .collect();
    let approval_trust = json!({"expected_kind":"approval-record","trusted_tenant":"tenant-local","p256_enabled":false,"keys":approval_keys});
    write_json(
        "/run/control-config/approval-trust.json",
        &approval_trust,
        control_uid,
        control_gid,
        true,
    )?;
    Ok(())
}

pub const RECEIPT_CONFIG: &str = "/run/receipt-config/service.json";
pub const LOG_CONFIG: &str = "/run/log-config/service.json";
pub const RECEIPT_UID: u32 = 21005;
pub const LOG_UID: u32 = 21006;

fn initialize_receipts(
    interval: &Value,
    evidence_keys: &Value,
    approval_keys: &Value,
) -> Result<()> {
    directory("/run/receipt-config", RECEIPT_UID, RECEIPT_UID, 0o700)?;
    directory("/run/log-config", LOG_UID, LOG_UID, 0o700)?;
    directory("/run/log-workload", LOG_UID, 21013, 0o710)?;
    let receipt_seed = seed("/run/receipt-config/receipt.seed", RECEIPT_UID)?;
    let checkpoint_seed = seed("/run/log-config/checkpoint.seed", LOG_UID)?;
    if receipt_seed == checkpoint_seed {
        return Err("DISTINCT_RECEIPT_CHECKPOINT_KEYS_REQUIRED".into());
    }
    let metadata_path = "/run/log-config/key-metadata.json";
    let metadata = if Path::new(metadata_path).exists() {
        read_json(metadata_path, LOG_UID)?
    } else {
        let value = json!({"receipt_key_id":identifier()?,"checkpoint_key_id":identifier()?,
            "not_before":interval["not_before"],"not_after":interval["not_after"]});
        write_json(metadata_path, &value, LOG_UID, LOG_UID, false)?;
        value
    };
    let log = json!({"socket_path":"/run/log-workload/log.sock","socket_gid":21013,
        "allowed_uids":[RECEIPT_UID,LOG_UID],"runtime_dsn":"host=/run/veraxiv-postgres dbname=veraxiv user=vrx_identity_runtime",
        "tenant_id":"tenant-local","log_id":"veraxiv-local-log","issuer":"veraxiv-local-checkpoints",
        "checkpoint_key_id":metadata["checkpoint_key_id"],"checkpoint_seed_file":"/run/log-config/checkpoint.seed",
        "not_before":metadata["not_before"],"not_after":metadata["not_after"],
        "receipt_keys":[{"issuer":"veraxiv-local-receipts","key_id":metadata["receipt_key_id"],"algorithm":"Ed25519",
            "public_key_hex":hex(SigningKey::from_bytes(&receipt_seed).verifying_key().as_bytes()),
            "not_before":metadata["not_before"],"not_after":metadata["not_after"]}]});
    write_json(LOG_CONFIG, &log, LOG_UID, LOG_UID, true)?;
    let receipt = json!({"runtime_dsn":"host=/run/veraxiv-postgres dbname=veraxiv user=vrx_local_receipt_login",
        "tenant_id":"tenant-local","issuer":"veraxiv-local-receipts","key_id":metadata["receipt_key_id"],
        "seed_file":"/run/receipt-config/receipt.seed","not_before":metadata["not_before"],"not_after":metadata["not_after"],
        "log_socket_path":"/run/log-workload/log.sock","log_peer_uid":LOG_UID,"log_socket_gid":21013,
        "log_id":"veraxiv-local-log","checkpoint_issuer":"veraxiv-local-checkpoints",
        "checkpoint_key_id":metadata["checkpoint_key_id"],
        "checkpoint_public_key_hex":hex(SigningKey::from_bytes(&checkpoint_seed).verifying_key().as_bytes()),
        "checkpoint_not_before":metadata["not_before"],"checkpoint_not_after":metadata["not_after"],"max_batch":32,
        "evidence_keys":evidence_keys,"evidence_p256_enabled":false,"approval_keys":approval_keys});
    write_json(RECEIPT_CONFIG, &receipt, RECEIPT_UID, RECEIPT_UID, true)?;
    Ok(())
}
