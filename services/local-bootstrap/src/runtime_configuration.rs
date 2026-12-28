//! Opt-in local administrative configuration roots/catalog. Never creates
//! provider credentials, model qualification or a running worker.
use super::*;
const SECRET: &str = "/run/identity-config/runtime-configuration.seed";
const TRUST: &str = "/run/identity-config/runtime-configuration-trust.json";
const CATALOG: &str = "/run/identity-config/runtime-profiles.json";
pub fn initialize(control_uid: u32, control_gid: u32) -> Result<Option<Value>> {
    let source = match env::var("VERAXIV_LOCAL_RUNTIME_PROFILE_SOURCE") {
        Ok(value) if !value.is_empty() => value,
        _ => return Ok(None),
    };
    if !Path::new(&source).is_absolute() {
        return Err("RUNTIME_PROFILE_SOURCE_INVALID".into());
    }
    let raw = owned(Path::new(&source), control_uid).or_else(|_| owned(Path::new(&source), 0))?;
    veraxiv_crypto::runtime_configuration::parse_catalog(&raw, "tenant-local")
        .map_err(|_| "RUNTIME_PROFILE_CATALOG_INVALID")?;
    let catalog = veraxiv_crypto::parse(&raw).map_err(|_| "RUNTIME_PROFILE_CATALOG_INVALID")?;
    if Path::new(SECRET).exists() != Path::new(TRUST).exists() {
        return Err("RUNTIME_CONFIGURATION_MATERIAL_INCOMPLETE_RESTORE_REQUIRED".into());
    }
    let (mut seed, trust) = if Path::new(SECRET).exists() {
        let seed: [u8; 32] = owned(Path::new(SECRET), IDENTITY_UID)?
            .try_into()
            .map_err(|_| "RUNTIME_CONFIGURATION_SEED_INVALID")?;
        (seed, read_json(TRUST, IDENTITY_UID)?)
    } else {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|_| "RANDOM_UNAVAILABLE")?;
        let now = Utc::now().timestamp();
        let trust = json!({"tenant_id":"tenant-local","p256_enabled":false,"keys":[{"tenant_id":"tenant-local","issuer":"veraxiv-local-runtime-configuration",
   "kind":"runtime-configuration-change","key_id":identifier()?,"algorithm":"Ed25519","public_key":URL_SAFE_NO_PAD.encode(ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().as_bytes()),
   "not_before":timestamp(now)?,"not_after":timestamp(now+31_536_000)?,"retired_at":null,"invalid_from":null,"entire_history_invalid":false}]});
        write_private(SECRET, &seed, IDENTITY_UID, IDENTITY_UID, false)?;
        write_json(TRUST, &trust, IDENTITY_UID, IDENTITY_UID, false)?;
        (seed, trust)
    };
    let (keys, _) = veraxiv_crypto::runtime_configuration_witness::parse_trust(
        &serde_json::to_vec(&trust)?,
        "tenant-local",
    )
    .map_err(|_| "RUNTIME_CONFIGURATION_ROOT_INVALID")?;
    let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    seed.fill(0);
    let matching: Vec<_> = keys
        .iter()
        .filter(|key| {
            key.algorithm == veraxiv_crypto::Algorithm::Ed25519
                && key.public_key.as_slice() == public.as_bytes()
        })
        .collect();
    if matching.len() != 1 {
        return Err("RUNTIME_CONFIGURATION_KEY_SCOPE_MISMATCH".into());
    }
    let key = matching[0];
    write_json(CATALOG, &catalog, IDENTITY_UID, IDENTITY_UID, true)?;
    write_json(
        "/run/control-config/runtime-profiles.json",
        &catalog,
        control_uid,
        control_gid,
        true,
    )?;
    write_json(
        "/run/control-config/runtime-configuration-trust.json",
        &trust,
        control_uid,
        control_gid,
        true,
    )?;
    Ok(Some(
        json!({"tenant_id":"tenant-local","profile_catalog_path":CATALOG,"trust_path":TRUST,"secret_path":SECRET,"issuer":key.issuer,"key_id":key.key_id}),
    ))
}
