//! Local-only administrative root. Existing key/history are never reset.
use super::*;
const SECRET: &str = "/run/identity-config/console-access.seed";
const TRUST: &str = "/run/identity-config/console-access-trust.json";
pub fn initialize(control_uid: u32, control_gid: u32) -> Result<Value> {
    let existing_seed = Path::new(SECRET).exists();
    let existing_trust = Path::new(TRUST).exists();
    if existing_seed != existing_trust {
        return Err("CONSOLE_ACCESS_MATERIAL_INCOMPLETE_RESTORE_REQUIRED".into());
    }
    let (mut seed, trust) = if existing_seed {
        let seed: [u8; 32] = owned(Path::new(SECRET), IDENTITY_UID)?
            .try_into()
            .map_err(|_| "INVALID_CONSOLE_ACCESS_SEED")?;
        (seed, read_json(TRUST, IDENTITY_UID)?)
    } else {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|_| "RANDOM_UNAVAILABLE")?;
        let now = Utc::now().timestamp();
        let trust = json!({"tenant_id":"tenant-local","p256_enabled":false,"keys":[{
   "tenant_id":"tenant-local","issuer":"veraxiv-local-console-access","kind":"console-access-change","key_id":identifier()?,
   "algorithm":"Ed25519","public_key":URL_SAFE_NO_PAD.encode(ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().as_bytes()),
   "not_before":timestamp(now)?,"not_after":timestamp(now+31_536_000)?,"retired_at":null,"invalid_from":null,"entire_history_invalid":false}]});
        write_private(SECRET, &seed, IDENTITY_UID, IDENTITY_UID, false)?;
        write_json(TRUST, &trust, IDENTITY_UID, IDENTITY_UID, false)?;
        (seed, trust)
    };
    let (keys, _) = veraxiv_crypto::console_access_witness::parse_trust(
        &serde_json::to_vec(&trust)?,
        "tenant-local",
    )
    .map_err(|_| "INVALID_CONSOLE_ACCESS_TRUST")?;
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
        return Err("CONSOLE_ACCESS_KEY_SCOPE_MISMATCH".into());
    }
    let key = matching[0];
    write_json(
        "/run/control-config/console-access-trust.json",
        &trust,
        control_uid,
        control_gid,
        true,
    )?;
    Ok(
        json!({"tenant_id":"tenant-local","trust_path":TRUST,"secret_path":SECRET,"issuer":key.issuer,"key_id":key.key_id}),
    )
}
