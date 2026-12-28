use super::*;

/// Generate only local signing custody. Policies still require the real author,
/// reviewer and publisher lifecycle; bootstrap never writes an ACTIVE bundle.
pub fn initialize(control_uid: u32, control_gid: u32) -> Result<()> {
    directory("/run/control-config", control_uid, control_gid, 0o700)?;
    let session_key_path = "/run/control-config/session-encryption.key";
    if Path::new(session_key_path).exists() {
        if owned(Path::new(session_key_path), control_uid)?.len() != 32 {
            return Err("INVALID_SESSION_KEY".into());
        }
    } else {
        let mut key = [0; 32];
        getrandom::getrandom(&mut key).map_err(|_| "RANDOM_UNAVAILABLE")?;
        write_private(session_key_path, &key, control_uid, control_gid, false)?;
    }
    let path = "/run/control-config/policy-signer.json";
    if Path::new(path).exists() {
        let previous = read_json(path, control_uid)?;
        if previous["tenant_id"] != "tenant-local" || previous["issuer"] != "veraxiv-local-policy" {
            return Err("LOCAL_POLICY_SIGNER_SCOPE_MISMATCH".into());
        }
        return Ok(());
    }
    let now = Utc::now().timestamp();
    let config = json!({"tenant_id":"tenant-local","issuer":"veraxiv-local-policy",
        "bundle_key_id":identifier()?,"bundle_seed":random()?,"activation_key_id":identifier()?,"activation_seed":random()?,
        "not_before":timestamp(now-60)?,"not_after":timestamp(now+31536000)?});
    write_json(path, &config, control_uid, control_gid, false)
}
