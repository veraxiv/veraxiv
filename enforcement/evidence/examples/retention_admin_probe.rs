//! Disposable local acceptance probe for tenant retention administration.
//! It exercises the same operator authority as the private identity socket;
//! it is not a production HTTP endpoint or general-purpose CLI.
use std::{env, os::unix::net::UnixStream, sync::Arc};
use veraxiv_evidence::{BlobStore, EvidenceStore, TenantKeyProvider};
use veraxiv_identity::store::{IdentityStore, Operator};

struct UnusedKeyProvider;
impl TenantKeyProvider for UnusedKeyProvider {
    fn key_for_tenant(&self, _: &str) -> veraxiv_evidence::Result<[u8; 32]> {
        Err(veraxiv_evidence::Error::Configuration)
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dsn = env::var("VRX_EVIDENCE_ADMIN_DSN")?;
    let tenant = env::var("VRX_EVIDENCE_TENANT")?;
    let evidence_id = env::var("VRX_EVIDENCE_ID")?;
    let hold_id = env::var("VRX_HOLD_ID")?;
    let blob_root = env::var("VRX_EVIDENCE_BLOB_ROOT")?;
    let (peer, _server) = UnixStream::pair()?;
    let operator = Operator::from_peer(
        &peer,
        &[unsafe { libc::geteuid() }],
        std::slice::from_ref(&tenant),
        &[],
    )?;
    let mut identity = IdentityStore::connect(&dsn, [0x5a; 32], true)?;
    let blobs = BlobStore::open(blob_root, Arc::new(UnusedKeyProvider))?;
    let store = EvidenceStore::new(Arc::new(blobs));

    let policy = store.set_retention_policy(&mut identity, &operator, &tenant, 0, 86_400)?;
    if policy.revision != 1 || policy.minimum_retention_seconds != 86_400 {
        return Err("unexpected retention policy revision".into());
    }
    if store
        .set_retention_policy(&mut identity, &operator, "tenant-b", 0, 86_400)
        .is_ok()
    {
        return Err("operator changed a tenant outside its kernel allowlist".into());
    }
    if store
        .set_retention_policy(&mut identity, &operator, &tenant, 0, 86_400)
        .is_ok()
    {
        return Err("stale retention policy revision was accepted".into());
    }
    let first = store.place_legal_hold(
        &mut identity,
        &operator,
        &tenant,
        &hold_id,
        &evidence_id,
        "preserve for investigation",
    )?;
    if first != 1
        || store
            .place_legal_hold(
                &mut identity,
                &operator,
                &tenant,
                &hold_id,
                &evidence_id,
                "duplicate",
            )
            .is_ok()
    {
        return Err("duplicate legal hold was accepted".into());
    }
    let released = store.release_legal_hold(
        &mut identity,
        &operator,
        &tenant,
        &hold_id,
        &evidence_id,
        "review completed",
    )?;
    let active_again = store.place_legal_hold(
        &mut identity,
        &operator,
        &tenant,
        &hold_id,
        &evidence_id,
        "continued preservation",
    )?;
    if released != 2 || active_again != 3 {
        return Err("legal hold history did not advance monotonically".into());
    }
    println!(
        "{{\"policy_revision\":{},\"hold_revision\":{},\"tenant_id\":\"{}\"}}",
        policy.revision, active_again, tenant
    );
    Ok(())
}
