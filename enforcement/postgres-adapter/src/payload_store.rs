//! Tenant-bound encrypted storage for the exact native SQL request used during
//! normalization. Only the signed digest is present in the action and policy facts.
use crate::{Error, MutationPayloadResolver, Result};
use std::sync::Arc;
use veraxiv_evidence::{BlobStore, TenantKeyProvider};

/// Content-addressed encrypted request storage. The tenant is fixed by trusted
/// runner configuration; it is never supplied by the action or caller.
pub struct EncryptedMutationPayloadStore {
    tenant_id: String,
    store: BlobStore,
}

impl EncryptedMutationPayloadStore {
    pub fn open(
        root: impl AsRef<std::path::Path>,
        tenant_id: String,
        keys: Arc<dyn TenantKeyProvider>,
    ) -> Result<Self> {
        if !valid_identifier(&tenant_id) {
            return Err(Error::Configuration);
        }
        let store = BlobStore::open(root, keys).map_err(|_| Error::Configuration)?;
        Ok(Self { tenant_id, store })
    }

    /// Persist the original request before it is bound to an immutable action.
    /// A digest collision with different bytes is rejected by the underlying
    /// content-addressed store; repeating the same request is idempotent.
    pub fn put(&self, action_id: &str, request_digest: &str, payload: &[u8]) -> Result<()> {
        if !valid_identifier(action_id) || request_digest != raw_digest(payload) {
            return Err(Error::PayloadDigestMismatch);
        }
        self.store
            .put(&self.tenant_id, request_digest, payload)
            .map_err(|_| Error::PayloadDigestMismatch)
    }

    /// Resolve only the exact tenant-bound request selected by a verified stored
    /// action, then independently recompile its original bytes. This is a private
    /// custody primitive, not a reviewer authorization or public retrieval route.
    /// The caller must authenticate current reviewer authority before calling it.
    pub fn review_exact_action(&self, intent: &serde_json::Value) -> Result<serde_json::Value> {
        if intent["tenant_id"] != self.tenant_id {
            return Err(Error::PayloadUnavailable);
        }
        let action_id = intent["action_id"]
            .as_str()
            .ok_or(Error::PayloadUnavailable)?;
        let request_digest = intent["parameters"]["request_digest"]
            .as_str()
            .ok_or(Error::PayloadUnavailable)?;
        let bytes = self.resolve(action_id, request_digest)?;
        if bytes.is_empty() || bytes.len() > 16_384 || raw_digest(&bytes) != request_digest {
            return Err(Error::PayloadDigestMismatch);
        }
        let sql = std::str::from_utf8(&bytes).map_err(|_| Error::PayloadUnavailable)?;
        veraxiv_action_domains::postgres_review::project_exact_sql(intent, sql)
            .map_err(|_| Error::PayloadDigestMismatch)
    }
}

impl MutationPayloadResolver for EncryptedMutationPayloadStore {
    fn resolve(&self, action_id: &str, request_digest: &str) -> Result<Vec<u8>> {
        if !valid_identifier(action_id) || !valid_digest(request_digest) {
            return Err(Error::PayloadUnavailable);
        }
        self.store
            .get(&self.tenant_id, request_digest)
            .map_err(|_| Error::PayloadUnavailable)?
            .ok_or(Error::PayloadUnavailable)
    }
}

fn raw_digest(bytes: &[u8]) -> String {
    veraxiv_crypto::raw_digest(bytes)
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}

fn valid_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{fs, path::PathBuf};

    struct TenantKeys;
    impl TenantKeyProvider for TenantKeys {
        fn key_for_tenant(&self, tenant_id: &str) -> veraxiv_evidence::Result<[u8; 32]> {
            let mut key = [0_u8; 32];
            key.copy_from_slice(&Sha256::digest(tenant_id.as_bytes()));
            Ok(key)
        }
    }

    fn store() -> (PathBuf, EncryptedMutationPayloadStore) {
        let mut random = [0_u8; 12];
        getrandom::getrandom(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!("veraxiv-s18-payload-{}", hex(&random)));
        let store =
            EncryptedMutationPayloadStore::open(&path, "tenant-a".into(), Arc::new(TenantKeys))
                .unwrap();
        (path, store)
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn encrypted_request_round_trips_without_plaintext_on_disk() {
        let (path, store) = store();
        let sql = b"DELETE FROM app.sessions WHERE tenant_id = 'tenant-a'";
        let digest = raw_digest(sql);
        store.put("action-1", &digest, sql).unwrap();
        let entries = fs::read_dir(&path).unwrap().collect::<Vec<_>>();
        assert_eq!(entries.len(), 1);
        let ciphertext = fs::read(entries[0].as_ref().unwrap().path()).unwrap();
        assert!(!ciphertext.windows(sql.len()).any(|window| window == sql));
        assert_eq!(store.resolve("action-1", &digest).unwrap(), sql);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn payload_digest_is_checked_before_write_and_missing_payload_fails_closed() {
        let (path, store) = store();
        assert_eq!(
            store.put("action-1", &raw_digest(b"different"), b"DELETE FROM app.t"),
            Err(Error::PayloadDigestMismatch)
        );
        assert_eq!(
            store.resolve("action-1", &raw_digest(b"missing")),
            Err(Error::PayloadUnavailable)
        );
        assert_eq!(fs::read_dir(&path).unwrap().count(), 0);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn tenant_namespace_prevents_cross_tenant_payload_resolution() {
        let (path, tenant_a) = store();
        let sql = b"DELETE FROM app.sessions WHERE id = 7";
        let digest = raw_digest(sql);
        tenant_a.put("action-a", &digest, sql).unwrap();
        let tenant_b =
            EncryptedMutationPayloadStore::open(&path, "tenant-b".into(), Arc::new(TenantKeys))
                .unwrap();
        assert_eq!(
            tenant_b.resolve("action-b", &digest),
            Err(Error::PayloadUnavailable)
        );
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn request_store_rejects_tampering_and_malformed_bindings() {
        let (path, store) = store();
        let sql = b"DROP TABLE app.sessions";
        let digest = raw_digest(sql);
        store.put("action-1", &digest, sql).unwrap();
        assert_eq!(
            store.put("../action", &digest, sql),
            Err(Error::PayloadDigestMismatch)
        );
        assert_eq!(
            store.resolve("action-1", "sha256:BAD"),
            Err(Error::PayloadUnavailable)
        );
        let file = fs::read_dir(&path).unwrap().next().unwrap().unwrap().path();
        let mut ciphertext = fs::read(&file).unwrap();
        let last = ciphertext.len() - 1;
        ciphertext[last] ^= 1;
        fs::write(file, ciphertext).unwrap();
        assert_eq!(
            store.resolve("action-1", &digest),
            Err(Error::PayloadUnavailable)
        );
        fs::remove_dir_all(path).unwrap();
    }

    fn review_intent(sql: &str) -> serde_json::Value {
        use serde_json::json;
        let normalized = veraxiv_action_domains::compile_postgres_sql(
            sql,
            "owned",
            "sandbox",
            &raw_digest(b"observed target"),
        )
        .unwrap()
        .normalized;
        let mut parameters = json!({"operation":normalized.operation,"request_digest":normalized.request_digest,"target_state_digest":normalized.target_state_digest});
        if let Some(digest) = normalized.predicate_digest {
            parameters["predicate_digest"] = json!(digest);
        }
        json!({"schema_version":"1.0","kind":"action-intent","tenant_id":"tenant-a","organization_id":"org-a","principal_id":"principal-a","action_id":"action-a","delegation_chain":[{"id":"grant-a","digest":raw_digest(b"grant")}],"task_refs":[],"artifact_refs":[],"context_refs":[],"idempotency_key":"review-a","created_at":"2026-10-14T00:00:00.000Z","expires_at":"2026-10-14T00:05:00.000Z","action_type":normalized.action_type,"normalizer_id":"postgres-destructive-sql","normalizer_version":"1.0","resource":{"provider":"postgres","type":"database_table","id":"app.sessions","database":"owned","schema":"app","table":"sessions","environment":"sandbox"},"parameters":parameters})
    }

    #[test]
    fn custody_review_recompiles_exact_encrypted_sql_without_authority() {
        let (path, store) = store();
        let sql = "DELETE FROM app.sessions WHERE id = 731";
        let intent = review_intent(sql);
        store
            .put("action-a", &raw_digest(sql.as_bytes()), sql.as_bytes())
            .unwrap();
        let review = store.review_exact_action(&intent).unwrap();
        assert_eq!(review["predicate"], "id = 731");
        assert_eq!(review["authorization"], "NONE");
        assert_eq!(
            review["request_digest"],
            intent["parameters"]["request_digest"]
        );
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn custody_review_refuses_another_tenants_action_before_resolution() {
        let (path, store) = store();
        let sql = "DELETE FROM app.sessions WHERE id = 731";
        let mut intent = review_intent(sql);
        store
            .put("action-a", &raw_digest(sql.as_bytes()), sql.as_bytes())
            .unwrap();
        intent["tenant_id"] = serde_json::json!("tenant-b");
        assert_eq!(
            store.review_exact_action(&intent),
            Err(Error::PayloadUnavailable)
        );
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn custody_review_refuses_changed_action_table_and_operation() {
        let (path, store) = store();
        let sql = "DELETE FROM app.sessions WHERE id = 731";
        let intent = review_intent(sql);
        store
            .put("action-a", &raw_digest(sql.as_bytes()), sql.as_bytes())
            .unwrap();
        for field in ["table", "operation", "predicate"] {
            let mut changed = intent.clone();
            match field {
                "table" => changed["resource"]["table"] = serde_json::json!("users"),
                "operation" => changed["parameters"]["operation"] = serde_json::json!("drop_table"),
                _ => {
                    changed["parameters"]["predicate_digest"] =
                        serde_json::json!(raw_digest(b"changed predicate"))
                }
            }
            assert_eq!(
                store.review_exact_action(&changed),
                Err(Error::PayloadDigestMismatch)
            );
        }
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn custody_review_refuses_missing_digest_and_corrupt_ciphertext() {
        let (path, store) = store();
        let sql = "DELETE FROM app.sessions WHERE id = 731";
        let intent = review_intent(sql);
        assert_eq!(
            store.review_exact_action(&intent),
            Err(Error::PayloadUnavailable)
        );
        store
            .put("action-a", &raw_digest(sql.as_bytes()), sql.as_bytes())
            .unwrap();
        let file = fs::read_dir(&path).unwrap().next().unwrap().unwrap().path();
        let mut bytes = fs::read(&file).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(file, bytes).unwrap();
        assert_eq!(
            store.review_exact_action(&intent),
            Err(Error::PayloadUnavailable)
        );
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn custody_review_keeps_whole_table_operations_explicit() {
        let (path, store) = store();
        let sql = "DROP TABLE app.sessions";
        let intent = review_intent(sql);
        store
            .put("action-a", &raw_digest(sql.as_bytes()), sql.as_bytes())
            .unwrap();
        let review = store.review_exact_action(&intent).unwrap();
        assert_eq!(review["operation"], "drop_table");
        assert!(review["predicate"].is_null());
        assert_eq!(review["authorization"], "NONE");
        fs::remove_dir_all(path).unwrap();
    }
}
