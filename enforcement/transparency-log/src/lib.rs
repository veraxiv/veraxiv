//! Durable append-only receipt transparency log with signed checkpoints.
pub mod recovery;
pub mod security_catalog;
#[cfg(test)]
mod generic_tests;
use veraxiv_crypto::signing::{ScopedSigner, validate_scoped_key};
use chrono::{DateTime, SecondsFormat, Utc};
use postgres::{Client, NoTls};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use veraxiv_crypto::{
    Algorithm, LocalSigner, TrustedKey, canonicalize_value, parse, raw_digest, validate_history,
    verify_envelope,
};

const MAX_RECEIPT: usize = 1_048_576;

#[derive(Debug)]
pub enum Error {
    Invalid,
    UntrustedReceipt,
    Conflict,
    Storage,
    Signing,
    Proof,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Debug)]
pub struct LogIdentity {
    pub tenant_id: String,
    pub log_id: String,
    pub issuer: String,
    pub key_id: String,
    pub algorithm: Algorithm,
}

#[derive(Clone, Debug)]
pub struct InclusionProof {
    pub log_id: String,
    pub leaf_index: u64,
    pub tree_size: u64,
    pub siblings: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ConsistencyProof {
    pub log_id: String,
    pub old_tree_size: u64,
    pub new_tree_size: u64,
    pub siblings: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct Commit {
    pub receipt_id: String,
    pub receipt_digest: String,
    pub tree_size: u64,
    pub root_hash: String,
    pub checkpoint_envelope: Vec<u8>,
    pub inclusion: InclusionProof,
    pub consistency: ConsistencyProof,
    pub idempotent_replay: bool,
}

pub struct TransparencyLog {
    dsn: String,
    identity: LogIdentity,
    receipt_keys: Vec<TrustedKey>,
    checkpoint_signer: Box<dyn ScopedSigner>,
    p256_enabled: bool,
    generic_v2: bool,
}

impl TransparencyLog {
    pub fn connect(
        dsn: String,
        identity: LogIdentity,
        receipt_keys: Vec<TrustedKey>,
        checkpoint_signer: LocalSigner,
    ) -> Result<Self, Error> {
        Self::connect_scoped(dsn,identity,receipt_keys,Box::new(checkpoint_signer),false)
    }
    /// Explicit server-owned algorithm selection; legacy connect remains Ed25519 only.
    pub fn connect_scoped(dsn:String,identity:LogIdentity,receipt_keys:Vec<TrustedKey>,checkpoint_signer:Box<dyn ScopedSigner>,p256_enabled:bool)->Result<Self,Error> {
        Self::connect_versioned_scoped(dsn, identity, receipt_keys, checkpoint_signer, p256_enabled, false)
    }

    /// Explicit generic-v2 trust purposes; the legacy constructor remains v1.
    pub fn connect_generic_scoped(dsn:String,identity:LogIdentity,receipt_keys:Vec<TrustedKey>,checkpoint_signer:Box<dyn ScopedSigner>,p256_enabled:bool)->Result<Self,Error> {
        Self::connect_versioned_scoped(dsn, identity, receipt_keys, checkpoint_signer, p256_enabled, true)
    }

    fn connect_versioned_scoped(dsn:String,identity:LogIdentity,receipt_keys:Vec<TrustedKey>,checkpoint_signer:Box<dyn ScopedSigner>,p256_enabled:bool,generic_v2:bool)->Result<Self,Error> {
        let checkpoint_key = checkpoint_signer.trusted_key();
        if identity.tenant_id.is_empty()
            || identity.log_id.is_empty()
            || identity.issuer.is_empty()
            || identity.key_id.is_empty()
            || dsn.is_empty()
            || checkpoint_key.tenant_id != identity.tenant_id
            || checkpoint_key.issuer != identity.issuer
            || checkpoint_key.kind != "log-checkpoint"
            || checkpoint_key.key_id != identity.key_id
            || checkpoint_key.algorithm != identity.algorithm
            || receipt_keys.is_empty()
            || receipt_keys
                .iter()
                .any(|key| key.tenant_id != identity.tenant_id || key.kind != if generic_v2 {"generic-receipt-disclosure"} else {"execution-receipt"})
            || validate_history(&receipt_keys).is_err()
            || validate_scoped_key(checkpoint_key,p256_enabled).is_err()
            || receipt_keys.iter().any(|key|validate_scoped_key(key,p256_enabled).is_err() || key.key_id==checkpoint_key.key_id || key.public_key==checkpoint_key.public_key)
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            dsn,
            identity,
            receipt_keys,
            checkpoint_signer,
            p256_enabled,
            generic_v2,
        })
    }

    /// Persist a real pre-append checkpoint, including an empty-tree baseline.
    /// Shares the append transaction lock; it cannot invent a prior leaf.
    pub fn snapshot_generic(&self, now: DateTime<Utc>) -> Result<Vec<u8>, Error> {
        if !self.generic_v2 { return Err(Error::Invalid); }
        let now = DateTime::from_timestamp_millis(now.timestamp_millis()).ok_or(Error::Invalid)?;
        let mut client = Client::connect(&self.dsn, NoTls).map_err(|_| Error::Storage)?;
        let mut tx = client.transaction().map_err(|_| Error::Storage)?;
        tx.query_one("SELECT set_config('veraxiv.tenant_id',$1,true)", &[&self.identity.tenant_id]).map_err(|_| Error::Storage)?;
        tx.query_one("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", &[&format!("{}:{}", self.identity.tenant_id,self.identity.log_id)]).map_err(|_| Error::Storage)?;
        tx.execute("INSERT INTO vrx_log.logs(tenant_id,log_id) VALUES($1,$2) ON CONFLICT DO NOTHING", &[&self.identity.tenant_id,&self.identity.log_id]).map_err(|_| Error::Storage)?;
        let rows = tx.query("SELECT envelope FROM vrx_log.entries WHERE tenant_id=$1 AND log_id=$2 ORDER BY tree_size", &[&self.identity.tenant_id,&self.identity.log_id]).map_err(|_| Error::Storage)?;
        if rows.len() > 1_000_000 { return Err(Error::Storage); }
        let hashes = rows.iter().map(|row| leaf_hash(&row.get::<_,Vec<u8>>(0))).collect::<Vec<_>>();
        let size = i64::try_from(hashes.len()).map_err(|_| Error::Storage)?;
        let root = root_hash_text(&root_hash(&hashes));
        let existing = tx.query_opt("SELECT root_hash,envelope FROM vrx_log.checkpoints WHERE tenant_id=$1 AND log_id=$2 AND tree_size=$3", &[&self.identity.tenant_id,&self.identity.log_id,&size]).map_err(|_| Error::Storage)?;
        let envelope = if let Some(row) = existing {
            if row.get::<_,String>(0) != root { return Err(Error::Conflict); }
            row.get::<_,Vec<u8>>(1)
        } else {
            let envelope = self.checkpoint(size as u64, &root_hash(&hashes), now)?;
            tx.execute("INSERT INTO vrx_log.checkpoints(tenant_id,log_id,tree_size,root_hash,envelope) VALUES($1,$2,$3,$4,$5)", &[&self.identity.tenant_id,&self.identity.log_id,&size,&root,&envelope]).map_err(|_| Error::Storage)?;
            envelope
        };
        let value = parse(&envelope).map_err(|_| Error::Invalid)?;
        if value["payload"]["schema_version"] != "2.0" || value["payload"]["log_id"] != self.identity.log_id { return Err(Error::Conflict); }
        tx.commit().map_err(|_| Error::Storage)?;
        Ok(envelope)
    }

    pub fn append(
        &self,
        signed_receipt: &[u8],
        now: DateTime<Utc>,
        previous_tree_size: u64,
    ) -> Result<Commit, Error> {
        if signed_receipt.is_empty() || signed_receipt.len() > MAX_RECEIPT {
            return Err(Error::Invalid);
        }
        let now = DateTime::from_timestamp_millis(now.timestamp_millis()).ok_or(Error::Invalid)?;
        let envelope = parse(signed_receipt).map_err(|_| Error::Invalid)?;
        let payload = envelope.get("payload").ok_or(Error::Invalid)?;
        let tenant = payload
            .get("tenant_id")
            .and_then(Value::as_str)
            .ok_or(Error::Invalid)?;
        let receipt_id = if self.generic_v2 {
            let action = payload.get("action_id").and_then(Value::as_str).ok_or(Error::Invalid)?;
            format!("v2:{}", raw_digest(action.as_bytes()).trim_start_matches("sha256:"))
        } else {
            payload.get("receipt_id").and_then(Value::as_str).ok_or(Error::Invalid)?.to_string()
        };
        if tenant != self.identity.tenant_id {
            return Err(Error::UntrustedReceipt);
        }
        if self.generic_v2 {
            veraxiv_crypto::v2::verify_envelope(signed_receipt,"generic-receipt-disclosure",&self.identity.tenant_id,&self.receipt_keys,self.p256_enabled)
                .map_err(|_| Error::UntrustedReceipt)?;
        } else { verify_envelope(
            signed_receipt,
            "execution-receipt",
            &self.identity.tenant_id,
            &self.receipt_keys,
            self.p256_enabled,
        )
        .map_err(|_| Error::UntrustedReceipt)?; }
        let canonical = canonicalize_value(&envelope).map_err(|_| Error::Invalid)?;
        let receipt_digest = raw_digest(&canonical);
        let leaf = leaf_hash(&canonical);
        let mut client = Client::connect(&self.dsn, NoTls).map_err(|_| Error::Storage)?;
        let mut tx = client.transaction().map_err(|_| Error::Storage)?;
        tx.query_one(
            "SELECT set_config('veraxiv.tenant_id',$1,true)",
            &[&self.identity.tenant_id],
        )
        .map_err(|_| Error::Storage)?;
        tx.query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
            &[&format!(
                "{}:{}",
                self.identity.tenant_id, self.identity.log_id
            )],
        )
        .map_err(|_| Error::Storage)?;
        tx.execute("INSERT INTO vrx_log.logs(tenant_id,log_id) VALUES($1,$2) ON CONFLICT(tenant_id,log_id) DO NOTHING", &[&self.identity.tenant_id,&self.identity.log_id]).map_err(|_| Error::Storage)?;
        if self.generic_v2 {
            let previous = i64::try_from(previous_tree_size).map_err(|_| Error::Invalid)?;
            let prior = tx.query_opt("SELECT envelope FROM vrx_log.checkpoints WHERE tenant_id=$1 AND log_id=$2 AND tree_size=$3", &[&self.identity.tenant_id,&self.identity.log_id,&previous]).map_err(|_| Error::Storage)?.ok_or(Error::Invalid)?;
            let prior_bytes: Vec<u8> = prior.get(0);
            let prior_value = parse(&prior_bytes).map_err(|_| Error::Invalid)?;
            let issued = payload["issued_at"].as_str().and_then(|s| DateTime::parse_from_rfc3339(s).ok()).ok_or(Error::Invalid)?;
            let prior_issued = prior_value["payload"]["issued_at"].as_str().and_then(|s| DateTime::parse_from_rfc3339(s).ok()).ok_or(Error::Invalid)?;
            if prior_value["payload"]["schema_version"] != "2.0"
                || payload["checkpoint_digest"] != raw_digest(&prior_bytes)
                || prior_value["payload"]["log_id"] != self.identity.log_id
                || issued < prior_issued || issued > now { return Err(Error::Invalid); }
        }
        let existing = tx.query_opt("SELECT tree_size,receipt_digest,envelope FROM vrx_log.entries WHERE tenant_id=$1 AND log_id=$2 AND receipt_id=$3", &[&self.identity.tenant_id,&self.identity.log_id,&receipt_id]).map_err(|_| Error::Storage)?;
        let (idempotent_replay, old_size) = if let Some(row) = existing {
            let old_envelope: Vec<u8> = row.get(2);
            let old_digest: String = row.get(1);
            if old_digest != receipt_digest || old_envelope != canonical {
                return Err(Error::Conflict);
            }
            let size: i64 = tx.query_one("SELECT COALESCE(MAX(tree_size),0) FROM vrx_log.entries WHERE tenant_id=$1 AND log_id=$2", &[&self.identity.tenant_id,&self.identity.log_id]).map_err(|_| Error::Storage)?.get(0);
            (true, size as u64)
        } else {
            let size: i64 = tx.query_one("SELECT COALESCE(MAX(tree_size),0) FROM vrx_log.entries WHERE tenant_id=$1 AND log_id=$2", &[&self.identity.tenant_id,&self.identity.log_id]).map_err(|_| Error::Storage)?.get(0);
            let next = size.checked_add(1).ok_or(Error::Storage)?;
            let leaf_text = format!("sha256:{}", hex(&leaf));
            tx.execute("INSERT INTO vrx_log.entries(tenant_id,log_id,tree_size,receipt_id,receipt_digest,envelope,leaf_hash) VALUES($1,$2,$3,$4,$5,$6,$7)", &[&self.identity.tenant_id,&self.identity.log_id,&next,&receipt_id,&receipt_digest,&canonical,&leaf_text]).map_err(|_| Error::Storage)?;
            (false, size as u64)
        };
        let rows = tx.query("SELECT envelope FROM vrx_log.entries WHERE tenant_id=$1 AND log_id=$2 ORDER BY tree_size", &[&self.identity.tenant_id,&self.identity.log_id]).map_err(|_| Error::Storage)?;
        let leaves: Vec<Vec<u8>> = rows.iter().map(|row| row.get(0)).collect();
        if leaves.is_empty() || leaves.len() > 1_000_000 {
            return Err(Error::Storage);
        }
        let hashes: Vec<[u8; 32]> = leaves.iter().map(|value| leaf_hash(value)).collect();
        let root = root_hash(&hashes);
        let size = hashes.len() as u64;
        let existing_checkpoint = tx.query_opt("SELECT root_hash,envelope FROM vrx_log.checkpoints WHERE tenant_id=$1 AND log_id=$2 AND tree_size=$3", &[&self.identity.tenant_id,&self.identity.log_id,&(size as i64)]).map_err(|_| Error::Storage)?;
        let checkpoint = if let Some(row) = existing_checkpoint {
            if row.get::<_,String>(0)!=root_hash_text(&root){return Err(Error::Conflict);}
            row.get::<_,Vec<u8>>(1)
        } else {
            let bytes=self.checkpoint(size,&root,now)?;
            tx.execute("INSERT INTO vrx_log.checkpoints(tenant_id,log_id,tree_size,root_hash,envelope) VALUES($1,$2,$3,$4,$5)", &[&self.identity.tenant_id,&self.identity.log_id,&(size as i64),&root_hash_text(&root),&bytes]).map_err(|_|Error::Storage)?;
            bytes
        };
        let checkpoint_value=parse(&checkpoint).map_err(|_|Error::Invalid)?;
        if checkpoint_value["payload"]["schema_version"]!=if self.generic_v2 {"2.0"}else{"1.0"}{return Err(Error::Conflict);}
        let index = leaves
            .iter()
            .position(|value| *value == canonical)
            .ok_or(Error::Storage)?;
        let inclusion = inclusion_path(&hashes, index).ok_or(Error::Proof)?;
        let old_size = previous_tree_size.min(old_size).min(size);
        let consistency = consistency_path(&hashes, old_size as usize).ok_or(Error::Proof)?;
        tx.commit().map_err(|_| Error::Storage)?;
        Ok(Commit {
            receipt_id: receipt_id.to_string(),
            receipt_digest,
            tree_size: size,
            root_hash: root_hash_text(&root),
            checkpoint_envelope: checkpoint,
            inclusion: InclusionProof {
                log_id: self.identity.log_id.clone(),
                leaf_index: index as u64,
                tree_size: size,
                siblings: inclusion
                    .iter()
                    .map(|hash| format!("sha256:{}", hex(hash)))
                    .collect(),
            },
            consistency: ConsistencyProof {
                log_id: self.identity.log_id.clone(),
                old_tree_size: old_size,
                new_tree_size: size,
                siblings: consistency
                    .iter()
                    .map(|hash| format!("sha256:{}", hex(hash)))
                    .collect(),
            },
            idempotent_replay,
        })
    }

    fn checkpoint(&self, size: u64, root: &[u8; 32], now: DateTime<Utc>) -> Result<Vec<u8>, Error> {
        let instant = now.to_rfc3339_opts(SecondsFormat::Millis, true);
        let algorithm = match self.identity.algorithm {
            Algorithm::Ed25519 => "Ed25519",
            Algorithm::P256 => "P256",
        };
        let payload = if self.generic_v2 {
            json!({"schema_version":"2.0","kind":"log-checkpoint","tenant_id":self.identity.tenant_id,"issuer":self.identity.issuer,"key_id":self.identity.key_id,"algorithm":algorithm,"issued_at":instant,"log_id":self.identity.log_id,"tree_size":size,"root_hash":root_hash_text(root)})
        } else { json!({"schema_version":"1.0","kind":"log-checkpoint","tenant_id":self.identity.tenant_id,"issuer":self.identity.issuer,"key_id":self.identity.key_id,"algorithm":algorithm,"issued_at":instant,"timestamp":instant,"log_id":self.identity.log_id,"tree_size":size,"root_hash":root_hash_text(root)}) };
        let bytes = canonicalize_value(&payload).map_err(|_| Error::Invalid)?;
        if self.generic_v2 { self.checkpoint_signer.sign_v2(&bytes, now).map_err(|_| Error::Signing) }
        else { self.checkpoint_signer.sign(&bytes, now).map_err(|_| Error::Signing) }
    }
}

fn leaf_hash(leaf: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0]);
    h.update(leaf);
    h.finalize().into()
}
fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([1]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}
fn root_hash(values: &[[u8; 32]]) -> [u8; 32] {
    if values.is_empty() { return Sha256::digest(b"").into(); }
    if values.len() == 1 {
        return values[0];
    }
    let k = largest_power_below(values.len());
    node_hash(&root_hash(&values[..k]), &root_hash(&values[k..]))
}
fn largest_power_below(n: usize) -> usize {
    1usize << (usize::BITS - 1 - n.leading_zeros() - u32::from(n.is_power_of_two()))
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn root_hash_text(hash: &[u8; 32]) -> String {
    format!("sha256:{}", hex(hash))
}

fn inclusion_path(values: &[[u8; 32]], index: usize) -> Option<Vec<[u8; 32]>> {
    if values.is_empty() || index >= values.len() {
        return None;
    }
    if values.len() == 1 {
        return Some(Vec::new());
    }
    let k = largest_power_below(values.len());
    if index < k {
        let mut proof = inclusion_path(&values[..k], index)?;
        proof.push(root_hash(&values[k..]));
        Some(proof)
    } else {
        let mut proof = vec![root_hash(&values[..k])];
        proof.extend(inclusion_path(&values[k..], index - k)?);
        Some(proof)
    }
}

fn consistency_path(values: &[[u8; 32]], old_size: usize) -> Option<Vec<[u8; 32]>> {
    if old_size > values.len() {
        return None;
    }
    if old_size == 0 || old_size == values.len() {
        return Some(Vec::new());
    }
    subproof(old_size, values, true)
}
fn subproof(old_size: usize, values: &[[u8; 32]], complete: bool) -> Option<Vec<[u8; 32]>> {
    if old_size == values.len() {
        return if complete {
            Some(Vec::new())
        } else {
            Some(vec![root_hash(values)])
        };
    }
    if values.len() < 2 || old_size == 0 {
        return None;
    }
    let k = largest_power_below(values.len());
    if old_size <= k {
        let mut proof = subproof(old_size, &values[..k], complete)?;
        proof.push(root_hash(&values[k..]));
        Some(proof)
    } else {
        let mut proof = subproof(old_size - k, &values[k..], false)?;
        proof.push(root_hash(&values[..k]));
        Some(proof)
    }
}

pub fn verify_consistency(
    old_size: usize,
    new_size: usize,
    old_root: [u8; 32],
    new_root: [u8; 32],
    proof: &[[u8; 32]],
) -> bool {
    if old_size == 0 {
        return true;
    }
    if old_size > new_size {
        return false;
    }
    if old_size == new_size {
        return old_root == new_root && proof.is_empty();
    }
    let mut fn_ = old_size - 1;
    let mut sn = new_size - 1;
    while fn_ & 1 == 1 {
        fn_ >>= 1;
        sn >>= 1;
    }
    let (mut fr, mut sr, mut offset) = if fn_ == 0 {
        (old_root, old_root, 0)
    } else {
        if proof.is_empty() {
            return false;
        }
        (proof[0], proof[0], 1)
    };
    while offset < proof.len() {
        if sn == 0 {
            return false;
        }
        let item = proof[offset];
        offset += 1;
        if fn_ & 1 == 1 || fn_ == sn {
            fr = node_hash(&item, &fr);
            sr = node_hash(&item, &sr);
            while fn_ & 1 == 0 && fn_ != 0 {
                fn_ >>= 1;
                sn >>= 1
            }
        } else {
            sr = node_hash(&sr, &item)
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    fr == old_root && sr == new_root && sn == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn signer(
        tenant: &str,
        issuer: &str,
        kind: &str,
        key_id: &str,
        seed: u8,
        now: DateTime<Utc>,
    ) -> (LocalSigner, TrustedKey) {
        let secret = SigningKey::from_bytes(&[seed; 32]);
        let trusted = TrustedKey {
            tenant_id: tenant.into(),
            issuer: issuer.into(),
            kind: kind.into(),
            key_id: key_id.into(),
            algorithm: Algorithm::Ed25519,
            public_key: secret.verifying_key().to_bytes().to_vec(),
            not_before: now - chrono::Duration::days(1),
            not_after: now + chrono::Duration::days(30),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        (
            LocalSigner::new(
                veraxiv_crypto::LocalSecret::Ed25519(secret),
                trusted.clone(),
                false,
            )
            .unwrap(),
            trusted,
        )
    }

    fn log_identity() -> LogIdentity {
        LogIdentity {
            tenant_id: "tenant-a".into(),
            log_id: "log-a".into(),
            issuer: "issuer-a".into(),
            key_id: "checkpoint-a".into(),
            algorithm: Algorithm::Ed25519,
        }
    }

    #[test]
    fn connect_requires_signers_and_receipt_keys_bound_to_log_identity() {
        let now = Utc::now();
        let (_, receipt_key) = signer(
            "tenant-a",
            "receipt-issuer",
            "execution-receipt",
            "receipt-a",
            1,
            now,
        );
        let (checkpoint, _) = signer(
            "tenant-a",
            "issuer-a",
            "log-checkpoint",
            "checkpoint-a",
            2,
            now,
        );
        assert!(
            TransparencyLog::connect(
                "postgres://unused".into(),
                log_identity(),
                vec![receipt_key.clone()],
                checkpoint,
            )
            .is_ok()
        );

        let (wrong_tenant, _) = signer(
            "tenant-b",
            "issuer-a",
            "log-checkpoint",
            "checkpoint-a",
            3,
            now,
        );
        assert!(matches!(
            TransparencyLog::connect(
                "postgres://unused".into(),
                log_identity(),
                vec![receipt_key.clone()],
                wrong_tenant,
            ),
            Err(Error::Invalid)
        ));

        let (wrong_kind, _) = signer(
            "tenant-a",
            "issuer-a",
            "execution-receipt",
            "checkpoint-a",
            4,
            now,
        );
        assert!(matches!(
            TransparencyLog::connect(
                "postgres://unused".into(),
                log_identity(),
                vec![receipt_key.clone()],
                wrong_kind,
            ),
            Err(Error::Invalid)
        ));

        let (_, wrong_receipt_key) = signer(
            "tenant-a",
            "issuer-a",
            "log-checkpoint",
            "not-a-receipt-key",
            5,
            now,
        );
        let (checkpoint, _) = signer(
            "tenant-a",
            "issuer-a",
            "log-checkpoint",
            "checkpoint-a",
            6,
            now,
        );
        assert!(matches!(
            TransparencyLog::connect(
                "postgres://unused".into(),
                log_identity(),
                vec![wrong_receipt_key],
                checkpoint,
            ),
            Err(Error::Invalid)
        ));
    }

    #[test]
    fn roots_are_domain_separated_and_stable() {
        let leaves: Vec<[u8; 32]> = (0..7).map(|i| leaf_hash(&[i])).collect();
        assert_ne!(root_hash(&leaves), root_hash(&leaves[..6]));
        let plain: [u8; 32] = Sha256::digest([0]).into();
        assert_ne!(leaves[0], plain);
    }
    #[test]
    fn inclusion_paths_cover_first_middle_and_last_for_odd_tree() {
        for size in 1..20 {
            let leaves: Vec<[u8; 32]> = (0..size).map(|i| leaf_hash(&[i as u8])).collect();
            for index in 0..size {
                let path = inclusion_path(&leaves, index).unwrap();
                let value = leaves[index];
                let mut pos = 0;
                let computed = inclusion_from_path(index, size, &value, &path, &mut pos).unwrap();
                assert_eq!(computed, root_hash(&leaves));
                assert_eq!(pos, path.len());
            }
        }
    }
    fn inclusion_from_path(
        index: usize,
        size: usize,
        leaf: &[u8; 32],
        path: &[[u8; 32]],
        pos: &mut usize,
    ) -> Option<[u8; 32]> {
        if size == 1 {
            return Some(*leaf);
        }
        let k = largest_power_below(size);
        if index < k {
            let left = inclusion_from_path(index, k, leaf, path, pos)?;
            let right = *path.get(*pos)?;
            *pos += 1;
            Some(node_hash(&left, &right))
        } else {
            let left = *path.get(*pos)?;
            *pos += 1;
            let right = inclusion_from_path(index - k, size - k, leaf, path, pos)?;
            Some(node_hash(&left, &right))
        }
    }
    #[test]
    fn consistency_proofs_cover_all_prefix_sizes() {
        for size in 2..30 {
            let leaves: Vec<[u8; 32]> = (0..size).map(|i| leaf_hash(&[i as u8])).collect();
            let new = root_hash(&leaves);
            for old in 1..size {
                let path = consistency_path(&leaves, old).unwrap();
                assert!(
                    verify_consistency(old, size, root_hash(&leaves[..old]), new, &path),
                    "old={old}, new={size}, proof={}",
                    path.len()
                );
            }
        }
    }
    #[test]
    fn consistency_refuses_truncation_reordering_rollback_and_divergent_history() {
        let leaves: Vec<[u8; 32]> = (0..9).map(|i| leaf_hash(&[i])).collect();
        let old_size = 5;
        let old_root = root_hash(&leaves[..old_size]);
        let new_root = root_hash(&leaves);
        let proof = consistency_path(&leaves, old_size).unwrap();
        assert!(verify_consistency(old_size, leaves.len(), old_root, new_root, &proof));
        assert!(!proof.is_empty());
        assert!(!verify_consistency(old_size, leaves.len(), old_root, new_root, &proof[..proof.len()-1]));
        let mut reordered = leaves.clone();
        reordered.swap(0, 1);
        assert!(!verify_consistency(old_size, leaves.len(), old_root, root_hash(&reordered), &proof));
        assert!(!verify_consistency(leaves.len(), old_size, new_root, old_root, &proof));
        let mut fork = leaves.clone();
        fork[2] = leaf_hash(b"different history");
        let fork_proof = consistency_path(&fork, old_size).unwrap();
        assert!(!verify_consistency(old_size, fork.len(), old_root, root_hash(&fork), &fork_proof));
        // A proof establishes consistency only relative to the supplied prior
        // root. Detecting an isolated alternate history requires a retained or
        // independently compared checkpoint; signatures alone do not do that.
        assert!(verify_consistency(old_size, fork.len(), root_hash(&fork[..old_size]), root_hash(&fork), &fork_proof));
    }
    #[test]
    fn identical_tree_requires_empty_consistency_proof() {
        let leaf = leaf_hash(b"one");
        assert!(verify_consistency(1, 1, leaf, leaf, &[]));
        assert!(!verify_consistency(1, 1, leaf, leaf, &[leaf]));
    }
    struct P256Backend {secret:p256::ecdsa::SigningKey,fail:bool}
    impl veraxiv_crypto::signing::P256SigningBackend for P256Backend {
        fn sign_digest(&self,digest:[u8;32])->veraxiv_crypto::Result<Vec<u8>> {
            use p256::ecdsa::signature::hazmat::PrehashSigner;
            if self.fail {return Err(veraxiv_crypto::Error::Signature);}
            let signature:p256::ecdsa::Signature=self.secret.sign_prehash(&digest).map_err(|_|veraxiv_crypto::Error::Signature)?;Ok(signature.to_der().as_bytes().to_vec())
        }
    }
    fn scoped_checkpoint(fail:bool)->(Box<dyn ScopedSigner>,TrustedKey,DateTime<Utc>) {
        let now=DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let secret=p256::ecdsa::SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng);
        let key=TrustedKey{tenant_id:"tenant-a".into(),issuer:"issuer-a".into(),kind:"log-checkpoint".into(),key_id:"checkpoint-a".into(),algorithm:Algorithm::P256,public_key:secret.verifying_key().to_encoded_point(false).as_bytes().to_vec(),not_before:now-chrono::Duration::days(1),not_after:now+chrono::Duration::days(30),retired_at:None,invalid_from:None,entire_history_invalid:false};
        let signer=veraxiv_crypto::signing::CheckedP256Signer::new(P256Backend{secret,fail},key.clone(),true).unwrap();(Box::new(signer),key,now)
    }
    fn p256_log(fail:bool)->(TransparencyLog,TrustedKey,DateTime<Utc>) {
        let(checkpoint,key,now)=scoped_checkpoint(fail);let(_,receipt)=signer("tenant-a","receipt-issuer","execution-receipt","receipt-a",1,now);
        let mut identity=log_identity();identity.algorithm=Algorithm::P256;
        (TransparencyLog::connect_scoped("unused".into(),identity,vec![receipt],checkpoint,true).unwrap(),key,now)
    }
    #[test]fn scoped_remote_checkpoint_emits_actual_independently_verified_domain_signature(){let(log,key,now)=p256_log(false);let envelope=log.checkpoint(1,&[5u8;32],now).unwrap();let facts=verify_envelope(&envelope,"log-checkpoint","tenant-a",&[key],true).unwrap();assert_eq!(facts.key_id,"checkpoint-a");let payload=parse(&envelope).unwrap()["payload"].clone();assert_eq!(payload["tree_size"],1);assert_eq!(payload["root_hash"],root_hash_text(&[5u8;32]));}
    #[test]fn scoped_checkpoint_requires_explicit_algorithm_and_matching_log_identity(){for mode in 0..3 {let(checkpoint,_,now)=scoped_checkpoint(false);let(_,receipt)=signer("tenant-a","receipt-issuer","execution-receipt","receipt-a",1,now);let mut identity=log_identity();identity.algorithm=Algorithm::P256;if mode==1 {identity.tenant_id="other".into();}if mode==2 {identity.algorithm=Algorithm::Ed25519;}assert!(TransparencyLog::connect_scoped("unused".into(),identity,vec![receipt],checkpoint,mode!=0).is_err());}}
    #[test]fn scoped_checkpoint_backend_outage_cannot_emit_local_fallback(){let(log,_,now)=p256_log(true);assert!(matches!(log.checkpoint(1,&[5u8;32],now),Err(Error::Signing)));}
    #[test]fn checkpoint_root_or_log_substitution_invalidates_actual_signature(){let(log,key,now)=p256_log(false);let envelope=log.checkpoint(1,&[5u8;32],now).unwrap();for field in ["log_id","root_hash"] {let mut changed=parse(&envelope).unwrap();changed["payload"][field]=if field=="log_id" {json!("other-log")}else{json!(root_hash_text(&[6u8;32]))};assert!(verify_envelope(&canonicalize_value(&changed).unwrap(),"log-checkpoint","tenant-a",std::slice::from_ref(&key),true).is_err());}}
    #[test]fn checkpoint_material_cannot_be_reused_as_receipt_authority(){let(checkpoint,mut receipt,_)=scoped_checkpoint(false);let mut identity=log_identity();identity.algorithm=Algorithm::P256;receipt.kind="execution-receipt".into();receipt.key_id="receipt-a".into();assert!(TransparencyLog::connect_scoped("unused".into(),identity,vec![receipt],checkpoint,true).is_err());}

}
