//! Constrained PostgreSQL target adapter for the supported S18 destructive SQL subset.
//!
//! The caller obtains this adapter only inside the credential-holding runner after durable
//! claim, current policy, approval, and use-consumption checks. The adapter does not accept a
//! connection string in an action; connection configuration is server-owned.
use chrono::{DateTime, Utc};
use postgres::{Client, GenericClient, IsolationLevel, NoTls};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt;
use veraxiv_action_domains::{CompiledPostgresRequest, compile_postgres_sql};
use veraxiv_adapter_sdk::{
    ActionVersion, AdapterExecutionStatus, AdapterManifest, AssuranceLevel, AuthorizedAction,
    Capabilities, SecretMaterial, TargetScope,
};

mod managed;
mod payload_store;
pub use managed::ManagedPostgresAdapter;
pub use payload_store::EncryptedMutationPayloadStore;

const MAX_SNAPSHOT_ROWS: usize = 10_000;
const MAX_SNAPSHOT_BYTES: usize = 4_000_000;
const ADAPTER_ID: &str = "postgres-destructive";
const ADAPTER_VERSION: &str = "1.0";
const ADAPTER_AUDIENCE: &str = "veraxiv-postgres-adapter";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Configuration,
    Database,
    InvalidAction,
    PayloadUnavailable,
    PayloadDigestMismatch,
    AuthorizationExpired,
    PreconditionChanged,
    SnapshotLimit,
    UnsupportedTarget,
    PostconditionFailed,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

/// Resolves an encrypted/immutable request object from server-side storage. Implementations
/// must derive tenant and authorization context from the trusted runner, not caller fields.
pub trait MutationPayloadResolver: Send + Sync {
    fn resolve(&self, action_id: &str, request_digest: &str) -> Result<Vec<u8>>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedMutation {
    pub normalized: veraxiv_action_domains::NormalizedMutation,
    pub table: String,
    pub database: String,
    pub environment: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationResult {
    pub action_id: String,
    pub action_type: String,
    pub operation: String,
    pub request_digest: String,
    pub before_state_digest: String,
    pub after_state_digest: String,
    pub rows_affected: u64,
    pub status: AdapterExecutionStatus,
}

/// A stateful connection bound to one configured database/environment. Do not format this
/// object or its connection parameters into logs; the driver configuration may contain secrets.
pub struct PostgresAdapter {
    client: Client,
    environment: String,
}

impl PostgresAdapter {
    /// Connect with trusted runner configuration, never with an action/native request value.
    pub fn connect(connection_config: &str, environment: &str) -> Result<Self> {
        if !valid_identifier(environment) {
            return Err(Error::Configuration);
        }
        let mut connection:postgres::Config=connection_config.parse().map_err(|_|Error::Configuration)?;
        connection.connect_timeout(std::time::Duration::from_secs(3));
        let client = connection.connect(NoTls).map_err(|_| Error::Database)?;
        Ok(Self {
            client,
            environment: environment.to_owned(),
        })
    }

    /// Preferred construction path for the isolated runner: secret bytes are borrowed from the
    /// non-serializable credential object and never copied into logs or action data.
    pub fn connect_with_credential(credential: &SecretMaterial, environment: &str) -> Result<Self> {
        if !valid_identifier(environment) {
            return Err(Error::Configuration);
        }
        let client = credential.with_bytes(|bytes| {
            let config = std::str::from_utf8(bytes).map_err(|_| Error::Configuration)?;
            let mut connection:postgres::Config=config.parse().map_err(|_|Error::Configuration)?;
            connection.connect_timeout(std::time::Duration::from_secs(3));
            connection.connect(NoTls).map_err(|_| Error::Database)
        })?;
        Ok(Self {
            client,
            environment: environment.to_owned(),
        })
    }

    /// Fixed read-only connectivity/selected-database check, never SQL input.
    pub fn probe_database(&mut self, expected_database:&str)->Result<()> {
        let mut transaction=self.client.build_transaction().read_only(true).start().map_err(|_|Error::Database)?;
        transaction.batch_execute("SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'").map_err(|_|Error::Database)?;
        let row=transaction.query_one("SELECT current_database()",&[]).map_err(|_|Error::Database)?;
        let actual:String=row.get(0);
        transaction.rollback().map_err(|_|Error::Database)?;
        if actual!=expected_database{return Err(Error::UnsupportedTarget);}Ok(())
    }

    pub fn manifest(&self) -> AdapterManifest {
        AdapterManifest {
            schema_version: "1.0".into(),
            adapter_id: ADAPTER_ID.into(),
            adapter_version: ADAPTER_VERSION.into(),
            audience: ADAPTER_AUDIENCE.into(),
            assurance_level: AssuranceLevel::L4ManagedExecutionWithReconciliation,
            actions: ["database.delete", "database.write"]
                .into_iter()
                .map(|action_type| ActionVersion {
                    action_type: action_type.into(),
                    schema_version: "1.0".into(),
                })
                .collect(),
            targets: vec![TargetScope {
                provider: "postgres".into(),
                resource_type: "database_table".into(),
                environment: self.environment.clone(),
            }],
            capabilities: Capabilities {
                normalize: true,
                observe_before: true,
                execute: true,
                observe_after: true,
                reconcile: true,
                conditional_write: false,
                idempotent_write: false,
                target_readback: true,
                credential_isolation: true,
                internal_authentication: true,
            },
        }
    }

    /// Takes the pre-mutation observation used by the action normalizer. The target-state digest
    /// is an input to the final signed action and is checked again under ACCESS EXCLUSIVE lock.
    pub fn prepare(
        &mut self,
        raw_sql: &str,
        database: &str,
        environment: &str,
    ) -> Result<PreparedMutation> {
        if !valid_identifier(database) || environment != self.environment {
            return Err(Error::UnsupportedTarget);
        }
        self.require_database(database)?;
        let placeholder = format!("sha256:{}", "0".repeat(64));
        let compiled = compile_postgres_sql(raw_sql, database, environment, &placeholder)
            .map_err(|_| Error::InvalidAction)?;
        let target_state_digest = snapshot_digest(&mut self.client, database, &compiled, false)?;
        let compiled = compile_postgres_sql(raw_sql, database, environment, &target_state_digest)
            .map_err(|_| Error::InvalidAction)?;
        Ok(PreparedMutation {
            normalized: compiled.normalized,
            table: compiled.table,
            database: database.to_owned(),
            environment: environment.to_owned(),
        })
    }

    /// Executes only a canonical action plus a verified one-use authorization. The protected
    /// SQL bytes are fetched here by action ID/digest and re-derived; they are never trusted as
    /// executable text. A failed precondition aborts before mutation.
    pub fn execute(
        &mut self,
        authorized: &AuthorizedAction,
        payloads: &dyn MutationPayloadResolver,
    ) -> Result<MutationResult> {
        let expires_at = DateTime::parse_from_rfc3339(authorized.authorization().expires_at())
            .map(|value| value.with_timezone(&Utc))
            .map_err(|_| Error::InvalidAction)?;
        if expires_at <= Utc::now() {
            return Err(Error::AuthorizationExpired);
        }
        let action = authorized.action();
        veraxiv_contracts::validate("action-intent", action).map_err(|_| Error::InvalidAction)?;
        let action_type = action["action_type"].as_str().ok_or(Error::InvalidAction)?;
        if !matches!(action_type, "database.delete" | "database.write") {
            return Err(Error::InvalidAction);
        }
        let authorization = authorized.authorization();
        if authorization.adapter_id() != ADAPTER_ID
            || authorization.adapter_version() != ADAPTER_VERSION
            || authorization.audience() != ADAPTER_AUDIENCE
        {
            return Err(Error::InvalidAction);
        }
        let resource = &action["resource"];
        let database = resource["database"].as_str().ok_or(Error::InvalidAction)?;
        let schema = resource["schema"].as_str().ok_or(Error::InvalidAction)?;
        let table = resource["table"].as_str().ok_or(Error::InvalidAction)?;
        let environment = resource["environment"]
            .as_str()
            .ok_or(Error::InvalidAction)?;
        let expected_resource = format!("{schema}.{table}");
        if resource["provider"] != "postgres"
            || resource["type"] != "database_table"
            || resource["id"] != expected_resource
            || environment != self.environment
            || !valid_identifier(database)
            || !valid_identifier(schema)
            || !valid_identifier(table)
        {
            return Err(Error::UnsupportedTarget);
        }
        let target_bytes =
            veraxiv_crypto::canonicalize_value(resource).map_err(|_| Error::InvalidAction)?;
        let precondition_bytes = veraxiv_crypto::canonicalize_value(&action["parameters"])
            .map_err(|_| Error::InvalidAction)?;
        if authorization.target_digest() != veraxiv_crypto::raw_digest(&target_bytes)
            || authorization.precondition_digest()
                != veraxiv_crypto::raw_digest(&precondition_bytes)
        {
            return Err(Error::InvalidAction);
        }
        self.require_database(database)?;

        let parameters = &action["parameters"];
        let request_digest = parameters["request_digest"]
            .as_str()
            .ok_or(Error::InvalidAction)?;
        let target_state_digest = parameters["target_state_digest"]
            .as_str()
            .ok_or(Error::InvalidAction)?;
        let payload = payloads.resolve(
            action["action_id"].as_str().ok_or(Error::InvalidAction)?,
            request_digest,
        )?;
        let raw_sql = std::str::from_utf8(&payload).map_err(|_| Error::PayloadUnavailable)?;
        if veraxiv_crypto::raw_digest(raw_sql.as_bytes()) != request_digest {
            return Err(Error::PayloadDigestMismatch);
        }
        let compiled = compile_postgres_sql(raw_sql, database, environment, target_state_digest)
            .map_err(|_| Error::InvalidAction)?;
        compare_action(action, &compiled, schema, table)?;
        self.execute_compiled(action, &compiled, expires_at)
    }

    fn execute_compiled(
        &mut self,
        action: &Value,
        compiled: &CompiledPostgresRequest,
        expires_at: DateTime<Utc>,
    ) -> Result<MutationResult> {
        let database = action["resource"]["database"]
            .as_str()
            .ok_or(Error::InvalidAction)?;
        let expected_state = action["parameters"]["target_state_digest"]
            .as_str()
            .ok_or(Error::InvalidAction)?;
        require_unexpired(expires_at)?;
        let mut transaction = self
            .client
            .build_transaction()
            .isolation_level(IsolationLevel::Serializable)
            .start()
            .map_err(|_| Error::Database)?;
        let table_sql = quote_table(&compiled.table)?;
        let lock_sql = format!("LOCK TABLE {table_sql} IN ACCESS EXCLUSIVE MODE");
        transaction_budget(&mut transaction,expires_at)?;
        transaction
            .batch_execute(&lock_sql)
            .map_err(deadline_database_error)?;
        transaction_budget(&mut transaction,expires_at)?;
        let before = snapshot_digest(&mut transaction, database, compiled, false)?;
        if before != expected_state {
            return Err(Error::PreconditionChanged);
        }
        transaction_budget(&mut transaction,expires_at)?;
        let rows_affected = transaction
            .execute(&compiled.command, &[])
            .map_err(deadline_database_error)?;
        transaction_budget(&mut transaction,expires_at)?;
        let after = desired_state_digest(compiled);
        let observed_after = snapshot_digest(&mut transaction, database, compiled, true)?;
        if observed_after != after {
            return Err(Error::PostconditionFailed);
        }
        transaction_budget(&mut transaction,expires_at)?;
        transaction.commit().map_err(deadline_database_error)?;
        let commit_response_late=Utc::now()>=expires_at;

        // Re-read after commit: a concurrent replacement/write immediately after commit is
        // surfaced as drift rather than represented as a verified target result.
        let mut observation=self.client.build_transaction().read_only(true).start().map_err(|_|Error::Database)?;
        observation.batch_execute("SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'").map_err(|_|Error::Database)?;
        let committed_state = snapshot_digest(&mut observation, database, compiled, true)?;
        observation.commit().map_err(|_|Error::Database)?;
        let status = if committed_state == after && !commit_response_late {
            AdapterExecutionStatus::Succeeded
        } else {
            AdapterExecutionStatus::OutcomeUnknown
        };
        Ok(MutationResult {
            action_id: action["action_id"]
                .as_str()
                .ok_or(Error::InvalidAction)?
                .to_owned(),
            action_type: compiled.normalized.action_type.clone(),
            operation: compiled.normalized.operation.clone(),
            request_digest: compiled.normalized.request_digest.clone(),
            before_state_digest: before,
            after_state_digest: committed_state,
            rows_affected,
            status,
        })
    }

    fn require_database(&mut self, expected: &str) -> Result<()> {
        let actual: String = self
            .client
            .query_one("SELECT current_database()", &[])
            .map_err(|_| Error::Database)?
            .get(0);
        if actual != expected {
            return Err(Error::UnsupportedTarget);
        }
        Ok(())
    }
}

fn require_unexpired(expires_at:DateTime<Utc>)->Result<()> {
    if Utc::now()>=expires_at {Err(Error::AuthorizationExpired)}else{Ok(())}
}

// Recompute after every potentially blocking stage. PostgreSQL cancels long
// locks/statements (including triggers) inside this transaction's remaining
// authorization window; cancellation rolls the entire mutation back.
fn transaction_budget(transaction:&mut postgres::Transaction<'_>,expires_at:DateTime<Utc>)->Result<()> {
    let remaining=expires_at.signed_duration_since(Utc::now()).num_milliseconds();
    if remaining<=0{return Err(Error::AuthorizationExpired);}
    let setting=format!("{}ms",remaining.min(i32::MAX as i64));
    transaction.query_one("SELECT set_config('statement_timeout',$1,true),set_config('lock_timeout',$1,true)",&[&setting]).map_err(deadline_database_error)?;
    require_unexpired(expires_at)
}

fn deadline_database_error(error:postgres::Error)->Error {
    if error.code().is_some_and(|code|matches!(code.code(),"57014"|"55P03")){Error::AuthorizationExpired}else{Error::Database}
}

fn compare_action(
    action: &Value,
    compiled: &CompiledPostgresRequest,
    schema: &str,
    table: &str,
) -> Result<()> {
    let parameters = &action["parameters"];
    let normalized = &compiled.normalized;
    if action["action_type"] != normalized.action_type
        || parameters["operation"] != normalized.operation
        || parameters["request_digest"] != normalized.request_digest
        || parameters["target_state_digest"].as_str() != normalized.target_state_digest.as_deref()
        || (normalized.predicate_digest.is_some()
            && parameters["predicate_digest"].as_str() != normalized.predicate_digest.as_deref())
        || (normalized.predicate_digest.is_none() && parameters.get("predicate_digest").is_some())
        || compiled.table != format!("{schema}.{table}")
    {
        return Err(Error::InvalidAction);
    }
    Ok(())
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
        && !value.contains(['/', '\\'])
}

fn quote_table(table: &str) -> Result<String> {
    let parts: Vec<_> = table.split('.').collect();
    if parts.len() != 2
        || parts.iter().any(|part| {
            part.is_empty()
                || part.len() > 128
                || !part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$')
        })
    {
        return Err(Error::UnsupportedTarget);
    }
    Ok(format!("\"{}\".\"{}\"", parts[0], parts[1]))
}

fn snapshot_digest<C: GenericClient>(
    client: &mut C,
    database: &str,
    compiled: &CompiledPostgresRequest,
    absent_ok: bool,
) -> Result<String> {
    match compiled.normalized.operation.as_str() {
        "drop_table" => {
            let parts: Vec<_> = compiled.table.split('.').collect();
            let row = client
                .query_opt(
                    "SELECT c.oid::text, c.relkind::text FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname=$1 AND c.relname=$2 AND c.relkind IN ('r','p')",
                    &[&parts[0], &parts[1]],
                )
                .map_err(|_| Error::Database)?;
            let Some(row) = row else {
                return if absent_ok {
                    Ok(desired_state_digest(compiled))
                } else {
                    Err(Error::UnsupportedTarget)
                };
            };
            let value = serde_json::json!({
                "database": database,
                "table": compiled.table,
                "oid": row.get::<_, String>(0),
                "relkind": row.get::<_, String>(1),
            });
            let canonical =
                veraxiv_crypto::canonicalize_value(&value).map_err(|_| Error::Database)?;
            Ok(veraxiv_crypto::raw_digest(&canonical))
        }
        "delete_rows" => {
            let table = quote_table(&compiled.table)?;
            let predicate = compiled
                .predicate_sql
                .as_deref()
                .ok_or(Error::InvalidAction)?;
            // One MVCC statement computes bounds before returning row bodies.
            // Separate count/read statements would permit concurrent growth to
            // exceed the transport budget between them. LIMIT also bounds the
            // matched set used to detect oversized actions.
            let query = format!(
                "WITH matching AS MATERIALIZED (SELECT to_jsonb(t) AS row_value FROM {table} AS t WHERE {predicate} LIMIT {}),
                 bounds AS (SELECT count(*) AS row_count,COALESCE(sum(octet_length(row_value::text)),0)::bigint AS byte_count FROM matching)
                 SELECT b.row_count,b.byte_count,m.row_value FROM bounds b LEFT JOIN matching m
                 ON b.row_count <= {} AND b.byte_count <= {}",
                MAX_SNAPSHOT_ROWS + 1, MAX_SNAPSHOT_ROWS, MAX_SNAPSHOT_BYTES
            );
            let rows = client.query(&query, &[]).map_err(|_| Error::Database)?;
            let bounds = rows.first().ok_or(Error::Database)?;
            let count: i64 = bounds.get(0);
            let byte_count: i64 = bounds.get(1);
            if count < 0 || count > MAX_SNAPSHOT_ROWS as i64 || byte_count < 0 || byte_count > MAX_SNAPSHOT_BYTES as i64 {
                return Err(Error::SnapshotLimit);
            }
            let mut canonical_rows = Vec::with_capacity(count as usize);
            let mut total = 0usize;
            for row in rows {
                let Some(value) = row.get::<_, Option<Value>>(2) else {
                    if count == 0 { continue; }
                    return Err(Error::Database);
                };
                let canonical =
                    veraxiv_crypto::canonicalize_value(&value).map_err(|_| Error::Database)?;
                total = total
                    .checked_add(canonical.len())
                    .ok_or(Error::SnapshotLimit)?;
                if total > MAX_SNAPSHOT_BYTES {
                    return Err(Error::SnapshotLimit);
                }
                canonical_rows.push(canonical);
            }
            canonical_rows.sort();
            let mut hasher = Sha256::new();
            hasher.update(b"veraxiv:postgres:matching-rows:v1\0");
            hasher.update((canonical_rows.len() as u64).to_be_bytes());
            for row in canonical_rows {
                hasher.update((row.len() as u64).to_be_bytes());
                hasher.update(row);
            }
            Ok(format!("sha256:{:x}", hasher.finalize()))
        }
        _ => Err(Error::InvalidAction),
    }
}

fn desired_state_digest(compiled: &CompiledPostgresRequest) -> String {
    if compiled.normalized.operation == "drop_table" {
        // The postcondition is table absence, a distinct versioned value from a table snapshot.
        veraxiv_crypto::raw_digest(b"veraxiv:postgres:table-absent:v1\0")
    } else {
        let mut hasher = Sha256::new();
        hasher.update(b"veraxiv:postgres:matching-rows:v1\0");
        hasher.update(0u64.to_be_bytes());
        format!("sha256:{:x}", hasher.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, SecondsFormat, Utc};
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use std::{
        collections::HashMap,
        sync::{Arc, Mutex},
    };
    use veraxiv_adapter_sdk::{
        AdapterRegistry, AuthorizationExpectation, NormalizationContext, ManagedAdapter,
        VerifiedExecutionAuthorization, normalize_postgres_mutation,
    };
    use veraxiv_crypto::{Algorithm, LocalSecret, LocalSigner, TrustedKey};

    struct Payloads(HashMap<String, Vec<u8>>);
    static DATABASE_TEST_LOCK: Mutex<()> = Mutex::new(());
    impl MutationPayloadResolver for Payloads {
        fn resolve(&self, action_id: &str, _request_digest: &str) -> Result<Vec<u8>> {
            self.0
                .get(action_id)
                .cloned()
                .ok_or(Error::PayloadUnavailable)
        }
    }

    fn context() -> (Value, Value, Value, Value) {
        (
            json!([{"id":"grant-a","digest":format!("sha256:{}", "c".repeat(64))}]),
            json!([]),
            json!([]),
            json!([]),
        )
    }

    fn sign_action(action: &Value) -> (AuthorizedAction, TrustedKey, DateTime<Utc>) {
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        sign_action_at(action, now)
    }

    fn sign_action_at(
        action: &Value,
        now: DateTime<Utc>,
    ) -> (AuthorizedAction, TrustedKey, DateTime<Utc>) {
        sign_action_lifetime(action,now,chrono::Duration::seconds(30))
    }

    fn sign_action_lifetime(action:&Value,now:DateTime<Utc>,lifetime:chrono::Duration) -> (AuthorizedAction,TrustedKey,DateTime<Utc>) {
        let signing_key = SigningKey::from_bytes(&[79; 32]);
        let trust = TrustedKey {
            tenant_id: "tenant-a".into(),
            issuer: "veraxiv-gateway".into(),
            kind: "execution-authorization".into(),
            key_id: "execution-key".into(),
            algorithm: Algorithm::Ed25519,
            public_key: signing_key.verifying_key().to_bytes().to_vec(),
            not_before: now - chrono::Duration::minutes(1),
            not_after: now + chrono::Duration::hours(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        };
        let signer =
            LocalSigner::new(LocalSecret::Ed25519(signing_key), trust.clone(), false).unwrap();
        let canonical = veraxiv_crypto::canonicalize_value(action).unwrap();
        let mut hash = Sha256::new();
        hash.update(b"veraxiv:action-intent:v1\0");
        hash.update(canonical);
        let action_digest = format!("sha256:{:x}", hash.finalize());
        let target = veraxiv_crypto::canonicalize_value(&action["resource"]).unwrap();
        let parameters = veraxiv_crypto::canonicalize_value(&action["parameters"]).unwrap();
        let payload = json!({
            "schema_version":"1.0", "kind":"execution-authorization", "tenant_id":"tenant-a",
            "issuer":"veraxiv-gateway", "algorithm":"Ed25519", "key_id":"execution-key",
            "issued_at":now.to_rfc3339_opts(SecondsFormat::Millis, true),
            "expires_at":(now + lifetime).to_rfc3339_opts(SecondsFormat::Millis, true),
            "authorization_id":"auth-s18", "nonce":"A".repeat(43), "allowed_uses":1,
            "action_id":action["action_id"], "action_digest":action_digest,
            "allowed_target_digest":veraxiv_crypto::raw_digest(&target),
            "precondition_digest":veraxiv_crypto::raw_digest(&parameters),
            "decision_id":"decision-s18", "decision_digest":format!("sha256:{}", "d".repeat(64)),
            "adapter_id":ADAPTER_ID, "adapter_version":ADAPTER_VERSION,
            "audience":ADAPTER_AUDIENCE, "dispatch_generation":1, "fence":1
        });
        let envelope = signer
            .sign(&serde_json::to_vec(&payload).unwrap(), now)
            .unwrap();
        let expectation = AuthorizationExpectation {
            adapter_id: ADAPTER_ID,
            adapter_version: ADAPTER_VERSION,
            audience: ADAPTER_AUDIENCE,
            trusted_tenant: "tenant-a",
            trusted_keys: std::slice::from_ref(&trust),
            p256_enabled: false,
            now,
        };
        let verified =
            VerifiedExecutionAuthorization::verify(&envelope, action, &expectation).unwrap();
        (
            AuthorizedAction::new(action.clone(), verified).unwrap(),
            trust,
            now,
        )
    }

    fn create_action(adapter: &mut PostgresAdapter, action_id: &str, raw_sql: &str) -> Value {
        let prepared = adapter
            .prepare(raw_sql, "veraxiv_s18_test", "staging")
            .unwrap();
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let (delegation, tasks, artifacts, references) = context();
        let normalization = NormalizationContext {
            action_id,
            tenant_id: "tenant-a",
            organization_id: "org-a",
            principal_id: "principal-a",
            agent_id: None,
            agent_instance_id: None,
            idempotency_key: action_id,
            created_at: now,
            expires_at: now + chrono::Duration::minutes(5),
            delegation_chain: &delegation,
            task_refs: &tasks,
            artifact_refs: &artifacts,
            context_refs: &references,
        };
        let action = normalize_postgres_mutation(
            raw_sql,
            &prepared.database,
            &prepared.environment,
            prepared.normalized.target_state_digest.as_deref().unwrap(),
            &normalization,
        )
        .unwrap();
        assert_eq!(
            action["parameters"]["request_digest"],
            prepared.normalized.request_digest
        );
        action
    }

    fn adapter() -> PostgresAdapter {
        let dsn = std::env::var("S18_POSTGRES_DSN").expect("acceptance must start PostgreSQL");
        PostgresAdapter::connect(&dsn, "staging").unwrap()
    }

    #[test]
    fn actual_postgres_delete_executes_only_matching_approved_rows_and_reconciles() {
        let _guard = DATABASE_TEST_LOCK.lock().unwrap();
        let mut adapter = adapter();
        adapter.client.batch_execute("DROP SCHEMA IF EXISTS app CASCADE; CREATE SCHEMA app; CREATE TABLE app.sessions(tenant_id text NOT NULL, token text NOT NULL); INSERT INTO app.sessions VALUES ('tenant-a','one'),('tenant-a','two'),('tenant-b','keep');").unwrap();
        assert!(adapter.manifest().validate().is_ok());
        let sql = "DELETE FROM app.sessions WHERE tenant_id = 'tenant-a'";
        let action = create_action(&mut adapter, "action-delete-a", sql);
        let (authorized, _, _) = sign_action(&action);
        let payloads = Payloads(HashMap::from([(
            "action-delete-a".into(),
            sql.as_bytes().to_vec(),
        )]));
        let result = adapter.execute(&authorized, &payloads).unwrap();
        assert_eq!(result.status, AdapterExecutionStatus::Succeeded);
        assert_eq!(result.rows_affected, 2);
        assert_ne!(result.before_state_digest, result.after_state_digest);
        let remaining: Vec<String> = adapter
            .client
            .query("SELECT tenant_id FROM app.sessions ORDER BY tenant_id", &[])
            .unwrap()
            .iter()
            .map(|row| row.get(0))
            .collect();
        assert_eq!(remaining, ["tenant-b"]);
    }

    fn observed_fixture(id: &str) -> (ManagedPostgresAdapter, AuthorizedAction, Client) {
        let mut adapter = adapter();
        adapter.client.batch_execute("DROP SCHEMA IF EXISTS app CASCADE; CREATE SCHEMA app; CREATE TABLE app.sessions(tenant_id text NOT NULL, token text NOT NULL); INSERT INTO app.sessions VALUES ('tenant-a','one'),('tenant-b','keep');").unwrap();
        let sql="DELETE FROM app.sessions WHERE tenant_id = 'tenant-a'";
        let action=create_action(&mut adapter,id,sql);
        let (authorized,_,_)=sign_action(&action);
        let payloads=Arc::new(Payloads(HashMap::from([(id.to_owned(),sql.as_bytes().to_vec())])));
        let managed=ManagedPostgresAdapter::new(adapter,"veraxiv_s18_test".into(),payloads).unwrap();
        let independent=Client::connect(&std::env::var("S18_POSTGRES_DSN").unwrap(),NoTls).unwrap();
        (managed,authorized,independent)
    }

    fn expiring_fixture(id:&str) -> (PostgresAdapter,AuthorizedAction,Payloads,DateTime<Utc>) {
        let mut adapter=adapter();
        adapter.client.batch_execute("DROP SCHEMA IF EXISTS app CASCADE; CREATE SCHEMA app; CREATE TABLE app.sessions(tenant_id text NOT NULL, token text NOT NULL); INSERT INTO app.sessions VALUES ('tenant-a','one'),('tenant-b','keep');").unwrap();
        let sql="DELETE FROM app.sessions WHERE tenant_id = 'tenant-a'";
        let action=create_action(&mut adapter,id,sql);
        let now=DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let (authorized,_,_)=sign_action_lifetime(&action,now,chrono::Duration::seconds(1));
        (adapter,authorized,Payloads(HashMap::from([(id.to_owned(),sql.as_bytes().to_vec())])),now+chrono::Duration::seconds(1))
    }

    #[test]
    fn expiry_during_payload_resolution_prevents_any_target_mutation() {
        let _guard=DATABASE_TEST_LOCK.lock().unwrap();
        let (mut adapter,authorized,payloads,deadline)=expiring_fixture("payload-expiry");
        struct Delayed {payloads:Payloads,deadline:DateTime<Utc>}
        impl MutationPayloadResolver for Delayed {
            fn resolve(&self,id:&str,digest:&str)->Result<Vec<u8>> {
                while Utc::now()<=self.deadline{std::thread::sleep(std::time::Duration::from_millis(10));}
                self.payloads.resolve(id,digest)
            }
        }
        let result=adapter.execute(&authorized,&Delayed{payloads,deadline});
        assert_eq!(result,Err(Error::AuthorizationExpired));
        assert_eq!(adapter.client.query_one("SELECT count(*) FROM app.sessions",&[]).unwrap().get::<_,i64>(0),2);
    }

    #[test]
    fn lock_wait_cannot_move_target_mutation_past_authorization_expiry() {
        let _guard=DATABASE_TEST_LOCK.lock().unwrap();
        let (mut adapter,authorized,payloads,deadline)=expiring_fixture("lock-expiry");
        let mut blocker=Client::connect(&std::env::var("S18_POSTGRES_DSN").unwrap(),NoTls).unwrap();
        blocker.batch_execute("BEGIN;LOCK TABLE app.sessions IN ACCESS EXCLUSIVE MODE").unwrap();
        let release=std::thread::spawn(move||{while Utc::now()<=deadline+chrono::Duration::milliseconds(50){std::thread::sleep(std::time::Duration::from_millis(10));}blocker.batch_execute("ROLLBACK").unwrap();});
        let result=adapter.execute(&authorized,&payloads);release.join().unwrap();
        assert_eq!(result,Err(Error::AuthorizationExpired));
        assert_eq!(adapter.client.query_one("SELECT count(*) FROM app.sessions",&[]).unwrap().get::<_,i64>(0),2);
    }

    #[test]
    fn slow_before_delete_trigger_is_cancelled_and_transaction_rolls_back() {
        let _guard=DATABASE_TEST_LOCK.lock().unwrap();
        let (mut adapter,authorized,payloads,_)=expiring_fixture("before-trigger-expiry");
        adapter.client.batch_execute("CREATE FUNCTION app.delay_delete() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN PERFORM pg_sleep(2);RETURN OLD;END$$;CREATE TRIGGER delay_delete BEFORE DELETE ON app.sessions FOR EACH ROW EXECUTE FUNCTION app.delay_delete()").unwrap();
        assert_eq!(adapter.execute(&authorized,&payloads),Err(Error::AuthorizationExpired));
        assert_eq!(adapter.client.query_one("SELECT count(*) FROM app.sessions",&[]).unwrap().get::<_,i64>(0),2);
        assert_eq!(adapter.client.query_one("SHOW statement_timeout",&[]).unwrap().get::<_,String>(0),"0");
    }

    #[test]
    fn slow_after_delete_trigger_cannot_commit_a_mutation_after_expiry() {
        let _guard=DATABASE_TEST_LOCK.lock().unwrap();
        let (mut adapter,authorized,payloads,_)=expiring_fixture("after-trigger-expiry");
        adapter.client.batch_execute("CREATE FUNCTION app.delay_delete() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN PERFORM pg_sleep(2);RETURN OLD;END$$;CREATE TRIGGER delay_delete AFTER DELETE ON app.sessions FOR EACH ROW EXECUTE FUNCTION app.delay_delete()").unwrap();
        assert_eq!(adapter.execute(&authorized,&payloads),Err(Error::AuthorizationExpired));
        assert_eq!(adapter.client.query_one("SELECT count(*) FROM app.sessions",&[]).unwrap().get::<_,i64>(0),2);
    }

    #[test]
    fn independent_post_commit_write_is_observed_as_drift_not_verified() {
        let _guard=DATABASE_TEST_LOCK.lock().unwrap();
        let (managed,authorized,mut independent)=observed_fixture("post-commit-drift");
        let before=managed.observe_before(&authorized).unwrap();
        assert_eq!(managed.execute(&authorized,None).unwrap().status,AdapterExecutionStatus::Succeeded);
        independent.execute("INSERT INTO app.sessions VALUES ('tenant-a','external-write')",&[]).unwrap();
        let after=managed.observe_after(&authorized).unwrap();
        let result=managed.reconcile(&before,&after).unwrap();
        assert_eq!(result.status,veraxiv_adapter_sdk::ReconciliationStatus::DriftDetected);
        assert_ne!(after.desired_state_digest,after.observed_state_digest);
        assert_eq!(independent.query_one("SELECT count(*) FROM app.sessions WHERE tenant_id='tenant-b'",&[]).unwrap().get::<_,i64>(0),1);
    }

    #[test]
    fn target_disappearing_after_execution_cannot_produce_verified_observation() {
        let _guard=DATABASE_TEST_LOCK.lock().unwrap();
        let (managed,authorized,mut independent)=observed_fixture("post-commit-unavailable");
        managed.observe_before(&authorized).unwrap();
        assert_eq!(managed.execute(&authorized,None).unwrap().status,AdapterExecutionStatus::Succeeded);
        independent.batch_execute("DROP TABLE app.sessions").unwrap();
        assert_eq!(managed.observe_after(&authorized).unwrap_err(),veraxiv_adapter_sdk::Error::InvalidObservation);
    }

    #[test]
    fn reconciliation_commits_only_the_approved_predicate_not_unrelated_tenant_rows() {
        let _guard=DATABASE_TEST_LOCK.lock().unwrap();
        let (managed,authorized,mut independent)=observed_fixture("predicate-observation");
        let before=managed.observe_before(&authorized).unwrap();
        managed.execute(&authorized,None).unwrap();
        independent.execute("INSERT INTO app.sessions VALUES ('tenant-b','outside-approved-predicate')",&[]).unwrap();
        let after=managed.observe_after(&authorized).unwrap();
        assert_eq!(managed.reconcile(&before,&after).unwrap().status,veraxiv_adapter_sdk::ReconciliationStatus::Verified);
        assert_eq!(independent.query_one("SELECT count(*) FROM app.sessions WHERE tenant_id='tenant-b'",&[]).unwrap().get::<_,i64>(0),2);
    }

    #[test]
    fn stale_target_state_and_modified_payload_never_mutate_rows() {
        let _guard = DATABASE_TEST_LOCK.lock().unwrap();
        let mut adapter = adapter();
        adapter.client.batch_execute("DROP SCHEMA IF EXISTS app CASCADE; CREATE SCHEMA app; CREATE TABLE app.sessions(tenant_id text NOT NULL, token text NOT NULL); INSERT INTO app.sessions VALUES ('tenant-a','one');").unwrap();
        let sql = "DELETE FROM app.sessions WHERE tenant_id = 'tenant-a'";
        let stale = create_action(&mut adapter, "action-stale", sql);
        adapter
            .client
            .execute("INSERT INTO app.sessions VALUES ('tenant-a','late')", &[])
            .unwrap();
        let (authorized_stale, _, _) = sign_action(&stale);
        let payload = Payloads(HashMap::from([(
            "action-stale".into(),
            sql.as_bytes().to_vec(),
        )]));
        assert_eq!(
            adapter.execute(&authorized_stale, &payload),
            Err(Error::PreconditionChanged)
        );

        let current = create_action(&mut adapter, "action-tampered", sql);
        let (authorized_current, _, _) = sign_action(&current);
        let tampered = Payloads(HashMap::from([(
            "action-tampered".into(),
            b"DELETE FROM app.sessions WHERE tenant_id = 'tenant-b'".to_vec(),
        )]));
        assert_eq!(
            adapter.execute(&authorized_current, &tampered),
            Err(Error::PayloadDigestMismatch)
        );
        let count: i64 = adapter
            .client
            .query_one(
                "SELECT count(*) FROM app.sessions WHERE tenant_id='tenant-a'",
                &[],
            )
            .unwrap()
            .get(0);
        assert_eq!(count, 2);
    }

    #[test]
    fn expired_verified_authorization_never_mutates_target() {
        let _guard = DATABASE_TEST_LOCK.lock().unwrap();
        let mut adapter = adapter();
        adapter.client.batch_execute("DROP SCHEMA IF EXISTS app CASCADE; CREATE SCHEMA app; CREATE TABLE app.sessions(tenant_id text NOT NULL, token text NOT NULL); INSERT INTO app.sessions VALUES ('tenant-a','one');").unwrap();
        let sql = "DELETE FROM app.sessions WHERE tenant_id = 'tenant-a'";
        let action = create_action(&mut adapter, "action-expired", sql);
        let issued_at = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap()
            - chrono::Duration::minutes(2);
        let (authorized, _, _) = sign_action_at(&action, issued_at);
        let payloads = Payloads(HashMap::from([(
            "action-expired".into(),
            sql.as_bytes().to_vec(),
        )]));
        assert_eq!(
            adapter.execute(&authorized, &payloads),
            Err(Error::AuthorizationExpired)
        );
        let count: i64 = adapter
            .client
            .query_one("SELECT count(*) FROM app.sessions", &[])
            .unwrap()
            .get(0);
        assert_eq!(count, 1);
    }

    #[test]
    fn actual_postgres_drop_requires_same_relation_and_reads_back_absence() {
        let _guard = DATABASE_TEST_LOCK.lock().unwrap();
        let mut adapter = adapter();
        adapter.client.batch_execute("DROP SCHEMA IF EXISTS app CASCADE; CREATE SCHEMA app; CREATE TABLE app.ephemeral(id bigint NOT NULL)").unwrap();
        let sql = "DROP TABLE app.ephemeral";
        let action = create_action(&mut adapter, "action-drop", sql);
        let (authorized, _, _) = sign_action(&action);
        let payloads = Payloads(HashMap::from([(
            "action-drop".into(),
            sql.as_bytes().to_vec(),
        )]));
        let result = adapter.execute(&authorized, &payloads).unwrap();
        assert_eq!(result.status, AdapterExecutionStatus::Succeeded);
        assert_eq!(
            result.after_state_digest,
            desired_state_digest(
                &compile_postgres_sql(
                    sql,
                    "veraxiv_s18_test",
                    "staging",
                    action["parameters"]["target_state_digest"]
                        .as_str()
                        .unwrap()
                )
                .unwrap()
            )
        );
    }

    #[test]
    fn injected_multi_statement_and_unsupported_relations_fail_before_target_write() {
        let _guard = DATABASE_TEST_LOCK.lock().unwrap();
        let mut adapter = adapter();
        adapter.client.batch_execute("DROP SCHEMA IF EXISTS app CASCADE; CREATE SCHEMA app; CREATE TABLE app.sessions(tenant_id text NOT NULL)").unwrap();
        assert_eq!(
            adapter
                .prepare(
                    "DELETE FROM app.sessions WHERE tenant_id='x'; DROP TABLE app.sessions",
                    "veraxiv_s18_test",
                    "staging"
                )
                .err(),
            Some(Error::InvalidAction)
        );
        assert_eq!(
            adapter
                .prepare(
                    "DELETE FROM sessions WHERE tenant_id='x'",
                    "veraxiv_s18_test",
                    "staging"
                )
                .err(),
            Some(Error::InvalidAction)
        );
        let exists: bool = adapter
            .client
            .query_one("SELECT to_regclass('app.sessions') IS NOT NULL", &[])
            .unwrap()
            .get(0);
        assert!(exists);
    }

    #[test]
    fn managed_adapter_registry_runs_database_action_through_l4_reconciliation() {
        let _guard = DATABASE_TEST_LOCK.lock().unwrap();
        let mut adapter = adapter();
        adapter.client.batch_execute("DROP SCHEMA IF EXISTS app CASCADE; CREATE SCHEMA app; CREATE TABLE app.sessions(tenant_id text NOT NULL, token text NOT NULL); INSERT INTO app.sessions VALUES ('tenant-a','one'),('tenant-b','keep');").unwrap();
        let sql = "DELETE FROM app.sessions WHERE tenant_id = 'tenant-a'";
        let action = create_action(&mut adapter, "action-sdk-lifecycle", sql);
        let (authorized, _, _) = sign_action(&action);
        let payloads = Arc::new(Payloads(HashMap::from([(
            "action-sdk-lifecycle".into(),
            sql.as_bytes().to_vec(),
        )])));
        let managed =
            ManagedPostgresAdapter::new(adapter, "veraxiv_s18_test".into(), payloads).unwrap();
        let mut registry = AdapterRegistry::default();
        registry.register(Box::new(managed)).unwrap();
        let execution = registry.execute_l4(&authorized, None, Utc::now()).unwrap();
        assert_eq!(
            execution.execution.status,
            AdapterExecutionStatus::Succeeded
        );
        assert_eq!(
            execution.reconciliation.status,
            veraxiv_adapter_sdk::ReconciliationStatus::Verified
        );
        assert_eq!(execution.before.action_id, "action-sdk-lifecycle");
        assert_eq!(execution.after.action_id, "action-sdk-lifecycle");
    }
}

#[cfg(test)]
mod snapshot_bounds_tests {
    use super::*;
    fn client() -> postgres::Client {
        postgres::Client::connect(&std::env::var("S35_POSTGRES_DSN").expect("scoped test must start its owned PostgreSQL"), postgres::NoTls).unwrap()
    }
    fn snapshot(client: &mut postgres::Client, table: &str) -> Result<String> {
        let sql = format!("DELETE FROM pg_temp.{table} WHERE tenant_id = 'tenant-a'");
        let compiled = compile_postgres_sql(&sql, "snapshot_task", "staging", &format!("sha256:{}", "0".repeat(64))).unwrap();
        snapshot_digest(client, "snapshot_task", &compiled, false)
    }
    #[test]
    fn oversized_row_count_is_refused_before_returning_row_bodies() {
        let mut db = client();
        db.batch_execute("CREATE TEMP TABLE too_many(tenant_id text,payload text); INSERT INTO too_many SELECT 'tenant-a','small' FROM generate_series(1,10001)").unwrap();
        assert_eq!(snapshot(&mut db, "too_many"), Err(Error::SnapshotLimit));
        assert_eq!(db.query_one("SELECT count(*) FROM too_many", &[]).unwrap().get::<_,i64>(0), 10001);
    }
    #[test]
    fn one_oversized_row_is_refused_without_mutation() {
        let mut db = client();
        db.batch_execute("CREATE TEMP TABLE one_large(tenant_id text,payload text); INSERT INTO one_large VALUES('tenant-a',repeat('x',4000001))").unwrap();
        assert_eq!(snapshot(&mut db, "one_large"), Err(Error::SnapshotLimit));
        assert_eq!(db.query_one("SELECT length(payload) FROM one_large", &[]).unwrap().get::<_,i32>(0),4000001);
    }
    #[test]
    fn aggregate_size_limit_applies_across_individually_small_rows() {
        let mut db = client();
        db.batch_execute("CREATE TEMP TABLE total_large(tenant_id text,payload text); INSERT INTO total_large SELECT 'tenant-a',repeat('x',50000) FROM generate_series(1,81)").unwrap();
        assert_eq!(snapshot(&mut db, "total_large"), Err(Error::SnapshotLimit));
    }
    #[test]
    fn empty_matching_set_preserves_the_existing_empty_commitment() {
        let mut db = client();
        db.batch_execute("CREATE TEMP TABLE empty_match(tenant_id text,payload text); INSERT INTO empty_match VALUES('tenant-b','keep')").unwrap();
        let sql = "DELETE FROM pg_temp.empty_match WHERE tenant_id = 'tenant-a'";
        let compiled = compile_postgres_sql(sql, "snapshot_task", "staging", &format!("sha256:{}", "0".repeat(64))).unwrap();
        assert_eq!(snapshot(&mut db,"empty_match").unwrap(),desired_state_digest(&compiled));
    }
    #[test]
    fn maximum_bounded_set_keeps_order_independent_and_content_sensitive_commitments() {
        let mut db = client();
        db.batch_execute("CREATE TEMP TABLE bounded(tenant_id text,payload text); INSERT INTO bounded SELECT 'tenant-a',n::text FROM generate_series(1,10000) n").unwrap();
        let before = snapshot(&mut db,"bounded").unwrap();
        db.batch_execute("CREATE TEMP TABLE reorder AS SELECT * FROM bounded ORDER BY payload DESC").unwrap();
        assert_eq!(before,snapshot(&mut db,"reorder").unwrap());
        db.batch_execute("UPDATE bounded SET payload='changed' WHERE payload='1'").unwrap();
        assert_ne!(before,snapshot(&mut db,"bounded").unwrap());
    }
}
