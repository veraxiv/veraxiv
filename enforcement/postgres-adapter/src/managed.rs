//! Adapter-SDK bridge for the PostgreSQL target adapter. The caller is still responsible for
//! first committing S07's durable one-use dispatch admission in the isolated runner.
use crate::{
    Error as PostgresError, MutationPayloadResolver, PostgresAdapter, Result as PostgresResult,
    compare_action, desired_state_digest, snapshot_digest,
};
use chrono::Utc;
use serde_json::Value;
use std::sync::{Arc, Mutex};
use veraxiv_action_domains::compile_postgres_sql;
use veraxiv_adapter_sdk::{
    AdapterExecutionResult, AdapterManifest, AuthorizedAction, ManagedAdapter,
    NormalizationContext, Observation, Reconciliation, Result as SdkResult, SecretMaterial,
    normalize_postgres_mutation, reconcile,
};

pub struct ManagedPostgresAdapter {
    inner: Mutex<PostgresAdapter>,
    manifest: AdapterManifest,
    database: String,
    payloads: Arc<dyn MutationPayloadResolver>,
}

impl ManagedPostgresAdapter {
    pub fn new(
        inner: PostgresAdapter,
        database: String,
        payloads: Arc<dyn MutationPayloadResolver>,
    ) -> PostgresResult<Self> {
        if !crate::valid_identifier(&database) {
            return Err(PostgresError::UnsupportedTarget);
        }
        let manifest = inner.manifest();
        manifest
            .validate()
            .map_err(|_| PostgresError::Configuration)?;
        Ok(Self {
            inner: Mutex::new(inner),
            manifest,
            database,
            payloads,
        })
    }

    fn compiled(
        &self,
        action: &Value,
    ) -> PostgresResult<veraxiv_action_domains::CompiledPostgresRequest> {
        veraxiv_contracts::validate("action-intent", action)
            .map_err(|_| PostgresError::InvalidAction)?;
        let action_id = action["action_id"]
            .as_str()
            .ok_or(PostgresError::InvalidAction)?;
        let database = action["resource"]["database"]
            .as_str()
            .ok_or(PostgresError::InvalidAction)?;
        let environment = action["resource"]["environment"]
            .as_str()
            .ok_or(PostgresError::InvalidAction)?;
        if database != self.database
            || action["resource"]["provider"] != "postgres"
            || action["resource"]["type"] != "database_table"
        {
            return Err(PostgresError::UnsupportedTarget);
        }
        let digest = action["parameters"]["request_digest"]
            .as_str()
            .ok_or(PostgresError::InvalidAction)?;
        let target_state = action["parameters"]["target_state_digest"]
            .as_str()
            .ok_or(PostgresError::InvalidAction)?;
        let payload = self.payloads.resolve(action_id, digest)?;
        let raw_sql =
            std::str::from_utf8(&payload).map_err(|_| PostgresError::PayloadUnavailable)?;
        if veraxiv_crypto::raw_digest(raw_sql.as_bytes()) != digest {
            return Err(PostgresError::PayloadDigestMismatch);
        }
        let compiled = compile_postgres_sql(raw_sql, database, environment, target_state)
            .map_err(|_| PostgresError::InvalidAction)?;
        let schema = action["resource"]["schema"]
            .as_str()
            .ok_or(PostgresError::InvalidAction)?;
        let table = action["resource"]["table"]
            .as_str()
            .ok_or(PostgresError::InvalidAction)?;
        compare_action(action, &compiled, schema, table)?;
        Ok(compiled)
    }

    fn observe(&self, action: &AuthorizedAction, before: bool) -> SdkResult<Observation> {
        let intent = action.action();
        let compiled = self.compiled(intent).map_err(sdk_error)?;
        let observed_state_digest = {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| veraxiv_adapter_sdk::Error::InvalidObservation)?;
            let mut transaction=inner.client.build_transaction().read_only(true).start().map_err(|_|veraxiv_adapter_sdk::Error::InvalidObservation)?;
            transaction.batch_execute("SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s'").map_err(|_|veraxiv_adapter_sdk::Error::InvalidObservation)?;
            let observed=snapshot_digest(&mut transaction, &self.database, &compiled, !before).map_err(sdk_error)?;
            transaction.commit().map_err(|_|veraxiv_adapter_sdk::Error::InvalidObservation)?;
            observed
        };
        let action_id = intent["action_id"]
            .as_str()
            .ok_or(veraxiv_adapter_sdk::Error::InvalidAction)?;
        Ok(Observation {
            action_id: action_id.to_owned(),
            desired_state_digest: desired_state_digest(&compiled),
            observed_state_digest: observed_state_digest.clone(),
            observed_at: Utc::now(),
            resource_version: observed_state_digest,
            evidence_reference: format!("adapter:postgres/{action_id}"),
        })
    }
}

impl ManagedAdapter for ManagedPostgresAdapter {
    fn manifest(&self) -> &AdapterManifest {
        &self.manifest
    }

    fn normalize(
        &self,
        native_request: &Value,
        context: &NormalizationContext<'_>,
    ) -> SdkResult<Value> {
        let object = native_request
            .as_object()
            .ok_or(veraxiv_adapter_sdk::Error::InvalidAction)?;
        if object.len() != 1 || !object.contains_key("sql") {
            return Err(veraxiv_adapter_sdk::Error::InvalidAction);
        }
        let sql = native_request["sql"]
            .as_str()
            .ok_or(veraxiv_adapter_sdk::Error::InvalidAction)?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| veraxiv_adapter_sdk::Error::InvalidObservation)?;
        let prepared = inner
            .prepare(sql, &self.database, &self.manifest.targets[0].environment)
            .map_err(sdk_error)?;
        normalize_postgres_mutation(
            sql,
            &self.database,
            &prepared.environment,
            prepared
                .normalized
                .target_state_digest
                .as_deref()
                .ok_or(veraxiv_adapter_sdk::Error::InvalidAction)?,
            context,
        )
    }

    fn observe_before(&self, action: &AuthorizedAction) -> SdkResult<Observation> {
        self.observe(action, true)
    }

    fn execute(
        &self,
        action: &AuthorizedAction,
        credential: Option<&SecretMaterial>,
    ) -> SdkResult<AdapterExecutionResult> {
        if credential.is_some() {
            return Err(veraxiv_adapter_sdk::Error::CredentialUnavailable);
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| veraxiv_adapter_sdk::Error::ExecutionDenied)?;
        let result = inner
            .execute(action, self.payloads.as_ref())
            .map_err(sdk_error)?;
        Ok(AdapterExecutionResult {
            status: result.status,
            target_operation_id: None,
            result_digest: Some(result.after_state_digest),
        })
    }

    fn observe_after(&self, action: &AuthorizedAction) -> SdkResult<Observation> {
        self.observe(action, false)
    }

    fn reconcile(&self, before: &Observation, after: &Observation) -> SdkResult<Reconciliation> {
        reconcile(before, after)
    }
}

fn sdk_error(error: PostgresError) -> veraxiv_adapter_sdk::Error {
    match error {
        PostgresError::InvalidAction
        | PostgresError::PayloadUnavailable
        | PostgresError::PayloadDigestMismatch => veraxiv_adapter_sdk::Error::InvalidAction,
        PostgresError::UnsupportedTarget => veraxiv_adapter_sdk::Error::UnsupportedTarget,
        PostgresError::Configuration | PostgresError::Database | PostgresError::SnapshotLimit => {
            veraxiv_adapter_sdk::Error::InvalidObservation
        }
        PostgresError::PreconditionChanged | PostgresError::AuthorizationExpired => {
            veraxiv_adapter_sdk::Error::ExecutionDenied
        }
        PostgresError::PostconditionFailed => veraxiv_adapter_sdk::Error::Reconciliation,
    }
}
