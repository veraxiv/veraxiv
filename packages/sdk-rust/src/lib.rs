//! Veraxiv application client SDK. This crate is not an authorization authority.
mod application_secret;
pub use application_secret::SecretValue;
use chrono::{DateTime, Utc};
use reqwest::{Url, blocking::Client as HttpClient, header::RETRY_AFTER, redirect::Policy};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
pub use veraxiv_contracts::models;
use veraxiv_contracts::{self as contracts};

const MAX_BODY: usize = 1_048_576;
type CredentialProvider = dyn Fn() -> Result<String, ClientError> + Send + Sync;

/// Exact task-document attachment. Agent assertion never grants authority.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct TaskReferenceResult {
    pub content_digest: String,
    pub evidence_id: String,
    pub trust_class: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientError {
    pub code: String,
    pub message: String,
    pub request_id: Option<String>,
    pub status: Option<u16>,
    pub retryable: bool,
}

impl ClientError {
    fn new(code: &str, message: &str) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            request_id: None,
            status: None,
            retryable: false,
        }
    }
}
impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "veraxiv {}: {}", self.code, self.message)
    }
}
impl std::error::Error for ClientError {}

#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}
struct Inner {
    endpoint: Url,
    http: HttpClient,
    credential: Arc<CredentialProvider>,
    timeout: Duration,
    read_attempts: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExternalExecutionInput {
    pub idempotency_key: String,
    pub result: String,
    pub evidence_refs: Vec<models::ExternalExecutionRequestEvidenceRefsItem>,
}

impl Client {
    pub fn new(
        endpoint: &str,
        credential: impl Fn() -> Result<String, ClientError> + Send + Sync + 'static,
        timeout: Duration,
        read_attempts: usize,
    ) -> Result<Self, ClientError> {
        let mut url = Url::parse(endpoint).map_err(|_| {
            ClientError::new("ENDPOINT_INVALID", "endpoint must be an absolute URL")
        })?;
        let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if (url.scheme() != "https" && !(url.scheme() == "http" && loopback))
            || url.username() != ""
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(ClientError::new(
                "ENDPOINT_INVALID",
                "endpoint must use HTTPS and contain no credentials, query, or fragment",
            ));
        }
        let base_path = url.path().trim_end_matches('/').to_owned();
        url.set_path(&base_path);
        if !(Duration::from_millis(100)..=Duration::from_secs(120)).contains(&timeout)
            || !(1..=4).contains(&read_attempts)
        {
            return Err(ClientError::new(
                "OPTIONS_INVALID",
                "timeout or read retry count is outside the supported bounds",
            ));
        }
        let http = HttpClient::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(10)))
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .build()
            .map_err(|_| {
                ClientError::new(
                    "HTTP_CLIENT_INVALID",
                    "HTTP client could not be initialized",
                )
            })?;
        Ok(Self {
            inner: Arc::new(Inner {
                endpoint: url,
                http,
                credential: Arc::new(credential),
                timeout,
                read_attempts,
            }),
        })
    }

    pub fn register_task_reference(
        &self,
        action_id: &str,
        task_id: &str,
        document: &Value,
    ) -> Result<TaskReferenceResult, ClientError> {
        valid_id(action_id)?;
        valid_id(task_id)?;
        let invalid =
            || ClientError::new("REQUEST_SCHEMA_INVALID", "invalid bounded task document");
        if !document.is_object() {
            return Err(invalid());
        }
        let raw = serde_json::to_vec(document).map_err(|_| invalid())?;
        if raw.len() > 32 * 1024 {
            return Err(invalid());
        }
        let captured = veraxiv_crypto::parse(&raw).map_err(|_| invalid())?;
        let digest =
            veraxiv_crypto::raw_digest(&veraxiv_crypto::canonicalize(&raw).map_err(|_| invalid())?);
        let binding = json!({"action_id":action_id,"task_id":task_id,"digest":digest});
        let evidence_id = format!(
            "task-ref-{}",
            &veraxiv_crypto::raw_digest(
                &veraxiv_crypto::canonicalize_value(&binding).map_err(|_| invalid())?
            )[7..]
        );
        let result: TaskReferenceResult = self.request(
            reqwest::Method::POST,
            &format!("/v1/actions/{action_id}/task-reference"),
            "task-reference-result",
            Some((
                "task-reference-request",
                json!({"schema_version":"1.0","task_id":task_id,"document":captured}),
            )),
        )?;
        if result.content_digest != digest
            || result.evidence_id != evidence_id
            || result.trust_class != "agent_asserted"
        {
            return Err(ClientError::new(
                "RESPONSE_BINDING_INVALID",
                "task reference response did not match submitted document",
            ));
        }
        Ok(result)
    }

    fn request<T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        schema: &str,
        body: Option<(&str, Value)>,
    ) -> Result<T, ClientError> {
        self.request_with_credential(method, path, schema, body, None)
    }

    fn request_with_credential<T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        schema: &str,
        body: Option<(&str, Value)>,
        credential: Option<&str>,
    ) -> Result<T, ClientError> {
        let is_read = method == reqwest::Method::GET;
        let body_bytes = if let Some((request_schema, value)) = body {
            let raw = serde_json::to_vec(&value)
                .map_err(|_| ClientError::new("REQUEST_ENCODE", "request could not be encoded"))?;
            if raw.len() > MAX_BODY {
                return Err(ClientError::new(
                    "REQUEST_TOO_LARGE",
                    "request exceeded the 1 MiB contract limit",
                ));
            }
            let strict = veraxiv_crypto::parse(&raw).map_err(|_| {
                ClientError::new(
                    "REQUEST_SCHEMA_INVALID",
                    "request did not match the Veraxiv wire contract",
                )
            })?;
            contracts::validate(request_schema, &strict).map_err(|_| {
                ClientError::new(
                    "REQUEST_SCHEMA_INVALID",
                    "request did not match the Veraxiv wire contract",
                )
            })?;
            Some(raw)
        } else {
            None
        };

        for attempt in 1..=if is_read { self.inner.read_attempts } else { 1 } {
            let token = match credential {
                Some(token) => token.to_owned(),
                None => (self.inner.credential)().map_err(|_| {
                    ClientError::new("CREDENTIAL_INVALID", "credential provider failed")
                })?,
            };
            if token.trim().is_empty() || token.contains(['\r', '\n']) {
                return Err(ClientError::new(
                    "CREDENTIAL_INVALID",
                    "credential provider returned an invalid credential",
                ));
            }
            let mut url = self.inner.endpoint.clone();
            let (path, query) = path.split_once('?').unwrap_or((path, ""));
            url.set_path(&format!(
                "{}/{}",
                self.inner.endpoint.path().trim_end_matches('/'),
                path.trim_start_matches('/')
            ));
            if !query.is_empty() {
                url.set_query(Some(query));
            }
            let mut builder = self
                .inner
                .http
                .request(method.clone(), url)
                .bearer_auth(&token)
                .timeout(self.inner.timeout)
                .header("Accept", "application/json");
            if let Some(bytes) = &body_bytes {
                builder = builder
                    .header("Content-Type", "application/json")
                    .body(bytes.clone());
            }
            let response = match builder.send() {
                Ok(response) => response,
                Err(_) if is_read && attempt < self.inner.read_attempts => {
                    thread::sleep(backoff(attempt));
                    continue;
                }
                Err(_) => {
                    return Err(ClientError {
                        retryable: true,
                        ..ClientError::new(
                            "TRANSPORT_ERROR",
                            "transport failed; mutation outcome may be unknown",
                        )
                    });
                }
            };
            let status = response.status();
            if !status.is_success() {
                let delay = retry_after(
                    response
                        .headers()
                        .get(RETRY_AFTER)
                        .and_then(|h| h.to_str().ok()),
                );
                if is_read
                    && attempt < self.inner.read_attempts
                    && matches!(status.as_u16(), 429 | 503)
                {
                    drop(response);
                    thread::sleep(delay.unwrap_or_else(|| backoff(attempt)));
                    continue;
                }
                let request_id = response
                    .headers()
                    .get("x-request-id")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let mut raw = Vec::new();
                response
                    .take((MAX_BODY + 1) as u64)
                    .read_to_end(&mut raw)
                    .ok();
                if raw.len() <= MAX_BODY
                    && let Ok(value) = veraxiv_crypto::parse(&raw)
                    && contracts::validate("error", &value).is_ok()
                {
                    let code = value["error"]["code"]
                        .as_str()
                        .unwrap_or("API_ERROR")
                        .to_owned();
                    let mut message = value["error"]["message"]
                        .as_str()
                        .unwrap_or("Veraxiv API request failed")
                        .to_owned();
                    if !token.is_empty() {
                        message = message.replace(&token, "[REDACTED]");
                    }
                    let server_request_id = value["error"]["request_id"]
                        .as_str()
                        .map(str::to_owned)
                        .or(request_id);
                    let retryable = value["error"]["retryable"].as_bool().unwrap_or(false);
                    return Err(ClientError {
                        code,
                        message,
                        request_id: server_request_id,
                        status: Some(status.as_u16()),
                        retryable,
                    });
                }
                return Err(ClientError {
                    code: "API_ERROR_INVALID".into(),
                    message: "Veraxiv API returned an invalid error response".into(),
                    request_id,
                    status: Some(status.as_u16()),
                    retryable: matches!(status.as_u16(), 429 | 503),
                });
            }
            let mut raw = Vec::new();
            response
                .take((MAX_BODY + 1) as u64)
                .read_to_end(&mut raw)
                .map_err(|_| {
                    ClientError::new("RESPONSE_READ", "response body could not be read")
                })?;
            if raw.len() > MAX_BODY {
                return Err(ClientError::new(
                    "RESPONSE_TOO_LARGE",
                    "response exceeded the 1 MiB contract limit",
                ));
            }
            let parsed = veraxiv_crypto::parse(&raw).map_err(|_| {
                ClientError::new(
                    "RESPONSE_SCHEMA_INVALID",
                    "response did not match the Veraxiv wire contract",
                )
            })?;
            contracts::validate(schema, &parsed).map_err(|_| {
                ClientError::new(
                    "RESPONSE_SCHEMA_INVALID",
                    "response did not match the Veraxiv wire contract",
                )
            })?;
            return serde_json::from_value(parsed).map_err(|_| {
                ClientError::new(
                    "RESPONSE_DECODE",
                    "response did not decode into the generated model",
                )
            });
        }
        Err(ClientError::new(
            "TRANSPORT_ERROR",
            "read retry budget exhausted",
        ))
    }

    /// Stage exact SQL at the configured native boundary, never permission.
    pub fn normalize_postgres(
        &self,
        input: models::PostgresNormalizationRequest,
    ) -> Result<models::ActionProposal, ClientError> {
        if input.native_request.sql.len() > 16_384 {
            return Err(ClientError::new(
                "REQUEST_SCHEMA_INVALID",
                "bounded SQL input required",
            ));
        }
        let digest = veraxiv_crypto::raw_digest(input.native_request.sql.as_bytes());
        let captured = serde_json::to_value(input).map_err(|_| {
            ClientError::new("REQUEST_ENCODE", "normalization input could not be encoded")
        })?;
        let response: Value = self.request(
            reqwest::Method::POST,
            "/v1/actions/normalize/postgres-destructive-sql",
            "action-normalization-response",
            Some(("postgres-normalization-request", captured.clone())),
        )?;
        let proposal = &response["proposal"];
        if !matches!(
            proposal["action_type"].as_str(),
            Some("database.write" | "database.delete")
        ) || proposal["normalizer_id"] != "postgres-destructive-sql"
            || proposal["normalizer_version"] != "1.0"
            || proposal["parameters"]["request_digest"] != digest
            || [
                "idempotency_key",
                "delegation_chain",
                "task_refs",
                "artifact_refs",
                "context_refs",
            ]
            .iter()
            .any(|field| proposal[*field] != captured[*field])
        {
            return Err(ClientError::new(
                "NORMALIZATION_BINDING_MISMATCH",
                "normalization response changed submitted bindings",
            ));
        }
        serde_json::from_value(proposal.clone())
            .map_err(|_| ClientError::new("RESPONSE_DECODE", "invalid normalization proposal"))
    }

    /// Request configured native ApplicationSecret normalization, never permission.
    pub fn normalize_application_secret(
        &self,
        input: models::ApplicationSecretNormalizationRequest,
    ) -> Result<models::ActionProposal, ClientError> {
        let captured = serde_json::to_value(input).map_err(|_| {
            ClientError::new("REQUEST_ENCODE", "normalization input could not be encoded")
        })?;
        let raw = serde_json::to_vec(&captured).map_err(|_| {
            ClientError::new("REQUEST_ENCODE", "normalization input could not be encoded")
        })?;
        if raw.len() > 32768 {
            return Err(ClientError::new(
                "REQUEST_SCHEMA_INVALID",
                "bounded ApplicationSecret normalization input required",
            ));
        }
        contracts::validate("application-secret-normalization-request", &captured).map_err(
            |_| {
                ClientError::new(
                    "REQUEST_SCHEMA_INVALID",
                    "invalid ApplicationSecret normalization input",
                )
            },
        )?;
        let response: Value = self.request(
            reqwest::Method::POST,
            "/v1/actions/normalize/native-application-secret-read",
            "action-normalization-response",
            Some(("application-secret-normalization-request", captured.clone())),
        )?;
        let proposal = &response["proposal"];
        if proposal["action_type"] != "secret.read"
            || proposal["normalizer_id"] != "native-application-secret-read"
            || proposal["normalizer_version"] != "1.0"
            || proposal["parameters"]["purpose"] != captured["native_request"]["purpose"]
            || proposal["resource"]["secret_id"] != captured["native_request"]["secret_id"]
            || [
                "idempotency_key",
                "delegation_chain",
                "task_refs",
                "artifact_refs",
                "context_refs",
            ]
            .iter()
            .any(|field| proposal[*field] != captured[*field])
        {
            return Err(ClientError::new(
                "NORMALIZATION_BINDING_MISMATCH",
                "normalization response changed submitted bindings",
            ));
        }
        serde_json::from_value(proposal.clone())
            .map_err(|_| ClientError::new("RESPONSE_DECODE", "invalid normalization proposal"))
    }

    pub fn propose(&self, proposal: models::ActionProposal) -> Result<ActionHandle, ClientError> {
        let value = serde_json::to_value(proposal)
            .map_err(|_| ClientError::new("REQUEST_ENCODE", "proposal could not be encoded"))?;
        let result: models::OperationResponse = self.request(
            reqwest::Method::POST,
            "/v1/actions",
            "operation-response",
            Some(("action-proposal", value)),
        )?;
        Ok(ActionHandle {
            client: self.clone(),
            id: result.action_id,
        })
    }
    pub fn get_action(&self, id: &str) -> Result<models::ActionState, ClientError> {
        let id = valid_id(id)?;
        self.request(
            reqwest::Method::GET,
            &format!("/v1/actions/{id}"),
            "action-state",
            None,
        )
    }
    pub fn get_decision(&self, id: &str) -> Result<models::DecisionResponse, ClientError> {
        let id = valid_id(id)?;
        self.request(
            reqwest::Method::GET,
            &format!("/v1/actions/{id}/decision"),
            "decision-response",
            None,
        )
    }
    pub fn authorize(
        &self,
        id: &str,
        idempotency_key: &str,
    ) -> Result<models::OperationResponse, ClientError> {
        let id = valid_id(id)?;
        let key = valid_id(idempotency_key)?;
        self.request(
            reqwest::Method::POST,
            &format!("/v1/actions/{id}/evaluate"),
            "operation-response",
            Some((
                "evaluate-request",
                json!({"schema_version":"1.0","idempotency_key":key}),
            )),
        )
    }
    /// Submit original human proof for one request; native services decide authority.
    pub fn approve(
        &self,
        id: &str,
        disposition: &str,
        idempotency_key: &str,
        human_token: &str,
    ) -> Result<models::OperationResponse, ClientError> {
        let id = valid_id(id)?;
        let key = valid_id(idempotency_key)?;
        if !matches!(disposition, "APPROVED" | "DENIED") {
            return Err(ClientError::new(
                "REQUEST_SCHEMA_INVALID",
                "approval disposition is invalid",
            ));
        }
        if human_token.is_empty()
            || human_token.len() > 16384
            || !human_token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
        {
            return Err(ClientError::new(
                "CREDENTIAL_INVALID",
                "a dedicated human credential is required",
            ));
        }
        let result: models::OperationResponse = self.request_with_credential(
            reqwest::Method::POST,
            &format!("/v1/actions/{id}/approvals"),
            "operation-response",
            Some((
                "approval-request",
                json!({"schema_version":"1.0","disposition":disposition,"idempotency_key":key}),
            )),
            Some(human_token),
        )?;
        if result.action_id != id || result.state.action_id != id {
            return Err(ClientError::new(
                "RESPONSE_BINDING_INVALID",
                "approval response did not match requested action",
            ));
        }
        Ok(result)
    }

    pub fn execute_managed(
        &self,
        id: &str,
        idempotency_key: &str,
    ) -> Result<ExecutionHandle, ClientError> {
        let id = valid_id(id)?;
        let key = valid_id(idempotency_key)?;
        let result: models::OperationResponse = self.request(
            reqwest::Method::POST,
            &format!("/v1/actions/{id}/execute"),
            "operation-response",
            Some((
                "execute-request",
                json!({"schema_version":"1.0","idempotency_key":key}),
            )),
        )?;
        Ok(ExecutionHandle {
            client: self.clone(),
            action_id: result.action_id,
            id: result.operation_id,
        })
    }
    pub fn record_execution(
        &self,
        id: &str,
        input: ExternalExecutionInput,
    ) -> Result<models::OperationResponse, ClientError> {
        let id = valid_id(id)?;
        let key = valid_id(&input.idempotency_key)?;
        let body = json!({"schema_version":"1.0","idempotency_key":key,"result":input.result,"evidence_refs":input.evidence_refs,"assurance":"SDK_GATED"});
        self.request(
            reqwest::Method::POST,
            &format!("/v1/actions/{id}/execution"),
            "operation-response",
            Some(("external-execution-request", body)),
        )
    }
    pub fn get_receipt(&self, id: &str) -> Result<models::ReceiptResponse, ClientError> {
        let id = valid_id(id)?;
        self.request(
            reqwest::Method::GET,
            &format!("/v1/actions/{id}/receipt"),
            "receipt-response",
            None,
        )
    }
    pub fn get_events(
        &self,
        id: &str,
        cursor: Option<&str>,
        limit: Option<u16>,
    ) -> Result<models::EventsResponse, ClientError> {
        let id = valid_id(id)?;
        let cursor = cursor.map(valid_id).transpose()?;
        if limit.is_some_and(|value| !(1..=100).contains(&value)) {
            return Err(ClientError::new(
                "QUERY_INVALID",
                "event limit must be between 1 and 100",
            ));
        }
        let mut path = format!("/v1/actions/{id}/events");
        let mut query = Vec::new();
        if let Some(cursor) = cursor {
            query.push(format!("cursor={cursor}"));
        }
        if let Some(limit) = limit {
            query.push(format!("limit={limit}"));
        }
        if !query.is_empty() {
            path.push('?');
            path.push_str(&query.join("&"));
        }
        self.request(reqwest::Method::GET, &path, "events-response", None)
    }
    /// Visit current cursor history; this is not a live stream or receipt proof.
    /// Cancellation is checked between events/pages; in-flight reads retain the
    /// client's configured HTTP timeout. Callback errors stop without prefetch.
    pub fn visit_events(
        &self,
        id: &str,
        cursor: Option<&str>,
        limit: u16,
        max_pages: u16,
        cancel: Option<&AtomicBool>,
        mut visit: impl FnMut(models::Event) -> Result<(), ClientError>,
    ) -> Result<(), ClientError> {
        use std::collections::HashSet;
        let id = valid_id(id)?;
        let mut cursor = cursor.map(valid_id).transpose()?.map(str::to_owned);
        if !(1..=100).contains(&limit) || !(1..=100).contains(&max_pages) {
            return Err(ClientError::new(
                "QUERY_INVALID",
                "event page size and budget must be between 1 and 100",
            ));
        }
        let mut cursors = HashSet::new();
        if let Some(value) = &cursor {
            cursors.insert(value.clone());
        }
        let mut events = HashSet::new();
        let mut tenant: Option<String> = None;
        let aborted = || {
            if cancel.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                Err(ClientError::new("WAIT_ABORTED", "event traversal aborted"))
            } else {
                Ok(())
            }
        };
        let invalid = || {
            ClientError::new(
                "EVENT_PAGE_INVALID",
                "event page changed traversal bindings or did not advance",
            )
        };
        for _ in 0..max_pages {
            aborted()?;
            let page = self.get_events(id, cursor.as_deref(), Some(limit))?;
            aborted()?;
            let mut ids = HashSet::new();
            let mut page_tenant = tenant.clone();
            for event in &page.events {
                let expected = page_tenant.get_or_insert_with(|| event.tenant_id.clone());
                if event.action_id != id
                    || event.tenant_id != *expected
                    || events.contains(&event.event_id)
                    || !ids.insert(event.event_id.clone())
                {
                    return Err(invalid());
                }
            }
            if page.events.len() > usize::from(limit)
                || page
                    .next_cursor
                    .as_ref()
                    .is_some_and(|next| page.events.is_empty() || cursors.contains(next))
            {
                return Err(invalid());
            }
            tenant = page_tenant;
            events.extend(ids);
            if let Some(next) = &page.next_cursor {
                cursors.insert(next.clone());
            }
            for event in page.events {
                aborted()?;
                visit(event)?;
            }
            aborted()?;
            let Some(next) = page.next_cursor else {
                return Ok(());
            };
            cursor = Some(next);
        }
        Err(ClientError::new(
            "EVENT_PAGE_LIMIT",
            "event page budget exhausted with continuation remaining",
        ))
    }
    pub fn verify_receipt(
        &self,
        bundle: models::ReceiptBundle,
    ) -> Result<models::VerificationResult, ClientError> {
        let value = serde_json::to_value(bundle).map_err(|_| {
            ClientError::new("REQUEST_ENCODE", "receipt bundle could not be encoded")
        })?;
        self.request(
            reqwest::Method::POST,
            "/v1/receipts/verify",
            "verification-result",
            Some(("receipt-bundle", value)),
        )
    }

    pub fn wait_for_decision(
        &self,
        id: &str,
        deadline: SystemTime,
        cancel: Option<&AtomicBool>,
    ) -> Result<models::DecisionResponse, ClientError> {
        let mut pause = Duration::from_millis(100);
        loop {
            check_wait(deadline, cancel)?;
            let decision = self.get_decision(id)?;
            if matches!(&decision, models::DecisionResponse::Variant2(_)) {
                return Ok(decision);
            }
            sleep_bounded(pause, deadline, cancel)?;
            pause = (pause.mul_f64(1.7)).min(Duration::from_secs(2));
        }
    }
    /// Observe the human approval projection without treating its disposition
    /// as authorization. A fresh server-side ALLOW is still required to execute.
    pub fn wait_for_approval(
        &self,
        id: &str,
        deadline: SystemTime,
        cancel: Option<&AtomicBool>,
    ) -> Result<models::ActionState, ClientError> {
        let mut pause = Duration::from_millis(100);
        loop {
            check_wait(deadline, cancel)?;
            let state = self.get_action(id)?;
            let waiting = state.authorization == "EVALUATING"
                || (state.authorization == "REQUIRE_APPROVAL"
                    && state.approval_status.as_deref() == Some("WAITING_APPROVAL"));
            if !waiting {
                return Ok(state);
            }
            sleep_bounded(pause, deadline, cancel)?;
            pause = pause.mul_f64(1.7).min(Duration::from_secs(2));
        }
    }
    pub fn wait_for_outcome(
        &self,
        id: &str,
        deadline: SystemTime,
        cancel: Option<&AtomicBool>,
    ) -> Result<models::ActionState, ClientError> {
        let mut pause = Duration::from_millis(100);
        loop {
            check_wait(deadline, cancel)?;
            let state = self.get_action(id)?;
            let execution_terminal = matches!(
                state.execution.as_str(),
                "EXECUTED" | "EXECUTION_FAILED" | "OUTCOME_UNKNOWN"
            );
            let reconcile_terminal = matches!(
                state.reconciliation.as_str(),
                "VERIFIED" | "DRIFT_DETECTED" | "RECONCILIATION_FAILED" | "INDETERMINATE"
            );
            if execution_terminal && reconcile_terminal {
                return Ok(state);
            }
            sleep_bounded(pause, deadline, cancel)?;
            pause = (pause.mul_f64(1.7)).min(Duration::from_secs(2));
        }
    }
}

pub struct ActionHandle {
    client: Client,
    pub id: String,
}
impl ActionHandle {
    pub fn get(&self) -> Result<models::ActionState, ClientError> {
        self.client.get_action(&self.id)
    }
    pub fn get_decision(&self) -> Result<models::DecisionResponse, ClientError> {
        self.client.get_decision(&self.id)
    }
    pub fn approve(
        &self,
        disposition: &str,
        key: &str,
        human_token: &str,
    ) -> Result<models::OperationResponse, ClientError> {
        self.client.approve(&self.id, disposition, key, human_token)
    }
    pub fn authorize(&self, key: &str) -> Result<models::OperationResponse, ClientError> {
        self.client.authorize(&self.id, key)
    }
    pub fn execute_managed(&self, key: &str) -> Result<ExecutionHandle, ClientError> {
        self.client.execute_managed(&self.id, key)
    }
    pub fn record_execution(
        &self,
        input: ExternalExecutionInput,
    ) -> Result<models::OperationResponse, ClientError> {
        self.client.record_execution(&self.id, input)
    }
    pub fn get_receipt(&self) -> Result<models::ReceiptResponse, ClientError> {
        self.client.get_receipt(&self.id)
    }
    pub fn get_events(
        &self,
        cursor: Option<&str>,
        limit: Option<u16>,
    ) -> Result<models::EventsResponse, ClientError> {
        self.client.get_events(&self.id, cursor, limit)
    }
    pub fn wait_for_decision(
        &self,
        deadline: SystemTime,
        cancel: Option<&AtomicBool>,
    ) -> Result<models::DecisionResponse, ClientError> {
        self.client.wait_for_decision(&self.id, deadline, cancel)
    }
    pub fn wait_for_approval(
        &self,
        deadline: SystemTime,
        cancel: Option<&AtomicBool>,
    ) -> Result<models::ActionState, ClientError> {
        self.client.wait_for_approval(&self.id, deadline, cancel)
    }
}

pub struct ExecutionHandle {
    client: Client,
    pub action_id: String,
    pub id: String,
}
impl ExecutionHandle {
    pub fn wait_for_outcome(
        &self,
        deadline: SystemTime,
        cancel: Option<&AtomicBool>,
    ) -> Result<models::ActionState, ClientError> {
        self.client
            .wait_for_outcome(&self.action_id, deadline, cancel)
    }
}

fn valid_id(id: &str) -> Result<&str, ClientError> {
    let mut bytes = id.bytes();
    let first = bytes.next();
    if id.is_empty()
        || id.len() > 128
        || !first.is_some_and(|b| b.is_ascii_alphanumeric())
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
    {
        return Err(ClientError::new(
            "IDENTIFIER_INVALID",
            "identifier is invalid",
        ));
    }
    Ok(id)
}
fn backoff(attempt: usize) -> Duration {
    let base = (150_u64.saturating_mul(1_u64 << attempt.saturating_sub(1))).min(2_000);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos() as u64;
    let percent = 75 + nanos % 51;
    Duration::from_millis(base * percent / 100)
}
fn retry_after(value: Option<&str>) -> Option<Duration> {
    let value = value?;
    if let Ok(seconds) = value.parse::<f64>()
        && seconds >= 0.0
    {
        return Some(Duration::from_secs_f64(seconds.min(30.0)));
    }
    let date = DateTime::parse_from_rfc2822(value).ok()?;
    let delta = date.timestamp_millis() - Utc::now().timestamp_millis();
    Some(Duration::from_millis(delta.clamp(0, 30_000) as u64))
}
fn check_wait(deadline: SystemTime, cancel: Option<&AtomicBool>) -> Result<(), ClientError> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        return Err(ClientError::new(
            "ABORTED",
            "wait stopped observing; server or target work was not cancelled",
        ));
    }
    if SystemTime::now() >= deadline {
        return Err(ClientError::new(
            "DEADLINE_EXCEEDED",
            "observation deadline elapsed; work may still be running",
        ));
    }
    Ok(())
}
fn sleep_bounded(
    duration: Duration,
    deadline: SystemTime,
    cancel: Option<&AtomicBool>,
) -> Result<(), ClientError> {
    let remaining = deadline
        .duration_since(SystemTime::now())
        .unwrap_or_default();
    let until = SystemTime::now() + duration.min(remaining);
    while SystemTime::now() < until {
        check_wait(deadline, cancel)?;
        thread::sleep(
            Duration::from_millis(25)
                .min(until.duration_since(SystemTime::now()).unwrap_or_default()),
        );
    }
    check_wait(deadline, cancel)
}

#[allow(dead_code)]
fn _unix_ms(time: SystemTime) -> Option<u128> {
    time.duration_since(UNIX_EPOCH).ok().map(|d| d.as_millis())
}
