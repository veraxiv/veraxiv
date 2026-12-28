// Package veraxiv is a client-only Veraxiv SDK. It does not make authorization decisions.
package veraxiv

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	contracts "github.com/veraxiv/veraxiv-go/contracts"
	conformance "github.com/veraxiv/veraxiv-go/internal/conformance"
)

const maxBodyBytes = 1 << 20

type CredentialProvider func(context.Context) (string, error)
type SleepFunc func(context.Context, time.Duration) error

type Options struct {
	Endpoint        string
	Credential      CredentialProvider
	HTTPClient      *http.Client
	Timeout         time.Duration
	MaxReadAttempts int
	Sleep           SleepFunc
}

type Error struct {
	Code      string
	Message   string
	RequestID string
	Status    int
	Retryable bool
}

func (e *Error) Error() string { return fmt.Sprintf("veraxiv %s: %s", e.Code, e.Message) }

type Client struct {
	base     *url.URL
	cred     CredentialProvider
	http     *http.Client
	timeout  time.Duration
	attempts int
	sleep    SleepFunc
}

func New(options Options) (*Client, error) {
	base, err := url.Parse(options.Endpoint)
	if err != nil || base == nil || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("endpoint must be an absolute URL without credentials, query, or fragment")
	}
	if base.Scheme != "https" && !(base.Scheme == "http" && isLoopback(base.Hostname())) {
		return nil, errors.New("endpoint must use HTTPS (HTTP is allowed only for loopback development)")
	}
	if options.Credential == nil {
		return nil, errors.New("credential provider is required")
	}
	timeout := options.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	if timeout < 100*time.Millisecond || timeout > 120*time.Second {
		return nil, errors.New("timeout must be between 100ms and 120s")
	}
	attempts := options.MaxReadAttempts
	if attempts == 0 {
		attempts = 3
	}
	if attempts < 1 || attempts > 4 {
		return nil, errors.New("max read attempts must be between 1 and 4")
	}
	client := options.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	} else {
		copy := *client
		copy.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
		if copy.Timeout == 0 {
			copy.Timeout = timeout
		}
		client = &copy
	}
	sleep := options.Sleep
	if sleep == nil {
		sleep = sleepContext
	}
	base.Path = strings.TrimRight(base.Path, "/")
	return &Client{base: base, cred: options.Credential, http: client, timeout: timeout, attempts: attempts, sleep: sleep}, nil
}

func isLoopback(host string) bool { return host == "localhost" || host == "127.0.0.1" || host == "::1" }

func sleepContext(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *Client) endpoint(path string) string {
	copy := *c.base
	route, query, _ := strings.Cut(path, "?")
	copy.Path = strings.TrimRight(c.base.Path, "/") + "/" + strings.TrimLeft(route, "/")
	copy.RawQuery = query
	return copy.String()
}

func (c *Client) call(ctx context.Context, method, path, responseSchema, requestSchema string, body any) ([]byte, error) {
	isRead := method == http.MethodGet
	var rawBody []byte
	if body != nil {
		var err error
		rawBody, err = json.Marshal(body)
		if err != nil {
			return nil, &Error{Code: "REQUEST_ENCODE", Message: "request could not be encoded"}
		}
		if len(rawBody) > maxBodyBytes {
			return nil, &Error{Code: "REQUEST_TOO_LARGE", Message: "request exceeded the 1 MiB contract limit"}
		}
		if _, err := contracts.Decode(requestSchema, rawBody); err != nil {
			return nil, &Error{Code: "REQUEST_SCHEMA_INVALID", Message: "request did not match the Veraxiv wire contract"}
		}
	}
	for attempt := 1; ; attempt++ {
		token, err := c.cred(ctx)
		if err != nil || strings.TrimSpace(token) == "" || strings.ContainsAny(token, "\r\n") {
			return nil, &Error{Code: "CREDENTIAL_INVALID", Message: "credential provider failed or returned an invalid credential"}
		}
		requestCtx, cancel := context.WithTimeout(ctx, c.timeout)
		request, err := http.NewRequestWithContext(requestCtx, method, c.endpoint(path), bytes.NewReader(rawBody))
		if err != nil {
			cancel()
			return nil, &Error{Code: "REQUEST_INVALID", Message: "request could not be constructed"}
		}
		request.Header.Set("Accept", "application/json")
		request.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		response, requestErr := c.http.Do(request)
		if requestErr != nil {
			cancel()
			if isRead && attempt < c.attempts {
				if err := c.sleep(ctx, retryDelay(attempt, "")); err != nil {
					return nil, &Error{Code: "ABORTED", Message: "read was aborted"}
				}
				continue
			}
			return nil, &Error{Code: "TRANSPORT_ERROR", Message: "transport failed; mutation outcome may be unknown", Retryable: true}
		}
		if response.StatusCode < 200 || response.StatusCode > 299 {
			if isRead && attempt < c.attempts && (response.StatusCode == 429 || response.StatusCode == 503) {
				_ = response.Body.Close()
				cancel()
				if err := c.sleep(ctx, retryDelay(attempt, response.Header.Get("Retry-After"))); err != nil {
					return nil, &Error{Code: "ABORTED", Message: "read was aborted"}
				}
				continue
			}
			data, _ := io.ReadAll(io.LimitReader(response.Body, maxBodyBytes+1))
			_ = response.Body.Close()
			cancel()
			if len(data) <= maxBodyBytes {
				if decoded, decodeErr := contracts.Decode("error", data); decodeErr == nil {
					if obj, ok := decoded.(*contracts.Error); ok {
						message := strings.ReplaceAll(obj.Error.Message, token, "[REDACTED]")
						return nil, &Error{Code: obj.Error.Code, Message: message, RequestID: obj.Error.RequestId, Status: response.StatusCode, Retryable: obj.Error.Retryable}
					}
				}
			}
			return nil, &Error{Code: "API_ERROR_INVALID", Message: "Veraxiv API returned an invalid error response", Status: response.StatusCode}
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, maxBodyBytes+1))
		_ = response.Body.Close()
		cancel()
		if readErr != nil || len(data) > maxBodyBytes {
			return nil, &Error{Code: "RESPONSE_TOO_LARGE", Message: "response could not be read within the 1 MiB contract limit", Status: response.StatusCode}
		}
		if _, err := contracts.Decode(responseSchema, data); err != nil {
			return nil, &Error{Code: "RESPONSE_SCHEMA_INVALID", Message: "response did not match the Veraxiv wire contract", Status: response.StatusCode}
		}
		return data, nil
	}
}

func retryDelay(attempt int, retryAfter string) time.Duration {
	if seconds, err := strconv.ParseFloat(strings.TrimSpace(retryAfter), 64); err == nil && seconds >= 0 {
		if seconds > 30 {
			seconds = 30
		}
		return time.Duration(seconds * float64(time.Second))
	}
	if instant, err := http.ParseTime(retryAfter); err == nil {
		delay := time.Until(instant)
		if delay < 0 {
			return 0
		}
		if delay > 30*time.Second {
			return 30 * time.Second
		}
		return delay
	}
	base := 150 * time.Millisecond * time.Duration(1<<(attempt-1))
	if base > 2*time.Second {
		base = 2 * time.Second
	}
	return base * time.Duration(75+rand.IntN(51)) / 100
}

func decode[T any](raw []byte) (T, error) {
	var value T
	if err := json.Unmarshal(raw, &value); err != nil {
		return value, &Error{Code: "RESPONSE_DECODE", Message: "response did not decode into generated model"}
	}
	return value, nil
}

type OperationResponse struct {
	SchemaVersion string                `json:"schema_version"`
	ActionID      string                `json:"action_id"`
	OperationID   string                `json:"operation_id"`
	State         contracts.ActionState `json:"state"`
}
type ActionHandle struct {
	client *Client
	ID     string
}
type ExecutionHandle struct {
	client       *Client
	ActionID, ID string
}

// TaskReferenceResult is an exact agent-asserted attachment, never permission.
type TaskReferenceResult struct {
	ContentDigest string `json:"content_digest"`
	EvidenceID    string `json:"evidence_id"`
	TrustClass    string `json:"trust_class"`
}

func (c *Client) RegisterTaskReference(ctx context.Context, id, taskID string, document json.RawMessage) (*TaskReferenceResult, error) {
	if !validID(id) || !validID(taskID) {
		return nil, &Error{Code: "IDENTIFIER_INVALID", Message: "action or task ID is invalid"}
	}
	invalid := func() (*TaskReferenceResult, error) {
		return nil, &Error{Code: "REQUEST_SCHEMA_INVALID", Message: "invalid bounded task document"}
	}
	if len(document) > 32*1024 {
		return invalid()
	}
	value, err := conformance.Parse(document)
	if err != nil {
		return invalid()
	}
	if _, ok := value.(map[string]any); !ok {
		return invalid()
	}
	canonical, err := conformance.Canonicalize(document)
	if err != nil {
		return invalid()
	}
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(canonical))
	binding, _ := json.Marshal(map[string]string{"action_id": id, "task_id": taskID, "digest": digest})
	binding, err = conformance.Canonicalize(binding)
	if err != nil {
		return invalid()
	}
	evidenceID := fmt.Sprintf("task-ref-%x", sha256.Sum256(binding))
	// Canonicalize owns the captured bytes before any credential/network callback.
	raw, err := c.call(ctx, http.MethodPost, "/v1/actions/"+url.PathEscape(id)+"/task-reference", "task-reference-result", "task-reference-request", map[string]any{"schema_version": "1.0", "task_id": taskID, "document": json.RawMessage(canonical)})
	if err != nil {
		return nil, err
	}
	result, err := decode[TaskReferenceResult](raw)
	if err != nil {
		return nil, err
	}
	if result.ContentDigest != digest || result.EvidenceID != evidenceID || result.TrustClass != "agent_asserted" {
		return nil, &Error{Code: "RESPONSE_BINDING_INVALID", Message: "task reference response did not match submitted document"}
	}
	return &result, nil
}

func (c *Client) Propose(ctx context.Context, raw json.RawMessage) (*ActionHandle, error) {
	data, err := c.call(ctx, http.MethodPost, "/v1/actions", "operation-response", "action-proposal", raw)
	if err != nil {
		return nil, err
	}
	result, err := decode[OperationResponse](data)
	if err != nil {
		return nil, err
	}
	return &ActionHandle{client: c, ID: result.ActionID}, nil
}
func (c *Client) GetAction(ctx context.Context, id string) (*contracts.ActionState, error) {
	if !validID(id) {
		return nil, &Error{Code: "IDENTIFIER_INVALID", Message: "action ID is invalid"}
	}
	data, err := c.call(ctx, http.MethodGet, "/v1/actions/"+url.PathEscape(id), "action-state", "", nil)
	if err != nil {
		return nil, err
	}
	return decode[*contracts.ActionState](data)
}
func (c *Client) GetDecision(ctx context.Context, id string) (json.RawMessage, error) {
	if !validID(id) {
		return nil, &Error{Code: "IDENTIFIER_INVALID", Message: "action ID is invalid"}
	}
	return c.call(ctx, http.MethodGet, "/v1/actions/"+url.PathEscape(id)+"/decision", "decision-response", "", nil)
}
func (c *Client) WaitForDecision(ctx context.Context, id string, deadline time.Time) (json.RawMessage, error) {
	waitCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	pause := 100 * time.Millisecond
	for {
		if err := waitCtx.Err(); err != nil {
			if ctx.Err() != nil {
				return nil, &Error{Code: "ABORTED", Message: "wait stopped observing; action was not cancelled"}
			}
			return nil, &Error{Code: "DEADLINE_EXCEEDED", Message: "decision wait elapsed; action may still be pending"}
		}
		result, err := c.GetDecision(waitCtx, id)
		if err != nil {
			if waitCtx.Err() != nil {
				return nil, &Error{Code: "DEADLINE_EXCEEDED", Message: "decision wait elapsed; action may still be pending"}
			}
			return nil, err
		}
		var projection struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal(result, &projection); err != nil {
			return nil, &Error{Code: "RESPONSE_DECODE", Message: "decision projection could not be decoded"}
		}
		if projection.Status == "DECIDED" {
			return result, nil
		}
		if err := c.sleep(waitCtx, min(pause, time.Until(deadline))); err != nil {
			if ctx.Err() != nil {
				return nil, &Error{Code: "ABORTED", Message: "wait stopped observing; action was not cancelled"}
			}
			return nil, &Error{Code: "DEADLINE_EXCEEDED", Message: "decision wait elapsed; action may still be pending"}
		}
		pause = min(2*time.Second, time.Duration(float64(pause)*1.7))
	}
}

// WaitForApproval observes the human approval projection. An approval
// disposition is not an authorization decision; execution still requires a
// fresh server-side ALLOW.
func (c *Client) WaitForApproval(ctx context.Context, id string, deadline time.Time) (*contracts.ActionState, error) {
	waitCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	pause := 100 * time.Millisecond
	for {
		if err := waitCtx.Err(); err != nil {
			if ctx.Err() != nil {
				return nil, &Error{Code: "ABORTED", Message: "approval observation stopped; approval was not changed"}
			}
			return nil, &Error{Code: "DEADLINE_EXCEEDED", Message: "approval observation elapsed; approval and action may still be pending"}
		}
		state, err := c.GetAction(waitCtx, id)
		if err != nil {
			if waitCtx.Err() != nil {
				return nil, &Error{Code: "DEADLINE_EXCEEDED", Message: "approval observation elapsed; approval and action may still be pending"}
			}
			return nil, err
		}
		waiting := state.Authorization == "EVALUATING" || (state.Authorization == "REQUIRE_APPROVAL" && state.ApprovalStatus != nil && *state.ApprovalStatus == "WAITING_APPROVAL")
		if !waiting {
			return state, nil
		}
		if err := c.sleep(waitCtx, min(pause, time.Until(deadline))); err != nil {
			if ctx.Err() != nil {
				return nil, &Error{Code: "ABORTED", Message: "approval observation stopped; approval was not changed"}
			}
			return nil, &Error{Code: "DEADLINE_EXCEEDED", Message: "approval observation elapsed; approval and action may still be pending"}
		}
		pause = min(2*time.Second, time.Duration(float64(pause)*1.7))
	}
}
func (c *Client) WaitForOutcome(ctx context.Context, id string, deadline time.Time) (*contracts.ActionState, error) {
	waitCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	pause := 100 * time.Millisecond
	for {
		if err := waitCtx.Err(); err != nil {
			if ctx.Err() != nil {
				return nil, &Error{Code: "ABORTED", Message: "wait stopped observing; target work was not cancelled"}
			}
			return nil, &Error{Code: "DEADLINE_EXCEEDED", Message: "execution observation elapsed; target work may still be running"}
		}
		state, err := c.GetAction(waitCtx, id)
		if err != nil {
			if waitCtx.Err() != nil {
				return nil, &Error{Code: "DEADLINE_EXCEEDED", Message: "execution observation elapsed; target work may still be running"}
			}
			return nil, err
		}
		executionDone := state.Execution == "EXECUTED" || state.Execution == "EXECUTION_FAILED" || state.Execution == "OUTCOME_UNKNOWN"
		reconciliationDone := state.Reconciliation == "VERIFIED" || state.Reconciliation == "DRIFT_DETECTED" || state.Reconciliation == "RECONCILIATION_FAILED" || state.Reconciliation == "INDETERMINATE"
		if executionDone && reconciliationDone {
			return state, nil
		}
		if err := c.sleep(waitCtx, min(pause, time.Until(deadline))); err != nil {
			if ctx.Err() != nil {
				return nil, &Error{Code: "ABORTED", Message: "wait stopped observing; target work was not cancelled"}
			}
			return nil, &Error{Code: "DEADLINE_EXCEEDED", Message: "execution observation elapsed; target work may still be running"}
		}
		pause = min(2*time.Second, time.Duration(float64(pause)*1.7))
	}
}
func (c *Client) Authorize(ctx context.Context, id, idempotencyKey string) (*OperationResponse, error) {
	if !validID(id) || !validID(idempotencyKey) {
		return nil, &Error{Code: "IDENTIFIER_INVALID", Message: "identifier is invalid"}
	}
	body := map[string]string{"schema_version": "1.0", "idempotency_key": idempotencyKey}
	data, err := c.call(ctx, http.MethodPost, "/v1/actions/"+url.PathEscape(id)+"/evaluate", "operation-response", "evaluate-request", body)
	if err != nil {
		return nil, err
	}
	return decode[*OperationResponse](data)
}

// Approve submits an original human proof for this request only. The server
// validates MFA/current authority; an approval is not an ALLOW decision.
func (c *Client) Approve(ctx context.Context, id, disposition, key, humanToken string) (*OperationResponse, error) {
	if !validID(id) || !validID(key) {
		return nil, &Error{Code: "IDENTIFIER_INVALID", Message: "action or idempotency ID is invalid"}
	}
	if disposition != "APPROVED" && disposition != "DENIED" {
		return nil, &Error{Code: "REQUEST_SCHEMA_INVALID", Message: "approval disposition is invalid"}
	}
	if len(humanToken) < 1 || len(humanToken) > 16384 || strings.IndexFunc(humanToken, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("._~-", r))
	}) >= 0 {
		return nil, &Error{Code: "CREDENTIAL_INVALID", Message: "a dedicated human credential is required"}
	}
	// Copy request configuration; never mutate the shared workload provider.
	human := *c
	human.cred = func(context.Context) (string, error) { return humanToken, nil }
	raw, err := human.call(ctx, http.MethodPost, "/v1/actions/"+url.PathEscape(id)+"/approvals", "operation-response", "approval-request", map[string]string{"schema_version": "1.0", "disposition": disposition, "idempotency_key": key})
	if err != nil {
		return nil, err
	}
	result, err := decode[OperationResponse](raw)
	if err != nil {
		return nil, err
	}
	if result.ActionID != id || result.State.ActionId != id {
		return nil, &Error{Code: "RESPONSE_BINDING_INVALID", Message: "approval response did not match requested action"}
	}
	return &result, nil
}

func (c *Client) ExecuteManaged(ctx context.Context, id, idempotencyKey string) (*ExecutionHandle, error) {
	if !validID(id) || !validID(idempotencyKey) {
		return nil, &Error{Code: "IDENTIFIER_INVALID", Message: "identifier is invalid"}
	}
	body := map[string]string{"schema_version": "1.0", "idempotency_key": idempotencyKey}
	data, err := c.call(ctx, http.MethodPost, "/v1/actions/"+url.PathEscape(id)+"/execute", "operation-response", "execute-request", body)
	if err != nil {
		return nil, err
	}
	result, err := decode[OperationResponse](data)
	if err != nil {
		return nil, err
	}
	return &ExecutionHandle{client: c, ActionID: result.ActionID, ID: result.OperationID}, nil
}

type ExternalExecution struct {
	IdempotencyKey string      `json:"idempotency_key"`
	Result         string      `json:"result"`
	EvidenceRefs   []Reference `json:"evidence_refs"`
}
type Reference struct {
	ID     string `json:"id"`
	Digest string `json:"digest"`
}

func (c *Client) RecordExecution(ctx context.Context, id string, external ExternalExecution) error {
	if !validID(id) || !validID(external.IdempotencyKey) {
		return &Error{Code: "IDENTIFIER_INVALID", Message: "identifier is invalid"}
	}
	evidenceRefs := external.EvidenceRefs
	if evidenceRefs == nil {
		evidenceRefs = []Reference{}
	}
	body := map[string]any{"schema_version": "1.0", "idempotency_key": external.IdempotencyKey, "result": external.Result, "evidence_refs": evidenceRefs, "assurance": "SDK_GATED"}
	_, err := c.call(ctx, http.MethodPost, "/v1/actions/"+url.PathEscape(id)+"/execution", "operation-response", "external-execution-request", body)
	return err
}
func (c *Client) GetReceipt(ctx context.Context, id string) (json.RawMessage, error) {
	if !validID(id) {
		return nil, &Error{Code: "IDENTIFIER_INVALID", Message: "action ID is invalid"}
	}
	return c.call(ctx, http.MethodGet, "/v1/actions/"+url.PathEscape(id)+"/receipt", "receipt-response", "", nil)
}

// GetEvents returns a bounded page of the action's append-only event history.
// Cursor and limit are selectors only; the service still derives tenant and
// principal authority from the bearer credential.
func (c *Client) GetEvents(ctx context.Context, id, cursor string, limit int) (*contracts.EventsResponse, error) {
	id, err := validIDValue(id)
	if err != nil {
		return nil, err
	}
	if cursor != "" {
		if _, err := validIDValue(cursor); err != nil {
			return nil, errors.New("cursor must be a valid Veraxiv identifier")
		}
	}
	if limit != 0 && (limit < 1 || limit > 100) {
		return nil, errors.New("limit must be between 1 and 100")
	}
	query := url.Values{}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	if limit != 0 {
		query.Set("limit", strconv.Itoa(limit))
	}
	path := "/v1/actions/" + url.PathEscape(id) + "/events"
	if encoded := query.Encode(); encoded != "" {
		path += "?" + encoded
	}
	data, err := c.call(ctx, http.MethodGet, path, "events-response", "", nil)
	if err != nil {
		return nil, err
	}
	return decode[*contracts.EventsResponse](data)
}
func (c *Client) VerifyReceipt(ctx context.Context, bundle json.RawMessage) (json.RawMessage, error) {
	return c.call(ctx, http.MethodPost, "/v1/receipts/verify", "verification-result", "receipt-bundle", bundle)
}
func (h *ActionHandle) Get(ctx context.Context) (*contracts.ActionState, error) {
	return h.client.GetAction(ctx, h.ID)
}
func (h *ActionHandle) GetDecision(ctx context.Context) (json.RawMessage, error) {
	return h.client.GetDecision(ctx, h.ID)
}
func (h *ActionHandle) WaitForDecision(ctx context.Context, deadline time.Time) (json.RawMessage, error) {
	return h.client.WaitForDecision(ctx, h.ID, deadline)
}
func (h *ActionHandle) WaitForApproval(ctx context.Context, deadline time.Time) (*contracts.ActionState, error) {
	return h.client.WaitForApproval(ctx, h.ID, deadline)
}
func (h *ActionHandle) Authorize(ctx context.Context, key string) (*OperationResponse, error) {
	return h.client.Authorize(ctx, h.ID, key)
}
func (h *ActionHandle) ExecuteManaged(ctx context.Context, key string) (*ExecutionHandle, error) {
	return h.client.ExecuteManaged(ctx, h.ID, key)
}
func (h *ActionHandle) GetReceipt(ctx context.Context) (json.RawMessage, error) {
	return h.client.GetReceipt(ctx, h.ID)
}
func (h *ActionHandle) GetEvents(ctx context.Context, cursor string, limit int) (*contracts.EventsResponse, error) {
	return h.client.GetEvents(ctx, h.ID, cursor, limit)
}
func (h *ActionHandle) RecordExecution(ctx context.Context, external ExternalExecution) error {
	return h.client.RecordExecution(ctx, h.ID, external)
}

func validID(value string) bool {
	if len(value) < 1 || len(value) > 128 || !((value[0] >= 'A' && value[0] <= 'Z') || (value[0] >= 'a' && value[0] <= 'z') || (value[0] >= '0' && value[0] <= '9')) {
		return false
	}
	for _, r := range value {
		if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || strings.ContainsRune("._:-", r)) {
			return false
		}
	}
	return true
}

func validIDValue(value string) (string, error) {
	if !validID(value) {
		return "", errors.New("value must be a valid Veraxiv identifier")
	}
	return value, nil
}

func (h *ActionHandle) Approve(ctx context.Context, disposition, key, humanToken string) (*OperationResponse, error) {
	return h.client.Approve(ctx, h.ID, disposition, key, humanToken)
}
