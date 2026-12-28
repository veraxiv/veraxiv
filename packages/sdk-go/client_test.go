package veraxiv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var goodState = func() string {
	bytes, err := os.ReadFile("testdata/action-state-proposed.json")
	if err != nil {
		panic(err)
	}
	return string(bytes)
}()

const goodProposal = `{"schema_version":"1.0","action_type":"local.conformance","delegation_chain":[{"id":"grant-1","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],"task_refs":[],"artifact_refs":[],"context_refs":[],"idempotency_key":"propose-1","normalizer_id":"local-conformance","normalizer_version":"1.0","resource":{"provider":"local","type":"conformance","id":"resource-1","environment":"sandbox"},"parameters":{"content_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}`

func testClient(t *testing.T, server *httptest.Server, sleep SleepFunc) *Client {
	t.Helper()
	client, err := New(Options{Endpoint: server.URL, Credential: func(context.Context) (string, error) { return "test-secret", nil }, Sleep: sleep})
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestGetActionUsesStrictGeneratedResponseAndBearerCredential(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-secret" {
			t.Fatalf("authorization header missing")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(goodState))
	}))
	defer server.Close()
	state, err := testClient(t, server, nil).GetAction(context.Background(), "action-1")
	if err != nil || state.ActionId != "action-1" {
		t.Fatalf("state=%v err=%v", state, err)
	}
}

func TestGetEventsUsesBoundedCursorAndStrictResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/actions/action-1/events" || r.URL.Query().Get("cursor") != "event:2" || r.URL.Query().Get("limit") != "25" {
			t.Fatalf("unexpected event query: %s", r.URL.String())
		}
		_, _ = w.Write([]byte(`{"schema_version":"1.0","events":[{"schema_version":"1.0","tenant_id":"tenant-a","event_id":"event:2","action_id":"action-1","action_version":2,"event_type":"action.proposed","occurred_at":"2026-10-08T00:00:00.000Z","refs":[]}],"next_cursor":"event:3"}`))
	}))
	defer server.Close()
	events, err := testClient(t, server, nil).GetEvents(context.Background(), "action-1", "event:2", 25)
	if err != nil || len(events.Events) != 1 || events.NextCursor == nil || *events.NextCursor != "event:3" {
		t.Fatalf("events=%v err=%v", events, err)
	}
}

func TestGetEventsRejectsInvalidCursorAndLimitBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1) }))
	defer server.Close()
	client := testClient(t, server, nil)
	if _, err := client.GetEvents(context.Background(), "action-1", "bad cursor", 10); err == nil {
		t.Fatal("invalid cursor accepted")
	}
	if _, err := client.GetEvents(context.Background(), "action-1", "", 101); err == nil {
		t.Fatal("oversized page accepted")
	}
	if calls.Load() != 0 {
		t.Fatalf("invalid query reached server: %d", calls.Load())
	}
}

func TestRejectsUnknownResponseFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.TrimSuffix(goodState, "}") + `,"allow":true}`))
	}))
	defer server.Close()
	_, err := testClient(t, server, nil).GetAction(context.Background(), "action-1")
	if api, ok := err.(*Error); !ok || api.Code != "RESPONSE_SCHEMA_INVALID" {
		t.Fatalf("unexpected error: %#v", err)
	}
}

func TestProposeStrictlyValidatesAndSendsProposal(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/actions" {
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		var got map[string]any
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		if got["idempotency_key"] != "propose-1" {
			t.Fatalf("body did not preserve idempotency key")
		}
		_, _ = w.Write([]byte(`{"schema_version":"1.0","action_id":"action-1","operation_id":"op-1","state":` + goodState + `}`))
	}))
	defer server.Close()
	handle, err := testClient(t, server, nil).Propose(context.Background(), json.RawMessage(goodProposal))
	if err != nil || handle.ID != "action-1" {
		t.Fatalf("handle=%v err=%v", handle, err)
	}
}

func TestInvalidMutationDoesNotReachNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); _, _ = w.Write([]byte(`{}`)) }))
	defer server.Close()
	_, err := testClient(t, server, nil).Propose(context.Background(), json.RawMessage(`{"action_type":"arbitrary.shell"}`))
	if api, ok := err.(*Error); !ok || api.Code != "REQUEST_SCHEMA_INVALID" {
		t.Fatalf("unexpected error: %#v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("invalid proposal reached server %d times", calls.Load())
	}
}

func TestMutationsAreNotRetriedAfterUnknownOutcome(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Fatal(err)
		}
		_ = connection.Close()
	}))
	defer server.Close()
	_, err := testClient(t, server, func(context.Context, time.Duration) error { t.Fatal("mutation must not be retried"); return nil }).ExecuteManaged(context.Background(), "action-1", "execute-1")
	if err == nil || calls.Load() != 1 {
		t.Fatalf("err=%v calls=%d", err, calls.Load())
	}
}

func TestReadsRetry503OnceAndHonorRetryAfter(t *testing.T) {
	var calls atomic.Int32
	var waited time.Duration
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "0.2")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(goodState))
	}))
	defer server.Close()
	client := testClient(t, server, func(_ context.Context, delay time.Duration) error { waited = delay; return nil })
	if _, err := client.GetAction(context.Background(), "action-1"); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 || waited != 200*time.Millisecond {
		t.Fatalf("calls=%d waited=%s", calls.Load(), waited)
	}
}

func TestWaitForApprovalReturnsDispositionWithoutAuthorizingAction(t *testing.T) {
	var calls atomic.Int32
	pending := strings.Replace(strings.Replace(goodState, `"authorization":"EVALUATING"`, `"authorization":"REQUIRE_APPROVAL"`, 1), `"approval_status":"NOT_REQUIRED"`, `"approval_status":"WAITING_APPROVAL"`, 1)
	approved := strings.Replace(pending, `"approval_status":"WAITING_APPROVAL"`, `"approval_status":"APPROVED"`, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			_, _ = w.Write([]byte(pending))
		} else {
			_, _ = w.Write([]byte(approved))
		}
	}))
	defer server.Close()
	client := testClient(t, server, func(context.Context, time.Duration) error { return nil })
	state, err := client.WaitForApproval(context.Background(), "action-1", time.Now().Add(time.Second))
	if err != nil || calls.Load() != 2 || state.ApprovalStatus == nil || *state.ApprovalStatus != "APPROVED" || state.Authorization != "REQUIRE_APPROVAL" {
		t.Fatalf("state=%+v calls=%d err=%v", state, calls.Load(), err)
	}
}

func TestServerErrorRedactsBearerAndEndpointMustBeSecure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"code":"FORBIDDEN","message":"test-secret leaked","request_id":"req-1","retryable":false}}`))
	}))
	defer server.Close()
	errClient := testClient(t, server, nil)
	_, err := errClient.GetAction(context.Background(), "action-1")
	api, ok := err.(*Error)
	if !ok || strings.Contains(api.Message, "test-secret") || api.RequestID != "req-1" {
		t.Fatalf("error did not redact token: %#v", err)
	}
	if _, err := New(Options{Endpoint: "http://api.example.test", Credential: func(context.Context) (string, error) { return "token", nil }}); err == nil {
		t.Fatal("non-loopback HTTP endpoint accepted")
	}
}

func TestWaitCancellationStopsObservationWithoutServerRequest(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(goodState))
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := testClient(t, server, nil).WaitForDecision(ctx, "action-1", time.Now().Add(time.Second))
	api, ok := err.(*Error)
	if !ok || api.Code != "ABORTED" || calls.Load() != 0 {
		t.Fatalf("err=%#v calls=%d", err, calls.Load())
	}
}
