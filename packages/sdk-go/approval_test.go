package veraxiv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func approvalResponse(action, stateAction string) string {
	var state map[string]any
	_ = json.Unmarshal([]byte(goodState), &state)
	state["action_id"] = stateAction
	raw, _ := json.Marshal(map[string]any{"schema_version": "1.0", "action_id": action, "operation_id": "approval-1", "state": state})
	return string(raw)
}
func approvalCode(t *testing.T, err error, want string) {
	t.Helper()
	if got, ok := err.(*Error); !ok || got.Code != want {
		t.Fatalf("unexpected error: %v, want %s", err, want)
	}
}
func TestApproveDedicatedHumanProofBothDispositionsAndUnchangedWorkload(t *testing.T) {
	for _, disposition := range []string{"APPROVED", "DENIED"} {
		t.Run(disposition, func(t *testing.T) {
			var workload atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" {
					if r.Header.Get("Authorization") != "Bearer workload-original" {
						t.Error("workload credential changed")
					}
					_, _ = w.Write([]byte(goodState))
					return
				}
				if r.Method != "POST" || r.URL.Path != "/v1/actions/action-1/approvals" || r.Header.Get("Authorization") != "Bearer human-original.proof" {
					t.Error("incorrect approval request")
				}
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				if len(body) != 3 || body["schema_version"] != "1.0" || body["disposition"] != disposition || body["idempotency_key"] != "approval-idem" {
					t.Error("incorrect closed approval body")
				}
				_, _ = w.Write([]byte(approvalResponse("action-1", "action-1")))
			}))
			defer server.Close()
			client, err := New(Options{Endpoint: server.URL, Credential: func(context.Context) (string, error) { workload.Add(1); return "workload-original", nil }})
			if err != nil {
				t.Fatal(err)
			}
			handle := ActionHandle{client: client, ID: "action-1"}
			result, err := handle.Approve(context.Background(), disposition, "approval-idem", "human-original.proof")
			if err != nil || result.ActionID != "action-1" {
				t.Fatalf("approval failed: %v", err)
			}
			if workload.Load() != 0 {
				t.Fatal("approval read workload provider")
			}
			if _, err := client.GetAction(context.Background(), "action-1"); err != nil {
				t.Fatal(err)
			}
			if workload.Load() != 1 {
				t.Fatal("following read did not use original provider")
			}
		})
	}
}
func TestApproveInvalidInputBeforeCredentialsOrNetwork(t *testing.T) {
	var calls atomic.Int32
	client, err := New(Options{Endpoint: "http://127.0.0.1:1", Credential: func(context.Context) (string, error) { calls.Add(1); return "workload", nil }})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range [][4]string{{"bad/id", "APPROVED", "key", "proof"}, {"action-1", "ALLOW", "key", "proof"}, {"action-1", "APPROVED", "bad key", "proof"}, {"action-1", "DENIED", "key", ""}, {"action-1", "DENIED", "key", "human\r\nheader"}, {"action-1", "DENIED", "key", strings.Repeat("x", 16385)}, {"action-1", "DENIED", "key", "日本語"}} {
		if _, err := client.Approve(context.Background(), input[0], input[1], input[2], input[3]); err == nil {
			t.Fatal("invalid input accepted")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid approval read workload provider")
	}
}
func TestApproveWrongActionResponseRefuses(t *testing.T) {
	for _, ids := range [][2]string{{"other-action", "action-1"}, {"action-1", "other-action"}} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(approvalResponse(ids[0], ids[1]))) }))
		_, err := testClient(t, server, nil).Approve(context.Background(), "action-1", "APPROVED", "key", "proof")
		server.Close()
		approvalCode(t, err, "RESPONSE_BINDING_INVALID")
	}
}
func TestApproveStrictResponseRefusesAddedAuthority(t *testing.T) {
	for _, raw := range []string{"not-json", strings.TrimSuffix(approvalResponse("action-1", "action-1"), "}") + `,"allow":true}`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(raw)) }))
		_, err := testClient(t, server, nil).Approve(context.Background(), "action-1", "APPROVED", "key", "proof")
		server.Close()
		approvalCode(t, err, "RESPONSE_SCHEMA_INVALID")
	}
}
func TestApproveFailureNeverRetriesAndRedactsHumanProof(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(503)
		_, _ = w.Write([]byte(`{"error":{"code":"UNAVAILABLE","message":"reject human-private.proof","request_id":"request-1","retryable":true}}`))
	}))
	defer server.Close()
	_, err := testClient(t, server, nil).Approve(context.Background(), "action-1", "DENIED", "key", "human-private.proof")
	approvalCode(t, err, "UNAVAILABLE")
	if calls.Load() != 1 || strings.Contains(err.Error(), "human-private.proof") {
		t.Fatal("approval retried or leaked human proof")
	}
}
func TestApproveRedirectNeverForwardsHumanProof(t *testing.T) {
	var targetCalls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { targetCalls.Add(1) }))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", target.URL)
		w.WriteHeader(307)
	}))
	defer server.Close()
	if _, err := testClient(t, server, nil).Approve(context.Background(), "action-1", "APPROVED", "key", "proof"); err == nil {
		t.Fatal("redirect accepted")
	}
	if targetCalls.Load() != 0 {
		t.Fatal("human proof forwarded to redirect")
	}
}
