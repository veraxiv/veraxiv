package veraxiv

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	conformance "github.com/veraxiv/veraxiv-go/internal/conformance"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func taskResult(t *testing.T, body []byte, action string) map[string]string {
	t.Helper()
	var input struct {
		TaskID   string          `json:"task_id"`
		Document json.RawMessage `json:"document"`
	}
	if err := json.Unmarshal(body, &input); err != nil {
		t.Fatal(err)
	}
	canonical, err := conformance.Canonicalize(input.Document)
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(canonical))
	binding, _ := json.Marshal(map[string]string{"action_id": action, "task_id": input.TaskID, "digest": digest})
	binding, err = conformance.Canonicalize(binding)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"content_digest": digest, "evidence_id": fmt.Sprintf("task-ref-%x", sha256.Sum256(binding)), "trust_class": "agent_asserted"}
}
func TestTaskReferenceExactHTTPRequestAndBoundResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/actions/action-1/task-reference" || r.Header.Get("Authorization") != "Bearer test-secret" {
			t.Error("incorrect original workload request")
		}
		body, _ := io.ReadAll(r.Body)
		var input map[string]any
		_ = json.Unmarshal(body, &input)
		if input["schema_version"] != "1.0" || input["task_id"] != "task-1" {
			t.Error("incorrect task input")
		}
		_ = json.NewEncoder(w).Encode(taskResult(t, body, "action-1"))
	}))
	defer server.Close()
	result, err := testClient(t, server, nil).RegisterTaskReference(context.Background(), "action-1", "task-1", json.RawMessage(`{"purpose":"日本語","checked":true}`))
	if err != nil {
		t.Fatal(err)
	}
	expected := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(`{"checked":true,"purpose":"日本語"}`)))
	if result.ContentDigest != expected || result.TrustClass != "agent_asserted" {
		t.Fatal("exact document binding missing")
	}
}
func TestTaskReferenceMalformedBoundedInputFailsBeforeCredentialOrNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer server.Close()
	client, err := New(Options{Endpoint: server.URL, Credential: func(context.Context) (string, error) { calls.Add(1); return "test-secret", nil }})
	if err != nil {
		t.Fatal(err)
	}
	for _, doc := range [][]byte{[]byte(`[]`), []byte(`{"x":1,"x":2}`), {0xff}, []byte(`{"x":"` + strings.Repeat("x", 32769) + `"}`)} {
		if _, err := client.RegisterTaskReference(context.Background(), "action-1", "task-1", doc); err == nil {
			t.Fatal("malformed input accepted")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid input reached credentials/network")
	}
}
func taskRefusal(t *testing.T, action string, alter func(map[string]string)) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		result := taskResult(t, body, action)
		alter(result)
		_ = json.NewEncoder(w).Encode(result)
	}))
	defer server.Close()
	if _, err := testClient(t, server, nil).RegisterTaskReference(context.Background(), "action-1", "task-1", json.RawMessage(`{"checked":true}`)); err == nil {
		t.Fatal("substituted task result accepted")
	}
}
func TestTaskReferenceWrongDigestIsRefused(t *testing.T) {
	taskRefusal(t, "action-1", func(r map[string]string) { r["content_digest"] = "sha256:" + strings.Repeat("f", 64) })
}
func TestTaskReferenceWrongActionBindingIsRefused(t *testing.T) {
	taskRefusal(t, "other-action", func(map[string]string) {})
}
func TestTaskReferenceTrustUpgradeAndExtraFieldsAreRefused(t *testing.T) {
	taskRefusal(t, "action-1", func(r map[string]string) { r["trust_class"] = "third_party_signed" })
	taskRefusal(t, "action-1", func(r map[string]string) { r["allow"] = "true" })
}
func TestTaskReferenceAmbiguousMutationIsNotReplayed(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = connection.Close()
	}))
	defer server.Close()
	if _, err := testClient(t, server, nil).RegisterTaskReference(context.Background(), "action-1", "task-1", json.RawMessage(`{"checked":true}`)); err == nil {
		t.Fatal("ambiguous write accepted")
	}
	if calls.Load() != 1 {
		t.Fatal("ambiguous write replayed")
	}
}
func TestTaskReferenceCapturesBytesBeforeCredentialCallback(t *testing.T) {
	doc := json.RawMessage(`{"checked":true}`)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), `"checked":true`) {
			t.Error("caller mutation changed captured document")
		}
		_ = json.NewEncoder(w).Encode(taskResult(t, body, "action-1"))
	}))
	defer server.Close()
	client, err := New(Options{Endpoint: server.URL, Credential: func(context.Context) (string, error) {
		for n := range doc {
			doc[n] = ' '
		}
		return "test-secret", nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.RegisterTaskReference(context.Background(), "action-1", "task-1", doc); err != nil {
		t.Fatal(err)
	}
}
