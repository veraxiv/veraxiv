package veraxiv

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func applicationSecretFixture(t *testing.T) (json.RawMessage, map[string]any) {
	t.Helper()
	raw, err := os.ReadFile("testdata/application-secret-normalization.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Request  json.RawMessage
		Response map[string]any
	}
	if json.Unmarshal(raw, &fixture) != nil {
		t.Fatal("fixture decode")
	}
	return fixture.Request, fixture.Response
}
func TestApplicationSecretNormalizationExactHTTPBindings(t *testing.T) {
	input, response := applicationSecretFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/actions/normalize/native-application-secret-read" || r.Header.Get("Authorization") != "Bearer test-secret" {
			t.Error("wrong workload route or credential")
		}
		raw, _ := io.ReadAll(r.Body)
		var expected, actual any
		_ = json.Unmarshal(input, &expected)
		_ = json.Unmarshal(raw, &actual)
		a, _ := json.Marshal(expected)
		b, _ := json.Marshal(actual)
		if string(a) != string(b) {
			t.Error("normalization input changed")
		}
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()
	proposal, err := testClient(t, server, nil).NormalizeApplicationSecret(context.Background(), input)
	if err != nil || len(proposal) == 0 {
		t.Fatal(err)
	}
}
func TestApplicationSecretNormalizationInputRefusesBeforeCredentials(t *testing.T) {
	var calls atomic.Int32
	client, _ := New(Options{Endpoint: "http://127.0.0.1:1", Credential: func(context.Context) (string, error) { calls.Add(1); return "test-secret", nil }})
	for _, raw := range []string{`{}`, `{"native_request":{},"native_request":{}}`, strings.Repeat(" ", 32769)} {
		if _, err := client.NormalizeApplicationSecret(context.Background(), json.RawMessage(raw)); err == nil {
			t.Fatal("invalid input accepted")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid request reached credentials")
	}
}
func TestApplicationSecretNormalizationChangedDesiredImageRefuses(t *testing.T) {
	input, response := applicationSecretFixture(t)
	response["proposal"].(map[string]any)["parameters"].(map[string]any)["purpose"] = "sha256:" + strings.Repeat("c", 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(response) }))
	defer server.Close()
	if _, err := testClient(t, server, nil).NormalizeApplicationSecret(context.Background(), input); err == nil {
		t.Fatal("changed image accepted")
	}
}
func TestApplicationSecretNormalizationEachImmutableReferenceRefusesSubstitution(t *testing.T) {
	for _, field := range []string{"delegation_chain", "task_refs", "artifact_refs", "context_refs"} {
		t.Run(field, func(t *testing.T) {
			input, response := applicationSecretFixture(t)
			response["proposal"].(map[string]any)[field] = []any{map[string]any{"id": "other", "digest": "sha256:" + strings.Repeat("c", 64)}}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(response) }))
			defer server.Close()
			if _, err := testClient(t, server, nil).NormalizeApplicationSecret(context.Background(), input); err == nil {
				t.Fatal("substituted reference accepted")
			}
		})
	}
}
func TestApplicationSecretNormalizationCapturesInputBeforeCredentialCallback(t *testing.T) {
	input, response := applicationSecretFixture(t)
	original := append([]byte(nil), input...)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var a, b any
		_ = json.Unmarshal(original, &a)
		_ = json.Unmarshal(raw, &b)
		aa, _ := json.Marshal(a)
		bb, _ := json.Marshal(b)
		if string(aa) != string(bb) {
			t.Error("callback mutated captured input")
		}
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()
	client, _ := New(Options{Endpoint: server.URL, Credential: func(context.Context) (string, error) {
		for i := range input {
			input[i] = 'x'
		}
		return "test-secret", nil
	}})
	if _, err := client.NormalizeApplicationSecret(context.Background(), input); err != nil {
		t.Fatal(err)
	}
}
func TestApplicationSecretNormalizationDuplicateResponseAndOutageNeverRetryPOST(t *testing.T) {
	for _, mode := range []string{"duplicate", "outage"} {
		t.Run(mode, func(t *testing.T) {
			input, _ := applicationSecretFixture(t)
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if mode == "outage" {
					w.WriteHeader(503)
				}
				_, _ = w.Write([]byte(`{"schema_version":"1.0","schema_version":"1.0","proposal":{}}`))
			}))
			defer server.Close()
			if _, err := testClient(t, server, nil).NormalizeApplicationSecret(context.Background(), input); err == nil || calls.Load() != 1 {
				t.Fatal("bad response accepted or POST repeated")
			}
		})
	}
}
