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

func postgresFixture(t *testing.T) (json.RawMessage, map[string]any) {
	t.Helper()
	raw, err := os.ReadFile("testdata/postgres-normalization.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Request  json.RawMessage
		Response map[string]any
	}
	if json.Unmarshal(raw, &fixture) != nil {
		t.Fatal("invalid fixture")
	}
	return fixture.Request, fixture.Response
}
func TestPostgresNormalizationExactHTTPAndOwnedInput(t *testing.T) {
	input, response := postgresFixture(t)
	expected := append([]byte(nil), input...)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/actions/normalize/postgres-destructive-sql" || r.Header.Get("Authorization") != "Bearer test-secret" {
			t.Error("wrong original workload route")
		}
		raw, _ := io.ReadAll(r.Body)
		var actual, wanted any
		_ = json.Unmarshal(raw, &actual)
		_ = json.Unmarshal(expected, &wanted)
		a, _ := json.Marshal(actual)
		b, _ := json.Marshal(wanted)
		if string(a) != string(b) {
			t.Error("caller mutation changed outbound input")
		}
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer server.Close()
	client, err := New(Options{Endpoint: server.URL, Credential: func(context.Context) (string, error) {
		for i := range input {
			input[i] = 'x'
		}
		return "test-secret", nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := client.NormalizePostgres(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	_ = json.Unmarshal(result, &p)
	if p["normalizer_id"] != "postgres-destructive-sql" {
		t.Fatal("wrong proposal")
	}
}
func TestPostgresNormalizationMalformedInputBeforeCredentials(t *testing.T) {
	input, _ := postgresFixture(t)
	var request map[string]any
	_ = json.Unmarshal(input, &request)
	var credentials atomic.Int32
	client, err := New(Options{Endpoint: "http://127.0.0.1:1", Credential: func(context.Context) (string, error) { credentials.Add(1); return "test-secret", nil }})
	if err != nil {
		t.Fatal(err)
	}
	variants := []json.RawMessage{json.RawMessage(`{}`), json.RawMessage(`{"idempotency_key":"one","idempotency_key":"two"}`)}
	for _, change := range []func(map[string]any){func(v map[string]any) { v["tenant_id"] = "forged" }, func(v map[string]any) { v["native_request"] = map[string]any{"sql": "x", "password": "forbidden"} }, func(v map[string]any) { v["native_request"] = map[string]any{"sql": strings.Repeat("界", 6000)} }, func(v map[string]any) {
		v["delegation_chain"] = []any{map[string]any{"id": "grant", "digest": []string{"sha256:" + strings.Repeat("a", 64)}}}
	}} {
		var v map[string]any
		_ = json.Unmarshal(input, &v)
		change(v)
		raw, _ := json.Marshal(v)
		variants = append(variants, raw)
	}
	for _, value := range variants {
		if _, err := client.NormalizePostgres(context.Background(), value); err == nil {
			t.Fatal("malformed input accepted")
		}
	}
	if credentials.Load() != 0 {
		t.Fatal("invalid input reached credential provider")
	}
}
func TestPostgresNormalizationAllSubmittedBindingSubstitutionsRefuse(t *testing.T) {
	for _, field := range []string{"request_digest", "idempotency_key", "delegation_chain", "task_refs", "artifact_refs", "context_refs"} {
		t.Run(field, func(t *testing.T) {
			input, response := postgresFixture(t)
			p := response["proposal"].(map[string]any)
			if field == "request_digest" {
				p["parameters"].(map[string]any)[field] = "sha256:" + strings.Repeat("b", 64)
			} else if field == "idempotency_key" {
				p[field] = "changed-key"
			} else {
				p[field] = []any{map[string]any{"id": "changed-ref", "digest": "sha256:" + strings.Repeat("a", 64)}}
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(response) }))
			defer server.Close()
			if _, err := testClient(t, server, nil).NormalizePostgres(context.Background(), input); err == nil {
				t.Fatal("substituted binding accepted")
			}
		})
	}
}
func TestPostgresNormalizationMalformedResponseRefuses(t *testing.T) {
	input, response := postgresFixture(t)
	valid, _ := json.Marshal(response)
	for _, raw := range []string{`{"schema_version":"1.0","proposal":{},"proposal":{}}`, strings.Replace(string(valid), `"schema_version":"1.0"`, `"tenant_id":"forged","schema_version":"1.0"`, 1), `not-json`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(raw)) }))
		if _, err := testClient(t, server, nil).NormalizePostgres(context.Background(), input); err == nil {
			t.Error("malformed response accepted")
		}
		server.Close()
	}
}
func TestPostgresNormalizationPostFailureNeverRetries(t *testing.T) {
	input, _ := postgresFixture(t)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(503)
		_, _ = w.Write([]byte(`{"error":"unavailable"}`))
	}))
	defer server.Close()
	if _, err := testClient(t, server, nil).NormalizePostgres(context.Background(), input); err == nil || calls.Load() != 1 {
		t.Fatal("POST failure accepted or retried")
	}
}
