package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	runtimeconfig "veraxiv.local/integrations/runtimeconfig"
)

// Synthetic compact JWT bytes exercise broker transport/pins/replay only.
// Native original-signature and registry admission remain separate boundaries.
func telemetryBroker(t *testing.T, status int) (*broker, string, *atomic.Int32) {
	t.Helper()
	b := testBroker()
	calls := &atomic.Int32{}
	var token string
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		username, password, authenticated := r.BasicAuth()
		if !authenticated || username != "worker" || password != "private-client-secret" || r.Method != "POST" || r.URL.Path != "/token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status != 200 {
			_, _ = io.WriteString(w, `{"error":"private-provider-diagnostic"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": token, "token_type": "Bearer"})
	}))
	t.Cleanup(origin.Close)
	secret := filepath.Join(t.TempDir(), "client-secret")
	if os.WriteFile(secret, []byte("private-client-secret"), 0600) != nil {
		t.Fatal("private fixture unavailable")
	}
	b.config.Issuer = origin.URL + "/issuer"
	b.config.TokenEndpoint = origin.URL + "/token"
	b.config.ClientSecretFile = secret
	b.client = origin.Client()
	b.client.Timeout = time.Second
	token = testToken(b, nil)
	return b, token, calls
}
func brokerExporter(t *testing.T) (*runtimeconfig.Telemetry, <-chan string) {
	t.Helper()
	records := make(chan string, 4)
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		records <- string(raw)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{}")
	}))
	t.Cleanup(collector.Close)
	telemetry, err := runtimeconfig.NewTelemetry(&runtimeconfig.TelemetryConfiguration{Endpoint: collector.URL + "/v1/traces", TimeoutMillis: 100, QueueCapacity: 4}, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(telemetry.Close)
	return telemetry, records
}
func brokerRecord(t *testing.T, records <-chan string, token, result string) {
	t.Helper()
	select {
	case record := <-records:
		for _, expected := range []string{"veraxiv-assertion-broker", "workload.assertion.exchange", result} {
			if !strings.Contains(record, expected) {
				t.Fatal("missing fixed operation/result")
			}
		}
		for _, private := range []string{token, "private-client-secret", "private-provider-diagnostic", "original-subject", "native-identity", "run-1", "worker", "access_token", "assertion", "audience"} {
			// The fixed operation/service vocabulary contains assertion; match only
			// raw field keys for that word rather than rejecting its static label.
			if private == "assertion" {
				private = `"assertion"`
			}
			if strings.Contains(record, private) {
				t.Fatal("private identity/credential/proof exported")
			}
		}
	case <-time.After(time.Second):
		t.Fatal("missing broker span")
	}
}
func TestBrokerTelemetryPreservesOriginalBytesWithoutExportingCredentials(t *testing.T) {
	b, token, calls := telemetryBroker(t, 200)
	telemetry, records := brokerExporter(t)
	if b.instrument(telemetry) != nil {
		t.Fatal("instrumentation failed")
	}
	result, err := b.exchange(context.Background())
	defer clear(result)
	if err != nil || string(result) != token || calls.Load() != 1 {
		t.Fatal("original assertion changed")
	}
	brokerRecord(t, records, token, "COMPLETED")
}
func TestBrokerTelemetryReplayRemainsRefusedAndFailureIsOpaque(t *testing.T) {
	b, token, calls := telemetryBroker(t, 200)
	telemetry, records := brokerExporter(t)
	_ = b.instrument(telemetry)
	result, err := b.exchange(context.Background())
	clear(result)
	if err != nil {
		t.Fatal(err)
	}
	brokerRecord(t, records, token, "COMPLETED")
	result, err = b.exchange(context.Background())
	clear(result)
	if err == nil || len(result) != 0 || calls.Load() != 2 {
		t.Fatal("replayed original assertion delivered twice")
	}
	brokerRecord(t, records, token, "FAILED")
}
func TestBrokerTelemetryProviderFailureNeverProducesAssertionOrDiagnostic(t *testing.T) {
	b, token, _ := telemetryBroker(t, 503)
	telemetry, records := brokerExporter(t)
	_ = b.instrument(telemetry)
	result, err := b.exchange(context.Background())
	if err == nil || len(result) != 0 {
		t.Fatal("provider failure produced proof")
	}
	brokerRecord(t, records, token, "FAILED")
}
func TestBrokerTelemetryCollectorOutageCannotChangeOriginalProof(t *testing.T) {
	b, token, _ := telemetryBroker(t, 200)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "http://" + listener.Addr().String() + "/v1/traces"
	_ = listener.Close()
	telemetry, err := runtimeconfig.NewTelemetry(&runtimeconfig.TelemetryConfiguration{Endpoint: endpoint, TimeoutMillis: 100, QueueCapacity: 1}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer telemetry.Close()
	_ = b.instrument(telemetry)
	result, err := b.exchange(context.Background())
	defer clear(result)
	if err != nil || string(result) != token {
		t.Fatal("optional collector altered proof transport")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		delivered, dropped := telemetry.Stats()
		if dropped == 1 && delivered == 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("outage not counted")
}
func TestBrokerTelemetryOmissionPreservesOriginalExchange(t *testing.T) {
	b, token, _ := telemetryBroker(t, 200)
	if b.instrument(nil) != nil {
		t.Fatal("disabled telemetry rejected")
	}
	result, err := b.exchange(context.Background())
	defer clear(result)
	if err != nil || string(result) != token {
		t.Fatal("omission changed exchange")
	}
}
func TestBrokerTelemetryPlaintextRequiresExplicitLocalProcessMode(t *testing.T) {
	cfg := configuration{Telemetry: &runtimeconfig.TelemetryConfiguration{Endpoint: "http://127.0.0.1:4318/v1/traces", TimeoutMillis: 100, QueueCapacity: 1}}
	for _, mode := range []string{"HOSTED_MANAGED", "CUSTOMER_PRIVATE", ""} {
		t.Setenv("VERAXIV_RUNTIME_MODE", mode)
		telemetry, err := configuredTelemetry(cfg)
		if telemetry != nil {
			telemetry.Close()
		}
		if err == nil {
			t.Fatal("nonlocal plaintext admitted")
		}
	}
	t.Setenv("VERAXIV_RUNTIME_MODE", "LOCAL_SANDBOX")
	telemetry, err := configuredTelemetry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	telemetry.Close()
}
