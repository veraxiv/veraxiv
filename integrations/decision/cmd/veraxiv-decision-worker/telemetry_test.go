package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	runtimeconfig "veraxiv.local/integrations/runtimeconfig"
)

type refusalEvaluator struct {
	calls   int
	failure error
}

func (w *refusalEvaluator) Applied(context.Context) error { w.calls++; return w.failure }
func (w *refusalEvaluator) Evaluate(context.Context, json.RawMessage) (json.RawMessage, error) {
	w.calls++
	return nil, w.failure
}
func (w *refusalEvaluator) Probe(context.Context) (json.RawMessage, error) {
	w.calls++
	return json.RawMessage(`{"recorded":false,"status":"UNKNOWN"}`), w.failure
}
func workerFixture(t *testing.T, mode string) (evaluator, *refusalEvaluator, <-chan string) {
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
	base := &refusalEvaluator{failure: errors.New("private-provider-credential-error")}
	worker, err := instrumentWorker(telemetry, mode, base)
	if err != nil {
		t.Fatal(err)
	}
	return worker, base, records
}
func workerRecord(t *testing.T, records <-chan string, label, result string) {
	t.Helper()
	select {
	case record := <-records:
		if !strings.Contains(record, label) || !strings.Contains(record, result) {
			t.Fatal("wrong operation/result")
		}
		for _, private := range []string{"private-provider-credential-error", "private-input", "tenant_id", "prompt", "ALLOW", "http.response.status_code"} {
			if strings.Contains(record, private) {
				t.Fatal("request/private detail or permission exported")
			}
		}
	case <-time.After(time.Second):
		t.Fatal("missing operation span")
	}
}
func TestDecisionWorkerInstrumentationPreservesEvaluationRefusal(t *testing.T) {
	worker, base, records := workerFixture(t, "decision")
	result, err := worker.Evaluate(context.Background(), json.RawMessage(`{"prompt":"private-input"}`))
	if err != base.failure || result != nil || base.calls != 1 {
		t.Fatal("evaluation authority/result changed")
	}
	workerRecord(t, records, "decision.evaluate", "FAILED")
}
func TestSummaryWorkerInstrumentationUsesSeparateFixedOperation(t *testing.T) {
	worker, base, records := workerFixture(t, "advisory")
	_, err := worker.Evaluate(context.Background(), json.RawMessage(`{"prompt":"private-input"}`))
	if err != base.failure {
		t.Fatal("advisory error changed")
	}
	workerRecord(t, records, "advisory.summarize", "FAILED")
}
func TestEvidenceReviewInstrumentationDoesNotExportEvidence(t *testing.T) {
	worker, base, records := workerFixture(t, "evidence-review")
	_, err := worker.Evaluate(context.Background(), json.RawMessage(`{"tenant_id":"private-input"}`))
	if err != base.failure {
		t.Fatal("review error changed")
	}
	workerRecord(t, records, "evidence.review", "FAILED")
}
func TestModelProbeUnknownRemainsUnknownWithoutFalseAvailability(t *testing.T) {
	worker, base, records := workerFixture(t, "decision")
	base.failure = nil
	result, err := worker.Probe(context.Background())
	if err != nil || string(result) != `{"recorded":false,"status":"UNKNOWN"}` {
		t.Fatal("unknown health upgraded")
	}
	workerRecord(t, records, "model.health.probe", "COMPLETED")
}
func TestModelAppliedRefusalStillRefusesStartup(t *testing.T) {
	worker, base, records := workerFixture(t, "decision")
	if worker.Applied(context.Background()) != base.failure {
		t.Fatal("applied refusal changed")
	}
	workerRecord(t, records, "runtime.configuration.apply", "FAILED")
}
func TestWorkerTelemetryRuntimeTransportAndModeAreClosed(t *testing.T) {
	cfg := configuration{Telemetry: &runtimeconfig.TelemetryConfiguration{Endpoint: "http://127.0.0.1:4318/v1/traces", TimeoutMillis: 100, QueueCapacity: 1}}
	for _, mode := range []string{"HOSTED_MANAGED", "CUSTOMER_PRIVATE", ""} {
		t.Setenv("VERAXIV_RUNTIME_MODE", mode)
		telemetry, err := workerTelemetry(cfg)
		if telemetry != nil {
			telemetry.Close()
		}
		if err == nil {
			t.Fatal("nonlocal plaintext admitted")
		}
	}
	t.Setenv("VERAXIV_RUNTIME_MODE", "LOCAL_SANDBOX")
	telemetry, err := workerTelemetry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	telemetry.Close()
	if _, err := instrumentWorker(nil, "request-selected-mode", &refusalEvaluator{}); err == nil {
		t.Fatal("unknown mode admitted")
	}
}
