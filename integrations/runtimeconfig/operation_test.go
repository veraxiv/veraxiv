package runtimeconfig

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func operationFixture(t *testing.T) (*Telemetry, <-chan string) {
	t.Helper()
	records := make(chan string, 128)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		records <- string(raw)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, "{}")
	}))
	t.Cleanup(server.Close)
	return exporter(t, server, 128), records
}
func operationRecord(t *testing.T, records <-chan string) string {
	t.Helper()
	select {
	case record := <-records:
		return record
	case <-time.After(time.Second):
		t.Fatal("missing operation span")
		return ""
	}
}
func TestOperationPreservesExactErrorAndExportsOnlyFailure(t *testing.T) {
	telemetry, records := operationFixture(t)
	operation, err := telemetry.Operation("veraxiv-model-worker", "decision.evaluate")
	if err != nil {
		t.Fatal(err)
	}
	private := errors.New("provider-key-private-tenant-private-payload")
	if operation.Run(func() error { return private }) != private {
		t.Fatal("original error changed")
	}
	record := operationRecord(t, records)
	if !strings.Contains(record, `"stringValue":"FAILED"`) || !strings.Contains(record, `"code":2`) {
		t.Fatal("failure not recorded")
	}
	if strings.Contains(record, private.Error()) || strings.Contains(record, "http.response.status_code") {
		t.Fatal("private error or false HTTP semantics emitted")
	}
}
func TestOperationCompletedDoesNotExportCallbackData(t *testing.T) {
	telemetry, records := operationFixture(t)
	operation, _ := telemetry.Operation("veraxiv-model-worker", "advisory.summarize")
	calls := 0
	if operation.Run(func() error { calls++; return nil }) != nil || calls != 1 {
		t.Fatal("callback result changed")
	}
	record := operationRecord(t, records)
	if !strings.Contains(record, "advisory.summarize") || !strings.Contains(record, `"stringValue":"COMPLETED"`) {
		t.Fatal("missing operation completion")
	}
}
func TestOperationPanicStillPropagatesAndRecordsFailure(t *testing.T) {
	telemetry, records := operationFixture(t)
	operation, _ := telemetry.Operation("veraxiv-model-worker", "evidence.review")
	sentinel := &struct{ private string }{"secret-input"}
	func() {
		defer func() {
			if recover() != sentinel {
				t.Fatal("panic replaced or suppressed")
			}
		}()
		_ = operation.Run(func() error { panic(sentinel) })
	}()
	record := operationRecord(t, records)
	if !strings.Contains(record, `"stringValue":"FAILED"`) || strings.Contains(record, "secret-input") {
		t.Fatal("panic failed closed telemetry semantics")
	}
}
func TestOperationDisabledStillPreservesCallbackError(t *testing.T) {
	var telemetry *Telemetry
	operation, err := telemetry.Operation("veraxiv-model-worker", "decision.evaluate")
	if err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("private")
	if operation.Run(func() error { return sentinel }) != sentinel {
		t.Fatal("disabled instrumentation changed callback")
	}
}
func TestOperationRejectsInvalidStartupLabels(t *testing.T) {
	var telemetry *Telemetry
	for _, labels := range [][2]string{{"", "decision.evaluate"}, {"service", "private\nsecret"}, {strings.Repeat("s", 65), "evaluate"}, {"service", "Tenant:arbitrary"}} {
		if _, err := telemetry.Operation(labels[0], labels[1]); err == nil {
			t.Fatal("invalid label admitted")
		}
	}
}
func TestOperationConcurrentCallsRemainIndependentAndBounded(t *testing.T) {
	telemetry, records := operationFixture(t)
	operation, _ := telemetry.Operation("veraxiv-model-worker", "decision.evaluate")
	var wait sync.WaitGroup
	for i := 0; i < 32; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if operation.Run(func() error { return nil }) != nil {
				t.Error("callback changed")
			}
		}()
	}
	wait.Wait()
	waitStats(t, telemetry, 32)
	delivered, dropped := telemetry.Stats()
	if delivered != 32 || dropped != 0 {
		t.Fatal("unexpected local transport loss")
	}
	ids := map[string]bool{}
	for i := 0; i < 32; i++ {
		record := operationRecord(t, records)
		if len(record) > 4096 {
			t.Fatal("unbounded record")
		}
		start := strings.Index(record, `"traceId":"`)
		if start < 0 {
			t.Fatal("missing trace")
		}
		id := record[start+11 : start+43]
		if ids[id] {
			t.Fatal("reused trace")
		}
		ids[id] = true
	}
}
