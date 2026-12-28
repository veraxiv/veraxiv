package runtimeconfig

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type exportedSignal struct {
	path string
	body map[string]any
	raw  string
}

func signalFixture(t *testing.T, metrics, logs bool, reply func(http.ResponseWriter, *http.Request)) (*Telemetry, <-chan exportedSignal) {
	t.Helper()
	records := make(chan exportedSignal, 32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		if json.Unmarshal(raw, &body) != nil {
			t.Error("invalid OTLP JSON")
		}
		records <- exportedSignal{r.URL.Path, body, string(raw)}
		w.Header().Set("Content-Type", "application/json")
		if reply != nil {
			reply(w, r)
		} else {
			_, _ = io.WriteString(w, "{}")
		}
	}))
	t.Cleanup(server.Close)
	telemetry, err := NewTelemetry(&TelemetryConfiguration{Endpoint: server.URL + "/v1/traces", TimeoutMillis: 100, QueueCapacity: 16, Metrics: metrics, Logs: logs}, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(telemetry.Close)
	return telemetry, records
}
func gatherSignals(t *testing.T, records <-chan exportedSignal, count int) map[string]exportedSignal {
	t.Helper()
	result := map[string]exportedSignal{}
	for i := 0; i < count; i++ {
		select {
		case record := <-records:
			if _, ok := result[record.path]; ok {
				t.Fatal("duplicate signal export")
			}
			if len(record.raw) > 4096 {
				t.Fatal("unbounded export")
			}
			result[record.path] = record
		case <-time.After(time.Second):
			t.Fatal("missing signal export")
		}
	}
	return result
}
func signalArray(t *testing.T, value any) []any {
	t.Helper()
	items, ok := value.([]any)
	if !ok || len(items) == 0 {
		t.Fatal("missing signal array")
	}
	return items
}
func signalObject(t *testing.T, value any) map[string]any {
	t.Helper()
	object, ok := value.(map[string]any)
	if !ok {
		t.Fatal("missing signal object")
	}
	return object
}
func signalEntry(t *testing.T, body map[string]any, resource, scope, entries string) map[string]any {
	t.Helper()
	r := signalObject(t, signalArray(t, body[resource])[0])
	s := signalObject(t, signalArray(t, r[scope])[0])
	return signalObject(t, signalArray(t, s[entries])[0])
}
func TestTelemetryAllSignalsUseFixedLabelsAndCorrelateLogsWithoutPrivateData(t *testing.T) {
	telemetry, records := signalFixture(t, true, true, nil)
	requestSpan(t, telemetry)
	exports := gatherSignals(t, records, 3)
	trace := signalEntry(t, exports["/v1/traces"].body, "resourceSpans", "scopeSpans", "spans")
	log := signalEntry(t, exports["/v1/logs"].body, "resourceLogs", "scopeLogs", "logRecords")
	if trace["traceId"] != log["traceId"] || trace["spanId"] != log["spanId"] {
		t.Fatal("trace/log correlation lost")
	}
	if log["severityNumber"] != float64(17) {
		t.Fatal("failure log severity lost")
	}
	for _, record := range exports {
		for _, private := range []string{"private response", "private SQL", "access token", "do-not-export", "attacker-controlled", "tenant_id", "authorization"} {
			if strings.Contains(record.raw, private) {
				t.Fatal("private material exported")
			}
		}
	}
	metrics := exports["/v1/metrics"].raw
	for _, forbidden := range []string{"traceId", "spanId", "request_id", "tenant", "action_id"} {
		if strings.Contains(metrics, forbidden) {
			t.Fatal("metric cardinality leaked")
		}
	}
	waitStats(t, telemetry, 3)
	delivered, dropped := telemetry.Stats()
	if delivered != 3 || dropped != 0 {
		t.Fatal("all signals not accepted")
	}
}
func TestTelemetryMetricsHaveCumulativeCountAndConsistentDurationHistogram(t *testing.T) {
	telemetry, records := signalFixture(t, true, false, nil)
	operation, _ := telemetry.Operation("veraxiv-model-worker", "decision.evaluate")
	_ = operation.Run(func() error { time.Sleep(time.Millisecond); return nil })
	exports := gatherSignals(t, records, 2)
	calls := signalEntry(t, exports["/v1/metrics"].body, "resourceMetrics", "scopeMetrics", "metrics")
	sum := signalObject(t, calls["sum"])
	if sum["aggregationTemporality"] != float64(2) || sum["isMonotonic"] != true {
		t.Fatal("incorrect cumulative counter")
	}
	point := signalObject(t, signalArray(t, sum["dataPoints"])[0])
	if point["asInt"] != "1" {
		t.Fatal("wrong RPC count")
	}
	resources := signalObject(t, signalArray(t, exports["/v1/metrics"].body["resourceMetrics"])[0])
	scope := signalObject(t, signalArray(t, resources["scopeMetrics"])[0])
	metrics := signalArray(t, scope["metrics"])
	histogram := signalObject(t, signalObject(t, metrics[1])["histogram"])
	point = signalObject(t, signalArray(t, histogram["dataPoints"])[0])
	if point["count"] != "1" || point["sum"].(float64) < 0 {
		t.Fatal("invalid histogram duration")
	}
	buckets := signalArray(t, point["bucketCounts"])
	bounds := signalArray(t, point["explicitBounds"])
	if len(buckets) != len(bounds)+1 {
		t.Fatal("invalid histogram shape")
	}
	ones := 0
	for _, v := range buckets {
		if v == "1" {
			ones++
		} else if v != "0" {
			t.Fatal("invalid bucket")
		}
	}
	if ones != 1 {
		t.Fatal("histogram count disagrees")
	}
	if strings.Contains(exports["/v1/metrics"].raw, "http.response.status_code") {
		t.Fatal("non-HTTP operation got HTTP label")
	}
}
func TestTelemetryDefaultConfigurationStillEmitsOnlyTraces(t *testing.T) {
	telemetry, records := signalFixture(t, false, false, nil)
	requestSpan(t, telemetry)
	exports := gatherSignals(t, records, 1)
	if _, ok := exports["/v1/traces"]; !ok {
		t.Fatal("default trace omitted")
	}
	select {
	case <-records:
		t.Fatal("new signals enabled without configuration")
	case <-time.After(100 * time.Millisecond):
	}
}
func TestTelemetryLogsCanBeEnabledWithoutMetrics(t *testing.T) {
	telemetry, records := signalFixture(t, false, true, nil)
	operation, _ := telemetry.Operation("veraxiv-model-worker", "model.health.probe")
	_ = operation.Run(func() error { return nil })
	exports := gatherSignals(t, records, 2)
	log := signalEntry(t, exports["/v1/logs"].body, "resourceLogs", "scopeLogs", "logRecords")
	if log["severityText"] != "INFO" || log["severityNumber"] != float64(9) {
		t.Fatal("completed operation log severity changed")
	}
	if _, ok := exports["/v1/metrics"]; ok {
		t.Fatal("metrics enabled implicitly")
	}
}
func TestTelemetryPartialMetricReplyIsDroppedWithoutRetryingOtherSignals(t *testing.T) {
	var calls atomic.Int32
	telemetry, records := signalFixture(t, true, true, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/v1/metrics" {
			_, _ = io.WriteString(w, `{"partialSuccess":{"rejectedDataPoints":"1","errorMessage":"private-diagnostic"}}`)
		} else {
			_, _ = io.WriteString(w, "{}")
		}
	})
	requestSpan(t, telemetry)
	_ = gatherSignals(t, records, 3)
	waitStats(t, telemetry, 3)
	delivered, dropped := telemetry.Stats()
	if delivered != 2 || dropped != 1 || calls.Load() != 3 {
		t.Fatal("partial signal accepted or retried")
	}
}
func TestTelemetryClosedExporterCountsAllOptionalSignalDropsAndPreservesCallback(t *testing.T) {
	telemetry, records := signalFixture(t, true, true, nil)
	telemetry.Close()
	operation, _ := telemetry.Operation("veraxiv-model-worker", "decision.evaluate")
	calls := 0
	if operation.Run(func() error { calls++; return nil }) != nil || calls != 1 {
		t.Fatal("closed telemetry altered callback")
	}
	delivered, dropped := telemetry.Stats()
	if delivered != 0 || dropped != 3 {
		t.Fatal("drops not counted per signal record")
	}
	select {
	case <-records:
		t.Fatal("closed exporter performed network call")
	default:
	}
}

func TestTelemetryOverlappingCallsHaveOrderedCumulativeMetricSnapshots(t *testing.T) {
	telemetry, records := signalFixture(t, true, false, nil)
	operation, _ := telemetry.Operation("veraxiv-model-worker", "decision.evaluate")
	var wait sync.WaitGroup
	for i := 0; i < 8; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_ = operation.Run(func() error { time.Sleep(time.Millisecond); return nil })
		}()
	}
	wait.Wait()
	waitStats(t, telemetry, 16)
	metrics := 0
	start := ""
	for i := 0; i < 16; i++ {
		select {
		case record := <-records:
			if record.path != "/v1/metrics" {
				continue
			}
			metrics++
			counter := signalEntry(t, record.body, "resourceMetrics", "scopeMetrics", "metrics")
			sum := signalObject(t, counter["sum"])
			point := signalObject(t, signalArray(t, sum["dataPoints"])[0])
			if point["asInt"] != strconv.Itoa(metrics) {
				t.Fatal("cumulative snapshots reordered or lost calls")
			}
			if start == "" {
				start = point["startTimeUnixNano"].(string)
			} else if start != point["startTimeUnixNano"] {
				t.Fatal("cumulative start changed")
			}
		case <-time.After(time.Second):
			t.Fatal("missing concurrent snapshot")
		}
	}
	if metrics != 8 {
		t.Fatal("missing cumulative snapshots")
	}
}
func TestTelemetryMetricSeriesStateHasIndependentMemoryBound(t *testing.T) {
	telemetry, _ := signalFixture(t, true, false, nil)
	telemetry.Close()
	for i := 0; i < 160; i++ {
		operation, _ := telemetry.Operation("service", "operation."+strconv.Itoa(i))
		_ = operation.Run(func() error { return nil })
	}
	if len(telemetry.metricSeries) != 128 {
		t.Fatal("metric state is not capped independently of queue")
	}
}
