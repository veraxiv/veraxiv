package runtimeconfig

import (
	"strings"
	"testing"
	"time"
)

func observedFixture() ObservedRPC {
	start := time.Now().Add(-time.Hour).UnixNano()
	return ObservedRPC{TraceID: strings.Repeat("a", 32), SpanID: strings.Repeat("b", 16), StartedAt: start, EndedAt: start + int64(time.Millisecond), Kind: 2, Failed: true}
}
func TestObservedRPCPreservesNativeIDsTimesAndFixedResult(t *testing.T) {
	telemetry, records := operationFixture(t)
	span := observedFixture()
	if telemetry.RecordObservedRPC("veraxiv-identity", "identity.resolve", span) != nil {
		t.Fatal("valid native projection refused")
	}
	record := operationRecord(t, records)
	for _, field := range []string{span.TraceID, span.SpanID, "identity.resolve", "veraxiv.native.spool", "FAILED"} {
		if !strings.Contains(record, field) {
			t.Fatal("native operational identity/result changed")
		}
	}
	if strings.Contains(record, "http.response.status_code") {
		t.Fatal("native projection acquired fictional HTTP status")
	}
}
func TestObservedRPCMalformedIDsTimesAndKindsNeverReachNetwork(t *testing.T) {
	telemetry, records := operationFixture(t)
	for _, mutate := range []func(*ObservedRPC){func(s *ObservedRPC) { s.TraceID = "private-input" }, func(s *ObservedRPC) { s.TraceID = strings.Repeat("0", 32) }, func(s *ObservedRPC) { s.SpanID = strings.Repeat("B", 16) }, func(s *ObservedRPC) { s.StartedAt = 0 }, func(s *ObservedRPC) { s.EndedAt = s.StartedAt - 1 }, func(s *ObservedRPC) { s.EndedAt = s.StartedAt + int64(49*time.Hour) }, func(s *ObservedRPC) { s.Kind = 6 }} {
		span := observedFixture()
		mutate(&span)
		if telemetry.RecordObservedRPC("veraxiv-identity", "identity.resolve", span) == nil {
			t.Fatal("malformed native projection admitted")
		}
	}
	select {
	case <-records:
		t.Fatal("invalid projection exported")
	default:
	}
}
func TestObservedRPCRejectsMetricReplayAndInvalidStartupLabels(t *testing.T) {
	telemetry, records := signalFixture(t, true, false, nil)
	if telemetry.RecordObservedRPC("veraxiv-identity", "identity.resolve", observedFixture()) == nil {
		t.Fatal("historical spans generated live RPC metrics")
	}
	select {
	case <-records:
		t.Fatal("rejected metric replay exported")
	default:
	}
	telemetry2, records2 := operationFixture(t)
	if telemetry2.RecordObservedRPC("private/tenant", "identity.resolve", observedFixture()) == nil {
		t.Fatal("invalid service label admitted")
	}
	select {
	case <-records2:
		t.Fatal("invalid label exported")
	default:
	}
}
func TestObservedRPCOptionalLogKeepsNativeTraceCorrelation(t *testing.T) {
	telemetry, records := signalFixture(t, false, true, nil)
	span := observedFixture()
	span.Failed = false
	if telemetry.RecordObservedRPC("veraxiv-gateway", "action.propose", span) != nil {
		t.Fatal("valid projection refused")
	}
	exports := gatherSignals(t, records, 2)
	trace := signalEntry(t, exports["/v1/traces"].body, "resourceSpans", "scopeSpans", "spans")
	log := signalEntry(t, exports["/v1/logs"].body, "resourceLogs", "scopeLogs", "logRecords")
	if trace["traceId"] != span.TraceID || log["traceId"] != span.TraceID || log["spanId"] != span.SpanID || log["severityText"] != "INFO" {
		t.Fatal("original native/log correlation lost")
	}
}
func TestObservedRPCClosedOrOmittedExporterCannotAssertDelivery(t *testing.T) {
	var disabled *Telemetry
	if disabled.RecordObservedRPC("veraxiv-identity", "identity.resolve", observedFixture()) == nil {
		t.Fatal("disabled exporter accepted replay")
	}
	telemetry, records := operationFixture(t)
	telemetry.Close()
	if telemetry.RecordObservedRPC("veraxiv-identity", "identity.resolve", observedFixture()) != nil {
		t.Fatal("valid optional projection changed after closure")
	}
	delivered, dropped := telemetry.Stats()
	if delivered != 0 || dropped != 1 {
		t.Fatal("closed exporter reported delivery")
	}
	select {
	case <-records:
		t.Fatal("closed exporter performed IO")
	default:
	}
}
