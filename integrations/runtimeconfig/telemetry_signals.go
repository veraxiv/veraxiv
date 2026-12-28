package runtimeconfig

import (
	"strconv"
	"time"
)

type metricAggregate struct {
	count         uint64
	sum, min, max float64
	buckets       [6]uint64
}

// This data is constructed exclusively from fixed startup operation labels,
// trusted clocks and RPC completion. It has no caller/body/error projection.
func (t *Telemetry) recordSignals(service, operation string, start, end time.Time, status int, httpStatus bool, traceID, spanID, scopeName string) {
	if !t.metrics && !t.logs {
		return
	}
	attr := func(key, value string) any {
		return map[string]any{"key": key, "value": map[string]string{"stringValue": value}}
	}
	result := "COMPLETED"
	severity := 9
	severityText := "INFO"
	if status >= 400 {
		result = "FAILED"
		severity = 17
		severityText = "ERROR"
	}
	resource := map[string]any{"attributes": []any{attr("service.name", service)}}
	scope := map[string]string{"name": scopeName}
	labels := []any{attr("operation", operation), attr("result", result)}
	finish := strconv.FormatInt(end.UnixNano(), 10)
	if t.metrics {
		t.recordMetric(service, operation, result, start, end, resource, scope, labels)
	}

	if t.logs {
		attributes := append([]any(nil), labels...)
		if httpStatus {
			attributes = append(attributes, map[string]any{"key": "http.response.status_code", "value": map[string]string{"intValue": strconv.Itoa(status)}})
		}
		record := map[string]any{"timeUnixNano": finish, "observedTimeUnixNano": finish, "severityNumber": severity, "severityText": severityText, "body": map[string]string{"stringValue": operation}, "attributes": attributes, "traceId": traceID, "spanId": spanID}
		t.enqueue("logs", map[string]any{"resourceLogs": []any{map[string]any{"resource": resource, "scopeLogs": []any{map[string]any{"scope": scope, "logRecords": []any{record}}}}}})
	}
}

// Cumulative series preserve totals across dropped snapshots. Serializing the
// snapshot and enqueue keeps each series ordered even when calls overlap.
// The bound applies independently of any caller's startup-label discipline.
func (t *Telemetry) recordMetric(service, operation, result string, start, end time.Time, resource, scope any, labels []any) {
	t.metricMu.Lock()
	defer t.metricMu.Unlock()
	key := service + "/" + operation + "/" + result
	aggregate := t.metricSeries[key]
	if aggregate == nil {
		if len(t.metricSeries) >= 128 {
			t.dropped.Add(1)
			return
		}
		aggregate = &metricAggregate{}
		t.metricSeries[key] = aggregate
	}
	duration := end.Sub(start).Seconds()
	if duration < 0 {
		duration = 0
	}
	bounds := []float64{0.001, 0.01, 0.1, 1, 10}
	bucket := len(bounds)
	for i, bound := range bounds {
		if duration <= bound {
			bucket = i
			break
		}
	}
	aggregate.count++
	aggregate.sum += duration
	aggregate.buckets[bucket]++
	if aggregate.count == 1 || duration < aggregate.min {
		aggregate.min = duration
	}
	if duration > aggregate.max {
		aggregate.max = duration
	}
	buckets := make([]string, len(aggregate.buckets))
	for i, count := range aggregate.buckets {
		buckets[i] = strconv.FormatUint(count, 10)
	}
	begin := strconv.FormatInt(t.metricStart.UnixNano(), 10)
	finish := strconv.FormatInt(time.Now().UnixNano(), 10)
	count := strconv.FormatUint(aggregate.count, 10)
	calls := map[string]any{"name": "veraxiv.rpc.calls", "unit": "{call}", "sum": map[string]any{"aggregationTemporality": 2, "isMonotonic": true, "dataPoints": []any{map[string]any{"attributes": labels, "startTimeUnixNano": begin, "timeUnixNano": finish, "asInt": count}}}}
	latency := map[string]any{"name": "veraxiv.rpc.duration", "unit": "s", "histogram": map[string]any{"aggregationTemporality": 2, "dataPoints": []any{map[string]any{"attributes": labels, "startTimeUnixNano": begin, "timeUnixNano": finish, "count": count, "sum": aggregate.sum, "min": aggregate.min, "max": aggregate.max, "explicitBounds": bounds, "bucketCounts": buckets}}}}
	t.enqueue("metrics", map[string]any{"resourceMetrics": []any{map[string]any{"resource": resource, "scopeMetrics": []any{map[string]any{"scope": scope, "metrics": []any{calls, latency}}}}}})
}
