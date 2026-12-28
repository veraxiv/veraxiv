package runtimeconfig

import (
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// ObservedRPC is a lossy public operational projection, never identity,
// execution evidence or authorization. There is intentionally no metadata/body.
type ObservedRPC struct {
	TraceID, SpanID    string
	StartedAt, EndedAt int64
	Kind               int
	Failed             bool
}

func validTraceID(value string, size int) bool {
	if len(value) != size*2 || value != strings.ToLower(value) || strings.Trim(value, "0") == "" {
		return false
	}
	raw, err := hex.DecodeString(value)
	return err == nil && len(raw) == size
}

// RecordObservedRPC preserves native trace identity/time while discarding raw
// attributes/messages. Historical native metrics must not masquerade as live
// RPC rates, so this interface refuses metrics-enabled exporter configuration.
func (t *Telemetry) RecordObservedRPC(service, operation string, span ObservedRPC) error {
	if t == nil || t.metrics || !telemetryName(service) || !telemetryName(operation) || !validTraceID(span.TraceID, 16) || !validTraceID(span.SpanID, 8) || span.StartedAt <= 0 || span.EndedAt < span.StartedAt || span.EndedAt-span.StartedAt > int64(48*time.Hour) || span.Kind < 1 || span.Kind > 5 {
		return errors.New("observed operational span rejected")
	}
	status := 200
	if span.Failed {
		status = 500
	}
	t.recordSpan(service, operation, time.Unix(0, span.StartedAt), time.Unix(0, span.EndedAt), status, false, span.TraceID, span.SpanID, span.Kind, "veraxiv.native.spool")
	return nil
}
