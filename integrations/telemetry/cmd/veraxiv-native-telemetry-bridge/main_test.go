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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	runtimeconfig "veraxiv.local/integrations/runtimeconfig"
)

type fixture struct {
	directory, path string
	config          configuration
	records         chan string
	calls           atomic.Int32
	server          *httptest.Server
}

func nativeRow(service, operation, id string) map[string]any {
	spec := sources[service]
	start := time.Now().Add(-time.Minute).UnixNano()
	span := map[string]any{"traceId": strings.Repeat(id, 32), "spanId": strings.Repeat("b", 16), "name": operation, "kind": 2, "startTimeUnixNano": strconv.FormatInt(start, 10), "endTimeUnixNano": strconv.FormatInt(start+1000000, 10), "attributes": []any{map[string]any{"key": "tenant_id", "value": map[string]string{"stringValue": "private-tenant"}}, map[string]any{"key": "token", "value": map[string]string{"stringValue": "private-JWT"}}}, "status": map[string]int{"code": 1}}
	return map[string]any{"resourceSpans": []any{map[string]any{"scopeSpans": []any{map[string]any{"scope": map[string]string{"name": spec.scope}, "spans": []any{span}}}}}, "log": map[string]string{"message": "private-provider-error", "request_id": "private-request"}}
}
func encoded(value any) []byte { raw, _ := json.Marshal(value); return append(raw, '\n') }
func newFixture(t *testing.T, handler func(http.ResponseWriter, *http.Request)) *fixture {
	t.Helper()
	t.Setenv("VERAXIV_RUNTIME_MODE", "LOCAL_SANDBOX")
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(directory, 0700)
	f := &fixture{directory: directory, path: filepath.Join(directory, "bridge.json"), records: make(chan string, 32)}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		raw, _ := io.ReadAll(r.Body)
		f.records <- string(raw)
		w.Header().Set("Content-Type", "application/json")
		if handler != nil {
			handler(w, r)
		} else {
			_, _ = io.WriteString(w, "{}")
		}
	}))
	t.Cleanup(f.server.Close)
	f.config = configuration{SchemaVersion: "1.0", Service: "veraxiv-identity", SourcePath: filepath.Join(directory, "native.jsonl"), CheckpointPath: filepath.Join(directory, "checkpoint.json"), MaximumRecords: 100, RunTimeoutMillis: 3000, Telemetry: &runtimeconfig.TelemetryConfiguration{Endpoint: f.server.URL + "/v1/traces", TimeoutMillis: 100, QueueCapacity: 16, Logs: true}}
	f.write(t)
	f.source(t, encoded(nativeRow("veraxiv-identity", "identity.resolve", "a")))
	return f
}
func (f *fixture) write(t *testing.T) {
	t.Helper()
	raw, _ := json.Marshal(f.config)
	if os.WriteFile(f.path, raw, 0600) != nil {
		t.Fatal("fixture config unavailable")
	}
}
func (f *fixture) source(t *testing.T, raw []byte) {
	t.Helper()
	if os.WriteFile(f.config.SourcePath, raw, 0600) != nil {
		t.Fatal("fixture source unavailable")
	}
}
func (f *fixture) load(t *testing.T) *bridge {
	t.Helper()
	b, err := load(f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.telemetry.Close)
	return b
}
func (f *fixture) run(t *testing.T) report {
	t.Helper()
	result, err := f.load(t).run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return result
}
func (f *fixture) noCheckpoint(t *testing.T) {
	t.Helper()
	if _, err := os.Lstat(f.config.CheckpointPath); !os.IsNotExist(err) {
		t.Fatal("invalid input committed checkpoint")
	}
}
func TestBridgeReconstructsNativeTraceAndLogWithoutPrivateAttributes(t *testing.T) {
	f := newFixture(t, nil)
	original, _ := os.ReadFile(f.config.SourcePath)
	mixed := append(original, encoded(map[string]any{"resourceMetrics": []any{}})...)
	mixed = append(mixed, encoded(map[string]any{"resourceLogs": []any{}})...)
	f.source(t, mixed)
	result := f.run(t)
	if result.Lines != 3 || result.Spans != 1 || result.Delivered != 2 || result.Dropped != 0 || result.More || result.Offset != int64(len(mixed)) {
		t.Fatal("incorrect native delivery/checkpoint report")
	}
	for i := 0; i < 2; i++ {
		record := <-f.records
		for _, secret := range []string{"private-tenant", "private-JWT", "private-provider-error", "private-request", "tenant_id", "request_id"} {
			if strings.Contains(record, secret) {
				t.Fatal("source private context exported")
			}
		}
		if !strings.Contains(record, strings.Repeat("a", 32)) || !strings.Contains(record, "identity.resolve") {
			t.Fatal("original trace identity/operation lost")
		}
	}
	after, _ := os.ReadFile(f.config.SourcePath)
	if string(after) != string(mixed) {
		t.Fatal("bridge mutated native history")
	}
	if _, err := privateBytes(f.config.CheckpointPath, 8192); err != nil {
		t.Fatal("checkpoint is not private")
	}
}
func TestBridgeCheckpointResumesWithoutReexportingEarlierTrace(t *testing.T) {
	f := newFixture(t, nil)
	first := f.run(t)
	appendix := encoded(nativeRow("veraxiv-identity", "identity.resolve", "c"))
	file, err := os.OpenFile(f.config.SourcePath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = file.Write(appendix)
	_ = file.Close()
	second := f.run(t)
	if second.Lines != 1 || second.Spans != 1 || second.Offset != first.Offset+int64(len(appendix)) || f.calls.Load() != 4 {
		t.Fatal("checkpoint did not resume exact prefix")
	}
	var original, newer int
	for i := 0; i < 4; i++ {
		record := <-f.records
		if strings.Contains(record, strings.Repeat("a", 32)) {
			original++
		}
		if strings.Contains(record, strings.Repeat("c", 32)) {
			newer++
		}
	}
	if original != 2 || newer != 2 {
		t.Fatal("prior native span re-exported")
	}
}
func TestBridgeIncompleteTrailingLineWaitsWithoutAdvancing(t *testing.T) {
	f := newFixture(t, nil)
	row := encoded(nativeRow("veraxiv-identity", "identity.resolve", "a"))
	cut := len(row) / 2
	f.source(t, row[:cut])
	first := f.run(t)
	if first.Lines != 0 || first.Offset != 0 || !first.More || f.calls.Load() != 0 {
		t.Fatal("incomplete source line consumed")
	}
	file, _ := os.OpenFile(f.config.SourcePath, os.O_APPEND|os.O_WRONLY, 0)
	_, _ = file.Write(row[cut:])
	_ = file.Close()
	second := f.run(t)
	if second.Spans != 1 || second.Offset != int64(len(row)) {
		t.Fatal("completed source line not resumed")
	}
}
func TestBridgeRotationTruncationAndUnsafeLinksCannotResetCheckpoint(t *testing.T) {
	for _, mode := range []string{"rotation", "truncate", "symlink", "hardlink", "public-source"} {
		f := newFixture(t, nil)
		f.run(t)
		before, _ := os.ReadFile(f.config.CheckpointPath)
		calls := f.calls.Load()
		switch mode {
		case "rotation":
			raw, _ := os.ReadFile(f.config.SourcePath)
			_ = os.Rename(f.config.SourcePath, f.config.SourcePath+".old")
			f.source(t, raw)
		case "truncate":
			_ = os.Truncate(f.config.SourcePath, 0)
		case "symlink":
			_ = os.Remove(f.config.SourcePath)
			_ = os.Symlink(f.path, f.config.SourcePath)
		case "hardlink":
			_ = os.Link(f.config.SourcePath, f.config.SourcePath+".link")
		case "public-source":
			_ = os.Chmod(f.config.SourcePath, 0644)
		}
		if _, err := f.load(t).run(context.Background()); err == nil {
			t.Fatal("changed/unsafe source resumed")
		}
		after, _ := os.ReadFile(f.config.CheckpointPath)
		if string(after) != string(before) || f.calls.Load() != calls {
			t.Fatal("unsafe source changed checkpoint or exported")
		}
	}
}
func TestBridgeMalformedOrForeignSpanCannotBeExported(t *testing.T) {
	cases := [][]byte{[]byte("not-json\n"), []byte("{\"resourceSpans\":[],\"resourceSpans\":[]}\n"), append([]byte(strings.Repeat("x", 16386)), '\n')}
	for _, mode := range []string{"operation", "scope", "identity", "status", "service"} {
		row := nativeRow("veraxiv-identity", "identity.resolve", "a")
		resource := row["resourceSpans"].([]any)[0].(map[string]any)
		scope := resource["scopeSpans"].([]any)[0].(map[string]any)
		span := scope["spans"].([]any)[0].(map[string]any)
		switch mode {
		case "operation":
			span["name"] = "private.operation"
		case "scope":
			scope["scope"] = map[string]string{"name": "foreign-scope"}
		case "identity":
			span["traceId"] = "private-secret"
		case "status":
			span["status"] = map[string]int{"code": 0}
		case "service":
			resource["resource"] = map[string]any{"attributes": []any{map[string]any{"key": "service.name", "value": map[string]string{"stringValue": "veraxiv-gateway"}}}}
		}
		cases = append(cases, encoded(row))
	}
	for _, raw := range cases {
		f := newFixture(t, nil)
		f.source(t, raw)
		if _, err := f.load(t).run(context.Background()); err == nil {
			t.Fatal("malformed/foreign native source admitted")
		}
		f.noCheckpoint(t)
		if f.calls.Load() != 0 {
			t.Fatal("bad native source exported")
		}
	}
}
func TestBridgePageBudgetAndCollectorLossAreExplicitConsumedAttempts(t *testing.T) {
	f := newFixture(t, nil)
	f.config.MaximumRecords = 1
	f.write(t)
	first := encoded(nativeRow("veraxiv-identity", "identity.resolve", "a"))
	f.source(t, append(first, encoded(nativeRow("veraxiv-identity", "identity.resolve", "c"))...))
	result := f.run(t)
	if result.Lines != 1 || result.Offset != int64(len(first)) || !result.More {
		t.Fatal("run exceeded line budget")
	}
	outage := newFixture(t, nil)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	outage.config.Telemetry.Endpoint = "http://" + listener.Addr().String() + "/v1/traces"
	_ = listener.Close()
	outage.write(t)
	lost := outage.run(t)
	if lost.Delivered != 0 || lost.Dropped != 2 || lost.Offset == 0 {
		t.Fatal("optional loss hidden or checkpoint semantics changed")
	}
}
func TestBridgeNonblockingCheckpointLeasePreventsConcurrentExport(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var signal, unblock sync.Once
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		signal.Do(func() { close(entered) })
		<-release
		_, _ = io.WriteString(w, "{}")
	})
	t.Cleanup(func() { unblock.Do(func() { close(release) }) })
	first := f.load(t)
	second := f.load(t)
	done := make(chan error, 1)
	go func() { _, err := first.run(context.Background()); done <- err }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("collector not reached")
	}
	_, err := second.run(context.Background())
	unblock.Do(func() { close(release) })
	if err == nil {
		t.Fatal("concurrent checkpoint writer admitted")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if f.calls.Load() != 2 {
		t.Fatal("concurrent run duplicated export")
	}
}
func TestBridgeClosedConfigRefusesMetricReplayAndNonlocalPlaintext(t *testing.T) {
	f := newFixture(t, nil)
	original := f.config
	for _, mode := range []string{"metrics", "bounds", "service", "alias"} {
		f.config = original
		switch mode {
		case "metrics":
			copy := *original.Telemetry
			copy.Metrics = true
			f.config.Telemetry = &copy
		case "bounds":
			f.config.MaximumRecords = 1001
		case "service":
			f.config.Service = "private-tenant"
		case "alias":
			f.config.CheckpointPath = f.config.SourcePath
		}
		f.write(t)
		if b, err := load(f.path); err == nil {
			b.telemetry.Close()
			t.Fatal("invalid config admitted")
		}
	}
	f.config = original
	f.write(t)
	t.Setenv("VERAXIV_RUNTIME_MODE", "HOSTED_MANAGED")
	if b, err := load(f.path); err == nil {
		b.telemetry.Close()
		t.Fatal("hosted plaintext admitted")
	}
	if f.calls.Load() != 0 {
		t.Fatal("invalid configuration exported")
	}
}

func TestBridgeKnownNativeServiceVocabulariesRemainSeparated(t *testing.T) {
	for service, spec := range sources {
		for operation := range spec.operations {
			f := newFixture(t, nil)
			f.config.Service = service
			f.write(t)
			f.source(t, encoded(nativeRow(service, operation, "a")))
			result := f.run(t)
			if result.Spans != 1 || result.Delivered != 2 {
				t.Fatal("supported native producer projection refused")
			}
		}
	}
}
func TestBridgeConfigurationOrInodeChangeDuringExportCannotCommitCheckpoint(t *testing.T) {
	for _, mode := range []string{"configuration", "inode"} {
		var f *fixture
		var changed sync.Once
		f = newFixture(t, func(w http.ResponseWriter, r *http.Request) {
			changed.Do(func() {
				if mode == "configuration" {
					cfg := f.config
					cfg.MaximumRecords = 1
					raw, _ := json.Marshal(cfg)
					if os.WriteFile(f.path, raw, 0600) != nil {
						t.Error("fixture config update failed")
					}
				} else {
					if os.Rename(f.config.SourcePath, f.config.SourcePath+".old") != nil {
						t.Error("fixture rotation failed")
					}
					raw := encoded(nativeRow("veraxiv-identity", "identity.resolve", "c"))
					if os.WriteFile(f.config.SourcePath, raw, 0600) != nil {
						t.Error("fixture source replacement failed")
					}
				}
			})
			_, _ = io.WriteString(w, "{}")
		})
		if _, err := f.load(t).run(context.Background()); err == nil {
			t.Fatal("changed source/config committed progress")
		}
		f.noCheckpoint(t)
	}
}
func TestBridgeRunDeadlineCancelsOptionalDeliveryAndReportsDrops(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
		}
	})
	f.config.RunTimeoutMillis = 100
	f.config.Telemetry.TimeoutMillis = 2000
	f.write(t)
	started := time.Now()
	result := f.run(t)
	if result.Delivered != 0 || result.Dropped != 2 || result.Offset == 0 || time.Since(started) > time.Second {
		t.Fatal("run budget did not cancel/count optional delivery")
	}
}
