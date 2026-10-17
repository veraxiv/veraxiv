// Optional native spool delivery. No authority, credentials, DB or native RPC.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	contracts "veraxiv.local/contracts-conformance"
	runtimeconfig "veraxiv.local/integrations/runtimeconfig"
)

var unavailable = errors.New("NATIVE_TELEMETRY_EXPORT_UNAVAILABLE")

type configuration struct {
	SchemaVersion    string                                `json:"schema_version"`
	Service          string                                `json:"service"`
	SourcePath       string                                `json:"source_path"`
	CheckpointPath   string                                `json:"checkpoint_path"`
	MaximumRecords   int                                   `json:"maximum_records"`
	RunTimeoutMillis int                                   `json:"run_timeout_millis"`
	Telemetry        *runtimeconfig.TelemetryConfiguration `json:"telemetry"`
}
type checkpoint struct {
	SchemaVersion string `json:"schema_version"`
	Service       string `json:"service"`
	SourcePath    string `json:"source_path"`
	Device        string `json:"device"`
	Inode         string `json:"inode"`
	Offset        string `json:"offset"`
}
type report struct {
	Lines, Spans       int
	Delivered, Dropped uint64
	Offset             int64
	More               bool
}
type bridge struct {
	config    configuration
	path      string
	original  []byte
	telemetry *runtimeconfig.Telemetry
}
type sourceSpec struct {
	scope      string
	operations map[string]bool
}

var sources = map[string]sourceSpec{
	"veraxiv-identity":   {"veraxiv.identity", map[string]bool{"identity.resolve": true}},
	"veraxiv-delegation": {"veraxiv.delegation", map[string]bool{"delegation.validate": true}},
	"veraxiv-gateway":    {"veraxiv.gateway", map[string]bool{"action.propose": true, "policy.evaluate": true, "execution.start": true, "approval.submit": true, "decision.read": true, "action.read": true, "gateway.other": true}},
	"veraxiv-crypto":     {"veraxiv.crypto", map[string]bool{"crypto.canonicalize": true, "crypto.sign": true, "crypto.verify": true}},
}

func privateParent(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return unavailable
	}
	parent := filepath.Dir(path)
	canonical, err := filepath.EvalSymlinks(parent)
	if err != nil || canonical != parent {
		return unavailable
	}
	info, err := os.Lstat(parent)
	if err != nil {
		return unavailable
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm() != 0700 {
		return unavailable
	}
	return nil
}
func privateOpen(path string) (*os.File, os.FileInfo, error) {
	if privateParent(path) != nil {
		return nil, nil, unavailable
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, unavailable
	}
	reject := func() (*os.File, os.FileInfo, error) { file.Close(); return nil, nil, unavailable }
	info, err := file.Stat()
	if err != nil {
		return reject()
	}
	current, err := os.Lstat(path)
	if err != nil {
		return reject()
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 || info.Mode().Perm()&0077 != 0 || !os.SameFile(info, current) || current.Mode()&os.ModeSymlink != 0 {
		return reject()
	}
	return file, info, nil
}
func privateBytes(path string, limit int64) ([]byte, error) {
	file, info, err := privateOpen(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if info.Size() < 1 || info.Size() > limit {
		return nil, unavailable
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, unavailable
	}
	return raw, nil
}
func decodeClosed(raw []byte, target any, fields []string) error {
	canonical, err := contracts.Canonicalize(raw)
	if err != nil {
		return unavailable
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(canonical, &object) != nil || len(object) != len(fields) {
		return unavailable
	}
	for _, field := range fields {
		if _, ok := object[field]; !ok {
			return unavailable
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(canonical))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		return unavailable
	}
	return nil
}
func load(path string) (*bridge, error) {
	raw, err := privateBytes(path, 8192)
	if err != nil {
		return nil, err
	}
	var cfg configuration
	if decodeClosed(raw, &cfg, []string{"schema_version", "service", "source_path", "checkpoint_path", "maximum_records", "run_timeout_millis", "telemetry"}) != nil || cfg.SchemaVersion != "1.0" || cfg.MaximumRecords < 1 || cfg.MaximumRecords > 1000 || cfg.RunTimeoutMillis < 100 || cfg.RunTimeoutMillis > 30000 || cfg.Telemetry == nil || cfg.Telemetry.Metrics {
		return nil, unavailable
	}
	if _, ok := sources[cfg.Service]; !ok || cfg.SourcePath == path || cfg.CheckpointPath == path || cfg.SourcePath == cfg.CheckpointPath || privateParent(cfg.SourcePath) != nil || privateParent(cfg.CheckpointPath) != nil {
		return nil, unavailable
	}
	canonical, err := contracts.Canonicalize(raw)
	if err != nil {
		return nil, unavailable
	}
	telemetry, err := runtimeconfig.NewTelemetry(cfg.Telemetry, os.Getenv("VERAXIV_RUNTIME_MODE") == "LOCAL_SANDBOX")
	if err != nil {
		return nil, unavailable
	}
	return &bridge{config: cfg, path: path, original: canonical, telemetry: telemetry}, nil
}
func lockCheckpoint(path string) (*os.File, error) {
	file, err := os.OpenFile(filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, unavailable
	}
	reject := func() (*os.File, error) { file.Close(); return nil, unavailable }
	info, err := file.Stat()
	if err != nil {
		return reject()
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 || info.Mode().Perm() != 0600 || syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return reject()
	}
	return file, nil
}
func sourceCheckpoint(cfg configuration, info os.FileInfo) (checkpoint, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return checkpoint{}, unavailable
	}
	return checkpoint{"1.0", cfg.Service, cfg.SourcePath, strconv.FormatUint(uint64(stat.Dev), 10), strconv.FormatUint(stat.Ino, 10), "0"}, nil
}
func readCheckpoint(path string, expected checkpoint, size int64) (int64, []byte, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return 0, nil, nil
	}
	raw, err := privateBytes(path, 8192)
	if err != nil {
		return 0, nil, err
	}
	var current checkpoint
	if decodeClosed(raw, &current, []string{"schema_version", "service", "source_path", "device", "inode", "offset"}) != nil {
		return 0, nil, unavailable
	}
	offset, err := strconv.ParseInt(current.Offset, 10, 64)
	if err != nil || offset < 0 || offset > size || strconv.FormatInt(offset, 10) != current.Offset {
		return 0, nil, unavailable
	}
	current.Offset = "0"
	if current != expected {
		return 0, nil, unavailable
	}
	return offset, raw, nil
}

type sourceEnvelope struct {
	Resources []struct {
		Resource *struct {
			Attributes []struct {
				Key   string `json:"key"`
				Value struct {
					StringValue string `json:"stringValue"`
				} `json:"value"`
			} `json:"attributes"`
		} `json:"resource"`
		Scopes []struct {
			Scope struct {
				Name string `json:"name"`
			} `json:"scope"`
			Spans []struct {
				TraceID string `json:"traceId"`
				SpanID  string `json:"spanId"`
				Name    string `json:"name"`
				Kind    int    `json:"kind"`
				Start   string `json:"startTimeUnixNano"`
				End     string `json:"endTimeUnixNano"`
				Status  struct {
					Code int `json:"code"`
				} `json:"status"`
			} `json:"spans"`
		} `json:"scopeSpans"`
	} `json:"resourceSpans"`
}

func (b *bridge) forward(raw []byte) (bool, error) {
	canonical, err := contracts.Canonicalize(raw)
	if err != nil {
		return false, unavailable
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(canonical, &fields) != nil || len(fields) == 0 {
		return false, unavailable
	}
	for field := range fields {
		if field != "resourceSpans" && field != "resourceMetrics" && field != "resourceLogs" && field != "log" {
			return false, unavailable
		}
	}
	if _, ok := fields["resourceSpans"]; !ok {
		return false, nil
	}
	var envelope sourceEnvelope
	if json.Unmarshal(canonical, &envelope) != nil || len(envelope.Resources) != 1 || len(envelope.Resources[0].Scopes) != 1 {
		return false, unavailable
	}
	resource := envelope.Resources[0]
	scope := resource.Scopes[0]
	spec := sources[b.config.Service]
	if scope.Scope.Name != spec.scope || len(scope.Spans) != 1 {
		return false, unavailable
	}
	if resource.Resource != nil {
		seen := false
		for _, attr := range resource.Resource.Attributes {
			if attr.Key == "service.name" {
				if seen || attr.Value.StringValue != b.config.Service {
					return false, unavailable
				}
				seen = true
			}
		}
	}
	span := scope.Spans[0]
	if !spec.operations[span.Name] || (span.Status.Code != 1 && span.Status.Code != 2) {
		return false, unavailable
	}
	start, err := strconv.ParseInt(span.Start, 10, 64)
	if err != nil || strconv.FormatInt(start, 10) != span.Start {
		return false, unavailable
	}
	end, err := strconv.ParseInt(span.End, 10, 64)
	if err != nil || strconv.FormatInt(end, 10) != span.End {
		return false, unavailable
	}
	kind := span.Kind
	if kind == 0 {
		kind = 2
	}
	if b.telemetry.RecordObservedRPC(b.config.Service, span.Name, runtimeconfig.ObservedRPC{TraceID: span.TraceID, SpanID: span.SpanID, StartedAt: start, EndedAt: end, Kind: kind, Failed: span.Status.Code == 2}) != nil {
		return false, unavailable
	}
	return true, nil
}
func (b *bridge) continuity(current checkpoint, previous []byte, sourceInfo os.FileInfo, source *os.File) error {
	raw, err := privateBytes(b.path, 8192)
	if err != nil {
		return err
	}
	canonical, err := contracts.Canonicalize(raw)
	if err != nil || !bytes.Equal(canonical, b.original) {
		return unavailable
	}
	currentSource, pathInfo, err := privateOpen(b.config.SourcePath)
	if err != nil {
		return unavailable
	}
	defer currentSource.Close()
	if !os.SameFile(sourceInfo, pathInfo) {
		return unavailable
	}
	info, err := source.Stat()
	if err != nil {
		return unavailable
	}
	offset, _ := strconv.ParseInt(current.Offset, 10, 64)
	if info.Size() < offset {
		return unavailable
	}
	if previous == nil {
		if _, err := os.Lstat(b.config.CheckpointPath); !errors.Is(err, os.ErrNotExist) {
			return unavailable
		}
	} else {
		raw, err := privateBytes(b.config.CheckpointPath, 8192)
		if err != nil || !bytes.Equal(raw, previous) {
			return unavailable
		}
	}
	if privateParent(b.config.CheckpointPath) != nil {
		return unavailable
	}
	return nil
}
func (b *bridge) save(current checkpoint, previous []byte, sourceInfo os.FileInfo, source *os.File) error {
	if err := b.continuity(current, previous, sourceInfo, source); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(b.config.CheckpointPath), ".native-telemetry-")
	if err != nil {
		return unavailable
	}
	name := file.Name()
	defer os.Remove(name)
	defer file.Close()
	encoded, err := json.Marshal(current)
	if err != nil {
		return unavailable
	}
	if _, err = file.Write(encoded); err != nil || file.Sync() != nil || file.Close() != nil {
		return unavailable
	}
	if err := b.continuity(current, previous, sourceInfo, source); err != nil {
		return err
	}
	if os.Rename(name, b.config.CheckpointPath) != nil {
		return unavailable
	}
	directory, err := os.Open(filepath.Dir(b.config.CheckpointPath))
	if err != nil {
		return unavailable
	}
	defer directory.Close()
	if directory.Sync() != nil {
		return unavailable
	}
	return nil
}
func (b *bridge) run(parent context.Context) (report, error) {
	defer b.telemetry.Close()
	var result report
	lock, err := lockCheckpoint(b.config.CheckpointPath)
	if err != nil {
		return result, err
	}
	defer lock.Close()
	source, info, err := privateOpen(b.config.SourcePath)
	if err != nil {
		return result, err
	}
	defer source.Close()
	checkpoint, err := sourceCheckpoint(b.config, info)
	if err != nil {
		return result, err
	}
	offset, previous, err := readCheckpoint(b.config.CheckpointPath, checkpoint, info.Size())
	if err != nil {
		return result, err
	}
	result.Offset = offset
	ctx, cancel := context.WithTimeout(parent, time.Duration(b.config.RunTimeoutMillis)*time.Millisecond)
	defer cancel()
	reader := bufio.NewReaderSize(io.NewSectionReader(source, offset, info.Size()-offset), 16385)
	for result.Lines < b.config.MaximumRecords {
		if ctx.Err() != nil {
			break
		}
		line, readErr := reader.ReadSlice('\n')
		if readErr == io.EOF {
			break
		}
		if readErr != nil || len(line) > 16385 {
			return result, unavailable
		}
		forwarded, err := b.forward(line[:len(line)-1])
		if err != nil {
			return result, err
		}
		if forwarded {
			result.Spans++
		}
		result.Lines++
		result.Offset += int64(len(line))
	}
	expected := uint64(result.Spans)
	if b.config.Telemetry.Logs {
		expected *= 2
	}
	for {
		delivered, dropped := b.telemetry.Stats()
		if delivered+dropped >= expected {
			break
		}
		select {
		case <-ctx.Done():
			b.telemetry.Close()
		case <-time.After(time.Millisecond):
		}
	}
	b.telemetry.Close()
	result.Delivered, result.Dropped = b.telemetry.Stats()
	result.More = result.Offset < info.Size()
	checkpoint.Offset = strconv.FormatInt(result.Offset, 10)
	if parent.Err() != nil {
		return result, unavailable
	}
	if err := b.save(checkpoint, previous, info, source); err != nil {
		return result, err
	}
	return result, nil
}
func main() {
	if len(os.Args) != 2 {
		_, _ = os.Stderr.WriteString("NATIVE_TELEMETRY_EXPORT_UNAVAILABLE\n")
		os.Exit(1)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	b, err := load(os.Args[1])
	var result report
	if err == nil {
		result, err = b.run(ctx)
	}
	if err != nil {
		_, _ = os.Stderr.WriteString("NATIVE_TELEMETRY_EXPORT_UNAVAILABLE\n")
		os.Exit(1)
	}
	status := "NATIVE_TELEMETRY_EXPORT_COMPLETE"
	if result.Dropped > 0 {
		status = "NATIVE_TELEMETRY_EXPORT_PARTIAL"
	}
	_, _ = os.Stdout.WriteString(status + " lines=" + strconv.Itoa(result.Lines) + " spans=" + strconv.Itoa(result.Spans) + " delivered=" + strconv.FormatUint(result.Delivered, 10) + " dropped=" + strconv.FormatUint(result.Dropped, 10) + " offset=" + strconv.FormatInt(result.Offset, 10) + " more=" + strconv.FormatBool(result.More) + "; AUTHORITY_NONE\n")
	if result.Dropped > 0 {
		os.Exit(2)
	}
}
