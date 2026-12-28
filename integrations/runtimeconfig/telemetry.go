package runtimeconfig

// Optional operational spans never replace protected evidence or authorize work.
import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	contracts "veraxiv.local/contracts-conformance"
)

type TelemetryConfiguration struct {
	Metrics       bool   `json:"metrics,omitempty"`
	Logs          bool   `json:"logs,omitempty"`
	Endpoint      string `json:"endpoint"`
	TimeoutMillis int    `json:"timeout_millis"`
	QueueCapacity int    `json:"queue_capacity"`
}

type telemetryExport struct {
	signal string
	body   []byte
}

type Telemetry struct {
	metricMu     sync.Mutex
	metricSeries map[string]*metricAggregate
	metricStart  time.Time
	metrics      bool
	logs         bool
	endpoint     string
	client       *http.Client
	queue        chan telemetryExport
	ctx          context.Context
	cancel       context.CancelFunc
	done         chan struct{}
	mu           sync.RWMutex
	closed       bool
	dropped      atomic.Uint64
	delivered    atomic.Uint64
}

// NewTelemetry admits one operator-configured OTLP trace destination. HTTP is
// confined to numeric loopback in an explicitly local sandbox. No ambient proxy,
// redirects, retries, request headers, query strings or response diagnostics.
func NewTelemetry(cfg *TelemetryConfiguration, localSandbox bool) (*Telemetry, error) {
	if cfg == nil {
		return nil, nil
	}
	endpoint, err := url.Parse(cfg.Endpoint)
	if err != nil || len(cfg.Endpoint) > 2048 || endpoint.Host == "" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" || endpoint.Path != "/v1/traces" || endpoint.RawPath != "" || endpoint.Opaque != "" || cfg.TimeoutMillis < 10 || cfg.TimeoutMillis > 2000 || cfg.QueueCapacity < 1 || cfg.QueueCapacity > 256 {
		return nil, errors.New("telemetry configuration rejected")
	}
	if port := endpoint.Port(); port != "" {
		numeric, err := strconv.Atoi(port)
		if err != nil || numeric < 1 || numeric > 65535 {
			return nil, errors.New("telemetry port rejected")
		}
	}
	if endpoint.Scheme != "https" {
		ip := net.ParseIP(endpoint.Hostname())
		if endpoint.Scheme != "http" || !localSandbox || ip == nil || !ip.IsLoopback() {
			return nil, errors.New("telemetry transport rejected")
		}
	}
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DisableCompression: true,
		DialContext:  (&net.Dialer{Timeout: time.Duration(cfg.TimeoutMillis) * time.Millisecond}).DialContext,
		MaxIdleConns: 1, MaxIdleConnsPerHost: 1, IdleConnTimeout: 5 * time.Second, ResponseHeaderTimeout: time.Duration(cfg.TimeoutMillis) * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	t := &Telemetry{metricSeries: make(map[string]*metricAggregate), metricStart: time.Now(), metrics: cfg.Metrics, logs: cfg.Logs, endpoint: endpoint.String(), client: &http.Client{Transport: transport, Timeout: time.Duration(cfg.TimeoutMillis) * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, queue: make(chan telemetryExport, cfg.QueueCapacity), ctx: ctx, cancel: cancel, done: make(chan struct{})}
	go t.run()
	return t, nil
}

func (t *Telemetry) Stats() (delivered, dropped uint64) {
	if t == nil {
		return 0, 0
	}
	return t.delivered.Load(), t.dropped.Load()
}
func (t *Telemetry) Close() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.closed = true
	t.cancel()
	t.mu.Unlock()
	<-t.done
	t.client.CloseIdleConnections()
}
func (t *Telemetry) run() {
	defer close(t.done)
	for {
		select {
		case <-t.ctx.Done():
			for {
				select {
				case <-t.queue:
					t.dropped.Add(1)
				default:
					return
				}
			}
		case body := <-t.queue:
			if !t.send(body) {
				t.dropped.Add(1)
			} else {
				t.delivered.Add(1)
			}
		}
	}
}
func (t *Telemetry) send(record telemetryExport) bool {
	endpoint := strings.TrimSuffix(t.endpoint, "traces") + record.signal
	request, err := http.NewRequestWithContext(t.ctx, http.MethodPost, endpoint, bytes.NewReader(record.body))
	if err != nil {
		return false
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	response, err := t.client.Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Encoding") != "" {
		return false
	}
	kind, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || kind != "application/json" {
		return false
	}
	reply, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil || len(reply) > 4096 {
		return false
	}
	var fields map[string]json.RawMessage
	if _, err := contracts.Parse(reply); err != nil {
		return false
	}
	if json.Unmarshal(reply, &fields) != nil || fields == nil {
		return false
	}
	// Partial success/warnings are not full delivery; never retry or copy the
	// collector's possibly sensitive diagnostic into application logs.
	if partial, ok := fields["partialSuccess"]; ok && string(partial) != "null" {
		return false
	}
	return true
}

type telemetryResponse struct {
	http.ResponseWriter
	status int
}

// Operation fixes the operational labels at service startup. It accepts no
// request content or caller trace context. Success means only RPC completion.
type Operation struct {
	telemetry *Telemetry
	service   string
	name      string
}

func (t *Telemetry) Operation(service, name string) (*Operation, error) {
	if !telemetryName(service) || !telemetryName(name) {
		return nil, errors.New("telemetry labels rejected")
	}
	return &Operation{telemetry: t, service: service, name: name}, nil
}

// Run preserves the exact callback error and panic. A panic emits a failed
// operational span while unwinding; it never becomes successful execution.
func (o *Operation) Run(call func() error) (err error) {
	if o == nil || o.telemetry == nil {
		return call()
	}
	started := time.Now()
	status := 500
	defer func() { o.telemetry.recordOperation(o.service, o.name, started, time.Now(), status, false) }()
	err = call()
	if err == nil {
		status = 200
	}
	return err
}

func (w *telemetryResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}
func (w *telemetryResponse) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(body)
}

// Handler exports only a fixed service/operation name, time and HTTP status.
// It never reads body, target, actor, tenant, authentication or arbitrary headers.
// This span describes the adapter RPC, not verified target completion.
func (t *Telemetry) Handler(service string, operations map[string]string, next http.Handler) (http.Handler, error) {
	if t == nil {
		return next, nil
	}
	if !telemetryName(service) || next == nil || len(operations) == 0 || len(operations) > 16 {
		return nil, errors.New("telemetry labels rejected")
	}
	routes := make(map[string]string, len(operations))
	for path, name := range operations {
		if path == "" || !telemetryName(name) {
			return nil, errors.New("telemetry labels rejected")
		}
		routes[path] = name
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, known := routes[r.URL.Path]
		if !known {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		response := &telemetryResponse{ResponseWriter: w}
		defer func() {
			status := response.status
			if status == 0 {
				status = 500
			}
			t.record(service, name, start, time.Now(), status)
		}()
		next.ServeHTTP(response, r)
	}), nil
}
func telemetryName(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for _, b := range []byte(value) {
		if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '.' || b == '_' || b == '-') {
			return false
		}
	}
	return true
}
func (t *Telemetry) record(service, operation string, start, end time.Time, status int) {
	t.recordOperation(service, operation, start, end, status, true)
}
func (t *Telemetry) recordOperation(service, operation string, start, end time.Time, status int, httpStatus bool) {
	var ids [24]byte
	if _, err := rand.Read(ids[:]); err != nil {
		t.dropped.Add(1)
		return
	}
	t.recordSpan(service, operation, start, end, status, httpStatus, hex.EncodeToString(ids[:16]), hex.EncodeToString(ids[16:]), 2, "veraxiv.adapter.rpc")
}
func (t *Telemetry) recordSpan(service, operation string, start, end time.Time, status int, httpStatus bool, traceID, spanID string, kind int, scope string) {
	statusCode := 1
	if status >= 400 {
		statusCode = 2
	}
	attribute := func(key, value string) any {
		return map[string]any{"key": key, "value": map[string]string{"stringValue": value}}
	}
	attributes := []any{attribute("veraxiv.rpc.result", "FAILED")}
	if status < 400 {
		attributes = []any{attribute("veraxiv.rpc.result", "COMPLETED")}
	}
	if httpStatus {
		attributes = []any{map[string]any{"key": "http.response.status_code", "value": map[string]string{"intValue": strconv.Itoa(status)}}}
	}
	trace := map[string]any{"resourceSpans": []any{map[string]any{
		"resource": map[string]any{"attributes": []any{attribute("service.name", service)}},
		"scopeSpans": []any{map[string]any{"scope": map[string]string{"name": scope}, "spans": []any{map[string]any{
			"traceId": traceID, "spanId": spanID, "name": operation, "kind": kind,
			"startTimeUnixNano": strconv.FormatInt(start.UnixNano(), 10), "endTimeUnixNano": strconv.FormatInt(end.UnixNano(), 10),
			"attributes": attributes,
			"status":     map[string]int{"code": statusCode},
		}}}},
	}}}
	t.enqueue("traces", trace)
	t.recordSignals(service, operation, start, end, status, httpStatus, traceID, spanID, scope)
}

func (t *Telemetry) enqueue(signal string, value any) {
	body, err := json.Marshal(value)
	if err != nil || len(body) > 4096 {
		t.dropped.Add(1)
		return
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.closed {
		t.dropped.Add(1)
		return
	}
	select {
	case t.queue <- telemetryExport{signal: signal, body: body}:
	default:
		t.dropped.Add(1)
	}
}
