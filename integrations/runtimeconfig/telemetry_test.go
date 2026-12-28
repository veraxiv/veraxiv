package runtimeconfig

import (
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func exporter(t *testing.T, server *httptest.Server, capacity int) *Telemetry {
	t.Helper()
	v, err := NewTelemetry(&TelemetryConfiguration{Endpoint: server.URL + "/v1/traces", TimeoutMillis: 100, QueueCapacity: capacity}, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	return v
}
func requestSpan(t *testing.T, v *Telemetry) {
	t.Helper()
	handler, err := v.Handler("veraxiv-test", map[string]string{"/execute": "adapter.execute"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(409)
		_, _ = w.Write([]byte("private response"))
	}))
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "http://local/execute?secret=do-not-export", strings.NewReader("private SQL and access token"))
	request.Header.Set("Authorization", "Bearer do-not-export")
	request.Header.Set("traceparent", "attacker-controlled")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != 409 || response.Body.String() != "private response" {
		t.Fatal("telemetry changed handler result")
	}
}
func waitStats(t *testing.T, v *Telemetry, count uint64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		delivered, dropped := v.Stats()
		if delivered+dropped >= count {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("export did not settle")
}
func TestTelemetryDisabledPreservesHandler(t *testing.T) {
	v, err := NewTelemetry(nil, false)
	if err != nil || v != nil {
		t.Fatal("unexpected enabled exporter")
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	handler, err := v.Handler("", nil, next)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("GET", "/", nil))
	if response.Code != 204 {
		t.Fatal("handler changed")
	}
	v.Close()
}
func TestTelemetryRejectsUnpinnedTransportAndBounds(t *testing.T) {
	for _, endpoint := range []string{"http://example.com/v1/traces", "http://localhost/v1/traces", "https://user:secret@collector/v1/traces", "https://collector/v1/traces?token=secret", "https://collector/v1/traces?", "https://collector:0/v1/traces", "https://collector/v1/traces#fragment", "https://collector/other", "https://collector/v1/%74races", "file:///v1/traces"} {
		if _, err := NewTelemetry(&TelemetryConfiguration{Endpoint: endpoint, TimeoutMillis: 100, QueueCapacity: 2}, true); err == nil {
			t.Fatalf("accepted %s", endpoint)
		}
	}
	for _, cfg := range []TelemetryConfiguration{{Endpoint: "https://collector/v1/traces", TimeoutMillis: 0, QueueCapacity: 2}, {Endpoint: "https://collector/v1/traces", TimeoutMillis: 2001, QueueCapacity: 2}, {Endpoint: "https://collector/v1/traces", TimeoutMillis: 100, QueueCapacity: 0}, {Endpoint: "https://collector/v1/traces", TimeoutMillis: 100, QueueCapacity: 257}} {
		if _, err := NewTelemetry(&cfg, false); err == nil {
			t.Fatal("unbounded configuration accepted")
		}
	}
	if _, err := NewTelemetry(&TelemetryConfiguration{Endpoint: "http://127.0.0.1:4318/v1/traces", TimeoutMillis: 100, QueueCapacity: 2}, false); err == nil {
		t.Fatal("hosted HTTP accepted")
	}
}
func TestTelemetryActualOTLPWireAndSecretExclusion(t *testing.T) {
	received := make(chan []byte, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/traces" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("wrong OTLP transport")
		}
		body, _ := io.ReadAll(r.Body)
		received <- body
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}))
	defer server.Close()
	v := exporter(t, server, 2)
	requestSpan(t, v)
	waitStats(t, v, 1)
	delivered, dropped := v.Stats()
	if delivered != 1 || dropped != 0 {
		t.Fatal("full delivery not counted")
	}
	body := <-received
	for _, secret := range []string{"private", "do-not-export", "attacker-controlled", "Authorization", "secret=", "tenant.id", "resource.id"} {
		if strings.Contains(string(body), secret) {
			t.Fatalf("unexpected exported data %s", secret)
		}
	}
	var wire struct {
		ResourceSpans []struct {
			ScopeSpans []struct {
				Spans []struct {
					TraceID string `json:"traceId"`
					SpanID  string `json:"spanId"`
					Kind    int
					Start   string `json:"startTimeUnixNano"`
					Name    string
				}
			}
		}
	}
	if json.Unmarshal(body, &wire) != nil {
		t.Fatal("invalid wire JSON")
	}
	span := wire.ResourceSpans[0].ScopeSpans[0].Spans[0]
	if len(span.TraceID) != 32 || len(span.SpanID) != 16 || span.Kind != 2 || span.Name != "adapter.execute" || span.Start == "" {
		t.Fatal("wrong OTLP span types")
	}
}
func TestTelemetryRejectsPartialFailureMalformedAndOversize(t *testing.T) {
	cases := []struct {
		status            int
		body, contentType string
	}{{200, `{"partialSuccess":{"rejectedSpans":"1","errorMessage":"secret"}}`, "application/json"}, {200, `{"partialSuccess":{"rejectedSpans":"0","errorMessage":"warning"}}`, "application/json"}, {503, `{}`, "application/json"}, {200, strings.Repeat("x", 4097), "application/json"}, {200, `not-json`, "application/json"}, {200, `[]`, "application/json"}, {200, `{}`, "text/plain"}}
	cases = append(cases, struct {
		status            int
		body, contentType string
	}{200, `{"partialSuccess":{"rejectedSpans":"1"},"partialSuccess":null}`, "application/json"})
	for _, test := range cases {
		t.Run(test.body[:min(len(test.body), 20)], func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", test.contentType)
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			v := exporter(t, server, 2)
			requestSpan(t, v)
			waitStats(t, v, 1)
			delivered, dropped := v.Stats()
			if delivered != 0 || dropped != 1 || calls.Load() != 1 {
				t.Fatal("failure retried or accepted")
			}
		})
	}
}
func TestTelemetryNeverFollowsRedirect(t *testing.T) {
	var leaked atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked.Add(1) }))
	defer target.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	v := exporter(t, server, 2)
	requestSpan(t, v)
	waitStats(t, v, 1)
	if leaked.Load() != 0 {
		t.Fatal("redirect followed")
	}
}
func TestTelemetrySlowCollectorDoesNotBlockAction(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}))
	defer server.Close()
	v := exporter(t, server, 2)
	start := time.Now()
	requestSpan(t, v)
	if time.Since(start) > 50*time.Millisecond {
		t.Fatal("collector blocked action")
	}
	waitStats(t, v, 1)
	delivered, dropped := v.Stats()
	if delivered != 0 || dropped != 1 {
		t.Fatal("deadline not enforced")
	}
}
func TestTelemetryBoundedQueueAndConcurrentClose(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}))
	defer server.Close()
	defer close(release)
	v := exporter(t, server, 1)
	requestSpan(t, v)
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("collector not reached")
	}
	for i := 0; i < 20; i++ {
		requestSpan(t, v)
	}
	_, dropped := v.Stats()
	if dropped < 19 {
		t.Fatal("queue not bounded")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); v.Close() }()
	}
	wg.Wait()
	requestSpan(t, v)
	delivered, dropped := v.Stats()
	if delivered != 0 || dropped != 22 {
		t.Fatalf("shutdown loss not accounted: %d/%d", delivered, dropped)
	}
}
func TestTelemetryUntrustedTLSRefuses(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("untrusted TLS reached handler") }))
	defer server.Close()
	v := exporter(t, server, 2)
	requestSpan(t, v)
	waitStats(t, v, 1)
	delivered, dropped := v.Stats()
	if delivered != 0 || dropped != 1 {
		t.Fatal("TLS trust bypassed")
	}
}
func TestTelemetryVerifiedTLSDelivers(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}))
	defer server.Close()
	v := exporter(t, server, 2)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	v.client.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
	requestSpan(t, v)
	waitStats(t, v, 1)
	delivered, dropped := v.Stats()
	if delivered != 1 || dropped != 0 {
		t.Fatal("independently trusted TLS did not deliver")
	}
}
func TestTelemetryIgnoresAmbientProxy(t *testing.T) {
	var proxyCalls atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { proxyCalls.Add(1); w.WriteHeader(500) }))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("ALL_PROXY", proxy.URL)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	}))
	defer server.Close()
	v := exporter(t, server, 2)
	requestSpan(t, v)
	waitStats(t, v, 1)
	delivered, dropped := v.Stats()
	if delivered != 1 || dropped != 0 || proxyCalls.Load() != 0 || v.client.Transport.(*http.Transport).Proxy != nil {
		t.Fatal("ambient proxy changed export")
	}
}
func TestTelemetryRejectsDynamicLabelsAndIgnoresUnknownRoutes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected export") }))
	defer server.Close()
	v := exporter(t, server, 2)
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	if _, err := v.Handler("tenant/secret", map[string]string{"/": "operation"}, next); err == nil {
		t.Fatal("dynamic service accepted")
	}
	if _, err := v.Handler("service", map[string]string{"/": "operation secret"}, next); err == nil {
		t.Fatal("dynamic operation accepted")
	}
	handler, err := v.Handler("service", map[string]string{"/known": "operation"}, next)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest("GET", "/unknown/private", nil))
	if response.Code != 204 {
		t.Fatal("unknown handler changed")
	}
	delivered, dropped := v.Stats()
	if delivered != 0 || dropped != 0 {
		t.Fatal("unknown route exported")
	}
}
