package veraxiv

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func secretHeaders(w http.ResponseWriter, length string) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", length)
}
func secretClient(t *testing.T, server *httptest.Server, calls *atomic.Int32) *Client {
	t.Helper()
	c, err := New(Options{Endpoint: server.URL, Credential: func(context.Context) (string, error) { calls.Add(1); return "original-workload-proof", nil }, MaxReadAttempts: 4})
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func TestSecretReadOriginalBinaryOnce(t *testing.T) {
	var calls atomic.Int32
	value := []byte{0, 255, 13, 10, 4}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/actions/read-a/read-secret" || r.Header.Get("Authorization") != "Bearer original-workload-proof" || r.Header.Get("Accept") != "application/octet-stream" {
			t.Error("wrong original request")
		}
		var body map[string]string
		if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 2 || body["idempotency_key"] != "execute-a" {
			t.Error("wrong metadata body")
		}
		secretHeaders(w, "5")
		w.Write(value)
	}))
	defer server.Close()
	got, err := secretClient(t, server, &calls).ReadSecret(context.Background(), "read-a", "execute-a")
	if err != nil || !bytes.Equal(got, value) || calls.Load() != 1 {
		t.Fatal("binary read failed", err)
	}
	clear(got)
	if !bytes.Equal(got, make([]byte, 5)) {
		t.Fatal("caller cannot clear value")
	}
}
func TestSecretRefusalAndRedirectDoNotRetryOrEchoBody(t *testing.T) {
	for _, status := range []int{302, 401, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls, targets atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { targets.Add(1) }))
			defer target.Close()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", target.URL)
				w.WriteHeader(status)
				io.WriteString(w, "SYNTHETIC_PRIVATE_ERROR_BODY")
			}))
			defer server.Close()
			value, err := secretClient(t, server, &calls).ReadSecret(context.Background(), "read-a", "execute-a")
			if err == nil || value != nil || calls.Load() != 1 || targets.Load() != 0 || strings.Contains(err.Error(), "SYNTHETIC") {
				t.Fatal("refusal leaked retried or followed redirect")
			}
			if e, ok := err.(*Error); !ok || e.Retryable {
				t.Fatal("read refusal is not replayable")
			}
		})
	}
}
func TestSecretFramingRefusesBeforeReturningAnyValue(t *testing.T) {
	for _, change := range []string{"json", "public", "empty", "oversized", "truncated"} {
		t.Run(change, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				secretHeaders(w, "3")
				switch change {
				case "json":
					w.Header().Set("Content-Type", "application/json")
				case "public":
					w.Header().Set("Cache-Control", "public")
				case "empty":
					w.Header().Set("Content-Length", "0")
				case "oversized":
					w.Header().Set("Content-Length", "16385")
				}
				w.WriteHeader(200)
				if change != "empty" {
					w.Write([]byte("ab"))
				}
			}))
			defer server.Close()
			value, err := secretClient(t, server, &calls).ReadSecret(context.Background(), "read-a", "execute-a")
			if err == nil || value != nil || calls.Load() != 1 {
				t.Fatal("invalid framing returned data or retried")
			}
		})
	}
}
func TestSecretSlowResponseHasRequestDeadlineAndNoRetry(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secretHeaders(w, "2")
		w.Write([]byte{1})
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
		}
		w.Write([]byte{2})
	}))
	defer server.Close()
	client := secretClient(t, server, &calls)
	client.timeout = 100 * time.Millisecond
	start := time.Now()
	value, err := client.ReadSecret(context.Background(), "read-a", "execute-a")
	if err == nil || value != nil || calls.Load() != 1 || time.Since(start) > 800*time.Millisecond {
		t.Fatal("deadline did not bound secret response")
	}
}
func TestSecretInvalidSelectorsDoNotAcquireCredential(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	client := secretClient(t, server, &calls)
	for _, pair := range [][2]string{{"../other", "execute-a"}, {"read-a", ""}, {"read-a?tenant=other", "execute-a"}} {
		if _, err := client.ReadSecret(context.Background(), pair[0], pair[1]); err == nil {
			t.Fatal("invalid selector accepted")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("credential acquired before local selector refusal")
	}
}
