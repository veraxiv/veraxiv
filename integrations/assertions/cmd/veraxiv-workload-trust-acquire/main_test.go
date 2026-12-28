package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type fixture struct {
	directory, path string
	config          configuration
	server          *httptest.Server
	calls           atomic.Int32
}

func publicKeys(kid string) string {
	return `{"keys":[{"kty":"RSA","alg":"RS256","use":"sig","kid":"` + kid + `","n":"` + base64.RawURLEncoding.EncodeToString(bytesOf(0xab, 256)) + `","e":"AQAB"}]}`
}
func bytesOf(value byte, count int) []byte {
	raw := make([]byte, count)
	for i := range raw {
		raw[i] = value
	}
	return raw
}
func newFixture(t *testing.T, handler func(http.ResponseWriter, *http.Request)) *fixture {
	t.Helper()
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(directory, 0700)
	checker := os.Getenv("VERAXIV_JWKS_CHECKER")
	if checker == "" {
		checker = "../../../../enforcement/identity/target/debug/veraxiv-workload-jwks-check"
	}
	checker, err = filepath.EvalSymlinks(checker)
	if err != nil {
		t.Fatal("build veraxiv-workload-jwks-check or set VERAXIV_JWKS_CHECKER")
	}
	checker, err = filepath.Abs(checker)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{directory: directory, path: filepath.Join(directory, "acquisition.json")}
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		number := f.calls.Add(1)
		w.Header().Set("Content-Type", "application/jwk-set+json")
		if handler != nil {
			handler(w, r)
		} else {
			_, _ = io.WriteString(w, publicKeys("key-"+string(rune('0'+number))))
		}
	}))
	f.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	f.config = configuration{ProfileID: "workload-profile", Issuer: f.server.URL + "/workloads", Endpoint: f.server.URL + "/keys", SnapshotPath: filepath.Join(directory, "snapshot.json"), CheckerPath: checker, MaximumAgeSeconds: 30, TimeoutMillis: 1000}
	f.write(t)
	if err := os.WriteFile(f.config.SnapshotPath, []byte("previous-private-snapshot"), 0600); err != nil {
		t.Fatal(err)
	}
	return f
}
func (f *fixture) write(t *testing.T) {
	t.Helper()
	raw, _ := json.Marshal(f.config)
	if err := os.WriteFile(f.path, raw, 0600); err != nil {
		t.Fatal(err)
	}
}
func (f *fixture) acquisition(t *testing.T, trusted bool) *acquisition {
	t.Helper()
	a, err := load(f.path)
	if err != nil {
		t.Fatal(err)
	}
	if trusted {
		roots := x509.NewCertPool()
		roots.AddCert(f.server.Certificate())
		transport := a.client.Transport.(*http.Transport)
		transport.TLSClientConfig.RootCAs = roots
	}
	return a
}
func (f *fixture) preserved(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile(f.config.SnapshotPath)
	if err != nil || string(raw) != "previous-private-snapshot" {
		t.Fatal("failed acquisition changed prior snapshot")
	}
	entries, _ := filepath.Glob(filepath.Join(f.directory, ".workload-trust-*"))
	if len(entries) != 0 {
		t.Fatal("temporary snapshot leaked")
	}
}
func TestAcquisitionActualHTTPSAndNativeParserStageAtomicRotation(t *testing.T) {
	f := newFixture(t, nil)
	for i := 0; i < 2; i++ {
		before := time.Now().Unix()
		if err := f.acquisition(t, true).stage(context.Background()); err != nil {
			t.Fatal(err)
		}
		raw, err := private(f.config.SnapshotPath, 131072)
		if err != nil {
			t.Fatal(err)
		}
		var snapshot struct {
			ProfileID string          `json:"profile_id"`
			Issuer    string          `json:"issuer"`
			Fetched   int64           `json:"fetched_at"`
			Until     int64           `json:"fresh_until"`
			JWKS      json.RawMessage `json:"jwks"`
		}
		if json.Unmarshal(raw, &snapshot) != nil {
			t.Fatal("invalid staged snapshot")
		}
		if snapshot.ProfileID != f.config.ProfileID || snapshot.Issuer != f.config.Issuer || snapshot.Fetched < before || snapshot.Until-snapshot.Fetched != 30 {
			t.Fatal("profile/issuer/freshness changed")
		}
		if !strings.Contains(string(snapshot.JWKS), "key-"+string(rune('1'+i))) {
			t.Fatal("fresh rotation not acquired")
		}
	}
	if f.calls.Load() != 2 {
		t.Fatal("rotation did not perform fresh acquisition")
	}
}
func TestAcquisitionBadRepliesAndNativeKeyRefusalPreservePriorSnapshot(t *testing.T) {
	cases := []struct {
		status                    int
		kind, encoding, age, body string
	}{{503, "application/json", "", "", "{}"}, {304, "application/json", "", "", "{}"}, {200, "text/plain", "", "", publicKeys("key-1")}, {200, "application/json", "gzip", "", publicKeys("key-1")}, {200, "application/json", "", "12", publicKeys("key-1")}, {200, "application/json", "", "", strings.Repeat("x", 65537)}, {200, "application/json", "", "", `{"keys":[],"keys":[]}`}, {200, "application/json", "", "", strings.Replace(publicKeys("key-1"), `"kty":"RSA"`, `"kty":"RSA","d":"private-key"`, 1)}}
	for _, candidate := range cases {
		f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", candidate.kind)
			w.Header().Set("Content-Encoding", candidate.encoding)
			w.Header().Set("Age", candidate.age)
			w.WriteHeader(candidate.status)
			_, _ = io.WriteString(w, candidate.body)
		})
		if f.acquisition(t, true).stage(context.Background()) == nil {
			t.Fatal("bad origin/native key reply accepted")
		}
		f.preserved(t)
		if f.calls.Load() != 1 {
			t.Fatal("failed request retried")
		}
	}
}
func TestAcquisitionTLSProxyAndRedirectRestrictions(t *testing.T) {
	f := newFixture(t, nil)
	if f.acquisition(t, false).stage(context.Background()) == nil {
		t.Fatal("untrusted TLS accepted")
	}
	f.preserved(t)
	var proxied atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { proxied.Add(1); w.WriteHeader(503) }))
	defer proxy.Close()
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("HTTP_PROXY", proxy.URL)
	if err := f.acquisition(t, true).stage(context.Background()); err != nil {
		t.Fatal(err)
	}
	if proxied.Load() != 0 {
		t.Fatal("ambient proxy received acquisition")
	}
	redirect := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/redirected")
		w.WriteHeader(302)
	})
	if redirect.acquisition(t, true).stage(context.Background()) == nil || redirect.calls.Load() != 1 {
		t.Fatal("redirect followed")
	}
	redirect.preserved(t)
}
func TestAcquisitionConfigurationChangeDuringFetchCannotCommit(t *testing.T) {
	var f *fixture
	f = newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		changed := f.config
		changed.ProfileID = "changed-profile"
		raw, _ := json.Marshal(changed)
		if err := os.WriteFile(f.path, raw, 0600); err != nil {
			t.Error(err)
		}
		_, _ = io.WriteString(w, publicKeys("key-1"))
	})
	if f.acquisition(t, true).stage(context.Background()) == nil {
		t.Fatal("changed configuration committed")
	}
	f.preserved(t)
}
func TestAcquisitionPrivateDestinationAndCheckerGuardsPrecedeNetwork(t *testing.T) {
	for _, mode := range []string{"symlink", "hardlink", "public-file", "public-parent", "writable-checker", "writable-checker-parent"} {
		f := newFixture(t, nil)
		switch mode {
		case "symlink":
			_ = os.Remove(f.config.SnapshotPath)
			_ = os.Symlink(f.path, f.config.SnapshotPath)
		case "hardlink":
			_ = os.Link(f.config.SnapshotPath, filepath.Join(f.directory, "linked"))
		case "public-file":
			_ = os.Chmod(f.config.SnapshotPath, 0644)
		case "public-parent":
			_ = os.Chmod(f.directory, 0755)
		case "writable-checker-parent":
			raw, err := os.ReadFile(f.config.CheckerPath)
			if err != nil {
				t.Fatal(err)
			}
			parent := filepath.Join(f.directory, "unsafe-bin")
			if os.Mkdir(parent, 0777) != nil {
				t.Fatal("fixture directory unavailable")
			}
			_ = os.Chmod(parent, 0777)
			f.config.CheckerPath = filepath.Join(parent, "checker")
			_ = os.WriteFile(f.config.CheckerPath, raw, 0555)
			f.write(t)
		case "writable-checker":
			raw, err := os.ReadFile(f.config.CheckerPath)
			if err != nil {
				t.Fatal(err)
			}
			f.config.CheckerPath = filepath.Join(f.directory, "checker")
			_ = os.WriteFile(f.config.CheckerPath, raw, 0777)
			_ = os.Chmod(f.config.CheckerPath, 0777)
			f.write(t)
		}
		if _, err := load(f.path); err == nil || f.calls.Load() != 0 {
			t.Fatal("unsafe private state admitted")
		}
	}
}
func TestAcquisitionNonblockingLockPreventsOutOfOrderConcurrentFetch(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		_, _ = io.WriteString(w, publicKeys("key-1"))
	})
	first := f.acquisition(t, true)
	second := f.acquisition(t, true)
	done := make(chan error, 1)
	go func() { done <- first.stage(context.Background()) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("origin not reached")
	}
	refused := second.stage(context.Background())
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if refused == nil || f.calls.Load() != 1 {
		t.Fatal("concurrent acquisition was not fenced")
	}
}
func TestAcquisitionDeadlineCannotRefreshOldKeys(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		_, _ = io.WriteString(w, publicKeys("key-1"))
	})
	f.config.TimeoutMillis = 100
	f.write(t)
	if f.acquisition(t, true).stage(context.Background()) == nil {
		t.Fatal("deadline ignored")
	}
	f.preserved(t)
}
func TestAcquisitionConfigurationClosedOriginAndBounds(t *testing.T) {
	f := newFixture(t, nil)
	original := f.config
	for _, change := range []func(*configuration){func(c *configuration) { c.Endpoint = "http://127.0.0.1/keys" }, func(c *configuration) { c.Endpoint = "https://foreign.example/keys" }, func(c *configuration) { c.Endpoint += "?selector=private" }, func(c *configuration) { c.MaximumAgeSeconds = 86401 }, func(c *configuration) { c.TimeoutMillis = 0 }, func(c *configuration) { c.SnapshotPath = f.path }} {
		f.config = original
		change(&f.config)
		f.write(t)
		if _, err := load(f.path); err == nil {
			t.Fatal("invalid origin/limits admitted")
		}
	}
	f.config = original
	f.write(t)
	raw, _ := os.ReadFile(f.path)
	raw = []byte(strings.Replace(string(raw), `"profile_id"`, `"PROFILE_ID"`, 1))
	_ = os.WriteFile(f.path, raw, 0600)
	if _, err := load(f.path); err == nil {
		t.Fatal("noncanonical property admitted")
	}
	if f.calls.Load() != 0 {
		t.Fatal("invalid config caused network call")
	}
}
