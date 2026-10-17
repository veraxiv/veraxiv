// Stage public original-issuer keys. This command has no native installation,
// enrollment, tenant grant, token, signing key or target credential capability.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	contracts "veraxiv.local/contracts-conformance"
)

var unavailable = errors.New("WORKLOAD_TRUST_ACQUISITION_UNAVAILABLE")

const accepted = "{\"schema_version\":\"1.0\",\"validated\":true,\"authority\":\"NONE\"}\n"

type configuration struct {
	ProfileID         string `json:"profile_id"`
	Issuer            string `json:"issuer"`
	Endpoint          string `json:"jwks_endpoint"`
	SnapshotPath      string `json:"snapshot_path"`
	CheckerPath       string `json:"checker_path"`
	MaximumAgeSeconds int64  `json:"maximum_age_seconds"`
	TimeoutMillis     int64  `json:"timeout_millis"`
}
type acquisition struct {
	config   configuration
	original []byte
	path     string
	client   *http.Client
}

func private(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, unavailable
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, unavailable
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, unavailable
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 || info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > limit {
		return nil, unavailable
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, unavailable
	}
	return raw, nil
}
func identifier(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for i, b := range []byte(value) {
		alpha := b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
		if !alpha && (i == 0 || !strings.ContainsRune("._:-", rune(b))) {
			return false
		}
	}
	return true
}
func fixedURL(raw string) (*url.URL, error) {
	value, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || value.Scheme != "https" || value.Hostname() == "" || value.User != nil || value.RawQuery != "" || value.ForceQuery || value.Fragment != "" || value.RawPath != "" || value.Opaque != "" {
		return nil, unavailable
	}
	return value, nil
}
func privateParent(path string) (os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, unavailable
	}
	parent := filepath.Dir(path)
	canonical, err := filepath.EvalSymlinks(parent)
	if err != nil || canonical != parent {
		return nil, unavailable
	}
	info, err := os.Lstat(parent)
	if err != nil {
		return nil, unavailable
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm() != 0700 {
		return nil, unavailable
	}
	return info, nil
}
func outputAdmitted(path string) error {
	if _, err := privateParent(path); err != nil {
		return err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	_, err := private(path, 131072)
	return err
}
func checkerAdmitted(path string) error {
	if !filepath.IsAbs(path) {
		return unavailable
	}
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil || canonical != path {
		return unavailable
	}
	info, err := os.Lstat(path)
	if err != nil {
		return unavailable
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Mode().Perm()&0111 == 0 || (stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) {
		return unavailable
	}
	// A non-writable binary in an attacker-writable ancestor can still be
	// replaced before exec. Only trusted owners may control its namespace.
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		info, err := os.Lstat(parent)
		if err != nil {
			return unavailable
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || info.Mode().Perm()&0022 != 0 || (stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) {
			return unavailable
		}
		if parent == filepath.Dir(parent) {
			break
		}
	}
	return nil
}
func load(path string) (*acquisition, error) {
	if _, err := privateParent(path); err != nil {
		return nil, err
	}
	raw, err := private(path, 8192)
	if err != nil {
		return nil, err
	}
	canonical, err := contracts.Canonicalize(raw)
	if err != nil {
		return nil, unavailable
	}
	var fields map[string]json.RawMessage
	var cfg configuration
	decoder := json.NewDecoder(bytes.NewReader(canonical))
	decoder.DisallowUnknownFields()
	if json.Unmarshal(canonical, &fields) != nil || len(fields) != 7 || decoder.Decode(&cfg) != nil || !identifier(cfg.ProfileID) || cfg.MaximumAgeSeconds < 1 || cfg.MaximumAgeSeconds > 86400 || cfg.TimeoutMillis < 100 || cfg.TimeoutMillis > 10000 {
		return nil, unavailable
	}
	allowed := map[string]bool{"profile_id": true, "issuer": true, "jwks_endpoint": true, "snapshot_path": true, "checker_path": true, "maximum_age_seconds": true, "timeout_millis": true}
	for field := range fields {
		if !allowed[field] {
			return nil, unavailable
		}
	}
	issuer, err := fixedURL(cfg.Issuer)
	if err != nil {
		return nil, err
	}
	endpoint, err := fixedURL(cfg.Endpoint)
	if err != nil || endpoint.Host != issuer.Host || endpoint.Path == "" || endpoint.Path == "/" {
		return nil, unavailable
	}
	if cfg.SnapshotPath == path || cfg.SnapshotPath == cfg.CheckerPath || checkerAdmitted(cfg.CheckerPath) != nil || outputAdmitted(cfg.SnapshotPath) != nil {
		return nil, unavailable
	}
	timeout := time.Duration(cfg.TimeoutMillis) * time.Millisecond
	transport := &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DisableCompression: true, DisableKeepAlives: true, DialContext: (&net.Dialer{Timeout: timeout}).DialContext, ResponseHeaderTimeout: timeout}
	return &acquisition{config: cfg, original: canonical, path: path, client: &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

type boundedOutput struct{ bytes.Buffer }

func (out *boundedOutput) Write(raw []byte) (int, error) {
	if len(raw) > 256-out.Len() {
		return 0, unavailable
	}
	return out.Buffer.Write(raw)
}
func (a *acquisition) fetch(ctx context.Context) (json.RawMessage, int64, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, a.config.Endpoint, nil)
	if err != nil {
		return nil, 0, unavailable
	}
	request.Header.Set("Accept", "application/jwk-set+json, application/json")
	request.Header.Set("Cache-Control", "no-cache")
	response, err := a.client.Do(request)
	if err != nil {
		return nil, 0, unavailable
	}
	defer response.Body.Close()
	kind, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || (kind != "application/json" && kind != "application/jwk-set+json") || response.StatusCode != 200 || response.Header.Get("Content-Encoding") != "" || (response.Header.Get("Age") != "" && response.Header.Get("Age") != "0") {
		return nil, 0, unavailable
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 65537))
	if err != nil || len(raw) < 1 || len(raw) > 65536 {
		return nil, 0, unavailable
	}
	fetched := time.Now().Unix()
	canonical, err := contracts.Canonicalize(raw)
	if err != nil {
		return nil, 0, unavailable
	}
	if checkerAdmitted(a.config.CheckerPath) != nil {
		return nil, 0, unavailable
	}
	command := exec.CommandContext(ctx, a.config.CheckerPath)
	command.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	command.Stdin = bytes.NewReader(canonical)
	command.Stderr = io.Discard
	output := &boundedOutput{}
	command.Stdout = output
	if command.Run() != nil || output.String() != accepted {
		return nil, 0, unavailable
	}
	return canonical, fetched, nil
}

// One bounded nonblocking acquisition per canonical destination prevents an
// older fetch from overwriting a later one. No lock or snapshot grants trust.
func snapshotLock(path string) (*os.File, error) {
	name := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".acquire.lock")
	file, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, unavailable
	}
	reject := func() (*os.File, error) { file.Close(); return nil, unavailable }
	info, err := file.Stat()
	if err != nil {
		return reject()
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 || info.Mode().Perm() != 0600 {
		return reject()
	}
	if syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return reject()
	}
	return file, nil
}

func (a *acquisition) stage(ctx context.Context) error {
	defer a.client.CloseIdleConnections()
	deadline, cancel := context.WithTimeout(ctx, time.Duration(a.config.TimeoutMillis)*time.Millisecond)
	defer cancel()
	parent, err := privateParent(a.config.SnapshotPath)
	if err != nil {
		return err
	}
	lock, err := snapshotLock(a.config.SnapshotPath)
	if err != nil {
		return err
	}
	defer lock.Close()
	jwks, fetched, err := a.fetch(deadline)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(map[string]any{"profile_id": a.config.ProfileID, "issuer": a.config.Issuer, "fetched_at": fetched, "fresh_until": fetched + a.config.MaximumAgeSeconds, "jwks": jwks})
	if err != nil || len(raw) > 131072 {
		return unavailable
	}
	current, err := private(a.path, 8192)
	if err != nil {
		return err
	}
	canonical, err := contracts.Canonicalize(current)
	if err != nil || !bytes.Equal(canonical, a.original) {
		return unavailable
	}
	nowParent, err := privateParent(a.config.SnapshotPath)
	if err != nil || !os.SameFile(parent, nowParent) || outputAdmitted(a.config.SnapshotPath) != nil {
		return unavailable
	}
	if deadline.Err() != nil || time.Now().Unix() >= fetched+a.config.MaximumAgeSeconds {
		return unavailable
	}
	file, err := os.CreateTemp(filepath.Dir(a.config.SnapshotPath), ".workload-trust-")
	if err != nil {
		return unavailable
	}
	name := file.Name()
	defer os.Remove(name)
	defer file.Close()
	if _, err = file.Write(raw); err != nil {
		return unavailable
	}
	if file.Sync() != nil || file.Close() != nil {
		return unavailable
	}
	if deadline.Err() != nil {
		return unavailable
	}
	current, err = private(a.path, 8192)
	if err != nil {
		return err
	}
	canonical, err = contracts.Canonicalize(current)
	if err != nil || !bytes.Equal(canonical, a.original) {
		return unavailable
	}
	nowParent, err = privateParent(a.config.SnapshotPath)
	if err != nil || !os.SameFile(parent, nowParent) || outputAdmitted(a.config.SnapshotPath) != nil {
		return unavailable
	}
	if deadline.Err() != nil || time.Now().Unix() >= fetched+a.config.MaximumAgeSeconds {
		return unavailable
	}
	if os.Rename(name, a.config.SnapshotPath) != nil {
		return unavailable
	}
	directory, err := os.Open(filepath.Dir(a.config.SnapshotPath))
	if err != nil {
		return unavailable
	}
	defer directory.Close()
	if directory.Sync() != nil {
		return unavailable
	}
	return nil
}
func main() {
	if len(os.Args) != 2 {
		_, _ = os.Stderr.WriteString("WORKLOAD_TRUST_ACQUISITION_UNAVAILABLE\n")
		os.Exit(1)
	}
	acquisition, err := load(os.Args[1])
	if err == nil {
		err = acquisition.stage(context.Background())
	}
	if err != nil {
		_, _ = os.Stderr.WriteString("WORKLOAD_TRUST_ACQUISITION_UNAVAILABLE\n")
		os.Exit(1)
	}
	_, _ = os.Stdout.WriteString("WORKLOAD_TRUST_SNAPSHOT_STAGED; NATIVE_INSTALL_REQUIRED; AUTHORITY_NONE\n")
}
