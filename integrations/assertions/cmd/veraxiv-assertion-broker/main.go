// Isolated original-issuer transport. It has no signing key, native authority,
// tenant selector, target/model credential, public listener or token cache.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	contracts "veraxiv.local/contracts-conformance"
	runtimeconfig "veraxiv.local/integrations/runtimeconfig"
)

type configuration struct {
	Telemetry              *runtimeconfig.TelemetryConfiguration `json:"telemetry,omitempty"`
	SocketPath             string                                `json:"socket_path"`
	SocketGID              uint32                                `json:"socket_gid"`
	PeerUID                uint32                                `json:"peer_uid"`
	Issuer                 string                                `json:"issuer"`
	TokenEndpoint          string                                `json:"token_endpoint,omitempty"`
	ClientID               string                                `json:"client_id"`
	ClientSecretFile       string                                `json:"client_secret_file"`
	Subject                string                                `json:"subject"`
	Audience               string                                `json:"audience"`
	RunClaim               string                                `json:"run_claim"`
	RunID                  string                                `json:"run_id"`
	MaximumLifetimeSeconds int64                                 `json:"maximum_lifetime_seconds"`
}
type broker struct {
	exchangeOperation *runtimeconfig.Operation
	config            configuration
	client            *http.Client
	mu                sync.Mutex
	delivered         map[[32]byte]int64
}

func private(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("private path required")
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("private file unavailable")
	}
	defer file.Close()
	meta, err := file.Stat()
	if err != nil {
		return nil, errors.New("private file unavailable")
	}
	stat, ok := meta.Sys().(*syscall.Stat_t)
	if !ok || !meta.Mode().IsRegular() || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 || meta.Mode().Perm() != 0600 || meta.Size() < 1 || meta.Size() > limit {
		return nil, errors.New("private file rejected")
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) > limit {
		clear(raw)
		return nil, errors.New("private file rejected")
	}
	return raw, nil
}
func identifier(value string) bool {
	if len(value) == 0 || len(value) > 128 {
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
func boundedText(value string, limit int) bool {
	return value != "" && len(value) <= limit && !strings.ContainsAny(value, "\r\n\x00")
}
func newBroker(c configuration) (*broker, error) {
	issuer, err := url.Parse(c.Issuer)
	if err != nil || !fixedHTTPS(issuer) || len(c.Issuer) > 2048 || strings.Contains(c.Issuer, ".invalid") || strings.Contains(c.Issuer, ".localhost") {
		return nil, errors.New("fixed HTTPS issuer required")
	}
	if c.TokenEndpoint == "" {
		// Preserve the original Keycloak configuration. Other compatible
		// original issuers require an explicit operator-pinned endpoint.
		if strings.HasSuffix(c.Issuer, "/") || !strings.HasPrefix(issuer.Path, "/realms/") || !identifier(strings.TrimPrefix(issuer.Path, "/realms/")) {
			return nil, errors.New("explicit token endpoint required")
		}
		c.TokenEndpoint = c.Issuer + "/protocol/openid-connect/token"
	} else {
		endpoint, endpointErr := url.Parse(c.TokenEndpoint)
		if endpointErr != nil || !fixedHTTPS(endpoint) || len(c.TokenEndpoint) > 2048 || endpoint.Host != issuer.Host || endpoint.Path == "" || endpoint.Path == "/" {
			return nil, errors.New("same-origin token endpoint required")
		}
	}
	if !filepath.IsAbs(c.SocketPath) || len(c.SocketPath) > 100 || c.SocketGID == 0 || c.PeerUID == 0 || c.PeerUID == uint32(os.Geteuid()) || !filepath.IsAbs(c.ClientSecretFile) || !boundedText(c.ClientID, 128) || !boundedText(c.Subject, 2048) || !boundedText(c.Audience, 2048) || !identifier(c.RunClaim) || !identifier(c.RunID) || c.MaximumLifetimeSeconds < 30 || c.MaximumLifetimeSeconds > 300 {
		return nil, errors.New("issuer configuration rejected")
	}
	for _, reserved := range []string{"iss", "sub", "aud", "azp", "iat", "exp", "nbf", "jti"} {
		if c.RunClaim == reserved {
			return nil, errors.New("run claim rejected")
		}
	}
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 5 * time.Second, MaxResponseHeaderBytes: 16384, MaxConnsPerHost: 2, MaxIdleConns: 2, IdleConnTimeout: 30 * time.Second}
	return &broker{config: c, client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, delivered: make(map[[32]byte]int64)}, nil
}
func fixedHTTPS(value *url.URL) bool {
	return value != nil && value.Scheme == "https" && value.Hostname() != "" && value.User == nil && value.RawQuery == "" && !value.ForceQuery && value.Fragment == "" && value.RawPath == "" && !strings.ContainsAny(value.String(), "\r\n\x00")
}
func integer(value any) (int64, bool) {
	n, ok := value.(float64)
	return int64(n), ok && !math.IsNaN(n) && !math.IsInf(n, 0) && n >= 0 && n <= 9007199254740991 && math.Trunc(n) == n
}
func segment(raw string, limit int) (map[string]any, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(decoded) > limit || base64.RawURLEncoding.EncodeToString(decoded) != raw {
		clear(decoded)
		return nil, errors.New("assertion rejected")
	}
	defer clear(decoded)
	value, err := contracts.Parse(decoded)
	if err != nil {
		return nil, errors.New("assertion rejected")
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("assertion rejected")
	}
	return object, nil
}

// Syntax/pin checks here are explicitly not signature verification or native
// enrollment. The consumer presents these exact original bytes to identity.
func (b *broker) checkOriginal(token string) error {
	if len(token) == 0 || len(token) > 16384 {
		return errors.New("assertion rejected")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("assertion rejected")
	}
	header, err := segment(parts[0], 2048)
	if err != nil {
		return err
	}
	key, _ := header["kid"].(string)
	if len(header) != 3 || header["alg"] != "RS256" || header["typ"] != "JWT" || !identifier(key) {
		return errors.New("assertion rejected")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) < 256 || len(signature) > 1024 || base64.RawURLEncoding.EncodeToString(signature) != parts[2] {
		clear(signature)
		return errors.New("assertion rejected")
	}
	clear(signature)
	claims, err := segment(parts[1], 8192)
	if err != nil {
		return err
	}
	c := b.config
	nonce, _ := claims["jti"].(string)
	iat, iatOK := integer(claims["iat"])
	exp, expOK := integer(claims["exp"])
	now := time.Now().Unix()
	audienceOK := claims["aud"] == c.Audience
	if values, ok := claims["aud"].([]any); ok {
		audienceOK = len(values) == 1 && values[0] == c.Audience
	}
	if claims["iss"] != c.Issuer || claims["sub"] != c.Subject || claims["azp"] != c.ClientID || claims[c.RunClaim] != c.RunID || !audienceOK || !identifier(nonce) || !iatOK || !expOK || iat > now+1 || iat < now-10 || exp <= now+5 || exp <= iat || exp-iat > c.MaximumLifetimeSeconds {
		return errors.New("assertion rejected")
	}
	if nbf, exists := claims["nbf"]; exists {
		n, ok := integer(nbf)
		if !ok || n > now {
			return errors.New("assertion rejected")
		}
	}
	hash := sha256.Sum256([]byte(c.Issuer + "\x00" + nonce))
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, until := range b.delivered {
		if until <= now {
			delete(b.delivered, id)
		}
	}
	if _, exists := b.delivered[hash]; exists || len(b.delivered) >= 4096 {
		return errors.New("fresh assertion unavailable")
	}
	b.delivered[hash] = exp // Consume before delivery; failed writes never replay it.
	return nil
}
func (b *broker) original(ctx context.Context) ([]byte, error) {
	secret, err := private(b.config.ClientSecretFile, 8192)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	for _, v := range secret {
		if v <= 32 || v >= 127 {
			return nil, errors.New("client secret rejected")
		}
	}
	endpoint := b.config.TokenEndpoint
	if endpoint == "" {
		// Internal callers with the legacy configuration remain compatible.
		endpoint = b.config.Issuer + "/protocol/openid-connect/token"
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader("grant_type=client_credentials"))
	if err != nil {
		return nil, errors.New("issuer unavailable")
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	request.SetBasicAuth(url.QueryEscape(b.config.ClientID), url.QueryEscape(string(secret)))
	response, err := b.client.Do(request)
	if err != nil {
		return nil, errors.New("issuer unavailable")
	}
	defer response.Body.Close()
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || response.StatusCode != http.StatusOK {
		return nil, errors.New("issuer unavailable")
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 32769))
	if err != nil || len(raw) > 32768 {
		clear(raw)
		return nil, errors.New("issuer unavailable")
	}
	defer clear(raw)
	parsed, err := contracts.Parse(raw)
	if err != nil {
		return nil, errors.New("issuer unavailable")
	}
	value, ok := parsed.(map[string]any)
	if !ok {
		return nil, errors.New("issuer unavailable")
	}
	token, ok := value["access_token"].(string)
	tokenType, _ := value["token_type"].(string)
	if !ok || !strings.EqualFold(tokenType, "Bearer") || b.checkOriginal(token) != nil {
		return nil, errors.New("original assertion unavailable")
	}
	return []byte(token), nil
}
func configuredTelemetry(cfg configuration) (*runtimeconfig.Telemetry, error) {
	return runtimeconfig.NewTelemetry(cfg.Telemetry, os.Getenv("VERAXIV_RUNTIME_MODE") == "LOCAL_SANDBOX")
}
func (b *broker) instrument(telemetry *runtimeconfig.Telemetry) error {
	operation, err := telemetry.Operation("veraxiv-assertion-broker", "workload.assertion.exchange")
	if err != nil {
		return err
	}
	b.exchangeOperation = operation
	return nil
}
func (b *broker) exchange(ctx context.Context) (token []byte, err error) {
	err = b.exchangeOperation.Run(func() error {
		var callErr error
		token, callErr = b.original(ctx)
		return callErr
	})
	return
}

func (b *broker) serve(ctx context.Context, connection net.Conn) {
	defer connection.Close()
	peer, err := peerUID(connection)
	if err != nil || peer != b.config.PeerUID {
		return
	}
	_ = connection.SetDeadline(time.Now().Add(12 * time.Second))
	var header [4]byte
	if _, err := io.ReadFull(connection, header[:]); err != nil {
		return
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > 128 {
		return
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(connection, raw); err != nil {
		return
	}
	defer clear(raw)
	parsed, err := contracts.Parse(raw)
	if err != nil {
		return
	}
	request, ok := parsed.(map[string]any)
	if !ok || len(request) != 2 || request["schema_version"] != "1.0" || request["operation"] != "get-workload-assertion" {
		return
	}
	var trailing [1]byte
	if n, err := connection.Read(trailing[:]); n != 0 || err != io.EOF {
		return
	}
	call, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	token, err := b.exchange(call)
	if err != nil {
		return
	}
	defer clear(token)
	reply, err := json.Marshal(map[string]any{"schema_version": "1.0", "assertion": string(token)})
	if err != nil || len(reply) > 20000 {
		return
	}
	defer clear(reply)
	binary.BigEndian.PutUint32(header[:], uint32(len(reply)))
	if _, err = io.Copy(connection, bytes.NewReader(header[:])); err == nil {
		_, _ = io.Copy(connection, bytes.NewReader(reply))
	}
}
func run() error {
	if os.Geteuid() == 0 || len(os.Args) != 2 || !peerCredentialsSupported() {
		return errors.New("isolated issuer broker required")
	}
	raw, err := private(os.Args[1], 32768)
	if err != nil {
		return err
	}
	defer clear(raw)
	if _, err := contracts.Parse(raw); err != nil {
		return err
	}
	var config configuration
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&config) != nil {
		return errors.New("configuration rejected")
	}
	telemetry, err := configuredTelemetry(config)
	if err != nil {
		return err
	}
	defer telemetry.Close()
	b, err := newBroker(config)
	if err != nil {
		return err
	}
	defer b.client.CloseIdleConnections()
	if err := b.instrument(telemetry); err != nil {
		return err
	}
	parent, err := os.Lstat(filepath.Dir(config.SocketPath))
	if err != nil {
		return errors.New("private socket directory required")
	}
	stat, ok := parent.Sys().(*syscall.Stat_t)
	if !ok || !parent.IsDir() || stat.Uid != uint32(os.Geteuid()) || stat.Gid != config.SocketGID || parent.Mode().Perm() != 0710 {
		return errors.New("private socket directory required")
	}
	if _, err := os.Lstat(config.SocketPath); !os.IsNotExist(err) {
		return errors.New("socket occupied")
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: config.SocketPath, Net: "unix"})
	if err != nil {
		return errors.New("broker unavailable")
	}
	listener.SetUnlinkOnClose(true)
	defer listener.Close()
	if os.Chown(config.SocketPath, os.Geteuid(), int(config.SocketGID)) != nil || os.Chmod(config.SocketPath, 0660) != nil {
		return errors.New("socket boundary rejected")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go func() { <-ctx.Done(); _ = listener.Close() }()
	semaphore := make(chan struct{}, 2)
	var active sync.WaitGroup
	defer active.Wait()
	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("broker unavailable")
		}
		select {
		case semaphore <- struct{}{}:
			active.Add(1)
			go func() { defer active.Done(); defer func() { <-semaphore }(); b.serve(ctx, connection) }()
		default:
			_ = connection.Close()
		}
	}
}
func main() {
	if run() != nil {
		_, _ = os.Stderr.WriteString("ORIGINAL_ASSERTION_UNAVAILABLE\n")
		os.Exit(1)
	}
}
