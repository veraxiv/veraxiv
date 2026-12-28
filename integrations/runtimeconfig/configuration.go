// Package runtimeconfig applies a signed desired target configuration at the
// adapter boundary. Configuration and read-only health observations never
// authorize an action or establish execution evidence.
package runtimeconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	contracts "veraxiv.local/contracts-conformance"
)

type Configuration struct {
	TenantID               string           `json:"tenant_id"`
	ProfileID              string           `json:"profile_id"`
	PrincipalID            string           `json:"principal_id"`
	InstanceID             string           `json:"instance_id"`
	Implementation         string           `json:"implementation"`
	ManagedTargetReference string           `json:"managed_target_reference"`
	CredentialReference    *string          `json:"credential_reference"`
	IdentitySocket         string           `json:"identity_socket"`
	IdentityOwner          uint32           `json:"identity_owner"`
	IdentityGroup          *uint32          `json:"identity_group"`
	TrustPath              string           `json:"trust_path"`
	QueryBinary            string           `json:"query_binary"`
	CheckBinary            string           `json:"check_binary"`
	ReadAssertionFile      string           `json:"read_assertion_file"`
	AckAssertionFile       string           `json:"ack_assertion_file"`
	HealthAssertionFile    string           `json:"health_assertion_file,omitempty"`
	AssertionSource        *AssertionSource `json:"assertion_source,omitempty"`
}

// An on-demand broker is mutually exclusive with all projected token files.
// Its Rust helper checks the actual connected kernel peer before requesting
// one original proof. Native identity still verifies and consumes that proof.
type AssertionSource struct {
	SocketPath  string `json:"socket_path"`
	OwnerUID    uint32 `json:"owner_uid"`
	SocketGID   uint32 `json:"socket_gid"`
	QueryBinary string `json:"query_binary"`
}
type Client struct{ configuration Configuration }

// HealthConfigured avoids a provider read when no distinct observation proof
// can be presented. Availability of this reference is not identity admission.
func (client *Client) HealthConfigured() bool {
	return client.configuration.AssertionSource != nil || client.configuration.HealthAssertionFile != ""
}

type Desired struct {
	Revision      uint64
	WitnessDigest string
	Enabled       bool
}

func identifier(text string) bool {
	if len(text) == 0 || len(text) > 128 {
		return false
	}
	for i, b := range []byte(text) {
		alpha := b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
		if !alpha && (i == 0 || !bytes.ContainsRune([]byte("._:-"), rune(b))) {
			return false
		}
	}
	return true
}
func New(configuration Configuration) (*Client, error) {
	return newClient(configuration, false)
}

// NewModel preserves the same identity boundary with no managed target alias.
// Provider credentials and endpoints remain owned by the isolated model worker.
func NewModel(configuration Configuration) (*Client, error) {
	if configuration.Implementation == "GENERAL_LLM_SUMMARY" {
		return nil, errors.New("decision implementation rejected")
	}
	return newClient(configuration, true)
}
func NewAdvisory(configuration Configuration) (*Client, error) {
	if configuration.Implementation != "GENERAL_LLM_SUMMARY" {
		return nil, errors.New("advisory implementation rejected")
	}
	return newClient(configuration, true)
}
func newClient(configuration Configuration, model bool) (*Client, error) {
	if source := configuration.AssertionSource; source != nil {
		if configuration.ReadAssertionFile != "" || configuration.AckAssertionFile != "" || configuration.HealthAssertionFile != "" || !filepath.IsAbs(source.SocketPath) || len(source.SocketPath) > 100 || source.OwnerUID == 0 || source.SocketGID == 0 || !filepath.IsAbs(source.QueryBinary) {
			return nil, errors.New("original assertion source rejected")
		}
	}
	if configuration.HealthAssertionFile != "" && (!filepath.IsAbs(configuration.HealthAssertionFile) || configuration.HealthAssertionFile == configuration.ReadAssertionFile || configuration.HealthAssertionFile == configuration.AckAssertionFile) {
		return nil, errors.New("distinct private health assertion required")
	}
	if syscall.Geteuid() == 0 || !identifier(configuration.TenantID) || !identifier(configuration.ProfileID) || !identifier(configuration.PrincipalID) ||
		!identifier(configuration.InstanceID) || (!model && !identifier(configuration.ManagedTargetReference)) || (model && configuration.ManagedTargetReference != "") || configuration.IdentityOwner == 0 ||
		configuration.IdentityGroup != nil && *configuration.IdentityGroup == 0 ||
		configuration.CredentialReference != nil && !identifier(*configuration.CredentialReference) {
		return nil, errors.New("runtime configuration rejected")
	}
	if model {
		switch configuration.Implementation {
		case "TYPESAFE_JEV", "CLOUDFLARE_CLEF", "CLOUDFLARE_CLEF_FLASH", "OPENAI_DECISIONS", "GENERAL_LLM_SUMMARY":
		default:
			return nil, errors.New("model implementation rejected")
		}
	} else {
		switch configuration.Implementation {
		case "GITHUB", "CLOUD_RUN", "AZURE_BLOB", "AWS_IAM_READ_ONLY", "POSTGRES_NATIVE":
		default:
			return nil, errors.New("target implementation rejected")
		}
	}
	paths := []string{configuration.IdentitySocket, configuration.TrustPath, configuration.QueryBinary, configuration.CheckBinary}
	if configuration.AssertionSource == nil {
		paths = append(paths, configuration.ReadAssertionFile, configuration.AckAssertionFile)
	}
	for _, path := range paths {
		if !filepath.IsAbs(path) {
			return nil, errors.New("runtime configuration path rejected")
		}
	}
	if configuration.AssertionSource == nil && configuration.ReadAssertionFile == configuration.AckAssertionFile {
		return nil, errors.New("distinct one-use assertions required")
	}
	return &Client{configuration: configuration}, nil
}

type boundedOutput struct {
	bytes.Buffer
	limit int
}

func (output *boundedOutput) Write(value []byte) (int, error) {
	if len(value) > output.limit-output.Len() {
		return 0, errors.New("native output exceeded bound")
	}
	return output.Buffer.Write(value)
}
func command(ctx context.Context, binary string, args []string, input []byte) ([]byte, error) {
	timeout, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(timeout, binary, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(input)
	output := &boundedOutput{limit: 98_304}
	cmd.Stdout = output
	cmd.Stderr = io.Discard
	if cmd.Run() != nil {
		return nil, errors.New("native runtime configuration unavailable")
	}
	return append([]byte(nil), output.Bytes()...), nil
}
func assertion(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("fresh assertion unavailable")
	}
	defer file.Close()
	metadata, err := file.Stat()
	if err != nil {
		return nil, errors.New("fresh assertion unavailable")
	}
	stat, ok := metadata.Sys().(*syscall.Stat_t)
	if !ok || !metadata.Mode().IsRegular() || stat.Uid != uint32(syscall.Geteuid()) || stat.Nlink != 1 || metadata.Mode().Perm()&0077 != 0 || metadata.Size() > 16_384 {
		return nil, errors.New("fresh assertion rejected")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 16_385))
	if err != nil || len(raw) == 0 || len(raw) > 16_384 {
		return nil, errors.New("fresh assertion rejected")
	}
	for _, b := range raw {
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || bytes.ContainsRune([]byte("._~-"), rune(b))) {
			clear(raw)
			return nil, errors.New("fresh assertion rejected")
		}
	}
	return raw, nil
}
func (client *Client) query(ctx context.Context, operation string, body any, tokenPath string) (json.RawMessage, error) {
	var token []byte
	var err error
	if source := client.configuration.AssertionSource; source != nil {
		call, cancel := context.WithTimeout(ctx, 16*time.Second)
		token, err = command(call, source.QueryBinary, []string{source.SocketPath, strconv.FormatUint(uint64(source.OwnerUID), 10), strconv.FormatUint(uint64(source.SocketGID), 10)}, nil)
		cancel()
		if err == nil && (len(token) == 0 || len(token) > 16384 || bytes.Count(token, []byte(".")) != 2) {
			err = errors.New("original assertion unavailable")
		}
		for _, b := range token {
			if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || bytes.ContainsRune([]byte("._-"), rune(b))) {
				err = errors.New("original assertion rejected")
				break
			}
		}
	} else {
		token, err = assertion(tokenPath)
	}
	if err != nil {
		clear(token)
		return nil, err
	}
	defer clear(token)
	raw, err := json.Marshal(map[string]any{"schema_version": "1.0", "operation": operation, "body": body})
	if err != nil {
		return nil, errors.New("runtime request rejected")
	}
	frame := append([]byte("Authorization: Bearer "), token...)
	frame = append(frame, '\n')
	frame = append(frame, raw...)
	defer clear(frame)
	group := "private"
	if client.configuration.IdentityGroup != nil {
		group = strconv.FormatUint(uint64(*client.configuration.IdentityGroup), 10)
	}
	output, err := command(ctx, client.configuration.QueryBinary, []string{client.configuration.IdentitySocket, strconv.FormatUint(uint64(client.configuration.IdentityOwner), 10), group}, frame)
	if err != nil {
		return nil, err
	}
	if _, err = contracts.Parse(output); err != nil {
		return nil, errors.New("runtime response rejected")
	}
	var response struct {
		Status int             `json:"status"`
		Data   json.RawMessage `json:"data"`
	}
	if json.Unmarshal(output, &response) != nil || response.Status != 200 {
		return nil, errors.New("runtime response rejected")
	}
	return response.Data, nil
}
func (client *Client) Read(ctx context.Context) (Desired, error) {
	response, checked, err := client.readVerified(ctx)
	if err != nil {
		return Desired{}, err
	}
	digest := response.WitnessDigest
	facts := checked.Facts
	var witness struct {
		Revision uint64 `json:"revision"`
		Profile  struct {
			Category        string `json:"category"`
			Implementation  string `json:"implementation"`
			RuntimeIdentity string `json:"runtime_identity"`
			Target          string `json:"managed_target_reference"`
		} `json:"profile"`
		Configuration struct {
			Enabled    bool    `json:"enabled"`
			Credential *string `json:"credential_reference"`
			Target     struct {
				Reference string `json:"managed_target_reference"`
			} `json:"target"`
		} `json:"configuration"`
	}
	if json.Unmarshal(facts, &witness) != nil || witness.Revision != response.Revision || witness.Profile.Category != "TARGET_ADAPTER" ||
		witness.Profile.Implementation != client.configuration.Implementation || witness.Profile.RuntimeIdentity != client.configuration.PrincipalID ||
		witness.Profile.Target != client.configuration.ManagedTargetReference || witness.Configuration.Target.Reference != client.configuration.ManagedTargetReference ||
		!sameReference(witness.Configuration.Credential, client.configuration.CredentialReference) {
		return Desired{}, errors.New("runtime profile mismatch")
	}
	return Desired{Revision: response.Revision, WitnessDigest: digest, Enabled: witness.Configuration.Enabled}, nil
}

type readResponse struct {
	TenantID      string          `json:"tenant_id"`
	ProfileID     string          `json:"profile_id"`
	PrincipalID   string          `json:"principal_id"`
	InstanceID    string          `json:"instance_id"`
	Revision      uint64          `json:"revision"`
	WitnessDigest string          `json:"witness_digest"`
	Witness       json.RawMessage `json:"desired_witness"`
}
type checkedWitness struct {
	Facts         json.RawMessage `json:"facts"`
	WitnessDigest string          `json:"witness_digest"`
}

func (client *Client) readVerified(ctx context.Context) (readResponse, checkedWitness, error) {
	raw, err := client.query(ctx, "read-runtime-configuration", map[string]any{"profile_id": client.configuration.ProfileID}, client.configuration.ReadAssertionFile)
	if err != nil {
		return readResponse{}, checkedWitness{}, err
	}
	var response readResponse
	if json.Unmarshal(raw, &response) != nil || response.TenantID != client.configuration.TenantID || response.ProfileID != client.configuration.ProfileID ||
		response.PrincipalID != client.configuration.PrincipalID || response.InstanceID != client.configuration.InstanceID || response.Revision == 0 {
		return readResponse{}, checkedWitness{}, errors.New("runtime identity mismatch")
	}
	canonical, err := contracts.Canonicalize(response.Witness)
	if err != nil {
		return readResponse{}, checkedWitness{}, errors.New("runtime witness rejected")
	}
	hash := sha256.Sum256(canonical)
	digest := fmt.Sprintf("sha256:%x", hash)
	if response.WitnessDigest != digest {
		return readResponse{}, checkedWitness{}, errors.New("runtime witness changed")
	}
	facts, err := command(ctx, client.configuration.CheckBinary, []string{client.configuration.TrustPath, client.configuration.TenantID, client.configuration.ProfileID}, canonical)
	if err != nil {
		return readResponse{}, checkedWitness{}, err
	}
	if _, err = contracts.Parse(facts); err != nil {
		return readResponse{}, checkedWitness{}, errors.New("runtime witness rejected")
	}
	var checked checkedWitness
	if json.Unmarshal(facts, &checked) != nil || checked.WitnessDigest != digest {
		return readResponse{}, checkedWitness{}, errors.New("runtime witness rejected")
	}
	return response, checked, nil
}

type ModelDesired struct {
	Desired
	Witness json.RawMessage
}

// ReadModel checks the currently authenticated workload before returning the
// original independently verified witness to the Rust projection boundary.
func (client *Client) ReadModel(ctx context.Context, providerID, model, version string) (ModelDesired, error) {
	if client.configuration.Implementation == "GENERAL_LLM_SUMMARY" {
		return ModelDesired{}, errors.New("decision implementation rejected")
	}
	return client.readProvider(ctx, providerID, model, version, "DECISION_MODEL")
}
func (client *Client) ReadAdvisory(ctx context.Context, providerID, model, version string) (ModelDesired, error) {
	if client.configuration.Implementation != "GENERAL_LLM_SUMMARY" {
		return ModelDesired{}, errors.New("advisory implementation rejected")
	}
	return client.readProvider(ctx, providerID, model, version, "ADVISORY_SUMMARY")
}
func (client *Client) readProvider(ctx context.Context, providerID, model, version, category string) (ModelDesired, error) {
	response, checked, err := client.readVerified(ctx)
	if err != nil {
		return ModelDesired{}, err
	}
	var facts struct {
		Revision uint64 `json:"revision"`
		Profile  struct {
			Category        string `json:"category"`
			Implementation  string `json:"implementation"`
			RuntimeIdentity string `json:"runtime_identity"`
			ProviderID      string `json:"provider_id"`
			Model           string `json:"provider_model"`
			Version         string `json:"provider_version"`
		} `json:"profile"`
		Configuration struct {
			Enabled    bool    `json:"enabled"`
			Credential *string `json:"credential_reference"`
		} `json:"configuration"`
	}
	if json.Unmarshal(checked.Facts, &facts) != nil || facts.Revision != response.Revision || facts.Profile.Category != category ||
		facts.Profile.Implementation != client.configuration.Implementation || facts.Profile.RuntimeIdentity != client.configuration.PrincipalID ||
		facts.Profile.ProviderID != providerID || facts.Profile.Model != model || facts.Profile.Version != version ||
		!sameReference(facts.Configuration.Credential, client.configuration.CredentialReference) {
		return ModelDesired{}, errors.New("runtime model profile mismatch")
	}
	return ModelDesired{Desired: Desired{Revision: response.Revision, WitnessDigest: response.WitnessDigest, Enabled: facts.Configuration.Enabled}, Witness: response.Witness}, nil
}
func sameReference(left, right *string) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

// Acknowledge is called only after the adapter installed its matching fixed
// configuration. It is not provider health, readiness or execution evidence.
func (client *Client) Acknowledge(ctx context.Context, desired Desired, status, reason string) error {
	raw, err := client.query(ctx, "acknowledge-runtime-configuration", map[string]any{"profile_id": client.configuration.ProfileID, "revision": desired.Revision,
		"witness_digest": desired.WitnessDigest, "status": status, "reason_code": reason}, client.configuration.AckAssertionFile)
	if err != nil {
		return err
	}
	var response struct {
		TenantID      string `json:"tenant_id"`
		PrincipalID   string `json:"principal_id"`
		InstanceID    string `json:"instance_id"`
		Revision      uint64 `json:"revision"`
		Status        string `json:"status"`
		ProfileID     string `json:"profile_id"`
		WitnessDigest string `json:"witness_digest"`
		Reason        string `json:"reason_code"`
	}
	if json.Unmarshal(raw, &response) != nil || response.TenantID != client.configuration.TenantID || response.PrincipalID != client.configuration.PrincipalID ||
		response.InstanceID != client.configuration.InstanceID || response.Revision != desired.Revision || response.Status != status ||
		response.ProfileID != client.configuration.ProfileID || response.WitnessDigest != desired.WitnessDigest || response.Reason != reason {
		return errors.New("runtime acknowledgement unconfirmed")
	}
	return nil
}

// RecordHealth consumes a separate original proof and binds the observation to
// the revision that was actually probed. Native identity rechecks current state.
func (client *Client) RecordHealth(ctx context.Context, desired Desired, status, reason string, duration int64) error {
	if !client.HealthConfigured() || !desired.Enabled || desired.Revision == 0 || duration < 0 || duration > 30_000 ||
		(status != "AVAILABLE" && status != "UNAVAILABLE" && status != "DEGRADED") ||
		(status == "AVAILABLE") != (reason == "NONE") {
		return errors.New("health observation rejected")
	}
	switch reason {
	case "NONE", "CREDENTIAL_UNAVAILABLE", "TARGET_UNAVAILABLE", "RATE_LIMITED", "TIMEOUT", "CONFIGURATION_REJECTED", "MODEL_VISIBILITY_UNKNOWN":
	default:
		return errors.New("health observation rejected")
	}
	raw, err := client.query(ctx, "record-runtime-health", map[string]any{"profile_id": client.configuration.ProfileID,
		"revision": desired.Revision, "witness_digest": desired.WitnessDigest, "status": status, "reason_code": reason, "duration_ms": duration}, client.configuration.HealthAssertionFile)
	if err != nil {
		return err
	}
	var response struct {
		TenantID      string `json:"tenant_id"`
		ProfileID     string `json:"profile_id"`
		PrincipalID   string `json:"principal_id"`
		InstanceID    string `json:"instance_id"`
		Revision      uint64 `json:"revision"`
		Status        string `json:"status"`
		Reason        string `json:"reason_code"`
		Duration      int64  `json:"duration_ms"`
		WitnessDigest string `json:"witness_digest"`
		ProbeScope    string `json:"probe_scope"`
	}
	if json.Unmarshal(raw, &response) != nil || response.WitnessDigest != desired.WitnessDigest ||
		(response.ProbeScope != "TARGET_READ" && response.ProbeScope != "LOCAL_MODEL_INVENTORY" && response.ProbeScope != "HOSTED_MODEL_METADATA") ||
		response.TenantID != client.configuration.TenantID || response.ProfileID != client.configuration.ProfileID ||
		response.PrincipalID != client.configuration.PrincipalID || response.InstanceID != client.configuration.InstanceID || response.Revision != desired.Revision ||
		response.Status != status || response.Reason != reason || response.Duration != duration {
		return errors.New("health observation unconfirmed")
	}
	return nil
}

// Guard checks current desired configuration for each incoming RPC. Outages,
// stale/replayed assertions, removed profiles and disabled settings fail closed.
// The wrapped managed adapter retains its own exact authorization checks.
func (client *Client) Guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		desired, err := client.Read(request.Context())
		if err != nil || !desired.Enabled {
			writer.Header().Set("Content-Type", "application/json")
			writer.Header().Set("Cache-Control", "no-store")
			writer.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(writer, `{"status":"FAILED","error":"runtime_configuration_unavailable"}`)
			return
		}
		next.ServeHTTP(writer, request)
	})
}

// WithProbe exposes only an explicit read-only target probe on the existing
// peer-authenticated private adapter socket. It accepts no target/body selector.
func (client *Client) WithProbe(next http.Handler, probe func(context.Context) error) http.Handler {
	guarded := client.Guard(next)
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/v1/health/target" {
			guarded.ServeHTTP(writer, request)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		writer.Header().Set("Cache-Control", "no-store")
		unavailable := func() {
			writer.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(writer, `{"recorded":false,"status":"UNKNOWN"}`)
		}
		if request.Method != http.MethodPost || request.URL.RawQuery != "" || request.ContentLength != 0 || len(request.TransferEncoding) != 0 || probe == nil || !client.HealthConfigured() {
			unavailable()
			return
		}
		desired, err := client.Read(request.Context())
		if err != nil || !desired.Enabled {
			unavailable()
			return
		}
		ctx, cancel := context.WithTimeout(request.Context(), 15*time.Second)
		defer cancel()
		start := time.Now()
		err = probe(ctx)
		duration := time.Since(start).Milliseconds()
		if duration < 0 || duration > 30_000 {
			unavailable()
			return
		}
		status, reason := "AVAILABLE", "NONE"
		if err != nil {
			status, reason = "UNAVAILABLE", "TARGET_UNAVAILABLE"
			if ctx.Err() != nil {
				reason = "TIMEOUT"
			}
		}
		raw, err := client.query(request.Context(), "record-runtime-health", map[string]any{"profile_id": client.configuration.ProfileID,
			"revision": desired.Revision, "witness_digest": desired.WitnessDigest, "status": status, "reason_code": reason, "duration_ms": duration}, client.configuration.HealthAssertionFile)
		if err != nil {
			unavailable()
			return
		}
		var response struct {
			TenantID    string `json:"tenant_id"`
			PrincipalID string `json:"principal_id"`
			InstanceID  string `json:"instance_id"`
			Revision    uint64 `json:"revision"`
			Status      string `json:"status"`
		}
		if json.Unmarshal(raw, &response) != nil || response.TenantID != client.configuration.TenantID || response.PrincipalID != client.configuration.PrincipalID ||
			response.InstanceID != client.configuration.InstanceID || response.Revision != desired.Revision || response.Status != status {
			unavailable()
			return
		}
		_, _ = io.WriteString(writer, `{"recorded":true,"status":"`+status+`"}`)
	})
}

// ApplyInstalled acknowledges fixed client/credential configuration that the
// caller already installed, then adds a current desired-state check to every
// handler. It does not claim listeners are serving or providers are healthy.
func ApplyInstalled(configuration *Configuration, implementation string, handlers ...http.Handler) ([]http.Handler, error) {
	return ApplyInstalledWithProbe(configuration, implementation, nil, handlers...)
}
func ApplyInstalledWithProbe(configuration *Configuration, implementation string, probe func(context.Context) error, handlers ...http.Handler) ([]http.Handler, error) {
	if configuration == nil {
		return handlers, nil
	}
	if configuration.Implementation != implementation {
		return nil, errors.New("runtime implementation mismatch")
	}
	client, err := New(*configuration)
	if err != nil {
		return nil, err
	}
	desired, err := client.Read(context.Background())
	if err != nil {
		return nil, err
	}
	if err = client.Acknowledge(context.Background(), desired, "APPLIED", "NONE"); err != nil {
		return nil, err
	}
	result := make([]http.Handler, len(handlers))
	for index, handler := range handlers {
		if handler == nil {
			return nil, errors.New("runtime handler unavailable")
		}
		result[index] = client.WithProbe(handler, probe)
	}
	return result, nil
}
