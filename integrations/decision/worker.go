package decision

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	contracts "veraxiv.local/contracts-conformance"
	runtimeconfig "veraxiv.local/integrations/runtimeconfig"
)

type WorkerConfiguration struct {
	Provider         Configuration               `json:"provider"`
	ProviderID       string                      `json:"provider_id"`
	Runtime          runtimeconfig.Configuration `json:"runtime_configuration"`
	ProfilePath      string                      `json:"profile_path"`
	ProjectionBinary string                      `json:"projection_binary"`
	CredentialPath   string                      `json:"credential_path"`
}
type Worker struct {
	configuration WorkerConfiguration
	provider      *Client
	runtime       *runtimeconfig.Client
}

type workerProjection struct {
	Input        json.RawMessage `json:"input"`
	Semantics    string          `json:"semantics"`
	DeadlineMS   uint32          `json:"deadline_ms"`
	OutputType   string          `json:"output_type"`
	ChoiceRubric struct {
		Type              string            `json:"type"`
		Criteria          map[string]string `json:"criteria"`
		UnknownChoice     string            `json:"unknown_choice"`
		AnswerSpaceDigest string            `json:"answer_space_digest"`
	} `json:"choice_rubric"`
	ScoreRubric struct {
		Type              string   `json:"type"`
		Criteria          []string `json:"criteria"`
		UnknownChoice     string   `json:"unknown_choice"`
		AnswerSpaceDigest string   `json:"answer_space_digest"`
	} `json:"score_rubric"`
}

func NewWorker(configuration WorkerConfiguration) (*Worker, error) {
	if configuration.Runtime.Implementation != configuration.Provider.Implementation || configuration.Runtime.CredentialReference == nil ||
		len(configuration.ProviderID) == 0 || len(configuration.ProviderID) > 128 {
		return nil, ErrUnavailable
	}
	for _, path := range []string{configuration.ProfilePath, configuration.ProjectionBinary, configuration.CredentialPath} {
		if !filepath.IsAbs(path) {
			return nil, ErrUnavailable
		}
	}
	provider, err := New(configuration.Provider)
	if err != nil {
		return nil, err
	}
	runtime, err := runtimeconfig.NewModel(configuration.Runtime)
	if err != nil {
		return nil, err
	}
	return &Worker{configuration: configuration, provider: provider, runtime: runtime}, nil
}

// PrivateFile opens only a bounded owner-only regular file, never a symlink,
// FIFO, directory or shared inode. Credentials are not accepted from requests.
func PrivateFile(path string, maximum int64) ([]byte, error) {
	if !filepath.IsAbs(path) || maximum <= 0 {
		return nil, ErrUnavailable
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, ErrUnavailable
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 || info.Mode().Perm()&0077 != 0 || info.Size() > maximum {
		return nil, ErrUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(raw)) > maximum || len(raw) == 0 {
		clear(raw)
		return nil, ErrUnavailable
	}
	return raw, nil
}

type boundedOutput struct{ bytes.Buffer }

func (output *boundedOutput) Write(raw []byte) (int, error) {
	if len(raw) > 1_048_576-output.Len() {
		return 0, ErrUnavailable
	}
	return output.Buffer.Write(raw)
}
func (worker *Worker) check(ctx context.Context, mode string, input any) (json.RawMessage, error) {
	raw, err := json.Marshal(input)
	if err != nil || len(raw) > 1_048_576 {
		return nil, ErrUnavailable
	}
	defer clear(raw)
	deadline, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	command := exec.CommandContext(deadline, worker.configuration.ProjectionBinary, worker.configuration.ProfilePath, worker.configuration.Runtime.TrustPath, mode)
	command.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	command.Stdin = bytes.NewReader(raw)
	output := &boundedOutput{}
	command.Stdout = output
	command.Stderr = io.Discard
	if command.Run() != nil {
		return nil, ErrUnavailable
	}
	defer clear(output.Bytes())
	if _, err := contracts.Parse(output.Bytes()); err != nil {
		return nil, ErrUnavailable
	}
	return append(json.RawMessage(nil), output.Bytes()...), nil
}

// Applied acknowledges only loaded transport configuration, never provider
// availability or qualification. It consumes distinct original workload proofs.
func (worker *Worker) Applied(ctx context.Context) error {
	desired, err := worker.runtime.ReadModel(ctx, worker.configuration.ProviderID, worker.configuration.Provider.Model, worker.configuration.Provider.Version)
	if err != nil || !desired.Enabled {
		return ErrUnavailable
	}
	return worker.applied(ctx, desired)
}
func (worker *Worker) applied(ctx context.Context, desired runtimeconfig.ModelDesired) error {
	defer clear(desired.Witness)
	if err := worker.matchInstalledProfile(desired); err != nil {
		return err
	}
	if worker.configuration.Runtime.CredentialReference == nil && worker.configuration.Provider.Implementation == "GENERAL_LLM_SUMMARY" {
		return worker.runtime.Acknowledge(ctx, desired.Desired, "APPLIED", "NONE")
	}
	credential, err := PrivateFile(worker.configuration.CredentialPath, 8192)
	if err != nil {
		return err
	}
	defer clear(credential)
	for _, b := range credential {
		if b <= 32 || b >= 127 {
			return ErrUnavailable
		}
	}
	return worker.runtime.Acknowledge(ctx, desired.Desired, "APPLIED", "NONE")
}

func (worker *Worker) matchInstalledProfile(desired runtimeconfig.ModelDesired) error {
	profile, err := PrivateFile(worker.configuration.ProfilePath, 16384)
	if err != nil {
		return err
	}
	defer clear(profile)
	canonical, err := contracts.Canonicalize(profile)
	if err != nil {
		return ErrUnavailable
	}
	var envelope struct {
		Payload struct {
			Profile json.RawMessage `json:"profile"`
		} `json:"payload"`
	}
	if json.Unmarshal(desired.Witness, &envelope) != nil {
		return ErrUnavailable
	}
	expected, err := contracts.Canonicalize(envelope.Payload.Profile)
	if err != nil || !bytes.Equal(canonical, expected) {
		return ErrUnavailable
	}
	return nil
}

// No inference or credential-file check substitutes for provider health.
func (worker *Worker) Probe(ctx context.Context) (json.RawMessage, error) {
	unknown := json.RawMessage(`{"recorded":false,"status":"UNKNOWN"}`)
	if !worker.runtime.HealthConfigured() {
		return unknown, nil
	}
	c := worker.configuration
	desired, err := worker.runtime.ReadModel(ctx, c.ProviderID, c.Provider.Model, c.Provider.Version)
	if err != nil || !desired.Enabled {
		return unknown, nil
	}
	defer clear(desired.Witness)
	if worker.matchInstalledProfile(desired) != nil {
		return unknown, nil
	}
	started := time.Now()
	probe, cancel := context.WithTimeout(ctx, 10*time.Second)
	credential, err := PrivateFile(c.CredentialPath, 8192)
	status, reason := "UNAVAILABLE", "CREDENTIAL_UNAVAILABLE"
	if err == nil {
		status, reason = probeHostedMetadata(probe, c.Provider, worker.provider.http, credential)
	}
	clear(credential)
	cancel()
	if worker.runtime.RecordHealth(ctx, desired.Desired, status, reason, time.Since(started).Milliseconds()) != nil {
		return unknown, nil
	}
	return json.RawMessage(`{"recorded":true,"status":"` + status + `"}`), nil
}

// Evaluate receives a native-gateway projection, re-admits the actual current
// workload/configuration, then delegates exact schema/digest checks to Rust.
// Any unavailable boundary returns no signal. Models cannot issue permissions.
func (worker *Worker) Evaluate(ctx context.Context, request json.RawMessage) (json.RawMessage, error) {
	if len(request) == 0 || len(request) > 1_048_576 {
		return nil, ErrUnavailable
	}
	if _, err := contracts.Parse(request); err != nil {
		return nil, ErrUnavailable
	}
	desired, err := worker.runtime.ReadModel(ctx, worker.configuration.ProviderID, worker.configuration.Provider.Model, worker.configuration.Provider.Version)
	if err != nil || !desired.Enabled {
		return nil, ErrUnavailable
	}
	defer clear(desired.Witness)
	started := time.Now().UTC().Truncate(time.Millisecond)
	projected, err := worker.check(ctx, "project", map[string]any{"desired_witness": desired.Witness, "request": request})
	if err != nil {
		return nil, err
	}
	defer clear(projected)
	var projection workerProjection
	if json.Unmarshal(projected, &projection) != nil || projection.DeadlineMS == 0 {
		return nil, ErrUnavailable
	}
	defer clear(projection.Input)
	deadline := started.Add(time.Duration(projection.DeadlineMS) * time.Millisecond)
	call, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	credential, err := PrivateFile(worker.configuration.CredentialPath, 8192)
	if err != nil {
		return nil, err
	}
	defer clear(credential)
	result, err := worker.inferProjected(call, projection, credential)
	if err != nil {
		return nil, err
	}
	completed := time.Now().UTC().Truncate(time.Millisecond)
	result["desired_witness"] = desired.Witness
	result["request"] = request
	result["started_at"] = started.Format("2006-01-02T15:04:05.000Z")
	result["completed_at"] = completed.Format("2006-01-02T15:04:05.000Z")
	return worker.check(call, "finish", result)
}

// Only native-verified projection reaches this private dispatch method.
func (worker *Worker) inferProjected(ctx context.Context, projection workerProjection, credential []byte) (map[string]any, error) {
	if projection.OutputType == "score" {
		rubric := projection.ScoreRubric
		if rubric.Type != "score" || rubric.UnknownChoice != "" || len(rubric.Criteria) < 2 || len(rubric.Criteria) > 10 {
			return nil, ErrUnavailable
		}
		observed, err := worker.provider.Typed(ctx, Input{State: projection.Input, Semantics: projection.Semantics, DeadlineMS: projection.DeadlineMS}, TypedOutput{Type: "score", Levels: rubric.Criteria}, credential)
		if err != nil || observed.Abstained || observed.AnswerSpaceDigest != rubric.AnswerSpaceDigest {
			return nil, ErrUnavailable
		}
		return map[string]any{"typed_observation": observed}, nil
	}
	if projection.OutputType == "choice" {
		rubric := projection.ChoiceRubric
		if rubric.Type != "choice" || rubric.UnknownChoice != "unknown" {
			return nil, ErrUnavailable
		}
		observed, err := worker.provider.Typed(ctx, Input{State: projection.Input, Semantics: projection.Semantics, DeadlineMS: projection.DeadlineMS}, TypedOutput{Type: "choice", Choices: rubric.Criteria, UnknownChoice: rubric.UnknownChoice}, credential)
		if err != nil || observed.Abstained || observed.AnswerSpaceDigest != rubric.AnswerSpaceDigest {
			return nil, ErrUnavailable
		}
		return map[string]any{"typed_observation": observed}, nil
	}
	if projection.OutputType != "" && projection.OutputType != "binary" {
		return nil, ErrUnavailable
	}
	probability, err := worker.provider.Probability(ctx, Input{State: projection.Input, Semantics: projection.Semantics, DeadlineMS: projection.DeadlineMS}, credential)
	if err != nil {
		return nil, err
	}
	return map[string]any{"probability": probability}, nil
}
