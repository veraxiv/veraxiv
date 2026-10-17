package decision

import (
	"context"
	"encoding/json"
	"math"
	"sync"
	"time"
)

// EvidenceReviewWorker has no signing or execution operation. Every egress is
// projected against the original workload's current signed desired settings.
type EvidenceReviewWorker struct{ *Worker }

func NewEvidenceReviewWorker(c WorkerConfiguration) (*EvidenceReviewWorker, error) {
	w, err := NewWorker(c)
	if err != nil {
		return nil, err
	}
	return &EvidenceReviewWorker{w}, nil
}
func reviewProbabilities(ctx context.Context, provider ProbabilityProvider, input json.RawMessage, credential []byte, deadline uint32) (map[string]float64, error) {
	if deadline == 0 || deadline > 5000 {
		return nil, ErrUnavailable
	}
	call, cancel := context.WithTimeout(ctx, time.Duration(deadline)*time.Millisecond)
	defer cancel()
	result := map[string]float64{}
	var lock sync.Mutex
	var wait sync.WaitGroup
	failed := false
	for name, question := range evidenceQuestions {
		wait.Go(func() {
			p, err := provider.Probability(call, Input{State: input, Semantics: question, DeadlineMS: deadline}, credential)
			lock.Lock()
			defer lock.Unlock()
			if err != nil || math.IsNaN(p) || math.IsInf(p, 0) || p < 0 || p > 1 {
				failed = true
				return
			}
			result[name] = p
		})
	}
	wait.Wait()
	if failed || call.Err() != nil {
		return nil, ErrUnavailable
	}
	return result, nil
}
func (worker *EvidenceReviewWorker) Evaluate(ctx context.Context, request json.RawMessage) (json.RawMessage, error) {
	if len(request) == 0 || len(request) > 65536 {
		return nil, ErrUnavailable
	}
	c := worker.configuration
	desired, err := worker.runtime.ReadModel(ctx, c.ProviderID, c.Provider.Model, c.Provider.Version)
	if err != nil || !desired.Enabled {
		return nil, ErrUnavailable
	}
	defer clear(desired.Witness)
	started := time.Now().UTC().Truncate(time.Millisecond)
	projected, err := worker.check(ctx, "review-project", map[string]any{"desired_witness": desired.Witness, "request": request})
	if err != nil {
		return nil, err
	}
	defer clear(projected)
	var p struct {
		Input    json.RawMessage `json:"input"`
		Deadline uint32          `json:"deadline_ms"`
	}
	if json.Unmarshal(projected, &p) != nil {
		return nil, ErrUnavailable
	}
	defer clear(p.Input)
	call, cancel := context.WithDeadline(ctx, started.Add(time.Duration(p.Deadline)*time.Millisecond))
	defer cancel()
	credential, err := PrivateFile(c.CredentialPath, 8192)
	if err != nil {
		return nil, err
	}
	defer clear(credential)
	probabilities, err := reviewProbabilities(call, worker.provider, p.Input, credential, p.Deadline)
	if err != nil {
		return nil, err
	}
	// Re-admit current desired state after inference: disable/revision changes
	// discard output rather than returning a judgment under superseded consent.
	current, err := worker.runtime.ReadModel(call, c.ProviderID, c.Provider.Model, c.Provider.Version)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer clear(current.Witness)
	if !current.Enabled || string(current.Witness) != string(desired.Witness) {
		return nil, ErrUnavailable
	}
	return worker.check(call, "review-finish", map[string]any{"desired_witness": current.Witness, "request": request, "probabilities": probabilities,
		"started_at": started.Format("2006-01-02T15:04:05.000Z"), "completed_at": time.Now().UTC().Truncate(time.Millisecond).Format("2006-01-02T15:04:05.000Z")})
}
