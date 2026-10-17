package decision

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Local HTTP protocol fixtures only; no hosted model accuracy or qualification.
func typedFixture(t *testing.T, answer any) (*Client, *atomic.Int32, *map[string]any) {
	t.Helper()
	calls := &atomic.Int32{}
	captured := map[string]any{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer fixture-only-key" {
			t.Error("exact transport request required")
		}
		if json.NewDecoder(r.Body).Decode(&captured) != nil {
			t.Error("JSON request required")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"model": "jev-1.13.0", "answers": map[string]any{"veraxiv_typed": answer}})
	}))
	t.Cleanup(server.Close)
	client, err := New(Configuration{Implementation: "TYPESAFE_JEV", Model: "jev-1.13.0", Version: "fixture-version"})
	if err != nil {
		t.Fatal(err)
	}
	client.endpoint = server.URL
	return client, calls, &captured
}
func typedInput() Input {
	return Input{State: json.RawMessage(`{"action":{"reason":"Synthetic protocol fixture"},"facts":{"effect":"unknown"}}`), Semantics: "Choose the declared bounded effect; unknown remains unknown", DeadlineMS: 1000}
}
func typedChoice() TypedOutput {
	return TypedOutput{Type: "choice", Choices: map[string]string{"read": "Read only", "delete": "Permanent deletion", "unknown": "No confident classification"}, UnknownChoice: "unknown"}
}
func choiceAnswer() map[string]any {
	return map[string]any{"type": "choice", "choice": "delete", "confidence": 0.7, "probabilities": map[string]float64{"read": 0.1, "delete": 0.8, "unknown": 0.1}}
}
func TestTypedChoiceExactWireAndClosedAnswer(t *testing.T) {
	client, calls, request := typedFixture(t, choiceAnswer())
	result, err := client.Typed(context.Background(), typedInput(), typedChoice(), []byte("fixture-only-key"))
	if err != nil {
		t.Fatal(err)
	}
	if result.Choice != "delete" || result.Type != "choice" || result.Abstained || result.Confidence != 0.7 || result.Probabilities["delete"] != 0.8 || !strings.HasPrefix(result.AnswerSpaceDigest, "sha256:") {
		t.Fatal("exact untrusted result required")
	}
	if calls.Load() != 1 {
		t.Fatal("one request required")
	}
	questions := (*request)["questions"].(map[string]any)
	question := questions["veraxiv_typed"].(map[string]any)
	if question["type"] != "choice" || len(question["criteria"].(map[string]any)) != 3 {
		t.Fatal("reviewed closed criteria required")
	}
}
func TestTypedUnknownChoicePreservesAbstention(t *testing.T) {
	answer := choiceAnswer()
	answer["choice"] = "unknown"
	answer["probabilities"] = map[string]float64{"read": 0.1, "delete": 0.1, "unknown": 0.8}
	client, _, _ := typedFixture(t, answer)
	result, err := client.Typed(context.Background(), typedInput(), typedChoice(), []byte("fixture-only-key"))
	if err != nil || !result.Abstained || result.Choice != "unknown" {
		t.Fatal("unknown cannot become a classification")
	}
}
func TestTypedChoiceRejectsMissingInventedInvalidDistributionAndNonmaxChoice(t *testing.T) {
	for _, alter := range []func(map[string]any){func(a map[string]any) { a["choice"] = "invented" }, func(a map[string]any) { a["choice"] = "read" }, func(a map[string]any) { a["confidence"] = 1.1 }, func(a map[string]any) { a["permission"] = "ALLOW" }, func(a map[string]any) { a["probabilities"] = map[string]float64{"read": 0.1, "delete": 0.8} }, func(a map[string]any) {
		a["probabilities"] = map[string]float64{"read": 0.1, "delete": 0.8, "unknown": 0.2}
	}} {
		answer := choiceAnswer()
		alter(answer)
		client, _, _ := typedFixture(t, answer)
		if _, err := client.Typed(context.Background(), typedInput(), typedChoice(), []byte("fixture-only-key")); err == nil {
			t.Fatal("malformed provider data must be unavailable")
		}
	}
}
func scoreAnswer() map[string]any {
	return map[string]any{"type": "score", "score": 1.2, "confidence": 0.4, "probabilities": map[string]float64{"0": 0.1, "1": 0.6, "2": 0.3}, "legend": map[string]string{"0": "No impact", "1": "Limited impact", "2": "Severe impact"}}
}
func typedScore() TypedOutput {
	return TypedOutput{Type: "score", Levels: []string{"No impact", "Limited impact", "Severe impact"}}
}
func TestTypedScoreRetainsRawRubricAndExplicitNormalization(t *testing.T) {
	client, _, _ := typedFixture(t, scoreAnswer())
	result, err := client.Typed(context.Background(), typedInput(), typedScore(), []byte("fixture-only-key"))
	if err != nil || result.RawScore != 1.2 || result.Score != 0.6 || result.Confidence != 0.4 || result.Type != "score" {
		t.Fatal("raw score and normalization must match exact rubric")
	}
}
func TestTypedScoreRejectsAlteredLegendMeanRangeAndProbabilityKeys(t *testing.T) {
	for _, alter := range []func(map[string]any){func(a map[string]any) { a["score"] = 1.8 }, func(a map[string]any) { a["score"] = 3.0 }, func(a map[string]any) {
		a["legend"] = map[string]string{"0": "Severe impact", "1": "Limited impact", "2": "No impact"}
	}, func(a map[string]any) { a["probabilities"] = map[string]float64{"0": 0.1, "1": 0.6, "unknown": 0.3} }, func(a map[string]any) { a["confidence"] = -0.1 }} {
		answer := scoreAnswer()
		alter(answer)
		client, _, _ := typedFixture(t, answer)
		if _, err := client.Typed(context.Background(), typedInput(), typedScore(), []byte("fixture-only-key")); err == nil {
			t.Fatal("invalid score is unavailable")
		}
	}
}
func TestTypedUnsupportedAndMissingUnknownCannotSendCredential(t *testing.T) {
	client, calls, _ := typedFixture(t, choiceAnswer())
	for _, output := range []TypedOutput{{Type: "record"}, {Type: "binary"}, {Type: "choice", Choices: map[string]string{"read": "Read", "delete": "Delete"}}, {Type: "score", Levels: []string{"Only one"}}} {
		if _, err := client.Typed(context.Background(), typedInput(), output, []byte("fixture-only-key")); err == nil {
			t.Fatal("unsupported rubric must fail before egress")
		}
	}
	client.configuration.Implementation = "CLOUDFLARE_CLEF"
	if _, err := client.Typed(context.Background(), typedInput(), typedChoice(), []byte("fixture-only-key")); err == nil {
		t.Fatal("unsupported implementation must be unavailable")
	}
	if calls.Load() != 0 {
		t.Fatal("credentials cannot reach unsupported target")
	}
}
func TestTypedExactModelDuplicateJSONAndAdditionalAnswersAreUnavailable(t *testing.T) {
	for _, body := range []string{`{"model":"jev-latest","answers":{"veraxiv_typed":{"type":"choice","choice":"delete","confidence":0.7,"probabilities":{"read":0.1,"delete":0.8,"unknown":0.1}}}}`, `{"model":"jev-1.13.0","model":"jev-1.13.0","answers":{}}`, `{"model":"jev-1.13.0","answers":{"veraxiv_typed":{},"extra":{}}}`} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, body)
		}))
		client, _ := New(Configuration{Implementation: "TYPESAFE_JEV", Model: "jev-1.13.0", Version: "fixture-version"})
		client.endpoint = server.URL
		if _, err := client.Typed(context.Background(), typedInput(), typedChoice(), []byte("fixture-only-key")); err == nil {
			t.Fatal("exact model and single strict answer required")
		}
		server.Close()
	}
}
func TestTypedDeadlineBoundsErrorsAndDoesNotRetry(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		time.Sleep(40 * time.Millisecond)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()
	client, _ := New(Configuration{Implementation: "TYPESAFE_JEV", Model: "jev-1.13.0", Version: "fixture-version"})
	client.endpoint = server.URL
	input := typedInput()
	input.DeadlineMS = 10
	if _, err := client.Typed(context.Background(), input, typedChoice(), []byte("fixture-only-key")); err == nil {
		t.Fatal("deadline cannot produce a result")
	}
	if calls.Load() != 1 {
		t.Fatal("one bounded attempt required")
	}
	input.DeadlineMS = 1000
	if _, err := client.Typed(context.Background(), input, typedChoice(), []byte("fixture-only-key")); err == nil {
		t.Fatal("429 cannot produce a result")
	}
	if calls.Load() != 2 {
		t.Fatal("no automatic retries")
	}
}
func TestTypedInvalidStateCredentialsAndBoundsRefuseBeforeEgress(t *testing.T) {
	client, calls, _ := typedFixture(t, choiceAnswer())
	for _, state := range []json.RawMessage{json.RawMessage(`{"duplicate":1,"duplicate":2}`), json.RawMessage(strings.Repeat("x", 65537))} {
		input := typedInput()
		input.State = state
		if _, err := client.Typed(context.Background(), input, typedChoice(), []byte("fixture-only-key")); err == nil {
			t.Fatal("invalid state cannot be disclosed")
		}
	}
	if _, err := client.Typed(context.Background(), typedInput(), typedChoice(), []byte("secret\nheader")); err == nil {
		t.Fatal("invalid credential cannot be used")
	}
	if calls.Load() != 0 {
		t.Fatal("invalid request sent to provider")
	}
}
func TestTypedWorkerDispatchUsesNativeChoiceProjectionAndExactDigest(t *testing.T) {
	client, calls, _ := typedFixture(t, choiceAnswer())
	worker := &Worker{provider: client}
	output, err := client.Typed(context.Background(), typedInput(), typedChoice(), []byte("fixture-only-key"))
	if err != nil {
		t.Fatal(err)
	}
	projection := workerProjection{Input: typedInput().State, Semantics: typedInput().Semantics, DeadlineMS: 1000, OutputType: "choice"}
	projection.ChoiceRubric.Type = "choice"
	projection.ChoiceRubric.Criteria = typedChoice().Choices
	projection.ChoiceRubric.UnknownChoice = "unknown"
	projection.ChoiceRubric.AnswerSpaceDigest = output.AnswerSpaceDigest
	result, err := worker.inferProjected(context.Background(), projection, []byte("fixture-only-key"))
	if err != nil {
		t.Fatal(err)
	}
	observed, ok := result["typed_observation"].(TypedObservation)
	if !ok || observed.Choice != "delete" || len(result) != 1 || calls.Load() != 2 {
		t.Fatal("typed finish payload only")
	}
	projection.ChoiceRubric.AnswerSpaceDigest = "sha256:" + strings.Repeat("0", 64)
	if _, err := worker.inferProjected(context.Background(), projection, []byte("fixture-only-key")); err == nil {
		t.Fatal("rebound rubric cannot finish")
	}
}
func TestTypedWorkerDispatchUnknownNeverBecomesBinarySignal(t *testing.T) {
	answer := choiceAnswer()
	answer["choice"] = "unknown"
	answer["probabilities"] = map[string]float64{"read": 0.1, "delete": 0.1, "unknown": 0.8}
	client, _, _ := typedFixture(t, answer)
	worker := &Worker{provider: client}
	projection := workerProjection{Input: typedInput().State, Semantics: typedInput().Semantics, DeadlineMS: 1000, OutputType: "choice"}
	projection.ChoiceRubric.Type = "choice"
	projection.ChoiceRubric.Criteria = typedChoice().Choices
	projection.ChoiceRubric.UnknownChoice = "unknown"
	if _, err := worker.inferProjected(context.Background(), projection, []byte("fixture-only-key")); err == nil {
		t.Fatal("unknown cannot emit a signal")
	}
}
func TestTypedWorkerUnsupportedProjectionNeverCallsProvider(t *testing.T) {
	client, calls, _ := typedFixture(t, choiceAnswer())
	worker := &Worker{provider: client}
	for _, kind := range []string{"score", "record", "unrecognized"} {
		projection := workerProjection{Input: typedInput().State, Semantics: typedInput().Semantics, DeadlineMS: 1000, OutputType: kind}
		if _, err := worker.inferProjected(context.Background(), projection, []byte("fixture-only-key")); err == nil {
			t.Fatal("unsupported native mode must remain unavailable")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("unsupported output attempted inference")
	}
}

func scoreProjection(digest string) workerProjection {
	p := workerProjection{Input: typedInput().State, Semantics: typedInput().Semantics, DeadlineMS: 1000, OutputType: "score"}
	p.ScoreRubric.Type = "score"
	p.ScoreRubric.Criteria = typedScore().Levels
	p.ScoreRubric.AnswerSpaceDigest = digest
	return p
}
func TestTypedScoreWorkerDispatchPreservesDistributionAndNormalizedValue(t *testing.T) {
	client, calls, _ := typedFixture(t, scoreAnswer())
	observation, err := client.Typed(context.Background(), typedInput(), typedScore(), []byte("fixture-only-key"))
	if err != nil {
		t.Fatal(err)
	}
	worker := &Worker{provider: client}
	result, err := worker.inferProjected(context.Background(), scoreProjection(observation.AnswerSpaceDigest), []byte("fixture-only-key"))
	if err != nil {
		t.Fatal(err)
	}
	typed, ok := result["typed_observation"].(TypedObservation)
	if !ok || len(result) != 1 || typed.Type != "score" || typed.Score != 0.6 || typed.RawScore != 1.2 || len(typed.Probabilities) != 3 || calls.Load() != 2 {
		t.Fatal("exact typed score required")
	}
}
func TestTypedScoreWorkerDigestSubstitutionCannotFinish(t *testing.T) {
	client, _, _ := typedFixture(t, scoreAnswer())
	worker := &Worker{provider: client}
	if _, err := worker.inferProjected(context.Background(), scoreProjection("sha256:"+strings.Repeat("0", 64)), []byte("fixture-only-key")); err == nil {
		t.Fatal("substituted rubric accepted")
	}
}
func TestTypedScoreWorkerInvalidRubricNeverCallsProvider(t *testing.T) {
	client, calls, _ := typedFixture(t, scoreAnswer())
	worker := &Worker{provider: client}
	for _, mutate := range []func(*workerProjection){func(p *workerProjection) { p.ScoreRubric.Type = "choice" }, func(p *workerProjection) { p.ScoreRubric.UnknownChoice = "unknown" }, func(p *workerProjection) { p.ScoreRubric.Criteria = []string{"only one"} }} {
		p := scoreProjection("unused")
		mutate(&p)
		if _, err := worker.inferProjected(context.Background(), p, []byte("fixture-only-key")); err == nil {
			t.Fatal("bad rubric accepted")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("bad rubric made provider call")
	}
}
func TestTypedScoreWorkerForeignProviderRemainsUnavailable(t *testing.T) {
	client, calls, _ := typedFixture(t, scoreAnswer())
	client.configuration.Implementation = "CLOUDFLARE_CLEF"
	worker := &Worker{provider: client}
	if _, err := worker.inferProjected(context.Background(), scoreProjection("unused"), []byte("fixture-only-key")); err == nil || calls.Load() != 0 {
		t.Fatal("unsupported provider dispatched")
	}
}
func TestTypedScoreWorkerIncorrectWeightedResponseEmitsNoPayload(t *testing.T) {
	answer := scoreAnswer()
	answer["score"] = 1.8
	client, _, _ := typedFixture(t, answer)
	worker := &Worker{provider: client}
	if result, err := worker.inferProjected(context.Background(), scoreProjection("unused"), []byte("fixture-only-key")); err == nil || result != nil {
		t.Fatal("bad weighted result emitted")
	}
}
