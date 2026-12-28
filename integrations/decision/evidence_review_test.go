package decision

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"sync"
	"testing"
	"time"
)

type reviewProvider struct {
	mutex  sync.Mutex
	values map[string]float64
	calls  int
	fail   bool
	delay  time.Duration
}

func (p *reviewProvider) Probability(ctx context.Context, input Input, _ []byte) (float64, error) {
	p.mutex.Lock()
	p.calls++
	p.mutex.Unlock()
	if p.delay != 0 {
		select {
		case <-time.After(p.delay):
		case <-ctx.Done():
			return 0, ErrUnavailable
		}
	}
	if p.fail {
		return 0, ErrUnavailable
	}
	var packet evidencePacket
	if json.Unmarshal(input.State, &packet) != nil || packet.Claim == "" || len(packet.Evidence) == 0 || input.DeadlineMS != 5000 {
		return 0, ErrUnavailable
	}
	for name, semantics := range evidenceQuestions {
		if input.Semantics == semantics {
			return p.values[name], nil
		}
	}
	return 0, ErrUnavailable
}

func TestEvidenceReviewSupported(t *testing.T) {
	p := &reviewProvider{values: map[string]float64{"supported": .97, "contradicted": .02, "sufficient": .96}}
	r, err := ReviewSyntheticEvidence(context.Background(), p, Configuration{}, nil, "supported")
	if err != nil || r.Status != "SUPPORT_LIKELY" || r.Authorization != "NONE" || p.calls != 3 || !strings.HasPrefix(r.SourceDigest, "sha256:") {
		t.Fatal(r, err)
	}
}
func TestEvidenceReviewContradiction(t *testing.T) {
	p := &reviewProvider{values: map[string]float64{"supported": .01, "contradicted": .98, "sufficient": .92}}
	r, err := ReviewSyntheticEvidence(context.Background(), p, Configuration{}, nil, "contradicted")
	if err != nil || r.Status != "CONTRADICTION_LIKELY" || r.Authorization != "NONE" {
		t.Fatal(r, err)
	}
}
func TestEvidenceReviewUncertainty(t *testing.T) {
	for _, values := range []map[string]float64{
		{"supported": .63, "contradicted": .1, "sufficient": .96},
		{"supported": .98, "contradicted": .01, "sufficient": .5},
		{"supported": .96, "contradicted": .97, "sufficient": .95},
	} {
		p := &reviewProvider{values: values}
		r, err := ReviewSyntheticEvidence(context.Background(), p, Configuration{}, nil, "missing")
		if err != nil || r.Status != "NEEDS_REVIEW" {
			t.Fatal(r, err)
		}
	}
}
func TestEvidenceReviewUnavailable(t *testing.T) {
	p := &reviewProvider{fail: true}
	r, err := ReviewSyntheticEvidence(context.Background(), p, Configuration{}, nil, "supported")
	if err == nil || r.Status != "UNAVAILABLE" || r.Authorization != "NONE" {
		t.Fatal(r, err)
	}
}
func TestEvidenceReviewRejectsInvalidProbability(t *testing.T) {
	for _, value := range []float64{math.NaN(), math.Inf(1), -0.1, 1.1} {
		p := &reviewProvider{values: map[string]float64{"supported": value, "contradicted": .01, "sufficient": .99}}
		r, err := ReviewSyntheticEvidence(context.Background(), p, Configuration{}, nil, "supported")
		if err == nil || r.Status != "UNAVAILABLE" {
			t.Fatal(r, err)
		}
	}
}
func TestEvidenceReviewRejectsUnknownSourceBeforeDisclosure(t *testing.T) {
	p := &reviewProvider{}
	_, err := ReviewSyntheticEvidence(context.Background(), p, Configuration{}, nil, "arbitrary tenant text")
	if err == nil || p.calls != 0 {
		t.Fatal("unknown source was disclosed")
	}
}
func TestEvidenceReviewHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := &reviewProvider{delay: time.Second}
	r, err := ReviewSyntheticEvidence(ctx, p, Configuration{}, nil, "supported")
	if err == nil || r.Status != "UNAVAILABLE" {
		t.Fatal(r, err)
	}
}
func TestEvidenceReviewLatencyIsNotQualificationGate(t *testing.T) {
	p := &reviewProvider{delay: 300 * time.Millisecond, values: map[string]float64{"supported": .97, "contradicted": .02, "sufficient": .96}}
	r, err := ReviewSyntheticEvidence(context.Background(), p, Configuration{}, nil, "supported")
	if err != nil || r.Status != "SUPPORT_LIKELY" || r.ElapsedMS < 250 {
		t.Fatal(r, err)
	}
}
func TestEvidenceReviewRecordedOutcomeNeedsNoModel(t *testing.T) {
	if RecordedOutcomeReview("EXECUTED", "COMMITTED", "VERIFIED") != "RECORDED_COMMITTED_EXECUTION" {
		t.Fatal("recorded outcome lost")
	}
	for _, row := range [][3]string{{"EXECUTED", "UNKNOWN", "VERIFIED"}, {"EXECUTED", "COMMITTED", "INVALID"}, {"PENDING", "COMMITTED", "VERIFIED"}} {
		if RecordedOutcomeReview(row[0], row[1], row[2]) != "RECORDED_OUTCOME_INCOMPLETE" {
			t.Fatal("uncertainty lost")
		}
	}
}
