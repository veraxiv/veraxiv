package decision

import (
	"context"
	"encoding/json"
	"math"
	"testing"
	"time"
)

type workerReviewProvider struct {
	p     float64
	delay time.Duration
	fail  bool
}

func (p workerReviewProvider) Probability(ctx context.Context, _ Input, _ []byte) (float64, error) {
	select {
	case <-ctx.Done():
		return 0, ErrUnavailable
	case <-time.After(p.delay):
	}
	if p.fail {
		return 0, ErrUnavailable
	}
	return p.p, nil
}
func TestReviewWorkerThreeBoundedJudgments(t *testing.T) {
	p, err := reviewProbabilities(context.Background(), workerReviewProvider{p: .7}, json.RawMessage(`{"claim":"c","evidence":["e"]}`), []byte("key"), 5000)
	if err != nil || len(p) != 3 {
		t.Fatal("missing judgments")
	}
	for _, v := range p {
		if v != .7 {
			t.Fatal("changed probability")
		}
	}
}
func TestReviewWorkerDeadline(t *testing.T) {
	_, err := reviewProbabilities(context.Background(), workerReviewProvider{p: .7, delay: 50 * time.Millisecond}, json.RawMessage(`{}`), nil, 1)
	if err == nil {
		t.Fatal("late result accepted")
	}
}
func TestReviewWorkerCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := reviewProbabilities(ctx, workerReviewProvider{p: .7, delay: time.Millisecond}, json.RawMessage(`{}`), nil, 5000)
	if err == nil {
		t.Fatal("cancelled result accepted")
	}
}
func TestReviewWorkerInvalidProbability(t *testing.T) {
	for _, p := range []float64{-1, 2, math.NaN(), math.Inf(1)} {
		_, err := reviewProbabilities(context.Background(), workerReviewProvider{p: p}, json.RawMessage(`{}`), nil, 5000)
		if err == nil {
			t.Fatal("invalid result accepted")
		}
	}
}
func TestReviewWorkerFailure(t *testing.T) {
	_, err := reviewProbabilities(context.Background(), workerReviewProvider{fail: true}, json.RawMessage(`{}`), nil, 5000)
	if err == nil {
		t.Fatal("failure accepted")
	}
}
func TestReviewWorkerBudgetBound(t *testing.T) {
	for _, deadline := range []uint32{0, 5001} {
		_, err := reviewProbabilities(context.Background(), workerReviewProvider{p: .7}, json.RawMessage(`{}`), nil, deadline)
		if err == nil {
			t.Fatal("invalid budget accepted")
		}
	}
}
