//go:build live_ollama

package decision

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"
)

// Run explicitly inside the pinned model's network-disabled namespace.
// Synthetic status metadata only; this does not exercise identity admission or
// qualify model semantics. It invokes the actual local summary transport.
func TestOfflineOllamaSummaryTransport(t *testing.T) {
	const digest = "sha256:7df6b6e09427a769808717c0a93cadc4ae99ed4eb8bf5ca557c90846becea435"
	makeWorker := func(model, version string) *AdvisoryWorker {
		return &AdvisoryWorker{localModel: model, checked: &Worker{configuration: WorkerConfiguration{Provider: Configuration{Version: version}}}, http: &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	}
	t.Run("exact content pin before and after completed status summary", func(t *testing.T) {
		w := makeWorker("qwen3:0.6b", digest)
		summary, err := w.localSummary(context.Background(), json.RawMessage(`{"execution":"EXECUTED","reconciliation":"VERIFIED","receipt":"COMMITTED"}`))
		if err != nil || summary == "" || len(summary) > 8192 {
			t.Fatal("bounded offline summary unavailable")
		}
	})
	t.Run("unknown state remains a bounded advisory response", func(t *testing.T) {
		w := makeWorker("qwen3:0.6b", digest)
		summary, err := w.localSummary(context.Background(), json.RawMessage(`{"execution":"UNKNOWN","reconciliation":"UNKNOWN","receipt":"NOT_ISSUED"}`))
		if err != nil || summary == "" || len(summary) > 8192 {
			t.Fatal("bounded offline summary unavailable")
		}
	})
	t.Run("uninstalled model rejects before inference", func(t *testing.T) {
		_, err := makeWorker("veraxiv-uninstalled:0", digest).localSummary(context.Background(), json.RawMessage(`{}`))
		if !errors.Is(err, ErrUnavailable) {
			t.Fatal("missing model accepted")
		}
	})
	t.Run("wrong content pin rejects before inference", func(t *testing.T) {
		_, err := makeWorker("qwen3:0.6b", "sha256:0000000000000000000000000000000000000000000000000000000000000000").localSummary(context.Background(), json.RawMessage(`{}`))
		if !errors.Is(err, ErrUnavailable) {
			t.Fatal("substituted model accepted")
		}
	})
	t.Run("cancelled request produces no summary", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		summary, err := makeWorker("qwen3:0.6b", digest).localSummary(ctx, json.RawMessage(`{}`))
		if err == nil || summary != "" {
			t.Fatal("cancelled request returned a summary")
		}
	})
}
