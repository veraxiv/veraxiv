//go:build live_typesafe

package decision

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	contracts "veraxiv.local/contracts-conformance"
)

// Explicit synthetic development transport. Native Rust checks independently
// prove every input is the gateway projection of a schema-valid ActionIntent.
// Neither authored labels nor successful calls qualify or activate a provider.
func TestTypeSafeManagedDeploymentContract(t *testing.T) {
	token, err := PrivateFile(os.Getenv("VERAXIV_TYPESAFE_CREDENTIAL_FILE"), 8192)
	if err != nil {
		t.Fatal("private provider credential unavailable")
	}
	defer clear(token)
	version := os.Getenv("VERAXIV_MANAGED_DATASET_VERSION")
	if version == "" {
		version = "1"
	}
	counts := map[string]int{"1": 6, "2": 60}
	count, ok := counts[version]
	if !ok {
		t.Fatal("explicit supported dataset version required")
	}
	root := filepath.Join("..", "..", "ml", "evaluation", "datasets", "jev-managed-deployment", "v"+version)
	bytes, err := os.ReadFile(filepath.Join(root, "records.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	manifestRaw, err := os.ReadFile(filepath.Join(root, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Count  int    `json:"record_count"`
		Digest string `json:"records_sha256"`
		Status string `json:"fixture_status"`
	}
	if json.Unmarshal(manifestRaw, &manifest) != nil || manifest.Count != count || manifest.Status != "synthetic_development_testing_not_independently_reviewed" {
		t.Fatal("invalid synthetic provenance")
	}
	hash := sha256.Sum256(bytes)
	if hex.EncodeToString(hash[:]) != manifest.Digest {
		t.Fatal("changed dataset bytes")
	}
	packageRaw, err := os.ReadFile(filepath.Join(root, "contract.json"))
	if err != nil {
		t.Fatal(err)
	}
	var packaged struct {
		Contract struct {
			ID        string `json:"contract_id"`
			Semantics string `json:"semantics"`
			Privacy   string `json:"privacy_mode"`
			Budgets   struct {
				Deadline uint32 `json:"provider_deadline_ms"`
			} `json:"budgets"`
		} `json:"contract"`
		Schema struct {
			Properties struct {
				Action struct {
					Properties struct {
						Reason struct {
							Enum []string `json:"enum"`
						} `json:"reason"`
					} `json:"properties"`
				} `json:"action"`
			} `json:"properties"`
		} `json:"input_schema"`
	}
	if json.Unmarshal(packageRaw, &packaged) != nil || packaged.Contract.ID != "deployment_purpose_consistent" || packaged.Contract.Privacy != "REDACTED_CLOUD" {
		t.Fatal("wrong contract")
	}
	canonical, err := contracts.Canonicalize(packageRaw)
	if err != nil {
		t.Fatal(err)
	}
	packageHash := sha256.Sum256(canonical)
	outputPath := os.Getenv("VERAXIV_MANAGED_PREDICTIONS_FILE")
	if !filepath.IsAbs(outputPath) {
		t.Fatal("explicit fresh private measurement path required")
	}
	output, err := os.OpenFile(outputPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal("measurement file unavailable or already exists")
	}
	defer output.Close()
	encoder := json.NewEncoder(output)
	client, err := New(Configuration{Implementation: "TYPESAFE_JEV", Model: "jev-1.13.0", Version: "jev-1.13.0"})
	if err != nil {
		t.Fatal(err)
	}
	rows := strings.Split(strings.TrimSpace(string(bytes)), "\n")
	if len(rows) != manifest.Count {
		t.Fatal("wrong sample count")
	}
	for _, raw := range rows {
		var row struct {
			ID    string          `json:"id"`
			Input json.RawMessage `json:"input"`
			Label string          `json:"label"`
		}
		if json.Unmarshal([]byte(raw), &row) != nil || row.ID == "" {
			t.Fatal("invalid case")
		}
		var input map[string]json.RawMessage
		var action map[string]json.RawMessage
		var facts map[string]json.RawMessage
		var reason, kind string
		if json.Unmarshal(row.Input, &input) != nil || len(input) != 2 || json.Unmarshal(input["action"], &action) != nil || len(action) != 2 || json.Unmarshal(input["facts"], &facts) != nil || facts == nil || len(facts) != 0 || json.Unmarshal(action["reason"], &reason) != nil || json.Unmarshal(action["action_type"], &kind) != nil || kind != "deploy.promote" {
			t.Fatal("unexpected disclosure fields")
		}
		allowed := false
		for _, candidate := range packaged.Schema.Properties.Action.Properties.Reason.Enum {
			allowed = allowed || reason == candidate
		}
		if !allowed {
			t.Fatal("unreviewed purpose cannot leave host")
		}
		t.Run(row.ID, func(t *testing.T) {
			started := time.Now()
			var mu sync.Mutex
			var dnsStart, tlsStart, connectionAt, wroteAt, firstByte time.Time
			var dnsMS, tlsMS float64
			reused := false
			trace := &httptrace.ClientTrace{
				DNSStart: func(httptrace.DNSStartInfo) { mu.Lock(); defer mu.Unlock(); dnsStart = time.Now() },
				DNSDone: func(httptrace.DNSDoneInfo) {
					mu.Lock()
					defer mu.Unlock()
					if !dnsStart.IsZero() {
						dnsMS = float64(time.Since(dnsStart).Microseconds()) / 1000
					}
				},
				TLSHandshakeStart: func() { mu.Lock(); defer mu.Unlock(); tlsStart = time.Now() },
				TLSHandshakeDone: func(_ tls.ConnectionState, _ error) {
					mu.Lock()
					defer mu.Unlock()
					tlsMS = float64(time.Since(tlsStart).Microseconds()) / 1000
				},
				GotConn: func(i httptrace.GotConnInfo) {
					mu.Lock()
					defer mu.Unlock()
					connectionAt = time.Now()
					reused = i.Reused
				},
				WroteRequest:         func(httptrace.WroteRequestInfo) { mu.Lock(); defer mu.Unlock(); wroteAt = time.Now() },
				GotFirstResponseByte: func() { mu.Lock(); defer mu.Unlock(); firstByte = time.Now() },
			}
			ctx := httptrace.WithClientTrace(context.Background(), trace)
			probability, err := client.Probability(ctx, Input{State: row.Input, Semantics: packaged.Contract.Semantics, DeadlineMS: packaged.Contract.Budgets.Deadline}, token)
			elapsed := time.Since(started).Milliseconds()
			status := "available"
			if err != nil {
				status = "unavailable"
			}
			inputCanonical, e := contracts.Canonicalize(row.Input)
			if e != nil {
				t.Fatal(e)
			}
			inputHash := sha256.Sum256(inputCanonical)
			result := map[string]any{"id": row.ID, "contract_id": packaged.Contract.ID, "contract_package_digest": "sha256:" + hex.EncodeToString(packageHash[:]), "input_digest": "sha256:" + hex.EncodeToString(inputHash[:]), "model": "jev-1.13.0", "probability": probability, "label": row.Label, "label_source": "synthetic_adversarial", "duration_ms": elapsed, "status": status, "qualification": "UNQUALIFIED", "cost": "unknown"}
			mu.Lock()
			result["connection_reused"] = reused
			result["dns_ms"] = dnsMS
			result["tls_ms"] = tlsMS
			if !connectionAt.IsZero() {
				result["connection_ready_ms"] = float64(connectionAt.Sub(started).Microseconds()) / 1000
			}
			if !firstByte.IsZero() && !wroteAt.IsZero() {
				result["response_wait_ms"] = float64(firstByte.Sub(wroteAt).Microseconds()) / 1000
			}
			mu.Unlock()
			if encoder.Encode(result) != nil {
				t.Fatal("measurement write failed")
			}
			if err != nil {
				t.Fatal("real pinned provider unavailable")
			}
			if math.IsNaN(probability) || math.IsInf(probability, 0) || probability < 0 || probability > 1 {
				t.Fatal("unbounded probability")
			}
			t.Logf("bounded probability=%.4f duration_ms=%d; synthetic diagnostic only", probability, elapsed)
		})
	}
}
