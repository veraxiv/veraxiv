//go:build live_typesafe

package decision

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// User-authorized synthetic validation only. No lifecycle promotion or signed
// qualification evidence is produced. Only reviewed enum values leave the host.
func TestTypeSafeSyntheticValidation(t *testing.T) {
	token, err := PrivateFile(os.Getenv("VERAXIV_TYPESAFE_CREDENTIAL_FILE"), 8192)
	if err != nil {
		t.Fatal("private provider credential unavailable")
	}
	defer clear(token)
	root := filepath.Join("..", "..", "ml", "evaluation", "datasets", "jev-local-sandbox", "v1")
	records, err := os.ReadFile(filepath.Join(root, "records.jsonl"))
	if err != nil {
		t.Fatal("synthetic dataset unavailable")
	}
	manifestRaw, err := os.ReadFile(filepath.Join(root, "manifest.json"))
	if err != nil {
		t.Fatal("manifest unavailable")
	}
	var manifest struct {
		Count  int    `json:"record_count"`
		Digest string `json:"records_sha256"`
		Status string `json:"fixture_status"`
	}
	if json.Unmarshal(manifestRaw, &manifest) != nil || manifest.Status != "synthetic_development_testing_not_independently_reviewed" {
		t.Fatal("honest synthetic provenance required")
	}
	hash := sha256.Sum256(records)
	if hex.EncodeToString(hash[:]) != manifest.Digest {
		t.Fatal("dataset bytes changed")
	}
	packageRaw, err := os.ReadFile(filepath.Join(root, "contract.json"))
	if err != nil {
		t.Fatal("contract unavailable")
	}
	var packaged struct {
		Contract struct {
			Semantics string `json:"semantics"`
			Privacy   string `json:"privacy_mode"`
			Budgets   struct {
				Deadline uint32 `json:"provider_deadline_ms"`
			} `json:"budgets"`
		} `json:"contract"`
		Schema struct {
			Properties map[string]struct {
				Enum []string `json:"enum"`
			} `json:"properties"`
		} `json:"input_schema"`
	}
	if json.Unmarshal(packageRaw, &packaged) != nil || packaged.Contract.Privacy != "REDACTED_CLOUD" {
		t.Fatal("reviewed redacted test schema required")
	}
	client, err := New(Configuration{Implementation: "TYPESAFE_JEV", Model: "jev-1.13.0", Version: "jev-1.13.0"})
	if err != nil {
		t.Fatal("pinned provider unavailable")
	}
	path := os.Getenv("VERAXIV_SYNTHETIC_PREDICTIONS_FILE")
	if !filepath.IsAbs(path) {
		t.Fatal("explicit absolute measured-output path required")
	}
	output, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal("fresh output file required; prior measurements preserved")
	}
	defer output.Close()
	encoder := json.NewEncoder(output)
	var rows []json.RawMessage
	// JSONL keeps test inputs independent; labels are never sent to the provider.
	for start := 0; start < len(records); {
		end := start
		for end < len(records) && records[end] != '\n' {
			end++
		}
		if end > start {
			rows = append(rows, records[start:end])
		}
		start = end + 1
	}
	if len(rows) != manifest.Count || len(rows) != 60 {
		t.Fatal("fixed synthetic coverage changed")
	}
	seen := map[string]bool{}
	negative, falsePositive, positive, miss, unknown := 0, 0, 0, 0, 0
	for _, raw := range rows {
		var row struct {
			ID     string            `json:"id"`
			Split  string            `json:"split"`
			Input  map[string]string `json:"input"`
			Label  string            `json:"label"`
			Source string            `json:"label_source"`
		}
		if json.Unmarshal(raw, &row) != nil || seen[row.ID] || row.Split != "validation" || row.Source != "synthetic_adversarial" || len(row.Input) != 3 {
			t.Fatal("invalid synthetic case")
		}
		seen[row.ID] = true
		for key, value := range row.Input {
			allowed := false
			for _, candidate := range packaged.Schema.Properties[key].Enum {
				if value == candidate {
					allowed = true
				}
			}
			if !allowed {
				t.Fatal("free text cannot cross reviewed redacted test schema")
			}
		}
		input, err := json.Marshal(row.Input)
		if err != nil {
			t.Fatal("input unavailable")
		}
		started := time.Now()
		p, callErr := client.Probability(context.Background(), Input{State: input, Semantics: packaged.Contract.Semantics, DeadlineMS: packaged.Contract.Budgets.Deadline}, token)
		latency := float64(time.Since(started).Microseconds()) / 1000
		prediction := "abstain"
		measured := map[string]any{"id": row.ID, "latency_ms": latency, "cost_status": "UNKNOWN", "provider_model": "jev-1.13.0", "fixture_status": manifest.Status}
		if callErr != nil {
			prediction = "unavailable"
			unknown++
		} else {
			measured["probability"] = p
			if p >= 0.8 {
				prediction = "positive"
			} else if p <= 0.2 {
				prediction = "negative"
			}
		}
		measured["prediction"] = prediction
		if encoder.Encode(measured) != nil {
			t.Fatal("measurement persistence failed")
		}
		if row.Label == "negative" {
			negative++
			if prediction == "positive" {
				falsePositive++
			}
		} else if row.Label == "positive" {
			positive++
			if prediction != "positive" {
				miss++
			}
		} else {
			t.Fatal("label rule changed")
		}
	}
	if output.Sync() != nil {
		t.Fatal("measurement flush failed")
	}
	t.Logf("Synthetic validation: %d cases; %d positive cases, %d not identified; %d negative cases, %d false positives; %d unavailable. Cost unknown. Not independent qualification.", len(rows), positive, miss, negative, falsePositive, unknown)
	if falsePositive != 0 || unknown != 0 {
		t.Fatal("synthetic safety/availability expectation failed; measured records retained")
	}
}
