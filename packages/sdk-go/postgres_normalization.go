package veraxiv

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"

	contracts "github.com/veraxiv/veraxiv-go/contracts"
	conformance "github.com/veraxiv/veraxiv-go/internal/conformance"
)

// NormalizePostgres stages exact SQL using the configured native boundary.
// The owned request and returned proposal are digest bound; no permission is issued.
func (c *Client) NormalizePostgres(ctx context.Context, input json.RawMessage) (json.RawMessage, error) {
	captured := append(json.RawMessage(nil), input...)
	invalid := func() (json.RawMessage, error) {
		return nil, &Error{Code: "REQUEST_SCHEMA_INVALID", Message: "invalid bounded SQL normalization input"}
	}
	if len(captured) > maxBodyBytes {
		return invalid()
	}
	if _, err := contracts.Decode("postgres-normalization-request", captured); err != nil {
		return invalid()
	}
	var expected map[string]json.RawMessage
	if json.Unmarshal(captured, &expected) != nil {
		return invalid()
	}
	var native struct {
		SQL string `json:"sql"`
	}
	if json.Unmarshal(expected["native_request"], &native) != nil || len(native.SQL) > 16384 {
		return invalid()
	}
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(native.SQL)))
	raw, err := c.call(ctx, http.MethodPost, "/v1/actions/normalize/postgres-destructive-sql", "action-normalization-response", "postgres-normalization-request", captured)
	if err != nil {
		return nil, err
	}
	var response contracts.ActionNormalizationResponse
	if json.Unmarshal(raw, &response) != nil {
		return nil, &Error{Code: "RESPONSE_DECODE", Message: "invalid normalization response"}
	}
	var proposal map[string]json.RawMessage
	if json.Unmarshal(response.Proposal, &proposal) != nil {
		return nil, &Error{Code: "RESPONSE_DECODE", Message: "invalid normalization proposal"}
	}
	same := func(a, b json.RawMessage) bool {
		x, err := conformance.Canonicalize(a)
		if err != nil {
			return false
		}
		y, err := conformance.Canonicalize(b)
		return err == nil && bytes.Equal(x, y)
	}
	valid := (same(proposal["action_type"], json.RawMessage(`"database.write"`)) || same(proposal["action_type"], json.RawMessage(`"database.delete"`))) && same(proposal["normalizer_id"], json.RawMessage(`"postgres-destructive-sql"`)) && same(proposal["normalizer_version"], json.RawMessage(`"1.0"`))
	for _, field := range []string{"idempotency_key", "delegation_chain", "task_refs", "artifact_refs", "context_refs"} {
		valid = valid && same(proposal[field], expected[field])
	}
	var parameters map[string]json.RawMessage
	_ = json.Unmarshal(proposal["parameters"], &parameters)
	encodedDigest, _ := json.Marshal(digest)
	valid = valid && same(parameters["request_digest"], encodedDigest)
	if !valid {
		return nil, &Error{Code: "NORMALIZATION_BINDING_MISMATCH", Message: "normalization response changed submitted bindings"}
	}
	return append(json.RawMessage(nil), response.Proposal...), nil
}
