package veraxiv

import (
	"bytes"
	"context"
	"encoding/json"
	contracts "github.com/veraxiv/veraxiv-go/contracts"
	conformance "github.com/veraxiv/veraxiv-go/internal/conformance"
	"net/http"
)

// NormalizeApplicationSecret requests configured native normalization, not permission.
// Only the logical secret ID, purpose and immutable references are caller inputs.
func (c *Client) NormalizeApplicationSecret(ctx context.Context, input json.RawMessage) (json.RawMessage, error) {
	captured := append(json.RawMessage(nil), input...)
	if len(captured) > 32768 {
		return nil, &Error{Code: "REQUEST_SCHEMA_INVALID", Message: "bounded application secret normalization input required"}
	}
	if _, err := contracts.Decode("application-secret-normalization-request", captured); err != nil {
		return nil, &Error{Code: "REQUEST_SCHEMA_INVALID", Message: "invalid application secret normalization input"}
	}
	var expected map[string]json.RawMessage
	if json.Unmarshal(captured, &expected) != nil {
		return nil, &Error{Code: "REQUEST_SCHEMA_INVALID", Message: "invalid application secret normalization input"}
	}
	raw, err := c.call(ctx, http.MethodPost, "/v1/actions/normalize/native-application-secret-read", "action-normalization-response", "application-secret-normalization-request", captured)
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
	same := func(left, right json.RawMessage) bool {
		a, err := conformance.Canonicalize(left)
		if err != nil {
			return false
		}
		b, err := conformance.Canonicalize(right)
		return err == nil && bytes.Equal(a, b)
	}
	valid := same(proposal["action_type"], json.RawMessage(`"secret.read"`)) && same(proposal["normalizer_id"], json.RawMessage(`"native-application-secret-read"`)) && same(proposal["normalizer_version"], json.RawMessage(`"1.0"`))
	for _, field := range []string{"idempotency_key", "delegation_chain", "task_refs", "artifact_refs", "context_refs"} {
		valid = valid && same(proposal[field], expected[field])
	}
	var desired, parameters, resource map[string]json.RawMessage
	_ = json.Unmarshal(expected["native_request"], &desired)
	_ = json.Unmarshal(proposal["parameters"], &parameters)
	_ = json.Unmarshal(proposal["resource"], &resource)
	valid = valid && same(parameters["purpose"], desired["purpose"]) && same(resource["secret_id"], desired["secret_id"])
	if !valid {
		return nil, &Error{Code: "NORMALIZATION_BINDING_MISMATCH", Message: "normalization response changed submitted bindings"}
	}
	return append(json.RawMessage(nil), response.Proposal...), nil
}
