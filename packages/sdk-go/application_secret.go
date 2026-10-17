package veraxiv

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// ReadSecret executes one original-workload managed read. The returned bytes
// belong to the caller; clear them after use. Never retry an ambiguous failure:
// the action may already be consumed. Error bodies are never decoded or echoed.
func (c *Client) ReadSecret(ctx context.Context, id, idempotencyKey string) ([]byte, error) {
	if !validID(id) || !validID(idempotencyKey) {
		return nil, &Error{Code: "IDENTIFIER_INVALID", Message: "identifier is invalid"}
	}
	requestCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	token, err := c.cred(requestCtx)
	if err != nil || strings.TrimSpace(token) == "" || strings.ContainsAny(token, "\r\n") {
		return nil, &Error{Code: "CREDENTIAL_INVALID", Message: "credential provider failed or returned an invalid credential"}
	}
	body, _ := json.Marshal(map[string]string{"schema_version": "1.0", "idempotency_key": idempotencyKey})
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, c.endpoint("/v1/actions/"+url.PathEscape(id)+"/read-secret"), bytes.NewReader(body))
	if err != nil {
		return nil, &Error{Code: "REQUEST_INVALID", Message: "request could not be constructed"}
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/octet-stream")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept-Encoding", "identity")
	response, err := c.http.Do(request)
	if err != nil {
		return nil, &Error{Code: "TRANSPORT_ERROR", Message: "secret read transport failed; action may already be spent"}
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return nil, &Error{Code: "SECRET_READ_REFUSED", Message: "secret read refused; action may already be spent", Status: response.StatusCode}
	}
	invalid := func() ([]byte, error) {
		return nil, &Error{Code: "SECRET_RESPONSE_INVALID", Message: "invalid or incomplete secret response; action may already be spent", Status: response.StatusCode}
	}
	lengths := response.Header.Values("Content-Length")
	if len(lengths) != 1 || response.Header.Get("Content-Type") != "application/octet-stream" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Encoding") != "" || response.Uncompressed || len(response.TransferEncoding) != 0 {
		return invalid()
	}
	length, err := strconv.Atoi(lengths[0])
	if err != nil || length < 1 || length > 16384 || strconv.Itoa(length) != lengths[0] {
		return invalid()
	}
	value, err := io.ReadAll(io.LimitReader(response.Body, 16385))
	if err != nil || len(value) != length || len(value) > 16384 {
		clear(value)
		return invalid()
	}
	return value, nil
}
