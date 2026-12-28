package decision

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type metadataTransport func(*http.Request) (*http.Response, error)

func (f metadataTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// These exercise the metadata parser and fixed request contract with a local
// transport double. They are not live provider qualification evidence.
func TestHostedMetadata(t *testing.T) {
	cases := []struct {
		name, implementation, model, body, status, reason string
		code                                              int
	}{
		{"exact OpenAI pin", "OPENAI_DECISIONS", "gpt-test", `{"id":"gpt-test","object":"model","created":1,"owned_by":"openai"}`, "AVAILABLE", "NONE", 200},
		{"wrong OpenAI pin", "OPENAI_DECISIONS", "gpt-test", `{"id":"other","object":"model","created":1,"owned_by":"openai"}`, "UNAVAILABLE", "TARGET_UNAVAILABLE", 200},
		{"duplicate JSON key", "OPENAI_DECISIONS", "gpt-test", `{"id":"gpt-test","id":"gpt-test","object":"model","created":1,"owned_by":"openai"}`, "UNAVAILABLE", "TARGET_UNAVAILABLE", 200},
		{"expired shutdown", "OPENAI_DECISIONS", "gpt-test", `{"id":"gpt-test","object":"model","created":1,"owned_by":"openai","shutdown_date":"2000-01-01"}`, "UNAVAILABLE", "TARGET_UNAVAILABLE", 200},
		{"rate limit", "OPENAI_DECISIONS", "gpt-test", `{}`, "UNAVAILABLE", "RATE_LIMITED", 429},
		{"bad credential", "OPENAI_DECISIONS", "gpt-test", `{}`, "UNAVAILABLE", "CREDENTIAL_UNAVAILABLE", 401},
		{"missing version visibility", "TYPESAFE_JEV", "jev-version", `{"models":[{"name":"jev","description":"alias","release_date":"2026-01-01"}]}`, "DEGRADED", "MODEL_VISIBILITY_UNKNOWN", 200},
		{"Cloudflare object schemas", "CLOUDFLARE_CLEF", "@cf/test", `{"success":true,"result":{"input":{"type":"object"},"output":{"type":"object"}}}`, "AVAILABLE", "NONE", 200},
		{"Cloudflare missing output", "CLOUDFLARE_CLEF", "@cf/test", `{"success":true,"result":{"input":{"type":"object"}}}`, "UNAVAILABLE", "TARGET_UNAVAILABLE", 200},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: metadataTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.Method != "GET" || r.Body != nil || r.Header.Get("Authorization") != "Bearer private-test-token" {
					t.Fatal("unexpected request boundary")
				}
				if c.implementation == "OPENAI_DECISIONS" && r.URL.String() != "https://api.openai.com/v1/models/gpt-test" {
					t.Fatal("endpoint changed")
				}
				if c.implementation == "TYPESAFE_JEV" && r.URL.String() != "https://api.typesafe.ai/v1/models" {
					t.Fatal("endpoint changed")
				}
				if c.implementation == "CLOUDFLARE_CLEF" && (r.URL.Host != "api.cloudflare.com" || r.URL.Query().Get("model") != c.model) {
					t.Fatal("model selector changed")
				}
				return &http.Response{StatusCode: c.code, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(c.body))}, nil
			})}
			status, reason := probeHostedMetadata(context.Background(), Configuration{Implementation: c.implementation, Model: c.model, CloudflareAccountID: "account"}, client, []byte("private-test-token"))
			if status != c.status || reason != c.reason || calls != 1 {
				t.Fatalf("got %s/%s calls=%d", status, reason, calls)
			}
		})
	}
}

func TestHostedMetadataRejectsCredentialBeforeTransport(t *testing.T) {
	client := &http.Client{Transport: metadataTransport(func(*http.Request) (*http.Response, error) { t.Fatal("credential escaped boundary"); return nil, nil })}
	status, reason := probeHostedMetadata(context.Background(), Configuration{Implementation: "OPENAI_DECISIONS"}, client, []byte("bad\ntoken"))
	if status != "UNAVAILABLE" || reason != "CREDENTIAL_UNAVAILABLE" {
		t.Fatal(status, reason)
	}
}
