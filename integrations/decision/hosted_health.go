package decision

import (
	"context"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"time"

	contracts "veraxiv.local/contracts-conformance"
)

// Hosted metadata is not inference health. No prompt, question, generation,
// model download, redirect, proxy, credential selector or automatic retry.
func probeHostedMetadata(ctx context.Context, configuration Configuration, client *http.Client, credential []byte) (string, string) {
	if client == nil || len(credential) == 0 || len(credential) > 8192 {
		return "UNAVAILABLE", "CREDENTIAL_UNAVAILABLE"
	}
	for _, b := range credential {
		if b <= 32 || b >= 127 {
			return "UNAVAILABLE", "CREDENTIAL_UNAVAILABLE"
		}
	}
	endpoint := ""
	switch configuration.Implementation {
	case "OPENAI_DECISIONS", "GENERAL_LLM_SUMMARY":
		endpoint = "https://api.openai.com/v1/models/" + url.PathEscape(configuration.Model)
	case "CLOUDFLARE_CLEF", "CLOUDFLARE_CLEF_FLASH":
		endpoint = "https://api.cloudflare.com/client/v4/accounts/" + configuration.CloudflareAccountID + "/ai/models/schema?model=" + url.QueryEscape(configuration.Model)
	case "TYPESAFE_JEV":
		endpoint = "https://api.typesafe.ai/v1/models"
	default:
		return "UNAVAILABLE", "CONFIGURATION_REJECTED"
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "UNAVAILABLE", "CONFIGURATION_REJECTED"
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", "Bearer "+string(credential))
	response, err := client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return "UNAVAILABLE", "TIMEOUT"
		}
		return "UNAVAILABLE", "TARGET_UNAVAILABLE"
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return "UNAVAILABLE", "CREDENTIAL_UNAVAILABLE"
	case http.StatusTooManyRequests:
		return "UNAVAILABLE", "RATE_LIMITED"
	case http.StatusOK:
	default:
		return "UNAVAILABLE", "TARGET_UNAVAILABLE"
	}
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return "UNAVAILABLE", "TARGET_UNAVAILABLE"
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 262145))
	if err != nil || len(raw) > 262144 {
		clear(raw)
		if ctx.Err() != nil {
			return "UNAVAILABLE", "TIMEOUT"
		}
		return "UNAVAILABLE", "TARGET_UNAVAILABLE"
	}
	defer clear(raw)
	parsed, err := contracts.Parse(raw)
	if err != nil {
		return "UNAVAILABLE", "TARGET_UNAVAILABLE"
	}
	body, ok := parsed.(map[string]any)
	if !ok {
		return "UNAVAILABLE", "TARGET_UNAVAILABLE"
	}
	switch configuration.Implementation {
	case "OPENAI_DECISIONS", "GENERAL_LLM_SUMMARY":
		created, numeric := body["created"].(float64)
		owner, ownerOK := body["owned_by"].(string)
		if body["id"] != configuration.Model || body["object"] != "model" || !numeric || math.IsNaN(created) || math.IsInf(created, 0) || created < 0 || created > 9007199254740991 || math.Trunc(created) != created || !ownerOK || owner == "" || len(owner) > 256 {
			return "UNAVAILABLE", "TARGET_UNAVAILABLE"
		}
		if date, exists := body["shutdown_date"]; exists && date != nil {
			text, ok := date.(string)
			shutdown, err := time.Parse("2006-01-02", text)
			if !ok || err != nil {
				return "UNAVAILABLE", "TARGET_UNAVAILABLE"
			}
			if !time.Now().UTC().Before(shutdown) {
				return "UNAVAILABLE", "TARGET_UNAVAILABLE"
			}
		}
	case "CLOUDFLARE_CLEF", "CLOUDFLARE_CLEF_FLASH":
		result, ok := body["result"].(map[string]any)
		if body["success"] != true || !ok {
			return "UNAVAILABLE", "TARGET_UNAVAILABLE"
		}
		for _, name := range []string{"input", "output"} {
			schema, ok := result[name].(map[string]any)
			if !ok || schema["type"] != "object" {
				return "UNAVAILABLE", "TARGET_UNAVAILABLE"
			}
		}
	case "TYPESAFE_JEV":
		models, ok := body["models"].([]any)
		if !ok || len(models) > 256 {
			return "UNAVAILABLE", "TARGET_UNAVAILABLE"
		}
		found := 0
		seen := make(map[string]bool)
		for _, entry := range models {
			model, ok := entry.(map[string]any)
			if !ok {
				return "UNAVAILABLE", "TARGET_UNAVAILABLE"
			}
			name, nameOK := model["name"].(string)
			description, descriptionOK := model["description"].(string)
			release, releaseOK := model["release_date"].(string)
			if !nameOK || name == "" || len(name) > 256 || seen[name] || !descriptionOK || len(description) > 8192 || !releaseOK || len(release) > 128 {
				return "UNAVAILABLE", "TARGET_UNAVAILABLE"
			}
			seen[name] = true
			if name == configuration.Model {
				found++
			}
		}
		if found != 1 {
			// Official catalog can list aliases without listing valid versioned
			// IDs. Do not substitute an alias or infer rejection of the pin.
			return "DEGRADED", "MODEL_VISIBILITY_UNKNOWN"
		}
	}
	return "AVAILABLE", "NONE"
}
