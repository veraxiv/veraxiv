package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestPinnedTokenEndpointConfiguration(t *testing.T) {
	base := configuration{SocketPath: "/run/private/issuer.sock", SocketGID: 21041, PeerUID: uint32(os.Geteuid()) + 1,
		Issuer: "https://idp.example.test/realms/sandbox", ClientID: "worker", ClientSecretFile: "/run/secrets/client-secret",
		Subject: "subject", Audience: "native", RunClaim: "run", RunID: "run-1", MaximumLifetimeSeconds: 60}
	legacy, err := newBroker(base)
	if err != nil || legacy.config.TokenEndpoint != base.Issuer+"/protocol/openid-connect/token" {
		t.Fatal("legacy fixed endpoint changed")
	}
	for _, item := range []struct {
		name, issuer, endpoint string
		valid                  bool
	}{
		{"explicit compatible issuer", "https://idp.example.test/issuer/", "https://idp.example.test/oauth/token", true},
		{"missing explicit endpoint", "https://idp.example.test/issuer/", "", false},
		{"cross-origin", "https://idp.example.test/issuer/", "https://other.example.test/oauth/token", false},
		{"plaintext", "https://idp.example.test/issuer/", "http://idp.example.test/oauth/token", false},
		{"query", "https://idp.example.test/issuer/", "https://idp.example.test/oauth/token?scope=admin", false},
		{"userinfo", "https://idp.example.test/issuer/", "https://user@idp.example.test/oauth/token", false},
		{"fragment", "https://idp.example.test/issuer/", "https://idp.example.test/oauth/token#alias", false},
		{"escaped ambiguity", "https://idp.example.test/issuer/", "https://idp.example.test/oauth/%74oken", false},
		{"root", "https://idp.example.test/issuer/", "https://idp.example.test/", false},
	} {
		t.Run(item.name, func(t *testing.T) {
			config := base
			config.Issuer = item.issuer
			config.TokenEndpoint = item.endpoint
			value, err := newBroker(config)
			if (err == nil) != item.valid {
				t.Fatalf("valid=%v err=%v", item.valid, err)
			}
			if item.valid && (value.config.Issuer != item.issuer || value.config.TokenEndpoint != item.endpoint) {
				t.Fatal("operator pins rewritten")
			}
		})
	}
}

func testBroker() *broker {
	return &broker{config: configuration{Issuer: "https://idp.example.test/realms/sandbox", ClientID: "worker", Subject: "original-subject", Audience: "native-identity", RunClaim: "run_id", RunID: "run-1", MaximumLifetimeSeconds: 60}, delivered: make(map[[32]byte]int64)}
}
func testToken(b *broker, mutate func(map[string]any)) string {
	now := time.Now().Unix()
	claims := map[string]any{"iss": b.config.Issuer, "sub": b.config.Subject, "azp": b.config.ClientID, "aud": b.config.Audience, "run_id": b.config.RunID, "iat": now, "exp": now + 60, "jti": "nonce-1"}
	if mutate != nil {
		mutate(claims)
	}
	header, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "key-1"})
	body, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body) + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 256))
}

// Synthetic compact bytes exercise only broker syntax/pin/replay rejection.
// A successful syntax check does not establish issuer signature or authority.
func TestOriginalAssertionBoundaries(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
		valid  bool
	}{
		{"exact pinned original", nil, true},
		{"wrong issuer", func(c map[string]any) { c["iss"] = "https://other.example.test/realms/sandbox" }, false},
		{"wrong subject", func(c map[string]any) { c["sub"] = "other" }, false},
		{"wrong audience", func(c map[string]any) { c["aud"] = []any{"native-identity", "other"} }, false},
		{"single audience array", func(c map[string]any) { c["aud"] = []any{"native-identity"} }, true},
		{"wrong run", func(c map[string]any) { c["run_id"] = "run-2" }, false},
		{"stale issue", func(c map[string]any) { c["iat"] = time.Now().Unix() - 30 }, false},
		{"expired", func(c map[string]any) { c["exp"] = time.Now().Unix() - 1 }, false},
		{"future nbf", func(c map[string]any) { c["nbf"] = time.Now().Unix() + 60 }, false},
		{"excess lifetime", func(c map[string]any) { c["exp"] = time.Now().Unix() + 300 }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := testBroker()
			token := testToken(b, c.mutate)
			err := b.checkOriginal(token)
			if (err == nil) != c.valid {
				t.Fatalf("valid=%v error=%v", c.valid, err)
			}
			if !c.valid && len(b.delivered) != 0 {
				t.Fatal("rejected assertion consumed nonce")
			}
		})
	}
}
func TestOriginalAssertionIsConsumedBeforeSecondDelivery(t *testing.T) {
	b := testBroker()
	token := testToken(b, nil)
	if err := b.checkOriginal(token); err != nil {
		t.Fatal(err)
	}
	if b.checkOriginal(token) == nil {
		t.Fatal("duplicate nonce delivered")
	}
}
func TestSegmentRejectsDuplicateClaims(t *testing.T) {
	raw := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"a","sub":"b"}`))
	if _, err := segment(raw, 8192); err == nil {
		t.Fatal("duplicate identity accepted")
	}
}
