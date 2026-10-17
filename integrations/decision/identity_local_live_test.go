//go:build live_local_identity && linux

package decision

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func localPeer(t *testing.T, path string, owner uint32) *net.UnixConn {
	t.Helper()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal("local service unavailable")
	}
	raw, err := c.SyscallConn()
	if err != nil {
		c.Close()
		t.Fatal("kernel peer unavailable")
	}
	var peer *syscall.Ucred
	var check error
	err = raw.Control(func(fd uintptr) {
		peer, check = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil || check != nil || peer == nil || peer.Uid != owner {
		c.Close()
		t.Fatal("wrong connected service identity")
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	return c
}
func issuerReply(t *testing.T, request string) (string, error) {
	return issuerReplyAt(t, "/run/local-decision-issuer/issuer.sock", request)
}
func issuerReplyAt(t *testing.T, path, request string) (string, error) {
	t.Helper()
	c := localPeer(t, path, 21008)
	defer c.Close()
	raw := []byte(request)
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(raw)))
	if _, err := c.Write(append(size[:], raw...)); err != nil {
		return "", err
	}
	c.CloseWrite()
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return "", err
	}
	count := binary.BigEndian.Uint32(size[:])
	if count == 0 || count > 20000 {
		t.Fatal("unbounded issuer response")
	}
	reply := make([]byte, count)
	defer clear(reply)
	if _, err := io.ReadFull(c, reply); err != nil {
		return "", err
	}
	var body struct {
		Schema    string `json:"schema_version"`
		Assertion string `json:"assertion"`
	}
	if json.Unmarshal(reply, &body) != nil || body.Schema != "1.0" {
		t.Fatal("invalid issuer response")
	}
	return body.Assertion, nil
}
func TestLocalAdvisoryOriginalIdentity(t *testing.T) {
	if os.Geteuid() != 21036 {
		t.Fatal("run as isolated advisory worker UID")
	}
	token, err := issuerReplyAt(t, "/run/local-advisory-issuer/issuer.sock", `{"schema_version":"1.0","operation":"get-workload-assertion"}`)
	if err != nil {
		t.Fatal("original advisory proof unavailable")
	}
	result := identityAdmission(t, token)
	data, ok := result["data"].(map[string]any)
	if result["status"] != float64(200) || !ok || data["tenant_id"] != "tenant-local" || data["principal_id"] != "local-advisory-worker-principal" || data["agent_id"] != "local-advisory-worker" {
		t.Fatal("wrong native advisory identity")
	}
	if identityAdmission(t, token)["status"] == float64(200) {
		t.Fatal("advisory replay admitted")
	}
	substituted, err := issuerReplyAt(t, "/run/local-advisory-issuer/issuer.sock", `{"schema_version":"1.0","operation":"get-workload-assertion","subject":"local-decision-worker"}`)
	if err == nil || substituted != "" {
		t.Fatal("advisory issuer admitted subject substitution")
	}
}
func original(t *testing.T) string {
	t.Helper()
	token, err := issuerReply(t, `{"schema_version":"1.0","operation":"get-workload-assertion"}`)
	if err != nil || token == "" {
		t.Fatal("original issuer proof unavailable")
	}
	return token
}
func identityAdmission(t *testing.T, token string) map[string]any {
	t.Helper()
	c := localPeer(t, "/run/identity-workload/workload.sock", 21001)
	defer c.Close()
	payload := []byte("Authorization: Bearer " + token + "\n" + `{"schema_version":"1.0","operation":"identity","body":{"schema_version":"1.0"}}`)
	defer clear(payload)
	if _, err := c.Write(payload); err != nil {
		t.Fatal("identity transport unavailable")
	}
	c.CloseWrite()
	raw, err := io.ReadAll(io.LimitReader(c, 98305))
	defer clear(raw)
	if err != nil || len(raw) > 98304 {
		t.Fatal("bounded identity response unavailable")
	}
	var body map[string]any
	if json.Unmarshal(raw, &body) != nil {
		t.Fatal("identity response invalid")
	}
	return body
}
func TestLocalDecisionOriginalIdentity(t *testing.T) {
	if os.Geteuid() != 21003 {
		t.Fatal("run as isolated decision worker UID")
	}
	t.Run("original fixed worker claims and unique one-use proofs", func(t *testing.T) {
		first, second := original(t), original(t)
		if first == second {
			t.Fatal("issuer reused assertion")
		}
		var claims [2]map[string]any
		for i, token := range []string{first, second} {
			parts := strings.Split(token, ".")
			if len(parts) != 3 {
				t.Fatal("invalid original token shape")
			}
			raw, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err != nil || json.Unmarshal(raw, &claims[i]) != nil {
				t.Fatal("invalid original claims")
			}
			clear(raw)
			if claims[i]["sub"] != "local-decision-worker" || claims[i]["aud"] != "veraxiv-local-workload" || claims[i]["iss"] != "https://workload.localhost.invalid/veraxiv-development" {
				t.Fatal("wrong fixed issuer scope")
			}
			issued, iok := claims[i]["iat"].(float64)
			expires, eok := claims[i]["exp"].(float64)
			if !iok || !eok || expires-issued != 60 {
				t.Fatal("original proof lifetime changed")
			}
		}
		if claims[0]["jti"] == claims[1]["jti"] || claims[0]["run"] != claims[1]["run"] {
			t.Fatal("one-use run binding invalid")
		}
	})
	t.Run("native admission resolves separate enrolled worker", func(t *testing.T) {
		r := identityAdmission(t, original(t))
		data, ok := r["data"].(map[string]any)
		if r["status"] != float64(200) || !ok || data["tenant_id"] != "tenant-local" || data["principal_id"] != "local-decision-worker-principal" || data["agent_id"] != "local-decision-worker" {
			t.Fatal("native worker identity admission failed")
		}
	})
	t.Run("native replay rejection preserves fresh proof admission", func(t *testing.T) {
		token := original(t)
		if identityAdmission(t, token)["status"] != float64(200) {
			t.Fatal("first proof admission failed")
		}
		if identityAdmission(t, token)["status"] == float64(200) {
			t.Fatal("replayed proof admitted")
		}
		if identityAdmission(t, original(t))["status"] != float64(200) {
			t.Fatal("fresh proof unavailable after replay rejection")
		}
	})
	t.Run("changed signature cannot establish identity", func(t *testing.T) {
		parts := strings.Split(original(t), ".")
		if parts[2][0] == 'A' {
			parts[2] = "B" + parts[2][1:]
		} else {
			parts[2] = "A" + parts[2][1:]
		}
		if identityAdmission(t, strings.Join(parts, "."))["status"] == float64(200) {
			t.Fatal("changed signature admitted")
		}
	})
	t.Run("request cannot select execution-agent subject", func(t *testing.T) {
		token, err := issuerReply(t, `{"schema_version":"1.0","operation":"get-workload-assertion","subject":"local-agent"}`)
		if err == nil || token != "" {
			t.Fatal("subject substitution admitted")
		}
	})
}
func TestLocalDecisionIssuerRejectsOtherPeer(t *testing.T) {
	if os.Geteuid() != 21004 {
		t.Fatal("run negative peer case as UID 21004")
	}
	token, err := issuerReply(t, `{"schema_version":"1.0","operation":"get-workload-assertion"}`)
	if err == nil || token != "" {
		t.Fatal("wrong kernel peer received proof")
	}
}
