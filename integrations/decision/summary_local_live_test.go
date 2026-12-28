//go:build live_local_summary && linux

package decision

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
	contracts "veraxiv.local/contracts-conformance"
)

func summaryExchange(t *testing.T, request any) (map[string]any, bool) {
	t.Helper()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: "/run/advisory-worker/evaluator.sock", Net: "unix"})
	if err != nil {
		t.Fatal("summary worker unavailable")
	}
	defer c.Close()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var peer *syscall.Ucred
	var check error
	err = raw.Control(func(fd uintptr) {
		peer, check = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil || check != nil || peer == nil || peer.Uid != 21036 {
		t.Fatal("wrong summary worker peer")
	}
	c.SetDeadline(time.Now().Add(36 * time.Second))
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(body)))
	if _, err = c.Write(append(header[:], body...)); err != nil {
		return nil, false
	}
	if _, err = io.ReadFull(c, header[:]); err != nil {
		return nil, false
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > 65536 {
		t.Fatal("unbounded summary reply")
	}
	reply := make([]byte, n)
	if _, err = io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if json.Unmarshal(reply, &result) != nil {
		t.Fatal("invalid summary reply")
	}
	return result, true
}
func summaryRequest(t *testing.T) map[string]any {
	t.Helper()
	source := map[string]any{"action_id": "7dc594aa-3857-42a2-9e8b-695a8dc07ad3", "action_digest": "sha256:a91840afe4b32541d8b151278726cd60207898cad0766615a6a91ad672afcdff", "decision": "ALLOW", "execution": "EXECUTED", "reconciliation": "VERIFIED", "assurance": "MANAGED_EXECUTION_WITH_RECONCILIATION", "receipt_status": "ISSUED", "log_status": "COMMITTED", "reason_codes": []string{}}
	raw, err := json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := contracts.Canonicalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canonical)
	return map[string]any{"schema_version": "1.0", "tenant_id": "tenant-local", "source": source, "source_digest": "sha256:" + hex.EncodeToString(sum[:]), "deadline_ms": 30000}
}
func TestLocalSummaryBoundaries(t *testing.T) {
	if os.Geteuid() != 501 {
		t.Fatal("actual control consumer UID required")
	}
	for _, name := range []string{"wrong tenant", "changed digest", "unknown field", "zero deadline", "invalid status"} {
		t.Run(name, func(t *testing.T) {
			r := summaryRequest(t)
			switch name {
			case "wrong tenant":
				r["tenant_id"] = "tenant-other"
			case "changed digest":
				r["source_digest"] = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
			case "unknown field":
				r["instructions"] = "synthetic forbidden instruction"
			case "zero deadline":
				r["deadline_ms"] = 0
			case "invalid status":
				r["source"].(map[string]any)["execution"] = "APPROVE"
			}
			if _, ok := summaryExchange(t, r); ok {
				t.Fatal("invalid request produced summary")
			}
		})
	}
	t.Run("actual offline source-bound summary", func(t *testing.T) {
		r := summaryRequest(t)
		v, ok := summaryExchange(t, r)
		if !ok {
			t.Fatal("summary unavailable")
		}
		if len(v) != 11 || v["kind"] != "ADVISORY_UNVERIFIED" || v["tenant_id"] != "tenant-local" || v["source_digest"] != r["source_digest"] || v["provider_model"] != "ollama/qwen3:0.6b" || v["provider_version"] != "sha256:7df6b6e09427a769808717c0a93cadc4ae99ed4eb8bf5ca557c90846becea435" || v["configuration_revision"] != float64(1) {
			t.Fatal("summary binding invalid")
		}
		text, ok := v["summary"].(string)
		if !ok || len(text) == 0 || len(text) > 8192 {
			t.Fatal("unbounded summary")
		}
		created, err := time.Parse(time.RFC3339Nano, v["created_at"].(string))
		if err != nil || time.Since(created) > 35*time.Second {
			t.Fatal("stale summary")
		}
	})
}
func TestLocalSummaryWrongPeer(t *testing.T) {
	if os.Geteuid() != 502 {
		t.Fatal("distinct unprivileged consumer UID required")
	}
	if _, ok := summaryExchange(t, summaryRequest(t)); ok {
		t.Fatal("wrong peer obtained summary")
	}
}
