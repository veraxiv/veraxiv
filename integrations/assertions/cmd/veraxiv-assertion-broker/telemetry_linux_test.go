//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Same-user peer matching is an isolated serve-component fixture; production
// newBroker still requires an explicit distinct peer UID and nonroot service.
func framedBroker(t *testing.T, b *broker, payload string) []byte {
	t.Helper()
	directory, err := os.MkdirTemp("", "vrx-assertion-telemetry-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	socket := filepath.Join(directory, "broker.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		connection, err := listener.Accept()
		if err == nil {
			b.serve(context.Background(), connection)
		}
	}()
	connection, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(time.Second))
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(payload)))
	_, _ = connection.Write(append(header[:], []byte(payload)...))
	_ = connection.CloseWrite()
	var result []byte
	if _, err := io.ReadFull(connection, header[:]); err == nil {
		size := binary.BigEndian.Uint32(header[:])
		if size > 20000 {
			t.Fatal("unbounded assertion response")
		}
		result = make([]byte, size)
		if _, err := io.ReadFull(connection, result); err != nil {
			t.Fatal(err)
		}
	}
	_ = connection.Close()
	<-done
	return result
}
func TestLinuxBrokerTelemetryFollowsVerifiedPeerFrameWithoutExportingProof(t *testing.T) {
	b, token, calls := telemetryBroker(t, 200)
	telemetry, records := brokerExporter(t)
	_ = b.instrument(telemetry)
	b.config.PeerUID = uint32(os.Geteuid())
	b.config.SocketGID = 21041
	b.config.SocketPath = "/run/private/fixture.sock"
	if _, err := newBroker(b.config); err == nil {
		t.Fatal("production startup admitted same-user peer fixture")
	}
	raw := framedBroker(t, b, `{"schema_version":"1.0","operation":"get-workload-assertion"}`)
	defer clear(raw)
	var reply struct {
		Assertion string `json:"assertion"`
	}
	if json.Unmarshal(raw, &reply) != nil || reply.Assertion != token || calls.Load() != 1 {
		t.Fatal("framed original proof changed")
	}
	brokerRecord(t, records, token, "COMPLETED")
}
func TestLinuxBrokerTelemetryWrongPeerCannotReadSecretOrExchange(t *testing.T) {
	b, _, calls := telemetryBroker(t, 200)
	telemetry, records := brokerExporter(t)
	_ = b.instrument(telemetry)
	b.config.PeerUID = uint32(os.Geteuid()) + 1
	if len(framedBroker(t, b, `{"schema_version":"1.0","operation":"get-workload-assertion"}`)) != 0 || calls.Load() != 0 {
		t.Fatal("wrong peer exchanged original assertion")
	}
	select {
	case <-records:
		t.Fatal("wrong peer reached credential exchange instrumentation")
	case <-time.After(100 * time.Millisecond):
	}
}
func TestLinuxBrokerTelemetryExtraIdentitySelectorNeverReachesExchange(t *testing.T) {
	b, _, calls := telemetryBroker(t, 200)
	telemetry, records := brokerExporter(t)
	_ = b.instrument(telemetry)
	b.config.PeerUID = uint32(os.Geteuid())
	if len(framedBroker(t, b, `{"schema_version":"1.0","operation":"get-workload-assertion","tenant_id":"private-override"}`)) != 0 || calls.Load() != 0 {
		t.Fatal("caller identity selector admitted")
	}
	select {
	case <-records:
		t.Fatal("invalid frame reached credential exchange")
	case <-time.After(100 * time.Millisecond):
	}
}
