//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func framedWorkerRPC(t *testing.T, worker evaluator, allowed uint32, payload []byte) []byte {
	t.Helper()
	directory, err := os.MkdirTemp("", "vrx-worker-otlp-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(directory)
	socket := filepath.Join(directory, "worker.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		serve(context.Background(), worker, connection, allowed)
	}()
	connection, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(time.Second))
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(payload)))
	_, _ = connection.Write(append(header[:], payload...))
	var result []byte
	if _, err := io.ReadFull(connection, header[:]); err == nil {
		size := binary.BigEndian.Uint32(header[:])
		if size > 1_048_576 {
			t.Fatal("unbounded response")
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
func TestLinuxWorkerTelemetryFramedProbeKeepsUnknownHealth(t *testing.T) {
	worker, base, records := workerFixture(t, "decision")
	base.failure = nil
	result := framedWorkerRPC(t, worker, uint32(os.Geteuid()), []byte(`{"operation":"probe-model-health","schema_version":"1.0"}`))
	if string(result) != `{"recorded":false,"status":"UNKNOWN"}` || base.calls != 1 {
		t.Fatal("framed probe result changed")
	}
	workerRecord(t, records, "model.health.probe", "COMPLETED")
}
func TestLinuxWorkerTelemetryCannotAdmitWrongUnixPeer(t *testing.T) {
	worker, base, records := workerFixture(t, "decision")
	if len(framedWorkerRPC(t, worker, uint32(os.Geteuid())+1, []byte(`{"private":"input"}`))) != 0 || base.calls != 0 {
		t.Fatal("wrong peer admitted")
	}
	select {
	case <-records:
		t.Fatal("unauthenticated request reached instrumentation")
	case <-time.After(100 * time.Millisecond):
	}
}
func TestLinuxWorkerTelemetryPreservesFramedEvaluationFailure(t *testing.T) {
	worker, base, records := workerFixture(t, "decision")
	if len(framedWorkerRPC(t, worker, uint32(os.Geteuid()), []byte(`{"prompt":"private-input"}`))) != 0 || base.calls != 1 {
		t.Fatal("provider refusal changed")
	}
	workerRecord(t, records, "decision.evaluate", "FAILED")
}
func TestLinuxWorkerTelemetryMalformedFrameNeverReachesModel(t *testing.T) {
	worker, base, records := workerFixture(t, "decision")
	if len(framedWorkerRPC(t, worker, uint32(os.Geteuid()), []byte(`{"operation":"probe-model-health","schema_version":"1.0","extra":true}`))) != 0 || base.calls != 0 {
		t.Fatal("invalid health frame admitted")
	}
	select {
	case <-records:
		t.Fatal("invalid frame reached instrumentation")
	case <-time.After(100 * time.Millisecond):
	}
}
