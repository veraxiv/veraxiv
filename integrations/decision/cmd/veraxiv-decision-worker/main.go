// The private length-prefixed socket matches the native gateway signal RPC.
// No TCP listener, HTTP route, browser authority or managed target credentials.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	contracts "veraxiv.local/contracts-conformance"
	decision "veraxiv.local/integrations/decision"
	runtimeconfig "veraxiv.local/integrations/runtimeconfig"
)

type configuration struct {
	Telemetry  *runtimeconfig.TelemetryConfiguration `json:"telemetry,omitempty"`
	SocketPath string                                `json:"socket_path"`
	Worker     decision.WorkerConfiguration          `json:"worker"`
	Mode       string                                `json:"mode,omitempty"`
	SocketGID  *uint32                               `json:"socket_gid,omitempty"`
	PeerUID    *uint32                               `json:"peer_uid,omitempty"`
}

type evaluator interface {
	Applied(context.Context) error
	Evaluate(context.Context, json.RawMessage) (json.RawMessage, error)
	Probe(context.Context) (json.RawMessage, error)
}

func serve(ctx context.Context, worker evaluator, connection net.Conn, allowed uint32) {
	defer connection.Close()
	uid, err := peerUID(connection)
	if err != nil || uid != allowed {
		return
	}
	_ = connection.SetDeadline(time.Now().Add(35 * time.Second))
	var header [4]byte
	if _, err := io.ReadFull(connection, header[:]); err != nil {
		return
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > 1_048_576 {
		return
	}
	raw := make([]byte, size)
	defer clear(raw)
	if _, err := io.ReadFull(connection, raw); err != nil {
		return
	}
	call, cancel := context.WithTimeout(ctx, 34*time.Second)
	defer cancel()
	var result json.RawMessage
	value, parseErr := contracts.Parse(raw)
	if parseErr != nil {
		return
	}
	object, ok := value.(map[string]any)
	if !ok {
		return
	}
	if object["operation"] == "probe-model-health" {
		if len(object) != 2 || object["schema_version"] != "1.0" {
			return
		}
		result, err = worker.Probe(call)
	} else {
		result, err = worker.Evaluate(call, raw)
	}
	if err != nil || len(result) == 0 || len(result) > 1_048_576 {
		return
	}
	defer clear(result)
	binary.BigEndian.PutUint32(header[:], uint32(len(result)))
	if _, err := io.Copy(connection, bytes.NewReader(header[:])); err != nil {
		return
	}
	_, _ = io.Copy(connection, bytes.NewReader(result))
}
func run() error {
	if os.Geteuid() == 0 || len(os.Args) != 2 || !peerCredentialsSupported() {
		return errors.New("isolated worker required")
	}
	raw, err := decision.PrivateFile(os.Args[1], 32768)
	if err != nil {
		return err
	}
	defer clear(raw)
	if _, err := contracts.Parse(raw); err != nil {
		return err
	}
	var config configuration
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&config) != nil || !filepath.IsAbs(config.SocketPath) {
		return errors.New("worker configuration rejected")
	}
	telemetry, err := workerTelemetry(config)
	if err != nil {
		return err
	}
	defer telemetry.Close()
	parent, err := os.Lstat(filepath.Dir(config.SocketPath))
	if err != nil {
		return errors.New("private socket directory required")
	}
	stat, ok := parent.Sys().(*syscall.Stat_t)
	advisory := config.Mode == "advisory" || config.Mode == "evidence-review"
	allowed := uint32(os.Geteuid())
	if advisory {
		if config.SocketGID == nil || *config.SocketGID == 0 || config.PeerUID == nil || *config.PeerUID == 0 || *config.PeerUID == allowed {
			return errors.New("advisory peer boundary required")
		}
		allowed = *config.PeerUID
	} else if (config.Mode != "" && config.Mode != "decision") || config.SocketGID != nil || config.PeerUID != nil {
		return errors.New("decision peer boundary rejected")
	}
	private := parent.Mode().Perm() == 0700
	if advisory {
		private = parent.Mode().Perm() == 0710 && ok && stat.Gid == *config.SocketGID
	}
	if !ok || !parent.IsDir() || stat.Uid != uint32(os.Geteuid()) || !private {
		return errors.New("private socket directory required")
	}
	if _, err := os.Lstat(config.SocketPath); !os.IsNotExist(err) {
		return errors.New("socket path occupied")
	}
	var worker evaluator
	if config.Mode == "evidence-review" {
		worker, err = decision.NewEvidenceReviewWorker(config.Worker)
	} else if advisory {
		worker, err = decision.NewAdvisoryWorker(config.Worker)
	} else {
		worker, err = decision.NewWorker(config.Worker)
	}
	if err != nil {
		return err
	}
	worker, err = instrumentWorker(telemetry, config.Mode, worker)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := worker.Applied(ctx); err != nil {
		return err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: config.SocketPath, Net: "unix"})
	if err != nil {
		return err
	}
	listener.SetUnlinkOnClose(true)
	defer listener.Close()
	mode := os.FileMode(0600)
	if advisory {
		if os.Chown(config.SocketPath, os.Geteuid(), int(*config.SocketGID)) != nil {
			return errors.New("advisory socket group rejected")
		}
		mode = 0660
	}
	if os.Chmod(config.SocketPath, mode) != nil {
		return errors.New("private socket required")
	}
	go func() { <-ctx.Done(); _ = listener.Close() }()
	semaphore := make(chan struct{}, 8)
	var active sync.WaitGroup
	defer active.Wait()
	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("worker socket unavailable")
		}
		select {
		case semaphore <- struct{}{}:
			active.Add(1)
			go func() { defer active.Done(); defer func() { <-semaphore }(); serve(ctx, worker, connection, allowed) }()
		default:
			_ = connection.Close()
		}
	}
}
func main() {
	if run() != nil {
		_, _ = os.Stderr.WriteString("DECISION_WORKER_UNAVAILABLE\n")
		os.Exit(1)
	}
}
