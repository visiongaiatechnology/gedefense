//go:build linux

package capture

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// fakePacketSource is a bounded, controllable capture source for server tests.
// It returns ErrTimeout on an idle poll so the server's capture session stays
// alive until the test pushes a packet or closes the source.
type fakePacketSource struct {
	packets chan Packet
	closed  atomic.Bool
}

func (s *fakePacketSource) Read() (Packet, error) {
	select {
	case pkt, ok := <-s.packets:
		if !ok {
			return Packet{}, errors.New("fake packet source closed")
		}
		return pkt, nil
	case <-time.After(5 * time.Millisecond):
		return Packet{}, ErrTimeout
	}
}

func (s *fakePacketSource) Close() error {
	s.closed.Store(true)
	return nil
}

// shortSocketDir creates a short-lived directory under the OS temp dir. Unix
// socket paths are limited to ~108 bytes, so t.TempDir's long test name path is
// avoided for the socket itself.
func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "cap-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func shortSocketPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(shortSocketDir(t), "c.sock")
}

// startTestServer starts Serve with the given runtime and waits until the
// listener is ready. Tests stop it with stopTestServer.
func startTestServer(t *testing.T, rt Runtime) (string, context.CancelFunc, chan error) {
	t.Helper()
	sock := shortSocketPath(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		done <- Serve(ctx, sock, rt, func() { close(ready) })
	}()
	select {
	case <-ready:
	case err := <-done:
		cancel()
		t.Fatalf("Serve exited before listening: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for helper listener")
	}
	t.Cleanup(cancel)
	return sock, cancel, done
}

func stopTestServer(t *testing.T, cancel context.CancelFunc, done chan error) {
	t.Helper()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not stop after cancel")
	}
}

// waitFor polls cond until it becomes true or timeout elapses.
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// blockingProcExit returns a Runtime.RunProcConnector fake that acknowledges,
// emits the given records and blocks until its context is cancelled.
func blockingProcExit(records ...ExitRecord) func(context.Context, func(), func(ExitRecord)) error {
	return func(ctx context.Context, onReady func(), emit func(ExitRecord)) error {
		if onReady != nil {
			onReady()
		}
		for _, record := range records {
			emit(record)
		}
		<-ctx.Done()
		return ctx.Err()
	}
}

// dialRawHelper opens a raw Unix connection to the helper for protocol-level
// assertions that bypass the client.
func dialRawHelper(t *testing.T, sock string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		t.Fatalf("dial helper %s: %v", sock, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn, bufio.NewReader(conn)
}

// readRawAck reads one ack line from a raw helper connection.
func readRawAck(t *testing.T, reader *bufio.Reader) Ack {
	t.Helper()
	line, err := reader.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read ack: %v", err)
	}
	var ack Ack
	if err := json.Unmarshal(line, &ack); err != nil {
		t.Fatalf("decode ack %q: %v", line, err)
	}
	return ack
}
