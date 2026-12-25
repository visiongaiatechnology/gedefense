package capture

import (
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
)

// pipePair returns both ends of an in-memory net.Pipe and closes them at
// cleanup so blocked writes always unblock when a test ends early.
func pipePair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	left, right := net.Pipe()
	t.Cleanup(func() {
		_ = left.Close()
		_ = right.Close()
	})
	return left, right
}

// unixPipePair returns both ends of a real AF_UNIX stream socket pair. net.Pipe's
// SetReadDeadline returns io.ErrClosedPipe once the peer has closed, so a reader
// that starts after an immediate clean EOF can observe that artifact instead of
// io.EOF under the race detector. A Unix socket pair matches the production helper
// transport: a peer close is reported as io.EOF after SetReadDeadline succeeded.
func unixPipePair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pair.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen unix socket pair: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	type accepted struct {
		conn net.Conn
		err  error
	}
	acceptedCh := make(chan accepted, 1)
	go func() {
		conn, err := listener.Accept()
		acceptedCh <- accepted{conn: conn, err: err}
	}()
	client, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("dial unix socket pair: %v", err)
	}
	var server net.Conn
	select {
	case result := <-acceptedCh:
		if result.err != nil {
			_ = client.Close()
			t.Fatalf("accept unix socket pair: %v", result.err)
		}
		server = result.conn
	}
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	return client, server
}

// asyncWrite writes data from a goroutine so net.Pipe reads and writes meet.
func asyncWrite(conn net.Conn, data []byte) {
	go func() {
		_, _ = conn.Write(data)
	}()
}

// asyncWriteAndClose writes data (when non-empty) and then closes the write
// side, simulating a peer that half-closes after its last frame.
func asyncWriteAndClose(conn net.Conn, data []byte) {
	go func() {
		if len(data) > 0 {
			_, _ = conn.Write(data)
		}
		_ = conn.Close()
	}()
}

func mustJSONLine(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal %T: %v", value, err)
	}
	return append(encoded, '\n')
}
