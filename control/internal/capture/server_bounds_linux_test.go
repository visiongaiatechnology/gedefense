//go:build linux

package capture

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
)

func TestServeRejectsHostileRequests(t *testing.T) {
	var openCalls, procCalls atomic.Int32
	sock, cancel, done := startTestServer(t, Runtime{
		OpenCapture: func(Config) (PacketSource, error) {
			openCalls.Add(1)
			return nil, errors.New("capture opener must not run for a rejected request")
		},
		RunProcConnector: func(context.Context, func(), func(ExitRecord)) error {
			procCalls.Add(1)
			return errors.New("proc runner must not run for a rejected request")
		},
	})

	cases := []struct {
		name       string
		payload    []byte
		closeWrite bool
		wantErr    string
	}{
		{name: "unknown op", payload: []byte(`{"op":"inject"}` + "\n"), wantErr: "unknown capture helper operation"},
		{name: "malformed JSON", payload: []byte("{\n"), wantErr: "malformed JSON request"},
		{name: "unknown JSON field", payload: []byte(`{"op":"capture","ports":[443],"max_payload_bytes":512,"extra":true}` + "\n"), wantErr: "malformed JSON request"},
		{name: "capture without ports", payload: []byte(`{"op":"capture","max_payload_bytes":512}` + "\n"), wantErr: "capture requires 1..8 ports"},
		{name: "capture zero port", payload: []byte(`{"op":"capture","ports":[0],"max_payload_bytes":512}` + "\n"), wantErr: "capture port must be non-zero"},
		{name: "capture payload below bound", payload: []byte(`{"op":"capture","ports":[443],"max_payload_bytes":511}` + "\n"), wantErr: "capture max_payload_bytes must be between 512 and 2048"},
		{name: "capture payload above bound", payload: []byte(`{"op":"capture","ports":[443],"max_payload_bytes":2049}` + "\n"), wantErr: "capture max_payload_bytes must be between 512 and 2048"},
		{name: "capture invalid interface", payload: []byte(`{"op":"capture","interfaces":["eth 0"],"ports":[443],"max_payload_bytes":512}` + "\n"), wantErr: `invalid capture interface "eth 0"`},
		{name: "proc_exit with capture parameters", payload: []byte(`{"op":"proc_exit","ports":[443]}` + "\n"), wantErr: "proc_exit does not accept capture parameters"},
		{name: "empty request", closeWrite: true, wantErr: "request empty or oversized"},
		{name: "oversized request without newline", payload: []byte(strings.Repeat("a", MaxRequestBytes+1)), wantErr: "request empty or oversized"},
		{name: "request exactly at size limit but malformed", payload: []byte(strings.Repeat(" ", MaxRequestBytes-1) + "\n"), wantErr: "malformed JSON request"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			conn, reader := dialRawHelper(t, sock)
			if tc.closeWrite {
				unixConn, ok := conn.(*net.UnixConn)
				if !ok {
					t.Fatalf("connection type = %T, want *net.UnixConn", conn)
				}
				if err := unixConn.CloseWrite(); err != nil {
					t.Fatalf("CloseWrite: %v", err)
				}
			} else if _, err := conn.Write(tc.payload); err != nil {
				t.Fatalf("write request: %v", err)
			}
			ack := readRawAck(t, reader)
			if ack.OK {
				t.Fatalf("ack = %+v, want rejection", ack)
			}
			if ack.Error != tc.wantErr {
				t.Fatalf("ack.Error = %q, want %q", ack.Error, tc.wantErr)
			}
			_ = conn.Close()
		})
	}

	if n := openCalls.Load(); n != 0 {
		t.Fatalf("capture opener ran %d times for rejected requests", n)
	}
	if n := procCalls.Load(); n != 0 {
		t.Fatalf("proc runner ran %d times for rejected requests", n)
	}
	stopTestServer(t, cancel, done)
}

func TestServeConnectionLimit(t *testing.T) {
	sock, cancel, done := startTestServer(t, Runtime{
		OpenCapture: func(Config) (PacketSource, error) {
			return nil, errors.New("capture opener must not run for proc_exit")
		},
		RunProcConnector: blockingProcExit(),
	})

	held := make([]net.Conn, 0, MaxConns)
	for i := 0; i < MaxConns; i++ {
		conn, _, err := Dial(context.Background(), sock, Request{Op: "proc_exit"})
		if err != nil {
			t.Fatalf("held dial %d failed: %v", i, err)
		}
		held = append(held, conn)
	}
	conn, reader, err := Dial(context.Background(), sock, Request{Op: "proc_exit"})
	if err == nil {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("connection %d was accepted despite cap of %d", MaxConns+1, MaxConns)
	}
	if !strings.Contains(err.Error(), "connection limit reached") {
		t.Fatalf("over-cap error = %v, want connection limit message", err)
	}
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("over-cap error = %v, want ErrUnsupported identity", err)
	}
	if conn != nil || reader != nil {
		t.Fatalf("over-cap dial returned conn=%v reader=%v, want nil", conn, reader)
	}
	for _, conn := range held {
		_ = conn.Close()
	}
	stopTestServer(t, cancel, done)
}
