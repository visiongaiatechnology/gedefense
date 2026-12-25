package capture

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestClient(t *testing.T) (*Client, net.Conn) {
	t.Helper()
	clientConn, serverConn := pipePair(t)
	return &Client{conn: clientConn, reader: bufio.NewReaderSize(clientConn, 4096)}, serverConn
}

func requirePacketEqual(t *testing.T, got, want Packet) {
	t.Helper()
	if got.Peer != want.Peer || got.PeerPort != want.PeerPort || got.Port != want.Port ||
		!bytes.Equal(got.Payload, want.Payload) || got.UDP != want.UDP || !got.At.Equal(want.At) {
		t.Fatalf("packet = %+v, want %+v", got, want)
	}
}

func TestClientReadPacketRoundTrip(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	p1 := Packet{Peer: "2001:db8::10", PeerPort: 54321, Port: 443, Payload: []byte{0x16, 0x03, 0x01, 0x00, 0x05}, At: at}
	p2 := Packet{Peer: "198.51.100.7", PeerPort: 40000, Port: 8443, Payload: []byte{0x01, 0x02, 0x03}, UDP: true, At: at}

	client, server := newTestClient(t)
	frame := append(mustJSONLine(t, wirePacketFromPacket(p1)), mustJSONLine(t, wirePacketFromPacket(p2))...)
	asyncWrite(server, frame)

	got1, err := client.Read()
	if err != nil {
		t.Fatalf("Read() #1: %v", err)
	}
	requirePacketEqual(t, got1, p1)
	got2, err := client.Read()
	if err != nil {
		t.Fatalf("Read() #2: %v", err)
	}
	requirePacketEqual(t, got2, p2)
}

func TestClientReadMalformedFrames(t *testing.T) {
	t.Parallel()
	validJSON := `{"peer":"198.51.100.7","peer_port":40000,"port":443,"payload_b64":"AQI=","at":"2026-01-02T03:04:05Z"}`
	oversized := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xab}, MaxPayloadBytes+1))
	cases := []struct {
		name  string
		frame []byte
	}{
		{name: "invalid JSON", frame: []byte("not-json\n")},
		{name: "trailing garbage", frame: []byte(validJSON + "garbage\n")},
		{name: "malformed base64", frame: []byte(`{"peer":"198.51.100.7","peer_port":40000,"port":443,"payload_b64":"!!!","at":"2026-01-02T03:04:05Z"}` + "\n")},
		{name: "empty payload", frame: []byte(`{"peer":"198.51.100.7","peer_port":40000,"port":443,"payload_b64":"","at":"2026-01-02T03:04:05Z"}` + "\n")},
		{name: "oversized payload", frame: []byte(`{"peer":"198.51.100.7","peer_port":40000,"port":443,"payload_b64":"` + oversized + `","at":"2026-01-02T03:04:05Z"}` + "\n")},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client, server := newTestClient(t)
			asyncWrite(server, tc.frame)
			got, err := client.Read()
			if !errors.Is(err, ErrTimeout) {
				t.Fatalf("Read() error = %v, want ErrTimeout", err)
			}
			if got.Peer != "" || got.PeerPort != 0 || got.Port != 0 || len(got.Payload) != 0 || got.UDP || !got.At.IsZero() {
				t.Fatalf("Read() packet = %+v, want zero value", got)
			}
		})
	}

	t.Run("overlong line is a hard error", func(t *testing.T) {
		t.Parallel()
		client, server := newTestClient(t)
		asyncWrite(server, append(bytes.Repeat([]byte("a"), MaxLineBytes+64), '\n'))
		_, err := client.Read()
		if err == nil || errors.Is(err, ErrTimeout) || !strings.Contains(err.Error(), "line exceeds bound") {
			t.Fatalf("Read() error = %v, want hard line-bound error", err)
		}
	})
}

func TestClientReadMalformedFrameDoesNotLatch(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	want := Packet{Peer: "198.51.100.7", PeerPort: 40000, Port: 443, Payload: []byte{0x01, 0x02}, At: at}

	client, server := newTestClient(t)
	frame := append([]byte("not-json\n"), mustJSONLine(t, wirePacketFromPacket(want))...)
	asyncWrite(server, frame)

	if _, err := client.Read(); !errors.Is(err, ErrTimeout) {
		t.Fatalf("malformed frame error = %v, want ErrTimeout", err)
	}
	got, err := client.Read()
	if err != nil {
		t.Fatalf("Read() after malformed frame: %v", err)
	}
	requirePacketEqual(t, got, want)
}

func TestClientReadTimeoutAndRecovery(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	want := Packet{Peer: "198.51.100.42", PeerPort: 41234, Port: 443, Payload: []byte{0x16, 0x03, 0x01, 0x00, 0x02}, At: at}

	client, server := newTestClient(t)
	start := time.Now()
	if _, err := client.Read(); !errors.Is(err, ErrTimeout) {
		t.Fatalf("idle Read() error = %v, want ErrTimeout", err)
	}
	if elapsed := time.Since(start); elapsed < ReadTimeout/2 {
		t.Fatalf("idle Read returned after %v, want at least %v", elapsed, ReadTimeout/2)
	}
	asyncWrite(server, mustJSONLine(t, wirePacketFromPacket(want)))
	got, err := client.Read()
	if err != nil {
		t.Fatalf("Read() after idle timeout: %v", err)
	}
	requirePacketEqual(t, got, want)
}

func TestClientNilZeroAndClose(t *testing.T) {
	t.Parallel()
	var nilClient *Client
	if _, err := nilClient.Read(); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("nil Client.Read() error = %v, want ErrUnsupported", err)
	}
	if err := nilClient.Close(); err != nil {
		t.Fatalf("nil Client.Close() = %v", err)
	}
	empty := &Client{}
	if _, err := empty.Read(); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("zero Client.Read() error = %v, want ErrUnsupported", err)
	}
	if err := empty.Close(); err != nil {
		t.Fatalf("zero Client.Close() = %v", err)
	}

	client, _ := newTestClient(t)
	if err := client.Close(); err != nil {
		t.Fatalf("Client.Close() = %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("second Client.Close() = %v", err)
	}
}

func TestDialAndStreamFailures(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	for _, path := range []string{"relative.sock", "", "/run/../escape.sock"} {
		conn, reader, err := Dial(ctx, path, Request{Op: "proc_exit"})
		if err == nil || err.Error() != "invalid capture helper socket path" {
			t.Fatalf("Dial(%q) error = %v, want invalid path error", path, err)
		}
		if conn != nil || reader != nil {
			t.Fatalf("Dial(%q) returned conn=%v reader=%v on invalid path", path, conn, reader)
		}
		if _, err := OpenStream(ctx, path, Config{}); err == nil || err.Error() != "invalid capture helper socket path" {
			t.Fatalf("OpenStream(%q) error = %v, want invalid path error", path, err)
		}
	}

	missing := filepath.Join(t.TempDir(), "missing.sock")
	if !ValidSocketPath(missing) {
		t.Fatalf("test socket path %q is unexpectedly invalid", missing)
	}
	conn, reader, err := Dial(ctx, missing, Request{Op: "proc_exit"})
	if err == nil || !errors.Is(err, ErrUnsupported) || !strings.Contains(err.Error(), "capture helper dial") {
		t.Fatalf("Dial(missing) error = %v, want ErrUnsupported dial error", err)
	}
	if conn != nil || reader != nil {
		t.Fatalf("Dial(missing) returned conn=%v reader=%v", conn, reader)
	}
	if _, err := OpenStream(ctx, missing, Config{Ports: []uint16{443}, MaxPayloadBytes: 1536}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("OpenStream(missing) error = %v, want ErrUnsupported", err)
	}

	err = RunProcExitHelperStream(ctx, missing, func() { t.Error("onReady must not fire on a failed dial") }, func(ExitRecord) {
		t.Error("emit must not fire on a failed dial")
	})
	if !errors.Is(err, ErrProcConnectorUnsupported) || !strings.Contains(err.Error(), "capture helper dial") {
		t.Fatalf("RunProcExitHelperStream(missing) error = %v, want ErrProcConnectorUnsupported dial error", err)
	}

	// A nil context is normalised to context.Background and still fails cleanly.
	var nilCtx context.Context
	if err := RunProcExitHelperStream(nilCtx, missing, nil, nil); !errors.Is(err, ErrProcConnectorUnsupported) {
		t.Fatalf("RunProcExitHelperStream(nil ctx) error = %v, want ErrProcConnectorUnsupported", err)
	}
}
