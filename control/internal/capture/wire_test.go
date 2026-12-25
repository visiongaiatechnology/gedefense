package capture

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestWireJSONFieldContract(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cases := []struct {
		name  string
		value any
		want  string
	}{
		{
			name:  "capture request",
			value: Request{Op: "capture", Interfaces: []string{"eth0", "eth1"}, Ports: []uint16{443, 8443}, MaxPayloadBytes: 1536},
			want:  `{"op":"capture","interfaces":["eth0","eth1"],"ports":[443,8443],"max_payload_bytes":1536}`,
		},
		{
			name:  "proc_exit request omits capture fields",
			value: Request{Op: "proc_exit"},
			want:  `{"op":"proc_exit"}`,
		},
		{name: "ack ok", value: Ack{OK: true}, want: `{"ok":true}`},
		{
			name:  "ack error",
			value: Ack{OK: false, Error: "capture helper connection limit reached"},
			want:  `{"ok":false,"error":"capture helper connection limit reached"}`,
		},
		{
			name:  "packet with udp",
			value: WirePacket{Peer: "2001:db8::10", PeerPort: 54321, Port: 443, PayloadB64: "FgMBAAU=", UDP: true, At: at},
			want:  `{"peer":"2001:db8::10","peer_port":54321,"port":443,"payload_b64":"FgMBAAU=","udp":true,"at":"2026-01-02T03:04:05Z"}`,
		},
		{
			name:  "packet without udp omits the field",
			value: WirePacket{Peer: "198.51.100.7", PeerPort: 40000, Port: 8443, PayloadB64: "AQI=", At: at},
			want:  `{"peer":"198.51.100.7","peer_port":40000,"port":8443,"payload_b64":"AQI=","at":"2026-01-02T03:04:05Z"}`,
		},
		{
			name:  "exit frame",
			value: WireExit{PID: 4242, Signal: 11, ExitCode: 139, At: at},
			want:  `{"pid":4242,"signal":11,"exit_code":139,"at":"2026-01-02T03:04:05Z"}`,
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			encoded, err := json.Marshal(tc.value)
			if err != nil {
				t.Fatalf("Marshal(%T): %v", tc.value, err)
			}
			if string(encoded) != tc.want {
				t.Fatalf("JSON = %s, want %s", encoded, tc.want)
			}
		})
	}

	// The old wire spelling decodes into the neutral aliases unchanged.
	var req Request
	if err := json.Unmarshal([]byte(`{"op":"capture","interfaces":["eth0"],"ports":[443],"max_payload_bytes":1536}`), &req); err != nil {
		t.Fatalf("unmarshal request: %v", err)
	}
	if req.Op != "capture" || !reflect.DeepEqual(req.Interfaces, []string{"eth0"}) || !reflect.DeepEqual(req.Ports, []uint16{443}) || req.MaxPayloadBytes != 1536 {
		t.Fatalf("decoded request = %+v", req)
	}
	var pkt WirePacket
	if err := json.Unmarshal([]byte(`{"peer":"2001:db8::10","peer_port":54321,"port":443,"payload_b64":"FgMBAAU=","udp":true,"at":"2026-01-02T03:04:05Z"}`), &pkt); err != nil {
		t.Fatalf("unmarshal packet: %v", err)
	}
	if pkt.Peer != "2001:db8::10" || pkt.PeerPort != 54321 || pkt.Port != 443 || pkt.PayloadB64 != "FgMBAAU=" || !pkt.UDP || !pkt.At.Equal(at) {
		t.Fatalf("decoded packet = %+v", pkt)
	}
	var exit WireExit
	if err := json.Unmarshal([]byte(`{"pid":4242,"signal":11,"exit_code":139,"at":"2026-01-02T03:04:05Z"}`), &exit); err != nil {
		t.Fatalf("unmarshal exit: %v", err)
	}
	if exit.PID != 4242 || exit.Signal != 11 || exit.ExitCode != 139 || !exit.At.Equal(at) {
		t.Fatalf("decoded exit = %+v", exit)
	}
}

func TestPacketWireRoundTripAndPayloadBounds(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.UTC)
	valid := []Packet{
		{Peer: "2001:db8::10", PeerPort: 54321, Port: 443, Payload: []byte{0x16, 0x03, 0x01, 0x00, 0x05}, At: at},
		{Peer: "198.51.100.7", PeerPort: 40000, Port: 8443, Payload: bytes.Repeat([]byte{0xab}, MaxPayloadBytes), UDP: true, At: at},
		{Peer: "", PeerPort: 0, Port: 0, Payload: []byte{0x00}, At: time.Time{}},
	}
	for i, want := range valid {
		wire := wirePacketFromPacket(want)
		got, err := packetFromWire(wire)
		if err != nil {
			t.Fatalf("case %d: packetFromWire: %v", i, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("case %d: round trip = %+v, want %+v", i, got, want)
		}
		// The same frame survives the real JSON encoding.
		line := mustJSONLine(t, wire)
		var decoded WirePacket
		if err := json.Unmarshal(bytes.TrimSpace(line), &decoded); err != nil {
			t.Fatalf("case %d: unmarshal: %v", i, err)
		}
		gotJSON, err := packetFromWire(decoded)
		if err != nil {
			t.Fatalf("case %d: packetFromWire(JSON): %v", i, err)
		}
		if gotJSON.Peer != want.Peer || gotJSON.PeerPort != want.PeerPort || gotJSON.Port != want.Port ||
			!bytes.Equal(gotJSON.Payload, want.Payload) || gotJSON.UDP != want.UDP || !gotJSON.At.Equal(want.At) {
			t.Fatalf("case %d: JSON round trip = %+v, want %+v", i, gotJSON, want)
		}
	}

	oversized := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, MaxPayloadBytes+1))
	invalid := []struct {
		name string
		wire WirePacket
	}{
		{name: "malformed base64", wire: WirePacket{PayloadB64: "!!!"}},
		{name: "empty payload", wire: WirePacket{PayloadB64: ""}},
		{name: "encoded empty payload", wire: WirePacket{PayloadB64: base64.StdEncoding.EncodeToString(nil)}},
		{name: "payload one byte over bound", wire: WirePacket{PayloadB64: oversized}},
		{name: "truncated base64", wire: WirePacket{PayloadB64: "FgMBAAU"}},
	}
	for _, tc := range invalid {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := packetFromWire(tc.wire)
			if !errors.Is(err, ErrTimeout) {
				t.Fatalf("packetFromWire() error = %v, want ErrTimeout", err)
			}
			if !reflect.DeepEqual(got, Packet{}) {
				t.Fatalf("packetFromWire() packet = %+v, want zero value", got)
			}
		})
	}

	// An oversized packet is rejected on receive even when the sender bypassed
	// the normal encoder.
	wire := wirePacketFromPacket(Packet{Peer: "198.51.100.7", Port: 443, Payload: bytes.Repeat([]byte{0x01}, MaxPayloadBytes+1), At: at})
	if _, err := packetFromWire(wire); !errors.Is(err, ErrTimeout) {
		t.Fatalf("oversized sender payload: error = %v, want ErrTimeout", err)
	}
}

func TestExitWireRoundTripAndFiltering(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	want := ExitRecord{PID: 4242, Signal: 11, ExitCode: 139, At: at}
	wire := wireExitFromRecord(want)
	got, ok := exitRecordFromWire(wire)
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("exit round trip = %+v (ok=%t), want %+v", got, ok, want)
	}
	for _, pid := range []int{0, -1, -4242} {
		if rec, ok := exitRecordFromWire(WireExit{PID: pid, Signal: 11, ExitCode: 139, At: at}); ok || rec != (ExitRecord{}) {
			t.Fatalf("PID %d must be filtered, got %+v (ok=%t)", pid, rec, ok)
		}
	}
}

func TestReadHelperLine(t *testing.T) {
	t.Parallel()
	readerFor := func(conn net.Conn) *bufio.Reader {
		return bufio.NewReaderSize(conn, 4096)
	}

	t.Run("single line", func(t *testing.T) {
		t.Parallel()
		client, server := pipePair(t)
		asyncWrite(server, []byte("{\"ok\":true}\n"))
		line, err := readHelperLine(client, readerFor(client), time.Second)
		if err != nil || string(line) != "{\"ok\":true}\n" {
			t.Fatalf("readHelperLine() = %q, %v", line, err)
		}
	})

	t.Run("exact max line accepted", func(t *testing.T) {
		t.Parallel()
		client, server := pipePair(t)
		payload := append(bytes.Repeat([]byte("a"), MaxLineBytes-1), '\n')
		asyncWrite(server, payload)
		line, err := readHelperLine(client, readerFor(client), 2*time.Second)
		if err != nil {
			t.Fatalf("readHelperLine() error = %v", err)
		}
		if len(line) != MaxLineBytes {
			t.Fatalf("line length = %d, want %d", len(line), MaxLineBytes)
		}
	})

	t.Run("over max line refused", func(t *testing.T) {
		t.Parallel()
		client, server := pipePair(t)
		payload := append(bytes.Repeat([]byte("a"), MaxLineBytes), '\n')
		asyncWrite(server, payload)
		line, err := readHelperLine(client, readerFor(client), 2*time.Second)
		if err == nil || err.Error() != "capture helper line exceeds bound" {
			t.Fatalf("readHelperLine() = %q, %v; want line-bound error", line, err)
		}
		if line != nil {
			t.Fatalf("line = %q, want nil on bound violation", line)
		}
	})

	t.Run("partial line at EOF returned", func(t *testing.T) {
		t.Parallel()
		client, server := pipePair(t)
		asyncWriteAndClose(server, []byte("partial-line"))
		line, err := readHelperLine(client, readerFor(client), time.Second)
		if err != nil || string(line) != "partial-line" {
			t.Fatalf("readHelperLine() = %q, %v", line, err)
		}
	})

	t.Run("clean EOF", func(t *testing.T) {
		t.Parallel()
		client, server := unixPipePair(t)
		asyncWriteAndClose(server, nil)
		line, err := readHelperLine(client, readerFor(client), time.Second)
		if !errors.Is(err, io.EOF) || line != nil {
			t.Fatalf("readHelperLine() = %q, %v; want nil, io.EOF", line, err)
		}
	})

	t.Run("read timeout", func(t *testing.T) {
		t.Parallel()
		client, _ := pipePair(t)
		start := time.Now()
		_, err := readHelperLine(client, readerFor(client), 40*time.Millisecond)
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("readHelperLine() error = %v, want timeout", err)
		}
		if elapsed := time.Since(start); elapsed < 20*time.Millisecond {
			t.Fatalf("timeout returned too early: %v", elapsed)
		}
	})
}

func TestWriteHelperJSONLine(t *testing.T) {
	t.Parallel()
	client, server := pipePair(t)
	received := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(server).ReadString('\n')
		received <- line
	}()
	if err := writeHelperJSONLine(client, Ack{OK: true}); err != nil {
		t.Fatalf("writeHelperJSONLine: %v", err)
	}
	select {
	case line := <-received:
		if line != "{\"ok\":true}\n" {
			t.Fatalf("written line = %q", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for helper JSON line")
	}

	// Marshal failures are returned before the write; the connection is untouched.
	client2, _ := pipePair(t)
	if err := writeHelperJSONLine(client2, make(chan int)); err == nil {
		t.Fatal("writeHelperJSONLine accepted an unmarshalable value")
	}

	// The frame is newline-terminated once, even when the payload contains JSON.
	client3, server3 := pipePair(t)
	lineCh := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(server3).ReadString('\n')
		lineCh <- line
	}()
	if err := writeHelperJSONLine(client3, Request{Op: "proc_exit"}); err != nil {
		t.Fatalf("writeHelperJSONLine request: %v", err)
	}
	select {
	case line := <-lineCh:
		if strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") {
			t.Fatalf("request frame = %q, want exactly one trailing newline", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for request line")
	}
}
