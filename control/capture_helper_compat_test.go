//go:build linux

package main

// Welle 3B compatibility contract tests: the root adapter must preserve the
// historical error sentinel identities and wire names while using the neutral
// internal/capture types. The frozen capture_helper_test.go covers behaviour;
// this file pins the mapping seams and the helper-vs-local fallback selection.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/capture"
	"github.com/visiongaiatechnology/gedefense/control/internal/flowguard"
	"github.com/visiongaiatechnology/gedefense/control/internal/workerguard"
)

type compatStubSource struct {
	packets chan flowguard.Packet
	closed  atomic.Bool
}

func (s *compatStubSource) Read() (flowguard.Packet, error) {
	select {
	case pkt, ok := <-s.packets:
		if !ok {
			return flowguard.Packet{}, errors.New("closed")
		}
		return pkt, nil
	case <-time.After(5 * time.Millisecond):
		return flowguard.Packet{}, flowguard.ErrTimeout
	}
}

func (s *compatStubSource) Close() error {
	s.closed.Store(true)
	return nil
}

func compatShortSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ch-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "c.sock")
}

func TestCaptureCompatSentinelMapping(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	missing := filepath.Join(t.TempDir(), "missing.sock")

	if _, err := openCaptureHelperStream(ctx, missing, flowguard.CaptureConfig{Ports: []uint16{443}, MaxPayloadBytes: 1536}); err == nil {
		t.Fatal("openCaptureHelperStream unexpectedly succeeded without a helper")
	} else {
		if !errors.Is(err, flowguard.ErrUnsupported) {
			t.Fatalf("openCaptureHelperStream error = %v, want flowguard.ErrUnsupported identity", err)
		}
		if !errors.Is(err, capture.ErrUnsupported) {
			t.Fatalf("openCaptureHelperStream error = %v, want capture.ErrUnsupported identity", err)
		}
		if !strings.Contains(err.Error(), "capture helper dial") {
			t.Fatalf("openCaptureHelperStream error = %v, want historical dial text", err)
		}
	}

	if _, _, err := dialCaptureHelper(ctx, missing, captureHelperRequest{Op: "proc_exit"}); err == nil {
		t.Fatal("dialCaptureHelper unexpectedly succeeded without a helper")
	} else if !errors.Is(err, flowguard.ErrUnsupported) || !strings.Contains(err.Error(), "capture helper dial") {
		t.Fatalf("dialCaptureHelper error = %v, want flowguard.ErrUnsupported dial error", err)
	}

	if err := runProcExitHelperStream(ctx, missing, nil, nil); err == nil {
		t.Fatal("runProcExitHelperStream unexpectedly succeeded without a helper")
	} else {
		if !errors.Is(err, workerguard.ErrProcConnectorUnsupported) {
			t.Fatalf("runProcExitHelperStream error = %v, want workerguard.ErrProcConnectorUnsupported identity", err)
		}
		if !errors.Is(err, capture.ErrProcConnectorUnsupported) {
			t.Fatalf("runProcExitHelperStream error = %v, want capture.ErrProcConnectorUnsupported identity", err)
		}
		if !strings.Contains(err.Error(), "capture helper dial") {
			t.Fatalf("runProcExitHelperStream error = %v, want historical dial text", err)
		}
	}

	// Wrapped neutral sentinels keep the message and add the root identity.
	wrapped := fmt.Errorf("wrapped: %w", capture.ErrTimeout)
	mapped := mapCaptureError(wrapped)
	if !errors.Is(mapped, flowguard.ErrTimeout) || !errors.Is(mapped, capture.ErrTimeout) {
		t.Fatalf("mapCaptureError(%v) does not expose both timeout identities", wrapped)
	}
	if mapped.Error() != wrapped.Error() {
		t.Fatalf("mapCaptureError changed message: %q != %q", mapped.Error(), wrapped.Error())
	}
	if got := mapCaptureError(nil); got != nil {
		t.Fatalf("mapCaptureError(nil) = %v, want nil", got)
	}
}

func TestCaptureCompatWireAliasesAndMapping(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cases := []struct {
		name    string
		root    any
		neutral any
	}{
		{
			name:    "request",
			root:    captureHelperRequest{Op: "capture", Interfaces: []string{"eth0"}, Ports: []uint16{443}, MaxPayloadBytes: 1536},
			neutral: capture.Request{Op: "capture", Interfaces: []string{"eth0"}, Ports: []uint16{443}, MaxPayloadBytes: 1536},
		},
		{name: "ack", root: captureHelperAck{OK: false, Error: "x"}, neutral: capture.Ack{OK: false, Error: "x"}},
		{
			name:    "wire packet",
			root:    captureHelperPacket{Peer: "2001:db8::10", PeerPort: 54321, Port: 443, PayloadB64: "FgMBAAU=", UDP: true, At: at},
			neutral: capture.WirePacket{Peer: "2001:db8::10", PeerPort: 54321, Port: 443, PayloadB64: "FgMBAAU=", UDP: true, At: at},
		},
		{
			name:    "wire exit",
			root:    captureHelperExit{PID: 4242, Signal: 11, ExitCode: 139, At: at},
			neutral: capture.WireExit{PID: 4242, Signal: 11, ExitCode: 139, At: at},
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rootJSON, err := json.Marshal(tc.root)
			if err != nil {
				t.Fatalf("marshal root alias: %v", err)
			}
			neutralJSON, err := json.Marshal(tc.neutral)
			if err != nil {
				t.Fatalf("marshal neutral type: %v", err)
			}
			if string(rootJSON) != string(neutralJSON) {
				t.Fatalf("JSON drift: root %s != neutral %s", rootJSON, neutralJSON)
			}
		})
	}

	cfg := flowguard.CaptureConfig{Interfaces: []string{"eth0"}, Ports: []uint16{443, 8443}, MaxPayloadBytes: 2048}
	if round := toFlowguardConfig(toCaptureConfig(cfg)); !reflect.DeepEqual(round, cfg) {
		t.Fatalf("CaptureConfig round trip = %+v, want %+v", round, cfg)
	}
	pkt := flowguard.Packet{Peer: "2001:db8::10", PeerPort: 54321, Port: 443, Payload: []byte{0x16, 0x03, 0x01}, UDP: true, At: at}
	if round := toFlowguardPacket(toCapturePacket(pkt)); !reflect.DeepEqual(round, pkt) {
		t.Fatalf("Packet round trip = %+v, want %+v", round, pkt)
	}
	exit := workerguard.ExitRecord{PID: 4242, Signal: 11, ExitCode: 139, At: at}
	if round := toFlowguardExitRecord(toCaptureExitRecord(exit)); !reflect.DeepEqual(round, exit) {
		t.Fatalf("ExitRecord round trip = %+v, want %+v", round, exit)
	}
}

func TestCaptureCompatOpenPacketSourcePrefersHelper(t *testing.T) {
	sock := compatShortSocket(t)
	t.Setenv(captureHelperSocketEnv, sock)

	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	pkt := flowguard.Packet{Peer: "2001:db8::10", PeerPort: 54321, Port: 443, Payload: []byte{0x16, 0x03, 0x01, 0x00, 0x05}, At: at}
	src := &compatStubSource{packets: make(chan flowguard.Packet, 1)}
	src.packets <- pkt
	gotCfg := make(chan flowguard.CaptureConfig, 1)
	ready := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serveCaptureHelper(ctx, sock,
			func(cfg flowguard.CaptureConfig) (packetSource, error) {
				gotCfg <- cfg
				return src, nil
			},
			func(pctx context.Context, onReady func(), emit func(workerguard.ExitRecord)) error {
				<-pctx.Done()
				return pctx.Err()
			},
			func() { close(ready) },
		)
	}()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("serveCaptureHelper exited before ready: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for helper ready")
	}

	client, err := openPacketSource(context.Background(), flowguard.CaptureConfig{Ports: []uint16{443}, MaxPayloadBytes: 1536})
	if err != nil {
		t.Fatalf("openPacketSource with helper present: %v", err)
	}
	select {
	case cfg := <-gotCfg:
		if len(cfg.Interfaces) != 0 || len(cfg.Ports) != 1 || cfg.Ports[0] != 443 || cfg.MaxPayloadBytes != 1536 {
			t.Fatalf("helper capture config = %+v, want normalized openPacketSource scope", cfg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for helper OpenCapture config")
	}

	got, err := client.Read()
	if err != nil {
		t.Fatalf("openPacketSource Read: %v", err)
	}
	if got.Peer != pkt.Peer || got.PeerPort != pkt.PeerPort || got.Port != pkt.Port || string(got.Payload) != string(pkt.Payload) || got.UDP != pkt.UDP || !got.At.Equal(pkt.At) {
		t.Fatalf("helper packet = %+v, want %+v", got, pkt)
	}
	_ = client.Close()
	deadline := time.Now().Add(2 * time.Second)
	for !src.closed.Load() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for helper source close after client disconnect")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serveCaptureHelper exit: %v", err)
	}
}

func TestCaptureCompatOpenPacketSourceFallsBackToLocalCapture(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("fallback probe needs an unprivileged test user without CAP_NET_RAW")
	}
	t.Setenv(captureHelperSocketEnv, filepath.Join(t.TempDir(), "missing.sock"))
	src, err := openPacketSource(context.Background(), flowguard.CaptureConfig{Ports: []uint16{443}, MaxPayloadBytes: 1536})
	if err == nil {
		_ = src.Close()
		t.Skip("host granted AF_PACKET to the unprivileged test user; local fallback success is acceptable")
	}
	if !strings.Contains(err.Error(), "capture helper socket") || !strings.Contains(err.Error(), "absent") {
		t.Fatalf("fallback error = %v, want historical absent-socket context", err)
	}
	if !errors.Is(err, flowguard.ErrUnsupported) {
		t.Fatalf("fallback error = %v, want flowguard.ErrUnsupported identity from local AF_PACKET", err)
	}
}
