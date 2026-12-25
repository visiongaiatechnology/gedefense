//go:build linux

package capture

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestServeRefusesSymlinkAndNonSocketSocketPath(t *testing.T) {
	t.Parallel()

	t.Run("symlink at socket path", func(t *testing.T) {
		dir := shortSocketDir(t)
		target := filepath.Join(dir, "victim")
		if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "capture.sock")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		err := Serve(context.Background(), link, Runtime{}, nil)
		if err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink refusal, got %v", err)
		}
		if got, readErr := os.ReadFile(target); readErr != nil || string(got) != "keep" {
			t.Fatalf("symlink target modified: %q, %v", got, readErr)
		}
	})

	t.Run("regular file at socket path", func(t *testing.T) {
		dir := shortSocketDir(t)
		path := filepath.Join(dir, "capture.sock")
		if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := Serve(context.Background(), path, Runtime{}, nil)
		if err == nil || !strings.Contains(err.Error(), "refusing to replace non-socket or symlink path") {
			t.Fatalf("expected non-socket refusal, got %v", err)
		}
		if got, readErr := os.ReadFile(path); readErr != nil || string(got) != "keep" {
			t.Fatalf("regular file modified: %q, %v", got, readErr)
		}
	})

	t.Run("symlinked socket directory", func(t *testing.T) {
		realDir := shortSocketDir(t)
		linkParent := shortSocketDir(t)
		linkDir := filepath.Join(linkParent, "linked-dir")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}
		err := Serve(context.Background(), filepath.Join(linkDir, "capture.sock"), Runtime{}, nil)
		if err == nil || !strings.Contains(err.Error(), "missing or invalid") {
			t.Fatalf("expected symlinked-directory refusal, got %v", err)
		}
	})

	t.Run("relative and unclean socket paths", func(t *testing.T) {
		for _, path := range []string{"relative.sock", "/run/../escape.sock", "/run//double.sock"} {
			err := Serve(context.Background(), path, Runtime{}, nil)
			if err == nil || err.Error() != "capture helper socket path must be clean and absolute" {
				t.Fatalf("Serve(%q) error = %v, want clean/absolute refusal", path, err)
			}
		}
	})
}

func TestServeCaptureRoundTripAndNormalization(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	pkt1 := Packet{Peer: "2001:db8::10", PeerPort: 54321, Port: 443, Payload: []byte{0x16, 0x03, 0x01, 0x00, 0x05}, At: at}
	pkt2 := Packet{Peer: "198.51.100.7", PeerPort: 40000, Port: 8443, Payload: bytes.Repeat([]byte{0xab}, MaxPayloadBytes), UDP: true, At: at}
	src := &fakePacketSource{packets: make(chan Packet, 2)}
	src.packets <- pkt1
	src.packets <- pkt2

	gotCfg := make(chan Config, 1)
	sock, cancel, done := startTestServer(t, Runtime{
		OpenCapture: func(cfg Config) (PacketSource, error) {
			gotCfg <- cfg
			return src, nil
		},
		RunProcConnector: blockingProcExit(),
	})

	client, err := OpenStream(context.Background(), sock, Config{
		Interfaces:      []string{"eth0"},
		Ports:           []uint16{443, 8443},
		MaxPayloadBytes: 2048,
	})
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}

	info, err := os.Lstat(sock)
	if err != nil {
		t.Fatalf("Lstat socket: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o660 {
		t.Fatalf("socket mode = %o, want 0660", perm)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket mode = %v, want ModeSocket", info.Mode())
	}

	var cfg Config
	select {
	case cfg = <-gotCfg:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OpenCapture config")
	}
	if len(cfg.Interfaces) != 1 || cfg.Interfaces[0] != "eth0" || len(cfg.Ports) != 2 || cfg.Ports[0] != 443 || cfg.Ports[1] != 8443 || cfg.MaxPayloadBytes != 2048 {
		t.Fatalf("OpenCapture config = %+v, want normalized request scope", cfg)
	}

	got1, err := client.Read()
	if err != nil {
		t.Fatalf("Read() #1: %v", err)
	}
	requirePacketEqual(t, got1, pkt1)
	got2, err := client.Read()
	if err != nil {
		t.Fatalf("Read() #2: %v", err)
	}
	requirePacketEqual(t, got2, pkt2)

	if err := client.Close(); err != nil {
		t.Fatalf("client.Close: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("second client.Close: %v", err)
	}
	waitFor(t, 2*time.Second, "capture source close after client disconnect", func() bool { return src.closed.Load() })

	stopTestServer(t, cancel, done)
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatalf("socket still present after Serve returned: %v", err)
	}
}

func TestServeNormalizesDefaultScopeAndRecoversAfterTimeout(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	want := Packet{Peer: "198.51.100.42", PeerPort: 41234, Port: 443, Payload: []byte{0x16, 0x03, 0x01, 0x00, 0x02}, At: at}
	src := &fakePacketSource{packets: make(chan Packet, 1)}
	gotCfg := make(chan Config, 1)
	sock, cancel, done := startTestServer(t, Runtime{
		OpenCapture: func(cfg Config) (PacketSource, error) {
			gotCfg <- cfg
			return src, nil
		},
		RunProcConnector: blockingProcExit(),
	})

	client, err := OpenStream(context.Background(), sock, Config{})
	if err != nil {
		t.Fatalf("OpenStream: %v", err)
	}
	defer client.Close()

	var cfg Config
	select {
	case cfg = <-gotCfg:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OpenCapture config")
	}
	if len(cfg.Interfaces) != 0 || len(cfg.Ports) != 2 || cfg.Ports[0] != 443 || cfg.Ports[1] != 8443 || cfg.MaxPayloadBytes != 1536 {
		t.Fatalf("default OpenCapture config = %+v, want ports [443 8443] and payload 1536", cfg)
	}

	start := time.Now()
	if _, err := client.Read(); !errors.Is(err, ErrTimeout) {
		t.Fatalf("idle Read() error = %v, want ErrTimeout", err)
	}
	if elapsed := time.Since(start); elapsed < ReadTimeout/2 {
		t.Fatalf("idle Read returned after %v, want at least %v", elapsed, ReadTimeout/2)
	}

	src.packets <- want
	got, err := client.Read()
	if err != nil {
		t.Fatalf("Read() after idle timeout: %v", err)
	}
	requirePacketEqual(t, got, want)

	stopTestServer(t, cancel, done)
}

func TestServeProcExitStream(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	first := ExitRecord{PID: 4242, Signal: 11, ExitCode: 139, At: at}
	second := ExitRecord{PID: 5151, Signal: 9, ExitCode: 137, At: at}
	// PID <= 0 is not a process exit and must be dropped by the client decoder.
	runner := blockingProcExit(
		ExitRecord{PID: 0, Signal: 11, ExitCode: 139, At: at},
		first,
		second,
	)
	var openCalls atomic.Int32
	sock, cancel, done := startTestServer(t, Runtime{
		OpenCapture: func(Config) (PacketSource, error) {
			openCalls.Add(1)
			return nil, errors.New("capture opener must not be used by proc_exit")
		},
		RunProcConnector: runner,
	})

	exitCtx, exitCancel := context.WithCancel(context.Background())
	defer exitCancel()
	ready := make(chan struct{}, 1)
	records := make(chan ExitRecord, 4)
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunProcExitHelperStream(exitCtx, sock, func() { ready <- struct{}{} }, func(rec ExitRecord) { records <- rec })
	}()

	select {
	case <-ready:
	case err := <-errCh:
		t.Fatalf("RunProcExitHelperStream exited before ready: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for proc_exit ready callback")
	}

	got := make([]ExitRecord, 0, 2)
	for len(got) < 2 {
		select {
		case rec := <-records:
			got = append(got, rec)
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for proc_exit records; got %+v", got)
		}
	}
	for i, want := range []ExitRecord{first, second} {
		if got[i].PID != want.PID || got[i].Signal != want.Signal || got[i].ExitCode != want.ExitCode || !got[i].At.Equal(want.At) {
			t.Fatalf("proc_exit record %d = %+v, want %+v", i, got[i], want)
		}
	}
	select {
	case rec := <-records:
		t.Fatalf("unexpected extra proc_exit record: %+v", rec)
	case <-time.After(100 * time.Millisecond):
	}

	exitCancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("RunProcExitHelperStream error = %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RunProcExitHelperStream did not stop after cancel")
	}
	if n := openCalls.Load(); n != 0 {
		t.Fatalf("capture opener called %d times during proc_exit stream", n)
	}
	stopTestServer(t, cancel, done)
}
