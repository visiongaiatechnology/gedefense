// STATUS: DIAMANT VGT SUPREME
package parsercells

// Independent Welle-3A client tests against the fake Unix helper: narrow
// ClientConfig/key loading, VGT5 round trip, clock injection, export descriptor
// ownership/close-on-exec, unavailable helper and peer rejection.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestClientConfigAndKeyLoading(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key")
	key := bytes.Repeat([]byte{0x11}, KeyBytes)
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(ClientConfig{Socket: filepath.Join(dir, "socket"), KeyPath: keyPath})
	if err != nil {
		t.Fatalf("NewClient defaults: %v", err)
	}
	if client.timeout != defaultRequestTimeout || client.peerUID != 0 || len(client.key) != KeyBytes {
		t.Fatalf("narrow ClientConfig mapping: timeout=%v peer=%d keylen=%d", client.timeout, client.peerUID, len(client.key))
	}
	client, err = NewClient(ClientConfig{Socket: filepath.Join(dir, "socket"), KeyPath: keyPath,
		RequestTimeout: 123 * time.Millisecond, PeerUID: -1})
	if err != nil || client.timeout != 123*time.Millisecond || client.peerUID != -1 {
		t.Fatalf("explicit ClientConfig mapping: timeout=%v peer=%d err=%v", client.timeout, client.peerUID, err)
	}
	fixed := time.Unix(1700000000, 0)
	client.SetClock(func() time.Time { return fixed })
	if got := client.currentTime(); !got.Equal(fixed) {
		t.Fatalf("SetClock: currentTime = %v, want %v", got, fixed)
	}
	client.SetClock(nil)
	if got := client.currentTime(); time.Since(got).Abs() > 10*time.Second {
		t.Fatalf("SetClock(nil) did not restore the wall clock: %v", got)
	}

	if _, err := NewClient(ClientConfig{Socket: " ", KeyPath: keyPath}); !errors.Is(err, ErrRuntimeUnavailable) {
		t.Fatalf("empty socket: err = %v, want ErrRuntimeUnavailable", err)
	}
	if _, err := NewClient(ClientConfig{Socket: filepath.Join(dir, "socket"), KeyPath: ""}); !errors.Is(err, ErrRuntimeUnavailable) {
		t.Fatalf("empty key path: err = %v, want ErrRuntimeUnavailable", err)
	}
	if _, err := NewClient(ClientConfig{Socket: filepath.Join(dir, "socket"), KeyPath: filepath.Join(dir, "absent")}); !errors.Is(err, ErrRuntimeUnavailable) {
		t.Fatalf("missing key: err = %v, want ErrRuntimeUnavailable", err)
	}

	worldReadable := filepath.Join(dir, "world")
	if err := os.WriteFile(worldReadable, key, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(worldReadable, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(worldReadable); !errors.Is(err, ErrProtocol) {
		t.Fatalf("world-readable key: err = %v, want ErrProtocol", err)
	}
	short := filepath.Join(dir, "short")
	if err := os.WriteFile(short, key[:KeyBytes-1], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKey(short); !errors.Is(err, ErrProtocol) {
		t.Fatalf("short key: err = %v, want ErrProtocol", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(keyPath, link); err == nil {
		if _, err := LoadKey(link); !errors.Is(err, ErrProtocol) {
			t.Fatalf("symlink key: err = %v, want ErrProtocol", err)
		}
	}
}

func TestClientRoundTripAndClock(t *testing.T) {
	t.Parallel()
	helper := newFakeHelper(t, func(h *fakeHelper) { h.wayland = "true" })
	exportData := []byte("parser export bytes")
	helper.setExport(exportData)
	client := helper.client(t)
	fixed := time.Unix(1700000000, 0)
	client.SetClock(func() time.Time { return fixed })

	caps, err := client.Capabilities()
	if err != nil {
		t.Fatalf("capabilities: %v", err)
	}
	if caps.ABI != ABI || !caps.Sandbox || len(caps.Profiles) != 1 || caps.Profiles[0] != "pdf-viewer" ||
		caps.MaxConcurrent != 16 || caps.InputBytes != 8<<20 || caps.ExportBytes != 2<<20 ||
		caps.TTLMax != 3600 || caps.BPFLSM || !caps.Wayland {
		t.Fatalf("capabilities = %+v", caps)
	}
	created, err := client.Create(CreateRequest{Profile: "pdf-viewer", InputToken: strings.Repeat("ab", 16),
		InputSHA256: strings.Repeat("cd", 32), InputSize: 42, TTLSeconds: 60})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if len(created.UUID) != 32 || created.Generation != 1 || created.CgroupID != 4201 || created.PID == 0 ||
		!created.Sandbox || !created.NetNS || !strings.HasPrefix(created.CgroupPath, "/sys/fs/cgroup/") {
		t.Fatalf("create answer = %+v", created)
	}
	prepared, err := client.Prepare(CreateRequest{Profile: "pdf-viewer", InputToken: strings.Repeat("ab", 16),
		InputSHA256: strings.Repeat("cd", 32), InputSize: 42, TTLSeconds: 60})
	if err != nil || prepared.Generation != 2 || prepared.UUID == created.UUID {
		t.Fatalf("prepare = %+v, %v", prepared, err)
	}
	if err := client.Start(prepared.UUID, prepared.Generation, prepared.CgroupID); err != nil {
		t.Fatalf("start: %v", err)
	}
	rows, err := client.List()
	if err != nil || len(rows) != 1 || rows[0].UUID != prepared.UUID || rows[0].State != "isolated" {
		t.Fatalf("list = %+v, %v", rows, err)
	}
	if err := client.Freeze(prepared.UUID, prepared.Generation, prepared.CgroupID); err != nil {
		t.Fatalf("freeze: %v", err)
	}
	if err := client.Unfreeze(prepared.UUID, prepared.Generation, prepared.CgroupID); err != nil {
		t.Fatalf("unfreeze: %v", err)
	}
	file, meta, err := client.ExportRead(prepared.UUID, prepared.Generation, 2<<20)
	if err != nil {
		t.Fatalf("export read: %v", err)
	}
	sum := sha256.Sum256(exportData)
	got := make([]byte, len(exportData)+8)
	n, readErr := file.Read(got)
	_ = file.Close()
	if readErr != nil || string(got[:n]) != string(exportData) {
		t.Fatalf("export content = %q, %v", got[:n], readErr)
	}
	if meta.Size != int64(len(exportData)) || meta.SHA256 != hex.EncodeToString(sum[:]) || meta.Kind != "file" {
		t.Fatalf("export meta = %+v", meta)
	}
	if got := helper.lastTimestamp(); got != "1700000000" {
		t.Fatalf("request timestamp = %q, want injected clock 1700000000", got)
	}
}

func TestClientExportDescriptorAndBurn(t *testing.T) {
	t.Parallel()
	helper := newFakeHelper(t, nil)
	exportData := []byte("closexec parser export bytes")
	helper.setExport(exportData)
	client := helper.client(t)
	file, meta, err := client.ExportRead(strings.Repeat("a", 32), 1, 2<<20)
	if err != nil {
		t.Fatalf("export read: %v", err)
	}
	sum := sha256.Sum256(exportData)
	digest := hex.EncodeToString(sum[:])
	if meta.Size != int64(len(exportData)) || meta.SHA256 != digest || meta.Kind != "file" {
		t.Fatalf("export meta = %+v", meta)
	}
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, file.Fd(), syscall.F_GETFD, 0)
	if errno != 0 || flags&syscall.FD_CLOEXEC == 0 {
		t.Fatalf("received export descriptor is not close-on-exec: flags=%#x errno=%v", flags, errno)
	}
	data := make([]byte, len(exportData)+8)
	n, readErr := file.Read(data)
	_ = file.Close()
	if readErr != nil || string(data[:n]) != string(exportData) {
		t.Fatalf("export content = %q, %v", data[:n], readErr)
	}
	if meta.SHA256 != digest {
		t.Fatalf("export digest = %s, want %s", meta.SHA256, digest)
	}
	burned, err := client.Burn(strings.Repeat("a", 32), 1, 4201, "PC-test", "operator reason")
	if err != nil || !burned.Burned || burned.ExportSize != int64(len(exportData)) || burned.ExportSHA != digest {
		t.Fatalf("burn = %+v, %v", burned, err)
	}
	health, err := client.Health()
	if err != nil || health.ABI != ABI || health.State != "ok" || health.ActiveCells != 1 {
		t.Fatalf("health = %+v, %v", health, err)
	}
	commands := helper.commands()
	want := []string{"CELL_EXPORT_READ", "CELL_BURN", "CELL_HEALTH"}
	if strings.Join(commands, ",") != strings.Join(want, ",") {
		t.Fatalf("commands = %v, want %v", commands, want)
	}
}

func TestClientUsesInjectedClockOnTheWire(t *testing.T) {
	t.Parallel()
	helper := newFakeHelper(t, nil)
	client := helper.client(t)
	fixed := time.Unix(1700000000, 0)
	client.SetClock(func() time.Time { return fixed })
	if _, err := client.Capabilities(); err != nil {
		t.Fatalf("capabilities: %v", err)
	}
	if got := helper.lastTimestamp(); got != "1700000000" {
		t.Fatalf("request timestamp = %q, want injected clock 1700000000", got)
	}
}

func TestClientUnavailableAndPeerRejection(t *testing.T) {
	t.Parallel()
	helper := newFakeHelper(t, nil)
	missing, err := NewClient(ClientConfig{Socket: filepath.Join(t.TempDir(), "missing.sock"), KeyPath: helper.keyPath,
		RequestTimeout: time.Second, PeerUID: os.Getuid()})
	if err != nil {
		t.Fatalf("missing-socket client construction: %v", err)
	}
	if _, err := missing.Capabilities(); !errors.Is(err, ErrRuntimeUnavailable) {
		t.Fatalf("missing helper: err = %v, want ErrRuntimeUnavailable", err)
	}
	if got := ErrorCode(fmt.Errorf("wrapped: %w", ErrRuntimeUnavailable)); got != "capability-missing" {
		t.Fatalf("runtime-unavailable error code = %q", got)
	}
	wrongPeer, err := NewClient(ClientConfig{Socket: helper.socket, KeyPath: helper.keyPath,
		RequestTimeout: time.Second, PeerUID: os.Getuid() + 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongPeer.Capabilities(); !errors.Is(err, ErrPeer) {
		t.Fatalf("impostor peer: err = %v, want ErrPeer", err)
	}
	// PeerUID -1 is the documented local-test-rig escape hatch; it must let the
	// same fake helper through.
	rig, err := NewClient(ClientConfig{Socket: helper.socket, KeyPath: helper.keyPath,
		RequestTimeout: time.Second, PeerUID: -1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rig.Capabilities(); err != nil {
		t.Fatalf("peer check disabled: %v", err)
	}
}
