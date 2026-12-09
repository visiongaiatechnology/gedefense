package updater

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func newTestWindow(t *testing.T) (*UpdateWindow, string) {
	t.Helper()
	directory := t.TempDir()
	window, err := NewUpdateWindow(directory, testFixedTime)
	if err != nil {
		t.Fatalf("NewUpdateWindow: %v", err)
	}
	return window, directory
}

func TestUpdateWindowRoundTrip(t *testing.T) {
	t.Parallel()
	window, directory := newTestWindow(t)
	version := MustParseVersion("6.4.0")
	manifestHash := digits(64)
	record, err := window.Begin(version, manifestHash)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if record.Schema != UpdateWindowSchema || record.Version != "6.4.0" || record.ManifestSHA256 != manifestHash {
		t.Fatalf("record: %+v", record)
	}
	markerPath := filepath.Join(directory, UpdateWindowFileName)
	info, err := os.Lstat(markerPath)
	if err != nil {
		t.Fatalf("marker missing: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("marker mode: got %04o, want 0600", info.Mode().Perm())
	}
	active, present, err := window.Active()
	if err != nil || !present {
		t.Fatalf("Active: %+v present=%t err=%v", active, present, err)
	}
	if active.Version != "6.4.0" {
		t.Fatalf("active version: %q", active.Version)
	}
	raw, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatalf("read marker: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("marker is not valid JSON: %v", err)
	}
	for _, forbidden := range []string{"password", "token", "secret", "key"} {
		if _, found := decoded[forbidden]; found {
			t.Fatalf("marker must not contain a %s field", forbidden)
		}
	}
	if err := window.End(); err != nil {
		t.Fatalf("End: %v", err)
	}
	if _, present, activeErr := window.Active(); activeErr != nil || present {
		t.Fatalf("marker must be gone after End: present=%t err=%v", present, activeErr)
	}
	if err := window.End(); err != nil {
		t.Fatalf("second End must be idempotent: %v", err)
	}
}

func TestUpdateWindowBeginIsIdempotentForSameRelease(t *testing.T) {
	t.Parallel()
	window, _ := newTestWindow(t)
	version := MustParseVersion("6.4.0")
	hash := digits(64)
	first, err := window.Begin(version, hash)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	second, err := window.Begin(version, hash)
	if err != nil {
		t.Fatalf("second Begin: %v", err)
	}
	if !first.StartedAt.Equal(second.StartedAt) {
		t.Fatalf("idempotent Begin must keep the existing marker: %+v vs %+v", first, second)
	}
}

func TestUpdateWindowConflictForOtherRelease(t *testing.T) {
	t.Parallel()
	window, _ := newTestWindow(t)
	if _, err := window.Begin(MustParseVersion("6.4.0"), digits(64)); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if _, err := window.Begin(MustParseVersion("6.4.1"), digits(64)); !errors.Is(err, ErrUpdateWindowConflict) {
		t.Fatalf("conflicting window: got %v, want ErrUpdateWindowConflict", err)
	}
	record, present, err := window.Active()
	if err != nil || !present || record.Version != "6.4.0" {
		t.Fatalf("existing marker must be preserved: %+v present=%t err=%v", record, present, err)
	}
}

func TestUpdateWindowRejectsInvalidInput(t *testing.T) {
	t.Parallel()
	window, _ := newTestWindow(t)
	version := MustParseVersion("6.4.0")
	if _, err := window.Begin(version, "not-a-hash"); !errors.Is(err, ErrUpdateWindow) {
		t.Fatalf("invalid hash: got %v, want ErrUpdateWindow", err)
	}
	if _, err := window.Begin(version, digits(63)); !errors.Is(err, ErrUpdateWindow) {
		t.Fatalf("short hash: got %v, want ErrUpdateWindow", err)
	}
}

func TestUpdateWindowNeverTouchesForeignMarker(t *testing.T) {
	t.Parallel()
	window, directory := newTestWindow(t)
	markerPath := filepath.Join(directory, UpdateWindowFileName)
	foreign := []byte(`{"schema":"other.v1","version":"1.2.3"}`)
	if err := os.WriteFile(markerPath, foreign, 0o600); err != nil {
		t.Fatalf("write foreign marker: %v", err)
	}
	if _, err := window.Begin(MustParseVersion("6.4.0"), digits(64)); !errors.Is(err, ErrForeignUpdateWindow) {
		t.Fatalf("Begin over foreign marker: got %v, want ErrForeignUpdateWindow", err)
	}
	if err := window.End(); !errors.Is(err, ErrForeignUpdateWindow) {
		t.Fatalf("End foreign marker: got %v, want ErrForeignUpdateWindow", err)
	}
	current, err := os.ReadFile(markerPath)
	if err != nil || string(current) != string(foreign) {
		t.Fatalf("foreign marker must be unchanged: %q err=%v", current, err)
	}
}

func TestUpdateWindowRejectsInsecureMarkerPermissions(t *testing.T) {
	t.Parallel()
	window, directory := newTestWindow(t)
	markerPath := filepath.Join(directory, UpdateWindowFileName)
	record := UpdateWindowRecord{
		Schema:         UpdateWindowSchema,
		Version:        "6.4.0",
		ManifestSHA256: digits(64),
		StartedAt:      testFixedTime(),
	}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	if err := os.WriteFile(markerPath, raw, 0o644); err != nil {
		t.Fatalf("write insecure marker: %v", err)
	}
	if err := os.Chmod(markerPath, 0o644); err != nil {
		t.Fatalf("chmod insecure marker: %v", err)
	}
	if _, present, activeErr := window.Active(); activeErr == nil && present {
		t.Fatal("group/world-readable marker must be rejected")
	} else if activeErr == nil {
		t.Fatal("expected an error for an insecure marker")
	}
}

func TestUpdateWindowRejectsSymlinkMarker(t *testing.T) {
	t.Parallel()
	window, directory := newTestWindow(t)
	target := filepath.Join(t.TempDir(), "target.json")
	writeTestFile(t, target, []byte("{}"), 0o600)
	if err := os.Symlink(target, filepath.Join(directory, UpdateWindowFileName)); err != nil {
		t.Fatalf("symlink marker: %v", err)
	}
	if _, err := window.Begin(MustParseVersion("6.4.0"), digits(64)); !errors.Is(err, ErrForeignUpdateWindow) {
		t.Fatalf("symlink marker: got %v, want ErrForeignUpdateWindow", err)
	}
	if err := window.End(); !errors.Is(err, ErrForeignUpdateWindow) {
		t.Fatalf("End symlink marker: got %v, want ErrForeignUpdateWindow", err)
	}
}

func TestNewUpdateWindowRejectsInsecureDirectories(t *testing.T) {
	t.Parallel()
	if _, err := NewUpdateWindow(filepath.Join(t.TempDir(), "missing"), testFixedTime); !errors.Is(err, ErrUpdateWindow) {
		t.Fatalf("missing directory: got %v, want ErrUpdateWindow", err)
	}
	groupWritable := t.TempDir()
	if err := os.Chmod(groupWritable, 0o775); err != nil {
		t.Fatalf("chmod group-writable directory: %v", err)
	}
	if _, err := NewUpdateWindow(groupWritable, testFixedTime); !errors.Is(err, ErrUpdateWindow) {
		t.Fatalf("group-writable directory: got %v, want ErrUpdateWindow", err)
	}
	realDirectory := t.TempDir()
	link := filepath.Join(t.TempDir(), "dir-link")
	if err := os.Symlink(realDirectory, link); err != nil {
		t.Fatalf("symlink directory: %v", err)
	}
	if _, err := NewUpdateWindow(link, testFixedTime); !errors.Is(err, ErrUpdateWindow) {
		t.Fatalf("symlinked directory: got %v, want ErrUpdateWindow", err)
	}
	if _, err := NewUpdateWindow("relative/path", testFixedTime); !errors.Is(err, ErrConfig) {
		t.Fatalf("relative directory: got %v, want ErrConfig", err)
	}
}

func TestUpdateWindowNoTemporaryFilesLeftBehind(t *testing.T) {
	t.Parallel()
	window, directory := newTestWindow(t)
	version := MustParseVersion("6.4.0")
	if _, err := window.Begin(version, digits(64)); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if err := window.End(); err != nil {
		t.Fatalf("End: %v", err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatalf("read directory: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("unexpected files left behind: %v", entries)
	}
}

func TestUpdateWindowBeginAfterEndWorks(t *testing.T) {
	t.Parallel()
	window, _ := newTestWindow(t)
	version := MustParseVersion("6.4.0")
	if _, err := window.Begin(version, digits(64)); err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if err := window.End(); err != nil {
		t.Fatalf("End: %v", err)
	}
	if _, err := window.Begin(version, digits(64)); err != nil {
		t.Fatalf("Begin after End: %v", err)
	}
}
