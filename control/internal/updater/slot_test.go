package updater

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSlotActivateAndCurrent(t *testing.T) {
	t.Parallel()
	updater, _ := newTestUpdater(t)
	first := MustParseVersion("6.4.0")
	createSlotDirectory(t, updater, first)
	state, err := updater.Activate(first)
	if err != nil {
		t.Fatalf("Activate: %v", err)
	}
	if state.Current != "6.4.0" || state.Previous != "" {
		t.Fatalf("first activation: %+v", state)
	}
	target, err := os.Readlink(updater.currentLink)
	if err != nil {
		t.Fatalf("readlink current: %v", err)
	}
	if target != filepath.Join("releases", "6.4.0") {
		t.Fatalf("current target: got %q", target)
	}
	// Idempotent re-activation of the same version changes nothing.
	state, err = updater.Activate(first)
	if err != nil || state.Current != "6.4.0" || state.Previous != "" {
		t.Fatalf("idempotent activation: %+v err=%v", state, err)
	}
	second := MustParseVersion("6.4.1")
	createSlotDirectory(t, updater, second)
	state, err = updater.Activate(second)
	if err != nil {
		t.Fatalf("Activate second: %v", err)
	}
	if state.Current != "6.4.1" || state.Previous != "6.4.0" {
		t.Fatalf("second activation: %+v", state)
	}
}

func TestSlotActivateRejectsMissingSlot(t *testing.T) {
	t.Parallel()
	updater, _ := newTestUpdater(t)
	if _, err := updater.Activate(MustParseVersion("6.4.0")); !errors.Is(err, ErrSlotMissing) {
		t.Fatalf("missing slot: got %v, want ErrSlotMissing", err)
	}
}

func TestSlotRollbackSwapsCurrentAndPrevious(t *testing.T) {
	t.Parallel()
	updater, _ := newTestUpdater(t)
	first, second := MustParseVersion("6.4.0"), MustParseVersion("6.4.1")
	createSlotDirectory(t, updater, first)
	createSlotDirectory(t, updater, second)
	if _, err := updater.Activate(first); err != nil {
		t.Fatalf("Activate first: %v", err)
	}
	if _, err := updater.Activate(second); err != nil {
		t.Fatalf("Activate second: %v", err)
	}
	state, err := updater.Rollback()
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if state.Current != "6.4.0" || state.Previous != "6.4.1" {
		t.Fatalf("after rollback: %+v", state)
	}
	if _, err := os.Lstat(updater.SlotPath(first)); err != nil {
		t.Fatalf("previous slot directory must be kept: %v", err)
	}
	// A second rollback swaps back (documented symmetric behaviour).
	state, err = updater.Rollback()
	if err != nil {
		t.Fatalf("second Rollback: %v", err)
	}
	if state.Current != "6.4.1" || state.Previous != "6.4.0" {
		t.Fatalf("second rollback: %+v", state)
	}
}

func TestSlotRollbackWithoutPreviousFailsClosed(t *testing.T) {
	t.Parallel()
	updater, _ := newTestUpdater(t)
	version := MustParseVersion("6.4.0")
	createSlotDirectory(t, updater, version)
	if _, err := updater.Activate(version); err != nil {
		t.Fatalf("Activate: %v", err)
	}
	if _, err := updater.Rollback(); !errors.Is(err, ErrNoPreviousSlot) {
		t.Fatalf("rollback without previous: got %v, want ErrNoPreviousSlot", err)
	}
}

func TestSlotCurrentWithoutCurrentFailsClosed(t *testing.T) {
	t.Parallel()
	updater, _ := newTestUpdater(t)
	if _, err := updater.Rollback(); !errors.Is(err, ErrNoCurrentSlot) && !errors.Is(err, ErrNoPreviousSlot) {
		t.Fatalf("rollback on empty root: got %v", err)
	}
}

func TestSlotRejectsSymlinkEscapes(t *testing.T) {
	t.Parallel()
	updater, _ := newTestUpdater(t)
	// Absolute target outside the releases directory.
	if err := os.Symlink("/etc", updater.currentLink); err != nil {
		t.Fatalf("symlink current: %v", err)
	}
	if _, err := updater.Current(); !errors.Is(err, ErrUnsafeSlotPath) {
		t.Fatalf("absolute symlink escape: got %v, want ErrUnsafeSlotPath", err)
	}
	// Relative target outside the managed layout.
	if err := os.Remove(updater.currentLink); err != nil {
		t.Fatalf("remove current: %v", err)
	}
	if err := os.Symlink("../outside", updater.currentLink); err != nil {
		t.Fatalf("symlink current: %v", err)
	}
	if _, err := updater.Current(); !errors.Is(err, ErrUnsafeSlotPath) {
		t.Fatalf("relative symlink escape: got %v, want ErrUnsafeSlotPath", err)
	}
}

func TestSlotRejectsNonSymlinkCurrent(t *testing.T) {
	t.Parallel()
	updater, _ := newTestUpdater(t)
	if err := os.MkdirAll(updater.currentLink, 0o755); err != nil {
		t.Fatalf("mkdir current: %v", err)
	}
	if _, err := updater.Current(); !errors.Is(err, ErrUnsafeSlotPath) {
		t.Fatalf("directory current: got %v, want ErrUnsafeSlotPath", err)
	}
	version := MustParseVersion("6.4.0")
	createSlotDirectory(t, updater, version)
	if _, err := updater.Activate(version); !errors.Is(err, ErrUnsafeSlotPath) {
		t.Fatalf("activation over directory: got %v, want ErrUnsafeSlotPath", err)
	}
	info, err := os.Lstat(updater.currentLink)
	if err != nil || !info.IsDir() {
		t.Fatalf("current directory must not be deleted: %v", err)
	}
}

func TestSlotRejectsSymlinkedSlotDirectory(t *testing.T) {
	t.Parallel()
	updater, _ := newTestUpdater(t)
	version := MustParseVersion("6.4.0")
	outside := t.TempDir()
	if err := os.Symlink(outside, updater.SlotPath(version)); err != nil {
		t.Fatalf("symlink slot: %v", err)
	}
	if _, err := updater.Activate(version); !errors.Is(err, ErrUnsafeSlotPath) {
		t.Fatalf("symlinked slot directory: got %v, want ErrUnsafeSlotPath", err)
	}
}

func TestSlotRejectsSymlinkedRoot(t *testing.T) {
	t.Parallel()
	realRoot := t.TempDir()
	link := filepath.Join(t.TempDir(), "root-link")
	if err := os.Symlink(realRoot, link); err != nil {
		t.Fatalf("symlink root: %v", err)
	}
	signer := newTestSigner(t)
	if _, err := New(Config{RootDir: link, PinnedReleasePublicKey: signer.publicKey(), Now: testFixedTime}); !errors.Is(err, ErrUnsafeSlotPath) {
		t.Fatalf("symlinked root: got %v, want ErrUnsafeSlotPath", err)
	}
}

func TestSlotRejectsSymlinkedReleasesDirectory(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	realReleases := t.TempDir()
	if err := os.Symlink(realReleases, filepath.Join(root, "releases")); err != nil {
		t.Fatalf("symlink releases: %v", err)
	}
	signer := newTestSigner(t)
	if _, err := New(Config{RootDir: root, PinnedReleasePublicKey: signer.publicKey(), Now: testFixedTime}); !errors.Is(err, ErrUnsafeSlotPath) {
		t.Fatalf("symlinked releases directory: got %v, want ErrUnsafeSlotPath", err)
	}
}

func TestSlotLinkTargetMustMatchSlotDirectory(t *testing.T) {
	t.Parallel()
	updater, _ := newTestUpdater(t)
	if err := os.Symlink(filepath.Join("releases", "9.9.9"), updater.currentLink); err != nil {
		t.Fatalf("symlink current: %v", err)
	}
	if _, err := updater.Current(); err == nil {
		t.Fatal("dangling release slot target must be rejected")
	}
}

func TestSlotNoTemporaryLinksLeftBehind(t *testing.T) {
	t.Parallel()
	updater, _ := newTestUpdater(t)
	first, second := MustParseVersion("6.4.0"), MustParseVersion("6.4.1")
	createSlotDirectory(t, updater, first)
	createSlotDirectory(t, updater, second)
	if _, err := updater.Activate(first); err != nil {
		t.Fatalf("Activate first: %v", err)
	}
	if _, err := updater.Activate(second); err != nil {
		t.Fatalf("Activate second: %v", err)
	}
	entries, err := os.ReadDir(updater.RootDir())
	if err != nil {
		t.Fatalf("read root: %v", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == "releases" || name == "current" || name == "previous" {
			continue
		}
		t.Fatalf("unexpected entry left in root: %s", name)
	}
}

// TestSlotActivateCrashConsistency covers FIND-002: a crash between the
// previous and current symlink renames leaves previous==current (old release).
// That is not a protection loss - the verified old release stays active - and
// the next successful activation overwrites previous correctly. The state is
// deliberately not "repaired" by guessing an older directory here.
func TestSlotActivateCrashConsistency(t *testing.T) {
	t.Parallel()
	updater, _ := newTestUpdater(t)
	old := MustParseVersion("6.4.0")
	newer := MustParseVersion("6.4.1")
	createSlotDirectory(t, updater, old)
	createSlotDirectory(t, updater, newer)
	if _, err := updater.Activate(old); err != nil {
		t.Fatalf("Activate old: %v", err)
	}
	// Emulate the crash window: previous was re-pointed at the active release,
	// current was not switched yet.
	if err := updater.writeSlotLink(updater.previousLink, old); err != nil {
		t.Fatalf("write crashed previous link: %v", err)
	}
	state, err := updater.Current()
	if err != nil {
		t.Fatalf("Current after crash state: %v", err)
	}
	if state.Current != "6.4.0" || state.Previous != "6.4.0" {
		t.Fatalf("crash state = %+v, want current=previous=6.4.0", state)
	}
	// The next legitimate activation restores the intended invariant.
	state, err = updater.Activate(newer)
	if err != nil {
		t.Fatalf("Activate after crash state: %v", err)
	}
	if state.Current != "6.4.1" || state.Previous != "6.4.0" {
		t.Fatalf("post-recovery state = %+v, want current=6.4.1 previous=6.4.0", state)
	}
}
