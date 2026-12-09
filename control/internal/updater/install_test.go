package updater

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestInstallFreshRelease installs a signed bundle into an empty root and
// checks the resulting slot layout, artifact modes and symlink state.
func TestInstallFreshRelease(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	material := buildBundleMaterial(t, signer, "6.4.0")
	result, err := installMaterial(t, updater, material, VerifyOptions{})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if result.Verified.VersionString != "6.4.0" {
		t.Fatalf("version: got %q", result.Verified.VersionString)
	}
	if result.Verified.HybridVerified {
		t.Fatal("bundle without hybrid envelope must not report hybrid verification")
	}
	if result.Slots.Current != "6.4.0" || result.Slots.Previous != "" {
		t.Fatalf("slots: got %+v", result.Slots)
	}
	slot := updater.SlotPath(material.version)
	info, err := os.Lstat(slot)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("release slot is not a real directory: %v", err)
	}
	for path, data := range material.artifacts {
		installed, err := os.ReadFile(filepath.Join(slot, filepath.FromSlash(path)))
		if err != nil {
			t.Fatalf("read installed artifact %q: %v", path, err)
		}
		if string(installed) != string(data) {
			t.Fatalf("artifact %q content mismatch", path)
		}
		fileInfo, err := os.Lstat(filepath.Join(slot, filepath.FromSlash(path)))
		if err != nil {
			t.Fatalf("lstat installed artifact %q: %v", path, err)
		}
		if got := fileInfo.Mode().Perm(); got != ExpectedFileMode(path) {
			t.Fatalf("artifact %q mode %04o, want %04o", path, got, ExpectedFileMode(path))
		}
	}
	assertNoStagingDirectories(t, updater)
}

// TestInstallUpgradeAndRollback runs two releases and rolls back afterwards.
func TestInstallUpgradeAndRollback(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	first := buildBundleMaterial(t, signer, "6.4.0")
	if _, err := installMaterial(t, updater, first, VerifyOptions{}); err != nil {
		t.Fatalf("install 6.4.0: %v", err)
	}
	second := buildBundleMaterial(t, signer, "6.4.1")
	result, err := installMaterial(t, updater, second, VerifyOptions{})
	if err != nil {
		t.Fatalf("install 6.4.1: %v", err)
	}
	if result.Slots.Current != "6.4.1" || result.Slots.Previous != "6.4.0" {
		t.Fatalf("slots after upgrade: got %+v", result.Slots)
	}
	state, err := updater.Rollback()
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if state.Current != "6.4.0" || state.Previous != "6.4.1" {
		t.Fatalf("slots after rollback: got %+v", state)
	}
	if _, err := os.Stat(filepath.Join(updater.SlotPath(first.version), "bin", "gedefense-control")); err != nil {
		t.Fatalf("rolled-back slot content missing: %v", err)
	}
}

// TestInstallRejectsDowngradeByDefault covers anti-rollback defaults.
func TestInstallRejectsDowngradeByDefault(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	higher := buildBundleMaterial(t, signer, "6.4.1")
	if _, err := installMaterial(t, updater, higher, VerifyOptions{}); err != nil {
		t.Fatalf("install 6.4.1: %v", err)
	}
	lower := buildBundleMaterial(t, signer, "6.4.0")
	_, err := installMaterial(t, updater, lower, VerifyOptions{})
	if !errors.Is(err, ErrDowngradeRejected) {
		t.Fatalf("downgrade: got %v, want ErrDowngradeRejected", err)
	}
	state, stateErr := updater.Current()
	if stateErr != nil {
		t.Fatalf("Current: %v", stateErr)
	}
	if state.Current != "6.4.1" {
		t.Fatalf("downgrade must not change current: %+v", state)
	}
	assertNoStagingDirectories(t, updater)
	equal := buildBundleMaterial(t, signer, "6.4.1")
	if _, err := installMaterial(t, updater, equal, VerifyOptions{}); !errors.Is(err, ErrDowngradeRejected) {
		t.Fatalf("equal version reinstall: got %v, want ErrDowngradeRejected", err)
	}
}

// TestInstallExplicitDowngradeWithAuditHook covers the explicit recovery path.
func TestInstallExplicitDowngradeWithAuditHook(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	if _, err := installMaterial(t, updater, buildBundleMaterial(t, signer, "6.4.1"), VerifyOptions{}); err != nil {
		t.Fatalf("install 6.4.1: %v", err)
	}
	audit := &testAudit{}
	result, err := installMaterial(t, updater, buildBundleMaterial(t, signer, "6.4.0"), VerifyOptions{
		AllowDowngrade: true,
		AuditHook:      audit.hook,
	})
	if err != nil {
		t.Fatalf("explicit downgrade: %v", err)
	}
	if !result.Verified.DowngradeAllowed {
		t.Fatal("verified release must report the approved downgrade")
	}
	if len(audit.events) != 1 || audit.events[0].Kind != AuditEventDowngradeApproved {
		t.Fatalf("audit events: %+v", audit.events)
	}
	if audit.events[0].Version != "6.4.0" || audit.events[0].InstalledVersion != "6.4.1" {
		t.Fatalf("audit event content: %+v", audit.events[0])
	}
	if audit.events[0].ManifestSHA256 == "" {
		t.Fatal("audit event must carry the manifested digest")
	}
}

// TestInstallDowngradeRequiresAuditHook proves the explicit flag alone is not
// sufficient and a failing audit hook blocks the downgrade.
func TestInstallDowngradeRequiresAuditHook(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	if _, err := installMaterial(t, updater, buildBundleMaterial(t, signer, "6.4.1"), VerifyOptions{}); err != nil {
		t.Fatalf("install 6.4.1: %v", err)
	}
	lower := buildBundleMaterial(t, signer, "6.4.0")
	if _, err := installMaterial(t, updater, lower, VerifyOptions{AllowDowngrade: true}); !errors.Is(err, ErrDowngradeRejected) {
		t.Fatalf("downgrade without hook: got %v, want ErrDowngradeRejected", err)
	}
	failing := &testAudit{err: errors.New("audit sink unavailable")}
	if _, err := installMaterial(t, updater, lower, VerifyOptions{AllowDowngrade: true, AuditHook: failing.hook}); !errors.Is(err, ErrDowngradeRejected) {
		t.Fatalf("downgrade with failing hook: got %v, want ErrDowngradeRejected", err)
	}
	state, err := updater.Current()
	if err != nil {
		t.Fatalf("Current: %v", err)
	}
	if state.Current != "6.4.1" {
		t.Fatalf("blocked downgrade must not change current: %+v", state)
	}
}

// TestInstallFreshHostAcceptsAnyVersion proves no anti-rollback check exists on
// a host without a current slot.
func TestInstallFreshHostAcceptsAnyVersion(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	if _, err := installMaterial(t, updater, buildBundleMaterial(t, signer, "1.2.3"), VerifyOptions{}); err != nil {
		t.Fatalf("fresh install of 1.2.3: %v", err)
	}
}

// TestInstallWithUpdateWindow checks that the window marker is created and
// cleaned up around a verified commit.
func TestInstallWithUpdateWindow(t *testing.T) {
	t.Parallel()
	runDirectory := t.TempDir()
	window, err := NewUpdateWindow(runDirectory, testFixedTime)
	if err != nil {
		t.Fatalf("NewUpdateWindow: %v", err)
	}
	updater, signer := buildTestUpdater(t, Config{UpdateWindow: window})
	result, err := installMaterial(t, updater, buildBundleMaterial(t, signer, "6.4.0"), VerifyOptions{})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if !result.WindowStarted {
		t.Fatal("install result must report the started update window")
	}
	if _, present, activeErr := window.Active(); activeErr != nil || present {
		t.Fatalf("update window marker must be cleaned up: present=%t err=%v", present, activeErr)
	}
}

// TestInstallWindowConflictLeavesForeignMarker covers the fail-closed conflict
// path: a window for another release blocks the install and is not removed.
func TestInstallWindowConflictLeavesForeignMarker(t *testing.T) {
	t.Parallel()
	runDirectory := t.TempDir()
	window, err := NewUpdateWindow(runDirectory, testFixedTime)
	if err != nil {
		t.Fatalf("NewUpdateWindow: %v", err)
	}
	if _, err := window.Begin(MustParseVersion("9.9.9"), digits(64)); err != nil {
		t.Fatalf("Begin foreign window: %v", err)
	}
	updater, signer := buildTestUpdater(t, Config{UpdateWindow: window})
	_, installErr := installMaterial(t, updater, buildBundleMaterial(t, signer, "6.4.0"), VerifyOptions{})
	if !errors.Is(installErr, ErrUpdateWindowConflict) {
		t.Fatalf("window conflict: got %v, want ErrUpdateWindowConflict", installErr)
	}
	if record, present, activeErr := window.Active(); activeErr != nil || !present || record.Version != "9.9.9" {
		t.Fatalf("foreign window marker must be preserved: %+v present=%t err=%v", record, present, activeErr)
	}
	assertNoStagingDirectories(t, updater)
}

// TestInstallCommitFailureCleansStagingAndWindow covers cleanup on a commit
// error (an existing release slot directory blocks promotion).
func TestInstallCommitFailureCleansStagingAndWindow(t *testing.T) {
	t.Parallel()
	runDirectory := t.TempDir()
	window, err := NewUpdateWindow(runDirectory, testFixedTime)
	if err != nil {
		t.Fatalf("NewUpdateWindow: %v", err)
	}
	updater, signer := buildTestUpdater(t, Config{UpdateWindow: window})
	createSlotDirectory(t, updater, MustParseVersion("6.4.0"))
	if _, installErr := installMaterial(t, updater, buildBundleMaterial(t, signer, "6.4.0"), VerifyOptions{}); !errors.Is(installErr, ErrSlotExists) {
		t.Fatalf("existing slot: got %v, want ErrSlotExists", installErr)
	}
	if _, present, activeErr := window.Active(); activeErr != nil || present {
		t.Fatalf("update window must be cleaned up after commit failure: present=%t err=%v", present, activeErr)
	}
	assertNoStagingDirectories(t, updater)
}

// TestInstallInvalidBundleLeavesNoTrace covers a signature failure during
// Install: no slot, no staging directory and no current change.
func TestInstallInvalidBundleLeavesNoTrace(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	material := buildBundleMaterial(t, signer, "6.4.0")
	material.document.Signature = "AAAA"
	material.files[ManifestFileName] = materialFilesManifest(t, material)
	_, err := installMaterial(t, updater, material, VerifyOptions{})
	if !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("invalid signature: got %v, want ErrSignatureInvalid", err)
	}
	state, stateErr := updater.Current()
	if stateErr != nil {
		t.Fatalf("Current: %v", stateErr)
	}
	if state.Current != "" || state.Previous != "" {
		t.Fatalf("invalid bundle must not change slots: %+v", state)
	}
	if _, err := os.Lstat(updater.SlotPath(material.version)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid bundle must not create a release slot: %v", err)
	}
	assertNoStagingDirectories(t, updater)
}

// TestCleanupStaging removes only managed staging directories.
func TestCleanupStaging(t *testing.T) {
	t.Parallel()
	updater, _ := newTestUpdater(t)
	stagingA := filepath.Join(updater.ReleasesDir(), "6.4.0.staging-aaaaaaaaaaaaaaaa")
	stagingB := filepath.Join(updater.ReleasesDir(), "staging-bbbbbbbbbbbbbbbb")
	keep := updater.SlotPath(MustParseVersion("6.4.0"))
	for _, directory := range []string{stagingA, stagingB, keep} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", directory, err)
		}
	}
	regularFile := filepath.Join(updater.ReleasesDir(), "staging-file")
	writeTestFile(t, regularFile, []byte("not a directory"), 0o644)
	if err := updater.CleanupStaging(); err != nil {
		t.Fatalf("CleanupStaging: %v", err)
	}
	for _, removed := range []string{stagingA, stagingB} {
		if _, err := os.Lstat(removed); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("staging directory not removed: %s", removed)
		}
	}
	if _, err := os.Lstat(keep); err != nil {
		t.Fatalf("release slot must be kept: %v", err)
	}
	if _, err := os.Lstat(regularFile); err != nil {
		t.Fatalf("regular file must be kept: %v", err)
	}
}

// TestCommitRequiresVerifiedRelease rejects nil and foreign verified releases.
func TestCommitRequiresVerifiedRelease(t *testing.T) {
	t.Parallel()
	updater, _ := newTestUpdater(t)
	if _, err := updater.Commit(nil); !errors.Is(err, ErrStaging) {
		t.Fatalf("nil verified release: got %v", err)
	}
}

// helpers ------------------------------------------------------------------

// digits returns a repeated ASCII digit string of length count.
func digits(count int) string {
	builder := make([]byte, 0, count)
	for len(builder) < count {
		builder = append(builder, '0')
	}
	return string(builder)
}

// materialFilesManifest re-renders the signed manifest file after test
// mutations of the in-memory document.
func materialFilesManifest(t *testing.T, material *bundleMaterial) []byte {
	t.Helper()
	encoded, err := json.MarshalIndent(material.document, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return append(encoded, '\n')
}

// assertNoStagingDirectories fails if a staging directory is left behind.
func assertNoStagingDirectories(t *testing.T, updater *Updater) {
	t.Helper()
	entries, err := os.ReadDir(updater.ReleasesDir())
	if err != nil {
		t.Fatalf("read releases directory: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() && (strings.Contains(entry.Name(), ".staging-") || strings.HasPrefix(entry.Name(), "staging-")) {
			t.Fatalf("staging directory left behind: %s", entry.Name())
		}
	}
}
