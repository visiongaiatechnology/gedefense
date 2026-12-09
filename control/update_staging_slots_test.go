// STATUS: DIAMANT VGT SUPREME
package main

// FIND (Track B, task 29): the update status API must report the installer's
// real A/B slot layout. These tests build the exact layout that
// scripts/oneclick-installer-header.sh::stage_release() creates and prove the
// read-only projection honours the updater slot contract without weakening its
// symlink/directory hardening.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

// testSlotVersion is the release version the installer layout test uses.
const testSlotVersion = "6.4.0"

// dummyPinnedReleaseKey is only used to satisfy updater.Config normalization; the
// read-only slot projection never verifies a bundle, so the bytes are irrelevant.
func dummyPinnedReleaseKey() []byte {
	key := make([]byte, 32)
	for index := range key {
		key[index] = byte(index + 1)
	}
	return key
}

// buildInstallerRelease writes one release directory exactly like the OneClick
// installer: bin/libexec/lib/gedefense/share 0755 root-ish fs layout, share/VERSION,
// share/SHA256SUMS and optionally the new release-root VERSION file.
func buildInstallerRelease(t *testing.T, releasesDir, version string, withRootVersion bool) string {
	t.Helper()
	release := filepath.Join(releasesDir, version)
	for _, dir := range []string{
		release,
		filepath.Join(release, "bin"),
		filepath.Join(release, "libexec"),
		filepath.Join(release, "lib", "gedefense"),
		filepath.Join(release, "share"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatalf("chmod %s: %v", dir, err)
		}
	}
	files := map[string]string{
		filepath.Join(release, "bin", "gedefense-control"):           "#!/bin/true\n",
		filepath.Join(release, "libexec", "gedefense-core"):          "#!/bin/true\n",
		filepath.Join(release, "lib", "gedefense", "gedefense-ebpf"): "",
		filepath.Join(release, "share", "VERSION"):                   version + "\n",
		filepath.Join(release, "share", "SHA256SUMS"):                "0000000000000000000000000000000000000000000000000000000000000000  share/VERSION\n",
	}
	if withRootVersion {
		files[filepath.Join(release, "VERSION")] = version + "\n"
	}
	for path, content := range files {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		if err := os.Chmod(path, 0o644); err != nil {
			t.Fatalf("chmod %s: %v", path, err)
		}
	}
	return release
}

// linkInstallerSlot creates the current/previous symlink in the installer form:
// absolute (default) or the canonical relative "releases/<version>".
func linkInstallerSlot(t *testing.T, root, name, target string, relative bool) {
	t.Helper()
	link := filepath.Join(root, name)
	_ = os.Remove(link)
	if relative {
		relativeTarget, err := filepath.Rel(root, target)
		if err != nil {
			t.Fatalf("rel %s: %v", target, err)
		}
		if err := os.Symlink(relativeTarget, link); err != nil {
			t.Fatalf("symlink %s: %v", link, err)
		}
		return
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink %s: %v", link, err)
	}
}

func installerLayoutRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "releases"), 0o755); err != nil {
		t.Fatalf("mkdir releases: %v", err)
	}
	return root
}

func TestReadOnlySlotInstallerLayout(t *testing.T) {
	t.Parallel()
	for _, relative := range []bool{false, true} {
		relative := relative
		name := "absolute"
		if relative {
			name = "relative"
		}
		for _, withRootVersion := range []bool{true, false} {
			withRootVersion := withRootVersion
			layout := "release-root-VERSION"
			if !withRootVersion {
				layout = "legacy-share-only"
			}
			t.Run(name+"-"+layout, func(t *testing.T) {
				root := installerLayoutRoot(t)
				release := buildInstallerRelease(t, filepath.Join(root, "releases"), testSlotVersion, withRootVersion)
				linkInstallerSlot(t, root, "current", release, relative)
				current, previous := readOnlySlotVersionsAt(root)
				if current != testSlotVersion {
					t.Fatalf("slots.current = %q, want %q (installer layout %s/%s)", current, testSlotVersion, name, layout)
				}
				if previous != "" {
					t.Fatalf("slots.previous = %q, want empty on a fresh install", previous)
				}
			})
		}
	}
}

func TestReadOnlySlotUpgradeLayout(t *testing.T) {
	t.Parallel()
	root := installerLayoutRoot(t)
	releases := filepath.Join(root, "releases")
	oldRelease := buildInstallerRelease(t, releases, "6.3.4", true)
	newRelease := buildInstallerRelease(t, releases, testSlotVersion, true)
	linkInstallerSlot(t, root, "previous", oldRelease, false)
	linkInstallerSlot(t, root, "current", newRelease, false)
	current, previous := readOnlySlotVersionsAt(root)
	if current != testSlotVersion || previous != "6.3.4" {
		t.Fatalf("slots = %q/%q, want %q/6.3.4", current, previous, testSlotVersion)
	}
}

// updaterContractRootVersion proves the fix target: the updater's own Current()
// reports the same installer layout (with release-root VERSION present).
func TestInstallerSlotUpdaterContract(t *testing.T) {
	t.Parallel()
	root := installerLayoutRoot(t)
	release := buildInstallerRelease(t, filepath.Join(root, "releases"), testSlotVersion, true)
	linkInstallerSlot(t, root, "current", release, false)
	instance, err := updater.New(updater.Config{
		RootDir:                root,
		PinnedReleasePublicKey: dummyPinnedReleaseKey(),
	})
	if err != nil {
		t.Fatalf("updater.New: %v", err)
	}
	state, err := instance.Current()
	if err != nil {
		t.Fatalf("Current: %v", err)
	}
	if state.Current != testSlotVersion || state.Previous != "" {
		t.Fatalf("updater slot = %q/%q, want %q/empty", state.Current, state.Previous, testSlotVersion)
	}
}

func TestReadOnlySlotFailClosedLayouts(t *testing.T) {
	t.Parallel()
	releasePath := func(root string) string {
		return filepath.Join(root, "releases", testSlotVersion)
	}
	buildFresh := func(t *testing.T) (string, string) {
		root := installerLayoutRoot(t)
		release := buildInstallerRelease(t, filepath.Join(root, "releases"), testSlotVersion, true)
		return root, release
	}

	t.Run("dangling-previous", func(t *testing.T) {
		root, release := buildFresh(t)
		linkInstallerSlot(t, root, "current", release, false)
		if err := os.Symlink(filepath.Join(root, "releases", "6.3.4"), filepath.Join(root, "previous")); err != nil {
			t.Fatalf("symlink previous: %v", err)
		}
		if current, previous := readOnlySlotVersionsAt(root); current != "" || previous != "" {
			t.Fatalf("dangling previous accepted: %q/%q", current, previous)
		}
	})

	t.Run("escape-current", func(t *testing.T) {
		root := installerLayoutRoot(t)
		outside := t.TempDir()
		linkInstallerSlot(t, root, "current", outside, false)
		if current, previous := readOnlySlotVersionsAt(root); current != "" || previous != "" {
			t.Fatalf("escaping current accepted: %q/%q", current, previous)
		}
	})

	t.Run("missing-release-directory", func(t *testing.T) {
		root := installerLayoutRoot(t)
		if err := os.Symlink(releasePath(root), filepath.Join(root, "current")); err != nil {
			t.Fatalf("symlink current: %v", err)
		}
		if current, previous := readOnlySlotVersionsAt(root); current != "" || previous != "" {
			t.Fatalf("missing release accepted: %q/%q", current, previous)
		}
	})

	t.Run("current-is-not-a-symlink", func(t *testing.T) {
		root, _ := buildFresh(t)
		if err := os.WriteFile(filepath.Join(root, "current"), []byte("6.4.0\n"), 0o644); err != nil {
			t.Fatalf("write current: %v", err)
		}
		if current, previous := readOnlySlotVersionsAt(root); current != "" || previous != "" {
			t.Fatalf("regular file current accepted: %q/%q", current, previous)
		}
	})

	t.Run("invalid-root", func(t *testing.T) {
		for _, root := range []string{"", "relative/root", "/"} {
			if current, previous := readOnlySlotVersionsAt(root); current != "" || previous != "" {
				t.Fatalf("invalid root %q accepted: %q/%q", root, current, previous)
			}
		}
	})
}

// TestReadOnlySlotArchivedPrevious documents the upgrade failure mode that made
// the live host report source=unavailable after a same-version re-install: the
// installer archives releases/<ver> as releases/<ver>.preupgrade.<stamp> and old
// installer flows could point previous at that archive. The projection stays
// fail-closed (empty) rather than guessing a version from a non-release path.
func TestReadOnlySlotArchivedPrevious(t *testing.T) {
	t.Parallel()
	root := installerLayoutRoot(t)
	releases := filepath.Join(root, "releases")
	archive := filepath.Join(releases, testSlotVersion+".preupgrade.1700000000")
	release := buildInstallerRelease(t, releases, testSlotVersion, true)
	if err := os.MkdirAll(archive, 0o755); err != nil {
		t.Fatalf("mkdir archive: %v", err)
	}
	linkInstallerSlot(t, root, "current", release, false)
	linkInstallerSlot(t, root, "previous", archive, false)
	if current, previous := readOnlySlotVersionsAt(root); current != "" || previous != "" {
		t.Fatalf("archived previous accepted: %q/%q", current, previous)
	}
}
