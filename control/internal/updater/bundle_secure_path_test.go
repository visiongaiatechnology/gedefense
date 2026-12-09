// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package updater

// V6.4.1 FIND-016 regression: staged bundle children must reject final symlinks,
// intermediate symlinked parents that escape the root, FIFOs and directories.

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSecureBundlePathRejectsSymlinksFIFOsAndEscape(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(root, "nested", "bundle.tar.gz")
	if err := os.WriteFile(regular, []byte("bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolved, err := SecureBundlePath(root, "nested/bundle.tar.gz")
	if err != nil || resolved != regular {
		t.Fatalf("regular bundle path rejected: %q %v", resolved, err)
	}

	// Final symlink is refused even when it points inside the root.
	inside := filepath.Join(root, "inside.tar.gz")
	if err := os.WriteFile(inside, []byte("bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.tar.gz")
	if err := os.Symlink(inside, link); err != nil {
		t.Fatal(err)
	}
	if _, err := SecureBundlePath(root, "link.tar.gz"); err == nil {
		t.Fatal("final symlink was accepted")
	}

	// Intermediate symlinked parent escaping the staged root is refused.
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "evil.tar.gz"), []byte("bundle"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	if _, err := SecureBundlePath(root, "escape/evil.tar.gz"); err == nil {
		t.Fatal("escaping intermediate symlink was accepted")
	}

	// FIFO and directory are never a bundle file.
	fifo := filepath.Join(root, "fifo")
	if err := mkfifo(fifo); err == nil {
		if _, err := SecureBundlePath(root, "fifo"); err == nil {
			t.Fatal("FIFO was accepted as a bundle")
		}
	}
	// A/B bundles are directories by contract; a real (non-symlink) directory is
	// accepted here and validated structurally by DetectSource.
	if _, err := SecureBundlePath(root, "nested"); err != nil {
		t.Fatalf("real A/B bundle directory was rejected: %v", err)
	}
}
