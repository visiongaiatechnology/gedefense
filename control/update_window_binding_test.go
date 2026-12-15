// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// V6.4.1 FIND-008 regression tests for update-window version monotonicity and
// staged-bundle manifest binding (downgrade/window-reuse hardening).

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestUpdateWindowVersionIsUpgrade(t *testing.T) {
	cases := []struct {
		candidate string
		installed string
		want      bool
		wantErr   bool
	}{
		{"6.4.1", "6.4.0", true, false},
		{"6.4.0", "6.4.1", false, false},
		{"6.4.1", "6.4.1", false, false},
		{"6.4.0", "", true, false}, // first install without an active slot
		{"7.0.0", "6.99.99", true, false},
		{"not-a-version", "6.4.0", false, true},
		{"6.4.1", "not-a-version", false, true},
	}
	for _, testCase := range cases {
		got, err := updateWindowVersionIsUpgrade(testCase.candidate, testCase.installed)
		if testCase.wantErr {
			if err == nil {
				t.Fatalf("%s -> %s: expected error", testCase.candidate, testCase.installed)
			}
			continue
		}
		if err != nil || got != testCase.want {
			t.Fatalf("%s -> %s: got=%v err=%v want=%v", testCase.candidate, testCase.installed, got, err, testCase.want)
		}
	}
}

func TestUpdateWindowManifestIsBoundToStagedBundle(t *testing.T) {
	artifactDir := filepath.Join(t.TempDir(), "staged", "bundle")
	if !updateWindowManifestBoundToArtifact(filepath.Join(artifactDir, "release-manifest.signed.json"), artifactDir) {
		t.Fatal("canonical worker layout was not bound")
	}
	if updateWindowManifestBoundToArtifact(filepath.Join(t.TempDir(), "release-manifest.signed.json"), artifactDir) {
		t.Fatal("a manifest outside the staged bundle was accepted")
	}
	if updateWindowManifestBoundToArtifact(filepath.Join(artifactDir, "nested", "release-manifest.signed.json"), artifactDir) {
		t.Fatal("a nested manifest was accepted")
	}
}

func TestVerifiedUpdateWindowVersionUsesSignedEnvelope(t *testing.T) {
	fixture := newUpdateWindowTestFixture(t)
	version, err := verifiedUpdateWindowVersion(fixture.engine, fixture.manifestPath, fixture.artifactDir)
	if err != nil {
		t.Fatalf("signed manifest envelope version rejected: %v", err)
	}
	if version != fixture.version {
		t.Fatalf("verified version = %q, want %q from document.Envelope.Version", version, fixture.version)
	}

	// A VERSION file that disagrees with the signed manifest must fail closed
	// before a window is opened.
	if err := os.WriteFile(filepath.Join(fixture.artifactDir, "VERSION"), []byte("6.4.9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifiedUpdateWindowVersion(fixture.engine, fixture.manifestPath, fixture.artifactDir); err == nil {
		t.Fatal("mismatched VERSION file was accepted over the signed envelope version")
	}
}

func TestUpdateWindowFailsClosedOnCorruptOrUnreadableActiveSlot(t *testing.T) {
	t.Run("corrupt-current-symlink", func(t *testing.T) {
		fixture := newUpdateWindowTestFixture(t)
		slotRoot := filepath.Join(t.TempDir(), "opt-root")
		if err := os.MkdirAll(filepath.Join(slotRoot, "releases"), 0o755); err != nil {
			t.Fatal(err)
		}
		// Dangling/corrupt current symlink must fail closed rather than allowing first-install.
		if err := os.Symlink(filepath.Join(slotRoot, "releases", "9.9.9"), filepath.Join(slotRoot, "current")); err != nil {
			t.Fatal(err)
		}
		prev := updateSlotRootOverride
		updateSlotRootOverride = slotRoot
		t.Cleanup(func() { updateSlotRootOverride = prev })

		status, body := fixture.call(t, fixture.api.updatesWindowOpen, fixture.windowBody(nil))
		if status != http.StatusServiceUnavailable && status != http.StatusConflict {
			t.Fatalf("corrupt active slot permitted window open: status=%d body=%+v", status, body)
		}
		if fixture.engine.UpdateWindowInfo().Active {
			t.Fatal("corrupt active slot opened an update window")
		}
	})

	t.Run("non-symlink-current-slot", func(t *testing.T) {
		fixture := newUpdateWindowTestFixture(t)
		slotRoot := filepath.Join(t.TempDir(), "opt-root")
		if err := os.MkdirAll(filepath.Join(slotRoot, "releases"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(slotRoot, "current"), []byte("not-a-symlink"), 0o600); err != nil {
			t.Fatal(err)
		}
		prev := updateSlotRootOverride
		updateSlotRootOverride = slotRoot
		t.Cleanup(func() { updateSlotRootOverride = prev })

		status, body := fixture.call(t, fixture.api.updatesWindowOpen, fixture.windowBody(nil))
		if status != http.StatusServiceUnavailable && status != http.StatusConflict {
			t.Fatalf("non-symlink active slot permitted window open: status=%d body=%+v", status, body)
		}
	})

	t.Run("unreadable-slot-root-if-nonroot", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("permission-denied chmod 0000 is bypassed when running as root")
		}
		fixture := newUpdateWindowTestFixture(t)
		slotRoot := filepath.Join(t.TempDir(), "opt-root")
		if err := os.MkdirAll(filepath.Join(slotRoot, "releases"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(slotRoot, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(slotRoot, 0o755) })
		prev := updateSlotRootOverride
		updateSlotRootOverride = slotRoot
		t.Cleanup(func() { updateSlotRootOverride = prev })

		status, body := fixture.call(t, fixture.api.updatesWindowOpen, fixture.windowBody(nil))
		if status != http.StatusServiceUnavailable && status != http.StatusConflict {
			t.Fatalf("unreadable active slot permitted window open: status=%d body=%+v", status, body)
		}
	})

	t.Run("equal-or-older-version-against-active-slot", func(t *testing.T) {
		fixture := newUpdateWindowTestFixture(t)
		slotRoot := filepath.Join(t.TempDir(), "opt-root")
		releasesDir := filepath.Join(slotRoot, "releases")
		// Active slot is 99.0.0 (strictly newer than fixture.version).
		activeRelease := buildInstallerRelease(t, releasesDir, "99.0.0", true)
		linkInstallerSlot(t, slotRoot, "current", activeRelease, true)
		prev := updateSlotRootOverride
		updateSlotRootOverride = slotRoot
		t.Cleanup(func() { updateSlotRootOverride = prev })

		status, body := fixture.call(t, fixture.api.updatesWindowOpen, fixture.windowBody(nil))
		if status != http.StatusConflict {
			t.Fatalf("downgrade against active slot was not rejected with 409: status=%d body=%+v", status, body)
		}
		if fixture.engine.UpdateWindowInfo().Active {
			t.Fatal("downgrade opened an update window")
		}
	})
}
