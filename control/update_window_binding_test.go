// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// V6.4.1 FIND-008 regression tests for update-window version monotonicity and
// staged-bundle manifest binding (downgrade/window-reuse hardening).

import (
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
