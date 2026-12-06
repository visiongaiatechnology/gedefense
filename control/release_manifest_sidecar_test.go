// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// V6.4.1 FIND-008 regression tests: A/B hybrid PQC sidecars must be parsed and
// cryptographically verified in both wire forms, and malformed/ambiguous sidecars
// fail closed.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

const (
	updaterHybridBinaryNameForTest = updater.HybridEnvelopeFileName
	updaterHybridJSONNameForTest   = updater.HybridEnvelopeJSONFileName
)

func TestReleaseManifestPQCSidecarBothWireFormsVerify(t *testing.T) {
	fixture := newRootSigningFixture(t)
	message := []byte(`{"schema":"vgt.gedefense.release.v2","version":"6.4.1"}`)
	wrapperJSON := fixture.sign(t, pqc.DomainReleaseManifest, message)
	envelope, err := parseRootEnvelopeJSON(wrapperJSON)
	if err != nil {
		t.Fatalf("parse signed wrapper: %v", err)
	}
	binaryEnvelope, err := envelope.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal binary envelope: %v", err)
	}
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "release-manifest.signed.json")
	if err := os.WriteFile(manifestPath, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, updaterHybridBinaryNameForTest), binaryEnvelope, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadReleaseManifestPQCSidecar(manifestPath, "")
	if err != nil || loaded == nil {
		t.Fatalf("binary sidecar not loaded: %v", err)
	}
	if err := verifyRootHybridEnvelope(pqc.DomainReleaseManifest, message, loaded); err != nil {
		t.Fatalf("binary sidecar envelope rejected: %v", err)
	}
	tampered := append([]byte(nil), message...)
	tampered[0] ^= 1
	if err := verifyRootHybridEnvelope(pqc.DomainReleaseManifest, tampered, loaded); err == nil {
		t.Fatal("binary sidecar envelope accepted a tampered manifest")
	}

	jsonDir := t.TempDir()
	jsonManifest := filepath.Join(jsonDir, "release-manifest.signed.json")
	if err := os.WriteFile(jsonManifest, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jsonDir, updaterHybridJSONNameForTest), wrapperJSON, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err = loadReleaseManifestPQCSidecar(jsonManifest, "")
	if err != nil || loaded == nil {
		t.Fatalf("JSON sidecar not loaded: %v", err)
	}
	if err := verifyRootHybridEnvelope(pqc.DomainReleaseManifest, message, loaded); err != nil {
		t.Fatalf("JSON sidecar envelope rejected: %v", err)
	}
}

func TestReleaseManifestPQCSidecarFailsClosed(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "release-manifest.signed.json")
	if err := os.WriteFile(manifestPath, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Missing sidecar is not an error.
	if loaded, err := loadReleaseManifestPQCSidecar(manifestPath, ""); err != nil || loaded != nil {
		t.Fatalf("missing sidecar must be inert: %v %v", loaded, err)
	}
	// Present but malformed binary sidecar is refused.
	binPath := filepath.Join(dir, updaterHybridBinaryNameForTest)
	if err := os.WriteFile(binPath, []byte("not-an-envelope"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadReleaseManifestPQCSidecar(manifestPath, ""); err == nil {
		t.Fatal("malformed binary sidecar was accepted")
	}
	// Both wire forms present is ambiguous and refused.
	jsonPath := filepath.Join(dir, updaterHybridJSONNameForTest)
	if err := os.WriteFile(jsonPath, []byte(`{"envelope_base64":"x"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadReleaseManifestPQCSidecar(manifestPath, ""); err == nil {
		t.Fatal("ambiguous dual sidecars were accepted")
	}
	_ = os.Remove(binPath)
	if _, err := loadReleaseManifestPQCSidecar(manifestPath, ""); err == nil {
		t.Fatal("invalid JSON sidecar was accepted")
	}
	// A symlinked sidecar is never followed.
	_ = os.Remove(jsonPath)
	target := filepath.Join(t.TempDir(), "envelope.bin")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, binPath); err != nil {
		t.Fatal(err)
	}
	if _, err := loadReleaseManifestPQCSidecar(manifestPath, ""); err == nil {
		t.Fatal("symlinked sidecar was accepted")
	}
}
