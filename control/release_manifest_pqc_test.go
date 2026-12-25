// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME / V6.4.0 AP-5 (B2b)
package main

// Hybrid (ML-DSA-87 + SLH-DSA) release-manifest tests. One SLH-DSA signature is
// produced per test run; signing is the expensive FIPS-205 operation.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

// writeHybridReleaseManifest writes a V2 manifest whose hybrid envelope covers
// the canonical release-manifest bytes and whose legacy signature covers the V1
// domain. signatureFor and pqcWrapper are exposed so negative tests can tamper.
func writeHybridReleaseManifest(t *testing.T) (manifestPath, publicPath string) {
	t.Helper()
	artifacts := make(map[string]ReleaseArtifact)
	for _, required := range []string{"gedefense-control", "gedefense-core", "gedefense-ebpf", "sbom.spdx.json", "build-provenance.json"} {
		artifacts[required] = ReleaseArtifact{SHA256: strings.Repeat("ab", 32), Size: 42}
	}
	envelope := ReleaseManifestEnvelope{
		Schema: releaseManifestSchemaV2, Product: "VGT GeDefense", Version: version,
		Channel: releaseManifestChannel(), CreatedAt: time.Unix(1784246400, 0).UTC(),
		Toolchains: expectedReleaseToolchains(), Artifacts: artifacts,
	}
	payload, err := canonicalReleaseManifest(envelope)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	legacySignature := ed25519.Sign(privateKey, append([]byte(releaseManifestDomain), payload...))

	fixture := newRootSigningFixture(t)
	wrapperJSON, err := rootSignEnvelopeJSON(pqc.DomainReleaseManifest, payload, fixture.keys)
	if err != nil {
		t.Fatalf("sign release manifest envelope: %v", err)
	}
	var wrapper ReleaseManifestPQCSignature
	if err := json.Unmarshal(wrapperJSON, &wrapper); err != nil {
		t.Fatal(err)
	}
	document := SignedReleaseManifest{
		Envelope: envelope, Signer: fmt.Sprintf("ed25519:%x", publicKey[:8]),
		Signature: base64.RawURLEncoding.EncodeToString(legacySignature), PQC: &wrapper,
	}
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	manifestPath = filepath.Join(dir, "release-manifest.signed.json")
	if err := os.WriteFile(manifestPath, append(encoded, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	publicPath = filepath.Join(dir, "release.pub")
	if err := os.WriteFile(publicPath, publicKey, 0o644); err != nil {
		t.Fatal(err)
	}
	return manifestPath, publicPath
}

func TestReleaseManifestHybridVerification(t *testing.T) {
	manifestPath, publicPath := writeHybridReleaseManifest(t)
	if _, err := VerifyReleaseManifest(manifestPath, publicPath, ""); err != nil {
		t.Fatalf("hybrid release manifest rejected: %v", err)
	}
	// After the dual-verify window closes, a V2 manifest stays verifiable through
	// the hybrid envelope alone (the legacy Ed25519 signature is not required).
	t.Setenv(rootLegacyVerifyEnv, "0")
	if _, err := VerifyReleaseManifest(manifestPath, publicPath, ""); err != nil {
		t.Fatalf("hybrid manifest rejected after the legacy window closed: %v", err)
	}

	// A tampered hybrid envelope is a hard failure, even while the legacy window
	// is open: there is no downgrade to Ed25519.
	t.Setenv(rootLegacyVerifyEnv, "1")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var document SignedReleaseManifest
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	tamperedEnvelope, err := base64.StdEncoding.DecodeString(document.PQC.EnvelopeBase64)
	if err != nil {
		t.Fatal(err)
	}
	tamperedEnvelope[len(tamperedEnvelope)-1] ^= 0x01
	document.PQC.EnvelopeBase64 = base64.StdEncoding.EncodeToString(tamperedEnvelope)
	tamperedRaw, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	tamperedPath := filepath.Join(t.TempDir(), "release-manifest.signed.json")
	if err := os.WriteFile(tamperedPath, append(tamperedRaw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyReleaseManifest(tamperedPath, publicPath, ""); err == nil {
		t.Fatal("release manifest with a tampered hybrid envelope verified")
	}
}

func TestReleaseManifestV2RequiresHybridEnvelope(t *testing.T) {
	manifestPath, publicPath := writeHybridReleaseManifest(t)
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var document SignedReleaseManifest
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	document.PQC = nil
	stripped, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	strippedPath := filepath.Join(t.TempDir(), "release-manifest.signed.json")
	if err := os.WriteFile(strippedPath, append(stripped, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	// Even with a valid legacy Ed25519 signature and an open window, a V2
	// document without the hybrid envelope is refused.
	if _, err := VerifyReleaseManifest(strippedPath, publicPath, ""); err == nil {
		t.Fatal("V2 release manifest without a hybrid envelope verified")
	}
}

func TestLegacyReleaseManifestClosesWithWindow(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "dist")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"gedefense-control", "gedefense-core", "gedefense-ebpf", "sbom.spdx.json", "build-provenance.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("artifact:"+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(root, "release.key")
	publicPath := filepath.Join(root, "release.pub")
	if err := os.WriteFile(privatePath, privateKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicPath, publicKey, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOURCE_DATE_EPOCH", "1784246400")
	manifest := filepath.Join(dir, "release-manifest.signed.json")
	if err := SignReleaseDirectory(dir, privatePath, publicPath, manifest); err != nil {
		t.Fatal(err)
	}
	t.Setenv(rootLegacyVerifyEnv, "1")
	if _, err := VerifyReleaseManifest(manifest, publicPath, dir); err != nil {
		t.Fatalf("legacy manifest rejected while the window is open: %v", err)
	}
	t.Setenv(rootLegacyVerifyEnv, "0")
	if _, err := VerifyReleaseManifest(manifest, publicPath, dir); err == nil {
		t.Fatal("legacy manifest accepted after the dual-verify window closed")
	}
}
