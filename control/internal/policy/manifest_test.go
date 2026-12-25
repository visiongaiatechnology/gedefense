// STATUS: GOLD
package policy

// Wave 2B package tests for the extracted release-manifest model and pure
// sign/verify logic. Root-PQC hybrid verification and the compiled-in pinned
// keys are exercised by the root release_manifest*_test.go suites through the
// injected ops; these tests pin the pure legacy path, artifact integrity and
// the fail-closed V2/legacy-window rules with a local Ed25519 key.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeManifestFixtureArtifacts(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{"gedefense-control", "gedefense-core", "gedefense-ebpf", "sbom.spdx.json", "build-provenance.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("fixture:"+name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func legacySignedManifest(t *testing.T, dir, version string, schema string) (SignedReleaseManifest, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	writeManifestFixtureArtifacts(t, dir)
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	envelope, err := BuildReleaseEnvelope(dir, version)
	if err != nil {
		t.Fatalf("build envelope: %v", err)
	}
	envelope.Schema = schema
	payload, err := CanonicalReleaseManifest(envelope)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(priv, append([]byte(ManifestDomain), payload...))
	document := SignedReleaseManifest{
		Envelope:  envelope,
		Signer:    "ed25519:" + hex.EncodeToString(pub[:8]),
		Signature: base64.RawURLEncoding.EncodeToString(signature),
	}
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "release-manifest.signed.json"), append(encoded, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	return document, pub, priv
}

func TestReleaseManifestBuildSignAndLegacyVerify(t *testing.T) {
	dir := t.TempDir()
	writeManifestFixtureArtifacts(t, dir)
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	envelope, err := BuildReleaseEnvelope(dir, "1.0.0")
	if err != nil {
		t.Fatalf("build envelope: %v", err)
	}
	if envelope.Version != "1.0.0" || envelope.Channel != "stable" || envelope.Schema != ManifestSchemaV1 {
		t.Fatalf("unexpected envelope metadata: %+v", envelope)
	}
	if got := ReleaseManifestChannelForVersion("1.1.0-beta.2"); got != "beta" {
		t.Fatalf("pre-release channel = %q, want beta", got)
	}
	if err := VerifyReleaseArtifacts(envelope, dir); err != nil {
		t.Fatalf("fresh artifacts rejected: %v", err)
	}
	// Tampering with one artifact must break the digest check.
	if err := os.WriteFile(filepath.Join(dir, "gedefense-core"), []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReleaseArtifacts(envelope, dir); err == nil {
		t.Fatal("tampered artifact accepted")
	}

	// Full sign + verify roundtrip on the legacy (V1) path with a local key.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDir := t.TempDir()
	privPath := filepath.Join(keyDir, "release.key")
	pubPath := filepath.Join(keyDir, "release.pub")
	if err := os.WriteFile(privPath, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
		t.Fatal(err)
	}
	writeManifestFixtureArtifacts(t, dir) // restore the tampered artifact
	manifestPath := filepath.Join(dir, "release-manifest.signed.json")
	ops := ManifestRootOps{Version: "1.0.0", LegacyVerify: true}
	if err := SignReleaseDirectory(dir, privPath, pubPath, manifestPath, ops); err != nil {
		t.Fatalf("sign release directory: %v", err)
	}
	document, err := VerifyReleaseManifestWithKeys(manifestPath, "", dir, []ed25519.PublicKey{pub}, true, false, ops)
	if err != nil {
		t.Fatalf("verify signed manifest: %v", err)
	}
	if document.Signer != "ed25519:"+hex.EncodeToString(pub[:8]) || document.Envelope.Version != "1.0.0" {
		t.Fatalf("unexpected verified document: %+v", document)
	}
	// A different pinned key must not verify the manifest.
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyReleaseManifestWithKeys(manifestPath, "", dir, []ed25519.PublicKey{otherPub}, true, false, ops); err == nil {
		t.Fatal("manifest verified against a foreign pinned key")
	}
}

func TestReleaseManifestV2RequiresHybridAndLegacyWindowClose(t *testing.T) {
	dir := t.TempDir()
	_, pub, _ := legacySignedManifest(t, dir, "1.0.0", ManifestSchemaV2)
	manifestPath := filepath.Join(dir, "release-manifest.signed.json")
	// V2 without any hybrid envelope must fail with the injected sentinel.
	sentinelPQC := errors.New("sentinel-pqc-required")
	_, err := VerifyReleaseManifestWithKeys(manifestPath, "", "", []ed25519.PublicKey{pub}, false, false, ManifestRootOps{
		Version: "1.0.0", LegacyVerify: true, ErrPQCRequired: sentinelPQC,
	})
	if !errors.Is(err, sentinelPQC) {
		t.Fatalf("V2-without-hybrid error = %v, want wrapped sentinel", err)
	}

	// Legacy V1 with the dual-verify window closed must fail closed.
	dir2 := t.TempDir()
	_, pub2, _ := legacySignedManifest(t, dir2, "1.0.0", ManifestSchemaV1)
	manifestPath2 := filepath.Join(dir2, "release-manifest.signed.json")
	sentinelLegacy := errors.New("sentinel-legacy-disabled")
	_, err = VerifyReleaseManifestWithKeys(manifestPath2, "", "", []ed25519.PublicKey{pub2}, false, false, ManifestRootOps{
		Version: "1.0.0", LegacyVerify: false, ErrLegacyDisabled: sentinelLegacy,
	})
	if !errors.Is(err, sentinelLegacy) {
		t.Fatalf("closed legacy window error = %v, want wrapped sentinel", err)
	}
	// Same manifest verifies while the window is open.
	if _, err := VerifyReleaseManifestWithKeys(manifestPath2, "", "", []ed25519.PublicKey{pub2}, false, false, ManifestRootOps{Version: "1.0.0", LegacyVerify: true}); err != nil {
		t.Fatalf("legacy manifest rejected inside the window: %v", err)
	}
	// A manifest signed for a different version is not accepted by this verifier.
	if _, err := VerifyReleaseManifestWithKeys(manifestPath2, "", "", []ed25519.PublicKey{pub2}, false, false, ManifestRootOps{Version: "1.0.1", LegacyVerify: true}); err == nil {
		t.Fatal("manifest for another verifier version was accepted")
	}
}

func TestReleaseManifestSidecarAndChannelHelpers(t *testing.T) {
	dir := t.TempDir()
	sidecar, err := LoadReleaseManifestPQCSidecar(filepath.Join(dir, "missing.json"), "")
	if err != nil || sidecar != nil {
		t.Fatalf("missing sidecar = (%v, %v), want (nil, nil)", sidecar, err)
	}
	bad := filepath.Join(dir, "release-manifest.pqc.json")
	if err := os.WriteFile(bad, []byte(`{"envelope_base64":"!!!"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadReleaseManifestPQCSidecar(filepath.Join(dir, "manifest.json"), ""); err == nil {
		t.Fatal("malformed PQC sidecar accepted")
	}
	if got := ReleaseManifestChannel("6.4.5-beta.1"); got != "beta" {
		t.Fatalf("channel helper = %q, want beta", got)
	}
	if len(ExpectedReleaseToolchains()) == 0 {
		t.Fatal("expected toolchain set is empty")
	}
	if err := ValidateReleaseEnvelope(ReleaseManifestEnvelope{}, false, "1.0.0"); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("empty envelope error = %v, want unsupported release manifest", err)
	}
}
