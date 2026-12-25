package updater

// V6.4.0 task 28 regression tests: compile-time release-pin build wiring,
// active/overlap rotation, secret-free fingerprint diagnostics and the
// read-only bundle verification used by `gedefense-updater --verify-bundle`.
// All keys are throwaway test keys.

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// withBuildPins temporarily overrides the compile-time pin vars (the ldflags
// hand the same values to both release binaries in production).
func withBuildPins(t *testing.T, activeHex, overlapHex string) {
	t.Helper()
	oldActive, oldOverlap := PinnedReleasePublicKeyHex, PinnedReleaseOverlapPublicKeyHex
	PinnedReleasePublicKeyHex, PinnedReleaseOverlapPublicKeyHex = activeHex, overlapHex
	t.Cleanup(func() {
		PinnedReleasePublicKeyHex, PinnedReleaseOverlapPublicKeyHex = oldActive, oldOverlap
	})
}

func publicHex(key ed25519.PublicKey) string { return hex.EncodeToString(key) }

func TestBuildPinsParseStrictlyAndDiagnosticsAreStable(t *testing.T) {
	signer := newTestSigner(t)
	activeHex := publicHex(signer.publicKey())

	if config, err := ProductionConfig(); err != nil || len(config.PinnedReleasePublicKey) != ed25519.PublicKeySize {
		t.Fatalf("default ProductionConfig: %v", err)
	}

	withBuildPins(t, activeHex, "")
	config, err := ProductionConfig()
	if err != nil {
		t.Fatalf("ProductionConfig active only: %v", err)
	}
	if !strings.EqualFold(publicHex(config.PinnedReleasePublicKey), activeHex) || len(config.PinnedReleaseOverlapPublicKey) != 0 {
		t.Fatalf("active pin not applied: active=%x overlap=%d", config.PinnedReleasePublicKey, len(config.PinnedReleaseOverlapPublicKey))
	}
	line, err := PinnedReleaseKeyDiagnostics()
	if err != nil {
		t.Fatalf("diagnostics: %v", err)
	}
	if !strings.HasPrefix(line, "release-key-pinned active=") || !strings.Contains(line, " overlap=none fingerprint=") {
		t.Fatalf("unexpected diagnostics line: %q", line)
	}
	again, _ := PinnedReleaseKeyDiagnostics()
	if line != again {
		t.Fatalf("diagnostics are not stable: %q vs %q", line, again)
	}

	overlap := newTestSigner(t)
	withBuildPins(t, activeHex, publicHex(overlap.publicKey()))
	withOverlap, err := PinnedReleaseKeyDiagnostics()
	if err != nil {
		t.Fatalf("overlap diagnostics: %v", err)
	}
	if withOverlap == line {
		t.Fatal("overlap pin did not change the public fingerprint")
	}
	if strings.Contains(withOverlap, "overlap=none") {
		t.Fatalf("overlap not reported: %q", withOverlap)
	}
	if strings.Contains(withOverlap, activeHex) || strings.Contains(withOverlap, publicHex(overlap.publicKey())) {
		t.Fatalf("diagnostics leaked a raw public key: %q", withOverlap)
	}
}

func TestBuildPinsRejectInvalidValuesFailClosed(t *testing.T) {
	signer := newTestSigner(t)
	activeHex := publicHex(signer.publicKey())
	cases := map[string]struct{ active, overlap string }{
		"invalid active hex":    {"zz" + activeHex[2:], ""},
		"short active":          {"abcd", ""},
		"invalid overlap hex":   {activeHex, "not-hex"},
		"short overlap":         {activeHex, activeHex[:32]},
		"overlap equals active": {activeHex, activeHex},
	}
	for name, pin := range cases {
		t.Run(name, func(t *testing.T) {
			withBuildPins(t, pin.active, pin.overlap)
			if _, err := ProductionConfig(); !errors.Is(err, ErrConfig) {
				t.Fatalf("ProductionConfig: got %v, want ErrConfig", err)
			}
			if _, err := PinnedReleaseKeyDiagnostics(); !errors.Is(err, ErrConfig) {
				t.Fatalf("diagnostics: got %v, want ErrConfig", err)
			}
			defer func() {
				if recover() == nil {
					t.Fatal("DefaultConfig did not fail closed on invalid build pins")
				}
			}()
			_ = DefaultConfig()
		})
	}
}

func TestOverlapRotationVerification(t *testing.T) {
	activeSigner := newTestSigner(t)
	overlapSigner := newTestSigner(t)
	foreignSigner := newTestSigner(t)
	withBuildPins(t, publicHex(activeSigner.publicKey()), publicHex(overlapSigner.publicKey()))

	production, err := ProductionConfig()
	if err != nil {
		t.Fatalf("ProductionConfig: %v", err)
	}
	production.RootDir = t.TempDir()
	production.Now = testFixedTime
	rotating, err := New(production)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	accepted := buildBundleMaterial(t, activeSigner, "6.4.0")
	if _, err := stageAndVerify(t, rotating, accepted, VerifyOptions{}); err != nil {
		t.Fatalf("active-signed bundle rejected during rotation: %v", err)
	}
	overlap := buildBundleMaterial(t, overlapSigner, "6.4.1")
	if _, err := stageAndVerify(t, rotating, overlap, VerifyOptions{}); err != nil {
		t.Fatalf("overlap-signed bundle rejected during rotation: %v", err)
	}
	foreign := buildBundleMaterial(t, foreignSigner, "6.4.2")
	if _, err := stageAndVerify(t, rotating, foreign, VerifyOptions{}); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("foreign-signed bundle: got %v, want ErrSignatureInvalid", err)
	}

	// An explicit Config with only the active test key stays single-key: it must
	// not inherit the build-time overlap pin.
	explicit := Config{RootDir: t.TempDir(), PinnedReleasePublicKey: activeSigner.publicKey(), Now: testFixedTime}
	explicitUpdater, err := New(explicit)
	if err != nil {
		t.Fatalf("New explicit: %v", err)
	}
	if _, err := stageAndVerify(t, explicitUpdater, overlap, VerifyOptions{}); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("explicit single-key config accepted overlap-signed bundle: %v", err)
	}
}

func TestVerifyBundleReadOnly(t *testing.T) {
	signer := newTestSigner(t)
	withBuildPins(t, publicHex(signer.publicKey()), "")
	material := buildBundleMaterial(t, signer, "6.4.0")
	tarPath := material.writeTarGz(t)

	// V7.0.0 default: closed legacy window rejects an Ed25519-only bundle
	// without a pinned hybrid root-key registry (fail closed).
	t.Setenv(HybridRootKeysEnv, "")
	t.Setenv(LegacyVerifyEnv, "")
	if _, err := VerifyBundleReadOnly(tarPath); !errors.Is(err, ErrHybridRegistryRequired) {
		t.Fatalf("default closed legacy window: got %v, want ErrHybridRegistryRequired", err)
	}

	// Explicit migration opt-in verifies the legacy-only test fixture.
	t.Setenv(LegacyVerifyEnv, "1")
	report, err := VerifyBundleReadOnly(tarPath)
	if err != nil {
		t.Fatalf("VerifyBundleReadOnly(tar.gz): %v", err)
	}
	if report.Status != "verified" || report.Version != "6.4.0" || report.ManifestSHA256 == "" || report.Signer == "" {
		t.Fatalf("incomplete verify report: %+v", report)
	}
	// Directory form verifies through the same read-only path.
	dirReport, err := VerifyBundleReadOnly(material.writeDir(t))
	if err != nil || dirReport.Version != report.Version {
		t.Fatalf("VerifyBundleReadOnly(dir): report=%+v err=%v", dirReport, err)
	}

	foreign := buildBundleMaterial(t, newTestSigner(t), "6.4.1")
	if _, err := VerifyBundleReadOnly(foreign.writeTarGz(t)); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("foreign-signed bundle: got %v, want ErrSignatureInvalid", err)
	}
	if _, err := VerifyBundleReadOnly(filepath.Join(t.TempDir(), "missing.tar.gz")); err == nil {
		t.Fatal("missing bundle path was accepted")
	}
	tampered := material.writeTarGz(t)
	raw, err := os.ReadFile(tampered)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	raw[len(raw)-1] ^= 0xff
	if err := os.WriteFile(tampered, raw, 0o600); err != nil {
		t.Fatalf("tamper bundle: %v", err)
	}
	if _, err := VerifyBundleReadOnly(tampered); err == nil {
		t.Fatal("tampered bundle was accepted")
	}
}
