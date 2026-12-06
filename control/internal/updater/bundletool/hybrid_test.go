package main

// V6.4.0 FIND-001 regression tests: the bundle builder emits a hybrid PQC
// envelope only with a fully configured PQC environment and fails closed on a
// partial one. Throwaway keys only.

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
	"github.com/visiongaiatechnology/gedefense/control/pqc"
	"github.com/visiongaiatechnology/gedefense/control/pqc/slhdsa"
)

func writeHybridTestKeys(t *testing.T) (mlSeedPath, slhKeyPath string, mlPublic *pqc.PublicKey, slhPublic []byte) {
	t.Helper()
	dir := t.TempDir()
	mlPrivate, mlPublic, err := pqc.GenerateKey()
	if err != nil {
		t.Fatalf("ML-DSA-87 key: %v", err)
	}
	seed, err := mlPrivate.Encode()
	if err != nil {
		t.Fatalf("encode ML-DSA-87 seed: %v", err)
	}
	slhPrivate, slhPublicKey, err := slhdsa.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("SLH-DSA key: %v", err)
	}
	mlSeedPath = filepath.Join(dir, "release.mldsa87.seed")
	slhKeyPath = filepath.Join(dir, "release.slhdsa.sk")
	if err := os.WriteFile(mlSeedPath, seed, 0o600); err != nil {
		t.Fatalf("write ML seed: %v", err)
	}
	if err := os.WriteFile(slhKeyPath, slhPrivate.MarshalBinary(), 0o600); err != nil {
		t.Fatalf("write SLH key: %v", err)
	}
	return mlSeedPath, slhKeyPath, mlPublic, slhPublicKey.MarshalBinary()
}

func hybridUpdaterForTest(t *testing.T, publicKey ed25519.PublicKey, mlPublic *pqc.PublicKey, slhPublic []byte) *updater.Updater {
	t.Helper()
	instance, err := updater.New(updater.Config{
		RootDir:                t.TempDir(),
		PinnedReleasePublicKey: publicKey,
		RequireHybrid:          true,
		HybridKeys: []updater.HybridRootKey{{
			KeyID: "test-key",
			State: "active",
			ML:    mlPublic,
			SLH:   slhPublic,
		}},
		HybridVerifier: updater.NewProductionHybridVerifier(),
		Now:            func() time.Time { return time.Unix(testEpoch+3600, 0).UTC() },
	})
	if err != nil {
		t.Fatalf("hybrid updater.New: %v", err)
	}
	return instance
}

func TestBuildHybridBundleVerifies(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1785110400")
	releaseTree := createReleaseTree(t)
	keyDir := t.TempDir()
	if code, _, stderr := runTool(t, "keygen", "--out", keyDir); code != exitOK {
		t.Fatalf("keygen failed (%d): %s", code, stderr)
	}
	publicRaw, err := os.ReadFile(filepath.Join(keyDir, "release-public.key"))
	if err != nil {
		t.Fatalf("read public key: %v", err)
	}
	mlSeedPath, slhKeyPath, mlPublic, slhPublic := writeHybridTestKeys(t)
	outDir := t.TempDir()
	code, stdout, stderr := runTool(t, "build",
		"--release-dir", releaseTree, "--out-dir", outDir,
		"--private-key", filepath.Join(keyDir, "release-private.key"),
		"--public-key", filepath.Join(keyDir, "release-public.key"),
		"--hybrid-mldsa87-seed", mlSeedPath,
		"--hybrid-slhdsa-key", slhKeyPath)
	if code != exitOK {
		t.Fatalf("hybrid build failed (%d): %s", code, stderr)
	}
	summary := readSummary(t, stdout)
	if summary["hybrid"] != "true" {
		t.Fatalf("hybrid summary: %+v", summary)
	}
	instance := hybridUpdaterForTest(t, ed25519.PublicKey(publicRaw), mlPublic, slhPublic)
	staged, err := instance.Stage(updater.TarGzSource(summary["tar_gz"]))
	if err != nil {
		t.Fatalf("Stage hybrid bundle: %v", err)
	}
	t.Cleanup(func() { _ = instance.Discard(staged) })
	verified, err := instance.Verify(staged, updater.VerifyOptions{})
	if err != nil {
		t.Fatalf("Verify hybrid bundle: %v", err)
	}
	if !verified.HybridVerified {
		t.Fatal("hybrid bundle not reported as hybrid-verified")
	}
}

func TestBuildRejectsPartialHybridConfiguration(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1785110400")
	releaseTree := createReleaseTree(t)
	keyDir := t.TempDir()
	if code, _, stderr := runTool(t, "keygen", "--out", keyDir); code != exitOK {
		t.Fatalf("keygen failed (%d): %s", code, stderr)
	}
	mlSeedPath, _, _, _ := writeHybridTestKeys(t)
	outDir := t.TempDir()
	code, _, _ := runTool(t, "build",
		"--release-dir", releaseTree, "--out-dir", outDir,
		"--private-key", filepath.Join(keyDir, "release-private.key"),
		"--public-key", filepath.Join(keyDir, "release-public.key"),
		"--hybrid-mldsa87-seed", mlSeedPath)
	if code == exitOK {
		t.Fatal("partial hybrid configuration was accepted")
	}
}
