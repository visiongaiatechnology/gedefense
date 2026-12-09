// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// Integration tests for derive-release-key: the emitted files must be accepted
// unchanged by the existing offline signer (strictSecretFile / runSign) and by
// the Python release tool (cross-language public fixture).

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/releasekey"
	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

const deriveTestPassphrase = "VGT-AP27-CROSS-LANGUAGE-TEST-ONLY-PASSPHRASE"

var (
	deriveTestOnce     sync.Once
	deriveTestCached   *releasekey.Material
	deriveTestCachedEr error
)

func deriveTestMaterial(t *testing.T) *releasekey.Material {
	t.Helper()
	deriveTestOnce.Do(func() {
		deriveTestCached, deriveTestCachedEr = releasekey.Derive([]byte(deriveTestPassphrase), 0)
	})
	if deriveTestCachedEr != nil {
		t.Fatalf("derive: %v", deriveTestCachedEr)
	}
	clone := &releasekey.Material{
		Index:          deriveTestCached.Index,
		Ed25519Seed:    append([]byte(nil), deriveTestCached.Ed25519Seed...),
		Ed25519Private: ed25519.PrivateKey(append([]byte(nil), deriveTestCached.Ed25519Private...)),
		Ed25519Public:  ed25519.PublicKey(append([]byte(nil), deriveTestCached.Ed25519Public...)),
		MLDSASeed:      append([]byte(nil), deriveTestCached.MLDSASeed...),
		MLDSAPublic:    append([]byte(nil), deriveTestCached.MLDSAPublic...),
		SLHDSAMaterial: append([]byte(nil), deriveTestCached.SLHDSAMaterial...),
		SLHDSAPrivate:  deriveTestCached.SLHDSAPrivate,
		SLHDSAPublic:   append([]byte(nil), deriveTestCached.SLHDSAPublic...),
	}
	t.Cleanup(clone.Clear)
	return clone
}

func TestDerivedFilesAreSignerCompatible(t *testing.T) {
	material := deriveTestMaterial(t)
	directory := t.TempDir()
	privateDir := filepath.Join(directory, "private")
	publicDir := filepath.Join(directory, "public")
	privateFiles, publicFiles, err := writeDerivedFiles(material, privateDir, publicDir, false)
	if err != nil {
		t.Fatalf("write derived files: %v", err)
	}
	if len(privateFiles) != 3 || len(publicFiles) != 4 {
		t.Fatalf("file lists: private=%v public=%v", privateFiles, publicFiles)
	}
	checks := []struct {
		path string
		size int64
		mode os.FileMode
	}{
		{filepath.Join(privateDir, derivedEd25519Private), 64, 0o600},
		{filepath.Join(privateDir, derivedMLDSASeed), 32, 0o600},
		{filepath.Join(privateDir, derivedSLHDSAKey), 128, 0o600},
		{filepath.Join(publicDir, derivedEd25519Public), 32, 0o644},
		{filepath.Join(publicDir, derivedMLDSAPublic), 2592, 0o644},
		{filepath.Join(publicDir, derivedSLHDSAPublic), 64, 0o644},
	}
	for _, check := range checks {
		info, statErr := os.Stat(check.path)
		if statErr != nil {
			t.Fatalf("stat %s: %v", check.path, statErr)
		}
		if info.Size() != check.size {
			t.Fatalf("%s size=%d want=%d", check.path, info.Size(), check.size)
		}
		if info.Mode().Perm() != check.mode {
			t.Fatalf("%s mode=%o want=%o", check.path, info.Mode().Perm(), check.mode)
		}
	}
	// The existing signer loaders must accept the files unchanged.
	legacyRaw, err := strictSecretFile(filepath.Join(privateDir, derivedEd25519Private), ed25519.PrivateKeySize)
	if err != nil {
		t.Fatalf("signer rejected derived Ed25519 key: %v", err)
	}
	if hex.EncodeToString(legacyRaw) != hex.EncodeToString(material.Ed25519Private) {
		t.Fatal("signer read a different Ed25519 private key than derived")
	}
	mlSeed, err := strictSecretFile(filepath.Join(privateDir, derivedMLDSASeed), pqc.MLDSA87SeedSize)
	if err != nil {
		t.Fatalf("signer rejected derived ML-DSA-87 seed: %v", err)
	}
	_, slhPrivate, keyID, err := loadSigningKeys(filepath.Join(privateDir, derivedMLDSASeed), filepath.Join(privateDir, derivedSLHDSAKey))
	if err != nil {
		t.Fatalf("signer rejected derived PQC keys: %v", err)
	}
	if hex.EncodeToString(mlSeed) != hex.EncodeToString(material.MLDSASeed) {
		t.Fatal("signer read a different ML-DSA-87 seed than derived")
	}
	if keyID != deriveKeyID(material.MLDSAPublic, material.SLHDSAPublic) {
		t.Fatalf("hybrid key id mismatch: loader=%s derived=%s", keyID, deriveKeyID(material.MLDSAPublic, material.SLHDSAPublic))
	}
	if hex.EncodeToString(slhPrivate.PublicKey().MarshalBinary()) != hex.EncodeToString(material.SLHDSAPublic) {
		t.Fatal("signer read a different SLH-DSA key than derived")
	}
	// The legacy sign command path must succeed end-to-end with the derived files.
	artifact := filepath.Join(directory, "artifact.bin")
	if err := os.WriteFile(artifact, []byte("AP27 integration artifact"), 0o644); err != nil {
		t.Fatalf("write artifact: %v", err)
	}
	envelopeOut := filepath.Join(directory, "artifact.hybrid.json")
	legacyOut := filepath.Join(directory, "artifact.ed25519.b64")
	code := runSign([]string{
		"--domain", pqc.DomainReleaseManifest,
		"--in", artifact,
		"--out", envelopeOut,
		"--ml-key", filepath.Join(privateDir, derivedMLDSASeed),
		"--slh-key", filepath.Join(privateDir, derivedSLHDSAKey),
		"--legacy-ed25519", filepath.Join(privateDir, derivedEd25519Private),
		"--legacy-signature-out", legacyOut,
	})
	if code != 0 {
		t.Fatalf("vgt-release-sign sign rejected the derived key files: exit=%d", code)
	}
	if _, err := os.Stat(envelopeOut); err != nil {
		t.Fatalf("hybrid envelope missing: %v", err)
	}
	if _, err := os.Stat(legacyOut); err != nil {
		t.Fatalf("legacy signature missing: %v", err)
	}
}

func TestDeriveReleaseKeyJSONHasNoPrivateMaterial(t *testing.T) {
	t.Setenv("VGT_RELEASE_MASTER_PASSPHRASE", deriveTestPassphrase)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	original := os.Stdout
	os.Stdout = writer
	code := runDeriveReleaseKey(nil)
	_ = writer.Close()
	os.Stdout = original
	if code != 0 {
		t.Fatalf("derive CLI exit=%d", code)
	}
	buffer := make([]byte, 0, 64<<10)
	chunk := make([]byte, 4096)
	for {
		read, readErr := reader.Read(chunk)
		if read > 0 {
			buffer = append(buffer, chunk[:read]...)
		}
		if readErr != nil {
			break
		}
	}
	_ = reader.Close()
	material := deriveTestMaterial(t)
	output := string(buffer)
	if strings.Contains(output, deriveTestPassphrase) {
		t.Fatal("stdout contains the master passphrase")
	}
	for name, secret := range map[string][]byte{
		"ed25519 seed": material.Ed25519Seed,
		"mldsa seed":   material.MLDSASeed,
		"slh material": material.SLHDSAMaterial,
	} {
		if strings.Contains(output, hex.EncodeToString(secret)) || strings.Contains(output, string(secret)) {
			t.Fatalf("stdout leaks %s", name)
		}
	}
	var document map[string]any
	if err := json.Unmarshal(buffer, &document); err != nil {
		t.Fatalf("stdout JSON: %v", err)
	}
	ed, _ := document["ed25519"].(map[string]any)
	if ed["public_key_hex"] != hex.EncodeToString(material.Ed25519Public) {
		t.Fatalf("stdout public key mismatch: %+v", ed)
	}
}

func TestEmitPinOutputsOnlyPublicEnvLine(t *testing.T) {
	t.Setenv("VGT_RELEASE_MASTER_PASSPHRASE", deriveTestPassphrase)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	original := os.Stdout
	os.Stdout = writer
	code := runDeriveReleaseKey([]string{"--emit-pin"})
	_ = writer.Close()
	os.Stdout = original
	if code != 0 {
		t.Fatalf("emit-pin exit=%d", code)
	}
	raw := make([]byte, 4096)
	count, _ := reader.Read(raw)
	_ = reader.Close()
	line := strings.TrimSpace(string(raw[:count]))
	material := deriveTestMaterial(t)
	if line != "RELEASE_SIGNING_PUBLIC_KEY="+hex.EncodeToString(material.Ed25519Public) {
		t.Fatalf("emit-pin line: %q", line)
	}
}

func TestDerivedFilesMatchPythonTool(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available for the cross-language integration check")
	}
	repoRoot := filepath.Join("..", "..", "..")
	tool := filepath.Join(repoRoot, "scripts", "release-tool.py")
	if _, statErr := os.Stat(tool); statErr != nil {
		t.Skipf("release-tool.py not found: %v", statErr)
	}
	directory := t.TempDir()
	outPrivate := filepath.Join(directory, "python-private")
	command := exec.Command(python, tool, "derive-release-key", "--out-private", outPrivate)
	command.Env = append(os.Environ(), "VGT_RELEASE_MASTER_PASSPHRASE="+deriveTestPassphrase)
	if output, runErr := command.CombinedOutput(); runErr != nil {
		t.Fatalf("python derive-release-key failed: %v\n%s", runErr, output)
	}
	pythonEd, err := strictSecretFile(filepath.Join(outPrivate, derivedEd25519Private), ed25519.PrivateKeySize)
	if err != nil {
		t.Fatalf("Python-derived Ed25519 file is not signer-compatible: %v", err)
	}
	material := deriveTestMaterial(t)
	if hex.EncodeToString(pythonEd) != hex.EncodeToString(material.Ed25519Private) {
		t.Fatal("Python and Go derive different Ed25519 private keys for the same test passphrase")
	}
	pythonSeed, err := strictSecretFile(filepath.Join(outPrivate, derivedMLDSASeed), pqc.MLDSA87SeedSize)
	if err != nil {
		t.Fatalf("Python-derived ML-DSA-87 seed is not signer-compatible: %v", err)
	}
	if hex.EncodeToString(pythonSeed) != hex.EncodeToString(material.MLDSASeed) {
		t.Fatal("Python and Go derive different ML-DSA-87 seeds for the same test passphrase")
	}
}
