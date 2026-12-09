// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME / V6.4.0 AP-5 (B2b)
package main

// CLI tests for vgt-release-sign. The SLH-DSA signing is exercised once (about
// 1.5-2 s); every negative case re-uses the produced artifacts.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func writeTestFile(t *testing.T, path string, raw []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func readRegistryFile(t *testing.T, path string) registryDocument {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var document registryDocument
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatalf("registry JSON: %v", err)
	}
	if document.Schema != registrySchema || len(document.Keys) != 1 {
		t.Fatalf("unexpected registry: %+v", document)
	}
	return document
}

func TestKeygenSignVerifyRoundTrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "keys")
	if code := run([]string{"keygen", "--out-dir", keyDir, "--name", "root"}); code != 0 {
		t.Fatalf("keygen exit code %d", code)
	}
	// Secret files are 0600, public files 0644.
	for _, secret := range []string{"root.mldsa87.seed", "root.slhdsa.sk"} {
		info, err := os.Stat(filepath.Join(keyDir, secret))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %#o, want 0600", secret, info.Mode().Perm())
		}
	}
	for _, public := range []string{"root.mldsa87.pub", "root.slhdsa.pub", "root.root-keys.json"} {
		info, err := os.Stat(filepath.Join(keyDir, public))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Fatalf("%s mode = %#o, want 0644", public, info.Mode().Perm())
		}
	}
	registry := readRegistryFile(t, filepath.Join(keyDir, "root.root-keys.json"))
	mlPublic, err := base64.StdEncoding.DecodeString(registry.Keys[0].MLDSA87PublicKeyBase64)
	if err != nil {
		t.Fatal(err)
	}
	slhPublic, err := base64.StdEncoding.DecodeString(registry.Keys[0].SLHDSASHAKE256sPublicKeyBase64)
	if err != nil {
		t.Fatal(err)
	}
	if got := deriveKeyID(mlPublic, slhPublic); got != registry.Keys[0].KeyID {
		t.Fatalf("registry key id %s does not match derived %s", registry.Keys[0].KeyID, got)
	}

	message := []byte("vgt.gedefense.release.v1 canonical envelope bytes")
	messagePath := filepath.Join(dir, "artifact.bin")
	writeTestFile(t, messagePath, message, 0o644)
	envelopePath := filepath.Join(dir, "artifact.pqc-envelope.json")
	if code := run([]string{
		"sign", "--domain", "VGT-GEDEFENSE-RELEASE-MANIFEST-V2\n",
		"--in", messagePath, "--out", envelopePath,
		"--ml-key", filepath.Join(keyDir, "root.mldsa87.seed"),
		"--slh-key", filepath.Join(keyDir, "root.slhdsa.sk"),
	}); code != 0 {
		t.Fatalf("sign exit code %d", code)
	}
	verifyArgs := []string{
		"verify", "--domain", "VGT-GEDEFENSE-RELEASE-MANIFEST-V2\n",
		"--in", messagePath, "--envelope", envelopePath,
		"--keys", filepath.Join(keyDir, "root.root-keys.json"),
	}
	if code := run(verifyArgs); code != 0 {
		t.Fatalf("verify exit code %d", code)
	}
	// A different message fails (no signing required for the negative path).
	otherPath := filepath.Join(dir, "other.bin")
	writeTestFile(t, otherPath, []byte("different artifact"), 0o644)
	otherArgs := append([]string(nil), verifyArgs...)
	otherArgs[4] = otherPath
	if code := run(otherArgs); code == 0 {
		t.Fatal("verification of a different artifact succeeded")
	}
	// A wrong pinned domain fails.
	wrongDomain := append([]string(nil), verifyArgs...)
	wrongDomain[2] = "VGT-GEDEFENSE-TUF-ROOT-V2\n"
	if code := run(wrongDomain); code == 0 {
		t.Fatal("verification with a foreign domain succeeded")
	}
}

func TestKeygenRefusesOverwriteWithoutForce(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "keys")
	args := []string{"keygen", "--out-dir", dir, "--name", "root"}
	if code := run(args); code != 0 {
		t.Fatalf("first keygen exit code %d", code)
	}
	before, err := os.ReadFile(filepath.Join(dir, "root.mldsa87.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if code := run(args); code == 0 {
		t.Fatal("keygen overwrote existing keys without --force")
	}
	after, err := os.ReadFile(filepath.Join(dir, "root.mldsa87.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("refused keygen modified an existing key")
	}
	if code := run(append(args, "--force")); code != 0 {
		t.Fatalf("keygen --force exit code %d", code)
	}
}

func TestSignRejectsInsecureKeyMode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "keys")
	if code := run([]string{"keygen", "--out-dir", keyDir, "--name", "root"}); code != 0 {
		t.Fatalf("keygen exit code %d", code)
	}
	seedPath := filepath.Join(keyDir, "root.mldsa87.seed")
	if err := os.Chmod(seedPath, 0o644); err != nil {
		t.Fatal(err)
	}
	messagePath := filepath.Join(dir, "artifact.bin")
	writeTestFile(t, messagePath, []byte("artifact"), 0o644)
	if code := run([]string{
		"sign", "--domain", "VGT-GEDEFENSE-GEOIP-V2\n",
		"--in", messagePath, "--out", filepath.Join(dir, "out.json"),
		"--ml-key", seedPath,
		"--slh-key", filepath.Join(keyDir, "root.slhdsa.sk"),
	}); code == 0 {
		t.Fatal("sign accepted a world-readable private key")
	}
}

// TestSignLegacyParallelSignature covers the dual-verify window overflow: the
// hybrid envelope plus a parallel legacy Ed25519 signature over the V1 domain.
func TestSignLegacyParallelSignature(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	keyDir := filepath.Join(dir, "keys")
	if code := run([]string{"keygen", "--out-dir", keyDir, "--name", "root"}); code != 0 {
		t.Fatalf("keygen exit code %d", code)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	legacyPath := filepath.Join(dir, "legacy.ed25519")
	writeTestFile(t, legacyPath, private, 0o600)
	message := []byte(`{"envelope":"release"}`)
	messagePath := filepath.Join(dir, "release.bin")
	writeTestFile(t, messagePath, message, 0o644)
	signaturePath := filepath.Join(dir, "release.sig")
	if code := run([]string{
		"sign", "--domain", "VGT-GEDEFENSE-RELEASE-MANIFEST-V2\n",
		"--in", messagePath, "--out", filepath.Join(dir, "release.pqc.json"),
		"--ml-key", filepath.Join(keyDir, "root.mldsa87.seed"),
		"--slh-key", filepath.Join(keyDir, "root.slhdsa.sk"),
		"--legacy-ed25519", legacyPath, "--legacy-domain", "release-manifest",
		"--legacy-signature-out", signaturePath,
	}); code != 0 {
		t.Fatalf("sign with legacy parallel signature exit code %d", code)
	}
	rawSignature, err := os.ReadFile(signaturePath)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(rawSignature)))
	if err != nil {
		t.Fatalf("legacy signature base64: %v", err)
	}
	signed := append([]byte("VGT-GEDEFENSE-RELEASE-MANIFEST-V1\n"), message...)
	if !ed25519.Verify(public, signed, signature) {
		t.Fatal("parallel legacy signature does not verify over the V1 domain")
	}
	if got, want := len(signature), ed25519.SignatureSize; got != want {
		t.Fatalf("legacy signature length %d, want %d", got, want)
	}
}
