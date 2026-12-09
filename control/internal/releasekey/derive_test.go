// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package releasekey

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCrossLanguagePassphrase is the same clearly test-only phrase used by
// scripts/tests/test_release_tool.py. Only PUBLIC fixtures below are pinned;
// the derived private seeds are never printed or stored in the repository.
const TestCrossLanguagePassphrase = "VGT-AP27-CROSS-LANGUAGE-TEST-ONLY-PASSPHRASE"

// Public fixtures for index 0 (generated independently with scripts/release-tool.py
// and this package; the cross-language test asserts they are identical).
const (
	fixtureEd25519PublicHex = "7227c4661130687e7b7f1e9cc09e0aa93f84c9c5c09fea55a9e92b1cccc53031"
	fixtureEd25519SHA256    = "d76b092c16d9267fab963211aa630916554cabdd99b7125ea67fe6093bffa3a7"
	fixtureEd25519KeyID     = "ed25519:d76b092c16d9267f"
	fixtureLegacySignerID   = "ed25519:7227c4661130687e"
	fixtureMLDSAPublicSHA   = "4222dd696a071caa4efc2c41da8082d3bca1bd797aa862db0399349383bdc00a"
	fixtureSLHPublicSHA     = "4599404a086233ce4276ed83b05588512eff856cf9ac622fa814422c6a9fdac0"
	fixtureHybridKeyID      = "ae029c50a452055e030a7e8a20eda374d526ce398ccc2ddb165e8ba88f237815"
)

func deriveTestMaterial(t *testing.T, index uint32) *Material {
	t.Helper()
	material, err := Derive([]byte(TestCrossLanguagePassphrase), index)
	if err != nil {
		t.Fatalf("derive: %v", err)
	}
	t.Cleanup(material.Clear)
	return material
}

func TestDeriveCrossLanguagePublicFixture(t *testing.T) {
	t.Parallel()
	material := deriveTestMaterial(t, 0)
	if got := hex.EncodeToString(material.Ed25519Public); got != fixtureEd25519PublicHex {
		t.Fatalf("ed25519 public drifted: got %s want %s", got, fixtureEd25519PublicHex)
	}
	if got := PublicSHA256(material.Ed25519Public); got != fixtureEd25519SHA256 {
		t.Fatalf("ed25519 sha256 drifted: got %s", got)
	}
	if got := Ed25519KeyID(material.Ed25519Public); got != fixtureEd25519KeyID {
		t.Fatalf("ed25519 key id drifted: got %s", got)
	}
	if got := "ed25519:" + hex.EncodeToString(material.Ed25519Public[:8]); got != fixtureLegacySignerID {
		t.Fatalf("legacy signer id drifted: got %s", got)
	}
	if got := PublicSHA256(material.MLDSAPublic); got != fixtureMLDSAPublicSHA {
		t.Fatalf("ML-DSA-87 public sha256 drifted: got %s", got)
	}
	if got := PublicSHA256(material.SLHDSAPublic); got != fixtureSLHPublicSHA {
		t.Fatalf("SLH-DSA public sha256 drifted: got %s", got)
	}
	hybrid := HexSHA256ForTest(material.MLDSAPublic, material.SLHDSAPublic)
	if hybrid != fixtureHybridKeyID {
		t.Fatalf("hybrid key id drifted: got %s", hybrid)
	}
}

func sha256PublicParts(parts ...[]byte) []byte {
	digest := sha256.New()
	_, _ = digest.Write([]byte("vgt-gedefense-root-key-v1\n"))
	for _, part := range parts {
		_, _ = digest.Write(part)
	}
	return digest.Sum(nil)
}

// HexSHA256ForTest reproduces the hybrid registry key id used by the signer
// (sha256(ML-DSA public || SLH-DSA public), hex) from public material only.
func HexSHA256ForTest(parts ...[]byte) string {
	digest := sha256PublicParts(parts...)
	return hex.EncodeToString(digest)
}

func TestDeriveDeterministicAndIndexScoped(t *testing.T) {
	t.Parallel()
	first := deriveTestMaterial(t, 0)
	second := deriveTestMaterial(t, 0)
	if !strings.EqualFold(hex.EncodeToString(first.Ed25519Public), hex.EncodeToString(second.Ed25519Public)) {
		t.Fatal("same passphrase/index produced a different public key")
	}
	rotated := deriveTestMaterial(t, 1)
	if hex.EncodeToString(first.Ed25519Public) == hex.EncodeToString(rotated.Ed25519Public) {
		t.Fatal("key index does not change the derived key")
	}
	other, err := Derive([]byte(TestCrossLanguagePassphrase+"-other"), 0)
	if err != nil {
		t.Fatalf("other passphrase: %v", err)
	}
	defer other.Clear()
	if hex.EncodeToString(first.Ed25519Public) == hex.EncodeToString(other.Ed25519Public) {
		t.Fatal("a different passphrase produced the same public key")
	}
	// ML-DSA/SLH purposes are index-scoped and deterministic too.
	if got := PublicSHA256(first.MLDSAPublic); got == PublicSHA256(rotated.MLDSAPublic) {
		t.Fatal("ML-DSA-87 public is not index-scoped")
	}
	if got := PublicSHA256(second.SLHDSAPublic); got != PublicSHA256(first.SLHDSAPublic) {
		t.Fatal("SLH-DSA public is not deterministic")
	}
}

func TestDeriveKeySizesAndPublicHalves(t *testing.T) {
	t.Parallel()
	material := deriveTestMaterial(t, 0)
	if len(material.Ed25519Private) != 64 || len(material.Ed25519Seed) != 32 {
		t.Fatalf("ed25519 sizes: private=%d seed=%d", len(material.Ed25519Private), len(material.Ed25519Seed))
	}
	if len(material.MLDSAPublic) != 2592 {
		t.Fatalf("ML-DSA-87 public size: %d", len(material.MLDSAPublic))
	}
	if len(material.SLHDSAPublic) != 64 {
		t.Fatalf("SLH-DSA public size: %d", len(material.SLHDSAPublic))
	}
	slhPrivate := material.SLHDSAPrivate.MarshalBinary()
	if len(slhPrivate) != 128 {
		t.Fatalf("SLH-DSA private size: %d", len(slhPrivate))
	}
	if hex.EncodeToString(slhPrivate[64:]) != hex.EncodeToString(material.SLHDSAPublic) {
		t.Fatal("SLH-DSA private key does not embed the derived public key")
	}
}

func TestMasterInputParsing(t *testing.T) {
	t.Parallel()
	passphrase, err := ParsePassphrase([]byte(TestCrossLanguagePassphrase + "\n"))
	if err != nil || string(passphrase) != TestCrossLanguagePassphrase {
		t.Fatalf("passphrase parse: %q err=%v", passphrase, err)
	}
	if _, err := ParsePassphrase([]byte("")); err == nil {
		t.Fatal("empty passphrase accepted")
	}
	if _, err := ParsePassphrase(make([]byte, MasterMaxBytes+1)); err == nil {
		t.Fatal("oversized passphrase accepted")
	}
	seed := make([]byte, 32)
	for index := range seed {
		seed[index] = byte(index + 1)
	}
	directory := t.TempDir()
	rawPath := filepath.Join(directory, "raw.seed")
	writeMasterFixture(t, rawPath, seed)
	if parsed, err := ParseMasterSeedFile(rawPath); err != nil || hex.EncodeToString(parsed) != hex.EncodeToString(seed) {
		t.Fatalf("raw seed parse: %v", err)
	}
	hexPath := filepath.Join(directory, "hex.seed")
	writeMasterFixture(t, hexPath, []byte(hex.EncodeToString(seed)+"\n"))
	if parsed, err := ParseMasterSeedFile(hexPath); err != nil || hex.EncodeToString(parsed) != hex.EncodeToString(seed) {
		t.Fatalf("hex seed parse: %v", err)
	}
	b64Path := filepath.Join(directory, "b64.seed")
	writeMasterFixture(t, b64Path, []byte(base64.StdEncoding.EncodeToString(seed)))
	if parsed, err := ParseMasterSeedFile(b64Path); err != nil || hex.EncodeToString(parsed) != hex.EncodeToString(seed) {
		t.Fatalf("base64 seed parse: %v", err)
	}
	// A raw seed that ends in 0x0a must be used verbatim, not newline-trimmed.
	trailing := append(append([]byte(nil), seed[:31]...), '\n')
	trailingPath := filepath.Join(directory, "trailing.seed")
	writeMasterFixture(t, trailingPath, trailing)
	if parsed, err := ParseMasterSeedFile(trailingPath); err != nil || hex.EncodeToString(parsed) != hex.EncodeToString(trailing) {
		t.Fatalf("raw trailing-newline seed parse: %v", err)
	}
	// Mode 0644 is refused: the seed is secret material.
	insecure := filepath.Join(directory, "insecure.seed")
	if err := os.WriteFile(insecure, seed, 0o600); err != nil {
		t.Fatalf("write insecure seed: %v", err)
	}
	if err := os.Chmod(insecure, 0o644); err != nil {
		t.Fatalf("chmod insecure seed: %v", err)
	}
	if _, err := ParseMasterSeedFile(insecure); err == nil {
		t.Fatal("group/world-readable master seed accepted")
	}
	if _, err := ParseMasterSeedFile("relative.seed"); err == nil {
		t.Fatal("relative master seed path accepted")
	}
}

func writeMasterFixture(t *testing.T, path string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod fixture: %v", err)
	}
}
