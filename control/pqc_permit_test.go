// STATUS: V6.4.0 AP-5
package main

// V6.4.0 AP 5 (B2d) tests for the ML-DSA-87 PermitV1 migration:
// V2 roundtrip/reload, V1 dual-verify window, downgrade/mixed rejection and the
// unchanged "never AUTHORIZED unsigned" invariant.

import (
	"encoding/hex"
	"path/filepath"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

// newPQCPermitSigner creates a standalone ML-DSA-87 permit signer in a temporary
// directory. The no-storage mode only affects the seed file protection class
// (0600 plaintext seed like the legacy Ed25519 key fallback), never the scheme.
func newPQCPermitSigner(t *testing.T) *runtimePQCSigner {
	t.Helper()
	dir := t.TempDir()
	signer, err := newRuntimePQCSigner(nil, filepath.Join(dir, "policy.key"), filepath.Join(dir, "policy.pub"), "permit-test-purpose", pqc.DomainPermitLedger)
	if err != nil {
		t.Fatalf("create permit PQC signer: %v", err)
	}
	return signer
}

// newBoundPQCPermitBroker binds a broker to a store directory with the V2
// signer and, optionally, the legacy Ed25519 key.
func newBoundPQCPermitBroker(t *testing.T, dir string, signer *runtimePQCSigner, legacyVerify []byte) *PermitBroker {
	t.Helper()
	broker := NewPermitBroker()
	binding := permitBrokerBinding{StorageDir: dir, PQCSigner: signer}
	if len(legacyVerify) > 0 {
		binding.VerifyKey = append([]byte(nil), legacyVerify...)
	}
	if err := broker.bindPermitStore(binding); err != nil {
		t.Fatalf("bind PQC permit store: %v", err)
	}
	return broker
}

func TestPermitV2RoundTripAndReload(t *testing.T) {
	dir := t.TempDir()
	signer := newPQCPermitSigner(t)
	broker := newBoundPQCPermitBroker(t, dir, signer, nil)
	now := time.Now().UTC().Add(-time.Minute)
	executable, digest, inode := permitTestExecutable(t, dir, "tool", []byte("#!/bin/sh\nexit 0\n"))
	permit := permitTestObject(t, now, permitTrustAuthorized, executable, digest, inode, permitTestScope("XDR.TEMP_EXEC"), time.Hour)
	if err := broker.UpsertPermit(permit); err != nil {
		t.Fatalf("upsert V2 permit: %v", err)
	}
	if permit.SignatureScheme != permitSignatureSchemeMLDSA87 {
		t.Fatalf("permit signature scheme = %d, want %d", permit.SignatureScheme, permitSignatureSchemeMLDSA87)
	}
	if len(permit.Signature) != permitPQCSignatureHexBytes || len(permit.Signer) != permitPQCPublicKeyHexBytes {
		t.Fatalf("V2 signature/signer lengths = %d/%d", len(permit.Signature), len(permit.Signer))
	}
	if _, err := hex.DecodeString(permit.Signature); err != nil {
		t.Fatalf("V2 signature is not hex: %v", err)
	}

	// A restarted broker verifies the stored V2 permit with ML-DSA-87 only.
	t.Setenv(pqcLegacyVerifyEnv, "0")
	reloaded := newBoundPQCPermitBroker(t, dir, signer, nil)
	stored, ok := reloaded.permits[permit.PermitID]
	if !ok {
		t.Fatalf("V2 permit was not admitted after reload: %v", reloaded.dropped)
	}
	if stored.TrustLevel != permitTrustAuthorized {
		t.Fatalf("V2 permit trust level = %q, want AUTHORIZED", stored.TrustLevel)
	}
	if report := reloaded.PermitReport(); report.SignatureStatus != "attached" {
		t.Fatalf("signature status = %q, want attached", report.SignatureStatus)
	}
}

func TestPermitV2TamperAndDowngradeRejected(t *testing.T) {
	dir := t.TempDir()
	signer := newPQCPermitSigner(t)
	broker := newBoundPQCPermitBroker(t, dir, signer, nil)
	now := time.Now().UTC().Add(-time.Minute)
	executable, digest, inode := permitTestExecutable(t, dir, "tool", []byte("#!/bin/sh\nexit 0\n"))

	// Payload tamper after signing: the store loader must drop the permit.
	permit := permitTestObject(t, now, permitTrustAuthorized, executable, digest, inode, permitTestScope("XDR.TEMP_EXEC"), time.Hour)
	if err := SignPermitObjectV2(permit, signer); err != nil {
		t.Fatalf("sign V2 permit: %v", err)
	}
	permit.SHA256 = "00" + permit.SHA256[2:]
	if err := broker.UpsertPermit(permit); err == nil {
		t.Fatal("tampered V2 permit was accepted")
	}

	// A V2-versioned permit without an ML-DSA-87 signature is refused.
	unsignedV2 := permitTestObject(t, now, permitTrustAuthorized, executable, digest, inode, permitTestScope("XDR.TEMP_EXEC"), time.Hour)
	unsignedV2.SignatureScheme = permitSignatureSchemeMLDSA87
	unsignedV2.Signature = permitSignatureAbsent
	if err := validatePermitV1(unsignedV2, now); err == nil {
		t.Fatal("ML-DSA-87 permit without signature passed validation")
	}

	// An Ed25519 signature on a V2-versioned permit is malformed by length.
	mixed := permitTestObject(t, now, permitTrustAuthorized, executable, digest, inode, permitTestScope("XDR.TEMP_EXEC"), time.Hour)
	mixed.SignatureScheme = permitSignatureSchemeMLDSA87
	mixed.Signature = hex.EncodeToString(make([]byte, 64))
	mixed.Signer = hex.EncodeToString(make([]byte, 32))
	if err := validatePermitV1(mixed, now); err == nil {
		t.Fatal("V2 permit with an Ed25519-sized signature passed validation")
	}

	// Unsigned AUTHORIZED is still refused by validation (invariant unchanged).
	unsigned := permitTestObject(t, now, permitTrustAuthorized, executable, digest, inode, permitTestScope("XDR.TEMP_EXEC"), time.Hour)
	unsigned.Signature = permitSignatureAbsent
	if err := validatePermitV1(unsigned, now); err == nil {
		t.Fatal("unsigned AUTHORIZED permit passed validation")
	}

	// Wrong signer: a permit signed by a foreign ML-DSA-87 key is dropped.
	foreign := newPQCPermitSigner(t)
	foreignPermit := permitTestObject(t, now, permitTrustAuthorized, executable, digest, inode, permitTestScope("XDR.TEMP_EXEC"), time.Hour)
	if err := SignPermitObjectV2(foreignPermit, foreign); err != nil {
		t.Fatalf("sign with foreign key: %v", err)
	}
	if err := broker.UpsertPermit(foreignPermit); err == nil {
		t.Fatal("permit signed by a foreign ML-DSA-87 key was accepted")
	}
}

func TestPermitV1LegacyDualVerifyWindow(t *testing.T) {
	t.Setenv(pqcLegacyVerifyEnv, "1")
	dir := t.TempDir()
	verifyKey, signKey := permitTestKeypair(t)
	broker := newBoundPermitTestBroker(t, dir, verifyKey, signKey)
	now := time.Now().UTC().Add(-time.Minute)
	executable, digest, inode := permitTestExecutable(t, dir, "tool", []byte("#!/bin/sh\nexit 0\n"))
	permit := permitTestObject(t, now, permitTrustAuthorized, executable, digest, inode, permitTestScope("XDR.TEMP_EXEC"), time.Hour)
	if err := broker.UpsertPermit(permit); err != nil {
		t.Fatalf("upsert legacy permit: %v", err)
	}
	if permit.SignatureScheme != 0 || len(permit.Signature) != 128 {
		t.Fatalf("legacy permit was not written as V1: scheme=%d siglen=%d", permit.SignatureScheme, len(permit.Signature))
	}

	// Window open: a restarted legacy broker admits the V1 permit.
	reloaded := newBoundPermitTestBroker(t, dir, verifyKey, signKey)
	if _, ok := reloaded.permits[permit.PermitID]; !ok {
		t.Fatalf("V1 permit not admitted inside the window: %v", reloaded.dropped)
	}

	// Window closed: the V1 permit is never AUTHORIZED (fail-closed demotion).
	t.Setenv(pqcLegacyVerifyEnv, "0")
	closed := newBoundPermitTestBroker(t, dir, verifyKey, signKey)
	if stored, ok := closed.permits[permit.PermitID]; ok && stored.TrustLevel == permitTrustAuthorized {
		t.Fatal("V1 permit stayed AUTHORIZED after the dual-verify window was closed")
	}
}

func TestPermitV2RejectsEd25519Relabel(t *testing.T) {
	dir := t.TempDir()
	signer := newPQCPermitSigner(t)
	broker := newBoundPQCPermitBroker(t, dir, signer, nil)
	now := time.Now().UTC().Add(-time.Minute)
	executable, digest, inode := permitTestExecutable(t, dir, "tool", []byte("#!/bin/sh\nexit 0\n"))
	verifyKey, signKey := permitTestKeypair(t)

	// Build a genuine V1 permit, then relabel it as V2 without re-signing.
	v1 := permitTestObject(t, now, permitTrustAuthorized, executable, digest, inode, permitTestScope("XDR.TEMP_EXEC"), time.Hour)
	if err := SignPermitObject(v1, signKey); err != nil {
		t.Fatalf("sign V1 permit: %v", err)
	}
	v1.SignatureScheme = permitSignatureSchemeMLDSA87
	if err := validatePermitV1(v1, now); err == nil {
		t.Fatal("V1 permit relabelled as V2 passed validation")
	}
	if err := broker.UpsertPermit(v1); err == nil {
		t.Fatal("V1 permit relabelled as V2 was accepted")
	}
	// The legacy verifier itself refuses an ML-DSA-87 permit.
	if err := verifyPermitObject(v1, verifyKey); err == nil {
		t.Fatal("legacy verifier accepted an ML-DSA-87 permit")
	}
}
