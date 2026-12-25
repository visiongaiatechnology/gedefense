// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// Welle-1 facade guards: secguard_compat.go must preserve the historical
// package-main identities, constants and semantics that existing callers and
// tests rely on. These tests exercise the facade against internal/secguard
// directly; they add coverage and change no production behaviour.

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

func TestSecguardCompatIdentityAndConstants(t *testing.T) {
	t.Parallel()
	if ErrMACLegacyVerifyDisabled != secguard.ErrMACLegacyVerifyDisabled {
		t.Fatal("ErrMACLegacyVerifyDisabled must be the same sentinel value as in secguard")
	}
	if !errors.Is(ErrMACLegacyVerifyDisabled, secguard.ErrMACLegacyVerifyDisabled) ||
		!errors.Is(secguard.ErrMACLegacyVerifyDisabled, ErrMACLegacyVerifyDisabled) {
		t.Fatal("errors.Is must classify the facade sentinel and the secguard sentinel as identical")
	}
	if errStoragePlaintext != secguard.ErrStoragePlaintext ||
		!errors.Is(errStoragePlaintext, secguard.ErrStoragePlaintext) {
		t.Fatal("errStoragePlaintext must keep the secguard sentinel identity")
	}
	if encryptedStorageSchema != secguard.EncryptedStorageSchema ||
		encryptedStorageSchemaV1 != secguard.EncryptedStorageSchemaV1 ||
		encryptedStorageSchemaV2 != secguard.EncryptedStorageSchemaV2 ||
		storageKDFTokenV2 != secguard.StorageKDFTokenV2 {
		t.Fatal("storage schema/KDF constants drifted from internal/secguard")
	}
	if macLegacyVerifyEnv != secguard.MACLegacyVerifyEnv ||
		behaviorMACVersionV1 != secguard.BehaviorMACVersionV1 ||
		behaviorMACVersionV2 != secguard.BehaviorMACVersionV2 ||
		behaviorMACAlgorithmV2 != secguard.BehaviorMACAlgorithmV2 ||
		incidentMACVersionLegacy != secguard.IncidentMACVersionLegacy ||
		incidentMACVersionV2 != secguard.IncidentMACVersionV2 {
		t.Fatal("MAC version/algorithm constants drifted from internal/secguard")
	}
	if noFollowFlag != secguard.NoFollowFlag || securityProtectionRootLimit != secguard.SecurityProtectionRootLimit {
		t.Fatal("path-jail/root constants drifted from internal/secguard")
	}
}

func TestSecguardCompatSecurityRootCandidatesStayMutable(t *testing.T) {
	// Not parallel: it swaps the package-level candidate preset like the
	// historical security_roots_test.go does.
	dir := t.TempDir()
	original := securityProtectionRootCandidates
	securityProtectionRootCandidates = []string{dir}
	defer func() { securityProtectionRootCandidates = original }()

	roots, added := securityProtectionRoots([]string{"/opt/vgt/gedefense/compat-root"}, true, 4)
	if len(added) != 1 || added[0] != dir {
		t.Fatalf("facade did not pass the current candidate slice to secguard: added=%v", added)
	}
	if len(roots) != 2 || roots[0] != "/opt/vgt/gedefense/compat-root" {
		t.Fatalf("configured root was not preserved: roots=%v", roots)
	}
}

func TestSecguardCompatStorageCipherIsTheSameType(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "storage.key")
	if err := os.WriteFile(keyPath, bytes.Repeat([]byte{0x42}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	cipher, err := NewStorageCipher(keyPath, "compat-node")
	if err != nil {
		t.Fatal(err)
	}
	var _ *secguard.StorageCipher = cipher // compile-time proof of the type alias
	if got := cipher.NodeName(); got != "compat-node" {
		t.Fatalf("NodeName=%q want compat-node", got)
	}
	path := filepath.Join(dir, "doc.json")
	plain := []byte(`{"compat":true}`)
	sealed, err := cipher.Encrypt(path, "compat-purpose", 3, plain)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := decodeEncryptedStorageEnvelope(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if envelope.Schema != secguard.EncryptedStorageSchemaV2 || envelope.KDF != secguard.StorageKDFTokenV2 {
		t.Fatalf("facade envelope is not the v2 schema: %+v", envelope)
	}
	seq := uint64(3)
	opened, legacy, err := cipher.Decrypt(path, "compat-purpose", sealed, &seq)
	if err != nil || legacy || !bytes.Equal(opened, plain) {
		t.Fatalf("facade roundtrip: legacy=%v err=%v", legacy, err)
	}
}

func TestSecguardCompatBehaviorMACProjection(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{0x11}, 32)
	canonical := []byte(`{"version":1}`)
	doc := behaviorDocument{
		MAC:          base64.RawURLEncoding.EncodeToString(behaviorMACV2(key, canonical)),
		MACVersion:   behaviorMACVersionV2,
		MACAlgorithm: behaviorMACAlgorithmV2,
	}
	if err := verifyBehaviorMAC(doc, canonical, key); err != nil {
		t.Fatalf("valid v2 document rejected through the facade: %v", err)
	}
	if err := verifyBehaviorMAC(doc, []byte(`{"version":2}`), key); err == nil {
		t.Fatal("changed canonical payload was accepted through the facade")
	}
	unsupported := doc
	unsupported.MACVersion = 9
	facadeErr := verifyBehaviorMAC(unsupported, canonical, key)
	directErr := secguard.VerifyBehaviorMAC(secguard.BehaviorMACDocument{
		MAC: unsupported.MAC, MACVersion: unsupported.MACVersion, MACAlgorithm: unsupported.MACAlgorithm,
	}, canonical, key)
	if facadeErr == nil || directErr == nil || facadeErr.Error() != directErr.Error() {
		t.Fatalf("facade projection differs from secguard: facade=%v direct=%v", facadeErr, directErr)
	}
}

func TestSecguardCompatIncidentMACBinding(t *testing.T) {
	// Not parallel: closes the legacy-verify window through t.Setenv.
	key := bytes.Repeat([]byte{0x22}, 32)
	payload := []byte(`{"incident":"compat"}`)
	subkey, err := deriveIncidentSubkeyV2(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(subkey)
	tag := incidentRecordMACV2(subkey, "prev", 2, incidentMACVersionV2, payload)
	record := incidentRecord{Version: 2, MACVersion: incidentMACVersionV2, PrevHash: "prev", Hash: hex.EncodeToString(tag)}
	if err := verifyIncidentRecordMAC(record, key, "prev", payload); err != nil {
		t.Fatalf("valid v2 binding rejected through the facade: %v", err)
	}
	record.Hash = strings.Repeat("0", 128)
	if err := verifyIncidentRecordMAC(record, key, "prev", payload); err == nil {
		t.Fatal("tampered hash accepted through the facade binding")
	}

	legacyTag := incidentRecordMAC(key, "prev", payload)
	legacy := incidentRecord{Version: 2, PrevHash: "prev", Hash: hex.EncodeToString(legacyTag)}
	if err := verifyIncidentRecordMAC(legacy, key, "prev", payload); err != nil {
		t.Fatalf("v1 binding rejected inside the default window: %v", err)
	}
	t.Setenv(macLegacyVerifyEnv, "0")
	if err := verifyIncidentRecordMAC(legacy, key, "prev", payload); !errors.Is(err, secguard.ErrMACLegacyVerifyDisabled) {
		t.Fatalf("closed legacy window did not return the shared sentinel: %v", err)
	}
}
