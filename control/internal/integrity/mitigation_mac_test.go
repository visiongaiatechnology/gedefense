// STATUS: V6.4.0 AP-5
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

// Welle 4 / W4-I3b: the mitigation-state MAC V1/V2 dual-verify test moved 1:1
// from control/mac_store_v2_test.go (permit store, review queue and settings
// import nonce tests stay root). The legacy-window switch is the
// internal/secguard constant directly; assertions are unchanged.

import (
	"encoding/hex"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

func TestMitigationStateMACV2DualVerify(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(0x33 + i)
	}
	guard := &MitigationGuard{}
	guard.AttachStateMACKey(key)

	stored := persistedMitigation{
		Key: "kernel.unprivileged_userns_clone", Desired: "1", Previous: "0",
		PreviousSource: "measured", Reason: "test", SignatureVersion: 2,
	}
	payload, err := mitigationStatePayload(stored)
	if err != nil {
		t.Fatalf("state payload: %v", err)
	}
	signature, err := guard.mitigationMACV2(payload)
	if err != nil {
		t.Fatalf("V2 MAC: %v", err)
	}
	stored.Signature = hex.EncodeToString(signature)
	if err := guard.verifyMitigationState(stored); err != nil {
		t.Fatalf("V2 state rejected: %v", err)
	}
	tampered := stored
	tampered.Desired = "0"
	if err := guard.verifyMitigationState(tampered); err == nil {
		t.Fatal("tampered V2 mitigation state was accepted")
	}

	// Legacy V1 record: accepted inside the window, refused once it is closed.
	legacy := stored
	legacy.SignatureVersion = 0
	legacyPayload, err := mitigationStatePayload(legacy)
	if err != nil {
		t.Fatalf("legacy payload: %v", err)
	}
	legacyMAC, err := guard.mitigationMACV1(legacyPayload)
	if err != nil {
		t.Fatalf("V1 MAC: %v", err)
	}
	legacy.Signature = hex.EncodeToString(legacyMAC)
	if err := guard.verifyMitigationState(legacy); err != nil {
		t.Fatalf("V1 mitigation state rejected inside the window: %v", err)
	}
	t.Setenv(secguard.MACLegacyVerifyEnv, "0")
	if err := guard.verifyMitigationState(legacy); err == nil {
		t.Fatal("V1 mitigation state accepted after the window was closed")
	}
	// A V1-sized MAC under the V2 version marker is malformed.
	mixed := stored
	mixed.Signature = hex.EncodeToString(legacyMAC)
	if err := guard.verifyMitigationState(mixed); err == nil {
		t.Fatal("V2 mitigation state with a V1-sized MAC was accepted")
	}
}
