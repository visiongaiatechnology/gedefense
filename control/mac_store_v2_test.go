// STATUS: V6.4.0 AP-5
package main

// V6.4.0 AP 5 (B2c follow-up) dual-verify tests for the remaining MAC paths:
// permit store, review queue, mitigation state and the settings import preview
// token. Every path writes V2 only, reads V1 inside the MAC legacy window and
// rejects mixed/tampered artifacts fail-closed.

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

// legacyPermitStoreEnvelope builds a v1 permit-store HMAC envelope exactly like
// the previous implementation (HMAC-SHA-256, v1 schema, no version fields).
func legacyPermitStoreEnvelope(t *testing.T, key []byte, sequence uint64, payload []byte) []byte {
	t.Helper()
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(permitStoreHMACDomain)
	_, _ = mac.Write(sequenceBytes(sequence))
	_, _ = mac.Write(payload)
	envelope := permitStoreHMACEnvelope{
		Schema: permitStoreHMACSchemaV1, Sequence: sequence,
		Payload: base64.RawURLEncoding.EncodeToString(payload),
		MAC:     hex.EncodeToString(mac.Sum(nil)),
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshal legacy permit envelope: %v", err)
	}
	return encoded
}

func TestPermitStoreHMACV2DualVerify(t *testing.T) {
	key := make([]byte, permitStoreKeyBytes)
	for i := range key {
		key[i] = byte(i + 1)
	}
	payload := []byte(`{"schema":"vgt-gedefense-permit-store-v1","sequence":2,"permits":[]}`)
	sealed, err := permitStoreSealHMAC(key, 2, payload)
	if err != nil {
		t.Fatalf("seal V2: %v", err)
	}
	var envelope permitStoreHMACEnvelope
	if err := json.Unmarshal(sealed, &envelope); err != nil {
		t.Fatalf("decode sealed envelope: %v", err)
	}
	if envelope.Schema != permitStoreHMACSchema || envelope.MACVersion != permitStoreHMACMACVersionV2 ||
		envelope.MACAlgorithm != permitStoreHMACMACAlgorithmV2 || len(envelope.MAC) != sha512.Size*2 {
		t.Fatalf("sealed envelope is not V2: %+v", envelope)
	}
	transport, err := permitStoreOpenHMAC(key, sealed)
	if err != nil || transport.Sequence != 2 {
		t.Fatalf("open V2 envelope: seq=%d err=%v", transport.Sequence, err)
	}

	// A v1 envelope stays readable inside the window and is refused once closed.
	legacy := legacyPermitStoreEnvelope(t, key, 2, payload)
	if _, err := permitStoreOpenHMAC(key, legacy); err != nil {
		t.Fatalf("V1 envelope rejected inside the MAC window: %v", err)
	}
	t.Setenv(macLegacyVerifyEnv, "0")
	if _, err := permitStoreOpenHMAC(key, legacy); err == nil {
		t.Fatal("V1 permit store envelope accepted after the MAC window was closed")
	}
	if _, err := permitStoreOpenHMAC(key, sealed); err != nil {
		t.Fatalf("V2 envelope rejected with the window closed: %v", err)
	}
	t.Setenv(macLegacyVerifyEnv, "1")

	// Mixed version fields, tampering and cross-key use are refused.
	relabelled := envelope
	relabelled.MACVersion = 1
	encoded, _ := json.Marshal(relabelled)
	if _, err := permitStoreOpenHMAC(key, encoded); err == nil {
		t.Fatal("V2 envelope with a V1 version marker was accepted")
	}
	tampered := envelope
	tampered.Payload = base64.RawURLEncoding.EncodeToString([]byte(`{"schema":"vgt-gedefense-permit-store-v1","sequence":3,"permits":[]}`))
	encoded, _ = json.Marshal(tampered)
	if _, err := permitStoreOpenHMAC(key, encoded); err == nil {
		t.Fatal("tampered permit store envelope was accepted")
	}
	foreign := make([]byte, permitStoreKeyBytes)
	if _, err := permitStoreOpenHMAC(foreign, sealed); err == nil {
		t.Fatal("permit store envelope authenticated with a foreign key")
	}
}

// legacyReviewQueueEnvelope builds a v1 review-queue HMAC envelope.
func legacyReviewQueueEnvelope(t *testing.T, key []byte, sequence uint64, payload []byte) []byte {
	t.Helper()
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(reviewQueueHMACDomain)
	_, _ = mac.Write(sequenceBytes(sequence))
	_, _ = mac.Write(payload)
	envelope := reviewQueueHMACEnvelope{
		Schema: reviewQueueHMACSchema, Sequence: sequence,
		Payload: base64.RawURLEncoding.EncodeToString(payload),
		MAC:     hex.EncodeToString(mac.Sum(nil)),
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshal legacy review envelope: %v", err)
	}
	return encoded
}

func TestReviewQueueHMACV2DualVerify(t *testing.T) {
	key := make([]byte, permitStoreKeyBytes)
	for i := range key {
		key[i] = byte(0xf0 - i)
	}
	payload := []byte(`{"schema":"vgt-gedefense-review-queue-v1","sequence":1,"entries":[]}`)
	sealed, err := reviewQueueSealHMAC(key, 1, payload)
	if err != nil {
		t.Fatalf("seal V2: %v", err)
	}
	var envelope reviewQueueHMACEnvelope
	if err := json.Unmarshal(sealed, &envelope); err != nil {
		t.Fatalf("decode sealed envelope: %v", err)
	}
	if envelope.Schema != reviewQueueHMACSchemaV2 || envelope.MACVersion != reviewQueueHMACMACVersionV2 ||
		envelope.MACAlgorithm != reviewQueueHMACMACAlgorithmV2 {
		t.Fatalf("sealed review envelope is not V2: %+v", envelope)
	}
	opened, err := reviewQueueOpenHMAC(key, sealed)
	if err != nil || string(opened) != string(payload) {
		t.Fatalf("open V2 review envelope: err=%v", err)
	}
	legacy := legacyReviewQueueEnvelope(t, key, 1, payload)
	if _, err := reviewQueueOpenHMAC(key, legacy); err != nil {
		t.Fatalf("V1 review envelope rejected inside the window: %v", err)
	}
	t.Setenv(macLegacyVerifyEnv, "0")
	if _, err := reviewQueueOpenHMAC(key, legacy); err == nil {
		t.Fatal("V1 review envelope accepted after the MAC window was closed")
	}
	if _, err := reviewQueueOpenHMAC(key, sealed); err != nil {
		t.Fatalf("V2 review envelope rejected with the window closed: %v", err)
	}
}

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
	t.Setenv(macLegacyVerifyEnv, "0")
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

func TestSettingsImportNonceV2IsVersioned(t *testing.T) {
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	}
	content := []byte(`{"revision":7}`)
	expires := time.Date(2026, 12, 3, 13, 0, 0, 0, time.UTC)
	first := importNonce(secret, content, 7, expires)
	second := importNonce(secret, content, 7, expires)
	if first != second {
		t.Fatal("settings import nonce is not deterministic")
	}
	if len(first) < len(settingsImportNonceV2Prefix) || first[:len(settingsImportNonceV2Prefix)] != settingsImportNonceV2Prefix {
		t.Fatalf("settings import nonce is not V2-versioned: %q", first)
	}
	if changed := importNonce(secret, content, 8, expires); changed == first {
		t.Fatal("settings import nonce does not bind the revision")
	}
	// A foreign/unknown legacy token can never be claimed: the preview store only
	// knows the V2 tokens it issued (in-memory, single-use).
	store, err := newImportPreviewStore()
	if err != nil {
		t.Fatalf("preview store: %v", err)
	}
	if _, err := store.claim(hex.EncodeToString(make([]byte, 32)), 7, expires); err == nil {
		t.Fatal("an unknown legacy-format import token was claimed")
	}
}
