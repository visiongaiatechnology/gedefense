// STATUS: V6.4.0 AP-5
package main

// V6.4.0 AP 5 (B2c) tests for the behavior-profile MAC migration:
// new documents are HMAC-SHA-512 v2, legacy HMAC-SHA-256 documents keep
// verifying inside the MAC legacy window and are refused fail-closed when it is
// closed; mixed/tampered MACs never load.

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

func writeBehaviorDocument(t *testing.T, path string, doc behaviorDocument) {
	t.Helper()
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatalf("marshal behavior document: %v", err)
	}
	if err := os.WriteFile(path, append(encoded, '\n'), 0o600); err != nil {
		t.Fatalf("write behavior document: %v", err)
	}
}

func readBehaviorDocument(t *testing.T, path string) behaviorDocument {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read behavior document: %v", err)
	}
	var doc behaviorDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode behavior document: %v", err)
	}
	return doc
}

func TestBehaviorMACWritesV2AndReloads(t *testing.T) {
	cfg := behaviorIntegrityConfig(t)
	model, err := NewBehaviorModel(cfg)
	if err != nil {
		t.Fatalf("new behavior model: %v", err)
	}
	observeSomeBehavior(model)
	if err := model.persistLocked(); err != nil {
		t.Fatalf("persist: %v", err)
	}
	doc := readBehaviorDocument(t, cfg.BehaviorProfileFile)
	if doc.MACVersion != behaviorMACVersionV2 || doc.MACAlgorithm != behaviorMACAlgorithmV2 {
		t.Fatalf("persisted document is not V2: %+v", doc)
	}
	mac, err := base64.RawURLEncoding.DecodeString(doc.MAC)
	if err != nil || len(mac) != 64 {
		t.Fatalf("V2 MAC is %d bytes (%v), want 64", len(mac), err)
	}

	// The reloaded model verifies the V2 document without the legacy path.
	t.Setenv(macLegacyVerifyEnv, "0")
	reloaded, err := NewBehaviorModel(cfg)
	if err != nil {
		t.Fatalf("reload model: %v", err)
	}
	if reloaded.integrityErr != nil {
		t.Fatalf("V2 document rejected with legacy window closed: %v", reloaded.integrityErr)
	}
	if len(reloaded.profiles) != len(model.profiles) {
		t.Fatalf("reloaded %d profiles, want %d", len(reloaded.profiles), len(model.profiles))
	}
}

func TestBehaviorLegacyV1DualVerify(t *testing.T) {
	cfg := behaviorIntegrityConfig(t)
	model, err := NewBehaviorModel(cfg)
	if err != nil {
		t.Fatalf("new behavior model: %v", err)
	}
	observeSomeBehavior(model)
	if err := model.persistLocked(); err != nil {
		t.Fatalf("persist: %v", err)
	}
	doc := readBehaviorDocument(t, cfg.BehaviorProfileFile)
	canonical, err := json.Marshal(doc.Payload)
	if err != nil {
		t.Fatalf("canonical payload: %v", err)
	}
	doc.MACVersion = behaviorMACVersionV1
	doc.MACAlgorithm = ""
	doc.MAC = base64.RawURLEncoding.EncodeToString(behaviorMACV1(model.key, canonical))
	writeBehaviorDocument(t, cfg.BehaviorProfileFile, doc)

	// Window open: the V1 document still verifies.
	legacyAccepted, err := NewBehaviorModel(cfg)
	if err != nil {
		t.Fatalf("reload V1 model: %v", err)
	}
	if legacyAccepted.integrityErr != nil {
		t.Fatalf("V1 document rejected inside the MAC window: %v", legacyAccepted.integrityErr)
	}

	// Window closed: the same V1 document fails closed.
	t.Setenv(macLegacyVerifyEnv, "0")
	legacyRefused, err := NewBehaviorModel(cfg)
	if err != nil {
		t.Fatalf("reload V1 model with window closed: %v", err)
	}
	if legacyRefused.integrityErr == nil {
		t.Fatal("V1 behavior document accepted after the MAC window was closed")
	}
}

func TestBehaviorDownloadgradeRejected(t *testing.T) {
	cfg := behaviorIntegrityConfig(t)
	model, err := NewBehaviorModel(cfg)
	if err != nil {
		t.Fatalf("new behavior model: %v", err)
	}
	observeSomeBehavior(model)
	if err := model.persistLocked(); err != nil {
		t.Fatalf("persist: %v", err)
	}
	doc := readBehaviorDocument(t, cfg.BehaviorProfileFile)
	canonical, err := json.Marshal(doc.Payload)
	if err != nil {
		t.Fatalf("canonical payload: %v", err)
	}

	cases := map[string]func(*behaviorDocument){
		"v2 version with legacy MAC": func(d *behaviorDocument) {
			d.MAC = base64.RawURLEncoding.EncodeToString(behaviorMACV1(model.key, canonical))
		},
		"v1 version with v2 MAC": func(d *behaviorDocument) {
			d.MACVersion = behaviorMACVersionV1
			d.MAC = base64.RawURLEncoding.EncodeToString(behaviorMACV2(model.key, canonical))
		},
		"unsupported version":      func(d *behaviorDocument) { d.MACVersion = 9 },
		"unsupported algorithm":    func(d *behaviorDocument) { d.MACAlgorithm = "hmac-sha3-256" },
		"tampered payload":         func(d *behaviorDocument) { d.Payload.UpdatedAt = d.Payload.UpdatedAt.Add(-1) },
		"truncated MAC":            func(d *behaviorDocument) { d.MAC = d.MAC[:len(d.MAC)-8] },
		"legacy MAC with v1 field": func(d *behaviorDocument) { d.MAC = base64.RawURLEncoding.EncodeToString(make([]byte, 32)) },
	}
	for name, mutate := range cases {
		mutate := mutate
		t.Run(name, func(t *testing.T) {
			candidate := doc
			mutate(&candidate)
			writeBehaviorDocument(t, cfg.BehaviorProfileFile, candidate)
			reloaded, err := NewBehaviorModel(cfg)
			if err != nil {
				t.Fatalf("reload model: %v", err)
			}
			if reloaded.integrityErr == nil {
				t.Fatalf("%s behavior document was accepted", name)
			}
		})
	}
}
