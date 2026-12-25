// STATUS: DIAMANT VGT SUPREME
package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type memoryTransactionApplier struct {
	value       string
	failApply   bool
	failReverse bool
}

func (a *memoryTransactionApplier) Type() string {
	return "test.memory"
}

func (a *memoryTransactionApplier) Preview(
	payload json.RawMessage,
) (json.RawMessage, json.RawMessage, error) {
	var request struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(payload, &request); err != nil || request.Value == "" {
		return nil, nil, errors.New("invalid value")
	}
	plan, _ := json.Marshal(map[string]string{"value": request.Value})
	before, _ := json.Marshal(map[string]string{"value": a.value})
	return plan, before, nil
}

func (a *memoryTransactionApplier) Apply(
	planRaw json.RawMessage,
	_ json.RawMessage,
) (json.RawMessage, error) {
	if a.failApply {
		return nil, errors.New("injected apply failure")
	}
	var plan map[string]string
	if err := json.Unmarshal(planRaw, &plan); err != nil {
		return nil, err
	}
	a.value = plan["value"]
	return json.Marshal(map[string]string{"value": a.value})
}

func (a *memoryTransactionApplier) Verify(
	_ json.RawMessage,
	after json.RawMessage,
) error {
	var state map[string]string
	if err := json.Unmarshal(after, &state); err != nil {
		return err
	}
	if state["value"] != a.value {
		return errors.New("value mismatch")
	}
	return nil
}

func (a *memoryTransactionApplier) Reverse(
	before json.RawMessage,
	_ json.RawMessage,
) error {
	if a.failReverse {
		return errors.New("injected reverse failure")
	}
	var state map[string]string
	if err := json.Unmarshal(before, &state); err != nil {
		return err
	}
	a.value = state["value"]
	return nil
}

func newTestTransactionEngine(
	t *testing.T,
	applier TransactionApplier,
	evidence func(EvidenceRecord) error,
) (*TransactionEngine, string, *StorageCipher) {
	t.Helper()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "storage.key")
	if err := os.WriteFile(keyPath, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	storage, err := NewStorageCipher(keyPath, "transaction-test")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "transactions.enc")
	engine, err := NewTransactionEngine(path, storage, evidence, applier)
	if err != nil {
		t.Fatal(err)
	}
	return engine, path, storage
}

func TestTransactionLifecyclePersistsEncryptedHistory(t *testing.T) {
	t.Parallel()
	applier := &memoryTransactionApplier{value: "before"}
	evidenceCount := 0
	engine, path, storage := newTestTransactionEngine(
		t,
		applier,
		func(EvidenceRecord) error {
			evidenceCount++
			return nil
		},
	)
	preview, err := engine.Preview(
		"test.memory", "Change memory value", "transaction regression",
		json.RawMessage(`{"value":"after"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Status != "previewed" || len(preview.Plan) == 0 {
		t.Fatalf("invalid preview: %+v", preview)
	}
	applied, err := engine.Apply(preview.ID, "APPLY "+preview.ID)
	if err != nil {
		t.Fatal(err)
	}
	if applied.Status != "applied" || applier.value != "after" || evidenceCount != 1 {
		t.Fatalf("invalid applied state: %+v value=%s evidence=%d", applied, applier.value, evidenceCount)
	}
	reversed, err := engine.Reverse(preview.ID, "REVERSE "+preview.ID)
	if err != nil {
		t.Fatal(err)
	}
	if reversed.Status != "reversed" || applier.value != "before" || evidenceCount != 2 {
		t.Fatalf("invalid reversed state: %+v value=%s evidence=%d", reversed, applier.value, evidenceCount)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) == "" || json.Valid(raw) && !containsEncryptedSchema(raw) {
		t.Fatal("transaction history is not an encrypted envelope")
	}
	reloaded, err := NewTransactionEngine(path, storage, func(EvidenceRecord) error { return nil }, applier)
	if err != nil {
		t.Fatal(err)
	}
	status := reloaded.Status(10)
	if !status.Healthy || status.Count != 1 || status.Transactions[0].Status != "reversed" {
		t.Fatalf("invalid reloaded status: %+v", status)
	}
}

func containsEncryptedSchema(raw []byte) bool {
	var envelope encryptedStorageEnvelope
	return json.Unmarshal(raw, &envelope) == nil && envelope.Schema == encryptedStorageSchema
}

func TestTransactionFailsClosedWhenEvidenceUnavailable(t *testing.T) {
	t.Parallel()
	applier := &memoryTransactionApplier{value: "before"}
	engine, _, _ := newTestTransactionEngine(
		t,
		applier,
		func(EvidenceRecord) error { return errors.New("evidence offline") },
	)
	preview, err := engine.Preview(
		"test.memory", "Change memory value", "evidence regression",
		json.RawMessage(`{"value":"after"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Apply(preview.ID, "APPLY "+preview.ID); err == nil {
		t.Fatal("apply unexpectedly succeeded without mandatory evidence")
	}
	if applier.value != "before" || engine.Status(10).Transactions[0].Status != "previewed" {
		t.Fatal("mutation occurred despite evidence failure")
	}
}

func TestAppliedTransactionReconcilesAfterRestartAndDetectsRuntimeDrift(t *testing.T) {
	t.Parallel()
	applier := &memoryTransactionApplier{value: "before"}
	engine, path, storage := newTestTransactionEngine(
		t, applier, func(EvidenceRecord) error { return nil },
	)
	preview, err := engine.Preview(
		"test.memory", "Persistent memory value", "startup reconciliation",
		json.RawMessage(`{"value":"after"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Apply(preview.ID, "APPLY "+preview.ID); err != nil {
		t.Fatal(err)
	}
	applier.value = "before"
	reloaded, err := NewTransactionEngine(
		path, storage, func(EvidenceRecord) error { return nil }, applier,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := reloaded.ReconcileApplied(); err != nil {
		t.Fatal(err)
	}
	if applier.value != "after" || !reloaded.Status(10).Healthy {
		t.Fatalf("startup reconciliation failed: value=%s status=%+v", applier.value, reloaded.Status(10))
	}
	applier.value = "external-drift"
	if err := reloaded.VerifyApplied(); err == nil {
		t.Fatal("runtime drift unexpectedly verified")
	}
	status := reloaded.Status(10)
	if !status.RecoveryRequired || status.Transactions[0].FailureStage != "runtime_drift" {
		t.Fatalf("runtime drift did not fail closed: %+v", status)
	}
}
