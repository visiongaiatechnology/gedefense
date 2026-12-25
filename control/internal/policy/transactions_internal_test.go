// STATUS: DIAMANT VGT SUPREME
package policy

// Wave 2B: transaction-engine tests that exercise store-internal state
// (records, integrity marker, preview digest, transactionStore fixture and the
// persisted "applying" interruption). They keep the original assertions; only
// the package, the Layer-1 secguard/evidence imports and the secguard storage
// type names are adapted.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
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
	evidence func(evidence.Record) error,
) (*TransactionEngine, string, *secguard.StorageCipher) {
	t.Helper()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "storage.key")
	if err := os.WriteFile(keyPath, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	storage, err := secguard.NewStorageCipher(keyPath, "transaction-test")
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
func TestTransactionInterruptedApplyRequiresRecovery(t *testing.T) {
	t.Parallel()
	applier := &memoryTransactionApplier{value: "before"}
	engine, path, storage := newTestTransactionEngine(
		t, applier, func(evidence.Record) error { return nil },
	)
	preview, err := engine.Preview(
		"test.memory", "Change memory value", "recovery regression",
		json.RawMessage(`{"value":"after"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	engine.mu.Lock()
	engine.records[0].Status = "applying"
	if err := engine.persistLocked(); err != nil {
		engine.mu.Unlock()
		t.Fatal(err)
	}
	engine.mu.Unlock()

	reloaded, err := NewTransactionEngine(
		path, storage, func(evidence.Record) error { return nil }, applier,
	)
	if err != nil {
		t.Fatal(err)
	}
	status := reloaded.Status(10)
	if !status.RecoveryRequired || status.Transactions[0].Status != "recovery_required" {
		t.Fatalf("interrupted transaction not quarantined: %+v", status)
	}
	if _, err := reloaded.Preview(
		"test.memory", "Another change", "must remain blocked",
		json.RawMessage(`{"value":"other"}`),
	); err == nil {
		t.Fatal("new preview accepted while recovery is required")
	}
	if _, err := reloaded.Reverse(preview.ID, "REVERSE "+preview.ID); err != nil {
		t.Fatal(err)
	}
}

// TestTransactionStoreRefusesUnauthenticatedLegacyPlaintext pins the FIND-015 follow-up decision
// for the transaction store: it carries no independent payload authentication - PreviewHash is an
// unkeyed SHA-256 digest that any writer can recompute, not a MAC - so a plaintext legacy history
// has no authenticity anchor besides the storage envelope it lacks. The strict Decrypt therefore
// stays and DecryptForMigration is not used; adopting plaintext would accept forged transaction
// records, the silent downgrade FIND-015 closed. Structurally valid plaintext (with a matching
// PreviewHash, to prove that digest is not authentication) must be refused hard.
func TestTransactionStoreRefusesUnauthenticatedLegacyPlaintext(t *testing.T) {
	t.Parallel()
	applier := &memoryTransactionApplier{value: "before"}
	_, path, storage := newTestTransactionEngine(
		t, applier, func(evidence.Record) error { return nil },
	)
	plan := json.RawMessage(`{"value":"legacy-forged"}`)
	before := json.RawMessage(`{"value":"before"}`)
	legacy := transactionStore{
		Schema: transactionSchema, Revision: 7,
		Records: []SecurityTransaction{{
			ID: "TX-0123456789abcdef", Type: "test.memory",
			Summary: "Legacy preview", Reason: "legacy plaintext fixture",
			Status: "previewed", CreatedAt: time.Unix(1_700_000_000, 0).UTC(),
			Plan: plan, Before: before,
			PreviewHash: transactionPreviewHash("test.memory", plan, before),
		}},
	}
	legacyRaw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, legacyRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	engine, err := NewTransactionEngine(path, storage, func(evidence.Record) error { return nil }, applier)
	if err != nil {
		t.Fatal(err)
	}
	if status := engine.Status(10); status.Healthy {
		t.Fatalf("an unauthenticated plaintext transaction history was accepted: %+v", status)
	}
	if engine.integrity == nil || !errors.Is(engine.integrity, secguard.ErrStoragePlaintext) {
		t.Fatalf("plaintext transaction history was not refused by the strict storage reader: %v", engine.integrity)
	}
	if !strings.Contains(engine.integrity.Error(), "unencrypted transaction history refused") {
		t.Fatalf("the refusal does not name the unauthenticated legacy document: %v", engine.integrity)
	}
	if _, err := engine.Preview(
		"test.memory", "Another change", "must remain blocked",
		json.RawMessage(`{"value":"after"}`),
	); err == nil {
		t.Fatal("a plaintext legacy transaction store accepted a new mutation")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, legacyRaw) {
		t.Fatal("the refused plaintext transaction history was rewritten instead of left alone")
	}
}

// TestDeferredReconcileStopsWhenRecoveryIsRequired pins the retry-stop contract: a
// store that already requires operator recovery must not keep the deferred retry
// loop alive (which would repeat the critical event every few seconds).
func TestDeferredReconcileStopsWhenRecoveryIsRequired(t *testing.T) {
	t.Parallel()
	applier := &memoryTransactionApplier{value: "before"}
	engine, _, _ := newTestTransactionEngine(t, applier, func(evidence.Record) error { return nil })
	preview, err := engine.Preview(
		"test.memory", "Persistent memory value", "retry stop contract",
		json.RawMessage(`{"value":"after"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Apply(preview.ID, "APPLY "+preview.ID); err != nil {
		t.Fatal(err)
	}
	engine.SetVerificationGate(func() error { return errors.New("core IPC is offline") })
	if err := engine.ReconcileApplied(); err == nil {
		t.Fatal("an offline core did not defer")
	}
	if !engine.ReconcileDeferred() {
		t.Fatal("the deferral was not recorded")
	}
	// The store itself now needs recovery (an interrupted earlier write).
	engine.mu.Lock()
	engine.records[0].Status = "recovery_required"
	engine.records[0].FailureStage = "interrupted"
	engine.mu.Unlock()
	if err := engine.ReconcileApplied(); err == nil {
		t.Fatal("a recovery-required store reconciled successfully")
	}
	if engine.ReconcileDeferred() {
		t.Fatal("the deferred retry survived a recovery-required store")
	}
}

// TestTransactionStoreTamperedCiphertextFailsClosed covers the other half of the fail-closed
// contract: a store that is an envelope but whose authenticated bytes were modified must be
// rejected by the AES-GCM tag, and the engine must block new mutations until an operator heals it.
func TestTransactionStoreTamperedCiphertextFailsClosed(t *testing.T) {
	t.Parallel()
	applier := &memoryTransactionApplier{value: "before"}
	engine, path, storage := newTestTransactionEngine(
		t, applier, func(evidence.Record) error { return nil },
	)
	if _, err := engine.Preview(
		"test.memory", "Change memory value", "tamper regression",
		json.RawMessage(`{"value":"after"}`),
	); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var envelope secguard.EncryptedStorageEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatalf("persisted transaction store is not an envelope: %v", err)
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(envelope.Ciphertext)
	if err != nil || len(ciphertext) == 0 {
		t.Fatalf("persisted transaction store ciphertext is malformed: %v", err)
	}
	ciphertext[0] ^= 0x01
	envelope.Ciphertext = base64.RawURLEncoding.EncodeToString(ciphertext)
	tampered, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}

	reloaded, err := NewTransactionEngine(path, storage, func(evidence.Record) error { return nil }, applier)
	if err != nil {
		t.Fatal(err)
	}
	if status := reloaded.Status(10); status.Healthy {
		t.Fatalf("tampered transaction history was accepted: %+v", status)
	}
	if reloaded.integrity == nil || !strings.Contains(reloaded.integrity.Error(), "authentication") {
		t.Fatalf("tampered transaction history failed with the wrong error: %v", reloaded.integrity)
	}
	if _, err := reloaded.Preview(
		"test.memory", "Another change", "must remain blocked",
		json.RawMessage(`{"value":"other"}`),
	); err == nil {
		t.Fatal("a tampered transaction store accepted a new mutation")
	}
}
