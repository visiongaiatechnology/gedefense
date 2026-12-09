// STATUS: DIAMANT VGT SUPREME
package main

// AP 4 startup_reconcile contract tests: the applied-transaction comparison runs
// only against a live privileged-core IPC channel, a clean stack restart must not
// reclassify an applied transaction, and a genuine inconsistency still fails
// closed. The core is a stateful fake whose "IPC channel" can be switched offline,
// so the ordering/state contract is pinned without a privileged host.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// startupReconcileSysctlCore is a SysctlCore whose IPC channel can be taken
// offline the way a core restart does it: every command then fails at transport
// level instead of returning a state.
type startupReconcileSysctlCore struct {
	online     bool
	values     map[string]string
	persistent string
}

func (c *startupReconcileSysctlCore) requireOnline() error {
	if !c.online {
		return errors.New("core IPC socket is not answering: connection refused")
	}
	return nil
}

func (c *startupReconcileSysctlCore) SysctlGet(key string) (string, error) {
	if err := c.requireOnline(); err != nil {
		return "", err
	}
	value, exists := c.values[key]
	if !exists {
		return "", errors.New("missing sysctl")
	}
	return value, nil
}

func (c *startupReconcileSysctlCore) SysctlCompareSet(key, expected, desired string) error {
	if err := c.requireOnline(); err != nil {
		return err
	}
	if c.values[key] != expected {
		return errors.New("compare-set mismatch")
	}
	c.values[key] = desired
	return nil
}

func (c *startupReconcileSysctlCore) HardeningProfileState() (string, error) {
	if err := c.requireOnline(); err != nil {
		return "", err
	}
	if !validHardeningState(c.persistent) {
		return "", errors.New("invalid persistent test state")
	}
	return c.persistent, nil
}

func (c *startupReconcileSysctlCore) HardeningProfileCompareSet(expected, desired string) error {
	if err := c.requireOnline(); err != nil {
		return err
	}
	if c.persistent != expected {
		return errors.New("persistent compare-set mismatch")
	}
	c.persistent = desired
	return nil
}

// startupReconcileFixture builds one encrypted store plus the wiring the
// composition in main_wire.go installs: a verification gate that mirrors the core
// IPC liveness, exactly like coreTransactionVerificationGate does.
func startupReconcileFixture(t *testing.T, core *startupReconcileSysctlCore) (*TransactionEngine, *SysctlTransactionApplier, string, *StorageCipher) {
	t.Helper()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "storage.key")
	if err := os.WriteFile(keyPath, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	storage, err := NewStorageCipher(keyPath, "startup-reconcile-test")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "transactions.enc")
	engine, applier := startupReconcileEngine(t, path, storage, core, func(EvidenceRecord) error { return nil })
	return engine, applier, path, storage
}

func startupReconcileEngine(t *testing.T, path string, storage *StorageCipher, core *startupReconcileSysctlCore, evidence func(EvidenceRecord) error) (*TransactionEngine, *SysctlTransactionApplier) {
	t.Helper()
	applier := NewSysctlTransactionApplier(core)
	engine, err := NewTransactionEngine(path, storage, evidence, applier)
	if err != nil {
		t.Fatal(err)
	}
	engine.SetVerificationGate(func() error {
		if core.online {
			return nil
		}
		return errors.New("privileged core IPC is unavailable: connection refused")
	})
	return engine, applier
}

// applySysctlProfile drives one real transaction through preview/apply so the
// persisted store carries an authentic applied record.
func applySysctlProfile(t *testing.T, engine *TransactionEngine, applier *SysctlTransactionApplier) string {
	t.Helper()
	profile := applier.profiles["linux-server-balanced"]
	if len(profile.Values) == 0 {
		t.Fatal("compiled-in balanced profile is missing")
	}
	preview, err := engine.Preview(
		"hardening.sysctl-profile",
		"Apply balanced hardening profile",
		"startup reconcile regression",
		json.RawMessage(`{"profile":"linux-server-balanced"}`),
	)
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	applied, err := engine.Apply(preview.ID, "APPLY "+preview.ID)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if applied.Status != "applied" {
		t.Fatalf("transaction did not reach applied: %+v", applied)
	}
	return preview.ID
}

// TestCleanRestartDoesNotReclassifyAppliedTransactions is the AP 4 regression: the
// core+control restart must not mark an applied hardening.sysctl-profile as
// recovery_required. While the core channel is offline the comparison is deferred;
// once it answers, the unchanged applied state verifies without any rewrite.
func TestCleanRestartDoesNotReclassifyAppliedTransactions(t *testing.T) {
	t.Parallel()
	core := &startupReconcileSysctlCore{online: true, values: map[string]string{}, persistent: "absent"}
	engine, applier, path, storage := startupReconcileFixture(t, core)
	for key := range applier.profiles["linux-server-balanced"].Values {
		core.values[key] = "0"
	}
	applySysctlProfile(t, engine, applier)

	// Clean stack restart: control starts again while the core has not answered yet.
	// The applied state itself is still in the core/kernel.
	evidence := 0
	reloaded, reloadedApplier := startupReconcileEngine(t, path, storage, core, func(EvidenceRecord) error {
		evidence++
		return nil
	})
	if len(reloadedApplier.profiles) == 0 {
		t.Fatal("reloaded applier lost its profile catalogue")
	}
	core.online = false
	err := reloaded.ReconcileApplied()
	if _, deferred := transactionVerificationDeferred(err); !deferred {
		t.Fatalf("an offline core was not reported as a deferred comparison: %v", err)
	}
	status := reloaded.Status(10)
	if !status.Healthy || status.RecoveryRequired || !status.ReconcileDeferred {
		t.Fatalf("an offline core reclassified the applied transaction: %+v", status)
	}
	if status.Transactions[0].Status != "applied" || status.Transactions[0].FailureStage != "" {
		t.Fatalf("the applied transaction was mutated while the core was offline: %+v", status.Transactions[0])
	}
	if evidence != 0 {
		t.Fatalf("a deferred comparison wrote evidence: %d", evidence)
	}

	// The core answers again: the comparison runs, verifies the unchanged state and
	// closes the deferral without re-applying anything (no evidence, no rewrite).
	core.online = true
	if err := reloaded.ReconcileApplied(); err != nil {
		t.Fatalf("reconcile after the core came back failed: %v", err)
	}
	status = reloaded.Status(10)
	if status.ReconcileDeferred || status.ReconcileDeferredReason != "" {
		t.Fatalf("the deferral was not cleared: %+v", status)
	}
	if !status.Healthy || status.RecoveryRequired {
		t.Fatalf("a verified applied transaction is not healthy: %+v", status)
	}
	if status.Transactions[0].Status != "applied" {
		t.Fatalf("the applied transaction changed status after verification: %+v", status.Transactions[0])
	}
	if evidence != 0 {
		t.Fatalf("a clean restart rewrote an already applied transaction: %d evidence record(s)", evidence)
	}
}

// TestStartupReconcileStillFailsClosedForRealDrift pins the other half: a genuine
// inconsistency (the kernel no longer holds the applied profile) is still detected
// and quarantined, even when it is discovered during the startup reconcile.
func TestStartupReconcileStillFailsClosedForRealDrift(t *testing.T) {
	t.Parallel()
	core := &startupReconcileSysctlCore{online: true, values: map[string]string{}, persistent: "absent"}
	engine, applier, path, storage := startupReconcileFixture(t, core)
	profile := applier.profiles["linux-server-balanced"]
	for key := range profile.Values {
		core.values[key] = "0"
	}
	applySysctlProfile(t, engine, applier)

	// External drift between the restart and the reconciliation: one key no longer
	// holds the recorded value and is not the recorded pre-state either.
	tamperedKey := sortedJSONMapKeys(profile.Values)[0]
	core.values[tamperedKey] = "tampered"
	reloaded, _ := startupReconcileEngine(t, path, storage, core, func(EvidenceRecord) error { return nil })
	if err := reloaded.ReconcileApplied(); err == nil {
		t.Fatal("a drifted applied transaction passed the startup reconcile")
	}
	status := reloaded.Status(10)
	if !status.RecoveryRequired || status.Healthy || status.ReconcileDeferred {
		t.Fatalf("drift did not fail closed: %+v", status)
	}
	if status.Transactions[0].Status != "recovery_required" || status.Transactions[0].FailureStage != "startup_reconcile" {
		t.Fatalf("drift was not quarantined as a startup_reconcile failure: %+v", status.Transactions[0])
	}
	// New mutations stay blocked until the operator handles the recovery.
	if _, err := reloaded.Preview(
		"hardening.sysctl-profile", "Another hardening change", "must stay blocked",
		json.RawMessage(`{"profile":"linux-server-balanced"}`),
	); err == nil {
		t.Fatal("a new transaction was accepted while recovery is required")
	}
}

// TestRuntimeDriftVerificationDefersWhileCoreOffline pins the periodic path: a
// core restart is not runtime drift. Only a comparison that actually ran against
// the live core may quarantine an applied transaction.
func TestRuntimeDriftVerificationDefersWhileCoreOffline(t *testing.T) {
	t.Parallel()
	core := &startupReconcileSysctlCore{online: true, values: map[string]string{}, persistent: "absent"}
	engine, applier, path, storage := startupReconcileFixture(t, core)
	for key := range applier.profiles["linux-server-balanced"].Values {
		core.values[key] = "0"
	}
	applySysctlProfile(t, engine, applier)

	reloaded, _ := startupReconcileEngine(t, path, storage, core, func(EvidenceRecord) error { return nil })
	core.online = false
	if err := reloaded.VerifyApplied(); err == nil {
		t.Fatal("an offline core verified as if the state was compared")
	} else if _, deferred := transactionVerificationDeferred(err); !deferred {
		t.Fatalf("an offline core was reported as drift instead of a deferred comparison: %v", err)
	}
	status := reloaded.Status(10)
	if !status.Healthy || status.RecoveryRequired {
		t.Fatalf("a transport outage quarantined an applied transaction: %+v", status)
	}

	// The core answers again and the state really drifted: fail closed.
	core.online = true
	core.values[sortedJSONMapKeys(applier.profiles["linux-server-balanced"].Values)[0]] = "tampered"
	if err := reloaded.VerifyApplied(); err == nil {
		t.Fatal("real runtime drift was not detected")
	}
	status = reloaded.Status(10)
	if !status.RecoveryRequired || status.Transactions[0].FailureStage != "runtime_drift" {
		t.Fatalf("runtime drift did not fail closed: %+v", status)
	}
}

// TestStartupReconcileEventContract pins the operator-visible classification: a
// deferred comparison is a warning, a real inconsistency stays critical.
func TestStartupReconcileEventContract(t *testing.T) {
	t.Parallel()
	applier := &memoryTransactionApplier{value: "before"}
	engine, _, _ := newTestTransactionEngine(t, applier, func(EvidenceRecord) error { return nil })
	preview, err := engine.Preview(
		"test.memory", "Persistent memory value", "event contract",
		json.RawMessage(`{"value":"after"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Apply(preview.ID, "APPLY "+preview.ID); err != nil {
		t.Fatal(err)
	}

	state := NewState("test", defaultConfig())
	engine.SetVerificationGate(func() error { return errors.New("core IPC is offline") })
	reconcileStartupTransactions(state, engine)
	events := state.Snapshot().Events
	if !hasTransactionEventOfKind(events, "transaction.reconcile_deferred") {
		t.Fatalf("a deferred comparison was not reported: %+v", events)
	}
	if hasTransactionEventOfKind(events, "transaction.recovery_required") {
		t.Fatal("a deferred comparison was misreported as recovery_required")
	}
	status := engine.Status(10)
	if !status.ReconcileDeferred || status.RecoveryRequired {
		t.Fatalf("deferred status is wrong: %+v", status)
	}

	// A real failed re-apply during the startup reconcile stays critical.
	failingState := NewState("test", defaultConfig())
	applier.value = "drift"
	applier.failApply = true
	engine.SetVerificationGate(nil)
	reconcileStartupTransactions(failingState, engine)
	if !hasTransactionEventOfKind(failingState.Snapshot().Events, "transaction.recovery_required") {
		t.Fatal("a real failed reconcile was not reported as recovery_required")
	}
	if status := engine.Status(10); !status.RecoveryRequired {
		t.Fatalf("a failed reconcile did not leave a fail-closed status: %+v", status)
	}
}

func hasTransactionEventOfKind(events []Event, kind string) bool {
	for _, event := range events {
		if event.Kind == kind {
			return true
		}
	}
	return false
}

// TestDeferredReconcileStopsWhenRecoveryIsRequired pins the retry-stop contract: a
// store that already requires operator recovery must not keep the deferred retry
// loop alive (which would repeat the critical event every few seconds).
func TestDeferredReconcileStopsWhenRecoveryIsRequired(t *testing.T) {
	t.Parallel()
	applier := &memoryTransactionApplier{value: "before"}
	engine, _, _ := newTestTransactionEngine(t, applier, func(EvidenceRecord) error { return nil })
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

// TestSysctlProfileSourceMatchesPersistedRevision pins the persistent-profile
// alignment: a profile defined in the persisted Fabric revision is usable by the
// transaction engine without a restart, and the compiled-in seed catalogue is not
// the authority.
func TestSysctlProfileSourceMatchesPersistedRevision(t *testing.T) {
	t.Parallel()
	core := &startupReconcileSysctlCore{online: true, values: map[string]string{}, persistent: "absent"}
	applier := NewSysctlTransactionApplier(core)
	persisted := HardeningSysctlSettings{
		Profiles: []SysctlProfileSettings{
			{Name: "operator-custom-profile", Controls: []string{"kernel.aslr", "kernel.kptr"}},
		},
		DefaultProfile:     "operator-custom-profile",
		AllowAdHocControls: true,
	}
	applier.SetSettingsSource(func() HardeningSysctlSettings { return persisted })
	profile := persisted.Profiles[0]
	for _, control := range profile.Controls {
		for key := range sysctlControlDefinitions[control].Values {
			core.values[key] = "0"
		}
	}
	plan, before, err := applier.Preview(json.RawMessage(`{"profile":"operator-custom-profile"}`))
	if err != nil {
		t.Fatalf("a persisted custom profile was rejected without a restart: %v", err)
	}
	if _, err := applier.Apply(plan, before); err != nil {
		t.Fatalf("applying the persisted custom profile failed: %v", err)
	}
	if core.persistent != profile.Name {
		t.Fatalf("persistent profile state was not aligned: %q", core.persistent)
	}
	// A persisted catalogue that cannot be built fails closed instead of silently
	// falling back to the compiled-in seed.
	applier.SetSettingsSource(func() HardeningSysctlSettings {
		return HardeningSysctlSettings{Profiles: []SysctlProfileSettings{{Name: "broken", Controls: []string{"not-a-control"}}}}
	})
	if _, _, err := applier.Preview(json.RawMessage(`{"profile":"operator-custom-profile"}`)); err == nil {
		t.Fatal("an invalid persisted profile catalogue did not fail closed")
	} else if !strings.Contains(err.Error(), "profile catalogue") {
		t.Fatalf("the refusal does not name the catalogue: %v", err)
	}
}
