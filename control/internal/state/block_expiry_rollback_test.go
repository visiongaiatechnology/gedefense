package state

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
)

func TestReconcileExpiredNetworkBlocksRollsBackOnPolicyFailure(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	kineticEnforced := expiryTestBlock("blk-persist-kinetic", "203.0.113.30", "kinetic", true)
	manualEnforced := expiryTestBlock("blk-persist-manual", "203.0.113.31", "manual", true)
	kineticUnenforced := expiryTestBlock("blk-persist-unenforced", "203.0.113.32", "kinetic", false)

	fake := newExpiryFake(kineticEnforced, manualEnforced, kineticUnenforced)
	persistErr := errors.New("disk full")
	fake.persistErr = persistErr

	removed, err := ReconcileExpiredNetworkBlocks(now, fake.deps())
	if err == nil {
		t.Fatal("expected policy persistence failure")
	}
	if removed != nil {
		t.Fatalf("failed transaction must not report committed removals, got %+v", removed)
	}
	if !errors.Is(err, persistErr) {
		t.Fatalf("error %q does not wrap the persist error", err)
	}
	if err.Error() != "persist policy after block expiry: disk full" {
		t.Fatalf("error = %q, want only the policy failure (rollback succeeded)", err.Error())
	}

	// Every removed entry returns to userspace state; enforced ones are re-added
	// to the kernel, unenforced ones are not.
	assertExpiryStrings(t, "restored", expiryBlockIDs(fake.restored), kineticEnforced.ID, manualEnforced.ID, kineticUnenforced.ID)
	assertExpiryStrings(t, "kernel deletes", fake.deleted, kineticEnforced.Target, manualEnforced.Target)
	assertExpiryStrings(t, "kernel rollback adds", fake.added, kineticEnforced.Target, manualEnforced.Target)
	if fake.persistCalls != 1 {
		t.Fatalf("expected exactly one attempted persist, got %d", fake.persistCalls)
	}
	if len(fake.failSafeCalls) != 0 {
		t.Fatalf("successful rollback must not trigger FailSafe, got %v", fake.failSafeCalls)
	}
	if len(fake.records) != 0 || len(fake.kineticAdded) != 0 {
		t.Fatalf("rolled-back transaction must not write evidence or advance telemetry, records=%+v increments=%v",
			fake.records, fake.kineticAdded)
	}

	if len(fake.events) != 1 {
		t.Fatalf("expected only policy.persist_failed, got %+v", fake.events)
	}
	assertExpiryEvent(t, "persist_failed", fake.events[0], "critical", "policy.persist_failed", "policy",
		"Failed to persist signed policy after expiry; removed rules were restored", "")
	if !fake.events[0].Time.IsZero() {
		t.Fatalf("persist_failed event carries time %v; the State.AddEvent callback stamps it", fake.events[0].Time)
	}

	assertExpiryOrder(t, fake.order, []string{
		"expired",
		"delete:" + kineticEnforced.Target,
		"delete:" + manualEnforced.Target,
		"persist",
		"restore:" + kineticEnforced.Target,
		"add:" + kineticEnforced.Target,
		"restore:" + manualEnforced.Target,
		"add:" + manualEnforced.Target,
		"restore:" + kineticUnenforced.Target,
		"event:policy.persist_failed",
	})
}

func TestReconcileExpiredNetworkBlocksFailSafeOnRollbackFailure(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	first := expiryTestBlock("blk-rollback-1", "203.0.113.40", "kinetic", true)
	second := expiryTestBlock("blk-rollback-2", "203.0.113.41", "manual", true)

	fake := newExpiryFake(first, second)
	persistErr := errors.New("disk full")
	addErr := errors.New("kernel restore rejected")
	failSafeErr := errors.New("failsafe unavailable")
	fake.persistErr = persistErr
	fake.addErr = addErr
	fake.failSafeErr = failSafeErr

	removed, err := ReconcileExpiredNetworkBlocks(now, fake.deps())
	if err == nil {
		t.Fatal("expected persist + rollback failure")
	}
	if removed != nil {
		t.Fatalf("failed transaction must not report committed removals, got %+v", removed)
	}
	if !errors.Is(err, persistErr) || !errors.Is(err, addErr) {
		t.Fatalf("error %q must join the persist error and the kernel rollback error", err)
	}
	for _, want := range []string{
		"persist policy after block expiry: disk full",
		"restore enforced block " + first.Target + ": kernel restore rejected",
		"restore enforced block " + second.Target + ": kernel restore rejected",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not contain %q", err, want)
		}
	}

	assertExpiryStrings(t, "restored", expiryBlockIDs(fake.restored), first.ID, second.ID)
	assertExpiryStrings(t, "kernel deletes", fake.deleted, first.Target, second.Target)
	assertExpiryStrings(t, "kernel rollback adds", fake.added, first.Target, second.Target)
	assertExpiryStrings(t, "fail-safe reasons", fake.failSafeCalls, "expired block policy rollback failed")

	if len(fake.events) != 2 {
		t.Fatalf("expected policy.rollback_failed then policy.persist_failed, got %+v", fake.events)
	}
	wantRollbackErr := errors.Join(
		fmt.Errorf("restore enforced block %s: %w", first.Target, addErr),
		fmt.Errorf("restore enforced block %s: %w", second.Target, addErr),
	)
	wantMessage := errors.Join(wantRollbackErr, failSafeErr).Error()
	rollbackEvent := fake.events[0]
	assertExpiryEvent(t, "rollback_failed", rollbackEvent, "critical", "policy.rollback_failed", "policy", wantMessage, "")
	if !rollbackEvent.Time.IsZero() {
		t.Fatalf("rollback_failed event carries time %v; the State.AddEvent callback stamps it", rollbackEvent.Time)
	}
	assertExpiryEvent(t, "persist_failed", fake.events[1], "critical", "policy.persist_failed", "policy",
		"Failed to persist signed policy after expiry; removed rules were restored", "")

	assertExpiryOrder(t, fake.order, []string{
		"expired",
		"delete:" + first.Target,
		"delete:" + second.Target,
		"persist",
		"restore:" + first.Target,
		"add:" + first.Target,
		"restore:" + second.Target,
		"add:" + second.Target,
		"failsafe",
		"event:policy.rollback_failed",
		"event:policy.persist_failed",
	})
}

func TestReconcileExpiredNetworkBlocksFailSafeWhenRollbackKernelUnavailable(t *testing.T) {
	t.Parallel()

	block := expiryTestBlock("blk-rollback-nocore", "203.0.113.42", "kinetic", true)
	fake := newExpiryFake(block)
	fake.persistErr = errors.New("disk full")
	deps := fake.deps()
	// Kernel delete succeeded, but no re-add callback is available for rollback:
	// this models a partially wired/missing kernel core during rollback.
	deps.AddContainment = nil

	removed, err := ReconcileExpiredNetworkBlocks(time.Now().UTC(), deps)
	if err == nil {
		t.Fatal("expected rollback failure when the kernel core is unavailable")
	}
	if removed != nil {
		t.Fatalf("failed transaction must not report committed removals, got %+v", removed)
	}
	want := "restore enforced block " + block.Target + ": kernel core unavailable"
	if !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "persist policy after block expiry: disk full") {
		t.Fatalf("error = %q, want rollback error %q joined with persist error", err, want)
	}
	assertExpiryStrings(t, "restored", expiryBlockIDs(fake.restored), block.ID)
	assertExpiryStrings(t, "kernel deletes", fake.deleted, block.Target)
	assertExpiryStrings(t, "kernel rollback adds", fake.added)
	assertExpiryStrings(t, "fail-safe reasons", fake.failSafeCalls, "expired block policy rollback failed")

	rollbackEvents := expiryEventsOfKind(fake.events, "policy.rollback_failed")
	if len(rollbackEvents) != 1 {
		t.Fatalf("expected one policy.rollback_failed event, got %+v", fake.events)
	}
	if rollbackEvents[0].Severity != "critical" || rollbackEvents[0].Source != "policy" || !strings.Contains(rollbackEvents[0].Message, want) {
		t.Fatalf("policy.rollback_failed event = %+v, want message containing %q", rollbackEvents[0], want)
	}
	if persist := expiryEventsOfKind(fake.events, "policy.persist_failed"); len(persist) != 1 {
		t.Fatalf("expected one policy.persist_failed event, got %+v", fake.events)
	}
}

func TestReconcileExpiredNetworkBlocksRollbackFailureWithoutReleaseStillAudits(t *testing.T) {
	t.Parallel()

	block := expiryTestBlock("blk-rollback-norelease", "203.0.113.43", "kinetic", true)
	fake := newExpiryFake(block)
	fake.persistErr = errors.New("disk full")
	addErr := errors.New("kernel add failed")
	fake.addErr = addErr

	removed, err := ReconcileExpiredNetworkBlocks(time.Now().UTC(), fake.depsWithoutRelease())
	if err == nil {
		t.Fatal("expected persist + rollback failure without a release controller")
	}
	if removed != nil {
		t.Fatalf("failed transaction must not report committed removals, got %+v", removed)
	}
	if !errors.Is(err, addErr) || !strings.Contains(err.Error(), "persist policy after block expiry: disk full") {
		t.Fatalf("error = %q, want persist and rollback errors", err)
	}

	rollbackEvents := expiryEventsOfKind(fake.events, "policy.rollback_failed")
	if len(rollbackEvents) != 1 {
		t.Fatalf("expected one policy.rollback_failed event, got %+v", fake.events)
	}
	wantMessage := "restore enforced block " + block.Target + ": kernel add failed"
	if rollbackEvents[0].Message != wantMessage {
		t.Fatalf("rollback_failed message = %q, want %q (no fail-safe suffix when no controller is attached)", rollbackEvents[0].Message, wantMessage)
	}
	if persist := expiryEventsOfKind(fake.events, "policy.persist_failed"); len(persist) != 1 {
		t.Fatalf("expected one policy.persist_failed event, got %+v", fake.events)
	}
}

func TestReconcileExpiredNetworkBlocksKineticEvidenceFailureTriggersFailSafe(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 23, 22, 20, 0, 0, time.UTC)
	first := expiryTestBlock("blk-evidence-1", "203.0.113.50", "kinetic", true)
	second := expiryTestBlock("blk-evidence-2", "203.0.113.51", "kinetic", true)
	manual := expiryTestBlock("blk-evidence-manual", "203.0.113.52", "manual", true)

	fake := newExpiryFake(first, second, manual)
	evidenceErr := errors.New("ledger append failed")
	fake.evidenceErr[first.Target] = evidenceErr

	removed, err := ReconcileExpiredNetworkBlocks(now, fake.deps())
	if err == nil {
		t.Fatal("expected kinetic expiry evidence failure")
	}
	if !reflect.DeepEqual(removed, []contracts.PolicyBlock{first, second, manual}) {
		t.Fatalf("evidence failure must still return the committed removals, got %+v", removed)
	}
	wantErr := "record expiry evidence for " + first.Target + ": ledger append failed"
	if err.Error() != wantErr {
		t.Fatalf("error = %q, want %q", err.Error(), wantErr)
	}
	if !errors.Is(err, evidenceErr) {
		t.Fatalf("error %q does not wrap the evidence error", err)
	}

	assertExpiryStrings(t, "restored", expiryBlockIDs(fake.restored))
	assertExpiryStrings(t, "kernel deletes", fake.deleted, first.Target, second.Target, manual.Target)
	assertExpiryStrings(t, "kernel rollback adds", fake.added)
	if fake.persistCalls != 1 {
		t.Fatalf("expected exactly one policy persist, got %d", fake.persistCalls)
	}
	assertExpiryStrings(t, "fail-safe reasons", fake.failSafeCalls, "kinetic expiry evidence recording failed")
	assertExpiryUint64s(t, "kinetic expired increments", fake.kineticAdded, 2)

	wantEvidenceTargets := []string{first.Target, second.Target}
	if len(fake.records) != len(wantEvidenceTargets) {
		t.Fatalf("expected evidence attempts for both kinetic blocks, got %+v", fake.records)
	}
	for i, record := range fake.records {
		if record.Target != wantEvidenceTargets[i] || record.ID != fmt.Sprintf("expiry-evidence-%d", i+1) || record.Kind != "kinetic_rollback" {
			t.Fatalf("record[%d] = %+v, want kinetic_rollback for %s", i, record, wantEvidenceTargets[i])
		}
	}

	if got := expiryEventKinds(fake.events); !reflect.DeepEqual(got, []string{
		"block.expired", "block.expired", "block.expired", "kinetic.expiry_evidence_failed",
	}) {
		t.Fatalf("event kinds = %v", got)
	}
	for i, block := range []contracts.PolicyBlock{first, second, manual} {
		if !fake.events[i].Time.Equal(now.UTC()) || fake.events[i].Target != block.Target {
			t.Fatalf("block.expired[%d] = %+v, want target %s at %v", i, fake.events[i], block.Target, now.UTC())
		}
	}
	failure := fake.events[3]
	if failure.Severity != "critical" || failure.Source != "kinetic_response_engine" || failure.Message != wantErr || failure.Target != "" {
		t.Fatalf("kinetic.expiry_evidence_failed event = %+v, want critical message %q", failure, wantErr)
	}
	if !failure.Time.IsZero() {
		t.Fatalf("evidence-failed event carries time %v; the State.AddEvent callback stamps it", failure.Time)
	}

	assertExpiryOrder(t, fake.order, []string{
		"expired",
		"delete:" + first.Target,
		"delete:" + second.Target,
		"delete:" + manual.Target,
		"persist",
		"event:block.expired",
		"newid",
		"evidence:" + first.Target,
		"event:block.expired",
		"newid",
		"evidence:" + second.Target,
		"event:block.expired",
		"kinetic_expired",
		"event:kinetic.expiry_evidence_failed",
		"failsafe",
	})
}

func TestReconcileExpiredNetworkBlocksEvidenceFailureWithoutReleaseStillAudits(t *testing.T) {
	t.Parallel()

	block := expiryTestBlock("blk-evidence-norelease", "203.0.113.53", "kinetic", true)
	fake := newExpiryFake(block)
	evidenceErr := errors.New("ledger append failed")
	fake.evidenceErr[block.Target] = evidenceErr

	removed, err := ReconcileExpiredNetworkBlocks(time.Now().UTC(), fake.depsWithoutRelease())
	if err == nil {
		t.Fatal("expected kinetic expiry evidence failure")
	}
	if !reflect.DeepEqual(removed, []contracts.PolicyBlock{block}) {
		t.Fatalf("evidence failure must still return committed removals, got %+v", removed)
	}
	if !errors.Is(err, evidenceErr) {
		t.Fatalf("error %q does not wrap the evidence error", err)
	}
	if len(fake.failSafeCalls) != 0 {
		t.Fatalf("no release controller attached, got fail-safe calls %v", fake.failSafeCalls)
	}
	assertExpiryStrings(t, "event kinds", expiryEventKinds(fake.events), "block.expired", "kinetic.expiry_evidence_failed")
	assertExpiryUint64s(t, "kinetic expired increments", fake.kineticAdded, 1)
}

func TestReconcileExpiredNetworkBlocksCommitsRemainingCandidatesWhenOneDeleteIsDeferred(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	committedEnforced := expiryTestBlock("blk-mixed-1", "203.0.113.60", "kinetic", true)
	deferred := expiryTestBlock("blk-mixed-2", "203.0.113.61", "kinetic", true)
	committedUnenforced := expiryTestBlock("blk-mixed-3", "203.0.113.62", "kinetic", false)

	fake := newExpiryFake(committedEnforced, deferred, committedUnenforced)
	deleteErr := errors.New("kernel busy")
	fake.deleteErrs[deferred.Target] = deleteErr

	removed, err := ReconcileExpiredNetworkBlocks(now, fake.deps())
	if err == nil {
		t.Fatal("expected deferred delete error alongside committed removals")
	}
	if !reflect.DeepEqual(removed, []contracts.PolicyBlock{committedEnforced, committedUnenforced}) {
		t.Fatalf("unexpected removed blocks: %+v", removed)
	}
	if !errors.Is(err, deleteErr) {
		t.Fatalf("error %q does not wrap the deferred delete error", err)
	}
	if err.Error() != "delete expired block "+deferred.Target+": kernel busy" {
		t.Fatalf("error = %q, want only the deferred kernel error", err.Error())
	}

	assertExpiryStrings(t, "restored", expiryBlockIDs(fake.restored), deferred.ID)
	assertExpiryStrings(t, "kernel deletes", fake.deleted, committedEnforced.Target, deferred.Target)
	assertExpiryStrings(t, "kernel rollback adds", fake.added)
	if fake.persistCalls != 1 {
		t.Fatalf("expected exactly one policy persist for the remaining candidates, got %d", fake.persistCalls)
	}
	if len(fake.failSafeCalls) != 0 {
		t.Fatalf("partial commit with deferred candidate must not trigger FailSafe, got %v", fake.failSafeCalls)
	}
	assertExpiryStrings(t, "event kinds", expiryEventKinds(fake.events),
		"block.expiry_deferred", "block.expired", "block.expired")
	assertExpiryEvent(t, "deferred", fake.events[0], "warning", "block.expiry_deferred", "policy",
		"Kernel core rejected expired rule removal; signed policy retained the rule", deferred.Target)
	assertExpiryEvent(t, "committed", fake.events[1], "info", "block.expired", "policy", "Temporary block expired", committedEnforced.Target)
	assertExpiryEvent(t, "committed-unenforced", fake.events[2], "info", "block.expired", "policy", "Temporary block expired", committedUnenforced.Target)

	if len(fake.records) != 2 || fake.records[0].Target != committedEnforced.Target || fake.records[1].Target != committedUnenforced.Target {
		t.Fatalf("expected evidence only for the two committed kinetic blocks, got %+v", fake.records)
	}
	assertExpiryUint64s(t, "kinetic expired increments", fake.kineticAdded, 2)

	assertExpiryOrder(t, fake.order, []string{
		"expired",
		"delete:" + committedEnforced.Target,
		"delete:" + deferred.Target,
		"restore:" + deferred.Target,
		"event:block.expiry_deferred",
		"persist",
		"event:block.expired",
		"newid",
		"evidence:" + committedEnforced.Target,
		"event:block.expired",
		"newid",
		"evidence:" + committedUnenforced.Target,
		"kinetic_expired",
	})
}

func TestReconcileExpiredNetworkBlocksNoCandidatesIsNoop(t *testing.T) {
	t.Parallel()

	fake := newExpiryFake()
	removed, err := ReconcileExpiredNetworkBlocks(time.Now().UTC(), fake.deps())
	if err != nil {
		t.Fatalf("no-candidate transaction failed: %v", err)
	}
	if removed != nil {
		t.Fatalf("expected nil removals for no candidates, got %+v", removed)
	}
	assertExpiryOrder(t, fake.order, []string{"expired"})
	if fake.persistCalls != 0 || len(fake.events) != 0 || len(fake.records) != 0 || len(fake.deleted) != 0 || len(fake.restored) != 0 {
		t.Fatalf("no-candidate transaction must not touch any collaborator: %+v", fake)
	}
}

func TestReconcileExpiredNetworkBlocksRejectsMissingRequiredCallbacks(t *testing.T) {
	t.Parallel()

	block := expiryTestBlock("blk-missing-deps", "203.0.113.70", "kinetic", true)
	required := []struct {
		name  string
		clear func(*ExpiryDeps)
	}{
		{"Expired", func(d *ExpiryDeps) { d.Expired = nil }},
		{"RestoreBlock", func(d *ExpiryDeps) { d.RestoreBlock = nil }},
		{"AddEvent", func(d *ExpiryDeps) { d.AddEvent = nil }},
		{"RecordEvidence", func(d *ExpiryDeps) { d.RecordEvidence = nil }},
		{"AddKineticExpired", func(d *ExpiryDeps) { d.AddKineticExpired = nil }},
		{"PersistPolicy", func(d *ExpiryDeps) { d.PersistPolicy = nil }},
		{"NewID", func(d *ExpiryDeps) { d.NewID = nil }},
	}
	for _, tc := range required {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fake := newExpiryFake(block)
			deps := fake.deps()
			tc.clear(&deps)

			removed, err := ReconcileExpiredNetworkBlocks(time.Now().UTC(), deps)
			if err == nil {
				t.Fatalf("expected missing %s callback to fail closed", tc.name)
			}
			if removed != nil {
				t.Fatalf("expected nil removals on validation failure, got %+v", removed)
			}
			if !strings.Contains(err.Error(), "network block expiry requires callbacks:") || !strings.Contains(err.Error(), tc.name) {
				t.Fatalf("error = %q, want missing callback %q", err, tc.name)
			}
			if len(fake.order) != 0 {
				t.Fatalf("no callback may run before dependency validation, got %v", fake.order)
			}
		})
	}
}

func TestExpiryDepsValidateListsEveryMissingCallback(t *testing.T) {
	t.Parallel()

	err := (ExpiryDeps{}).validate()
	if err == nil {
		t.Fatal("expected empty ExpiryDeps to fail validation")
	}
	for _, name := range []string{"Expired", "RestoreBlock", "AddEvent", "RecordEvidence", "AddKineticExpired", "PersistPolicy", "NewID"} {
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("validation error %q does not name missing callback %q", err, name)
		}
	}
	// Kernel containment and the release fail-safe have documented absent
	// semantics and are the only callbacks allowed to stay nil.
	if strings.Contains(err.Error(), "DeleteContainment") || strings.Contains(err.Error(), "AddContainment") || strings.Contains(err.Error(), "FailSafe") {
		t.Fatalf("optional callbacks must not be reported as required: %q", err)
	}
}
