package state

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
)

func expiryTestBlock(id, target, source string, enforced bool) contracts.PolicyBlock {
	return contracts.PolicyBlock{
		ID:        id,
		Target:    target,
		Reason:    "expiry test",
		Source:    source,
		CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		ExpiresAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC),
		Enforced:  enforced,
	}
}

// expiryFake is an in-memory stand-in for the root collaborators wired into
// ExpiryDeps: State (Expired/RestoreBlock/AddEvent/RecordEvidence/telemetry),
// kernel containment, signed-policy persistence, release fail-safe and the
// evidence identifier source. It records every callback invocation, in order,
// so the tests pin both the transaction outcome and its sequencing.
type expiryFake struct {
	candidates []contracts.PolicyBlock

	events        []Event
	records       []evidence.Record
	restored      []contracts.PolicyBlock
	deleted       []string
	added         []string
	kineticAdded  []uint64
	failSafeCalls []string
	order         []string

	expiredAt    time.Time
	persistCalls int
	nextID       int

	deleteErrs  map[string]error
	addErr      error
	persistErr  error
	failSafeErr error
	evidenceErr map[string]error
}

func newExpiryFake(candidates ...contracts.PolicyBlock) *expiryFake {
	return &expiryFake{
		candidates:  append([]contracts.PolicyBlock(nil), candidates...),
		deleteErrs:  make(map[string]error),
		evidenceErr: make(map[string]error),
	}
}

func (f *expiryFake) deps() ExpiryDeps {
	return ExpiryDeps{
		Expired: func(now time.Time) []contracts.PolicyBlock {
			f.expiredAt = now
			f.order = append(f.order, "expired")
			return f.candidates
		},
		RestoreBlock: func(block contracts.PolicyBlock) {
			f.order = append(f.order, "restore:"+block.Target)
			f.restored = append(f.restored, block)
		},
		AddEvent: func(event Event) {
			f.order = append(f.order, "event:"+event.Kind)
			f.events = append(f.events, event)
		},
		RecordEvidence: func(record evidence.Record) error {
			f.order = append(f.order, "evidence:"+record.Target)
			f.records = append(f.records, record)
			return f.evidenceErr[record.Target]
		},
		AddKineticExpired: func(n uint64) {
			f.order = append(f.order, "kinetic_expired")
			f.kineticAdded = append(f.kineticAdded, n)
		},
		DeleteContainment: func(target string) error {
			f.order = append(f.order, "delete:"+target)
			f.deleted = append(f.deleted, target)
			return f.deleteErrs[target]
		},
		AddContainment: func(target string) error {
			f.order = append(f.order, "add:"+target)
			f.added = append(f.added, target)
			return f.addErr
		},
		PersistPolicy: func() error {
			f.order = append(f.order, "persist")
			f.persistCalls++
			return f.persistErr
		},
		FailSafe: func(reason string) error {
			f.order = append(f.order, "failsafe")
			f.failSafeCalls = append(f.failSafeCalls, reason)
			return f.failSafeErr
		},
		NewID: func() string {
			f.order = append(f.order, "newid")
			f.nextID++
			return fmt.Sprintf("expiry-evidence-%d", f.nextID)
		},
	}
}

// depsWithoutKernel models a nil networkBlockCore in the root composition: both
// containment callbacks are absent, which means "kernel core unavailable".
func (f *expiryFake) depsWithoutKernel() ExpiryDeps {
	deps := f.deps()
	deps.DeleteContainment = nil
	deps.AddContainment = nil
	return deps
}

// depsWithoutRelease models a nil *ReleaseController in the root composition:
// there is no fail-safe sink to call, but the audit events must still appear.
func (f *expiryFake) depsWithoutRelease() ExpiryDeps {
	deps := f.deps()
	deps.FailSafe = nil
	return deps
}

func expiryBlockIDs(blocks []contracts.PolicyBlock) []string {
	if len(blocks) == 0 {
		return nil
	}
	ids := make([]string, 0, len(blocks))
	for _, block := range blocks {
		ids = append(ids, block.ID)
	}
	return ids
}

func expiryEventKinds(events []Event) []string {
	if len(events) == 0 {
		return nil
	}
	kinds := make([]string, 0, len(events))
	for _, event := range events {
		kinds = append(kinds, event.Kind)
	}
	return kinds
}

func expiryEventsOfKind(events []Event, kind string) []Event {
	var out []Event
	for _, event := range events {
		if event.Kind == kind {
			out = append(out, event)
		}
	}
	return out
}

func assertExpiryStrings(t *testing.T, label string, got []string, want ...string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s: got %v, want %v", label, got, want)
	}
}

func assertExpiryUint64s(t *testing.T, label string, got []uint64, want ...uint64) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s: got %v, want %v", label, got, want)
	}
}

func assertExpiryOrder(t *testing.T, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("callback order mismatch:\n got: %v\nwant: %v", got, want)
	}
}

func assertExpiryEvent(t *testing.T, label string, event Event, severity, kind, source, message, target string) {
	t.Helper()
	if event.Severity != severity || event.Kind != kind || event.Source != source || event.Message != message || event.Target != target {
		t.Fatalf("%s event = %+v, want severity=%q kind=%q source=%q target=%q message=%q",
			label, event, severity, kind, source, target, message)
	}
}

func TestReconcileExpiredNetworkBlocksCommitsKernelPolicyEvidenceAndTelemetry(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 23, 22, 15, 0, 0, time.FixedZone("CET", 2*60*60))
	kineticEnforced := expiryTestBlock("blk-kinetic-enforced", "203.0.113.10", "kinetic", true)
	manualEnforced := expiryTestBlock("blk-manual-enforced", "203.0.113.11", "manual", true)
	kineticUnenforced := expiryTestBlock("blk-kinetic-unenforced", "203.0.113.12", "kinetic", false)

	fake := newExpiryFake(kineticEnforced, manualEnforced, kineticUnenforced)
	removed, err := ReconcileExpiredNetworkBlocks(now, fake.deps())
	if err != nil {
		t.Fatalf("expiry transaction failed: %v", err)
	}
	if !reflect.DeepEqual(removed, []contracts.PolicyBlock{kineticEnforced, manualEnforced, kineticUnenforced}) {
		t.Fatalf("unexpected removed blocks: %+v", removed)
	}
	if !fake.expiredAt.Equal(now) {
		t.Fatalf("Expired received %v, want the caller's now %v", fake.expiredAt, now)
	}

	// Only enforced candidates hit the kernel; unenforced ones never do.
	assertExpiryStrings(t, "kernel deletes", fake.deleted, kineticEnforced.Target, manualEnforced.Target)
	assertExpiryStrings(t, "kernel rollback adds", fake.added)
	if len(fake.restored) != 0 {
		t.Fatalf("successful transaction must not restore entries, got %+v", fake.restored)
	}
	if fake.persistCalls != 1 {
		t.Fatalf("expected exactly one policy persist, got %d", fake.persistCalls)
	}

	// One block.expired audit event per committed removal with a UTC timestamp.
	if len(fake.events) != 3 {
		t.Fatalf("expected 3 block.expired events, got %+v", fake.events)
	}
	for i, block := range []contracts.PolicyBlock{kineticEnforced, manualEnforced, kineticUnenforced} {
		event := fake.events[i]
		assertExpiryEvent(t, fmt.Sprintf("block.expired[%d]", i), event, "info", "block.expired", "policy", "Temporary block expired", block.Target)
		if !event.Time.Equal(now.UTC()) || event.Time.Location() != time.UTC {
			t.Fatalf("block.expired[%d] time = %v, want UTC %v", i, event.Time, now.UTC())
		}
	}

	// Only source=="kinetic" removals write kinetic_rollback evidence and advance
	// the counter; the manual block is deliberately excluded.
	wantEvidenceTargets := []string{kineticEnforced.Target, kineticUnenforced.Target}
	if len(fake.records) != len(wantEvidenceTargets) {
		t.Fatalf("expected %d kinetic_rollback records, got %+v", len(wantEvidenceTargets), fake.records)
	}
	for i, record := range fake.records {
		if record.ID != fmt.Sprintf("expiry-evidence-%d", i+1) {
			t.Fatalf("record[%d] ID = %q, want the NewID callback value", i, record.ID)
		}
		if record.Kind != "kinetic_rollback" || record.Severity != "info" || record.Source != "kinetic_response_engine" ||
			record.Message != "Kinetic containment expired and was removed from kernel/policy state" ||
			record.Target != wantEvidenceTargets[i] {
			t.Fatalf("record[%d] = %+v, want kinetic_rollback for %s", i, record, wantEvidenceTargets[i])
		}
		if !record.Time.Equal(now.UTC()) || record.Time.Location() != time.UTC {
			t.Fatalf("record[%d] time = %v, want UTC %v", i, record.Time, now.UTC())
		}
	}
	assertExpiryUint64s(t, "kinetic expired increments", fake.kineticAdded, 2)
	if len(fake.failSafeCalls) != 0 {
		t.Fatalf("successful transaction must not call FailSafe, got %v", fake.failSafeCalls)
	}

	assertExpiryOrder(t, fake.order, []string{
		"expired",
		"delete:" + kineticEnforced.Target,
		"delete:" + manualEnforced.Target,
		"persist",
		"event:block.expired",
		"newid",
		"evidence:" + kineticEnforced.Target,
		"event:block.expired",
		"event:block.expired",
		"newid",
		"evidence:" + kineticUnenforced.Target,
		"kinetic_expired",
	})
}

func TestReconcileExpiredNetworkBlocksDefersOnKernelDeleteFailure(t *testing.T) {
	t.Parallel()

	block := expiryTestBlock("blk-delete-fail", "203.0.113.20", "kinetic", true)
	fake := newExpiryFake(block)
	deleteErr := errors.New("kernel unavailable")
	fake.deleteErrs[block.Target] = deleteErr

	removed, err := ReconcileExpiredNetworkBlocks(time.Now().UTC(), fake.deps())
	if err == nil {
		t.Fatal("expected deferred kernel-delete error")
	}
	if removed != nil {
		t.Fatalf("deferred transaction must return no removals, got %+v", removed)
	}
	if !errors.Is(err, deleteErr) {
		t.Fatalf("error %q does not wrap the kernel delete error", err)
	}
	wantErr := "delete expired block " + block.Target + ": kernel unavailable"
	if err.Error() != wantErr {
		t.Fatalf("error = %q, want %q", err.Error(), wantErr)
	}

	assertExpiryStrings(t, "restored", expiryBlockIDs(fake.restored), block.ID)
	assertExpiryStrings(t, "kernel deletes", fake.deleted, block.Target)
	assertExpiryStrings(t, "kernel rollback adds", fake.added)
	if fake.persistCalls != 0 {
		t.Fatalf("policy must not persist when every removal was deferred, got %d calls", fake.persistCalls)
	}
	if len(fake.records) != 0 || len(fake.kineticAdded) != 0 || len(fake.failSafeCalls) != 0 {
		t.Fatalf("deferred transaction must not write evidence/telemetry/fail-safe, records=%+v increments=%v failsafe=%v",
			fake.records, fake.kineticAdded, fake.failSafeCalls)
	}

	if len(fake.events) != 1 {
		t.Fatalf("expected one block.expiry_deferred event, got %+v", fake.events)
	}
	assertExpiryEvent(t, "deferred", fake.events[0], "warning", "block.expiry_deferred", "policy",
		"Kernel core rejected expired rule removal; signed policy retained the rule", block.Target)
	if !fake.events[0].Time.IsZero() {
		t.Fatalf("deferred event carries time %v; the State.AddEvent callback stamps it", fake.events[0].Time)
	}
	assertExpiryOrder(t, fake.order, []string{
		"expired",
		"delete:" + block.Target,
		"restore:" + block.Target,
		"event:block.expiry_deferred",
	})
}

func TestReconcileExpiredNetworkBlocksDefersWhenKernelCoreUnavailable(t *testing.T) {
	t.Parallel()

	block := expiryTestBlock("blk-no-core", "203.0.113.21", "kinetic", true)
	fake := newExpiryFake(block)

	removed, err := ReconcileExpiredNetworkBlocks(time.Now().UTC(), fake.depsWithoutKernel())
	if err == nil {
		t.Fatal("expected deferred error when the kernel core is unavailable")
	}
	if removed != nil {
		t.Fatalf("deferred transaction must return no removals, got %+v", removed)
	}
	wantErr := "cannot remove enforced block " + block.Target + ": kernel core unavailable"
	if err.Error() != wantErr {
		t.Fatalf("error = %q, want %q", err.Error(), wantErr)
	}

	assertExpiryStrings(t, "restored", expiryBlockIDs(fake.restored), block.ID)
	assertExpiryStrings(t, "kernel deletes", fake.deleted)
	assertExpiryStrings(t, "kernel rollback adds", fake.added)
	if fake.persistCalls != 0 {
		t.Fatalf("policy must not persist without a kernel decision, got %d calls", fake.persistCalls)
	}
	if len(fake.events) != 1 {
		t.Fatalf("expected one block.expiry_deferred event, got %+v", fake.events)
	}
	assertExpiryEvent(t, "deferred", fake.events[0], "warning", "block.expiry_deferred", "policy",
		"Kernel core unavailable for expired rule removal; signed policy retained the rule", block.Target)
	assertExpiryOrder(t, fake.order, []string{
		"expired",
		"restore:" + block.Target,
		"event:block.expiry_deferred",
	})
}
