// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package exec

// POINT 1 / P1-T2 tests: status honesty of the Titan exec-gate syncer - the
// default-off upgrade contract, missing capability, inactive enforcement, the
// bounded retry and the surgical-vs-clear removal choice - plus the bounded batch
// chunking that keeps one ALLOW_ADD_BATCH inside the §5 wire limits.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

func TestTitanExecPolicySyncerDefaultOffDoesNotEnableAnything(t *testing.T) {
	t.Parallel()
	core := newFakeCore()
	sink := &fakeEventSink{}
	syncer := NewPolicySyncer(core, sink, settings.DefaultRuntimeSettings(config.DefaultConfig()), PlanDeps{Packages: newFakePackages()})
	status := syncer.Sync(context.Background())
	if status.State != SyncStateApplied || status.Enabled || status.Mode != settings.TitanExecModeOff {
		t.Fatalf("default-off sync claimed more than off: %+v", status)
	}
	for _, call := range core.callSequence() {
		switch {
		case call == "version" || call == "epoch" || call == "status" || call == "global:0:0" || call == "clear":
		default:
			t.Fatalf("default-off sync sent an unexpected command: %v", core.callSequence())
		}
	}
	if entries, scopes, _ := core.counts(); entries != 0 || scopes != 0 {
		t.Fatalf("default-off sync wrote kernel state: entries=%d scopes=%d", entries, scopes)
	}
}

func TestTitanExecPolicySyncerCapabilityMissingIsNotDegradation(t *testing.T) {
	t.Parallel()
	core, syncer, sink, _, _ := syncerFixture(t, "tool-a")
	core.versionErr = coreipc.ErrTitanExecUnavailable
	status := syncer.Sync(context.Background())
	if status.State != SyncStateCapabilityMissing || status.Capability != CapabilityMissing {
		t.Fatalf("old core did not map to capability-missing: %+v", status)
	}
	for _, call := range core.callSequence() {
		if call != "version" {
			t.Fatalf("capability-missing path issued a policy command: %v", core.callSequence())
		}
	}
	// XDR.Degraded stays asserted by root TestTitanExecAPICapabilityMissingIsHonest.
	events := sink.Events()
	if hasEventOfKind(events, "titan_exec.policy_sync_failed") {
		t.Fatal("a missing capability was reported as a policy sync failure")
	}
	if !hasEventOfKind(events, "titan_exec.capability_missing") || syncer.CapabilityKnown() {
		t.Fatal("the missing capability was not reported as an operator-visible fact")
	}
}

func TestTitanExecPolicySyncerRetriesFailureThenApplies(t *testing.T) {
	t.Parallel()
	core, syncer, sink, _, _ := syncerFixture(t, "tool-a")
	clock := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	syncer.now = func() time.Time { return clock }
	core.setFailure("global:1:0", errors.New("simulated map write failure"))
	failed := syncer.Sync(context.Background())
	if failed.State != SyncStateFailed || failed.LastError == "" {
		t.Fatalf("failed sync was not reported: %+v", failed)
	}
	if countEventsOfKind(sink.Events(), "titan_exec.policy_sync_failed") != 1 {
		t.Fatal("the failed sync did not record exactly one titan_exec.policy_sync_failed event")
	}
	core.setFailure("", nil)
	callsBefore := len(core.callSequence())
	if due := syncer.SyncIfDue(context.Background()); due.State != SyncStateFailed {
		t.Fatalf("SyncIfDue retried before the backoff elapsed: %+v", due)
	}
	if len(core.callSequence()) != callsBefore {
		t.Fatal("SyncIfDue issued a core command before the retry interval elapsed")
	}
	clock = clock.Add(policySyncRetryInterval + time.Second)
	if got := syncer.SyncIfDue(context.Background()); got.State != SyncStateApplied {
		t.Fatalf("retry after the backoff did not apply: %+v", got)
	}
	if countEventsOfKind(sink.Events(), "titan_exec.policy_sync_failed") != 1 {
		t.Fatal("the retry reported the old failure again")
	}
}

func TestTitanExecPolicySyncerInactiveEnforcementIsHonest(t *testing.T) {
	t.Parallel()
	core, syncer, sink, cfg, _ := syncerFixture(t, "tool-a")
	cfg.TitanExec.Mode = settings.TitanExecModeContain
	syncer.Configure(cfg)
	core.status.LSM = LSMInactive
	core.status.Path = PathNone
	status := syncer.Sync(context.Background())
	if status.State != SyncStateInactive || !strings.Contains(status.LastError, "BPF-LSM") {
		t.Fatalf("inactive enforcement was not reported honestly: %+v", status)
	}
	for _, call := range core.callSequence() {
		if strings.HasPrefix(call, "global:2") || strings.HasPrefix(call, "global:3") {
			t.Fatalf("enforcement was pushed on an inactive hook: %v", core.callSequence())
		}
	}
	if !hasEventOfKind(sink.Events(), "titan_exec.enforcement_inactive") {
		t.Fatal("the inactive enforcement was not reported as an operator-visible fact")
	}
	// Once the operator activates BPF-LSM and the core attaches, the retry applies.
	core.status.LSM = LSMActive
	core.status.Path = PathBPFLSM
	if got := syncer.Sync(context.Background()); got.State != SyncStateApplied || got.Mode != settings.TitanExecModeContain {
		t.Fatalf("activation was not picked up by the bounded retry: %+v", got)
	}
	// Invalid offsets are `unavailable`, never `applied`.
	core.status.Offsets = OffsetsInvalid
	syncer.Configure(syncerSettings(t.TempDir()))
	if got := syncer.Sync(context.Background()); got.State != SyncStateUnavailable {
		t.Fatalf("invalid offsets did not map to unavailable: %+v", got)
	}
}

func TestTitanExecPolicySyncerBatchRejectionFails(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	names := make([]string, 20)
	for index := range names {
		names[index] = fmt.Sprintf("tool-%02d", index)
	}
	paths := syncerWriteExecutables(t, root, names...)
	packages := newFakePackages()
	for _, path := range paths {
		packages.own(path, "dpkg", "coreutils")
	}
	core := newFakeCore()
	core.batchReject = 1
	sink := &fakeEventSink{}
	syncer := NewPolicySyncer(core, sink, syncerSettings(root), PlanDeps{Packages: packages, ReadIdentity: testReadIdentity})
	status := syncer.Sync(context.Background())
	if status.State != SyncStateFailed || status.State == SyncStateApplied {
		t.Fatalf("a partially rejected batch was reported as applied: %+v", status)
	}
	if !strings.Contains(status.LastError, "rejected") {
		t.Fatalf("the batch rejection reason was lost: %+v", status)
	}
	if len(core.batches) == 0 {
		t.Fatal("the large plan did not use the bounded batch command")
	}
}

func TestTitanExecPolicySyncerSurgicalDeleteForKnownIdentities(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	paths := syncerWriteExecutables(t, root, "tool-a", "tool-b")
	packages := newFakePackages()
	for _, path := range paths {
		packages.own(path, "dpkg", "coreutils")
	}
	core := newFakeCore()
	syncer := NewPolicySyncer(core, &fakeEventSink{}, syncerSettings(root), PlanDeps{Packages: packages, ReadIdentity: testReadIdentity})
	if got := syncer.Sync(context.Background()); got.State != SyncStateApplied || got.AppliedEntries != 2 {
		t.Fatalf("initial sync failed: %+v", got)
	}
	// A small policy is added entry-by-entry, so the kernel identity is known and the
	// removal of one file can delete exactly that inode (§5 adds before deletes).
	if err := os.Remove(paths[0]); err != nil {
		t.Fatal(err)
	}
	core.clearCalls()
	status := syncer.Sync(context.Background())
	if status.State != SyncStateApplied || status.AppliedEntries != 1 {
		t.Fatalf("post-removal sync failed: %+v", status)
	}
	calls := core.callSequence()
	if callIndex(calls, "clear") >= 0 {
		t.Fatalf("a known identity was removed with a full clear: %v", calls)
	}
	deleted := false
	for _, call := range calls {
		if strings.HasPrefix(call, "del:") {
			deleted = true
		}
	}
	if !deleted {
		t.Fatalf("the stale inode was not deleted: %v", calls)
	}
	if last := calls[len(calls)-1]; last != "global:1:0" {
		t.Fatalf("the configured mode was not restored last: %v", calls)
	}
}

func TestTitanExecPlanAddBatchesAreBounded(t *testing.T) {
	t.Parallel()
	if batches, singles := planAddBatches(nil); len(batches) != 0 || len(singles) != 0 {
		t.Fatal("an empty plan produced batches")
	}
	small := make([]PlanEntry, singleAddThreshold)
	for index := range small {
		small[index] = PlanEntry{Path: fmt.Sprintf("/opt/tool-%02d", index)}
	}
	if batches, singles := planAddBatches(small); len(batches) != 0 || len(singles) != len(small) {
		t.Fatalf("a small policy was not pushed individually: batches=%d singles=%d", len(batches), len(singles))
	}
	many := make([]PlanEntry, 0, 450)
	for index := 0; index < 450; index++ {
		many = append(many, PlanEntry{Path: fmt.Sprintf("/x%02d", index)})
	}
	batches, singles := planAddBatches(many)
	if len(singles) != 0 || len(batches) != 3 {
		t.Fatalf("450 short paths did not chunk into three batches: batches=%d", len(batches))
	}
	for _, batch := range batches {
		decoded := len(strings.Join(batch, "\n"))
		if len(batch) > coreipc.TitanExecMaxBatchPaths || decoded > coreipc.TitanExecMaxBatchBytes {
			t.Fatalf("batch exceeds the §5 bounds: paths=%d bytes=%d", len(batch), decoded)
		}
	}
	long := []PlanEntry{{Path: "/" + strings.Repeat("a", 1500)}, {Path: "/" + strings.Repeat("b", 1500)}}
	batches, singles = planAddBatches(long)
	if len(singles) != 2 || len(batches) != 0 {
		t.Fatalf("oversized paths were not promoted to single adds: batches=%d singles=%d", len(batches), len(singles))
	}
}

// TestTitanExecPolicySyncerRejectedEnforcementIsNeverApplied pins the ABI note of
// P1-T3: the core refuses SET_GLOBAL(mode>0) with a generic ERR when the hook is not
// ready. The control plane must never turn that into `applied`; the honest status is
// `failed` (retried) or `inactive` (reported from the probed LSM/offset/attach facts).
func TestTitanExecPolicySyncerRejectedEnforcementIsNeverApplied(t *testing.T) {
	t.Parallel()
	core, syncer, sink, cfg, _ := syncerFixture(t, "tool-a")
	cfg.TitanExec.Mode = settings.TitanExecModeContain
	syncer.Configure(cfg)
	core.setFailure("global:2:0", errors.New("core rejected command: request rejected"))
	status := syncer.Sync(context.Background())
	if status.State == SyncStateApplied {
		t.Fatalf("a rejected enforcement push was claimed as applied: %+v", status)
	}
	if status.State != SyncStateFailed || status.LastError == "" {
		t.Fatalf("a rejected enforcement push was not reported as failed: %+v", status)
	}
	if !hasEventOfKind(sink.Events(), "titan_exec.policy_sync_failed") {
		t.Fatal("the rejected enforcement was not reported as an operator-visible failure")
	}
	// The bounded retry applies once the core accepts the mode again.
	core.setFailure("", nil)
	if got := syncer.Sync(context.Background()); got.State != SyncStateApplied || got.Mode != settings.TitanExecModeContain {
		t.Fatalf("retry after the core rejection did not apply: %+v", got)
	}
}
