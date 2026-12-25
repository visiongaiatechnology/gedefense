// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package exec

// POINT 1 / P1-T2 tests: Titan exec-gate syncer against an in-process fake core
// (fail-safe ordering, disable path, epoch resync). The syncer uses the real
// plan compiler, so these tests also exercise the documented evidence ladder.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

func syncerWriteExecutables(t *testing.T, root string, names ...string) []string {
	t.Helper()
	paths := make([]string, 0, len(names))
	for _, name := range names {
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, path)
	}
	return paths
}

func syncerSettings(root string) settings.RuntimeSettings {
	cfg := settings.DefaultRuntimeSettings(config.DefaultConfig())
	cfg.TitanExec = &settings.TitanExecFabricSettings{
		Enabled: true, Mode: settings.TitanExecModeObserve, ExecRoots: []string{root},
		MaxEntries: 64, MaxScopes: 16,
	}
	return cfg
}

func syncerFixture(t *testing.T, names ...string) (*fakeCore, *PolicySyncer, *fakeEventSink, settings.RuntimeSettings, []string) {
	t.Helper()
	root := t.TempDir()
	paths := syncerWriteExecutables(t, root, names...)
	packages := newFakePackages()
	for _, path := range paths {
		packages.own(path, "dpkg", "coreutils")
	}
	cfg := syncerSettings(root)
	core := newFakeCore()
	sink := &fakeEventSink{}
	syncer := NewPolicySyncer(core, sink, cfg, PlanDeps{Packages: packages, ReadIdentity: testReadIdentity})
	return core, syncer, sink, cfg, paths
}

func disabledSettings() settings.RuntimeSettings {
	cfg := settings.DefaultRuntimeSettings(config.DefaultConfig())
	namespace := settings.DefaultTitanExecFabricSettings()
	cfg.TitanExec = &namespace
	return cfg
}

func TestTitanExecPolicySyncerPushOrderIsFailSafe(t *testing.T) {
	t.Parallel()
	core, syncer, sink, _, paths := syncerFixture(t, "tool-a", "tool-b")
	status := syncer.Sync(context.Background())
	if status.State != SyncStateApplied {
		t.Fatalf("sync did not reach applied: %+v", status)
	}
	if status.Capability != coreipc.TitanExecSupportedVersion || status.Epoch != core.epoch ||
		status.Path != PathBPFLSM || status.LSM != LSMActive || status.Offsets != OffsetsValid {
		t.Fatalf("capability facts were not recorded honestly: %+v", status)
	}
	if !status.Enabled || status.Mode != settings.TitanExecModeObserve || status.AppliedEntries != len(paths) {
		t.Fatalf("applied status does not describe the plan: %+v", status)
	}
	calls := core.callSequence()
	if len(calls) < 6 || calls[0] != "version" || calls[1] != "epoch" || calls[2] != "status" || calls[3] != "global:0:0" {
		t.Fatalf("fail-safe order violated at the start: %v", calls)
	}
	if last := calls[len(calls)-1]; last != "global:1:0" {
		t.Fatalf("the configured mode was not applied last: %v", calls)
	}
	for _, path := range paths {
		if callIndex(calls, "add:"+path) < 0 {
			t.Fatalf("allow entry %q was never sent: %v", path, calls)
		}
	}
	if callIndex(calls, "clear") >= 0 {
		t.Fatalf("an incremental push cleared the map: %v", calls)
	}
	entries, scopes, _ := core.counts()
	if entries != len(paths) || scopes != 0 {
		t.Fatalf("fake core state is wrong: entries=%d scopes=%d", entries, scopes)
	}
	if hasEventOfKind(sink.Events(), "titan_exec.policy_sync_failed") {
		t.Fatal("a successful sync reported a failure event")
	}
	if !hasEventOfKind(sink.Events(), "titan_exec.policy_applied") {
		t.Fatal("a successful sync did not record titan_exec.policy_applied")
	}
}

func TestTitanExecPolicySyncerSteadyStateAndEpochResync(t *testing.T) {
	t.Parallel()
	core, syncer, _, _, _ := syncerFixture(t, "tool-a")
	if got := syncer.Sync(context.Background()); got.State != SyncStateApplied {
		t.Fatalf("initial sync failed: %+v", got)
	}
	core.clearCalls()
	if got := syncer.Sync(context.Background()); got.State != SyncStateApplied {
		t.Fatalf("steady-state sync failed: %+v", got)
	}
	calls := core.callSequence()
	if len(calls) != 3 || calls[0] != "version" || calls[1] != "epoch" || calls[2] != "status" {
		t.Fatalf("an unchanged plan rewrote the kernel: %v", calls)
	}
	// A core restart (new epoch, empty maps) must force the full fail-safe push.
	core.clearCalls()
	core.setEpoch("fedcba9876543210")
	status := syncer.Sync(context.Background())
	if status.State != SyncStateApplied || status.Epoch != "fedcba9876543210" {
		t.Fatalf("resync after a core restart failed: %+v", status)
	}
	calls = core.callSequence()
	if callIndex(calls, "global:0:0") < 0 || callIndex(calls, "global:1:0") < 0 {
		t.Fatalf("epoch change did not re-run the fail-safe global push: %v", calls)
	}
}

func TestTitanExecPolicySyncerDisableTurnsGlobalOffFirst(t *testing.T) {
	t.Parallel()
	core, syncer, sink, cfg, _ := syncerFixture(t, "tool-a")
	cfg.TitanExec.StrictCgroups = []uint64{77}
	syncer.Configure(cfg)
	if got := syncer.Sync(context.Background()); got.State != SyncStateApplied {
		t.Fatalf("initial sync failed: %+v", got)
	}
	core.clearCalls()
	syncer.Configure(disabledSettings())
	status := syncer.Sync(context.Background())
	if status.State != SyncStateApplied || status.Enabled || status.Mode != settings.TitanExecModeOff {
		t.Fatalf("disable sync did not apply off: %+v", status)
	}
	calls := core.callSequence()
	if len(calls) < 5 || calls[3] != "global:0:0" {
		t.Fatalf("global off was not the first policy command: %v", calls)
	}
	if callIndex(calls, "global:1:0") >= 0 || callIndex(calls, "global:2:0") >= 0 || callIndex(calls, "global:3:0") >= 0 {
		t.Fatalf("disable sync re-enabled the gate: %v", calls)
	}
	if callIndex(calls, "clear") < 0 || callIndex(calls, "scopedel:77") < 0 {
		t.Fatalf("disable sync did not clear the allowlist or the scopes: %v", calls)
	}
	for _, call := range calls {
		if strings.HasPrefix(call, "add:") || strings.HasPrefix(call, "batch:") || strings.HasPrefix(call, "scope:") {
			t.Fatalf("disable sync installed policy: %v", calls)
		}
	}
	if entries, scopes, clears := core.counts(); entries != 0 || scopes != 0 || clears == 0 {
		t.Fatalf("disable sync left kernel state behind: entries=%d scopes=%d clears=%d", entries, scopes, clears)
	}
	if !hasEventOfKind(sink.Events(), "titan_exec.policy_applied") {
		t.Fatal("the disable sync did not record titan_exec.policy_applied")
	}
}
