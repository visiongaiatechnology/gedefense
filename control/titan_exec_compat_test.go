// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
	titanexec "github.com/visiongaiatechnology/gedefense/control/internal/titan/exec"
)

var (
	_ TitanExecSyncStatus  = titanexec.SyncStatus{}
	_ titanexec.SyncStatus = TitanExecSyncStatus{}
	_ titanexec.PolicyCore = (*CoreClient)(nil)
	_ state.EventSink      = (*State)(nil)
	_ titanexec.PlanDeps   = newTitanExecPlanDeps(nil)
)

func TestTitanExecCompatFacadePins(t *testing.T) {
	t.Parallel()
	if titanExecEventSink(nil) != nil {
		t.Fatal("nil *State must yield untyped nil state.EventSink")
	}
	deps := newTitanExecPlanDeps(nil)
	if deps.FIM != nil {
		t.Fatal("nil *State must yield untyped nil BaselineLookup")
	}
	if deps.Packages == nil || deps.ReadIdentity == nil {
		t.Fatal("default exec plan deps missing package verifier or identity reader")
	}
	unavailable := titanExecUnavailableStatus()
	encoded, err := json.Marshal(unavailable)
	if err != nil {
		t.Fatalf("marshal TitanExecSyncStatus: %v", err)
	}
	for _, key := range []string{`"state":"unavailable"`, `"capability":"unknown"`, `"mode":"off"`, `"path":"none"`, `"lsm":"inactive"`, `"offsets":"invalid"`} {
		if !strings.Contains(string(encoded), key) {
			t.Fatalf("TitanExecSyncStatus JSON missing %s: %s", key, encoded)
		}
	}
	if got := boundedTitanExecText(errors.New("  hello   world  ")); got != "hello world" {
		t.Fatalf("boundedTitanExecText = %q", got)
	}
	syncer := NewTitanExecPolicySyncer(nil, titanExecEventSink(nil), settings.DefaultRuntimeSettings(config.DefaultConfig()), deps)
	status := syncer.Sync(context.Background())
	if status.State != TitanExecSyncStateUnavailable {
		t.Fatalf("nil-core syncer state = %q, want unavailable", status.State)
	}
}
