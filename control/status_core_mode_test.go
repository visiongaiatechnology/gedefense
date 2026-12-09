// STATUS: DIAMANT VGT SUPREME
package main

// AP 4 dynamic core_mode tests: the exec-gate mode is part of the runtime policy,
// while the core's PING suffix is frozen at core load. The status projection must
// follow the policy sync without breaking the documented mode-string ABI.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCoreModeWithTitanExecProjectsSyncFact(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		coreMod string
		titan   *TitanExecStatus
		want    string
	}{
		{"no wiring keeps the boot token", "native+titan-exec:off", nil, "native+titan-exec:off"},
		{
			"applied untrusted replaces the boot token and keeps other suffixes",
			"native+styx-rx+titan-exec:off+lockdown:off",
			&TitanExecStatus{State: TitanExecSyncStateApplied, Enabled: true, Mode: TitanExecModeUntrusted},
			"native+styx-rx+titan-exec:untrusted+lockdown:off",
		},
		{
			"applied observe",
			"native+titan-exec:off",
			&TitanExecStatus{State: TitanExecSyncStateApplied, Enabled: true, Mode: TitanExecModeObserve},
			"native+titan-exec:observe",
		},
		{
			"disabled gate is off",
			"native+titan-exec:untrusted",
			&TitanExecStatus{State: TitanExecSyncStateApplied, Enabled: false, Mode: TitanExecModeUntrusted},
			"native+titan-exec:off",
		},
		{
			"kernel hook unavailable is inactive",
			"native+titan-exec:strict",
			&TitanExecStatus{State: TitanExecSyncStateInactive, Enabled: true, Mode: TitanExecModeStrict, LSM: titanExecLSMInactive},
			"native+titan-exec:inactive",
		},
		{
			"failed sync is honestly unknown",
			"native+titan-exec:off",
			&TitanExecStatus{State: TitanExecSyncStateFailed, Enabled: true, Mode: TitanExecModeUntrusted},
			"native+titan-exec:unknown",
		},
		{
			"pending sync is honestly unknown",
			"native+titan-exec:off",
			&TitanExecStatus{State: TitanExecSyncStatePending, Enabled: true, Mode: TitanExecModeUntrusted},
			"native+titan-exec:unknown",
		},
		{
			"capability missing keeps the core token",
			"native+titan-exec:off",
			&TitanExecStatus{State: TitanExecSyncStateCapabilityMissing, Capability: titanExecCapabilityMissing},
			"native+titan-exec:off",
		},
		{
			"offline core is left alone",
			"offline",
			&TitanExecStatus{State: TitanExecSyncStateApplied, Enabled: true, Mode: TitanExecModeUntrusted},
			"offline",
		},
		{
			"empty mode is left alone",
			"",
			&TitanExecStatus{State: TitanExecSyncStateApplied, Enabled: true, Mode: TitanExecModeUntrusted},
			"",
		},
		{
			"undocumented mode string is not rewritten",
			"native+styx-rx",
			&TitanExecStatus{State: TitanExecSyncStateApplied, Enabled: true, Mode: TitanExecModeUntrusted},
			"native+styx-rx",
		},
		{
			"applied without a usable mode name is unknown",
			"native+titan-exec:off",
			&TitanExecStatus{State: TitanExecSyncStateApplied, Enabled: true, Mode: ""},
			"native+titan-exec:unknown",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := coreModeWithTitanExec(tc.coreMod, tc.titan); got != tc.want {
				t.Fatalf("core_mode = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestApplyDynamicCoreModeUpdatesProtectionDomain(t *testing.T) {
	t.Parallel()
	snapshot := Snapshot{
		CoreMode: "native+titan-exec:off",
		TitanExec: &TitanExecStatus{
			State: TitanExecSyncStateApplied, Enabled: true, Mode: TitanExecModeUntrusted,
		},
		Protection: ProtectionStatus{Domains: []ProtectionDomain{
			{Name: "core", Active: true, Mode: "native+titan-exec:off"},
			{Name: "xdr", Active: true, Mode: "enforce"},
		}},
	}
	applyDynamicCoreMode(&snapshot)
	if snapshot.CoreMode != "native+titan-exec:untrusted" {
		t.Fatalf("core mode was not projected: %q", snapshot.CoreMode)
	}
	if snapshot.Protection.Domains[0].Mode != "native+titan-exec:untrusted" {
		t.Fatalf("the protection-domain core mode stayed stale: %+v", snapshot.Protection.Domains[0])
	}
	if snapshot.Protection.Domains[1].Mode != "enforce" {
		t.Fatalf("an unrelated protection domain was rewritten: %+v", snapshot.Protection.Domains[1])
	}
}

// TestStatusCoreModeTracksExecGatePolicySync is the end-to-end AP 4 regression:
// the boot PING string says titan-exec:off, the operator enables the gate and the
// policy sync reports mode=untrusted - /api/v1/status must show the transition.
func TestStatusCoreModeTracksExecGatePolicySync(t *testing.T) {
	t.Parallel()
	server, _, engine := titanExecAPIFixture(t, TitanExecCoreStatus{
		State: "applied", Mode: 0, Path: titanExecPathBPFLSM, LSM: titanExecLSMActive,
		Offsets: titanExecOffsetsValid, Epoch: "0123456789abcdef",
	}, false)
	store := server.settings
	if store == nil {
		t.Fatal("fixture has no runtime settings store")
	}

	// Boot state: the gate is disabled, exactly the state a core load froze into
	// its PING suffix.
	current := store.Get()
	namespace := *current.TitanExec
	namespace.Enabled = false
	namespace.Mode = TitanExecModeOff
	current.TitanExec = &namespace
	if _, err := store.Update(current); err != nil {
		t.Fatalf("persist disabled exec gate: %v", err)
	}
	engine.titanExec.Configure(store.Get())
	if status := engine.titanExec.Sync(context.Background()); status.State != TitanExecSyncStateApplied || status.Mode != TitanExecModeOff {
		t.Fatalf("disabled exec gate did not settle at off: %+v", status)
	}
	server.state.SetCore(true, "native+titan-exec:off")

	readStatus := func() struct {
		CoreMode  string           `json:"core_mode"`
		TitanExec *TitanExecStatus `json:"titan_exec"`
	} {
		t.Helper()
		rec := fabricRequest(t, server, http.MethodGet, "/api/v1/status", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("status returned %d: %s", rec.Code, rec.Body.String())
		}
		var payload struct {
			CoreMode  string           `json:"core_mode"`
			TitanExec *TitanExecStatus `json:"titan_exec"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("status payload: %v", err)
		}
		return payload
	}

	before := readStatus()
	if before.CoreMode != "native+titan-exec:off" {
		t.Fatalf("boot status core_mode = %q, want native+titan-exec:off", before.CoreMode)
	}
	if before.TitanExec == nil || before.TitanExec.Mode != TitanExecModeOff {
		t.Fatalf("boot status exec-gate projection is wrong: %+v", before.TitanExec)
	}

	// The operator enables the gate in untrusted mode. The ordered policy push
	// succeeds, so the dynamic fact is mode=untrusted.
	current = store.Get()
	namespace = *current.TitanExec
	namespace.Enabled = true
	namespace.Mode = TitanExecModeUntrusted
	current.TitanExec = &namespace
	if _, err := store.Update(current); err != nil {
		t.Fatalf("persist enabled exec gate: %v", err)
	}
	engine.titanExec.Configure(store.Get())
	synced := engine.titanExec.Sync(context.Background())
	if synced.State != TitanExecSyncStateApplied || synced.Mode != TitanExecModeUntrusted {
		t.Fatalf("exec gate policy was not applied: %+v", synced)
	}

	after := readStatus()
	if after.CoreMode != "native+titan-exec:untrusted" {
		t.Fatalf("core_mode did not follow the policy sync: %q", after.CoreMode)
	}
	if after.TitanExec == nil || after.TitanExec.Mode != TitanExecModeUntrusted {
		t.Fatalf("the detailed exec-gate projection is wrong: %+v", after.TitanExec)
	}

	// The loopback boot-health endpoint answers the same question with the same
	// dynamic token.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/bootz", nil)
	req.Host = "127.0.0.1"
	req.RemoteAddr = "127.0.0.1:50123"
	req.Header.Set("Authorization", "Bearer "+fabricTestToken)
	rec := httptest.NewRecorder()
	server.http.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("boot health returned %d: %s", rec.Code, rec.Body.String())
	}
	var boot struct {
		CoreMode string `json:"core_mode"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &boot); err != nil {
		t.Fatalf("boot health payload: %v", err)
	}
	if boot.CoreMode != "native+titan-exec:untrusted" {
		t.Fatalf("boot health core_mode did not follow the policy sync: %q", boot.CoreMode)
	}
	if strings.Contains(rec.Body.String(), "titan-exec:off") {
		t.Fatalf("boot health still serves the frozen startup token: %s", rec.Body.String())
	}
}
