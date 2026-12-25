// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package preconfig

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

func testBaselineSettings() settings.RuntimeSettings {
	return settings.RuntimeSettings{
		XDREnabled:           true,
		NetworkSensorEnabled: true,
		BehaviorEnabled:      true,
		FeedsEnabled:         true,
		L7:                   &settings.L7FabricSettings{Enabled: true, Mode: "observe"},
		WebExposure:          &settings.WebExposureFabricSettings{Enabled: true},
		TLSSensor:            &settings.TLSSensorFabricSettings{Enabled: false},
		EdgeProxy:            &settings.EdgeProxyFabricSettings{Enabled: false},
		TitanExec:            &settings.TitanExecFabricSettings{Enabled: true, Mode: settings.TitanExecModeObserve, AllowPaths: []string{"/opt/custom/app"}},
		Styx:                 &settings.StyxFabricSettings{Enabled: true, Mode: settings.StyxModeMonitor},
		LPEGuard:             &settings.LPEGuardFabricSettings{Enabled: false, DenyAFPacket: true},
	}
}

func TestAllProfilesAreCompleteAndHonest(t *testing.T) {
	profiles := ListProfiles()
	if len(profiles) != 6 {
		t.Fatalf("expected 6 built-in profiles (3 desktop + 3 server), got %d", len(profiles))
	}
	desktop, server := 0, 0
	for _, p := range profiles {
		if p.ID == "" || p.Name == "" || len(p.Highlights) == 0 {
			t.Fatalf("incomplete profile: %+v", p)
		}
		switch p.Target {
		case TargetDesktop:
			desktop++
			if p.Settings.L7Enabled {
				t.Fatalf("desktop profile %s must not enable L7 server WAF by default", p.ID)
			}
		case TargetServer:
			server++
			if p.LockoutWarning == "" {
				t.Fatalf("server profile %s must include an explicit lockout warning", p.ID)
			}
		default:
			t.Fatalf("unexpected target %q on %s", p.Target, p.ID)
		}
		prompt := BuildAgentPrompt(p, "arch", ModeStagedObserve)
		if !strings.Contains(prompt.Prompt, "KEIN MCP") || !strings.Contains(prompt.Prompt, p.ID) {
			t.Fatalf("prompt for %s missing zero-MCP notice or profile ID", p.ID)
		}
	}
	if desktop != 3 || server != 3 {
		t.Fatalf("expected 3 desktop + 3 server profiles, got desktop=%d server=%d", desktop, server)
	}
}

func TestApplyProfilePreservesOperatorAllowPaths(t *testing.T) {
	base := testBaselineSettings()
	gamer, ok := LookupProfile(ProfileDesktopGamer)
	if !ok {
		t.Fatal("missing desktop_gamer")
	}
	next := ApplyProfileToSettings(base, gamer)
	if len(next.TitanExec.AllowPaths) != 1 || next.TitanExec.AllowPaths[0] != "/opt/custom/app" {
		t.Fatalf("expected operator allow_paths preserved, got %v", next.TitanExec.AllowPaths)
	}
	if next.TitanExec.Mode != settings.TitanExecModeObserve {
		t.Fatalf("expected gamer titan_exec=observe, got %s", next.TitanExec.Mode)
	}
	if next.LPEGuard.DenyAFPacket || next.LPEGuard.DenySCTP {
		t.Fatalf("expected gamer LPE guard to keep AF_PACKET/SCTP open")
	}
}

func TestDirectEnforceAutoRollbackAndPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "preconfig.json")
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	curSettings := testBaselineSettings()
	curPhase := "observe"
	var events []string

	hooks := Hooks{
		Now:           func() time.Time { return now },
		GetSettings:   func() settings.RuntimeSettings { return curSettings },
		ApplySettings: func(next settings.RuntimeSettings, _ string) error { curSettings = next; return nil },
		GetPhase:      func() string { return curPhase },
		SetPhase:      func(phase, _ string) error { curPhase = phase; return nil },
		EmergencyStop: func() bool { return false },
		CoreConnected: func() bool { return true },
		RecordAuditLog: func(_, kind, _ string) {
			events = append(events, kind)
		},
	}

	mgr := NewManager(path, hooks)
	st, _, err := mgr.Apply(ApplyRequest{
		ProfileID:      ProfileServerFortress,
		OSHint:         "ubuntu",
		Mode:           ModeDirectEnforce,
		ConfirmMinutes: 3,
	})
	if err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if !st.Armed || st.ConfirmMinutes != 3 || curPhase != "enforce" || curSettings.Styx.Mode != settings.StyxModeEnforce {
		t.Fatalf("unexpected armed state: st=%+v phase=%s styx=%s", st, curPhase, curSettings.Styx.Mode)
	}

	// Simulate restart after deadline expired without admin confirmation.
	now = now.Add(3*time.Minute + time.Second)
	restarted := NewManager(path, hooks)
	restarted.Tick()

	after := restarted.Status()
	if after.Armed || after.RolledBackAt == nil {
		t.Fatalf("expected auto-rollback after restart past deadline, got %+v", after)
	}
	if curPhase != "observe" || curSettings.Styx.Mode != settings.StyxModeMonitor {
		t.Fatalf("expected previous observe/monitor restored, got phase=%s styx=%s", curPhase, curSettings.Styx.Mode)
	}
}

func TestDirectEnforceConfirmDisarmsRollback(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	curSettings := testBaselineSettings()
	curPhase := "observe"
	mgr := NewManager("", Hooks{
		Now:           func() time.Time { return now },
		GetSettings:   func() settings.RuntimeSettings { return curSettings },
		ApplySettings: func(next settings.RuntimeSettings, _ string) error { curSettings = next; return nil },
		GetPhase:      func() string { return curPhase },
		SetPhase:      func(phase, _ string) error { curPhase = phase; return nil },
	})
	if _, _, err := mgr.Apply(ApplyRequest{ProfileID: ProfileServerSovereign, Mode: ModeDirectEnforce, ConfirmMinutes: 1}); err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if mgr.Status().ConfirmMinutes != MinConfirmMinutes {
		t.Fatalf("expected confirm_minutes clamped to %d, got %d", MinConfirmMinutes, mgr.Status().ConfirmMinutes)
	}
	if _, err := mgr.Confirm(); err != nil {
		t.Fatalf("confirm failed: %v", err)
	}
	now = now.Add(10 * time.Minute)
	mgr.Tick()
	if curPhase != "enforce" || mgr.Status().RolledBackAt != nil {
		t.Fatalf("expected confirmed profile to remain in enforce, got phase=%s st=%+v", curPhase, mgr.Status())
	}
}

func TestStagedObservePromotesStepByStepAndHoldsOnEmergencyStop(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	curSettings := testBaselineSettings()
	curPhase := "observe"
	eStop := false
	mgr := NewManager("", Hooks{
		Now:           func() time.Time { return now },
		GetSettings:   func() settings.RuntimeSettings { return curSettings },
		ApplySettings: func(next settings.RuntimeSettings, _ string) error { curSettings = next; return nil },
		GetPhase:      func() string { return curPhase },
		SetPhase:      func(phase, _ string) error { curPhase = phase; return nil },
		EmergencyStop: func() bool { return eStop },
		CoreConnected: func() bool { return true },
	})
	st, _, err := mgr.Apply(ApplyRequest{ProfileID: ProfileDesktopSovereign, Mode: ModeStagedObserve, StageMinutes: 5})
	if err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if !st.StageActive || st.StageStep != "observe" || curPhase != "observe" {
		t.Fatalf("unexpected staged start: %+v phase=%s", st, curPhase)
	}

	now = now.Add(5 * time.Minute)
	mgr.Tick()
	if curPhase != "canary" || mgr.Status().StageStep != "canary" {
		t.Fatalf("expected promotion to canary, got phase=%s st=%+v", curPhase, mgr.Status())
	}

	// Emergency stop must hold promotion.
	eStop = true
	now = now.Add(5 * time.Minute)
	mgr.Tick()
	if curPhase != "canary" || !mgr.Status().StageActive {
		t.Fatalf("expected emergency stop to hold promotion at canary, got phase=%s st=%+v", curPhase, mgr.Status())
	}

	// Clearing emergency stop allows final promotion to enforce.
	eStop = false
	mgr.Tick()
	if curPhase != "enforce" || mgr.Status().StageActive {
		t.Fatalf("expected final promotion to enforce, got phase=%s st=%+v", curPhase, mgr.Status())
	}
}
