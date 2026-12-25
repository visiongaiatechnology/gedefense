package state

// Internal tests for the pure Titan exec-gate core-mode projection (Welle 2C).
// The root compatibility path (root *TitanExecStatus, applyDynamicCoreMode and
// the end-to-end status endpoint) is pinned unchanged by
// status_core_mode_test.go.

import (
	"testing"
)

func TestCoreModeConstants(t *testing.T) {
	t.Parallel()
	if CoreModeOfflineValue != "offline" || CoreModeTitanExecPrefix != "titan-exec:" ||
		CoreModeTitanExecInactive != "inactive" || CoreModeTitanExecUnknown != "unknown" {
		t.Fatalf("core-mode ABI constants changed: %q %q %q %q",
			CoreModeOfflineValue, CoreModeTitanExecPrefix, CoreModeTitanExecInactive, CoreModeTitanExecUnknown)
	}
}

func TestTitanExecCoreModeToken(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		in        TitanExecMode
		wantToken string
		wantKnown bool
	}{
		{"applied off", TitanExecMode{State: "applied", Enabled: true, Mode: "off"}, "off", true},
		{"applied observe", TitanExecMode{State: "applied", Enabled: true, Mode: "observe"}, "observe", true},
		{"applied contain", TitanExecMode{State: "applied", Enabled: true, Mode: "contain"}, "contain", true},
		{"applied strict", TitanExecMode{State: "applied", Enabled: true, Mode: "strict"}, "strict", true},
		{"applied untrusted", TitanExecMode{State: "applied", Enabled: true, Mode: "untrusted"}, "untrusted", true},
		{"applied disabled overrides the mode", TitanExecMode{State: "applied", Enabled: false, Mode: "untrusted"}, "off", true},
		{"applied disabled without mode", TitanExecMode{State: "applied", Enabled: false}, "off", true},
		{"applied empty mode is unknown", TitanExecMode{State: "applied", Enabled: true, Mode: ""}, "unknown", true},
		{"applied invalid mode is unknown", TitanExecMode{State: "applied", Enabled: true, Mode: "enforcing"}, "unknown", true},
		{"applied mode is case-sensitive", TitanExecMode{State: "applied", Enabled: true, Mode: "Untrusted"}, "unknown", true},
		{"inactive hook", TitanExecMode{State: "inactive", Enabled: true, Mode: "strict"}, "inactive", true},
		{"unavailable hook", TitanExecMode{State: "unavailable", Enabled: true, Mode: "untrusted"}, "inactive", true},
		{"failed sync", TitanExecMode{State: "failed", Enabled: true, Mode: "untrusted"}, "unknown", true},
		{"pending sync", TitanExecMode{State: "pending", Enabled: true, Mode: "untrusted"}, "unknown", true},
		{"capability missing keeps the core token", TitanExecMode{State: "capability-missing"}, "", false},
		{"capability missing ignores a requested mode", TitanExecMode{State: "capability-missing", Enabled: true, Mode: "strict"}, "", false},
		{"unknown state", TitanExecMode{State: "mystery", Enabled: true, Mode: "untrusted"}, "", false},
		{"zero value is unwired", TitanExecMode{}, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			token, known := TitanExecCoreModeToken(tc.in)
			if token != tc.wantToken || known != tc.wantKnown {
				t.Fatalf("TitanExecCoreModeToken(%+v) = (%q, %v), want (%q, %v)", tc.in, token, known, tc.wantToken, tc.wantKnown)
			}
		})
	}
}

func TestCoreModeWithTitanExec(t *testing.T) {
	t.Parallel()
	applied := func(mode string) TitanExecMode {
		return TitanExecMode{State: "applied", Enabled: true, Mode: mode}
	}
	cases := []struct {
		name     string
		coreMode string
		titan    TitanExecMode
		want     string
	}{
		{"no wiring keeps the boot token", "native+titan-exec:off", TitanExecMode{}, "native+titan-exec:off"},
		{
			"applied untrusted replaces the boot token and keeps other suffixes",
			"native+styx-rx+titan-exec:off+lockdown:off",
			applied("untrusted"),
			"native+styx-rx+titan-exec:untrusted+lockdown:off",
		},
		{"applied observe", "native+titan-exec:off", applied("observe"), "native+titan-exec:observe"},
		{"applied contain", "native+titan-exec:off", applied("contain"), "native+titan-exec:contain"},
		{"applied strict", "native+titan-exec:off", applied("strict"), "native+titan-exec:strict"},
		{"applied off", "native+titan-exec:untrusted", applied("off"), "native+titan-exec:off"},
		{"disabled gate is off", "native+titan-exec:untrusted", TitanExecMode{State: "applied", Enabled: false, Mode: "untrusted"}, "native+titan-exec:off"},
		{"inactive hook", "native+titan-exec:strict", TitanExecMode{State: "inactive", Enabled: true, Mode: "strict"}, "native+titan-exec:inactive"},
		{"unavailable hook is inactive", "native+titan-exec:strict", TitanExecMode{State: "unavailable", Enabled: true, Mode: "strict"}, "native+titan-exec:inactive"},
		{"failed sync is unknown", "native+titan-exec:off", TitanExecMode{State: "failed", Enabled: true, Mode: "untrusted"}, "native+titan-exec:unknown"},
		{"pending sync is unknown", "native+titan-exec:off", TitanExecMode{State: "pending", Enabled: true, Mode: "untrusted"}, "native+titan-exec:unknown"},
		{"capability missing keeps the core token", "native+titan-exec:off", TitanExecMode{State: "capability-missing"}, "native+titan-exec:off"},
		{"applied without a usable mode is unknown", "native+titan-exec:off", applied(""), "native+titan-exec:unknown"},
		{"applied invalid mode is unknown", "native+titan-exec:off", applied("enforcing"), "native+titan-exec:unknown"},
		{"offline core is left alone", "offline", applied("untrusted"), "offline"},
		{"offline core is matched case-insensitively", " OffLine ", applied("untrusted"), " OffLine "},
		{"offline prefix with suffix is still rewritten", "offline+titan-exec:off", applied("untrusted"), "offline+titan-exec:untrusted"},
		{"empty mode is left alone", "", applied("untrusted"), ""},
		{"whitespace mode is left alone", "   ", applied("untrusted"), "   "},
		{"undocumented mode string is not rewritten", "native+styx-rx", applied("untrusted"), "native+styx-rx"},
		{"near-prefix is not rewritten", "native+xtitan-exec:off", applied("untrusted"), "native+xtitan-exec:off"},
		{"every titan-exec segment is rewritten", "native+titan-exec:off+styx-rx+titan-exec:old", applied("untrusted"), "native+titan-exec:untrusted+styx-rx+titan-exec:untrusted"},
		{"empty suffix token is rewritten", "native+titan-exec:", applied("untrusted"), "native+titan-exec:untrusted"},
		{"trailing space is not preserved around a replaced part", "native+titan-exec:off ", applied("untrusted"), "native+titan-exec:untrusted"},
		{"a leading space prevents the prefix match", "native+ titan-exec:off", applied("untrusted"), "native+ titan-exec:off"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := CoreModeWithTitanExec(tc.coreMode, tc.titan); got != tc.want {
				t.Fatalf("CoreModeWithTitanExec(%q, %+v) = %q, want %q", tc.coreMode, tc.titan, got, tc.want)
			}
		})
	}
}
