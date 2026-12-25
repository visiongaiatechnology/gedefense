// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

func TestTitanPolicyPersistenceAndValidation(t *testing.T) {
	t.Run("policy change persists and survives restart", func(t *testing.T) {
		rig := newTestRig(t, nil)
		status, err := rig.engine.ApplyPolicy(config.TitanModeStrict, true, true, "operator enables strict containment for the pilot")
		if err != nil {
			t.Fatalf("policy change rejected: %v", err)
		}
		if status.Mode != config.TitanModeStrict || !status.Armed || !status.AutoContain {
			t.Fatalf("policy status not updated: %+v", status)
		}
		if !rig.evidence.hasKind("titan.policy.updated") {
			t.Fatal("policy change was not evidenced")
		}
		info, err := os.Stat(rig.cfg.PolicyFile)
		if err != nil {
			t.Fatalf("policy file missing: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("policy file mode = %o, want 600", info.Mode().Perm())
		}
		restarted := newTestRigForCfg(t, rig.cfg, rig.stateDir)
		if got := restarted.engine.Status(); got.Mode != config.TitanModeStrict || !got.Armed || !got.AutoContain {
			t.Fatalf("persisted policy not restored: %+v", got)
		}
	})

	t.Run("invalid policy and reason are rejected without state change", func(t *testing.T) {
		rig := newTestRig(t, nil)
		before := rig.engine.Status()
		if _, err := rig.engine.ApplyPolicy(config.TitanMode("NOPE"), false, false, "operator supplies an invalid mode value"); err == nil {
			t.Fatal("invalid mode accepted")
		}
		if _, err := rig.engine.ApplyPolicy(config.TitanModeStrict, true, true, "short"); err == nil {
			t.Fatal("short reason accepted")
		}
		if _, err := rig.engine.ApplyPolicy(config.TitanModeStrict, true, true, "bad\x00reason here"); err == nil {
			t.Fatal("control character reason accepted")
		}
		after := rig.engine.Status()
		if after.Mode != before.Mode || after.Armed != before.Armed {
			t.Fatalf("rejected policy mutated state: %+v", after)
		}
	})

	t.Run("corrupt policy falls back without destroying the file", func(t *testing.T) {
		base := t.TempDir()
		stateDir := filepath.Join(base, "state")
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		policyPath := filepath.Join(stateDir, "titan-policy.json")
		corrupt := []byte("not-a-policy")
		if err := os.WriteFile(policyPath, corrupt, 0o600); err != nil {
			t.Fatal(err)
		}
		root := filepath.Join(base, "roots")
		if err := os.MkdirAll(root, 0o700); err != nil {
			t.Fatal(err)
		}
		cfg := config.DefaultTitanConfig()
		cfg.Roots = []string{root}
		cfg.PolicyFile = policyPath
		cfg.JournalFile = filepath.Join(stateDir, "titan-journal.json")
		engine, err := NewEngine(cfg, Deps{Version: titanTestVersion, DataRoot: stateDir, Now: func() time.Time { return time.Now().UTC() }})
		if err != nil {
			t.Fatalf("corrupt policy stopped the engine: %v", err)
		}
		if engine.loadWarning == "" {
			t.Fatal("corrupt policy was not surfaced")
		}
		if engine.Status().Mode != config.TitanModeObserve {
			t.Fatalf("corrupt policy did not fall back to configured defaults: %+v", engine.Status())
		}
		preserved, err := os.ReadFile(policyPath)
		if err != nil || string(preserved) != string(corrupt) {
			t.Fatalf("corrupt policy was modified: %v", err)
		}
	})

	t.Run("persistence failure reverts the in-memory policy", func(t *testing.T) {
		rig := newTestRig(t, nil)
		if err := os.MkdirAll(rig.cfg.PolicyFile, 0o700); err != nil {
			t.Fatal(err)
		}
		before := rig.engine.Status()
		if _, err := rig.engine.ApplyPolicy(config.TitanModeContain, true, false, "operator enables containment while storage is broken"); err == nil {
			t.Fatal("persistence failure was reported as success")
		}
		if got := rig.engine.Status(); got.Mode != before.Mode || got.Armed != before.Armed {
			t.Fatalf("failed persistence left a changed policy: %+v", got)
		}
	})

	t.Run("configuration validation", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*config.TitanConfig)
			valid  bool
		}{
			{"default", func(*config.TitanConfig) {}, true},
			{"strict mode", func(c *config.TitanConfig) { c.Mode = "strict" }, true},
			{"invalid mode", func(c *config.TitanConfig) { c.Mode = "bogus" }, false},
			{"relative root", func(c *config.TitanConfig) { c.Roots = []string{"relative/path"} }, false},
			{"filesystem root", func(c *config.TitanConfig) { c.Roots = []string{"/"} }, false},
			{"nul path", func(c *config.TitanConfig) { c.Roots = []string{"/tmp/a\x00b"} }, false},
			{"too few events", func(c *config.TitanConfig) { c.MaxEvents = 1 }, false},
			{"too many bytes", func(c *config.TitanConfig) { c.MaxFileBytes = 1 << 40 }, false},
			{"journal outside bounds", func(c *config.TitanConfig) { c.JournalMaxBytes = 1 }, false},
		}
		for _, testCase := range cases {
			t.Run(testCase.name, func(t *testing.T) {
				cfg := config.DefaultTitanConfig()
				cfg.Roots = []string{"/tmp"}
				testCase.mutate(&cfg)
				err := config.ValidateTitanConfig(&cfg)
				if testCase.valid && err != nil {
					t.Fatalf("valid config rejected: %v", err)
				}
				if !testCase.valid && err == nil {
					t.Fatal("invalid config accepted")
				}
			})
		}
		full := config.DefaultConfig()
		full.Titan.Roots = []string{"/tmp"}
		if err := config.AssignTitanConfig(&full, "mode", "\"contain\""); err != nil || full.Titan.Mode != "contain" {
			t.Fatalf("assign titan.mode: %v %q", err, full.Titan.Mode)
		}
		if err := config.AssignTitanConfig(&full, "unknown", "true"); err == nil {
			t.Fatal("unknown titan key accepted")
		}
	})
}

func newTestRigForCfg(t *testing.T, cfg config.TitanConfig, stateDir string) *testRig {
	t.Helper()
	rig := &testRig{
		t: t, cfg: cfg, stateDir: stateDir,
		fim: newFakeFIM(), packages: newFakePackages(), xdrContext: &fakeContext{},
		containment: newFakeContainment(), evidence: &fakeEvidence{},
		now: time.Date(2026, 10, 22, 20, 0, 0, 0, time.UTC),
	}
	var containment Containment = rig.containment
	deps := Deps{
		Version: titanTestVersion, DataRoot: stateDir,
		FIM: rig.fim, Packages: rig.packages, Context: rig.xdrContext, Containment: containment,
		Evidence: rig.evidence.Record,
		Events:   func(state.Event) {},
		Now:      func() time.Time { return rig.now },
	}
	engine, err := NewEngine(cfg, deps)
	if err != nil {
		t.Fatalf("NewEngine() error: %v", err)
	}
	rig.engine = engine
	return rig
}

func TestTitanReviewFlow(t *testing.T) {
	rig := newTestRig(t, nil)
	event := rig.observe(rig.write("review.bin", "payload"), ChangeCreated)
	if got := rig.engine.Status().OpenFindings; got != 1 {
		t.Fatalf("open findings = %d, want 1", got)
	}
	updated, err := rig.engine.Review(event.ID, "REVIEWED", "operator reviewed the dropped file and accepted the finding")
	if err != nil {
		t.Fatalf("review failed: %v", err)
	}
	if updated.Review != "REVIEWED" || updated.ReviewReason == "" {
		t.Fatalf("review state not recorded: %+v", updated)
	}
	if got := rig.engine.Status().OpenFindings; got != 0 {
		t.Fatalf("open findings after review = %d, want 0", got)
	}
	if !rig.evidence.hasKind("titan.review") {
		t.Fatal("review was not evidenced")
	}
	if _, err := rig.engine.Review(event.ID, "SOMETHING", "operator supplies an invalid review decision"); err == nil {
		t.Fatal("invalid review decision accepted")
	}
	if _, err := rig.engine.Review("deadbeefdeadbeef", "REVIEWED", "operator reviews an unknown event identifier"); err == nil {
		t.Fatal("unknown event accepted")
	}
	if _, err := rig.engine.Review(event.ID, "ESCALATED", "short"); err == nil {
		t.Fatal("short review reason accepted")
	}
}
