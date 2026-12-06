// STATUS: V6.4.0 AP 6
package main

// V6.4.0 FIND-001 regression tests: the privileged worker applies the same
// hybrid-PQC policy as the control-plane pre-verification.

import (
	"errors"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

func TestProductionUpdaterConfigAppliesWindowPolicy(t *testing.T) {
	base := updater.DefaultConfig()
	t.Setenv(updater.HybridRootKeysEnv, "")
	t.Setenv(updater.LegacyVerifyEnv, "1")
	legacy, err := productionUpdaterConfig(base)
	if err != nil {
		t.Fatalf("open window without registry: %v", err)
	}
	if legacy.RequireHybrid {
		t.Fatal("hybrid must not be required without a pinned registry")
	}

	t.Setenv(updater.LegacyVerifyEnv, "0")
	if _, err := productionUpdaterConfig(base); !errors.Is(err, updater.ErrHybridRegistryRequired) {
		t.Fatalf("closed window without registry: got %v, want ErrHybridRegistryRequired", err)
	}
}

// TestWorkerApplyFailsClosedOnHybridConfigError proves the runApply wiring: a
// rejected hybrid-PQC trust configuration aborts the update before any slot or
// window mutation (exit 3), instead of falling back to Ed25519-only.
func TestWorkerApplyFailsClosedOnHybridConfigError(t *testing.T) {
	env := newWorkerTestEnv(t)
	env.deps.configFromEnvironment = func(updater.Config) (updater.Config, error) {
		return updater.Config{}, updater.ErrHybridRegistryRequired
	}
	bundle := env.buildBundle(t, "6.4.0", "bundle-6.4.0")
	args := append([]string{"--apply"}, append(env.commonArgs(), bundle)...)
	if code := run(args, env.deps); code != exitVerify {
		t.Fatalf("trust-config failure: exit %d, want %d (stderr=%s)", code, exitVerify, env.stderr.String())
	}
	if current := env.currentVersion(t); current != "" {
		t.Fatalf("rejected trust config must not change current: %q", current)
	}
	if !strings.Contains(env.stdout.String(), "trust-config") {
		t.Fatalf("missing trust-config audit line: %s", env.stdout.String())
	}
}
