package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

// currentVersion reads the installed current version through a fresh updater.
func (env *workerTestEnv) currentVersion(t *testing.T) string {
	t.Helper()
	instance, err := updater.New(updater.Config{RootDir: env.root, PinnedReleasePublicKey: env.public})
	if err != nil {
		t.Fatalf("updater.New: %v", err)
	}
	state, err := instance.Current()
	if err != nil {
		t.Fatalf("Current: %v", err)
	}
	return state.Current
}

func TestWorkerApplyDirectBundle(t *testing.T) {
	t.Parallel()
	env := newWorkerTestEnv(t)
	bundle := env.buildBundle(t, "6.4.0", "bundle-6.4.0")
	args := append([]string{"--apply"}, append(env.commonArgs(), bundle)...)
	if code := run(args, env.deps); code != exitOK {
		t.Fatalf("apply: exit %d stderr=%s", code, env.stderr.String())
	}
	if current := env.currentVersion(t); current != "6.4.0" {
		t.Fatalf("current version: %q", current)
	}
	if !strings.Contains(env.stdout.String(), "apply.applied") {
		t.Fatalf("audit line missing: %s", env.stdout.String())
	}
	if _, err := os.Lstat(filepath.Join(env.root, "releases", "6.4.0", "bin", "gedefense-control")); err != nil {
		t.Fatalf("installed slot artifact missing: %v", err)
	}
}

func TestWorkerApplyStagedJobFile(t *testing.T) {
	t.Parallel()
	env := newWorkerTestEnv(t)
	env.buildBundle(t, "6.4.0", "bundle-6.4.0")
	jobPath := env.writeJob(t, "update.vgtupdate", "bundle-6.4.0")
	if code := run(append([]string{"--apply"}, env.commonArgs()...), env.deps); code != exitOK {
		t.Fatalf("apply job: exit %d stderr=%s", code, env.stderr.String())
	}
	if _, err := os.Lstat(jobPath); !os.IsNotExist(err) {
		t.Fatalf("successful job file must be removed: %v", err)
	}
	if current := env.currentVersion(t); current != "6.4.0" {
		t.Fatalf("current version: %q", current)
	}
}

func TestWorkerHealthRollback(t *testing.T) {
	t.Parallel()
	env := newWorkerTestEnv(t)
	first := env.buildBundle(t, "6.4.0", "bundle-6.4.0")
	if code := run(append([]string{"--apply"}, append(env.commonArgs(), first)...), env.deps); code != exitOK {
		t.Fatalf("first apply: exit %d stderr=%s", code, env.stderr.String())
	}
	env.poller = degradedTestPoller
	second := env.buildBundle(t, "6.4.1", "bundle-6.4.1")
	if code := run(append([]string{"--apply"}, append(env.commonArgs(), second)...), env.deps); code != exitHealthRollback {
		t.Fatalf("degraded apply: exit %d, want %d (stderr=%s)", code, exitHealthRollback, env.stderr.String())
	}
	if current := env.currentVersion(t); current != "6.4.0" {
		t.Fatalf("rollback target: current=%q, want 6.4.0", current)
	}
	if !strings.Contains(env.stdout.String(), "rollback.applied") {
		t.Fatalf("rollback audit line missing: %s", env.stdout.String())
	}
}

func TestWorkerPreflightFailureBlocksCommit(t *testing.T) {
	t.Parallel()
	env := newWorkerTestEnv(t)
	env.hook = func(*updater.VerifiedRelease) error { return errors.New("critical preflight failed") }
	env.buildBundle(t, "6.4.0", "bundle-6.4.0")
	jobPath := env.writeJob(t, "preflight.vgtupdate", "bundle-6.4.0")
	if code := run(append([]string{"--apply"}, env.commonArgs()...), env.deps); code != exitPreflight {
		t.Fatalf("preflight failure: exit %d, want %d (stderr=%s)", code, exitPreflight, env.stderr.String())
	}
	if current := env.currentVersion(t); current != "" {
		t.Fatalf("failed preflight must not activate a release: current=%q", current)
	}
	if _, err := os.Lstat(filepath.Join(env.root, "releases", "6.4.0")); !os.IsNotExist(err) {
		t.Fatalf("failed preflight must not create a release slot: %v", err)
	}
	if _, err := os.Lstat(jobPath); !os.IsNotExist(err) {
		t.Fatalf("failed job must be moved out of the staged queue: %v", err)
	}
	rejected, err := os.ReadDir(filepath.Join(env.root, "updates", "rejected"))
	if err != nil || len(rejected) != 1 {
		t.Fatalf("rejected job missing: entries=%v err=%v", rejected, err)
	}
}

func TestWorkerVerificationFailure(t *testing.T) {
	t.Parallel()
	env := newWorkerTestEnv(t)
	bundle := env.buildBundle(t, "6.4.0", "bundle-6.4.0")
	if err := os.Remove(filepath.Join(bundle, "SHA256SUMS")); err != nil {
		t.Fatalf("remove checksums: %v", err)
	}
	if code := run(append([]string{"--apply"}, append(env.commonArgs(), bundle)...), env.deps); code != exitVerify {
		t.Fatalf("verification failure: exit %d, want %d (stderr=%s)", code, exitVerify, env.stderr.String())
	}
	if current := env.currentVersion(t); current != "" {
		t.Fatalf("rejected bundle must not change current: %q", current)
	}
}

func TestWorkerHealthTokenUnavailableFailsClosed(t *testing.T) {
	t.Parallel()
	env := newWorkerTestEnv(t)
	env.deps.readToken = func(string) (string, error) { return "", errors.New("token unreadable") }
	bundle := env.buildBundle(t, "6.4.0", "bundle-6.4.0")
	if code := run(append([]string{"--apply"}, append(env.commonArgs(), bundle)...), env.deps); code != exitHealthRollback {
		t.Fatalf("token failure: exit %d, want %d", code, exitHealthRollback)
	}
	if !strings.Contains(env.stdout.String(), "rollback.failed") {
		t.Fatalf("missing fail-closed rollback audit: %s", env.stdout.String())
	}
}

func TestWorkerRejectsDowngradeByDefault(t *testing.T) {
	t.Parallel()
	env := newWorkerTestEnv(t)
	first := env.buildBundle(t, "6.4.1", "bundle-6.4.1")
	if code := run(append([]string{"--apply"}, append(env.commonArgs(), first)...), env.deps); code != exitOK {
		t.Fatalf("first apply: exit %d stderr=%s", code, env.stderr.String())
	}
	lower := env.buildBundle(t, "6.4.0", "bundle-6.4.0")
	if code := run(append([]string{"--apply"}, append(env.commonArgs(), lower)...), env.deps); code != exitVerify {
		t.Fatalf("downgrade: exit %d, want %d (stderr=%s)", code, exitVerify, env.stderr.String())
	}
	if current := env.currentVersion(t); current != "6.4.1" {
		t.Fatalf("downgrade must not change current: %q", current)
	}
}
