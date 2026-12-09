package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

// fakeClock is a deterministic health-gate clock for worker tests.
type fakeClock struct {
	now time.Time
}

func (clock *fakeClock) Now() time.Time { return clock.now }

func (clock *fakeClock) Sleep(duration time.Duration) { clock.now = clock.now.Add(duration) }

// workerTestEnv bundles the injected dependencies of one worker test.
type workerTestEnv struct {
	root    string
	staged  string
	run     string
	private ed25519.PrivateKey
	public  ed25519.PublicKey
	stdout  bytes.Buffer
	stderr  bytes.Buffer
	clock   *fakeClock
	poller  updater.StatusPoller
	hook    updater.PreflightHook
	hookErr error
	deps    *dependencies
}

func newWorkerTestEnv(t *testing.T) *workerTestEnv {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate test release key: %v", err)
	}
	root := t.TempDir()
	staged := filepath.Join(t.TempDir(), "staged")
	run := t.TempDir()
	for _, directory := range []string{staged, run} {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", directory, err)
		}
	}
	fixed := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	env := &workerTestEnv{
		root:    root,
		staged:  staged,
		run:     run,
		private: privateKey,
		public:  publicKey,
		clock:   &fakeClock{now: fixed},
	}
	env.deps = &dependencies{
		stdout: &env.stdout,
		stderr: &env.stderr,
		now:    func() time.Time { return fixed },
		defaultConfig: func() updater.Config {
			return updater.Config{PinnedReleasePublicKey: publicKey}
		},
		newUpdater: updater.New,
		readToken:  func(string) (string, error) { return testToken, nil },
		newHealthPoller: func(string, string) (updater.StatusPoller, error) {
			if env.poller == nil {
				return healthyTestPoller, nil
			}
			return env.poller, nil
		},
		preflightFactory: func(options) (updater.PreflightHook, error) {
			if env.hookErr != nil {
				return nil, env.hookErr
			}
			if env.hook == nil {
				return func(*updater.VerifiedRelease) error { return nil }, nil
			}
			return env.hook, nil
		},
		healthClock: env.clock,
	}
	return env
}

func healthyTestPoller() (updater.StatusSnapshot, error) {
	return updater.StatusSnapshot{Enforce: true, KernelPolicyVerified: true, XDRDegraded: false, L7Healthy: true}, nil
}

func degradedTestPoller() (updater.StatusSnapshot, error) {
	return updater.StatusSnapshot{Enforce: false, KernelPolicyVerified: false, XDRDegraded: true, L7Healthy: false}, nil
}

// commonArgs returns the shared worker flags for one invocation.
func (env *workerTestEnv) commonArgs() []string {
	return []string{
		"--root", env.root,
		"--staged-dir", env.staged,
		"--run-dir", env.run,
		"--rejected-dir", filepath.Join(env.root, "updates", "rejected"),
		"--token-file", filepath.Join(env.root, "unused-token"),
		"--health-window", "45s",
		"--health-poll-interval", "1s",
	}
}

// buildBundle builds a valid signed A/B bundle for version inside the staged
// directory and returns its path.
func (env *workerTestEnv) buildBundle(t *testing.T, version, name string) string {
	t.Helper()
	return env.buildBundleAt(t, version, filepath.Join(env.staged, name))
}

// buildBundleAt builds a valid signed A/B bundle for version at target.
func (env *workerTestEnv) buildBundleAt(t *testing.T, version, target string) string {
	t.Helper()
	releaseTree := t.TempDir()
	for _, relative := range updater.PayloadArtifactPaths() {
		path := filepath.Join(releaseTree, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir release tree: %v", err)
		}
		if err := os.WriteFile(path, []byte("payload "+relative+" "+version+"\n"), updater.ExpectedFileMode(relative)); err != nil {
			t.Fatalf("write release artifact: %v", err)
		}
	}
	if err := os.MkdirAll(filepath.Join(releaseTree, "share"), 0o755); err != nil {
		t.Fatalf("mkdir share: %v", err)
	}
	if err := os.WriteFile(filepath.Join(releaseTree, "share", "VERSION"), []byte(version+"\n"), 0o644); err != nil {
		t.Fatalf("write VERSION: %v", err)
	}
	parsed, err := updater.ParseVersion(version)
	if err != nil {
		t.Fatalf("parse version: %v", err)
	}
	if err := updater.WriteABBundleDirectory(releaseTree, target, parsed, env.clock.now.Add(-time.Minute), env.private); err != nil {
		t.Fatalf("build bundle: %v", err)
	}
	return target
}

// writeJob writes a staged .vgtupdate job referencing bundleName.
func (env *workerTestEnv) writeJob(t *testing.T, name, bundleName string) string {
	t.Helper()
	job := map[string]string{"schema": updateJobSchema, "bundle": bundleName}
	raw, err := json.Marshal(job)
	if err != nil {
		t.Fatalf("marshal job: %v", err)
	}
	jobPath := filepath.Join(env.staged, name)
	if err := os.WriteFile(jobPath, raw, 0o644); err != nil {
		t.Fatalf("write job: %v", err)
	}
	return jobPath
}

func TestWorkerCLIBasics(t *testing.T) {
	t.Parallel()
	env := newWorkerTestEnv(t)
	if code := run(nil, env.deps); code != exitUsage {
		t.Fatalf("no args: exit %d, want %d", code, exitUsage)
	}
	env.stdout.Reset()
	if code := run([]string{"--version"}, env.deps); code != exitOK || !strings.Contains(env.stdout.String(), "gedefense-updater") {
		t.Fatalf("--version: exit=%d stdout=%q", code, env.stdout.String())
	}
	if code := run([]string{"--help"}, env.deps); code != exitOK {
		t.Fatalf("--help: exit %d", code)
	}
	if code := run([]string{"--unknown-command"}, env.deps); code != exitUsage {
		t.Fatalf("unknown command: exit %d", code)
	}
}

func TestWorkerStatusEmptyState(t *testing.T) {
	t.Parallel()
	env := newWorkerTestEnv(t)
	args := append([]string{"--status"}, env.commonArgs()...)
	if code := run(args, env.deps); code != exitOK {
		t.Fatalf("status: exit %d stderr=%s", code, env.stderr.String())
	}
	if !strings.Contains(env.stdout.String(), statusSchema) {
		t.Fatalf("status output missing schema: %s", env.stdout.String())
	}
}

func TestWorkerRollbackWithoutPreviousFails(t *testing.T) {
	t.Parallel()
	env := newWorkerTestEnv(t)
	args := append([]string{"--rollback"}, env.commonArgs()...)
	if code := run(args, env.deps); code != exitState {
		t.Fatalf("rollback without previous: exit %d, want %d (stderr=%s)", code, exitState, env.stderr.String())
	}
}

func TestWorkerCleanupStaging(t *testing.T) {
	t.Parallel()
	env := newWorkerTestEnv(t)
	stale := filepath.Join(env.root, "releases", "6.4.0.staging-deadbeef")
	if err := os.MkdirAll(stale, 0o755); err != nil {
		t.Fatalf("mkdir stale staging: %v", err)
	}
	args := append([]string{"--cleanup-staging"}, env.commonArgs()...)
	if code := run(args, env.deps); code != exitOK {
		t.Fatalf("cleanup: exit %d stderr=%s", code, env.stderr.String())
	}
	if _, err := os.Lstat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale staging directory not removed: %v", err)
	}
}

func TestWorkerJobResolutionErrors(t *testing.T) {
	t.Parallel()
	env := newWorkerTestEnv(t)
	// No staged job directory at all.
	args := []string{"--apply", "--root", env.root, "--staged-dir", filepath.Join(env.root, "missing-staged"), "--run-dir", env.run, "--token-file", filepath.Join(env.root, "unused-token"), "--health-window", "45s", "--health-poll-interval", "1s"}
	if code := run(args, env.deps); code != exitUsage {
		t.Fatalf("missing staged directory: exit %d, want %d", code, exitUsage)
	}
	// Multiple jobs are ambiguous.
	env.buildBundle(t, "6.4.0", "bundle-a")
	env.buildBundle(t, "6.4.1", "bundle-b")
	env.writeJob(t, "a.vgtupdate", "bundle-a")
	env.writeJob(t, "b.vgtupdate", "bundle-b")
	if code := run(append([]string{"--apply"}, env.commonArgs()...), env.deps); code != exitUsage {
		t.Fatalf("multiple jobs: exit %d, want %d", code, exitUsage)
	}
	// A bundle outside the staged directory is rejected.
	outside := env.buildBundleAt(t, "6.4.2", filepath.Join(t.TempDir(), "outside-bundle"))
	if code := run(append([]string{"--apply"}, append(env.commonArgs(), outside)...), env.deps); code != exitUsage {
		t.Fatalf("bundle outside staged dir: exit %d, want %d", code, exitUsage)
	}
}

func TestProductionDependenciesWireWindowAndHealthClients(t *testing.T) {
	t.Parallel()
	deps := productionDependencies()
	if deps == nil {
		t.Fatal("productionDependencies returned nil")
	}
	if deps.newWindowClient == nil {
		t.Fatal("productionDependencies must wire newWindowClient for signed update windows")
	}
	if deps.newHealthPoller == nil {
		t.Fatal("productionDependencies must wire newHealthPoller for post-swap health gate")
	}
}
