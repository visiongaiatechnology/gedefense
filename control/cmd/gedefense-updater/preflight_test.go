package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

func TestPreflightStaticFailureBlocksSuite(t *testing.T) {
	t.Parallel()
	opts := defaultOptions()
	checks, err := runPreflightSuite(t.TempDir(), opts, nil, func() int { return 1000 }, func() bool { return false }, func(string) updater.PreflightReport {
		report := updater.PreflightReport{}
		report.Add("artifact", updater.PreflightFail, "missing")
		return report
	})
	if !errors.Is(err, updater.ErrPreflight) {
		t.Fatalf("static failure: got %v, want ErrPreflight", err)
	}
	if len(checks) == 0 || checks[0].Status != updater.PreflightFail {
		t.Fatalf("checks: %+v", checks)
	}
}

func TestPreflightCandidateFailure(t *testing.T) {
	t.Parallel()
	opts := defaultOptions()
	runner := func(timeout time.Duration, name string, args ...string) (int, []byte, error) {
		return 1, []byte("configuration invalid\n"), nil
	}
	checks, err := runPreflightSuite(t.TempDir(), opts, runner, func() int { return 1000 }, func() bool { return false }, func(string) updater.PreflightReport {
		return updater.PreflightReport{}
	})
	if !errors.Is(err, updater.ErrPreflight) {
		t.Fatalf("candidate failure: got %v, want ErrPreflight", err)
	}
	found := false
	for _, check := range checks {
		if check.Name == "control-candidate-preflight" && check.Status == updater.PreflightFail {
			found = true
		}
	}
	if !found {
		t.Fatalf("candidate failure check missing: %+v", checks)
	}
}

func TestPreflightSuccessWithoutEBPFLiveProbe(t *testing.T) {
	t.Parallel()
	opts := defaultOptions()
	runnerCalled := 0
	runner := func(timeout time.Duration, name string, args ...string) (int, []byte, error) {
		runnerCalled++
		if len(args) < 2 || args[0] != "--preflight" || args[1] != "--config" {
			t.Fatalf("unexpected candidate preflight arguments: %v", args)
		}
		return 0, []byte(`{"passed":true}`), nil
	}
	checks, err := runPreflightSuite(t.TempDir(), opts, runner, func() int { return 1000 }, func() bool { return false }, func(string) updater.PreflightReport {
		return updater.PreflightReport{}
	})
	if err != nil {
		t.Fatalf("preflight suite: %v", err)
	}
	if runnerCalled != 1 {
		t.Fatalf("runner calls: %d", runnerCalled)
	}
	skips := 0
	for _, check := range checks {
		if check.Name == "ebpf-live-load" && check.Status == updater.PreflightSkip {
			skips++
		}
	}
	if skips != 1 {
		t.Fatalf("expected eBPF live-load SKIP: %+v", checks)
	}
}

func TestPreflightEBPFLiveProbePolicy(t *testing.T) {
	t.Parallel()
	opts := defaultOptions()
	opts.ebpfLiveProbe = true
	staticPass := func(string) updater.PreflightReport { return updater.PreflightReport{} }
	candidatePass := func(time.Duration, string, ...string) (int, []byte, error) { return 0, nil, nil }

	// Non-root: SKIP, no failure.
	checks, err := runPreflightSuite(t.TempDir(), opts, candidatePass, func() int { return 1000 }, func() bool { return true }, staticPass)
	if err != nil {
		t.Fatalf("non-root probe: %v", err)
	}
	assertCheckStatus(t, checks, "ebpf-live-load", updater.PreflightSkip)

	// Root without bpffs/CAP_BPF: SKIP, no failure.
	checks, err = runPreflightSuite(t.TempDir(), opts, candidatePass, func() int { return 0 }, func() bool { return false }, staticPass)
	if err != nil {
		t.Fatalf("no-cap probe: %v", err)
	}
	assertCheckStatus(t, checks, "ebpf-live-load", updater.PreflightSkip)

	// Root with bpffs: the probe is critical and its failure blocks.
	probeFail := func(_ time.Duration, name string, args ...string) (int, []byte, error) {
		if strings.Contains(name, "bpftool") || (len(args) > 0 && args[0] == "prog") {
			return 1, []byte("verifier rejected"), nil
		}
		return 0, nil, nil
	}
	opts.bpftoolPath = "/usr/sbin/bpftool"
	if _, err := runPreflightSuite(t.TempDir(), opts, probeFail, func() int { return 0 }, func() bool { return true }, staticPass); !errors.Is(err, updater.ErrPreflight) {
		t.Fatalf("critical eBPF probe failure: got %v, want ErrPreflight", err)
	}

	// Root with bpffs and successful load: PASS.
	probePass := func(_ time.Duration, name string, args ...string) (int, []byte, error) {
		if len(args) > 0 && args[0] == "prog" {
			return 0, nil, nil
		}
		return 0, nil, nil
	}
	checks, err = runPreflightSuite(t.TempDir(), opts, probePass, func() int { return 0 }, func() bool { return true }, staticPass)
	if err != nil {
		t.Fatalf("successful eBPF probe: %v", err)
	}
	assertCheckStatus(t, checks, "ebpf-live-load", updater.PreflightPass)
}

func TestExecCommandRunner(t *testing.T) {
	t.Parallel()
	if code, _, err := execCommandRunner(5*time.Second, "/bin/true"); err != nil || code != 0 {
		t.Fatalf("/bin/true: code=%d err=%v", code, err)
	}
	if code, _, err := execCommandRunner(5*time.Second, "/bin/false"); err != nil || code == 0 {
		t.Fatalf("/bin/false: code=%d err=%v", code, err)
	}
	if _, _, err := execCommandRunner(100*time.Millisecond, "/bin/sleep", "5"); err == nil {
		t.Fatal("timeout must be reported")
	}
}

func TestBoundedPreflightOutput(t *testing.T) {
	t.Parallel()
	raw := []byte("line one\nline two\x00with control")
	sanitized := boundedPreflightOutput(raw)
	if strings.ContainsAny(sanitized, "\n\x00") {
		t.Fatalf("output not sanitized: %q", sanitized)
	}
	long := strings.Repeat("x", preflightOutputLimit)
	if len(boundedPreflightOutput([]byte(long))) > preflightOutputLimit/4 {
		t.Fatal("output not bounded")
	}
}

func assertCheckStatus(t *testing.T, checks []updater.PreflightCheck, name string, status updater.PreflightStatus) {
	t.Helper()
	for _, check := range checks {
		if check.Name == name {
			if check.Status != status {
				t.Fatalf("check %s status: got %s, want %s", name, check.Status, status)
			}
			return
		}
	}
	t.Fatalf("check %s missing in %+v", name, checks)
}

func TestPreflightCommandEnvSetsReleaseRootForControlCandidate(t *testing.T) {
	t.Parallel()
	env := preflightCommandEnv("/opt/vgt/gedefense/releases/6.4.1.staging-123/bin/gedefense-control", []string{"--preflight", "--config", "/etc/vgt/gedefense/gedefense.toml"})
	found := false
	for _, entry := range env {
		if entry == "VGT_RELEASE_ROOT=/opt/vgt/gedefense/releases/6.4.1.staging-123" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected VGT_RELEASE_ROOT in control preflight env: %v", env)
	}
	otherEnv := preflightCommandEnv("/usr/sbin/bpftool", []string{"prog", "load"})
	for _, entry := range otherEnv {
		if strings.HasPrefix(entry, "VGT_RELEASE_ROOT=") {
			t.Fatalf("unexpected VGT_RELEASE_ROOT for non-control binary: %v", otherEnv)
		}
	}
}
