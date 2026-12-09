package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

// writeExecutable creates one regular executable file for path-validation tests.
func writeExecutable(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/true\n"), mode); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod: %v", err)
	}
}

func TestValidateCandidateExecutableAcceptsRegularExecutableInsideSlot(t *testing.T) {
	t.Parallel()
	tree := t.TempDir()
	candidate := filepath.Join(tree, "bin", "gedefense-control")
	writeExecutable(t, candidate, 0o755)
	validated, err := validateCandidateExecutable(tree)
	if err != nil {
		t.Fatalf("valid candidate rejected: %v", err)
	}
	if validated != candidate {
		t.Fatalf("validated path: got %q, want %q", validated, candidate)
	}
	if !filepath.IsAbs(validated) {
		t.Fatalf("validated path is not absolute: %q", validated)
	}
}

func TestValidateCandidateExecutableRejectsUnsafePaths(t *testing.T) {
	t.Parallel()
	tree := t.TempDir()
	// Missing binary: fail closed.
	if _, err := validateCandidateExecutable(tree); err == nil {
		t.Fatal("missing candidate accepted")
	}
	// Regular but not executable.
	candidate := filepath.Join(tree, "bin", "gedefense-control")
	writeExecutable(t, candidate, 0o644)
	if _, err := validateCandidateExecutable(tree); err == nil {
		t.Fatal("non-executable candidate accepted")
	}
	// Symlink to a valid executable must still be rejected (never followed).
	target := filepath.Join(tree, "bin", "elsewhere")
	writeExecutable(t, target, 0o755)
	if err := os.Remove(candidate); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := os.Symlink(target, candidate); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := validateCandidateExecutable(tree); err == nil {
		t.Fatal("symlinked candidate accepted")
	}
	// Relative slot root is not a valid production input.
	if _, err := validateCandidateExecutable("relative/slot-b"); err == nil {
		t.Fatal("relative release tree accepted")
	}
	// The filesystem root cannot be a staged slot.
	if _, err := validateCandidateExecutable("/"); err == nil {
		t.Fatal("filesystem root accepted as release tree")
	}
}

func TestResolveBpftoolPathUsesFixedCandidatesOnly(t *testing.T) {
	t.Parallel()
	notFound := func(string) (os.FileInfo, error) {
		return nil, os.ErrNotExist
	}
	if path, found, err := resolveBpftoolPath("", notFound, true); err != nil || found || path != "" {
		t.Fatalf("no candidates: path=%q found=%v err=%v, want SKIP", path, found, err)
	}

	// Fabricate the candidate metadata without touching the host: a root-owned,
	// non-writable executable at the first candidate path wins.
	fakeRoot := filepath.Join(t.TempDir(), "bpftool")
	writeExecutable(t, fakeRoot, 0o755)
	rootInfo, err := os.Lstat(fakeRoot)
	if err != nil {
		t.Fatalf("lstat: %v", err)
	}
	lookup := func(candidate string) (os.FileInfo, error) {
		if candidate == bpftoolCandidates[0] {
			return fakeInfo{FileInfo: rootInfo, uid: 0}, nil
		}
		return nil, os.ErrNotExist
	}
	path, found, err := resolveBpftoolPath("", lookup, true)
	if err != nil || !found || path != bpftoolCandidates[0] {
		t.Fatalf("candidate resolution: path=%q found=%v err=%v", path, found, err)
	}

	// A non-root-owned candidate is skipped even when present.
	nonRootLookup := func(string) (os.FileInfo, error) {
		return fakeInfo{FileInfo: rootInfo, uid: 1000}, nil
	}
	if path, found, err := resolveBpftoolPath("", nonRootLookup, true); err != nil || found || path != "" {
		t.Fatalf("non-root-owned bpftool accepted: path=%q found=%v err=%v", path, found, err)
	}
}

// fakeInfo overrides the Stat_t owner for the candidate-ownership check.
type fakeInfo struct {
	os.FileInfo
	uid uint32
}

func (info fakeInfo) Sys() any {
	if stat, ok := info.FileInfo.Sys().(*syscall.Stat_t); ok {
		copied := *stat
		copied.Uid = info.uid
		return &copied
	}
	return info.FileInfo.Sys()
}

func TestResolveBpftoolPathRejectsUnsafeExplicitPath(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	regular := filepath.Join(root, "bpftool")
	writeExecutable(t, regular, 0o755)
	if path, found, err := resolveBpftoolPath(regular, os.Lstat, true); err != nil || !found || path != regular {
		t.Fatalf("valid explicit bpftool: path=%q found=%v err=%v", path, found, err)
	}
	if _, _, err := resolveBpftoolPath("relative/bpftool", os.Lstat, true); err == nil {
		t.Fatal("relative explicit bpftool accepted")
	}
	symlink := filepath.Join(root, "bpftool-link")
	if err := os.Symlink(regular, symlink); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, _, err := resolveBpftoolPath(symlink, os.Lstat, true); err == nil {
		t.Fatal("symlinked explicit bpftool accepted")
	}
	missing := filepath.Join(root, "missing")
	if _, _, err := resolveBpftoolPath(missing, os.Lstat, true); err == nil {
		t.Fatal("missing explicit bpftool accepted")
	}
}

func TestBoundedPreflightTimeout(t *testing.T) {
	t.Parallel()
	if got := boundedPreflightTimeout(0); got != minPreflightTimeout {
		t.Fatalf("zero timeout: got %s", got)
	}
	if got := boundedPreflightTimeout(-time.Second); got != minPreflightTimeout {
		t.Fatalf("negative timeout: got %s", got)
	}
	if got := boundedPreflightTimeout(30 * time.Minute); got != maxPreflightTimeout {
		t.Fatalf("oversized timeout: got %s", got)
	}
	if got := boundedPreflightTimeout(10 * time.Second); got != 10*time.Second {
		t.Fatalf("in-range timeout: got %s", got)
	}
}

func TestPreflightSuiteStrictModeValidatesCandidate(t *testing.T) {
	t.Parallel()
	opts := defaultOptions()
	opts.strictExecValidation = true
	checks, err := runPreflightSuite(t.TempDir(), opts, nil, func() int { return 1000 }, func() bool { return false }, func(string) updater.PreflightReport {
		return updater.PreflightReport{}
	})
	if !errors.Is(err, updater.ErrPreflight) {
		t.Fatalf("missing candidate: got %v, want ErrPreflight", err)
	}
	assertCheckStatus(t, checks, "control-candidate-path", updater.PreflightFail)
}

func TestPreflightSuiteStrictModeInvalidBpftoolFailsClosed(t *testing.T) {
	t.Parallel()
	tree := t.TempDir()
	writeExecutable(t, filepath.Join(tree, "bin", "gedefense-control"), 0o755)
	opts := defaultOptions()
	opts.strictExecValidation = true
	opts.ebpfLiveProbe = true
	opts.bpftoolPath = filepath.Join(tree, "no-such-bpftool")
	runnerCalled := 0
	runner := func(time.Duration, string, ...string) (int, []byte, error) {
		runnerCalled++
		return 0, nil, nil
	}
	checks, err := runPreflightSuite(tree, opts, runner, func() int { return 0 }, func() bool { return true }, func(string) updater.PreflightReport {
		return updater.PreflightReport{}
	})
	if !errors.Is(err, updater.ErrPreflight) {
		t.Fatalf("invalid explicit bpftool: got %v, want ErrPreflight", err)
	}
	assertCheckStatus(t, checks, "ebpf-live-load", updater.PreflightFail)
	if runnerCalled != 1 {
		t.Fatalf("bpftool runner must not run with an invalid path, calls=%d", runnerCalled)
	}
}

func TestPreflightInvocationUsesAbsoluteValidatedPaths(t *testing.T) {
	t.Parallel()
	tree := t.TempDir()
	candidate := filepath.Join(tree, "bin", "gedefense-control")
	writeExecutable(t, candidate, 0o755)
	bpftool := filepath.Join(tree, "bpftool")
	writeExecutable(t, bpftool, 0o755)

	opts := defaultOptions()
	opts.strictExecValidation = true
	opts.ebpfLiveProbe = true
	opts.bpftoolPath = bpftool
	opts.preflightTimeout = 10 * time.Second

	var calls []struct {
		name string
		args []string
	}
	runner := func(timeout time.Duration, name string, args ...string) (int, []byte, error) {
		calls = append(calls, struct {
			name string
			args []string
		}{name: name, args: append([]string(nil), args...)})
		return 0, nil, nil
	}
	checks, err := runPreflightSuite(tree, opts, runner, func() int { return 0 }, func() bool { return true }, func(string) updater.PreflightReport {
		return updater.PreflightReport{}
	})
	if err != nil {
		t.Fatalf("strict suite: %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("runner calls: got %d, want 2 (%v)", len(calls), calls)
	}
	for _, call := range calls {
		if !filepath.IsAbs(call.name) {
			t.Fatalf("external program path is not absolute: %q", call.name)
		}
		for _, arg := range call.args {
			if strings.HasPrefix(arg, "sh -c") || strings.HasPrefix(arg, "bash -c") {
				t.Fatalf("shell invocation detected: %v", call.args)
			}
		}
	}
	if calls[0].name != candidate {
		t.Fatalf("candidate path: got %q, want %q", calls[0].name, candidate)
	}
	if calls[1].name != bpftool {
		t.Fatalf("bpftool path: got %q, want %q", calls[1].name, bpftool)
	}
	if len(calls[1].args) < 2 || calls[1].args[0] != "prog" || calls[1].args[1] != "load" {
		t.Fatalf("bpftool arguments: %v", calls[1].args)
	}
	assertCheckStatus(t, checks, "ebpf-live-load", updater.PreflightPass)
}

func TestExecCommandRunnerUsesMinimalEnvironment(t *testing.T) {
	t.Parallel()
	code, output, err := execCommandRunner(5*time.Second, "/usr/bin/env")
	if err != nil || code != 0 {
		t.Fatalf("env: code=%d err=%v", code, err)
	}
	text := string(output)
	if !strings.Contains(text, "LC_ALL=C") {
		t.Fatalf("LC_ALL missing from child environment: %q", text)
	}
	if strings.Contains(text, "HOME=") || strings.Contains(text, "USER=") {
		t.Fatalf("child inherited ambient environment: %q", text)
	}
}
