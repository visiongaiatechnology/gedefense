package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

const (
	// preflightOutputLimit bounds captured stdout/stderr of one preflight tool.
	preflightOutputLimit = 64 << 10
	preflightSchema      = "vgt.gedefense.updater.preflight.v1"
	// preflightTimeout bounds keep a corrupt/malicious configuration from
	// stalling the privileged oneshot worker or waiting forever on a tool.
	minPreflightTimeout = 1 * time.Second
	maxPreflightTimeout = 2 * time.Minute
)

// bpftoolCandidates is the fixed, absolute search order for the optional live
// eBPF load probe. PATH is never consulted: the root worker must not execute a
// binary that an unprivileged user managed to place on PATH.
var bpftoolCandidates = [...]string{
	"/usr/sbin/bpftool",
	"/usr/bin/bpftool",
	"/sbin/bpftool",
	"/bin/bpftool",
}

// fileLookup abstracts os.Lstat so path validation is unit-testable.
type fileLookup func(string) (os.FileInfo, error)

// productionPreflightHook builds the pre-commit preflight hook used by the
// privileged worker. It prints one structured JSON line per check and returns a
// fail-closed error if a critical check fails.
func productionPreflightHook(opts options) (updater.PreflightHook, error) {
	// The production worker always validates the candidate path and the bpftool
	// resolution before it starts any external program. Tests of the pure suite
	// keep the legacy behaviour by constructing options directly.
	opts.strictExecValidation = true
	return func(release *updater.VerifiedRelease) error {
		if release == nil || release.Staged == nil {
			return fmt.Errorf("%w: nil verified release", updater.ErrPreflight)
		}
		checks, preflightErr := runPreflightSuite(release.Staged.Path, opts, execCommandRunner, os.Geteuid, bpffsMounted, updater.StaticPreflight)
		for _, check := range checks {
			encoded, marshalErr := json.Marshal(map[string]string{
				"schema": preflightSchema,
				"check":  check.Name,
				"status": string(check.Status),
				"detail": check.Detail,
			})
			if marshalErr == nil {
				fmt.Fprintln(os.Stdout, string(encoded))
			}
		}
		return preflightErr
	}, nil
}

// runPreflightSuite performs the pre-commit checks against the staged Slot B
// tree. Policy (documented in docs/UPDATER.md): the static ELF/ABI/eBPF checks
// and the candidate control --preflight run are critical; the optional live
// eBPF load probe is critical when explicitly requested and attempted, and is
// reported as SKIP when the environment cannot support it.
func runPreflightSuite(releaseTree string, opts options, runner commandRunner, euid func() int, bpfAvailable func() bool, staticCheck func(string) updater.PreflightReport) ([]updater.PreflightCheck, error) {
	if staticCheck == nil {
		staticCheck = updater.StaticPreflight
	}
	report := staticCheck(releaseTree)
	checks := append([]updater.PreflightCheck(nil), report.Checks...)
	if !report.Passed() {
		return checks, report.Error()
	}
	timeout := boundedPreflightTimeout(opts.preflightTimeout)

	candidate := filepath.Join(releaseTree, "bin", "gedefense-control")
	if opts.strictExecValidation {
		validated, err := validateCandidateExecutable(releaseTree)
		if err != nil {
			checks = append(checks, updater.PreflightCheck{Name: "control-candidate-path", Status: updater.PreflightFail, Detail: "candidate executable rejected: " + err.Error()})
			return checks, fmt.Errorf("%w: candidate executable rejected: %v", updater.ErrPreflight, err)
		}
		candidate = validated
	}
	exitCode, output, runErr := runner(timeout, candidate, "--preflight", "--config", opts.controlConfig)
	if runErr != nil || exitCode != 0 {
		detail := fmt.Sprintf("candidate preflight exit=%d", exitCode)
		if runErr != nil {
			detail += ": " + runErr.Error()
		}
		checks = append(checks, updater.PreflightCheck{Name: "control-candidate-preflight", Status: updater.PreflightFail, Detail: detail + ": " + boundedPreflightOutput(output)})
		return checks, fmt.Errorf("%w: candidate gedefense-control --preflight failed", updater.ErrPreflight)
	}
	checks = append(checks, updater.PreflightCheck{Name: "control-candidate-preflight", Status: updater.PreflightPass, Detail: "candidate control configuration preflight passed"})

	if !opts.ebpfLiveProbe {
		checks = append(checks, updater.PreflightCheck{Name: "ebpf-live-load", Status: updater.PreflightSkip, Detail: "live eBPF load probe not requested; static program contract verified"})
		return checks, nil
	}
	if euid == nil || euid() != 0 {
		checks = append(checks, updater.PreflightCheck{Name: "ebpf-live-load", Status: updater.PreflightSkip, Detail: "SKIP (no root privileges; CAP_BPF unavailable)"})
		return checks, nil
	}
	if bpfAvailable == nil || !bpfAvailable() {
		checks = append(checks, updater.PreflightCheck{Name: "ebpf-live-load", Status: updater.PreflightSkip, Detail: "SKIP (bpffs not mounted; CAP_BPF unavailable)"})
		return checks, nil
	}
	bpftoolPath, found, resolveErr := resolveBpftoolPath(opts.bpftoolPath, os.Lstat, opts.strictExecValidation)
	if resolveErr != nil {
		checks = append(checks, updater.PreflightCheck{Name: "ebpf-live-load", Status: updater.PreflightFail, Detail: "configured bpftool rejected: " + resolveErr.Error()})
		return checks, fmt.Errorf("%w: configured bpftool rejected: %v", updater.ErrPreflight, resolveErr)
	}
	if !found {
		checks = append(checks, updater.PreflightCheck{Name: "ebpf-live-load", Status: updater.PreflightSkip, Detail: "SKIP (bpftool not installed)"})
		return checks, nil
	}
	objectPath := filepath.Join(releaseTree, "lib", "gedefense", "gedefense-ebpf")
	pinPath := fmt.Sprintf("/sys/fs/bpf/gedefense-preflight-%d", os.Getpid())
	defer os.Remove(pinPath)
	exitCode, output, runErr = runner(timeout, bpftoolPath, "prog", "load", objectPath, pinPath)
	if runErr != nil || exitCode != 0 {
		detail := fmt.Sprintf("bpftool prog load exit=%d", exitCode)
		if runErr != nil {
			detail += ": " + runErr.Error()
		}
		checks = append(checks, updater.PreflightCheck{Name: "ebpf-live-load", Status: updater.PreflightFail, Detail: detail + ": " + boundedPreflightOutput(output)})
		return checks, fmt.Errorf("%w: live eBPF load probe failed", updater.ErrPreflight)
	}
	checks = append(checks, updater.PreflightCheck{Name: "ebpf-live-load", Status: updater.PreflightPass, Detail: "kernel verifier accepted the eBPF object"})
	return checks, nil
}

// boundedPreflightTimeout clamps a caller-supplied timeout into the worker
// contract: never zero/negative (which would abort instantly) and never
// unbounded (which would stall the privileged update path).
func boundedPreflightTimeout(requested time.Duration) time.Duration {
	if requested < minPreflightTimeout {
		return minPreflightTimeout
	}
	if requested > maxPreflightTimeout {
		return maxPreflightTimeout
	}
	return requested
}

// validateRegularExecutable proves a path is absolute, a regular non-symlink
// file and executable. The caller supplies Lstat so a symlink is never followed.
func validateRegularExecutable(path string, lookup fileLookup) error {
	if path == "" || !filepath.IsAbs(path) {
		return errors.New("path is not absolute")
	}
	info, err := lookup(path)
	if err != nil {
		return fmt.Errorf("lstat: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("not a regular non-symlink file")
	}
	if info.Mode().Perm()&0o111 == 0 {
		return errors.New("not executable")
	}
	return nil
}

// validateCandidateExecutable proves the staged candidate control binary is an
// absolute regular non-symlink executable inside the staged slot tree.
// Anything else is a fail-closed preflight rejection.
func validateCandidateExecutable(releaseTree string) (string, error) {
	if releaseTree == "" || !filepath.IsAbs(releaseTree) {
		return "", errors.New("staged release tree is not absolute")
	}
	clean := filepath.Clean(releaseTree)
	if clean == string(filepath.Separator) {
		return "", errors.New("staged release tree is the filesystem root")
	}
	candidate := filepath.Join(clean, "bin", "gedefense-control")
	relative, err := filepath.Rel(clean, candidate)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", errors.New("candidate executable escapes the staged release tree")
	}
	if err := validateRegularExecutable(candidate, os.Lstat); err != nil {
		return "", fmt.Errorf("candidate gedefense-control: %w", err)
	}
	return candidate, nil
}

// rootOwnedNotWritable checks the bpftool candidate's ownership and mode. A
// root worker must not execute a tool that a non-root user could replace.
func rootOwnedNotWritable(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return stat.Uid == 0 && info.Mode().Perm()&0o022 == 0
}

// resolveBpftoolPath resolves the optional live-probe tool without consulting
// PATH.
//
//   - explicit path: only a validated absolute regular non-symlink executable is
//     accepted (validation active in production; legacy tests may opt out).
//   - default: the fixed candidate list is probed with Lstat and only a
//     root-owned regular non-symlink non-group/world-writable executable wins.
//
// No candidate found is a SKIP, never a search extension (no PATH, no glob).
func resolveBpftoolPath(explicit string, lookup fileLookup, validate bool) (string, bool, error) {
	if explicit != "" {
		if !validate {
			return explicit, true, nil
		}
		if err := validateRegularExecutable(explicit, lookup); err != nil {
			return "", false, fmt.Errorf("configured bpftool path: %w", err)
		}
		return explicit, true, nil
	}
	for _, candidate := range bpftoolCandidates {
		info, err := lookup(candidate)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		if !rootOwnedNotWritable(info) {
			continue
		}
		return candidate, true, nil
	}
	return "", false, nil
}

// boundedPreflightOutput sanitizes and bounds captured tool output for audit.
func boundedPreflightOutput(raw []byte) string {
	text := strings.TrimSpace(string(raw))
	if len(text) > preflightOutputLimit/4 {
		text = text[len(text)-preflightOutputLimit/4:]
	}
	return strings.Map(func(character rune) rune {
		if character < 0x20 || character == 0x7f {
			return ' '
		}
		return character
	}, text)
}

// execCommandRunner runs one external program directly (never through a shell)
// with a bounded timeout, a fixed minimal PATH and captured bounded output.
// The runner never uses a shell wrapper and never sets process-group tricks:
func execCommandRunner(timeout time.Duration, name string, args ...string) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), boundedPreflightTimeout(timeout))
	defer cancel()
	command := exec.CommandContext(ctx, name, args...)
	command.Env = []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LC_ALL=C",
	}
	if filepath.Base(name) == "gedefense-control" && len(args) > 0 && args[0] == "--preflight" {
		command.Env = append(command.Env, "VGT_RELEASE_ROOT="+filepath.Dir(filepath.Dir(name)))
	}
	buffer := &limitedBuffer{limit: preflightOutputLimit}
	command.Stdout = buffer
	command.Stderr = buffer
	runErr := command.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return -1, buffer.Bytes(), fmt.Errorf("command timed out after %s", timeout)
	}
	if runErr == nil {
		return 0, buffer.Bytes(), nil
	}
	var exitError *exec.ExitError
	if errors.As(runErr, &exitError) {
		return exitError.ExitCode(), buffer.Bytes(), nil
	}
	return -1, buffer.Bytes(), runErr
}

// preflightCommandEnv returns the bounded minimal environment for one updater
// preflight child process. Candidate control --preflight receives VGT_RELEASE_ROOT
// pointing at its staged Slot B tree so it validates the new release binaries.
func preflightCommandEnv(name string, args []string) []string {
	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"LC_ALL=C",
	}
	if filepath.Base(name) == "gedefense-control" && len(args) > 0 && args[0] == "--preflight" {
		releaseRoot := filepath.Dir(filepath.Dir(name))
		env = append(env, "VGT_RELEASE_ROOT="+releaseRoot)
	}
	return env
}

// limitedBuffer keeps at most limit bytes and silently truncates the rest.
type limitedBuffer struct {
	data  []byte
	limit int
}

func (buffer *limitedBuffer) Write(payload []byte) (int, error) {
	remaining := buffer.limit - len(buffer.data)
	if remaining > 0 {
		if len(payload) < remaining {
			remaining = len(payload)
		}
		buffer.data = append(buffer.data, payload[:remaining]...)
	}
	return len(payload), nil
}

func (buffer *limitedBuffer) Bytes() []byte { return buffer.data }

// bpffsMounted reports whether a bpf filesystem is mounted at /sys/fs/bpf.
func bpffsMounted() bool {
	raw, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[1] == "/sys/fs/bpf" && fields[2] == "bpf" {
			return true
		}
	}
	return false
}
