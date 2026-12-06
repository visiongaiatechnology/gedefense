package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

const (
	updateJobSchema = "vgt.gedefense.update-job.v1"
	maxJobFileBytes = 4096
)

var (
	errJobUsage = errors.New("updater job usage")
	errJobState = errors.New("updater job state")
)

// updateJob is the operator/tooling job document placed in the staged queue.
// The bundle path is relative to the staged directory; absolute paths and
// traversal are rejected.
type updateJob struct {
	Schema      string `json:"schema"`
	Bundle      string `json:"bundle"`
	RequestedAt string `json:"requested_at,omitempty"`
}

// runApply is the full apply pipeline: resolve job/bundle, verify, preflight,
// commit with update window, health gate, automatic rollback.
func runApply(opts options, bundleArg string, deps *dependencies) int {
	audit := newAuditLogger(deps.stdout, deps.clock())
	jobPath, source, resolveErr := resolveBundleJob(opts, bundleArg)
	if resolveErr != nil {
		audit.Event("apply.rejected", map[string]any{"phase": "job", "error": resolveErr.Error()})
		fmt.Fprintf(deps.stderr, "gedefense-updater: %v\n", resolveErr)
		if errors.Is(resolveErr, errJobState) {
			return exitState
		}
		return exitUsage
	}
	audit.Event("apply.start", map[string]any{
		"root":       opts.rootDir,
		"job_file":   filepath.Base(jobPath),
		"has_job":    jobPath != "",
		"staged_dir": opts.stagedDir,
	})
	windowState := &applyWindowState{}
	if deps.newWindowClient != nil {
		token, tokenErr := deps.readToken(opts.tokenFile)
		if tokenErr != nil {
			audit.Event("window.unavailable", map[string]any{"error": tokenErr.Error()})
			fmt.Fprintf(deps.stderr, "gedefense-updater: update-window token unavailable: %v\\n", tokenErr)
			return exitWindow
		}
		coordinator, coordinatorErr := deps.newWindowClient(opts.controlURL, token)
		if coordinatorErr != nil {
			audit.Event("window.unavailable", map[string]any{"error": coordinatorErr.Error()})
			fmt.Fprintf(deps.stderr, "gedefense-updater: update-window coordination unavailable: %v\\n", coordinatorErr)
			return exitWindow
		}
		windowState.coordinator = coordinator
	}

	window, windowErr := updater.NewUpdateWindow(opts.runDir, deps.clock())
	if windowErr != nil {
		audit.Event("apply.rejected", map[string]any{"phase": "window", "error": windowErr.Error()})
		fmt.Fprintf(deps.stderr, "gedefense-updater: update window: %v\n", windowErr)
		return exitState
	}
	config := deps.defaultConfig()
	if deps.productionConfig != nil {
		production, productionErr := deps.productionConfig()
		if productionErr != nil {
			audit.Event("apply.rejected", map[string]any{"phase": "trust-config", "error": productionErr.Error()})
			fmt.Fprintf(deps.stderr, "gedefense-updater: release trust pin rejected: %v\n", productionErr)
			return exitVerify
		}
		config = production
	}
	config.RootDir = opts.rootDir
	config.Now = deps.clock()
	config.UpdateWindow = window
	if deps.configFromEnvironment != nil {
		configured, configErr := deps.configFromEnvironment(config)
		if configErr != nil {
			audit.Event("apply.rejected", map[string]any{"phase": "trust-config", "error": configErr.Error()})
			fmt.Fprintf(deps.stderr, "gedefense-updater: update trust configuration rejected: %v\n", configErr)
			return exitVerify
		}
		config = configured
	}
	if deps.preflightFactory != nil {
		hook, hookErr := deps.preflightFactory(opts)
		if hookErr != nil {
			audit.Event("apply.rejected", map[string]any{"phase": "preflight-setup", "error": hookErr.Error()})
			fmt.Fprintf(deps.stderr, "gedefense-updater: preflight setup: %v\n", hookErr)
			return exitState
		}
		config.Preflight = hook
	}
	if windowState.coordinator != nil {
		basePreflight := config.Preflight
		config.Preflight = func(release *updater.VerifiedRelease) error {
			if basePreflight != nil {
				if err := basePreflight(release); err != nil {
					return err
				}
			}
			if err := windowState.openWindowBeforeCommit(release, audit); err != nil {
				return fmt.Errorf("%w: %v", errWindowCoordination, err)
			}
			return nil
		}
	}
	updaterInstance, updaterErr := deps.newUpdater(config)
	if updaterErr != nil {
		audit.Event("apply.rejected", map[string]any{"phase": "updater", "error": updaterErr.Error()})
		fmt.Fprintf(deps.stderr, "gedefense-updater: %v\n", updaterErr)
		return exitState
	}

	verifyOptions := updater.VerifyOptions{
		AllowDowngrade: opts.allowDowngrade,
		AuditHook: func(event updater.AuditEvent) error {
			audit.Event("downgrade.approved", map[string]any{
				"version":           event.Version,
				"installed_version": event.InstalledVersion,
				"manifest_sha256":   event.ManifestSHA256,
			})
			return nil
		},
	}
	result, applyErr := updaterInstance.Install(source, verifyOptions)
	if applyErr != nil {
		windowState.closeAbort(audit, "apply failed before the release slot was activated")
		exitCode, phase := mapApplyError(applyErr)
		if windowState.openErr != nil {
			exitCode, phase = exitWindow, "window"
		}
		audit.Event("apply.rejected", map[string]any{
			"phase":     phase,
			"exit_code": exitCode,
			"error":     applyErr.Error(),
		})
		rejectJob(jobPath, opts.rejectedDir, deps, audit, exitCode)
		fmt.Fprintf(deps.stderr, "gedefense-updater: update rejected (%s): %v\n", phase, applyErr)
		return exitCode
	}
	audit.Event("apply.committed", map[string]any{
		"version":         result.Verified.VersionString,
		"manifest_sha256": result.Verified.ManifestSHA256,
		"current":         result.Slots.Current,
		"previous":        result.Slots.Previous,
	})

	return evaluateHealthAndFinish(opts, jobPath, updaterInstance, result, deps, audit, windowState)
}

// evaluateHealthAndFinish runs the post-swap health gate and performs an
// automatic rollback on timeout/degraded/failure.
func evaluateHealthAndFinish(opts options, jobPath string, updaterInstance *updater.Updater, result *updater.InstallResult, deps *dependencies, audit *auditLogger, windowState *applyWindowState) int {
	token, tokenErr := deps.readToken(opts.tokenFile)
	if tokenErr != nil {
		return failClosedRollback(opts, jobPath, updaterInstance, result, deps, audit, windowState, "health token unavailable: "+tokenErr.Error())
	}
	poller, pollerErr := deps.newHealthPoller(opts.statusURL, token)
	if pollerErr != nil {
		return failClosedRollback(opts, jobPath, updaterInstance, result, deps, audit, windowState, "health poller unavailable: "+pollerErr.Error())
	}
	clock := updater.Clock(updater.RealClock{})
	if deps.healthClock != nil {
		clock = deps.healthClock
	}
	report, gateErr := updater.EvaluateHealthGate(poller, updater.HealthOptions{
		Window:              opts.healthWindow,
		PollInterval:        opts.healthPoll,
		MinConsecutiveGreen: updater.MinConsecutiveGreen,
		Clock:               clock,
	})
	if gateErr != nil {
		return failClosedRollback(opts, jobPath, updaterInstance, result, deps, audit, windowState, "health gate error: "+gateErr.Error())
	}
	gateFields := map[string]any{
		"decision":              string(report.Decision),
		"reason":                report.Reason,
		"polls":                 report.Polls,
		"max_consecutive_green": report.MaxConsecutiveGreen,
	}
	if report.LastError != "" {
		gateFields["last_error"] = report.LastError
	}
	audit.Event("health.gate", gateFields)
	if report.Decision != updater.HealthDecisionProceed {
		return failClosedRollback(opts, jobPath, updaterInstance, result, deps, audit, windowState, "health gate "+string(report.Decision)+": "+report.Reason)
	}
	if err := windowState.finalizeAfterGreenHealth(result.Verified, audit); err != nil {
		audit.Event("window.finalize.failed", map[string]any{"version": result.Verified.VersionString, "error": err.Error()})
		rejectJob(jobPath, opts.rejectedDir, deps, audit, exitWindow)
		fmt.Fprintf(deps.stderr, "gedefense-updater: release is healthy but window finalize/rebaseline failed: %v\\n", err)
		return exitWindow
	}
	audit.Event("apply.applied", map[string]any{
		"version": result.Verified.VersionString,
		"current": result.Slots.Current,
	})
	if jobPath != "" {
		if removeErr := os.Remove(jobPath); removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
			audit.Event("job.cleanup.failed", map[string]any{"job_file": filepath.Base(jobPath), "error": removeErr.Error()})
		}
	}
	return exitOK
}

// failClosedRollback rolls back to the previous slot and reports the health
// failure. If no previous slot exists the rollback cannot succeed; this is
// reported explicitly (the new slot stays current and an operator must act).
func failClosedRollback(opts options, jobPath string, updaterInstance *updater.Updater, result *updater.InstallResult, deps *dependencies, audit *auditLogger, windowState *applyWindowState, reason string) int {
	state, rollbackErr := updaterInstance.Rollback()
	if rollbackErr != nil {
		audit.Event("rollback.failed", map[string]any{
			"version": result.Verified.VersionString,
			"reason":  reason,
			"error":   rollbackErr.Error(),
		})
		fmt.Fprintf(deps.stderr, "gedefense-updater: automatic rollback failed: %v (reason: %s)\n", rollbackErr, reason)
	} else {
		audit.Event("rollback.applied", map[string]any{
			"from_version": result.Verified.VersionString,
			"current":      state.Current,
			"previous":     state.Previous,
			"reason":       reason,
		})
		fmt.Fprintf(deps.stderr, "gedefense-updater: health gate failed, rolled back to %s (reason: %s)\n", state.Current, reason)
	}
	windowState.closeAbort(audit, "health gate failed: "+reason)
	rejectJob(jobPath, opts.rejectedDir, deps, audit, exitHealthRollback)
	return exitHealthRollback
}

// resolveBundleJob resolves the staged job file and the bundle source. With an
// explicit argument it must be a path below the staged directory; without one
// exactly one staged .vgtupdate job must exist.
func resolveBundleJob(opts options, bundleArg string) (string, updater.BundleSource, error) {
	if bundleArg != "" {
		absolute, err := filepath.Abs(bundleArg)
		if err != nil {
			return "", updater.BundleSource{}, fmt.Errorf("%w: %v", errJobUsage, err)
		}
		absolute = filepath.Clean(absolute)
		if !pathWithin(opts.stagedDir, absolute) {
			return "", updater.BundleSource{}, fmt.Errorf("%w: bundle/job path must live below %s", errJobUsage, opts.stagedDir)
		}
		if strings.HasSuffix(absolute, ".vgtupdate") {
			source, jobErr := sourceFromJobFile(absolute, opts.stagedDir)
			return absolute, source, jobErr
		}
		source, sourceErr := updater.DetectSource(absolute)
		if sourceErr != nil {
			return "", updater.BundleSource{}, fmt.Errorf("%w: %v", errJobUsage, sourceErr)
		}
		return "", source, nil
	}
	entries, err := os.ReadDir(opts.stagedDir)
	if errors.Is(err, fs.ErrNotExist) {
		return "", updater.BundleSource{}, fmt.Errorf("%w: no staged update job directory (%s)", errJobUsage, opts.stagedDir)
	}
	if err != nil {
		return "", updater.BundleSource{}, fmt.Errorf("%w: staged job directory: %v", errJobState, err)
	}
	jobPaths := make([]string, 0, 2)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".vgtupdate") {
			continue
		}
		jobPaths = append(jobPaths, filepath.Join(opts.stagedDir, entry.Name()))
	}
	switch len(jobPaths) {
	case 0:
		return "", updater.BundleSource{}, fmt.Errorf("%w: no pending .vgtupdate job in %s", errJobUsage, opts.stagedDir)
	case 1:
	default:
		return "", updater.BundleSource{}, fmt.Errorf("%w: multiple staged jobs; pass an explicit --apply <job>", errJobUsage)
	}
	source, jobErr := sourceFromJobFile(jobPaths[0], opts.stagedDir)
	return jobPaths[0], source, jobErr
}

// sourceFromJobFile strictly parses one job file and resolves its bundle.
func sourceFromJobFile(jobPath, stagedDir string) (updater.BundleSource, error) {
	if !pathWithin(stagedDir, jobPath) {
		return updater.BundleSource{}, fmt.Errorf("%w: job file outside the staged directory", errJobUsage)
	}
	info, err := os.Lstat(jobPath)
	if err != nil {
		return updater.BundleSource{}, fmt.Errorf("%w: job file: %v", errJobState, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return updater.BundleSource{}, fmt.Errorf("%w: job file must be a regular non-symlink file", errJobUsage)
	}
	if info.Size() <= 0 || info.Size() > maxJobFileBytes {
		return updater.BundleSource{}, fmt.Errorf("%w: job file size outside the accepted boundary", errJobUsage)
	}
	raw, err := os.ReadFile(jobPath)
	if err != nil {
		return updater.BundleSource{}, fmt.Errorf("%w: job file: %v", errJobState, err)
	}
	var job updateJob
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&job); err != nil {
		return updater.BundleSource{}, fmt.Errorf("%w: job JSON: %v", errJobUsage, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return updater.BundleSource{}, fmt.Errorf("%w: job file contains trailing data", errJobUsage)
	}
	if job.Schema != updateJobSchema {
		return updater.BundleSource{}, fmt.Errorf("%w: unsupported job schema %q", errJobUsage, job.Schema)
	}
	if job.Bundle == "" || strings.HasPrefix(job.Bundle, "/") || strings.ContainsAny(job.Bundle, "\\\x00") {
		return updater.BundleSource{}, fmt.Errorf("%w: job bundle path is not a relative path", errJobUsage)
	}
	relative := filepath.Clean(filepath.FromSlash(job.Bundle))
	if relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return updater.BundleSource{}, fmt.Errorf("%w: job bundle path escapes the staged directory", errJobUsage)
	}
	bundlePath := filepath.Join(stagedDir, relative)
	if !pathWithin(stagedDir, bundlePath) {
		return updater.BundleSource{}, fmt.Errorf("%w: job bundle path escapes the staged directory", errJobUsage)
	}
	source, sourceErr := updater.DetectSource(bundlePath)
	if sourceErr != nil {
		return updater.BundleSource{}, fmt.Errorf("%w: %v", errJobUsage, sourceErr)
	}
	if job.RequestedAt != "" {
		if _, parseErr := time.Parse(time.RFC3339, job.RequestedAt); parseErr != nil {
			return updater.BundleSource{}, fmt.Errorf("%w: job requested_at is not RFC3339", errJobUsage)
		}
	}
	return source, nil
}

// rejectJob moves a failed job file into the rejected directory (best effort,
// never deletes the staged bundle).
func rejectJob(jobPath, rejectedDir string, deps *dependencies, audit *auditLogger, exitCode int) {
	if jobPath == "" {
		return
	}
	if err := os.MkdirAll(rejectedDir, 0o750); err != nil {
		audit.Event("job.reject.failed", map[string]any{"error": err.Error()})
		return
	}
	destination := filepath.Join(rejectedDir, filepath.Base(jobPath)+"."+deps.clock()().UTC().Format("20060102T150405")+".rejected")
	if err := os.Rename(jobPath, destination); err != nil {
		audit.Event("job.reject.failed", map[string]any{"job_file": filepath.Base(jobPath), "error": err.Error()})
		return
	}
	audit.Event("job.rejected", map[string]any{"job_file": filepath.Base(destination), "exit_code": exitCode})
}

// pathWithin reports whether candidate is inside root without escaping it.
func pathWithin(root, candidate string) bool {
	cleanedRoot := filepath.Clean(root)
	cleanedCandidate := filepath.Clean(candidate)
	relative, err := filepath.Rel(cleanedRoot, cleanedCandidate)
	if err != nil {
		return false
	}
	return relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}
