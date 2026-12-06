package updater

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// InstallResult is the outcome of a successful Install call.
type InstallResult struct {
	Verified      *VerifiedRelease
	Slots         SlotState
	WindowStarted bool
}

// Commit atomically promotes a verified staged release to its final slot
// directory and then switches the current/previous symlinks. The staging
// directory is renamed (never copied), so the slot appears atomically; the
// releases parent directory is fsynced afterwards.
//
// A failed Activate leaves the release directory in place (harmless immutable
// data) and reports the error; current is never deleted.
func (updater *Updater) Commit(verified *VerifiedRelease) (SlotState, error) {
	if verified == nil || verified.Staged == nil {
		return SlotState{}, fmt.Errorf("%w: nil verified release", ErrStaging)
	}
	if verified.updater != updater || verified.Staged.updater != updater {
		return SlotState{}, fmt.Errorf("%w: verified release belongs to a different updater", ErrStaging)
	}
	staging := verified.Staged.Path
	if !isPathWithin(updater.releasesDir, staging) {
		return SlotState{}, fmt.Errorf("%w: staging path outside the releases directory", ErrUnsafeSlotPath)
	}
	if err := fsyncDir(staging); err != nil {
		return SlotState{}, fmt.Errorf("%w: fsync staging directory: %v", ErrStaging, err)
	}
	finalSlot := updater.SlotPath(verified.Version)
	if info, err := os.Lstat(finalSlot); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return SlotState{}, fmt.Errorf("%w: existing slot path is not a real directory", ErrUnsafeSlotPath)
		}
		return SlotState{}, fmt.Errorf("%w: %s", ErrSlotExists, finalSlot)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return SlotState{}, fmt.Errorf("%w: inspect final slot: %v", ErrSlot, err)
	}
	if err := os.Rename(staging, finalSlot); err != nil {
		return SlotState{}, fmt.Errorf("%w: promote staging directory: %v", ErrStaging, err)
	}
	verified.Staged.Path = finalSlot
	if err := fsyncDir(updater.releasesDir); err != nil {
		return SlotState{}, fmt.Errorf("%w: fsync releases directory: %v", ErrStaging, err)
	}
	slots, err := updater.Activate(verified.Version)
	if err != nil {
		return SlotState{}, err
	}
	return slots, nil
}

// Install runs the full staged update: safe extraction, signature/checksum/
// anti-rollback verification, optional update-window handling, atomic slot
// promotion and current/previous swap. The staging directory is discarded on
// every failure; the update window marker is always cleaned up (a cleanup
// failure is reported as the operation error).
//
// The post-swap health gate is intentionally not part of Install: the caller
// runs EvaluateHealthGate after the commit and calls Rollback on a rollback
// decision, because the health gate must observe the live stack (systemd, XDR,
// L7) that this package does not bind to.
func (updater *Updater) Install(source BundleSource, options VerifyOptions) (result *InstallResult, err error) {
	staged, stageErr := updater.Stage(source)
	if stageErr != nil {
		return nil, stageErr
	}
	committed := false
	defer func() {
		if !committed {
			_ = updater.Discard(staged)
		}
	}()

	verified, verifyErr := updater.Verify(staged, options)
	if verifyErr != nil {
		return nil, verifyErr
	}
	if updater.config.Preflight != nil {
		if preflightErr := updater.config.Preflight(verified); preflightErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrPreflight, preflightErr)
		}
	}

	window := updater.config.UpdateWindow
	windowStarted := false
	if window != nil {
		if _, beginErr := window.Begin(verified.Version, verified.ManifestSHA256); beginErr != nil {
			return nil, beginErr
		}
		windowStarted = true
	}
	defer func() {
		if !windowStarted {
			return
		}
		if endErr := window.End(); endErr != nil {
			if err == nil {
				result = nil
				err = fmt.Errorf("%w: update window cleanup failed after commit: %v", ErrUpdateWindow, endErr)
			}
			return
		}
		windowStarted = false
	}()

	slots, commitErr := updater.Commit(verified)
	if commitErr != nil {
		return nil, commitErr
	}
	committed = true
	return &InstallResult{Verified: verified, Slots: slots, WindowStarted: windowStarted}, nil
}

// CleanupStaging removes stale staging directories left behind by a crashed
// worker. It only removes directories whose name contains the managed
// ".staging-" marker or the MkdirTemp "staging-" prefix; regular files and
// release slots are never touched. Errors are aggregated and returned.
func (updater *Updater) CleanupStaging() error {
	entries, err := os.ReadDir(updater.releasesDir)
	if err != nil {
		return fmt.Errorf("%w: read releases directory: %v", ErrStaging, err)
	}
	var problems []string
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() {
			continue
		}
		if !strings.HasPrefix(name, "staging-") && !strings.Contains(name, ".staging-") {
			continue
		}
		path := filepath.Join(updater.releasesDir, name)
		if !isPathWithin(updater.releasesDir, path) {
			problems = append(problems, "staging path escapes the releases directory: "+name)
			continue
		}
		if err := os.RemoveAll(path); err != nil {
			problems = append(problems, fmt.Sprintf("remove %s: %v", name, err))
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrStaging, strings.Join(problems, "; "))
	}
	return nil
}
