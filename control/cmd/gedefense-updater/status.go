package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

const statusSchema = "vgt.gedefense.updater.status.v1"

// stagedJobInfo is one queued .vgtupdate job file for status output.
type stagedJobInfo struct {
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	Modified string `json:"modified"`
}

// statusOutput is the structured operator status document.
type statusOutput struct {
	Schema       string                      `json:"schema"`
	Root         string                      `json:"root"`
	Current      string                      `json:"current"`
	Previous     string                      `json:"previous"`
	UpdateWindow *updater.UpdateWindowRecord `json:"update_window,omitempty"`
	Window       *windowStatusSummary        `json:"window,omitempty"`
	StagedJobs   []stagedJobInfo             `json:"staged_jobs"`
}

// buildStateUpdater builds an updater for read/rollback/cleanup commands
// without a preflight hook (no commit is performed).
func buildStateUpdater(opts options, deps *dependencies) (*updater.Updater, error) {
	config := deps.defaultConfig()
	config.RootDir = opts.rootDir
	config.Now = deps.clock()
	return deps.newUpdater(config)
}

func (deps *dependencies) clock() func() time.Time {
	if deps.now != nil {
		return deps.now
	}
	return time.Now
}

// runStatus prints the current slot/window/staged-job state as JSON.
func runStatus(opts options, deps *dependencies) int {
	updaterInstance, err := buildStateUpdater(opts, deps)
	if err != nil {
		fmt.Fprintf(deps.stderr, "gedefense-updater: %v\n", err)
		return exitState
	}
	state, err := updaterInstance.Current()
	if err != nil {
		fmt.Fprintf(deps.stderr, "gedefense-updater: %v\n", err)
		return exitState
	}
	output := statusOutput{
		Schema:     statusSchema,
		Root:       updaterInstance.RootDir(),
		Current:    state.Current,
		Previous:   state.Previous,
		StagedJobs: []stagedJobInfo{},
	}
	if window, windowErr := updater.NewUpdateWindow(opts.runDir, deps.clock()); windowErr == nil {
		if record, present, activeErr := window.Active(); activeErr == nil && present {
			output.UpdateWindow = &record
		}
	}
	jobs, jobsErr := listStagedJobs(opts.stagedDir)
	if jobsErr != nil {
		fmt.Fprintf(deps.stderr, "gedefense-updater: %v\n", jobsErr)
		return exitState
	}
	output.StagedJobs = jobs
	if deps.newWindowClient != nil {
		if token, tokenErr := deps.readToken(opts.tokenFile); tokenErr == nil {
			if coordinator, coordinatorErr := deps.newWindowClient(opts.controlURL, token); coordinatorErr == nil {
				if summary, statusErr := coordinator.Status(context.Background()); statusErr == nil {
					output.Window = &summary
				}
			}
		}
	}
	encoder := json.NewEncoder(deps.stdout)
	encoder.SetEscapeHTML(true)
	if encodeErr := encoder.Encode(output); encodeErr != nil {
		fmt.Fprintf(deps.stderr, "gedefense-updater: status output: %v\n", encodeErr)
		return exitState
	}
	newAuditLogger(deps.stdout, deps.clock()).Event("status", map[string]any{
		"current":     output.Current,
		"previous":    output.Previous,
		"staged_jobs": len(output.StagedJobs),
	})
	return exitOK
}

// runRollback atomically switches current back to previous.
func runRollback(opts options, deps *dependencies) int {
	updaterInstance, err := buildStateUpdater(opts, deps)
	if err != nil {
		fmt.Fprintf(deps.stderr, "gedefense-updater: %v\n", err)
		return exitState
	}
	audit := newAuditLogger(deps.stdout, deps.clock())
	state, rollbackErr := updaterInstance.Rollback()
	if rollbackErr != nil {
		audit.Event("rollback.failed", map[string]any{"error": rollbackErr.Error()})
		fmt.Fprintf(deps.stderr, "gedefense-updater: rollback failed: %v\n", rollbackErr)
		return exitState
	}
	audit.Event("rollback.applied", map[string]any{"current": state.Current, "previous": state.Previous})
	encoder := json.NewEncoder(deps.stdout)
	encoder.SetEscapeHTML(true)
	if encodeErr := encoder.Encode(map[string]string{"schema": "vgt.gedefense.updater.rollback.v1", "current": state.Current, "previous": state.Previous}); encodeErr != nil {
		fmt.Fprintf(deps.stderr, "gedefense-updater: rollback output: %v\n", encodeErr)
		return exitState
	}
	return exitOK
}

// runCleanupStaging removes stale staging directories only.
func runCleanupStaging(opts options, deps *dependencies) int {
	updaterInstance, err := buildStateUpdater(opts, deps)
	if err != nil {
		fmt.Fprintf(deps.stderr, "gedefense-updater: %v\n", err)
		return exitState
	}
	audit := newAuditLogger(deps.stdout, deps.clock())
	if cleanupErr := updaterInstance.CleanupStaging(); cleanupErr != nil {
		audit.Event("cleanup.failed", map[string]any{"error": cleanupErr.Error()})
		fmt.Fprintf(deps.stderr, "gedefense-updater: cleanup failed: %v\n", cleanupErr)
		return exitState
	}
	audit.Event("cleanup.completed", map[string]any{"releases_dir": updaterInstance.ReleasesDir()})
	fmt.Fprintln(deps.stdout, `{"schema":"vgt.gedefense.updater.cleanup.v1","result":"ok"}`)
	return exitOK
}

// listStagedJobs lists queued .vgtupdate job files; a missing staged directory
// is an empty queue.
func listStagedJobs(stagedDir string) ([]stagedJobInfo, error) {
	entries, err := os.ReadDir(stagedDir)
	if errors.Is(err, fs.ErrNotExist) {
		return []stagedJobInfo{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("staged jobs: %v", err)
	}
	jobs := make([]stagedJobInfo, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if filepath.Ext(entry.Name()) != ".vgtupdate" {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return nil, fmt.Errorf("staged job %s: %v", entry.Name(), infoErr)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		jobs = append(jobs, stagedJobInfo{
			Name:     entry.Name(),
			Size:     info.Size(),
			Modified: info.ModTime().UTC().Format(time.RFC3339),
		})
	}
	sort.Slice(jobs, func(left, right int) bool { return jobs[left].Name < jobs[right].Name })
	return jobs, nil
}
