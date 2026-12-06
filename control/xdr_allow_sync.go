// STATUS: DIAMANT VGT SUPREME
package main

// AP 1.2 (FIND-NEW-02): live synchronization of `advanced.allow_processes` into
// the privileged core's executable-inode trust map.
//
// The XDR settings namespace already persisted `allow_processes`, but the value
// never reached the kernel gate, so a configured panel/mail binary was still
// killed by the ransomware sensor. This file closes that gap without turning a
// settings field into a silent root-code-execution grant:
//
//   - every entry must be an absolute, canonical, PATH_MAX-bounded path,
//   - resolved with Lstat (never Stat) as a regular, non-symlink file,
//   - owned by uid 0 and neither group- nor world-writable,
//   - executable, and the (dev,ino) identity must be non-zero.
//
// Accepted entries are added with ExecInodeAllowRansomFull only (never
// credential-read), so the exemption can suppress the ransomware heuristic but
// cannot grant PAM/credential reads. Removals delete the remembered (dev,ino)
// identity; a failed core call is counted and retried a bounded number of times
// on the next sync. Status carries counts and reason codes only - never paths,
// which would leak the operator's configured host paths into logs/events.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	// allowSyncMaxPaths matches the runtime-settings bound for allow_processes.
	allowSyncMaxPaths = 512
	// allowSyncMaxPathBytes bounds one configured path (PATH_MAX shape).
	allowSyncMaxPathBytes = 4096
	// allowSyncMaxAttempts bounds retries of one failed add/delete.
	allowSyncMaxAttempts = 3
	// allowSyncSchema names the status projection.
	allowSyncSchema = "vgt.gedefense.xdr.allow-sync.v1"
)

// allowSyncEntry is the last successfully applied identity of one path.
type allowSyncEntry struct {
	Dev      uint32
	Ino      uint64
	Added    bool
	Attempts int
	// Flags is the narrow trust mask to add; zero means the historical
	// ALLOW_RANSOM_FULL default for operator-configured allow processes.
	Flags uint8
}

// AllowSyncStatus is the bounded, path-free operator projection of one sync.
type AllowSyncStatus struct {
	Schema    string         `json:"schema"`
	Revision  uint64         `json:"revision"`
	Synced    int            `json:"synced"`
	Deleted   int            `json:"deleted"`
	Unchanged int            `json:"unchanged"`
	Failed    int            `json:"failed"`
	Skipped   int            `json:"skipped"`
	Retries   int            `json:"retries"`
	Reasons   map[string]int `json:"reasons,omitempty"`
	LastError string         `json:"last_error,omitempty"`
	UpdatedAt time.Time      `json:"updated_at"`
}

// execInodeAllowCore is the subset of CoreClient the allow-processes sync needs.
type execInodeAllowCore interface {
	ExecInodeAllowAdd(path string, flags uint8) error
	ExecInodeAllowDelete(dev uint32, ino uint64) error
}

// allowSyncLstat/allowSyncOwner are injectable for unit tests: the test process
// is unprivileged and cannot own a root-owned 0755 executable.
var (
	allowSyncLstat = os.Lstat
	allowSyncOwner = func(info os.FileInfo) (uint32, bool) {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat == nil {
			return 0, false
		}
		return stat.Uid, true
	}
	allowSyncIdentity = func(info os.FileInfo) (uint32, uint64, bool) {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat == nil {
			return 0, 0, false
		}
		dev := uint32(stat.Dev)
		if dev == 0 || stat.Ino == 0 {
			return 0, 0, false
		}
		return dev, stat.Ino, true
	}
)

// validateAllowProcessPath applies the full allow-processes contract. It returns
// the normalized path alongside a path-free reason code on rejection.
func validateAllowProcessPath(raw string) (string, allowSyncEntry, string) {
	path := strings.TrimSpace(raw)
	if path == "" {
		return "", allowSyncEntry{}, "empty"
	}
	if len(path) > allowSyncMaxPathBytes || strings.ContainsRune(path, '\x00') {
		return "", allowSyncEntry{}, "oversized-or-nul"
	}
	if !filepath.IsAbs(path) {
		return "", allowSyncEntry{}, "not-absolute"
	}
	if filepath.Clean(path) != path {
		return "", allowSyncEntry{}, "not-canonical"
	}
	for _, component := range strings.Split(path, string(filepath.Separator)) {
		if component == ".." {
			return "", allowSyncEntry{}, "traversal"
		}
	}
	info, err := allowSyncLstat(path)
	if err != nil {
		return "", allowSyncEntry{}, "stat-failed"
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", allowSyncEntry{}, "symlink"
	}
	if !info.Mode().IsRegular() {
		return "", allowSyncEntry{}, "not-regular"
	}
	if info.Mode().Perm()&0o022 != 0 {
		return "", allowSyncEntry{}, "group-world-writable"
	}
	if info.Mode().Perm()&0o111 == 0 {
		return "", allowSyncEntry{}, "not-executable"
	}
	uid, ok := allowSyncOwner(info)
	if !ok {
		return "", allowSyncEntry{}, "owner-unavailable"
	}
	if uid != 0 {
		return "", allowSyncEntry{}, "not-root-owned"
	}
	dev, ino, ok := allowSyncIdentity(info)
	if !ok {
		return "", allowSyncEntry{}, "identity-invalid"
	}
	return path, allowSyncEntry{Dev: dev, Ino: ino, Added: false}, ""
}

func (status *AllowSyncStatus) reason(code string) {
	if status.Reasons == nil {
		status.Reasons = make(map[string]int, 4)
	}
	status.Reasons[code]++
}

// SyncAllowProcesses reconciles the configured path list with the core trust map.
// It is safe to call repeatedly (startup, settings apply, rollback) and never
// returns an error: partial failures are counted, retried bounded and reported.
func (engine *XDREngine) SyncAllowProcesses(paths []string, revision uint64, core execInodeAllowCore) AllowSyncStatus {
	status := AllowSyncStatus{Schema: allowSyncSchema, Revision: revision, UpdatedAt: time.Now().UTC()}
	if engine == nil {
		status.Failed = 1
		status.LastError = "engine-unavailable"
		return status
	}
	engine.allowSyncMu.Lock()
	defer engine.allowSyncMu.Unlock()
	if engine.allowSyncEntries == nil {
		engine.allowSyncEntries = make(map[string]allowSyncEntry)
	}
	if len(paths) > allowSyncMaxPaths {
		status.Failed = 1
		status.LastError = "too-many-paths"
		engine.allowSyncStatus = status
		return status
	}
	if core == nil {
		status.Skipped = len(paths)
		status.LastError = "core-unavailable"
		engine.allowSyncStatus = status
		return status
	}

	desired := make(map[string]allowSyncEntry, len(paths))
	// V6.4.1 AP E4: the installed PQC session binary is trusted narrowly
	// (ALLOW_CRED_READ only). Missing/unsafe nodes are silently absent, never an error.
	if flags, _ := pqcSSHTrustFlags(pqcSSHExecutablePath); flags != 0 {
		if canonical, entry, reason := validateAllowProcessPath(pqcSSHExecutablePath); reason == "" {
			entry.Flags = flags
			desired[canonical] = entry
		}
	}
	for _, raw := range paths {
		canonical, entry, reason := validateAllowProcessPath(raw)
		if reason != "" {
			status.Skipped++
			status.reason(reason)
			continue
		}
		if previous, ok := engine.allowSyncEntries[canonical]; ok {
			entry.Added = previous.Added
			entry.Attempts = previous.Attempts
		}
		desired[canonical] = entry
	}

	// Add/refresh accepted entries and replace identities that changed on disk.
	for path, entry := range desired {
		previous, existed := engine.allowSyncEntries[path]
		if existed && previous.Dev == entry.Dev && previous.Ino == entry.Ino {
			if previous.Added {
				status.Unchanged++
				continue
			}
			if previous.Attempts >= allowSyncMaxAttempts {
				status.Failed++
				status.reason("retry-exhausted")
				continue
			}
		} else if existed {
			if err := core.ExecInodeAllowDelete(previous.Dev, previous.Ino); err != nil {
				status.Failed++
				status.reason("delete-failed")
				desired[path] = previous
				continue
			}
			status.Deleted++
		}
		if entry.Attempts >= allowSyncMaxAttempts {
			status.Failed++
			status.reason("retry-exhausted")
			continue
		}
		flags := entry.Flags
		if flags == 0 {
			flags = ExecInodeAllowRansomFull
		}
		if err := core.ExecInodeAllowAdd(path, flags); err != nil {
			entry.Attempts++
			entry.Added = false
			status.Failed++
			status.Retries++
			status.reason("add-failed")
			desired[path] = entry
			continue
		}
		entry.Added = true
		entry.Attempts = 0
		desired[path] = entry
		status.Synced++
	}

	// Remove identities that are no longer configured.
	for path, previous := range engine.allowSyncEntries {
		if _, keep := desired[path]; keep {
			continue
		}
		if err := core.ExecInodeAllowDelete(previous.Dev, previous.Ino); err != nil {
			status.Failed++
			status.reason("delete-failed")
			desired[path] = previous
			continue
		}
		status.Deleted++
	}

	engine.allowSyncEntries = desired
	if status.Failed > 0 || status.Skipped > 0 {
		status.LastError = "partial"
	}
	engine.allowSyncStatus = status
	engine.recordAllowSyncEvent(status)
	return status
}

// allowSyncCoreForTest lets unit tests provide a fake core without a real
// privileged socket. Production never assigns it.
var allowSyncCoreForTest execInodeAllowCore

// syncAllowProcessesAfterApply is the settings/Settings-rollback hook: it
// reconciles the applied revision and reports the bounded status. It is
// separated from applyRuntimeSettings so the wiring is unit-testable with a
// fake core.
func (s *APIServer) syncAllowProcessesAfterApply(settings RuntimeSettings) AllowSyncStatus {
	if s == nil || s.xdr == nil {
		return AllowSyncStatus{}
	}
	var core execInodeAllowCore
	if allowSyncCoreForTest != nil {
		core = allowSyncCoreForTest
	} else if s.core != nil {
		core = s.core
	}
	return s.xdr.SyncAllowProcesses(settings.XDRFabric.AllowProcesses, settings.Revision, core)
}

// AllowSyncSnapshot returns the last sync status (bounded copy).
func (engine *XDREngine) AllowSyncSnapshot() AllowSyncStatus {
	if engine == nil {
		return AllowSyncStatus{}
	}
	engine.allowSyncMu.Lock()
	defer engine.allowSyncMu.Unlock()
	snapshot := engine.allowSyncStatus
	snapshot.Reasons = make(map[string]int, len(engine.allowSyncStatus.Reasons))
	for key, value := range engine.allowSyncStatus.Reasons {
		snapshot.Reasons[key] = value
	}
	return snapshot
}

// recordAllowSyncEvent appends one bounded event with counts/reason codes only.
func (engine *XDREngine) recordAllowSyncEvent(status AllowSyncStatus) {
	if engine.state == nil {
		return
	}
	severity := "info"
	kind := "allow_processes.synchronized"
	if status.Failed > 0 || status.Skipped > 0 {
		severity = "warning"
		kind = "allow_processes.sync_partial"
	}
	if status.LastError == "core-unavailable" {
		severity = "warning"
		kind = "allow_processes.sync_deferred"
	}
	engine.state.AddEvent(Event{
		Severity: severity, Kind: kind, Source: "updater",
		Message: fmt.Sprintf(
			"allow_processes live sync revision=%d synced=%d deleted=%d unchanged=%d failed=%d skipped=%d retries=%d",
			status.Revision, status.Synced, status.Deleted, status.Unchanged, status.Failed, status.Skipped, status.Retries,
		),
	})
}
