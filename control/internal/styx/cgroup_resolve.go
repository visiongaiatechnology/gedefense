// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package styx

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

// M3.1/M3.2: stable StyX cell identity.
//
// A numeric cgroup id is a kernel inode number: it changes on reboot and when
// systemd recreates a unit's cgroup. Persisting only that number is what made a
// StyX cell point at the wrong cgroup (or at nothing) after a restart. The
// operator-facing identity is therefore the *path* below the cgroup v2 root
// ("/system.slice/php8.3-fpm.service"); the numeric id is re-resolved from that
// path on every sync and is never treated as durable state.
//
// The resolution layer is deliberately pure on the settings side: it never
// mutates the persisted document, so a resolution outcome can only make the
// status honest (per-cell inactive or degraded) - it can never rewrite a stale id
// into the store.
//
// Welle 4 / S3: moved 1:1 from control/styx_cgroup_resolve.go into Layer 3.
// The resolver is a CgroupResolver port: production uses the local unified
// hierarchy (SystemCgroupResolver), the root identity tests inject a fake via
// PolicySyncer.SetResolverForTest. Sentinels and identity states are exported
// so the root tests and the compatibility facade keep their errors.Is identity.

var (
	// ErrCgroupV2Unavailable means the host does not expose the unified
	// hierarchy, so a cgroup_path cannot be trusted. A path rule is then reported
	// as unresolved (degraded) instead of being applied to a guessed id.
	ErrCgroupV2Unavailable = errors.New("cgroup v2 unified hierarchy is not mounted; a cgroup path cannot be resolved")
	// ErrCgroupPathMissing means the path is syntactically valid but absent.
	ErrCgroupPathMissing = errors.New("cgroup path is not present in the unified hierarchy")
)

// Identity states of one operator-declared cell identity.
//
// IdentityInactive is the honest state of a configured cell whose unit is
// simply not running: the path is absent from the unified hierarchy. That is a
// per-cell fact, not a defect of the enforcement path, so it is reported per
// identity and never turns the whole StyX namespace into "degraded". Only a path
// that exists but cannot be inspected, a malformed path or an unavailable cgroup
// v2 tree stays unresolved (fail-closed) and degrades the identity layer.
const (
	IdentityResolved   = "resolved"
	IdentityDrifted    = "drifted"
	IdentityUnresolved = "unresolved"
	IdentityInactive   = "inactive"
	IdentityLegacy     = "legacy"
)

// IdentityState is one bounded, operator-readable identity entry. It carries
// a cgroup path and the freshly resolved kernel id - never a secret and never a
// claim that the kernel accepted the policy. The root compatibility facade keeps
// the historical StyxIdentityState alias.
type IdentityState struct {
	Path     string `json:"path"`
	CgroupID uint64 `json:"cgroup_id,omitempty"`
	State    string `json:"state"`
	Reason   string `json:"reason,omitempty"`
}

// IdentityReport summarises one resolution pass.
//
// Unresolved counts identities whose configured path could not be inspected
// (a real defect: malformed path, not a directory, no usable inode, no cgroup v2
// tree) and therefore degrades the identity layer. Inactive counts configured
// cells whose unit is currently stopped (the cgroup path is simply absent): they
// are reported per cell and applied nowhere, but they do not degrade the StyX
// namespace globally, because a stopped optional unit is a normal host state.
type IdentityReport struct {
	Resolved   int
	Unresolved int
	Inactive   int
	Drifted    int
	Legacy     int
	Paths      map[string]uint64
	Entries    []IdentityState
}

// degraded reports whether the identity layer lost a cell or a rule.
func (r IdentityReport) degraded() bool { return r.Unresolved > 0 }

// degradationReason names the first unresolved identity in one bounded sentence.
func (r IdentityReport) degradationReason() string {
	if !r.degraded() {
		return ""
	}
	for _, entry := range r.Entries {
		if entry.State != IdentityUnresolved {
			continue
		}
		if entry.Path != "" {
			return fmt.Sprintf("cgroup_path %q could not be resolved: %s", entry.Path, entry.Reason)
		}
		return "cgroup identity could not be resolved: " + entry.Reason
	}
	return fmt.Sprintf("%d cgroup identity(ies) could not be resolved", r.Unresolved)
}

func (r *IdentityReport) addEntry(entry IdentityState) {
	if len(r.Entries) >= settings.StyxIdentityReportMaxEntries {
		return
	}
	r.Entries = append(r.Entries, entry)
}

func boundedStyxCgroupReason(err error) string {
	if err == nil {
		return ""
	}
	text := strings.TrimSpace(strings.Join(strings.Fields(err.Error()), " "))
	if len(text) > settings.StyxCgroupReasonMaxBytes {
		text = text[:settings.StyxCgroupReasonMaxBytes]
	}
	return text
}

// SystemCgroupResolver resolves against the local unified hierarchy (the
// CgroupResolver port). On a non-Linux host the inode is not observable and
// every path entry is reported as unresolved instead of being guessed. root is
// the hierarchy root; empty means settings.StyxCgroupV2Root.
type SystemCgroupResolver struct {
	root string
}

// NewSystemCgroupResolver returns the production resolver for the local unified
// cgroup v2 hierarchy.
func NewSystemCgroupResolver() CgroupResolver {
	return SystemCgroupResolver{root: settings.StyxCgroupV2Root}
}

func (r SystemCgroupResolver) Resolve(logicalPath string) (uint64, error) {
	canonical, err := settings.NormalizeStyxCgroupPath(logicalPath)
	if err != nil {
		return 0, err
	}
	root := r.root
	if root == "" {
		root = settings.StyxCgroupV2Root
	}
	if _, err := os.Stat(filepath.Join(root, "cgroup.controllers")); err != nil {
		return 0, ErrCgroupV2Unavailable
	}
	target := filepath.Join(root, filepath.FromSlash(canonical))
	info, err := os.Lstat(target)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, fmt.Errorf("%w: %s", ErrCgroupPathMissing, canonical)
		}
		return 0, fmt.Errorf("cgroup path %q cannot be inspected: %w", canonical, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return 0, fmt.Errorf("cgroup path %q is not a plain directory", canonical)
	}
	inode, ok := styxCgroupInode(info)
	if !ok || inode == 0 || inode == 1 {
		return 0, fmt.Errorf("cgroup path %q has no usable kernel identity on this platform", canonical)
	}
	return inode, nil
}

// ResolveIdentities re-resolves every path-backed cell and allowlist entry
// against the live hierarchy. Entries whose path cannot be resolved keep
// CgroupID == 0 and are therefore omitted from the kernel plan by the plan
// builder (degraded, never a write to a stale id). Legacy entries that only carry
// a numeric id keep working byte-for-byte but are reported as such.
//
// previous maps a canonical path to the id resolved during the last successful
// sync; it is only used for drift detection. The root consumes this through
// PolicySyncer.Sync.
func ResolveIdentities(in settings.StyxFabricSettings, resolver CgroupResolver, previous map[string]uint64) (settings.StyxFabricSettings, IdentityReport) {
	report := IdentityReport{Paths: map[string]uint64{}}
	out := settings.CloneStyxFabricSettings(in)
	if resolver == nil {
		resolver = NewSystemCgroupResolver()
	}

	reportedPath := make(map[string]struct{}, len(in.PerCell)+len(in.Allowlist))
	resolveOne := func(rawPath string, storedID uint64) (uint64, string, bool) {
		if strings.TrimSpace(rawPath) == "" {
			if storedID == 0 {
				return 0, "", false
			}
			report.Legacy++
			report.addEntry(IdentityState{State: IdentityLegacy, CgroupID: storedID,
				Reason: "numeric cgroup id only; add cgroup_path to survive a reboot or unit restart"})
			return storedID, rawPath, true
		}
		canonical, err := settings.NormalizeStyxCgroupPath(rawPath)
		if err != nil {
			report.Unresolved++
			report.addEntry(IdentityState{Path: rawPath, State: IdentityUnresolved, Reason: boundedStyxCgroupReason(err)})
			return 0, "", false
		}
		id, err := resolver.Resolve(canonical)
		if err != nil {
			// A stopped unit has no cgroup below the unified root. That is the normal
			// state of an optional service, so it is reported per cell as inactive -
			// never as a global degradation. Every other resolution error stays a
			// defect and keeps degrading the identity layer (fail-closed).
			if errors.Is(err, ErrCgroupPathMissing) {
				report.Inactive++
				if _, seen := reportedPath[canonical]; !seen {
					reportedPath[canonical] = struct{}{}
					report.addEntry(IdentityState{Path: canonical, State: IdentityInactive,
						Reason: "no cgroup for this path in the unified hierarchy: the unit is stopped or inactive, so the cell is not applied (reported per cell, not a global degradation)"})
				}
				return 0, canonical, false
			}
			report.Unresolved++
			if _, seen := reportedPath[canonical]; !seen {
				reportedPath[canonical] = struct{}{}
				report.addEntry(IdentityState{Path: canonical, State: IdentityUnresolved, Reason: boundedStyxCgroupReason(err)})
			}
			return 0, canonical, false
		}
		report.Resolved++
		report.Paths[canonical] = id
		if _, seen := reportedPath[canonical]; seen {
			// The same cgroup path backs both a cell mode and an allow rule; the
			// identity is one fact and is reported once.
			return id, canonical, true
		}
		reportedPath[canonical] = struct{}{}
		state := IdentityResolved
		reason := ""
		if before, known := previous[canonical]; known && before != 0 && before != id {
			report.Drifted++
			state = IdentityDrifted
			reason = fmt.Sprintf("cgroup id changed from %d to %d; the cell identity was re-resolved", before, id)
		}
		report.addEntry(IdentityState{Path: canonical, CgroupID: id, State: state, Reason: reason})
		return id, canonical, true
	}

	for index := range out.PerCell {
		cell := &out.PerCell[index]
		id, canonicalPath, ok := resolveOne(cell.CgroupPath, cell.CgroupID)
		cell.CgroupID = id
		if ok && canonicalPath != "" {
			cell.CgroupPath = canonicalPath
		}
	}
	for index := range out.Allowlist {
		rule := &out.Allowlist[index]
		id, canonicalPath, ok := resolveOne(rule.CgroupPath, rule.CgroupID)
		rule.CgroupID = id
		if ok && canonicalPath != "" {
			rule.CgroupPath = canonicalPath
		}
	}
	return out, report
}
