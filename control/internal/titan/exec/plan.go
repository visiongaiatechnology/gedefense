// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package exec

// POINT 1 / P1-T2: the pure Titan exec-gate plan compiler
// (docs/POINT1-TITAN-EXEC-GATE.md §7.2).
//
// Building a plan is side-effect free: it reads the filesystem, package/FIM
// evidence and the settings, and can therefore never leave a half-written kernel
// policy behind. It decides which paths are *candidates*; the privileged core
// resolves the authoritative (s_dev, i_ino, i_ctime) fd-safely on ALLOW_ADD. The
// observed identity in this plan is used for dedupe and change detection only and
// is never sent over the wire.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

const (
	planVersion = "titan-exec-plan-v1"

	// Bounded walk (§7.2): at most 32 directory levels and a hard visit ceiling
	// keep a hostile or accidental root tree from turning one sync into unbounded
	// work. The ceilings are plan errors, not silent truncation, because a partial
	// allowlist in STRICT mode would be a lockout.
	walkMaxDepth   = 32
	walkVisitLimit = 1 << 17
	// walkReadBatch streams a directory instead of materialising all of its
	// entries, so a hostile root cannot force unbounded memory before the visit
	// ceiling applies.
	walkReadBatch = 256

	// planHashMaxBytes bounds the FIM digest verification of one file. A larger
	// candidate simply has no FIM evidence (it can still be allowlisted
	// explicitly or be package-owned).
	planHashMaxBytes = 64 << 20
)

// PlanEntry is one allowlist entry. Action/Flags mirror the kernel policy value
// (§4) for diagnostics and the fingerprint; ObservedDev/ObservedIno/
// ObservedCtimeNS are the unprivileged observation used for hardlink dedupe and
// change detection. ALLOW_ADD sends the Path only.
type PlanEntry struct {
	Path            string
	ObservedDev     uint32
	ObservedIno     uint64
	ObservedCtimeNS uint64
	Action          uint8
	Flags           uint8
}

// PlanScope is one per-cgroup override (§4/§5 SCOPE_SET).
type PlanScope struct {
	CgroupID uint64
	Mode     uint8
	Flags    uint8
}

// PolicyPlan is the complete, validated desired kernel state. Fingerprint is
// the stable identity of the plan: the syncer pushes only when it changes.
type PolicyPlan struct {
	Enabled     bool
	ModeName    string
	Mode        uint8
	GlobalFlags uint8
	Entries     []PlanEntry
	Scopes      []PlanScope
	Fingerprint string
	// Rejected counts walked files skipped as symlink/non-regular/non-executable
	// (visible in the sync status, never silently swallowed).
	Rejected int
	// Unverified counts executable regular files under an exec root that have
	// neither package nor FIM evidence. They are not allowlisted; STRICT refuses
	// such a plan because the missing entries would be denied at exec time.
	Unverified  int
	WalkVisited int
}

// CompilePolicyPlan resolves one validated namespace into a plan. It is pure
// apart from bounded, read-only filesystem and evidence access.
func CompilePolicyPlan(ctx context.Context, cfg settings.TitanExecFabricSettings, deps PlanDeps) (PolicyPlan, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	normalized := settings.CloneTitanExecFabricSettings(cfg)
	if err := settings.ValidateTitanExecFabricSettings(&normalized); err != nil {
		return PolicyPlan{}, fmt.Errorf("titan exec policy is invalid: %w", err)
	}
	mode, err := settings.TitanExecModeValue(normalized.Mode)
	if err != nil {
		return PolicyPlan{}, err
	}
	plan := PolicyPlan{Enabled: normalized.Enabled, ModeName: settings.TitanExecModeName(mode), Mode: mode}
	if !normalized.Enabled {
		// Disabled is the upgrade default. The plan is the documented empty state:
		// the syncer only sends the fail-safe global off and removes stale entries.
		plan.Mode, plan.ModeName = 0, settings.TitanExecModeOff
		plan.Fingerprint = planFingerprint(plan)
		return plan, nil
	}
	plan.GlobalFlags = settings.TitanExecGlobalFlags(normalized)

	collector := &planCollector{ctx: ctx, settings: normalized, deps: deps, candidates: map[candidateKey]candidate{}}
	if err := collector.collect(); err != nil {
		return PolicyPlan{}, err
	}
	entries, unverified, err := collector.resolve()
	if err != nil {
		return PolicyPlan{}, err
	}
	plan.Entries, plan.Unverified, plan.Rejected, plan.WalkVisited = entries, unverified, collector.rejected, collector.visited
	plan.Scopes = compileScopes(normalized, plan.Mode)
	if len(plan.Entries) > normalized.MaxEntries {
		return PolicyPlan{}, fmt.Errorf("titan exec plan resolves %d allow entries but max_entries is %d; narrow the roots or raise the bound", len(plan.Entries), normalized.MaxEntries)
	}
	if plan.Mode == 3 {
		// STRICT denies every exec that is not allowlisted. A plan with unverified
		// candidates or no entries would be a system lockout, so it is refused
		// visibly instead of being handed to the kernel (§8).
		if plan.Unverified > 0 {
			return PolicyPlan{}, fmt.Errorf("titan exec strict plan has %d executable file(s) under the configured roots without package/FIM evidence; add them to allow_paths or verify them first", plan.Unverified)
		}
		if len(plan.Entries) == 0 {
			return PolicyPlan{}, errors.New("titan exec strict plan resolved no allow entries; refusing a policy that would deny every exec")
		}
	}
	plan.Fingerprint = planFingerprint(plan)
	return plan, nil
}

// planFingerprint is the deterministic SHA-256 identity of one plan. The
// observed identity is part of it: a replaced binary at the same path must force
// a re-sync even though the path string did not change.
func planFingerprint(plan PolicyPlan) string {
	digest := sha256.New()
	fmt.Fprintf(digest, "%s|%t|%d|%d\n", planVersion, plan.Enabled, plan.Mode, plan.GlobalFlags)
	for _, entry := range plan.Entries {
		fmt.Fprintf(digest, "entry|%s|%d|%d|%d|%d|%d\n",
			entry.Path, entry.ObservedDev, entry.ObservedIno, entry.ObservedCtimeNS, entry.Action, entry.Flags)
	}
	for _, scope := range plan.Scopes {
		fmt.Fprintf(digest, "scope|%d|%d|%d\n", scope.CgroupID, scope.Mode, scope.Flags)
	}
	return hex.EncodeToString(digest.Sum(nil))
}

// compileScopes merges the JIT and strict cgroup lists into one scope per
// cgroup. A JIT-only scope keeps the global mode and adds the JIT exception; a
// cgroup in both lists keeps the JIT flag but is pinned to STRICT.
func compileScopes(cfg settings.TitanExecFabricSettings, globalMode uint8) []PlanScope {
	type scopeKey = uint64
	modes := make(map[scopeKey]uint8, len(cfg.StrictCgroups))
	flags := make(map[scopeKey]uint8, len(cfg.JitCgroups))
	union := make(map[scopeKey]struct{}, len(cfg.JitCgroups)+len(cfg.StrictCgroups))
	for _, cgroupID := range cfg.JitCgroups {
		flags[cgroupID] |= settings.TitanExecScopeFlagJitAllow
		union[cgroupID] = struct{}{}
	}
	for _, cgroupID := range cfg.StrictCgroups {
		modes[cgroupID] = 3
		union[cgroupID] = struct{}{}
	}
	out := make([]PlanScope, 0, len(union))
	for cgroupID := range union {
		mode, pinned := modes[cgroupID]
		if !pinned {
			mode = globalMode
			// V6.2: TITAN_EXEC_MODE_UNTRUSTED (4) is a global-only mode; the scope
			// ABI keeps 0..3. A JIT scope that inherits the global mode is pinned to
			// STRICT here (the most restrictive scope mode) and keeps its JIT flag,
			// so the new global mode can never send an out-of-range scope mode.
			if mode > 3 {
				mode = 3
			}
		}
		out = append(out, PlanScope{CgroupID: cgroupID, Mode: mode, Flags: flags[cgroupID]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CgroupID < out[j].CgroupID })
	return out
}
