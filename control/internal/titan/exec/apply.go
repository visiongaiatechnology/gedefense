// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package exec

import (
	"context"
	"fmt"
)

// applyPlan is the ordered, fail-safe projection of one plan (§5):
// global off (fail-safe) -> allowlist -> scopes -> global mode. Every step is
// idempotent, so a partially failed sync is simply retried from the beginning.
func (s *PolicySyncer) applyPlan(ctx context.Context, plan PolicyPlan, applied appliedPolicy) (appliedPolicy, error) {
	// Step 1: fail-safe global off. It runs on every real apply, so a changed
	// revision can never leave a previous mode in force while entries are edited.
	if err := contextErr(ctx); err != nil {
		return applied, err
	}
	if err := s.core.TitanExecSetGlobal(0, 0); err != nil {
		return applied, fmt.Errorf("fail-safe titan exec global off: %w", err)
	}

	next := appliedPolicy{
		Initialized: true, Enabled: plan.Enabled, Mode: plan.Mode, GlobalFlags: plan.GlobalFlags,
		Entries: make(map[string]appliedEntry, len(plan.Entries)),
		Scopes:  make(map[uint64]PlanScope, len(plan.Scopes)),
	}
	if !plan.Enabled {
		// Disable path: global off is in force; now remove what we installed.
		return next, s.clearAppliedPolicy(ctx, applied)
	}

	desired := make(map[string]PlanEntry, len(plan.Entries))
	for _, entry := range plan.Entries {
		desired[entry.Path] = entry
	}
	additions := make([]PlanEntry, 0, len(plan.Entries))
	stale := make([]appliedEntry, 0, len(applied.Entries))
	for _, entry := range plan.Entries {
		previous, exists := applied.Entries[entry.Path]
		if !exists {
			additions = append(additions, entry)
			continue
		}
		if sameObservedIdentity(previous.Plan, entry) {
			next.Entries[entry.Path] = previous
			continue
		}
		// The file was replaced at the same path: the old inode entry must go and
		// the new identity must be installed.
		stale = append(stale, previous)
		additions = append(additions, entry)
	}
	for path, previous := range applied.Entries {
		if _, keep := desired[path]; keep {
			continue
		}
		stale = append(stale, previous)
	}
	needClear := false
	for _, previous := range stale {
		if !previous.Known {
			// A batch-added entry has no kernel identity in this control plane
			// (§5 returns counts, not identities). The only safe way to remove it is
			// a full CLEAR while the global mode is off.
			needClear = true
			break
		}
	}
	if needClear {
		if err := contextErr(ctx); err != nil {
			return applied, err
		}
		if err := s.core.TitanExecClear(); err != nil {
			return applied, fmt.Errorf("clear titan exec allowlist: %w", err)
		}
		additions = append(make([]PlanEntry, 0, len(plan.Entries)), plan.Entries...)
		stale = nil
	}
	identities, err := s.addEntries(ctx, additions)
	if err != nil {
		return applied, err
	}
	for _, entry := range additions {
		identity, known := identities[entry.Path]
		next.Entries[entry.Path] = appliedEntry{Plan: entry, Identity: identity, Known: known}
	}
	// Adds precede deletes: replacing an entry never leaves a window without one
	// while the final mode is restored.
	for _, previous := range stale {
		if !previous.Known {
			return applied, fmt.Errorf("stale titan exec entry %q has no kernel identity to delete", previous.Plan.Path)
		}
		if err := contextErr(ctx); err != nil {
			return applied, err
		}
		if err := s.core.TitanExecAllowDel(previous.Identity.Dev, previous.Identity.Ino); err != nil {
			return applied, fmt.Errorf("delete stale titan exec allow entry %q: %w", previous.Plan.Path, err)
		}
	}

	// Scopes: set the desired overrides first, then remove the stale ones.
	for _, scope := range plan.Scopes {
		if previous, exists := applied.Scopes[scope.CgroupID]; exists && previous == scope {
			next.Scopes[scope.CgroupID] = previous
			continue
		}
		if err := contextErr(ctx); err != nil {
			return applied, err
		}
		if err := s.core.TitanExecScopeSet(scope.CgroupID, scope.Mode, scope.Flags); err != nil {
			return applied, fmt.Errorf("apply titan exec scope %d: %w", scope.CgroupID, err)
		}
		next.Scopes[scope.CgroupID] = scope
	}
	desiredScopes := make(map[uint64]PlanScope, len(plan.Scopes))
	for _, scope := range plan.Scopes {
		desiredScopes[scope.CgroupID] = scope
	}
	for _, cgroupID := range sortedScopeIDs(applied.Scopes) {
		if _, keep := desiredScopes[cgroupID]; keep {
			continue
		}
		if err := contextErr(ctx); err != nil {
			return applied, err
		}
		if err := s.core.TitanExecScopeDel(cgroupID); err != nil {
			return applied, fmt.Errorf("delete stale titan exec scope %d: %w", cgroupID, err)
		}
	}

	// Step 4: only now restore the configured mode. Any earlier failure left the
	// host in the safe off state instead of a half-applied policy.
	if err := contextErr(ctx); err != nil {
		return applied, err
	}
	if err := s.core.TitanExecSetGlobal(plan.Mode, plan.GlobalFlags); err != nil {
		// The core refuses mode>0 with a generic ERR when BPF-LSM/offsets/attach are
		// not ready (P1-T3). That never becomes `applied`: the status pre-check
		// already reports the honest inactive/unavailable state from the probed
		// facts, and an unexpected rejection after a ready probe is a failed sync
		// that is retried within the bounded backoff.
		return applied, fmt.Errorf("apply titan exec global mode %s: %w", plan.ModeName, err)
	}
	return next, nil
}

// clearAppliedPolicy is the disable path: the global mode is already off, then the
// allowlist is cleared and every scope this control plane installed is deleted
// (both operations are idempotent on the core, §5).
func (s *PolicySyncer) clearAppliedPolicy(ctx context.Context, applied appliedPolicy) error {
	if err := contextErr(ctx); err != nil {
		return err
	}
	// CLEAR is issued even when this control plane has no bookkeeping (a control
	// restart while the core kept running): the operator disabled the gate and a
	// leftover allowlist must not survive. The global mode is off, so an empty map
	// denies nothing.
	if err := s.core.TitanExecClear(); err != nil {
		return fmt.Errorf("clear titan exec allowlist: %w", err)
	}
	for _, cgroupID := range sortedScopeIDs(applied.Scopes) {
		if err := contextErr(ctx); err != nil {
			return err
		}
		if err := s.core.TitanExecScopeDel(cgroupID); err != nil {
			return fmt.Errorf("delete titan exec scope %d: %w", cgroupID, err)
		}
	}
	return nil
}

// contextErr keeps the cancellation checks of the ordered write path readable;
// a nil context is treated as background.
func contextErr(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}
