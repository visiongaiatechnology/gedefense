// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package exec

// POINT 1 / P1-T2: the Titan exec-gate policy syncer
// (docs/POINT1-TITAN-EXEC-GATE.md §5 resync contract, §7.3).
//
// The syncer is independent of the XDR detection engine: it runs its own bounded
// retry/epoch loop, because a kernel policy is not an XDR feature. It talks only
// to the privileged core through the authenticated VGT3 channel; the kernel owns
// the maps, the blocking and the incident telemetry. See status.go for the state
// transitions and the operator view.

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

const (
	// policySyncRetryInterval is both the retry backoff after a failure and the
	// epoch re-check interval after a success. A core restart must be noticed in
	// bounded time (§5: new epoch + empty maps => full re-sync).
	policySyncRetryInterval = 10 * time.Second

	// singleAddThreshold: small policies are pushed with individual ALLOW_ADD
	// calls because only that answer returns the kernel identity (§5), which
	// allows a later revision to remove exactly the stale inode instead of
	// clearing and re-adding the whole map.
	singleAddThreshold = 16
)

// appliedEntry is one entry this control plane has confirmed. Identity is only
// known for an entry that was added individually: the batch answer carries
// counts, not identities (§5). A removal of an entry with an unknown identity
// needs a full CLEAR instead of a per-entry DELETE.
type appliedEntry struct {
	Plan     PlanEntry
	Identity coreipc.TitanExecAllowIdentity
	Known    bool
}

type appliedPolicy struct {
	Initialized bool
	Enabled     bool
	Mode        uint8
	GlobalFlags uint8
	Entries     map[string]appliedEntry
	Scopes      map[uint64]PlanScope
}

// PolicySyncer pushes validated Titan exec-gate plans to the privileged core.
type PolicySyncer struct {
	core   PolicyCore
	events state.EventSink
	deps   PlanDeps
	now    func() time.Time
	// retryInterval is a field so a test can drive the bounded retry without
	// sleeping; production always uses policySyncRetryInterval.
	retryInterval time.Duration

	syncMu sync.Mutex // serialises one full sync; never held while reading status
	mu     sync.Mutex // guards desired/status/applied/nextAttempt

	desired      settings.TitanExecFabricSettings
	status       SyncStatus
	applied      appliedPolicy
	appliedEpoch string
	fingerprint  string
	dirty        bool
	nextAttempt  time.Time
	lastFailure  string
}

// NewPolicySyncer constructs the syncer in the honest initial state: nothing
// has been applied and the core capability is unknown until probed.
func NewPolicySyncer(core PolicyCore, events state.EventSink, cfg settings.RuntimeSettings, deps PlanDeps) *PolicySyncer {
	desired := settings.EffectiveTitanExecFabricSettings(cfg)
	status := UnavailableStatus()
	status.State = SyncStatePending
	status.Enabled = desired.Enabled
	status.Mode = desired.Mode
	status.RequireCtime = desired.RequireCtime
	return &PolicySyncer{
		core:          core,
		events:        events,
		deps:          deps,
		now:           func() time.Time { return time.Now().UTC() },
		retryInterval: policySyncRetryInterval,
		desired:       desired,
		status:        status,
	}
}

// Configure records a new persisted revision. The kernel is not touched here;
// Run/Sync does that, so a slow or absent core can never block the settings API.
func (s *PolicySyncer) Configure(cfg settings.RuntimeSettings) {
	if s == nil {
		return
	}
	desired := settings.EffectiveTitanExecFabricSettings(cfg)
	s.mu.Lock()
	s.desired = settings.CloneTitanExecFabricSettings(desired)
	s.dirty = true
	s.nextAttempt = time.Time{}
	if s.status.State != SyncStateCapabilityMissing {
		s.status.State = SyncStatePending
	}
	s.status.Enabled = desired.Enabled
	s.status.Mode = desired.Mode
	s.status.RequireCtime = desired.RequireCtime
	s.mu.Unlock()
}

// Run performs the initial sync and then the bounded retry/epoch loop. It returns
// when the engine context is cancelled.
func (s *PolicySyncer) Run(ctx context.Context) {
	if s == nil {
		return
	}
	s.Sync(ctx)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.SyncIfDue(ctx)
		}
	}
}

// SyncIfDue runs a sync only when a revision is pending or the retry/epoch
// interval elapsed.
func (s *PolicySyncer) SyncIfDue(ctx context.Context) SyncStatus {
	if s == nil {
		return UnavailableStatus()
	}
	s.mu.Lock()
	due := s.dirty || s.nextAttempt.IsZero() || !s.now().Before(s.nextAttempt)
	s.mu.Unlock()
	if !due {
		return s.Snapshot()
	}
	return s.Sync(ctx)
}

// Snapshot returns the current structured status.
func (s *PolicySyncer) Snapshot() SyncStatus {
	if s == nil {
		return UnavailableStatus()
	}
	s.mu.Lock()
	out := s.status
	next, retry := s.nextAttempt, s.retryInterval
	s.mu.Unlock()
	if !next.IsZero() && out.State != SyncStateApplied {
		remaining := next.Sub(s.now())
		if remaining > 0 && remaining <= retry {
			out.RetryInSeconds = int(remaining.Round(time.Second) / time.Second)
		}
	}
	return out
}

// CapabilityKnown reports whether this core advertised the TitanExec ABI. A
// pre-TitanExec core is a capability fact, never an XDR degradation (§7.3).
func (s *PolicySyncer) CapabilityKnown() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status.Capability == coreipc.TitanExecSupportedVersion
}

// Sync performs one complete capability/epoch/policy pass. It is serialised: two
// callers can never interleave one half-applied policy with another.
func (s *PolicySyncer) Sync(ctx context.Context) SyncStatus {
	if s == nil {
		return UnavailableStatus()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.syncMu.Lock()
	defer s.syncMu.Unlock()

	if err := ctx.Err(); err != nil {
		return s.Snapshot()
	}
	s.mu.Lock()
	desired := settings.CloneTitanExecFabricSettings(s.desired)
	previousState := s.status.State
	s.mu.Unlock()

	plan, err := CompilePolicyPlan(ctx, desired, s.deps)
	if err != nil {
		// Defensive: the settings store validates before persisting, so this only
		// happens for a document edited out-of-band or a plan the safety checks
		// refused (strict without evidence, unreadable root). It must never reach
		// the kernel.
		return s.finishFailure(err)
	}
	if s.core == nil {
		return s.finishUnavailable("no privileged core client is attached")
	}
	version, err := s.core.TitanExecVersion()
	if err != nil {
		if errors.Is(err, coreipc.ErrTitanExecUnavailable) {
			return s.finishCapabilityMissing("")
		}
		return s.finishFailure(fmt.Errorf("titan exec capability probe failed: %w", err))
	}
	s.recordCapability(version)
	epoch, err := s.core.TitanExecEpoch()
	if err != nil {
		if errors.Is(err, coreipc.ErrTitanExecUnavailable) {
			return s.finishCapabilityMissing("")
		}
		return s.finishFailure(fmt.Errorf("titan exec epoch probe failed: %w", err))
	}
	coreStatus, err := s.core.TitanExecStatus()
	if err != nil {
		if errors.Is(err, coreipc.ErrTitanExecUnavailable) {
			return s.finishCapabilityMissing("")
		}
		return s.finishFailure(fmt.Errorf("titan exec status probe failed: %w", err))
	}

	s.mu.Lock()
	epochChanged := s.applied.Initialized && s.appliedEpoch != "" && s.appliedEpoch != epoch
	if epochChanged {
		// The core restarted: its maps are empty and every policy must be pushed
		// again (§5 resync contract). Nothing may be claimed until the push
		// succeeded.
		s.applied = appliedPolicy{}
		s.fingerprint = ""
	}
	applied := s.applied
	samePlan := s.fingerprint != "" && s.fingerprint == plan.Fingerprint
	s.mu.Unlock()

	if previousState == SyncStateApplied && samePlan && !epochChanged && applied.Initialized {
		// Steady state: the epoch poll found an unchanged core and an unchanged
		// plan. Re-writing thousands of map entries every 10 s would be churn.
		return s.finishUnchanged(plan, epoch, version, coreStatus)
	}
	if plan.Mode > 0 {
		// Enforcement requires an attached hook. Claiming otherwise would be a lie
		// (§8), so the attempt is refused visibly as `inactive`/`unavailable` until
		// the operator activated BPF-LSM and the core attached the hooks.
		if reason, syncState, unavailable := EnforcementUnavailable(plan, coreStatus); unavailable {
			return s.finishEnforcementUnavailable(reason, syncState, plan, epoch, version, coreStatus)
		}
	}

	next, applyErr := s.applyPlan(ctx, plan, applied)
	if applyErr != nil {
		if errors.Is(applyErr, coreipc.ErrTitanExecUnavailable) {
			return s.finishCapabilityMissing("")
		}
		if plan.Mode > 0 && isEnforcementUnavailable(applyErr) {
			reason, syncState := enforcementReason(plan, coreStatus)
			return s.finishEnforcementUnavailable(reason, syncState, plan, epoch, version, coreStatus)
		}
		return s.finishFailure(applyErr)
	}
	s.mu.Lock()
	s.applied = next
	s.mu.Unlock()
	return s.finishApplied(plan, epoch, version, coreStatus, previousState)
}
