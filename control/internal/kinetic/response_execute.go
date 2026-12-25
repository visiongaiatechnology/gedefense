// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package kinetic

// Welle 4 / K2: ExecuteDecision (gates 0–8) moved 1:1 from
// control/kinetic_response.go. Gate order, lock scope, self-IP guard placement,
// test-mode suppression, kernel compensation and pending transaction semantics
// are unchanged; root services are reached only through ResponseHost/BlockCore.

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
	"github.com/visiongaiatechnology/gedefense/control/internal/testmode"
)

// ExecuteDecision processes a network containment proposal through all safety gates (Points 41–50).
func (r *KineticResponseEngine) ExecuteDecision(decision NetworkDecision) (contracts.PolicyBlock, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := decision.Timestamp
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Gate 0: Emergency Stop. Kinetic response must stop creating new bans
	// immediately even if release state is stale or the dashboard is unavailable.
	if path := strings.TrimSpace(r.cfg.Release.EmergencyStopFile); path != "" {
		if _, err := os.Stat(path); err == nil {
			return contracts.PolicyBlock{}, ErrEmergencyStopActive
		} else if !errors.Is(err, os.ErrNotExist) {
			return contracts.PolicyBlock{}, fmt.Errorf("%w: %v", ErrEmergencyStopActive, err)
		}
	}

	normalizedTarget, err := config.NormalizeTarget(decision.Target)
	if err != nil {
		return contracts.PolicyBlock{}, err
	}
	decision.Target = normalizedTarget

	// Gate 0.5: Hard host self-IP immunity (GF-004). The host must never ban an
	// address that belongs to one of its own network interfaces or to loopback,
	// regardless of which detector labelled it as the source. The guard sits
	// before the management allowlist so a self-target always produces the
	// dedicated KINETIC.SELF_BAN_PREVENTED audit event instead of disappearing
	// behind the generic allowlist exemption. It also runs before every
	// configurable suppression and before the token bucket, so a refused
	// self-target never consumes a strike token. If the local address set
	// cannot be established, the guard fails closed: no ban is written.
	//
	// Broad-sector CIDRs are deliberately left to Gate 2 below: that gate
	// already prohibits them unconditionally and must keep its established
	// verdict (a self-containing /16 still reports ErrBroadSectorProtected, not
	// a self-ban). Only targets that could pass the existing gates reach the
	// guard.
	if !isBroadSectorCIDR(normalizedTarget) {
		var self bool
		var matched string
		var guardErr error
		if r.state != nil {
			self, matched, guardErr = r.state.KineticHostSelfIPMatch(normalizedTarget)
		}
		if guardErr != nil || self {
			detail := fmt.Sprintf("target overlaps local host address %s", matched)
			if guardErr != nil {
				detail = fmt.Sprintf("host address enumeration failed (%v); automatic ban withheld fail-closed", guardErr)
			}
			r.recordSelfBanPrevented(decision, normalizedTarget, detail, now)
			if guardErr != nil {
				return contracts.PolicyBlock{}, fmt.Errorf("%w: %s host address guard unavailable: %v", ErrSelfBanPrevented, normalizedTarget, guardErr)
			}
			return contracts.PolicyBlock{}, fmt.Errorf("%w: %s overlaps local host address %s", ErrSelfBanPrevented, normalizedTarget, matched)
		}
	}

	// Gate 1: Management Allowlist Immunity (Point 49)
	if r.isAllowlistProtectedLocked(normalizedTarget) {
		return contracts.PolicyBlock{}, ErrAllowlistProtected
	}

	// Gate 2: Macro /16 Sector Protective Latch (Point 45)
	if isBroadSectorCIDR(normalizedTarget) {
		return contracts.PolicyBlock{}, ErrBroadSectorProtected
	}

	// Gate 2.5: Operator-scoped automatic containment controls. Detection remains
	// active when these switches are disabled; only the automatic mutation is
	// suppressed. Safety gates above intentionally win so allowlist and broad-CIDR
	// violations never get hidden behind a softer configuration suppression.
	if !r.autoContainAllowedLocked(normalizedTarget) {
		return contracts.PolicyBlock{}, ErrAutoContainDisabled
	}

	// Gate 3: Subnet Evidence Verification (Point 43)
	if isSubnetCIDR(normalizedTarget) {
		minimumSources := 2
		if isIPv4Subnet24(normalizedTarget) {
			minimumSources = r.cfg.Kinetic.SubnetMinSources
		} else if isIPv6Subnet64(normalizedTarget) {
			minimumSources = r.cfg.Kinetic.IPv6SubnetMinSources
		}
		if minimumSources < 2 {
			minimumSources = 2
		}
		if decision.Score < 90 || decision.Confidence < 0.90 || decision.ContributorCount < minimumSources {
			return contracts.PolicyBlock{}, ErrSubnetEvidenceLow
		}
	}

	// Gate 4: Live release/sensor/policy truth. Static config is not enough: a
	// degraded ingress sensor, unsynchronized management allowlist or a release
	// fail-safe transition must stop new automatic containments immediately.
	if err := r.validateActiveResponseLocked(decision); err != nil {
		return contracts.PolicyBlock{}, err
	}

	// Gate 5: Token Bucket Rate Limiting (Point 49)
	sec := now.Unix()
	if sec != r.tokenLastSec {
		r.tokenLastSec = sec
		r.tokensAvailable = r.cfg.Kinetic.MaxStrikesPerSec
	}
	if r.tokensAvailable <= 0 {
		r.throttledTotal++
		return contracts.PolicyBlock{}, ErrRateLimitThrottled
	}
	r.tokensAvailable--

	// Gate 6: Reputation Decay & Exponential Backoff TTL (Point 45). Calculate
	// the next reputation state now but commit it only after signed-policy
	// persistence succeeds. Failed kernel/policy transactions must not create
	// phantom repeat offenders.
	targetKey := normalizedTarget
	proposedRep := TargetReputation{StrikeCount: 1, LastStrikeAt: now}
	if rep, exists := r.reputation[targetKey]; exists && rep != nil {
		if now.Sub(rep.LastStrikeAt) <= 48*time.Hour {
			proposedRep.StrikeCount = rep.StrikeCount + 1
		}
	}

	// Calculate adaptive TTL with exponential backoff, clamping at every step so a
	// large StrikeCount cannot shift past int64 max into a negative/zero duration (LIN-H03).
	ttl := decision.BaseTTL
	if ttl <= 0 {
		ttl = time.Duration(r.cfg.Kinetic.BanTTLSeconds) * time.Second
	}
	maxTTL := time.Duration(r.cfg.Defense.MaxTTLSeconds) * time.Second
	if proposedRep.StrikeCount > 1 && ttl > 0 {
		shifts := proposedRep.StrikeCount - 1
		if shifts > 30 {
			shifts = 30
		}
		for i := 0; i < shifts; i++ {
			if maxTTL > 0 && ttl >= maxTTL {
				ttl = maxTTL
				break
			}
			if ttl > (1<<62-1)/2 {
				if maxTTL > 0 {
					ttl = maxTTL
				}
				break
			}
			ttl *= 2
		}
	}
	if maxTTL > 0 && ttl > maxTTL {
		ttl = maxTTL
	}

	// Test mode ("block_without_ban"): every safety gate above (Emergency Stop,
	// allowlist, broad-sector, subnet evidence, live release/sensor truth, token
	// bucket, reputation preview) has already run. Only the persistent state and
	// kernel IP-ban mutation is withheld, for the explicit test target and while
	// the TTL window is active. Detection, incident and evidence stay armed.
	settings := r.state.KineticResponseTestMode()
	r.state.ReconcileKineticTestModeExpiry(now)
	if suppress, why := testmode.SuppressesIPBan(settings, normalizedTarget, "kinetic", now); suppress {
		r.recordTestModeSuppression(decision, normalizedTarget, ttl, why, now)
		return contracts.PolicyBlock{}, fmt.Errorf("%w: %s", contracts.ErrSuppressedByTestMode, normalizedTarget)
	}

	// Gate 7: Enforcement Mode check. A global block-capable mode must not
	// silently upgrade a contain-only rule into a kernel DROP. The decision's
	// suggested action is produced by the rule registry eligibility gates.
	mode := r.cfg.Kinetic.EnforcementMode
	enforceInKernel := mode == "block" && decision.SuggestedAction == "block"

	previous, hadPrevious := r.state.BlockByTarget(normalizedTarget)
	// OBS-01 (v6.4.5): avoid redundant policy writes and inflated ban counters when
	// a target is already actively enforced in the kernel by Kinetic and the new
	// expiry does not meaningfully extend the ban window (e.g. already at maxTTL).
	if hadPrevious && previous.Source == "kinetic" && (!enforceInKernel || previous.Enforced) {
		proposedExpiry := now.Add(ttl)
		if !proposedExpiry.After(previous.ExpiresAt.Add(5 * time.Minute)) {
			return previous, ErrAlreadyEnforced
		}
	}

	// Apply block to State
	maxBlocks := r.cfg.Defense.MaxBlockEntries
	if maxBlocks <= 0 {
		maxBlocks = 250000
	}
	entry, err := r.state.AddBlockAt(normalizedTarget, decision.Reason, "kinetic", ttl, enforceInKernel, maxBlocks, now)
	if err != nil {
		return contracts.PolicyBlock{}, err
	}

	// Never let an automatic Kinetic update weaken a pre-existing policy. It
	// may extend a Kinetic TTL or add kernel enforcement, but it may not shorten
	// an existing TTL, remove enforcement, or rewrite the provenance/reason of a
	// manual/feed rule that happened to target the same CIDR.
	if hadPrevious {
		if previous.ExpiresAt.After(entry.ExpiresAt) {
			entry.ExpiresAt = previous.ExpiresAt
		}
		entry.Enforced = previous.Enforced || entry.Enforced
		entry.CreatedAt = previous.CreatedAt
		entry.Source = previous.Source
		if previous.Source != "kinetic" {
			entry.Reason = previous.Reason
		}
		r.state.RestoreBlock(entry)
	}

	// Apply to Rust Core LPM Map if enforce mode active and core connected
	kernelAdded := enforceInKernel && (!hadPrevious || !previous.Enforced)
	if kernelAdded {
		if r.core == nil {
			if hadPrevious {
				r.state.RestoreBlock(previous)
			} else {
				r.state.RemoveBlockByID(entry.ID)
			}
			return contracts.PolicyBlock{}, fmt.Errorf("%w: kernel core is nil", ErrResponseNotReady)
		}
		if err := AddContainment(r.core, entry.Target); err != nil {
			// Compensate only if a partial kernel mutation may have occurred; idempotent
			// CONTAIN_DEL succeeds when the key was never inserted, while target-level
			// validation errors fail before any BPF map write.
			deleteErr := DeleteContainment(r.core, entry.Target)
			if hadPrevious {
				r.state.RestoreBlock(previous)
			} else {
				r.state.RemoveBlockByID(entry.ID)
			}
			if deleteErr != nil && !strings.Contains(err.Error(), "core rejected command") {
				return contracts.PolicyBlock{}, errors.Join(
					fmt.Errorf("kernel LPM trie sync failed: %w", err),
					fmt.Errorf("%w: compensating delete failed: %v", ErrKernelStateDivergent, deleteErr),
				)
			}
			return contracts.PolicyBlock{}, fmt.Errorf("kernel LPM trie sync failed: %w", err)
		}
	}

	change := pendingNetworkChange{kernelAdded: kernelAdded, proposedStrike: proposedRep}
	if hadPrevious {
		copyPrevious := previous
		change.previous = &copyPrevious
	}
	r.pending[entry.ID] = change

	// Do not publish containment evidence or success counters here. The caller
	// must first persist the signed policy generation. This keeps "enforced"
	// telemetry truthful if durable policy persistence fails and the action has
	// to be rolled back.
	return entry, nil
}

// recordSelfBanPrevented writes the GF-004 audit event for a Kinetic decision
// refused by the hard host self-IP guard. It carries the target, the decision's
// rule IDs, the engine source and the decision timestamp. It deliberately does
// not touch the block table or the kernel containment map.
func (r *KineticResponseEngine) recordSelfBanPrevented(decision NetworkDecision, target, detail string, now time.Time) {
	if r == nil || r.state == nil {
		return
	}
	r.state.RecordKineticSelfBanPrevented(target, strings.Join(decision.RuleIDs, ","), SelfBanSourceKinetic, detail, now)
}
