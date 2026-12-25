// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package kinetic

// Welle 4 / K2: Kinetic response engine (gates, allowlist, rate limit,
// reputation, commit/rollback) moved 1:1 from control/kinetic_response.go.
// Kernel access is the BlockCore port; State, evidence, test-mode and self-IP
// guard access is the ResponseHost port implemented by the root *State. The
// composition root keeps the self-IP guard implementation, release controller,
// policy store and the runtime loop.

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

var (
	ErrAllowlistProtected   = errors.New("action rejected: target is within immutable management allowlist")
	ErrBroadSectorProtected = errors.New("action rejected: automated /16 or wider CIDR containment is prohibited")
	ErrRateLimitThrottled   = errors.New("action rejected: response token bucket exhausted")
	ErrSubnetEvidenceLow    = errors.New("action rejected: subnet containment requires multi-source evidence")
	ErrEmergencyStopActive  = errors.New("action rejected: emergency stop is active or cannot be verified")
	ErrResponseNotReady     = errors.New("action rejected: kinetic active response is not safely enabled")
	ErrAutoContainDisabled  = errors.New("action rejected: automatic containment is disabled for target scope")
	ErrKernelStateDivergent = errors.New("kernel containment state may be divergent")
	ErrAlreadyEnforced      = errors.New("action skipped: target is already actively enforced at comparable or longer TTL")
)

// ErrSelfBanPrevented is returned by every automatic containment path after the
// host self-IP guard refused the target. The canonical sentinel lives here; the
// root self_ip_guard.go aliases it so errors.Is identity is preserved across
// packages. It is an expected safety suppression, not a failed response: callers
// must not treat it as a failure or retry it.
var ErrSelfBanPrevented = errors.New("action rejected: target overlaps a local host address or loopback")

// SelfBanSourceKinetic is the evidence/event source recorded for a Kinetic
// decision refused by the root GF-004 host self-IP guard. The root self-IP
// guard aliases this constant, so there is exactly one definition.
const SelfBanSourceKinetic = "kinetic_response_engine"

// NetworkDecision models a proposed network containment action.
type NetworkDecision struct {
	Target           string        `json:"target"`
	RuleIDs          []string      `json:"rule_ids"`
	Score            int           `json:"score"`
	Confidence       float64       `json:"confidence"`
	ContributorCount int           `json:"contributor_count,omitempty"`
	SuggestedAction  string        `json:"suggested_action"` // "observe", "contain", "block"
	BaseTTL          time.Duration `json:"base_ttl"`
	Reason           string        `json:"reason"`
	EvidenceRoot     string        `json:"evidence_root,omitempty"`
	Timestamp        time.Time     `json:"timestamp"`
}

// TargetReputation tracks historical strike count and decay for adaptive TTL backoff.
type TargetReputation struct {
	StrikeCount  int
	LastStrikeAt time.Time
}

type pendingNetworkChange struct {
	previous       *contracts.PolicyBlock
	kernelAdded    bool
	proposedStrike TargetReputation
}

// KineticResponseEngine executes safe, verified network containment actions.
type KineticResponseEngine struct {
	mu                sync.RWMutex
	cfg               config.Config
	state             ResponseHost
	core              BlockCore
	allowlistNets     []*net.IPNet
	allowlistIPs      map[string]bool
	reputation        map[string]*TargetReputation
	pending           map[string]pendingNetworkChange
	tokensAvailable   int
	tokenLastSec      int64
	bansEnforcedTotal uint64
	bansExpiredTotal  uint64
	throttledTotal    uint64
}

// NewKineticResponseEngine initializes the response pipeline with safety guards.
func NewKineticResponseEngine(cfg config.Config, state ResponseHost, core BlockCore) *KineticResponseEngine {
	eng := &KineticResponseEngine{
		cfg:             cfg,
		state:           state,
		core:            core,
		allowlistIPs:    make(map[string]bool),
		reputation:      make(map[string]*TargetReputation),
		pending:         make(map[string]pendingNetworkChange),
		tokensAvailable: cfg.Kinetic.MaxStrikesPerSec,
		tokenLastSec:    time.Now().Unix(),
	}

	eng.UpdateAllowlist(cfg.Defense.Allowlist)
	return eng
}

func (r *KineticResponseEngine) validateActiveResponseLocked(decision NetworkDecision) error {
	if r.state == nil {
		return fmt.Errorf("%w: state unavailable", ErrResponseNotReady)
	}
	if decision.SuggestedAction != "contain" && decision.SuggestedAction != "block" {
		return fmt.Errorf("%w: unsupported active action %q", ErrResponseNotReady, decision.SuggestedAction)
	}
	if r.cfg.Kinetic.EnforcementMode == "observe" {
		return fmt.Errorf("%w: kinetic enforcement mode is observe", ErrResponseNotReady)
	}
	if decision.SuggestedAction == "block" && r.cfg.Kinetic.EnforcementMode != "block" {
		return fmt.Errorf("%w: rule requested block while kinetic mode is %s", ErrResponseNotReady, r.cfg.Kinetic.EnforcementMode)
	}

	readiness := r.state.KineticResponseReadiness()
	if readiness.NetworkMode != "enforce" {
		return fmt.Errorf("%w: global network enforcement is %s", ErrResponseNotReady, readiness.NetworkMode)
	}

	if !readiness.ReleaseEnforcing {
		return fmt.Errorf("%w: release phase=%s ready=%t emergency_stop=%t", ErrResponseNotReady, readiness.ReleasePhase, readiness.ReleaseReady, readiness.ReleaseEmergencyStop)
	}
	if !readiness.IngressSensorPresent || readiness.IngressSensorStatus != CoverageOnline || !readiness.IngressSensorRequired {
		return fmt.Errorf("%w: required ingress sensor is not verified online", ErrResponseNotReady)
	}
	if !readiness.AllowlistReady {
		return fmt.Errorf("%w: kernel management allowlist is not synchronized", ErrResponseNotReady)
	}
	if r.cfg.Policy.RequireSigned && !readiness.PolicyVerified {
		return fmt.Errorf("%w: signed policy is not verified", ErrResponseNotReady)
	}
	if decision.SuggestedAction == "block" {
		if !readiness.CoreConnected || r.core == nil {
			return fmt.Errorf("%w: authenticated kernel core is unavailable", ErrResponseNotReady)
		}
	}
	return nil
}

// UpdateAllowlist recompiles allowlisted IP addresses and subnets.
func (r *KineticResponseEngine) UpdateAllowlist(allowlist []string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.allowlistNets = nil
	r.allowlistIPs = make(map[string]bool)

	// Built-in unroutable and loopback addresses. The whole IPv4 loopback /8 is
	// exempt, not only 127.0.0.1 (FIND-019): response enforcement must never
	// block a management service merely because it bound another 127/8 address.
	defaults := []string{"127.0.0.1", "::1", "0.0.0.0", "::"}
	for _, d := range defaults {
		r.allowlistIPs[d] = true
	}
	for _, cidr := range []string{"127.0.0.0/8", "::1/128"} {
		if _, loopbackNet, err := net.ParseCIDR(cidr); err == nil && loopbackNet != nil {
			r.allowlistNets = append(r.allowlistNets, loopbackNet)
		}
	}

	// Link-local prefix
	_, linkLocalNet, _ := net.ParseCIDR("fe80::/10")
	if linkLocalNet != nil {
		r.allowlistNets = append(r.allowlistNets, linkLocalNet)
	}

	for _, item := range allowlist {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			_, cidrNet, err := net.ParseCIDR(item)
			if err == nil && cidrNet != nil {
				r.allowlistNets = append(r.allowlistNets, cidrNet)
			}
		} else {
			ip := net.ParseIP(item)
			if ip != nil {
				r.allowlistIPs[ip.String()] = true
			}
		}
	}
}

// ClearTargetReputation resets exponential backoff strike history for a target
// after an explicit operator unban (BUG-01 / v6.4.5).
func (r *KineticResponseEngine) ClearTargetReputation(target string) {
	if r == nil {
		return
	}
	normalized, err := config.NormalizeTarget(target)
	if err != nil {
		return
	}
	r.mu.Lock()
	delete(r.reputation, normalized)
	r.mu.Unlock()
}

// IsAllowlistProtected verifies if target overlaps with any allowlisted network (Rule 7 & Point 46).
func (r *KineticResponseEngine) IsAllowlistProtected(target string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.isAllowlistProtectedLocked(target)
}

func (r *KineticResponseEngine) isAllowlistProtectedLocked(target string) bool {
	// 1. Single IP check
	if ip := net.ParseIP(target); ip != nil {
		if r.allowlistIPs[ip.String()] {
			return true
		}
		for _, cidr := range r.allowlistNets {
			if cidr.Contains(ip) {
				return true
			}
		}
		return false
	}

	// 2. CIDR check
	_, targetNet, err := net.ParseCIDR(target)
	if err != nil {
		return true // Fail-safe
	}

	// Check if any allowlisted IP falls inside this target CIDR
	for ipStr := range r.allowlistIPs {
		ip := net.ParseIP(ipStr)
		if ip != nil && targetNet.Contains(ip) {
			return true
		}
	}

	// Check CIDR overlap with allowlist subnets
	for _, allowedNet := range r.allowlistNets {
		if targetNet.Contains(allowedNet.IP) || allowedNet.Contains(targetNet.IP) {
			return true
		}
	}

	return false
}

func isBroadSectorCIDR(target string) bool {
	if !strings.Contains(target, "/") {
		return false
	}
	_, ipNet, err := net.ParseCIDR(target)
	if err != nil {
		return false
	}
	ones, bits := ipNet.Mask.Size()
	// IPv4 <= /16 or IPv6 <= /48
	if bits == 32 && ones <= 16 {
		return true
	}
	if bits == 128 && ones <= 48 {
		return true
	}
	return false
}

func isSubnetCIDR(target string) bool {
	if !strings.Contains(target, "/") {
		return false
	}
	_, ipNet, err := net.ParseCIDR(target)
	if err != nil {
		return false
	}
	ones, bits := ipNet.Mask.Size()
	// IPv4 /24 or IPv6 /64
	if bits == 32 && ones == 24 {
		return true
	}
	if bits == 128 && ones == 64 {
		return true
	}
	return false
}

func isIPv4Subnet24(target string) bool {
	_, ipNet, err := net.ParseCIDR(target)
	if err != nil {
		return false
	}
	ones, bits := ipNet.Mask.Size()
	return bits == 32 && ones == 24
}

func isIPv6Subnet64(target string) bool {
	_, ipNet, err := net.ParseCIDR(target)
	if err != nil {
		return false
	}
	ones, bits := ipNet.Mask.Size()
	return bits == 128 && ones == 64
}

func (r *KineticResponseEngine) autoContainAllowedLocked(target string) bool {
	if isIPv4Subnet24(target) {
		return r.cfg.Kinetic.AutoContainIPv4Subnet
	}
	if isIPv6Subnet64(target) {
		return r.cfg.Kinetic.AutoContainIPv6Subnet
	}
	// Broad sectors are rejected by the dedicated macro-prefix gate. Any other
	// exact /32-/128 target is governed by the single-IP response control.
	_, network, err := net.ParseCIDR(target)
	if err != nil || network == nil {
		return false
	}
	ones, bits := network.Mask.Size()
	if (bits == 32 && ones == 32) || (bits == 128 && ones == 128) {
		return r.cfg.Kinetic.AutoContainSingleIP
	}
	return false
}

// UpdateConfig atomically refreshes runtime Kinetic and network containment limits.
func (r *KineticResponseEngine) UpdateConfig(kinetic settings.KineticRuntimeSettings, network settings.NetworkRuntimeSettings) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cfg.Kinetic = KineticConfigFromRuntime(r.cfg.Kinetic, kinetic)
	r.cfg.Defense.DefaultTTLSeconds = network.DefaultTTLSeconds
	r.cfg.Defense.MaxTTLSeconds = network.MaxTTLSeconds
	r.cfg.Defense.MaxBlockEntries = network.MaxBlockEntries
	r.cfg.Defense.StrictASNDrop = network.StrictASNDrop
	if r.tokensAvailable > r.cfg.Kinetic.MaxStrikesPerSec {
		r.tokensAvailable = r.cfg.Kinetic.MaxStrikesPerSec
	}
}
