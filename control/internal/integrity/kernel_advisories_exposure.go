// STATUS: PLATIN
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

// Kernel advisory exposure evaluation, recommendation, strict-mode release veto
// and the cached measurement (Welle 4 / W4-I2, moved from the root). The
// classification and reachability measurement stay in kernel_advisories_eval.go;
// the catalogue and version model stay in kernel_advisories_db.go.

// evaluateKernelExposure is the single entry point: read, classify every advisory, measure the
// entry points, score, and name the one action that would help most.
func evaluateKernelExposure(src KernelExposureSource, catalogue []KernelAdvisory, now time.Time) KernelExposure {
	identity := readKernelIdentity(src)
	preconditions := readKernelPreconditions(src)
	reachability := kernelReachability(preconditions)
	exposure := KernelExposure{
		CollectedAt:   now.UTC(),
		Kernel:        identity,
		Verdict:       KernelVerdictUnaffected,
		Preconditions: preconditions,
		Reachability:  reachability,
	}
	for _, precondition := range preconditions {
		if !precondition.Measured {
			exposure.Unmeasured = append(exposure.Unmeasured, precondition.ID)
		}
	}
	unknownReasons := make([]string, 0, 2)
	best := 0
	for _, advisory := range catalogue {
		match := classifyAdvisory(advisory, identity)
		// Each advisory is scored against its *own* entry points. A defect that needs only an
		// unprivileged user namespace is not made worse by an open packet-socket door, and a defect
		// that needs a packet socket is not made safer by a closed namespace door. Scoring both with
		// one global reachability number would invent a relationship between them.
		relevant := preconditionsForEntryPoints(advisory.EntryPoints, preconditions)
		match.Reachability = kernelReachability(relevant)
		exposure.Advisories = append(exposure.Advisories, match)
		score := scoreKernelExposure(match.Verdict, match.Severity, match.Reachability)
		switch match.Verdict {
		case KernelVerdictVulnerable:
			exposure.Verdict = KernelVerdictVulnerable
			if score > best {
				best = score
				exposure.Highest = match.ID
			}
		case KernelVerdictUnknown:
			if exposure.Verdict == KernelVerdictUnaffected {
				exposure.Verdict = KernelVerdictUnknown
			}
			unknownReasons = append(unknownReasons, match.ID+": "+match.Reason)
			if score > best {
				best = score
				exposure.Highest = match.ID
			}
		}
	}
	exposure.Score = best
	exposure.Grade = kernelExposureGrade(exposure.Verdict, exposure.Score)
	if len(unknownReasons) > 0 {
		exposure.UnknownReason = strings.Join(unknownReasons, "; ")
	}
	exposure.Recommendation = kernelExposureRecommendation(exposure)
	return exposure
}

// preconditionsForEntryPoints selects the doors one advisory actually needs.
func preconditionsForEntryPoints(entryPoints []string, all []KernelPrecondition) []KernelPrecondition {
	if len(entryPoints) == 0 {
		return nil
	}
	wanted := make(map[string]bool, len(entryPoints))
	for _, entryPoint := range entryPoints {
		wanted[entryPoint] = true
	}
	selected := make([]KernelPrecondition, 0, len(entryPoints))
	for _, precondition := range all {
		if wanted[precondition.ID] {
			selected = append(selected, precondition)
		}
	}
	return selected
}

// kernelExposureRecommendation names the single highest-value action. A report that lists five
// equal options leaves the operator with the decision the product was supposed to make.
//
// The action is chosen from the entry points of the *worst* advisory, not from every door the host
// happens to have open: closing a door that the relevant defect does not need buys nothing and
// distracts from the one that matters.
func kernelExposureRecommendation(exposure KernelExposure) string {
	if exposure.Verdict == KernelVerdictUnaffected {
		return "No known kernel advisory applies to this build."
	}
	var relevant []KernelPrecondition
	for _, match := range exposure.Advisories {
		if match.ID == exposure.Highest {
			relevant = preconditionsForEntryPoints(match.EntryPoints, exposure.Preconditions)
			break
		}
	}
	if len(relevant) == 0 {
		relevant = exposure.Preconditions
	}
	for _, precondition := range relevant {
		if precondition.ID == "container-packet-socket" && precondition.Present {
			return "Confine container workloads to a cell that denies non-unix sockets; that closes the " +
				"protocol-packet entry point this class needs and does not require waiting for a kernel build."
		}
	}
	for _, precondition := range relevant {
		if precondition.ID == "tun-writable" && precondition.Present {
			return "Restrict /dev/net/tun to root (mode 0600); it is the entry point that needs no container at all."
		}
	}
	for _, precondition := range relevant {
		if precondition.ID == "user-namespace" && precondition.Present {
			return "Disable unprivileged user namespaces (kernel.unprivileged_userns_clone=0) or install the fixed kernel build."
		}
	}
	for _, precondition := range relevant {
		if precondition.ID == "tcp-listener" && precondition.Present {
			return "Restrict exposed IPv4 TCP listeners to required sources; keep MPTCP disabled if unused and install the fixed kernel build."
		}
	}
	for _, precondition := range relevant {
		if precondition.ID == "mptcp-enabled" && precondition.Present {
			return "Disable MPTCP (sysctl -w net.mptcp.enabled=0) if unused and install the fixed kernel build."
		}
	}
	return "Install the fixed kernel build for this release channel."
}

// KernelAdvisoryBlocker returns the strict-mode veto message, or "" when the advisory layer must not
// influence this evaluation.
//
// The veto applies to a *promotion* only: it is skipped when the evaluator is asking about the phase
// the platform is already in. Pausing automatic response because the kernel is old would remove
// protection in the name of protection - the exact failure mode this platform already had to recover
// from. A degraded host that wants to return to enforce *is* a promotion and stays vetoed in strict
// mode, so the operator's choice still has teeth where it matters.
func KernelAdvisoryBlocker(target, currentPhase string, cfg config.AdvisoryConfig, exposure KernelExposure) string {
	if !cfg.Enabled || cfg.Mode != config.AdvisoryModeStrict {
		return ""
	}
	if target == currentPhase {
		return ""
	}
	if exposure.Verdict == KernelVerdictUnaffected {
		return ""
	}
	if exposure.Score < cfg.MaxExposure {
		return ""
	}
	return fmt.Sprintf("kernel advisory exposure %d of 100 exceeds the strict limit %d (%s)",
		exposure.Score, cfg.MaxExposure, exposure.Highest)
}

// ---------------------------------------------------------------- state plumbing

// KernelExposureCache keeps the last measurement so the release gate and the API do not each re-read
// the file system on every evaluation.
type KernelExposureCache struct {
	mu       sync.RWMutex
	exposure KernelExposure
	valid    bool
	at       time.Time
	ttl      time.Duration
	now      func() time.Time
	source   func() KernelExposureSource
}

func NewKernelExposureCache(now func() time.Time, source func() KernelExposureSource) *KernelExposureCache {
	return &KernelExposureCache{
		ttl: 30 * time.Second, now: now, source: source,
	}
}

func (c *KernelExposureCache) Current() KernelExposure {
	c.mu.RLock()
	fresh := c.valid && c.now().Sub(c.at) < c.ttl
	exposure := c.exposure
	c.mu.RUnlock()
	if fresh {
		return exposure
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.valid && c.now().Sub(c.at) < c.ttl {
		return c.exposure
	}
	source := c.source()
	c.exposure = evaluateKernelExposure(source, KernelAdvisories(), c.now())
	c.valid = true
	c.at = c.now()
	return c.exposure
}

func (c *KernelExposureCache) Refresh() KernelExposure {
	c.mu.Lock()
	c.valid = false
	c.mu.Unlock()
	return c.Current()
}

// sortedAdvisoryIDs returns the catalogue ids in a stable order, for evidence and tests.
func sortedAdvisoryIDs(catalogue []KernelAdvisory) []string {
	ids := make([]string, 0, len(catalogue))
	for _, advisory := range catalogue {
		ids = append(ids, advisory.ID)
	}
	sort.Strings(ids)
	return ids
}
