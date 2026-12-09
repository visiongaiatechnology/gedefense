// STATUS: DIAMANT VGT SUPREME
package main

// P0 (2026-12-08): automatic canary ladder for the nightly kernel-update case.
//
// A reboot into a new kernel changes `startupIdentity.Host`, so the supervisor
// correctly refuses an immediate re-arm. Before this file the decision stopped
// there: the platform remained DEGRADED with automatic response suspended until
// an operator clicked "Activate Protection". This code walks the already-
// existing, visible Observe -> Canary -> Enforce gates automatically **only**
// for a pure kernel change on the same node/interface, with the previous
// verified kernel enforcement retained and the self-check green. A node or
// interface change (hardware/VM clone) still requires explicit operator action.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
)

const startupAutoLadderBudget = 45 * time.Minute

// startupHostParts parses the `key=value; key=value` host fingerprint produced
// by newStartupIdentity. Unknown or malformed parts are ignored, never guessed.
func startupHostParts(host string) map[string]string {
	parts := make(map[string]string, 3)
	for _, raw := range strings.Split(host, ";") {
		key, value, ok := strings.Cut(strings.TrimSpace(raw), "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch key {
		case "kernel", "node", "interface":
			if value != "" {
				parts[key] = value
			}
		}
	}
	return parts
}

// kernelOnlyHostChange reports the only host change that may auto-ladder: the
// kernel changed, while node and interface stayed the same and are both known.
// A combined/legacy host string is parsed the same way, so an upgrade from a
// pre-split qualification is handled consistently.
func kernelOnlyHostChange(stored, current startupIdentity) bool {
	if !stored.known() || !current.known() {
		return false
	}
	before := startupHostParts(stored.Host)
	after := startupHostParts(current.Host)
	if len(before) == 0 || len(after) == 0 {
		return false
	}
	oldKernel, newKernel := before["kernel"], after["kernel"]
	oldNode, newNode := before["node"], after["node"]
	oldIface, newIface := before["interface"], after["interface"]
	if oldKernel == "" || newKernel == "" || oldKernel == newKernel {
		return false
	}
	return oldNode != "" && oldNode == newNode &&
		oldIface != "" && oldIface == newIface
}

// startKernelOnlyAutoLadder starts exactly one background ladder attempt per
// host fingerprint. A gate failure is intentionally not retried in a tight loop:
// the next reboot is the next safe attempt, and the visible DEGRADED state
// remains operator-actionable.
func (s *StartupSupervisor) startKernelOnlyAutoLadder(ctx context.Context, current startupIdentity, reason string) {
	if s == nil || s.readiness == nil || s.transition == nil || !kernelOnlyLadderEligible(s.status, current) {
		return
	}
	key := current.String()
	s.mu.Lock()
	if s.ladderActive || s.ladderKey == key {
		s.mu.Unlock()
		return
	}
	s.ladderActive = true
	s.ladderKey = key
	s.mu.Unlock()
	go func() {
		defer func() {
			s.mu.Lock()
			s.ladderActive = false
			s.mu.Unlock()
		}()
		if err := s.runKernelOnlyAutoLadder(ctx, current, reason); err != nil {
			log.Printf("startup self-check: automatic kernel-change ladder stopped safely: %v", err)
			return
		}
		log.Printf("startup self-check: automatic kernel-change ladder reached enforce")
	}()
}

func kernelOnlyLadderEligible(statusFn func() ReleaseStatus, current startupIdentity) bool {
	if statusFn == nil || !current.known() {
		return false
	}
	status := statusFn()
	if status.EmergencyStop || status.Phase != ReleasePhaseDegraded {
		return false
	}
	if status.KernelPolicyState != "verified-enforce" || !status.FailSafeVerified {
		return false
	}
	if len(status.Blockers) > 0 || status.PolicyQuarantined {
		return false
	}
	return true
}

// runKernelOnlyAutoLadder walks the visible canary ladder through the existing
// release controller gates. It never directly sets a phase: Transition owns the
// authorization, storm/policy/evidence gates, kernel reconciliation and signed
// policy persistence. Before each promotion the startup self-check is re-run, so
// a module that degraded during the canary soak blocks the next step instead of
// being masked by a timer.
func (s *StartupSupervisor) runKernelOnlyAutoLadder(ctx context.Context, current startupIdentity, reason string) error {
	if s == nil || s.readiness == nil || s.transition == nil {
		return errors.New("automatic canary ladder has no release readiness/transition dependency")
	}
	if !kernelOnlyLadderEligible(s.status, current) {
		return errors.New("automatic canary ladder preconditions are no longer satisfied")
	}
	ladderCtx, cancel := context.WithTimeout(ctx, startupAutoLadderBudget)
	defer cancel()
	steps := []struct {
		target       string
		confirmation string
	}{
		{ReleasePhaseCanary, "PROMOTE:CANARY"},
		{ReleasePhaseEnforce, "PROMOTE:ENFORCE"},
	}
	for _, step := range steps {
		if err := s.waitForAutoPromotion(ladderCtx, step.target, step.confirmation, reason); err != nil {
			return err
		}
	}
	now := time.Now().UTC()
	if s.now != nil {
		now = s.now().UTC()
	}
	s.mu.Lock()
	s.lastArm = now
	s.mu.Unlock()
	if current.known() {
		if err := s.writeQualification(current); err != nil {
			log.Printf("startup self-check: automatic ladder qualification could not be persisted: %v", err)
		}
	}
	return nil
}

func (s *StartupSupervisor) waitForAutoPromotion(ctx context.Context, target, confirmation, reason string) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Re-run the same self-check that gates the initial re-arm. The release
		// gate owns the remaining policy/evidence/kernel checks; this call keeps a
		// module failure from being hidden by the timer.
		healsUsed := make(map[string]int, len(s.modules))
		report := s.checkOnce(ctx, healsUsed)
		if report.BlockingIssues > 0 {
			return fmt.Errorf("startup self-check failed during the automatic ladder; %d blocking issue(s)", report.BlockingIssues)
		}
		readiness, err := s.readiness(target)
		if err != nil {
			return fmt.Errorf("release readiness for %s: %w", target, err)
		}
		if readiness.Ready {
			if _, err := s.transition(target, confirmation, reason); err != nil {
				return fmt.Errorf("release gate refused automatic %s promotion: %w", target, err)
			}
			return nil
		}
		if readiness.SoakRemainingSeconds <= 0 {
			return fmt.Errorf("release gate blocked automatic %s promotion: %s", target, strings.Join(readiness.Blockers, "; "))
		}
		wait := time.Duration(readiness.SoakRemainingSeconds) * time.Second
		if wait > 30*time.Second {
			wait = 30 * time.Second
		}
		if wait < time.Second {
			wait = time.Second
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
