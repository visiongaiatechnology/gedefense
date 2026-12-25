// STATUS: PLATIN
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

// Welle 4 / W4-I3b: second half of the kernel-mitigation guard, split 1:1 from
// control/mitigation_guard.go: apply/fail/finish, Rollback, watcher/tick,
// probeAll/recordFailure, emit, Close and DefaultMitigationProbes. Lock order,
// rollback order, probation semantics and the "advisories" event source are
// unchanged; emit writes state.Event through the state.EventSink port.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

func (g *MitigationGuard) apply(reason string, automatic bool) (MitigationStatus, error) {
	g.mu.Lock()
	if automatic && !g.cfg.AutoMitigate {
		g.mu.Unlock()
		return g.Status(), errors.New("automatic mitigation is disabled (advisories.auto_mitigate = false)")
	}
	if !g.cfg.Enabled {
		g.mu.Unlock()
		return g.Status(), errors.New("kernel advisories are disabled")
	}
	if g.record != nil && (g.record.status.State == mitigationStateWatching || g.record.status.State == mitigationStateStable) {
		status := g.record.status
		g.mu.Unlock()
		return status, errors.New("a mitigation is already in force")
	}
	target, why := g.targetLocked()
	if target == nil {
		g.mu.Unlock()
		return g.Status(), errors.New(why)
	}
	if g.core == nil {
		g.mu.Unlock()
		return g.Status(), errors.New("the privileged core is unavailable")
	}
	current, err := g.core.SysctlGet(target.key)
	if err != nil {
		g.mu.Unlock()
		return g.Status(), fmt.Errorf("current value could not be read: %w", err)
	}
	record := &mitigationRecord{status: MitigationStatus{
		State: mitigationStateApplying, Enabled: true, Control: target.control, Key: target.key,
		Desired: target.desired, Previous: current, PreviousSource: mitigationPreviousMeasured,
		Current: current, Reason: reasonForMitigation(reason, why),
	}}
	if current == target.desired {
		// The door was already closed before this guard existed. Whatever value was
		// there before that earlier change is not observable any more: the record is
		// marked as unattributed instead of logging an explicit non-value such as
		// "unknown" and later restoring it (FIND-029).
		record.status.Previous = ""
		record.status.PreviousSource = mitigationPreviousUnattributed
	}
	g.record = record
	g.mu.Unlock()

	if current == target.desired {
		return g.finish(target, "the entry point was already closed; no write was necessary", true)
	}
	if err := g.core.SysctlCompareSet(target.key, current, target.desired); err != nil {
		return g.fail(target, fmt.Sprintf("the kernel refused the change: %v", err))
	}
	if got, err := g.core.SysctlGet(target.key); err != nil || got != target.desired {
		return g.fail(target, fmt.Sprintf("the post-state did not verify (got %q, err %v)", got, err))
	}
	g.mu.Lock()
	now := g.now()
	record.status.State = mitigationStateWatching
	record.status.Current = target.desired
	record.status.AppliedAt = &now
	deadline := now.Add(g.watch)
	record.status.WatchUntil = &deadline
	record.watchFrom = now
	record.status.Transitions = append(record.status.Transitions, MitigationTransition{
		At: now, Kind: "applied", Detail: fmt.Sprintf("%s set to %s (was %s)", target.key, target.desired, current),
	})
	status := record.status
	g.mu.Unlock()

	g.emit("high", "kernel.mitigation_applied", fmt.Sprintf(
		"Entry point closed: %s=%s (was %s). Probation window %s; the host is watched for regressions and the value is reverted automatically if one appears.",
		target.key, target.desired, current, g.watch))
	g.persist(target.key, target.desired, current, mitigationPreviousMeasured, reasonForMitigation(reason, why))
	g.startWatcher()
	return status, nil
}

func reasonForMitigation(reason, why string) string {
	if reason != "" {
		return reason + " (" + why + ")"
	}
	return why
}

func (g *MitigationGuard) fail(target *mitigationTarget, detail string) (MitigationStatus, error) {
	g.mu.Lock()
	if g.record != nil {
		g.record.status.State = mitigationStateFailed
		g.record.status.Transitions = append(g.record.status.Transitions, MitigationTransition{At: g.now(), Kind: "failed", Detail: detail})
	}
	status := MitigationStatus{State: mitigationStateFailed, Enabled: true, Reason: detail}
	if g.record != nil {
		status = g.record.status
	}
	g.mu.Unlock()
	g.emit("critical", "kernel.mitigation_failed", "Automatic mitigation could not be established: "+detail)
	return status, errors.New(detail)
}

func (g *MitigationGuard) finish(target *mitigationTarget, detail string, alreadyIn bool) (MitigationStatus, error) {
	g.mu.Lock()
	now := g.now()
	if g.record != nil {
		g.record.status.State = mitigationStateStable
		g.record.status.StableAt = &now
		g.record.stable = true
		g.record.status.Transitions = append(g.record.status.Transitions, MitigationTransition{At: now, Kind: "in-force", Detail: detail})
	}
	status := g.record.status
	g.mu.Unlock()
	if !alreadyIn {
		g.emit("info", "kernel.mitigation_in_force", detail)
	}
	return status, nil
}

// Rollback restores the previous value. It is the operator's undo and the guard's own escape hatch.
func (g *MitigationGuard) Rollback(reason string) (MitigationStatus, error) {
	g.mu.Lock()
	record := g.record
	if record == nil {
		g.mu.Unlock()
		return MitigationStatus{State: mitigationStateIdle, Enabled: g.cfg.AutoMitigate}, errors.New("no mitigation is in force")
	}
	switch record.status.State {
	case mitigationStateWatching, mitigationStateStable, mitigationStateApplying, mitigationStateTampered:
	default:
		// idle, reverted, failed: there is nothing to undo, and a second rollback must not rewrite a
		// value the operator already has.
		g.mu.Unlock()
		return record.status, errors.New("no mitigation is in force")
	}
	key, previous := record.status.Key, record.status.Previous
	previousSource := record.status.PreviousSource
	if previousSource == "" {
		previousSource = mitigationPreviousUnattributed
	}
	cancel := g.cancel
	g.cancel = nil
	g.mu.Unlock()
	if previous == "" {
		// No measured pre-mitigation value exists (adopted or already-in-force record).
		// Writing a guessed restore value would be an unattributable privileged change:
		// refuse it explicitly and keep the assertion running instead of pretending a
		// revert happened (FIND-029).
		g.mu.Lock()
		if g.cancel == nil {
			g.cancel = cancel
		}
		g.mu.Unlock()
		g.emit("critical", "kernel.mitigation_revert_unattributed", fmt.Sprintf(
			"Rollback of %s refused: no measured previous value is recorded (previous source %q); refusing to write a guessed restore value. Reason: %s",
			key, previousSource, reason))
		return g.Status(), errors.New("no measured previous value is recorded for this mitigation; refusing to write a guessed restore value")
	}
	if cancel != nil {
		cancel()
	}
	if g.core == nil {
		return g.Status(), errors.New("the privileged core is unavailable")
	}
	current, err := g.core.SysctlGet(key)
	if err != nil {
		return g.Status(), fmt.Errorf("current value could not be read: %w", err)
	}
	if current != previous {
		if err := g.core.SysctlCompareSet(key, current, previous); err != nil {
			g.emit("critical", "kernel.mitigation_revert_failed", fmt.Sprintf("Rollback of %s to %s failed: %v", key, previous, err))
			return g.Status(), fmt.Errorf("revert failed: %w", err)
		}
	}
	if got, err := g.core.SysctlGet(key); err != nil || got != previous {
		g.emit("critical", "kernel.mitigation_revert_failed", fmt.Sprintf("Rollback of %s did not verify (got %q, err %v)", key, got, err))
		return g.Status(), errors.New("revert did not verify")
	}
	g.mu.Lock()
	now := g.now()
	record.status.State = mitigationStateReverted
	record.status.Current = previous
	record.stable = false
	record.status.Transitions = append(record.status.Transitions, MitigationTransition{
		At: now, Kind: "reverted", Detail: fmt.Sprintf("%s restored to %s (%s)", key, previous, reason),
	})
	status := record.status
	g.mu.Unlock()
	g.emit("high", "kernel.mitigation_reverted", fmt.Sprintf(
		"Entry point reopened: %s restored to %s. Reason: %s", key, previous, reason))
	g.clearPersisted()
	// Auxiliary catalogue controls are independent of the primary record and must keep
	// being re-asserted after the operator undid the primary mitigation (FIND-029).
	g.mu.Lock()
	keepWatcher := len(g.auxiliary) > 0
	g.mu.Unlock()
	if keepWatcher {
		g.startWatcher()
	}
	return status, nil
}

// startWatcher runs the probation window and the permanent tamper assertion.
func (g *MitigationGuard) startWatcher() {
	g.mu.Lock()
	if g.cancel != nil {
		g.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	g.cancel = cancel
	g.mu.Unlock()
	go g.watchLoop(ctx)
}

func (g *MitigationGuard) watchLoop(ctx context.Context) {
	ticker := time.NewTicker(g.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if stop := g.tick(ctx); stop {
			return
		}
	}
}

// tick performs one assertion cycle and reports whether the watcher can stop. The
// guard only stops when neither a mitigation record nor an auxiliary control is left
// to assert. After the probation window closes the value stays re-asserted against
// drift for as long as it is in force: probation is a status change
// (watching -> held), not an end condition (FIND-029).
func (g *MitigationGuard) tick(ctx context.Context) bool {
	g.mu.Lock()
	record := g.record
	hasAuxiliary := len(g.auxiliary) > 0
	if record == nil {
		g.mu.Unlock()
		if hasAuxiliary {
			g.assertAuxiliary()
		}
		return !hasAuxiliary
	}
	state := record.status.State
	key, desired := record.status.Key, record.status.Desired
	watchUntil := record.status.WatchUntil
	stable := record.stable
	now := g.now()
	g.mu.Unlock()

	// A record that no longer holds a value has nothing left to assert. Auxiliary
	// controls are independent of the primary record, so the watcher keeps running
	// for them. This also prevents a reverted record from being re-applied.
	switch state {
	case mitigationStateIdle, mitigationStateReverted, mitigationStateFailed, mitigationStateDisabled, mitigationStateRefused:
		if hasAuxiliary {
			g.assertAuxiliary()
		}
		return !hasAuxiliary
	}

	// While apply() is still arming the record it has no probation deadline yet and the
	// pending privileged write must not race the drift assertion. Only auxiliary
	// controls are asserted, and WatchUntil is never dereferenced while nil
	// (verification finding R5: applying/failed records exist while an auxiliary
	// watcher is alive).
	if state == mitigationStateApplying || key == "" {
		if hasAuxiliary {
			g.assertAuxiliary()
		}
		return !hasAuxiliary
	}

	// The probation window is only open when a deadline exists and is still ahead.
	inWindow := !stable && watchUntil != nil && now.Before(*watchUntil)

	// 1. Tamper assertion: the platform does not accept a silently changed door.
	current, err := g.core.SysctlGet(key)
	if err != nil {
		g.recordFailure(fmt.Sprintf("the value of %s could not be read: %v", key, err), inWindow)
		return false
	}
	if current != desired {
		if err := g.core.SysctlCompareSet(key, current, desired); err != nil {
			g.recordFailure(fmt.Sprintf("%s drifted to %q and could not be re-asserted: %v", key, current, err), inWindow)
			return false
		}
		g.mu.Lock()
		record.status.Drift++
		record.status.Transitions = append(record.status.Transitions, MitigationTransition{
			At: g.now(), Kind: "drift-corrected", Detail: fmt.Sprintf("%s drifted to %q and was put back to %s", key, current, desired),
		})
		if len(record.status.Transitions) > 64 {
			record.status.Transitions = append([]MitigationTransition(nil), record.status.Transitions[len(record.status.Transitions)-64:]...)
		}
		g.mu.Unlock()
		g.emit("high", "kernel.mitigation_drift", fmt.Sprintf(
			"%s was changed outside GeDefense to %q and has been re-asserted to %s", key, current, desired))
	}

	// 1b. Auxiliary controls have no probation; re-assert them on every cycle.
	g.assertAuxiliary()

	// 2. Probation: probes run while the host is still proving that it tolerates the change, and the
	// window closes on the first tick that lands after its deadline - including the case where no tick
	// happened for the whole window or the deadline was never recorded.
	if inWindow {
		if err := g.probeAll(ctx); err != nil {
			g.recordFailure(err.Error(), true)
			return false
		}
	}
	if !inWindow {
		g.mu.Lock()
		if record.stable {
			g.mu.Unlock()
			// The probation window was already evaluated. Keep the watcher alive:
			// the value continues to be re-asserted on every following cycle.
			return false
		}
		stableAt := g.now()
		record.stable = true
		record.status.Failures = 0
		record.status.State = mitigationStateStable
		record.status.StableAt = &stableAt
		record.status.Transitions = append(record.status.Transitions, MitigationTransition{
			At: stableAt, Kind: "probation-passed",
			Detail: fmt.Sprintf("the host stayed healthy for the whole probation window; %s remains in force", key),
		})
		g.mu.Unlock()
		g.emit("info", "kernel.mitigation_held", fmt.Sprintf(
			"The probation window passed without a regression; %s=%s stays in force and keeps being re-asserted on every interval.", key, desired))
		return false
	}
	return false
}

func (g *MitigationGuard) probeAll(ctx context.Context) error {
	for _, probe := range g.probes {
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := probe.Check(probeCtx)
		cancel()
		if errors.Is(err, errMitigationProbeUnavailable) {
			log.Printf("kernel mitigation: probe %q cannot observe the host; not treating it as a regression", probe.Name)
			g.noteProbeUnobserved(probe.Name, err)
			continue
		}
		if err != nil {
			return fmt.Errorf("health probe %q failed after the change: %w", probe.Name, err)
		}
	}
	return nil
}

// recordFailure counts a failure and reverts when the configured tolerance is reached. A single failed
// probe is not enough: transient hiccups happen, and reverting on the first one would make the
// mitigation flap. It reverts when the failure persists, which is what "the change broke something"
// actually looks like.
func (g *MitigationGuard) recordFailure(detail string, inWindow bool) {
	g.mu.Lock()
	record := g.record
	if record == nil {
		g.mu.Unlock()
		return
	}
	record.status.Failures++
	failures := record.status.Failures
	limit := g.cfg.MitigationFailures
	if limit < 1 {
		limit = 2
	}
	key, previous := record.status.Key, record.status.Previous
	g.mu.Unlock()
	g.emit("warning", "kernel.mitigation_probe_failed", detail)
	if !inWindow || failures < limit {
		return
	}
	log.Printf("kernel mitigation: %s failed %d times, reverting %s", detail, failures, key)
	if _, err := g.Rollback("automatic revert after " + detail); err != nil {
		g.emit("critical", "kernel.mitigation_revert_failed", fmt.Sprintf(
			"Automatic revert of %s to %s failed after a regression: %v", key, previous, err))
		return
	}
}

func (g *MitigationGuard) emit(severity, kind, message string) {
	if g.events == nil {
		return
	}
	g.events.AddEvent(state.Event{Severity: severity, Kind: kind, Source: "advisories", Message: message})
}

// Close stops the watcher. It deliberately does not revert: process shutdown is the wrong moment to
// change a kernel setting, and the next start re-evaluates the exposure from scratch.
func (g *MitigationGuard) Close() {
	g.mu.Lock()
	cancel := g.cancel
	g.cancel = nil
	g.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// ---------------------------------------------------------------- default probes

// DefaultMitigationProbes returns the health checks the guard uses when it runs inside the control
// plane. They are chosen so that they fail when the *host's* services break, not when GeDefense itself
// hiccups: the core IPC (the privileged path), the local web stack (the thing this server exists for)
// and the container runtime (the capability the user-namespace switch can take away).
func DefaultMitigationProbes(corePing func(context.Context) error) []MitigationProbe {
	probes := []MitigationProbe{{
		Name: "core-ipc",
		Check: func(ctx context.Context) error {
			if corePing == nil {
				return nil
			}
			return corePing(ctx)
		},
	}, {
		Name: "local-web-stack",
		Check: func(ctx context.Context) error {
			request, err := http.NewRequestWithContext(ctx, http.MethodHead, "http://127.0.0.1/", nil)
			if err != nil {
				return err
			}
			client := &http.Client{Timeout: 3 * time.Second}
			response, err := client.Do(request)
			if err != nil {
				return err
			}
			defer response.Body.Close()
			if response.StatusCode >= 500 {
				return fmt.Errorf("the local web stack answered %d", response.StatusCode)
			}
			return nil
		},
	}, {
		Name: "container-runtime",
		Check: func(ctx context.Context) error {
			socket := "/var/run/docker.sock"
			if _, err := os.Stat(socket); err != nil {
				return nil // no runtime installed: nothing can break
			}
			dialer := net.Dialer{Timeout: 3 * time.Second}
			connection, err := dialer.DialContext(ctx, "unix", socket)
			if err != nil {
				// The control plane runs as an unprivileged user. A socket that exists but is
				// not reachable from this uid is a visibility limit, not evidence that the
				// runtime broke; returning a failure here would auto-revert a valid mitigation.
				if errors.Is(err, os.ErrPermission) || strings.Contains(strings.ToLower(err.Error()), "permission denied") {
					return errMitigationProbeUnavailable
				}
				return fmt.Errorf("the container runtime socket is not answering: %w", err)
			}
			return connection.Close()
		},
	}}
	return probes
}
