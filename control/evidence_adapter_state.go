// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: GOLD
package main

// State-receiver adapter for the extracted evidence rotation core (Welle 2A).
// The sealing logic lives in internal/evidence; only the audit event and the
// status snapshot are root concerns because State and Event stay in package main.

import (
	"context"
	"fmt"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

// maybeRotateStateEvidenceLedger proactively seals the state's evidence ledger
// at the canonical 90% budget threshold and records the resulting audit event
// and status snapshot. The threshold, rotation result and status view all come
// from the evidence package; this method is the thin State-receiver adapter.
func maybeRotateStateEvidenceLedger(ctx context.Context, state *State, reason string) {
	if state == nil {
		return
	}
	ledger := state.EvidenceLedger()
	if ledger == nil {
		return
	}
	result, attempted, rotateErr := ledger.RotateAtBudget(ctx, evidence.RotationThresholdPercent, reason)
	if !attempted {
		return
	}
	if rotateErr != nil {
		state.AddEvent(Event{Severity: "warning", Kind: "evidence.rotation_failed", Source: "integrity",
			Message: "Evidence ledger rotation failed: " + rotateErr.Error()})
	} else {
		state.AddEvent(Event{Severity: "high", Kind: "evidence.rotated", Source: "integrity",
			Message: fmt.Sprintf("Evidence ledger sealed %d records into %s and started a fresh chain", result.SealedRecords, result.ArchiveID)})
	}
	state.SetEvidenceStatus(ledger.Status())
}

// runEvidenceVerification extends the verified range of the signed ledger periodically so that
// a tampering attempt is detected while the service is running, not only at the next operator
// mutation.
//
// The pass is incremental on purpose. It used to walk the entire chain on this timer, and the
// cost of that is proportional to the whole history: at 260 MB a single pass takes minutes, so
// the timer could never keep up, the pass ran effectively without pause, and the host paid for
// a full forensic re-verification forever. Each pass now covers the records written since the
// authenticated watermark, which is milliseconds once it has caught up, and every record is
// still verified exactly once.
//
// Welle 4 / W4-I1: this evidence-governance runner stayed in the root composition (it reads
// the State evidence ledger, not the FIM engine) and moved from control/fim.go to this existing
// State-adapter file, so the FIM core can live in Layer 3 without adding a new root SCC node.
func runEvidenceVerification(ctx context.Context, state *State, store *settings.SettingsStore) {
	// The first pass runs soon after startup rather than a full interval later. A watermark that
	// is behind - because the ledger was written by a previous process, or because the service
	// was upgraded into this scheme - has a backlog to drain, and one chunk per configured
	// interval would leave the history uncovered for hours.
	first := true
	for {
		interval := time.Duration(settings.DefaultIntegrityFabricSettings(settings.Config{}).Evidence.VerifyIntervalSeconds) * time.Second
		if store != nil {
			configured := settings.EffectiveIntegritySettings(store.Get()).Evidence.VerifyIntervalSeconds
			if configured >= 30 {
				interval = time.Duration(configured) * time.Second
			}
		}
		if first {
			interval = 60 * time.Second
			first = false
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if state == nil {
			continue
		}
		ledger := state.EvidenceLedger()
		if ledger == nil {
			continue
		}
		// Seal the chain before the budget is reached, not after. A full ledger stops recording
		// and reports a capacity condition that degrades XDR, and that degradation pauses the
		// automatic response - the retention limit of a log quietly disabling part of the
		// protection, with only an operator able to clear it.
		maybeRotateStateEvidenceLedger(ctx, state, "retention budget reached; sealing the segment before recording stops")
		previous := ledger.Healthy()
		if err := ledger.VerifyIncremental(); err != nil {
			if previous == nil {
				state.AddEvent(Event{Severity: "critical", Kind: "evidence.verification_failed", Source: "integrity",
					Message: "Signed evidence ledger failed incremental verification; operator mutations are refused until it is restored"})
			}
			continue
		}
		state.SetEvidenceStatus(ledger.Status())
	}
}
