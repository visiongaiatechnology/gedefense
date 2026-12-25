// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package witness

// POINT 4 / P4-T2: head comparison and the fork/rollback detector. Moved from
// control/witness_engine.go. An alarm is evidence plus incident; the optional P5
// trigger stays operator-controlled. The incident is written directly through
// StatePort.AddIncident (the State store), never through the XDR appendIncident
// hook, so WITNESS.EQUIVOCATION cannot re-enter the priority witness path.

import (
	"crypto/sha256"
	"fmt"
)

// observeHead compares a checkpoint head with the last observed and last
// acknowledged triple. Rotation (epoch+1) is not an alarm; a lower epoch or
// sequence is a rollback and the same (epoch, sequence) with another head is a
// fork.
func (e *WitnessEngine) observeHead(head witnessHead) {
	e.mu.Lock()
	previous := e.observed
	ack := e.ack
	e.mu.Unlock()
	kind := ""
	if previous != nil {
		kind = compareWitnessHeads(*previous, head)
	}
	if kind == "" && ack.LastHeadHash != "" && ack.LastSequence > 0 {
		kind = compareWitnessHeads(witnessHead{epoch: ack.LastEpoch, sequence: ack.LastSequence, headHash: ack.LastHeadHash}, head)
	}
	e.mu.Lock()
	if kind == "" || e.observed == nil || witnessHeadAdvances(*e.observed, head) {
		copy := head
		e.observed = &copy
	}
	e.mu.Unlock()
	if kind != "" {
		e.flagEquivocation(kind)
	}
}

// witnessHeadAdvances reports whether head is at or beyond previous.
func witnessHeadAdvances(previous, head witnessHead) bool {
	if head.epoch != previous.epoch {
		return head.epoch > previous.epoch
	}
	return head.sequence >= previous.sequence
}

// compareWitnessHeads returns "fork", "rollback" or "".
func compareWitnessHeads(previous, head witnessHead) string {
	if head.epoch < previous.epoch {
		return "rollback"
	}
	if head.epoch > previous.epoch {
		return "" // a rotation is legitimate
	}
	if head.sequence < previous.sequence {
		return "rollback"
	}
	if head.sequence == previous.sequence && previous.headHash != "" && head.headHash != "" && head.headHash != previous.headHash {
		return "fork"
	}
	return ""
}

// flagEquivocation publishes one critical record. The evidence is always
// written; the alarm (event, incident) and the optional P5 trigger are the parts
// the operator controls.
func (e *WitnessEngine) flagEquivocation(kind string) {
	e.mu.Lock()
	already := e.equivocation
	now := e.now()
	if !already {
		e.equivocation = true
		at := now
		e.equivocationAt = &at
		e.equivocationKind = kind
	}
	settings := e.settings
	state := e.cfg.State
	lockdown := e.cfg.Lockdown
	previous := e.ack
	e.ack.Equivocation = true
	e.ack.EquivocationAt = e.equivocationAt
	e.ack.EquivocationKind = kind
	ack := e.ack
	path := e.cfg.AckPath
	storage := e.cfg.Storage
	e.mu.Unlock()
	if already {
		return
	}
	if path != "" && storage != nil {
		if err := saveWitnessAckState(path, storage, ack); err != nil {
			e.setLastError("witness acknowledgement baseline could not be persisted")
			e.mu.Lock()
			e.ack = previous
			e.mu.Unlock()
		}
	}
	summary := "Witness checkpoints disagree about the evidence chain (" + witnessBoundText(kind, 32) + "): epoch/sequence/head no longer match the last acknowledged or observed checkpoint"
	if settings.EquivocationAlarm && state != nil {
		state.AddEvent(Event{Severity: "critical", Kind: "witness.equivocation", Source: "witness", Message: summary})
		state.AddIncident(XDRIncident{
			ID: randomID(), Time: now, Severity: "critical", Score: 100,
			RuleIDs: []string{"WITNESS.EQUIVOCATION"}, Categories: []string{"witness"},
			Process: "gedefense-control", Summary: summary, Decision: "alert", Action: "none", Outcome: "alerted",
		})
	} else if state != nil {
		_ = state.RecordEvidence(EvidenceRecord{
			Severity: "critical", Kind: "witness.equivocation", Source: "witness", Message: summary,
		})
	}
	if settings.TriggerLockdownOnEquivocation && lockdown != nil {
		fingerprint := witnessEquivocationFingerprint(kind)
		if err := lockdown.TriggerWitnessEquivocation(fingerprint); err != nil {
			e.setLastError("witness equivocation lockdown trigger was not accepted")
		}
	}
}

// witnessEquivocationFingerprint is a bounded, non-reversible dedupe identity.
func witnessEquivocationFingerprint(kind string) string {
	digest := sha256.Sum256([]byte("witness-equivocation\x00" + kind))
	return fmt.Sprintf("%x", digest[:8])
}

// witnessHead is the triple the equivocation detector compares.
type witnessHead struct {
	epoch    uint64
	sequence uint64
	headHash string
}
