// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package witness

// Welle 3D-2 (S4c): witness-local consumer-side ports. The write side composes
// the three state ports from internal/state/ports.go so the original single
// `state != nil` branch of flagEquivocation is preserved verbatim. Every port is
// implemented by the root *State (or *EvidenceLedger / *LockdownEngine); no root
// type is imported here and the root must pass an untyped nil (never a typed
// nil pointer) for "absent".

import (
	"context"

	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// StatePort is the composite write surface for witness-originated events,
// incidents and evidence. It preserves the single `state != nil` branch of
// flagEquivocation: an all-or-nothing StatePort, never three half-set fields.
// *State implements it through state.EventSink, state.IncidentSink and
// state.EvidenceRecorder.
type StatePort interface {
	state.EventSink
	state.IncidentSink
	state.EvidenceRecorder
}

// Transport is the push side the engine needs. *witnessHTTPClient is the
// production implementation; tests inject a fake to exercise the engine without
// a network.
type Transport interface {
	Challenge(ctx context.Context) (string, error)
	Push(ctx context.Context, checkpoint WitnessCheckpoint) (WitnessReceipt, error)
	LastWitnessSeq() uint64
	ChallengePending() bool
}

// WitnessLockdownTrigger is the additive P5 hook. The witness engine never talks
// to the core directly; it only asks the lockdown engine to evaluate an
// automatic candidate, whose dedupe/cooldown/source guards stay authoritative.
type WitnessLockdownTrigger interface {
	TriggerWitnessEquivocation(fingerprint string) error
}

// BootTrustEvidence is the posture subset the checkpoint digest may cover:
// identity, verdict and digest only. Prose fields (Summary/Source/Evidence/…)
// never enter Layer 3; the root maps its full BootTrustReport onto this view.
type BootTrustEvidence struct {
	ID     string `json:"id"`
	State  string `json:"state"`
	Digest string `json:"digest"`
}

// BootTrustReport is the narrow witness-side view of the root boot-trust report.
// Only Status and Items are needed for the posture enum and the canonical
// digest; the root maps the broad report in main_runtime.go.
type BootTrustReport struct {
	Status string              `json:"status"`
	Items  []BootTrustEvidence `json:"items"`
}
