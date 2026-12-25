// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

// Package integrity is the Layer-3 FIM / Chronos / package-integrity engine core
// (Welle 4 / W4-I1), the BootTrust / kernel-advisory engine (Welle 4 / W4-I2),
// the Hardening posture / sysctl-transaction engine (Welle 4 / W4-I3a) and the
// reversible kernel-mitigation guard (Welle 4 / W4-I3b). It owns the
// baseline-bound file integrity monitor, the resumable Chronos Merkle scanner,
// the package-manifest verifier, the native integrity watcher, the Integrity
// Fabric policy projection, the boot-trust evidence and attestation
// evaluator/collector, the kernel-advisory exposure and release blocker engine,
// the host-hardening posture collector/summariser, the typed sysctl
// compare-and-set transaction applier (profile catalogue, preview, apply,
// verify, reverse and recovery) and the mitigation guard (probation watch,
// compare-set apply/rollback, drift re-assertion, auxiliary controls and the
// MAC-authenticated persisted restore).
//
// The package imports only Layers 1-2: internal/state DTOs and the EventSink
// port, internal/settings (store + Fabric settings + hardening policy DTOs +
// sysctl control catalogue), internal/config (AdvisoryConfig), internal/secguard
// (storage cipher, bounded private reads, atomic writes, protection-root
// preset), internal/coreipc (sysctl key/token validators and the client behind
// SysctlCore) and internal/policy (RecoveryRequiredError). It never imports
// the root composition, a Layer-3 peer, the evidence ledger or the release
// controller: the ledger is reached through EvidencePolicyApplier, the release
// gate reaches the pure KernelAdvisoryBlocker through the root facade, the
// RASP / airlock / deception engines are reached through the three narrow
// ApplyPolicy ports below, TPM/OS evidence is read through bounded file access,
// and the only file abstraction (KernelExposureSource) is exported for the root
// wiring. State attachment, Snapshot.FIM / Snapshot.Evidence, APIServer fields,
// API handlers, route wiring, update finalization, collector/cache lifecycle,
// the mitigation guard instance and its startup/restore/adopt wiring, and the
// release gate stay in the root.
package integrity

import "github.com/visiongaiatechnology/gedefense/control/internal/settings"

// EvidencePolicyApplier is the narrow evidence-ledger policy surface the
// integrity fabric projects onto. *EvidenceLedger in the root composition
// implements it through its nil-safe ApplyPolicy adapter; Layer 3 therefore
// never imports the root wrapper or internal/evidence.
type EvidencePolicyApplier interface {
	ApplyPolicy(settings.EvidenceFabricSettings) error
}

// HardeningPostureInputs is the narrow snapshot slice the hardening collector
// consumes. The root projects Snapshot.FIM and Snapshot.Evidence onto these five
// fields (one snapshot per Collect call), so Layer 3 never imports the root
// State/Snapshot or internal/evidence.Status.
type HardeningPostureInputs struct {
	FIMEnabled      bool
	FIMHealth       string
	EvidenceEnabled bool
	EvidenceHealthy bool
	EvidenceError   string
}

// RASPApplier is the narrow policy surface of the Morpheus RASP engine.
// *MorpheusRASP implements it and is nil-receiver safe.
type RASPApplier interface {
	ApplyPolicy(settings.HardeningRASPSettings)
}

// AirlockApplier is the narrow policy surface of the upload airlock inspector.
// *AirlockInspector implements it and is nil-receiver safe.
type AirlockApplier interface {
	ApplyPolicy(settings.AirlockFabricSettings) error
}

// DeceptionApplier is the narrow policy surface of the canary deception engine.
// *DeceptionEngine implements it through its embedded *deception.Engine, whose
// ApplyPolicy is nil-receiver safe; the root facade turns a nil *DeceptionEngine
// into a nil port before delegating because the wrapper's promoted method would
// otherwise dereference its embedded pointer first.
type DeceptionApplier interface {
	ApplyPolicy(settings.DeceptionFabricSettings) (int, int, error)
}

// MitigationCore is the narrow privileged surface of the kernel-mitigation
// guard: exactly the compare-and-set pair the transactional sysctl applier
// already uses, so the guard cannot grow a second way of writing kernel state.
// *coreipc.Client (the root *CoreClient) implements it unchanged. Mitigation
// events go through the existing state.EventSink port and advisory settings are
// the internal/config.AdvisoryConfig DTO directly; no State field/method or
// settings/storage/evidence/release port is added.
type MitigationCore interface {
	SysctlGet(key string) (string, error)
	SysctlCompareSet(key, expected, desired string) error
}
