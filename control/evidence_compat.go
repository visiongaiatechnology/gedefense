// Package-main compatibility facade for control/internal/evidence (Welle 2A).
//
// The evidence core (Ledger v2, hash chain, dual verify, batch/recovery,
// checkpoint/status/query, gzip archive, rotation core and archive retention)
// lives in the Layer-2a package control/internal/evidence. This file keeps every
// historical package-main name and signature available, so the Wave-0 root
// callers (state.go, policy.go, xdr_recovery.go, integrity_fabric.go, handlers,
// witness and tests) stay unchanged and behavior-identical.
//
// EvidenceRecord, EvidenceStatus, EvidenceCheckpointView and
// EvidenceRotationResult are type aliases. EvidenceLedger is a thin wrapper over
// *evidence.Ledger: promoted methods keep Append/Verify/VerifyIncremental/
// AppendBatch/Status/Checkpoint/Head/Recent/Healthy/PublicKeyFingerprint/
// WitnessCheckpointSigner/Rotate/RotateAtBudget behavior-identical. Only
// ApplyPolicy and Policy are root adapters, because the administrable
// EvidenceFabricSettings struct stays in the root (integrity_fabric.go) and the
// evidence package consumes a neutral FabricSettings DTO.
package main

import (
	"context"
	"crypto/ed25519"
	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
)

// ---- types ----------------------------------------------------------------

// EvidenceRecord remains the package-main name for one chained evidence record.
type EvidenceRecord = evidence.Record

// EvidenceStatus remains the package-main name for the ledger status view.
type EvidenceStatus = evidence.Status

// EvidenceCheckpointView remains the package-main name for the witness checkpoint view.
type EvidenceCheckpointView = evidence.CheckpointView

// EvidenceRotationResult remains the package-main name for one rotation result.
type EvidenceRotationResult = evidence.RotationResult

// EvidenceLedger wraps the extracted evidence ledger. Embedding the pointer
// promotes every exported method of *evidence.Ledger, so all root call sites
// and interfaces keep working without a shim method per operation.
type EvidenceLedger struct{ *evidence.Ledger }

// ---- constructors ---------------------------------------------------------

// NewEvidenceLedger opens or creates the evidence ledger at path.
func NewEvidenceLedger(path, keyPath, storageKeyPath, nodeName string, maxBytes int64) (*EvidenceLedger, error) {
	return newEvidenceLedgerWithTailLimit(path, keyPath, storageKeyPath, nodeName, maxBytes, evidence.RecentLimit)
}

// newEvidenceLedgerWithTailLimit remains the package-main constructor used by
// the bounded-startup tests. The composition root owns the build version and
// the runtime ML-DSA-87 key facade and injects both explicitly.
func newEvidenceLedgerWithTailLimit(path, keyPath, storageKeyPath, nodeName string, maxBytes int64, tailLimit int) (*EvidenceLedger, error) {
	ledger, err := evidence.NewLedger(path, keyPath, storageKeyPath, nodeName, maxBytes, evidence.Options{
		TailLimit:             tailLimit,
		SoftwareVersion:       version,
		NewPQCSigner:          newEvidenceLedgerPQCSigner,
		DefaultFabricSettings: evidence.FabricSettings(defaultIntegrityFabricSettings(Config{}).Evidence),
	})
	if ledger == nil {
		return nil, err
	}
	return &EvidenceLedger{Ledger: ledger}, err
}

// ApplyPolicy is the root adapter for the administrable Evidence block. A nil
// ledger accepts the policy silently, matching the historical behavior.
func (l *EvidenceLedger) ApplyPolicy(settings EvidenceFabricSettings) error {
	if l == nil || l.Ledger == nil {
		return nil
	}
	return l.Ledger.ApplyPolicy(evidence.FabricSettings(settings))
}

// Policy returns the active evidence policy in the root administration type.
func (l *EvidenceLedger) Policy() EvidenceFabricSettings {
	if l == nil || l.Ledger == nil {
		return EvidenceFabricSettings{}
	}
	return EvidenceFabricSettings(l.Ledger.Policy())
}

// ---- constants / sentinels -------------------------------------------------

// errEvidenceBudgetExhausted is the same sentinel value as in the evidence
// package, so errors.Is keeps classifying capacity refusals identically.
var errEvidenceBudgetExhausted = evidence.ErrBudgetExhausted

const (
	evidenceRecordVersion            = evidence.RecordVersion
	evidenceRecordVersionV2          = evidence.RecordVersionV2
	evidenceRotationThresholdPercent = evidence.RotationThresholdPercent

	// Archive retention defaults and safe floors (V6.4.1 AP E3).
	defaultArchiveMaxAgeDays = evidence.DefaultArchiveMaxAgeDays
	defaultArchiveMaxBytes   = evidence.DefaultArchiveMaxBytes
	defaultArchiveMaxCount   = evidence.DefaultArchiveMaxCount
	minArchiveMaxAgeDays     = evidence.MinArchiveMaxAgeDays
	minArchiveMaxBytes       = evidence.MinArchiveMaxBytes
	minArchiveMaxCount       = evidence.MinArchiveMaxCount
)

// archiveRetentionPolicy remains the package-main name for the retention DTO.
type archiveRetentionPolicy = evidence.ArchiveRetentionPolicy

// ---- archive / retention adapters -----------------------------------------

// normalizeArchiveRetentionPolicy applies 0/unset defaults and the safe floors.
func normalizeArchiveRetentionPolicy(policy archiveRetentionPolicy) archiveRetentionPolicy {
	return evidence.NormalizeArchiveRetentionPolicy(policy)
}

// effectiveArchiveRetention returns the currently active archive hygiene policy.
func effectiveArchiveRetention() archiveRetentionPolicy {
	return evidence.EffectiveArchiveRetention()
}

// pruneArchivesByRetention removes oldest complete archives until the age, byte
// and count ceilings hold; the marker-protected archive is never removed.
func pruneArchivesByRetention(archiveRoot, prefix string, policy archiveRetentionPolicy, protected string) (int, error) {
	return evidence.PruneArchivesByRetention(archiveRoot, prefix, policy, protected)
}

// pruneCompleteArchives keeps the newest archives and removes the oldest
// complete ones (historical incident-recovery contract).
func pruneCompleteArchives(archiveRoot, prefix string, keep int, protected string) (int, error) {
	return evidence.PruneCompleteArchives(archiveRoot, prefix, keep, protected)
}

// pruneLegacyArchiveLeftovers removes old unmanifested entries below archiveRoot.
func pruneLegacyArchiveLeftovers(archiveRoot string, policy archiveRetentionPolicy, protected string) int {
	return evidence.PruneLegacyArchiveLeftovers(archiveRoot, policy, protected)
}

// archiveCompressedRecoveryFile adapts the evidence package's manifest DTO to
// the historical root incidentRecoveryFile shape. Both structs carry the exact
// same JSON contract, so conversions preserve old and new archives.
func archiveCompressedRecoveryFile(ctx context.Context, source, destination string, maxBytes int64) (incidentRecoveryFile, error) {
	meta, err := evidence.ArchiveCompressedRecoveryFile(ctx, source, destination, maxBytes)
	return incidentRecoveryFile(meta), err
}

// verifyArchivedRecoveryFile adapts the root incidentRecoveryFile to the
// evidence package's manifest DTO before verifying the archived artifact.
func verifyArchivedRecoveryFile(archiveDir string, meta incidentRecoveryFile) (int64, string, error) {
	return evidence.VerifyArchivedRecoveryFile(archiveDir, evidence.RecoveryFile(meta))
}

// ---- record / checkpoint adapters (kept for the PQC ledger tests) ----------

// evidenceCanonical returns the canonical signed payload bytes of one record.
func evidenceCanonical(record EvidenceRecord) ([]byte, error) { return evidence.Canonical(record) }

// evidenceHash returns the domain-separated SHA-256 digest of a canonical payload.
func evidenceHash(canonical []byte) []byte { return evidence.Hash(canonical) }

// decodeEvidenceRecord strictly decodes one on-disk evidence record line.
func decodeEvidenceRecord(data []byte) (EvidenceRecord, error) { return evidence.DecodeRecord(data) }

// writeEvidenceCheckpoint seals and atomically writes the authenticated head.
func writeEvidenceCheckpoint(path string, sequence uint64, headHash string, ledgerEpoch uint64, storage *StorageCipher) error {
	return evidence.WriteCheckpoint(path, sequence, headHash, ledgerEpoch, storage)
}

// loadOrCreateEvidenceKey loads or generates the legacy Ed25519 evidence key.
func loadOrCreateEvidenceKey(path string, storage *StorageCipher) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return evidence.LoadOrCreateEvidenceKey(path, storage)
}
