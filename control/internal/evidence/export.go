// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: GOLD
package evidence

// Exported bridge surface for the Wave-0 composition root. These functions are
// thin, behavior-preserving aliases of the package's reviewable core; they exist
// so the root keeps its historical unexported helper names (xdr_recovery.go,
// integrity_fabric.go, pqc_evidence_test.go) without duplicating any logic.

import (
	"context"
	"crypto/ed25519"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

const (
	// RecordVersion is the legacy Ed25519 record schema (read-only).
	RecordVersion = evidenceRecordVersion
	// RecordVersionV2 is the ML-DSA-87 record schema written for every new record.
	RecordVersionV2 = evidenceRecordVersionV2
	// RecentLimit bounds the in-memory recent-record ring.
	RecentLimit = evidenceRecentLimit
	// RotationThresholdPercent is the canonical budget threshold at which a
	// proactive rotation starts, while there is still room to record it.
	RotationThresholdPercent = evidenceRotationThresholdPercent

	// Archive retention defaults and safe floors (V6.4.1 AP E3).
	DefaultArchiveMaxAgeDays = defaultArchiveMaxAgeDays
	DefaultArchiveMaxBytes   = defaultArchiveMaxBytes
	DefaultArchiveMaxCount   = defaultArchiveMaxCount
	MinArchiveMaxAgeDays     = minArchiveMaxAgeDays
	MinArchiveMaxBytes       = minArchiveMaxBytes
	MinArchiveMaxCount       = minArchiveMaxCount
)

// ErrBudgetExhausted is the capacity sentinel returned when the ledger budget is
// reached. It is not an integrity condition and never quarantines the ledger.
var ErrBudgetExhausted = errEvidenceBudgetExhausted

// Canonical returns the canonical signed payload bytes of one record.
func Canonical(record Record) ([]byte, error) { return evidenceCanonical(record) }

// Hash returns the domain-separated SHA-256 digest of a canonical payload.
func Hash(canonical []byte) []byte { return evidenceHash(canonical) }

// DecodeRecord strictly decodes one on-disk evidence record line.
func DecodeRecord(data []byte) (Record, error) { return decodeEvidenceRecord(data) }

// WriteCheckpoint seals and atomically writes the authenticated ledger head.
func WriteCheckpoint(path string, sequence uint64, headHash string, ledgerEpoch uint64, storage *secguard.StorageCipher) error {
	return writeEvidenceCheckpoint(path, sequence, headHash, ledgerEpoch, storage)
}

// LoadOrCreateEvidenceKey loads or generates the legacy Ed25519 evidence key.
func LoadOrCreateEvidenceKey(path string, storage *secguard.StorageCipher) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return loadOrCreateEvidenceKey(path, storage)
}

// NormalizeArchiveRetentionPolicy applies 0/unset defaults and the safe floors.
func NormalizeArchiveRetentionPolicy(policy ArchiveRetentionPolicy) ArchiveRetentionPolicy {
	return normalizeArchiveRetentionPolicy(policy)
}

// DefaultArchiveRetentionPolicy returns the compiled-in archive hygiene policy.
func DefaultArchiveRetentionPolicy() ArchiveRetentionPolicy { return defaultArchiveRetentionPolicy() }

// EffectiveArchiveRetention returns the currently active archive hygiene policy.
func EffectiveArchiveRetention() ArchiveRetentionPolicy { return effectiveArchiveRetention() }

// SetArchiveRetentionPolicy installs a normalized archive hygiene policy.
func SetArchiveRetentionPolicy(policy ArchiveRetentionPolicy) { setArchiveRetentionPolicy(policy) }

// PruneArchivesByRetention removes oldest complete archives until the age, byte
// and count ceilings hold; the marker-protected archive is never removed.
func PruneArchivesByRetention(archiveRoot, prefix string, policy ArchiveRetentionPolicy, protected string) (int, error) {
	return pruneArchivesByRetention(archiveRoot, prefix, policy, protected)
}

// PruneCompleteArchives keeps the newest archives and removes the oldest
// complete ones (historical incident-recovery contract).
func PruneCompleteArchives(archiveRoot, prefix string, keep int, protected string) (int, error) {
	return pruneCompleteArchives(archiveRoot, prefix, keep, protected)
}

// PruneLegacyArchiveLeftovers removes old unmanifested entries below archiveRoot.
func PruneLegacyArchiveLeftovers(archiveRoot string, policy ArchiveRetentionPolicy, protected string) int {
	return pruneLegacyArchiveLeftovers(archiveRoot, policy, protected)
}

// ArchiveCompressedRecoveryFile copies source into a deterministic gzip archive
// and returns the manifest metadata for both representations.
func ArchiveCompressedRecoveryFile(ctx context.Context, source, destination string, maxBytes int64) (RecoveryFile, error) {
	return archiveCompressedRecoveryFile(ctx, source, destination, maxBytes)
}

// VerifyArchivedRecoveryFile authenticates one archived artifact from its
// manifest entry, reading gzip archives transparently and under a plaintext cap.
func VerifyArchivedRecoveryFile(archiveDir string, meta RecoveryFile) (int64, string, error) {
	return verifyArchivedRecoveryFile(archiveDir, meta)
}
