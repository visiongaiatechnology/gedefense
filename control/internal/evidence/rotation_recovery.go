// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package evidence

// Crash recovery of an interrupted rotation: authenticated-marker decoding,
// archive/manifest path validation and the bounded, fail-closed startup
// completion path.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

// evidenceArchiveManifestPath resolves the manifest path a marker names and proves that the
// result stays inside the archive directory. The identifier pattern already excludes path
// syntax; the filepath.Rel boundary is a second, independent check against a future pattern
// change or a platform-specific path separator.
func evidenceArchiveManifestPath(stateDir, archiveID string) (string, error) {
	if !evidenceArchiveIDPattern.MatchString(archiveID) {
		return "", errors.New("evidence rotation marker names an invalid archive identifier")
	}
	archiveRoot := filepath.Join(stateDir, "archive")
	archiveDir := filepath.Join(archiveRoot, "evidence-"+archiveID)
	rel, err := filepath.Rel(archiveRoot, archiveDir)
	if err != nil || filepath.IsAbs(rel) || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || strings.ContainsRune(rel, filepath.Separator) {
		return "", errors.New("evidence rotation marker names an archive outside the archive directory")
	}
	manifestPath := filepath.Join(archiveDir, "manifest.json")
	relManifest, err := filepath.Rel(archiveRoot, manifestPath)
	if err != nil || filepath.IsAbs(relManifest) || relManifest == ".." || strings.HasPrefix(relManifest, ".."+string(filepath.Separator)) {
		return "", errors.New("evidence rotation manifest is outside the archive directory")
	}
	return manifestPath, nil
}

// cryptoNodeName reports the node the manifest belongs to without exposing the cipher itself.
func (l *Ledger) cryptoNodeName() string {
	if l.crypto == nil {
		return ""
	}
	return l.crypto.NodeName()
}

// replaceWithFreshChainLocked swaps the live log for an empty one and resets the checkpoint, so
// the next append starts a new chain. The caller holds the lock.
//
// It has one deliberately fail-closed crash window: the rename below makes the live chain empty
// before the fresh epoch checkpoint is written. A crash in that window is not completed by the
// next start - the pending marker names the sealed segment while the live chain holds 0 records,
// so recovery refuses and the ledger stays quarantined. The archive and the predecessor epoch
// checkpoint are untouched (no epoch regression), so the documented operator recovery remains
// available: restore the sealed segment from the archive, clear the marker, restart, retry the
// rotation.
func (l *Ledger) replaceWithFreshChainLocked() error {
	dir := filepath.Dir(l.path)
	temp, err := os.CreateTemp(dir, ".evidence-fresh-*")
	if err != nil {
		return err
	}
	name := temp.Name()
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, l.path); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := syncDirectory(dir); err != nil {
		return err
	}
	// The rotation is what makes the sequence go back to 0, so the generation it belongs to has
	// to be persisted with the fresh checkpoint. Once this write is durable the epoch is
	// crash-safe: a start after a completed swap reads it from the authenticated checkpoint. A
	// crash between the rename above and this write is the fail-closed window documented on the
	// function; recovery refuses there instead of deriving an epoch. An exhausted counter is
	// refused rather than wrapped: a wrap would look like a rollback.
	if l.ledgerEpoch == ^uint64(0) {
		return errors.New("evidence ledger epoch is exhausted")
	}
	nextEpoch := l.ledgerEpoch + 1
	if err := writeEvidenceCheckpoint(l.headPath, 0, "", nextEpoch, l.crypto); err != nil {
		return err
	}
	if err := os.Remove(l.watermarkPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	l.headHash = ""
	l.sequence = 0
	l.expectedSize = 0
	l.recent = nil
	l.budgetExhausted = false
	l.integrityErr = nil
	l.verifyScope = "empty"
	l.fullVerifiedAt = nil
	l.ledgerEpoch = nextEpoch
	// A verification pass that captured the old chain uses this token to tell a rotation from
	// damage: it must not report the replacement it raced with as corruption.
	l.generation++
	return nil
}

// rejectEvidenceRotation logs and returns a refusal of an interrupted rotation. The live chain is
// never touched on this path: a marker that does not authenticate, does not match its archive or
// does not name the authenticated predecessor head is a forgery or a replay, and completing it
// would reset a chain that the marker does not describe.
func rejectEvidenceRotation(format string, args ...any) error {
	err := fmt.Errorf(format, args...)
	log.Printf("evidence rotation marker refused: %v", err)
	return err
}

// finishInterruptedEvidenceRotation completes a rotation that a crash interrupted before the
// live files were replaced.
//
// The marker is written before the live files are replaced, so its presence means the sealed
// segment is already archived and verified and only the swap is missing. Refusing to start over
// that would repeat the failure this whole change came from: a file operation interrupted by a
// crash taking the platform down. The archive is therefore checked against the marker and the
// swap is repeated, which is idempotent while the live chain still holds the sealed records.
//
// The window after the fresh chain file replaced the live log but before the fresh epoch
// checkpoint exists is NOT completed here. The live chain holds 0 records where the marker names
// the sealed segment, so the check below refuses rather than guessing. That is the documented
// fail-closed window: the archive and the predecessor checkpoint are intact and the epoch does
// not move (no rollback vector), and an operator performs the recovery out of band.
//
// The marker is authenticated (AEAD, node storage key, purpose- and path-bound) and is bound to
// the authenticated predecessor checkpoint: the sealed head and sequence it names must be the
// head and sequence the live checkpoint seals. That is what stops a forged marker - or a marker
// replayed from an older rotation - from resetting evidence it does not describe. Every refusal
// leaves the live chain byte-for-byte unchanged and is reported as an integrity error.
func finishInterruptedEvidenceRotation(path, headPath string, storage *secguard.StorageCipher) error {
	dir := filepath.Clean(filepath.Dir(path))
	markerPath := filepath.Join(dir, evidenceRotationMarkerName)
	data, err := secguard.ReadBoundedPrivateFile(markerPath, 16<<10)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if storage == nil {
		return rejectEvidenceRotation("evidence rotation marker cannot be authenticated without a configured storage key; out-of-band verification required")
	}
	plain, legacy, err := storage.Decrypt(markerPath, evidenceRotationMarkerPurpose, data, nil)
	if err != nil {
		return rejectEvidenceRotation("evidence rotation marker is not authenticated: %v", err)
	}
	if legacy {
		return rejectEvidenceRotation("evidence rotation marker is not authenticated")
	}
	marker, err := decodeRotationMarker(plain)
	if err != nil {
		return rejectEvidenceRotation("evidence rotation marker is malformed: %v", err)
	}
	if marker.Version != evidenceRotationVersion || marker.ArchiveID == "" || marker.ManifestSHA256 == "" ||
		marker.SealedHead == "" || marker.SealedSequence == 0 {
		return rejectEvidenceRotation("evidence rotation marker is not usable; out-of-band verification required")
	}
	if !evidenceArchiveIDPattern.MatchString(marker.ArchiveID) {
		return rejectEvidenceRotation("evidence rotation marker names an invalid archive identifier")
	}
	archiveRoot := filepath.Join(dir, "archive")
	manifestPath, err := evidenceArchiveManifestPath(dir, marker.ArchiveID)
	if err != nil {
		return rejectEvidenceRotation("%v", err)
	}
	// Validate the archive directory ancestry before reading the manifest. A missing archive is
	// reported by the manifest read below, which names the cause for the operator.
	if _, statErr := os.Lstat(archiveRoot); statErr == nil {
		if err := rejectSymlinkedDirectory(archiveRoot); err != nil {
			return rejectEvidenceRotation("evidence rotation archive root is not a real directory: %v", err)
		}
		if err := secguard.RejectSymlink(filepath.Dir(manifestPath)); err != nil {
			return rejectEvidenceRotation("evidence rotation archive is not a real directory: %v", err)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return rejectEvidenceRotation("evidence rotation archive root is not readable: %v", statErr)
	}
	manifestBytes, err := secguard.ReadBoundedPrivateFile(manifestPath, 1<<20)
	if err != nil {
		return rejectEvidenceRotation("evidence rotation manifest is not readable: %v", err)
	}
	digest := sha256.Sum256(manifestBytes)
	if hex.EncodeToString(digest[:]) != marker.ManifestSHA256 {
		return rejectEvidenceRotation("evidence rotation manifest does not match its authenticated marker")
	}
	var manifest evidenceRotationManifest
	dec := json.NewDecoder(bytes.NewReader(manifestBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		return rejectEvidenceRotation("evidence rotation manifest is malformed: %v", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return rejectEvidenceRotation("evidence rotation manifest contains trailing data")
	}
	if manifest.Version != evidenceRotationVersion || manifest.ArchiveID != marker.ArchiveID ||
		manifest.SealedHeadHash != marker.SealedHead || manifest.SealedRecords != marker.SealedSequence {
		return rejectEvidenceRotation("evidence rotation manifest does not describe the sealed predecessor head")
	}
	// V6.4.1 AP E2: verify the sealed artifact (gzip + plaintext digest) before the
	// interrupted rotation is completed.
	if _, _, err := verifyArchivedRecoveryFile(filepath.Dir(manifestPath), manifest.Ledger); err != nil {
		return rejectEvidenceRotation("evidence rotation archive does not verify: %v", err)
	}
	// The predecessor the marker names has to be the chain that is live right now. A marker
	// replayed after a newer rotation names a head the current checkpoint does not seal, and
	// completing it would destroy evidence that rotation never described.
	checkpoint, err := readEvidenceCheckpoint(headPath, storage)
	if err != nil {
		return rejectEvidenceRotation("evidence rotation predecessor checkpoint is not readable: %v", err)
	}
	if checkpoint.Version != evidenceRecordVersion {
		return rejectEvidenceRotation("evidence rotation predecessor checkpoint has an unsupported version")
	}
	if checkpoint.Sequence == 0 && checkpoint.HeadHash == "" {
		// The swap already completed before the crash; only the marker (and
		// potentially a stale watermark from the predecessor epoch) was left behind.
		// Delete any stale watermark before clearing the rotation marker so
		// VerifyIncremental cannot skip verification on the fresh chain.
		if err := os.Remove(path + ".verified"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("clear stale evidence watermark: %w", err)
		}
		if err := os.Remove(markerPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("clear the rotation marker: %w", err)
		}
		return nil
	}
	if checkpoint.Sequence != marker.SealedSequence || checkpoint.HeadHash != marker.SealedHead {
		return rejectEvidenceRotation("evidence rotation marker does not name the authenticated predecessor head; out-of-band verification required")
	}
	lines, _, err := evidenceLineWindow(path, 0, 0)
	if err != nil {
		return rejectEvidenceRotation("evidence ledger is not readable: %v", err)
	}
	if lines != marker.SealedSequence {
		return rejectEvidenceRotation("evidence rotation marker does not describe the live chain (%d records, marker names %d)", lines, marker.SealedSequence)
	}
	// The completion is the same swap Rotate performs, so it has to derive the same generation
	// from the authenticated predecessor checkpoint instead of starting from zero: otherwise a
	// crash-recovered rotation would move the witness-visible epoch backwards.
	ledger := &Ledger{path: path, headPath: headPath, crypto: storage, ledgerEpoch: checkpoint.LedgerEpoch}
	if err := ledger.replaceWithFreshChainLocked(); err != nil {
		return fmt.Errorf("complete the interrupted rotation: %w", err)
	}
	if err := os.Remove(markerPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear the rotation marker: %w", err)
	}
	return nil
}
