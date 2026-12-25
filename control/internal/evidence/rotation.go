// STATUS: DIAMANT VGT SUPREME
package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

// The evidence ledger is a forensic record, and a forensic record that stops recording is worse
// than a short one. Rotation is therefore part of the retention design rather than an operator
// routine: at the budget the sealed segment is archived with a manifest and a fresh chain
// continues.
//
// A full ledger was previously a terminal condition. It stopped recording, reported a capacity
// condition that degraded XDR, and that degradation pauses the automatic response - so the
// retention limit of a log quietly disabled part of the protection, and only an operator could
// clear it.
//
// The order is deliberately copy-then-replace: the live files are touched only after the archive
// exists and its manifest digest is recorded, so a crash before the swap leaves a working ledger,
// and a crash before the live files are replaced is completed by the next start from the rotation
// marker. A crash after the fresh epoch checkpoint is durable leaves only the marker behind, which
// the next start clears. One window is deliberately fail-closed instead of completed: once the
// fresh chain file has replaced the live log but before its authenticated epoch checkpoint exists,
// the next start sees 0 records where the marker names the sealed segment and refuses. The sealed
// archive and the predecessor epoch checkpoint stay intact - the epoch does not move, so there is
// no rollback vector a witness could observe - but the ledger stays quarantined until an operator
// restores the sealed segment from the archive and clears the marker. Nothing is removed before it
// has been preserved, and no code path claims that this window is completed automatically.

const (
	evidenceRotationMarkerName = "evidence-rotation.json"
	// evidenceRotationMarkerPurpose binds the marker envelope to its role and its path in the
	// node storage key, so a marker copied from another purpose or from another file name can
	// never authenticate.
	evidenceRotationMarkerPurpose = "evidence-rotation-marker"
	evidenceRotationVersion       = 1
	// evidenceRotationThresholdPercent is when a rotation starts. Rotating at the budget would
	// mean rotating only after recording has already stopped, so it happens while there is still
	// room to write the records that describe the rotation.
	evidenceRotationThresholdPercent = 90
)

// evidenceArchiveIDPattern describes the only identifiers a marker may name. The identifier
// ends up in a path below <state-dir>/archive, so it is restricted to characters that cannot
// express traversal, an absolute path or a directory separator. Generated identifiers use the
// same alphabet (see newEvidenceArchiveID).
var evidenceArchiveIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// RotationResult describes what a rotation sealed and where it went.
type RotationResult struct {
	ArchiveID      string    `json:"archive_id"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	RotatedAt      time.Time `json:"rotated_at"`
	SealedRecords  uint64    `json:"sealed_records"`
	SealedHead     string    `json:"sealed_head"`
}

type evidenceRotationManifest struct {
	Version         int          `json:"version"`
	ArchiveID       string       `json:"archive_id"`
	CreatedAt       time.Time    `json:"created_at"`
	SoftwareVersion string       `json:"software_version"`
	NodeName        string       `json:"node_name"`
	ReasonSHA256    string       `json:"reason_sha256"`
	SealedRecords   uint64       `json:"sealed_records"`
	SealedHeadHash  string       `json:"sealed_head_hash"`
	VerifiedScope   string       `json:"verified_scope"`
	Ledger          RecoveryFile `json:"ledger"`
	Checkpoint      RecoveryFile `json:"checkpoint"`
	Watermark       RecoveryFile `json:"watermark"`
}

// evidenceRotationMarker is what the next start needs in order to finish an interrupted
// rotation. It is written before the live files are replaced and removed afterwards.
//
// It is authenticated with the node storage key (AEAD, purpose- and path-bound) exactly like the
// chain files it describes. Without that, the marker was an unauthenticated JSON file in the
// state directory: anyone able to write there could plant one that named a manifest of their
// own making, and the next start would replace the live evidence chain with an empty one. The
// sealed head and sequence bind the marker to the authenticated predecessor checkpoint, so a
// marker replayed after a later rotation cannot reset a chain it does not describe.
type evidenceRotationMarker struct {
	Version        int    `json:"version"`
	ArchiveID      string `json:"archive_id"`
	ManifestSHA256 string `json:"manifest_sha256"`
	SealedHead     string `json:"sealed_head"`
	SealedSequence uint64 `json:"sealed_sequence"`
}

func (l *Ledger) rotationMarkerPath() string {
	return filepath.Join(filepath.Dir(l.path), evidenceRotationMarkerName)
}

// Rotate archives the sealed chain and starts a fresh one.
//
// V6.3.2 AP-3: a rotation copies, hashes and archives the whole sealed segment -
// the largest bounded transient working set of the ledger. After a successful
// rotation that working set is returned to the OS, outside the ledger lock so the
// append path is not blocked by the GC. A failed rotation leaves the evidence in
// place and is not released differently from any other failure.
func (l *Ledger) Rotate(ctx context.Context, reason string) (RotationResult, error) {
	result, err := l.rotateLocked(ctx, reason)
	if err != nil {
		return result, err
	}
	releaseHeapToOS()
	return result, nil
}

// RotateAtBudget seals the active ledger only when it has reached budget exhaustion or at least
// thresholdPercent of MaxBytes under a single lock acquisition, avoiding duplicate rotations across
// concurrent background loops.
func (l *Ledger) RotateAtBudget(ctx context.Context, thresholdPercent int64, reason string) (RotationResult, bool, error) {
	if l == nil || thresholdPercent <= 0 {
		return RotationResult{}, false, nil
	}
	l.mu.Lock()
	maxBytes := l.effectiveMaxBytesLocked()
	needsRotate := l.integrityErr == nil && (l.budgetExhausted || (maxBytes > 0 && l.expectedSize > 0 && l.expectedSize*100 >= maxBytes*thresholdPercent))
	if !needsRotate {
		l.mu.Unlock()
		return RotationResult{}, false, nil
	}
	result, err := l.rotateUnderLockLocked(ctx, reason)
	l.mu.Unlock()
	if err != nil {
		return result, true, err
	}
	releaseHeapToOS()
	return result, true, nil
}

// rotateLocked is the rotation body. The caller (Rotate) owns the heap release.
func (l *Ledger) rotateLocked(ctx context.Context, reason string) (RotationResult, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rotateUnderLockLocked(ctx, reason)
}

func (l *Ledger) rotateUnderLockLocked(ctx context.Context, reason string) (RotationResult, error) {
	if l.integrityErr != nil {
		return RotationResult{}, fmt.Errorf("evidence ledger is quarantined: %w", l.integrityErr)
	}
	// The recovery marker has to be authenticated with the node storage key: an unauthenticated
	// marker is exactly the forgery the interrupted-rotation path must not accept. Refusing a
	// rotation in a key-less mode is therefore the safe answer - a production start refuses that
	// configuration anyway.
	if l.crypto == nil {
		return RotationResult{}, errors.New("evidence rotation needs a configured storage key to authenticate its recovery marker")
	}
	if l.sequence == 0 && l.expectedSize == 0 {
		return RotationResult{}, errors.New("evidence ledger holds nothing to seal")
	}
	archiveID, manifestSHA, err := l.sealLocked(ctx, reason)
	if err != nil {
		return RotationResult{}, err
	}
	sealedRecords, sealedHead := l.sequence, l.headHash
	if err := l.writeRotationMarkerLocked(archiveID, manifestSHA); err != nil {
		return RotationResult{}, err
	}
	if err := l.replaceWithFreshChainLocked(); err != nil {
		return RotationResult{}, fmt.Errorf("replace the sealed chain: %w", err)
	}
	if err := os.Remove(l.rotationMarkerPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return RotationResult{}, fmt.Errorf("clear rotation marker: %w", err)
	}
	return RotationResult{
		ArchiveID: archiveID, ManifestSHA256: manifestSHA,
		RotatedAt: time.Now().UTC(), SealedRecords: sealedRecords, SealedHead: sealedHead,
	}, nil
}

// pruneArchivesLocked applies the administrable retention policy (V6.4.1 AP E3).
// The keep argument is retained for the existing caller contract/tests; when positive it
// overrides the configured count for that one pass.
func (l *Ledger) pruneArchivesLocked(keep int) (int, error) {
	archiveRoot := filepath.Join(filepath.Dir(l.path), "archive")
	protected := ""
	if marker, err := l.readRotationMarkerLocked(); err == nil {
		protected = marker.ArchiveID
	}
	policy := effectiveArchiveRetention()
	if keep > 0 {
		policy.MaxCount = keep
	}
	removed, err := pruneArchivesByRetention(archiveRoot, "evidence-", policy, protected)
	if err != nil {
		return removed, err
	}
	legacyRemoved := pruneLegacyArchiveLeftovers(archiveRoot, policy, protected)
	return removed + legacyRemoved, nil
}

// pruneCompleteArchives keeps the newest archives in a root and removes the oldest complete ones.
// Two things are never removed: an archive that is still being written (it has no manifest yet), and
// the archive named by the caller as protected - a start-up that finds a recovery marker without its
// archive refuses to run, so retention must not be able to create exactly that state. Archive
// identifiers are timestamp-prefixed and os.ReadDir returns entries sorted by name, so oldest-first
// needs no extra ordering.
func pruneCompleteArchives(archiveRoot, prefix string, keep int, protected string) (int, error) {
	if keep < 1 {
		keep = 1
	}
	entries, err := os.ReadDir(archiveRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	complete := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || len(name) <= len(prefix) || name[:len(prefix)] != prefix {
			continue
		}
		dir := filepath.Join(archiveRoot, name)
		if _, err := os.Stat(filepath.Join(dir, "manifest.json")); err != nil {
			continue
		}
		complete = append(complete, dir)
	}
	removed := 0
	for _, dir := range complete {
		if len(complete)-removed <= keep {
			break
		}
		if protected != "" && filepath.Base(dir) == prefix+protected {
			continue
		}
		if err := os.RemoveAll(dir); err != nil {
			return removed, err
		}
		removed++
	}
	return removed, nil
}

// sealLocked copies the chain and its checkpoint into an archive and writes the manifest. The
// live files are not touched here, which is what makes a crash at any point before the marker
// harmless. The caller holds the lock.
func (l *Ledger) sealLocked(ctx context.Context, reason string) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	dir := filepath.Clean(filepath.Dir(l.path))
	if err := rejectSymlinkedDirectory(dir); err != nil {
		return "", "", fmt.Errorf("evidence rotation storage root: %w", err)
	}
	archiveRoot := filepath.Join(dir, "archive")
	if err := ensurePrivateRecoveryDirectory(archiveRoot); err != nil {
		return "", "", err
	}
	archiveID, err := newEvidenceArchiveID()
	if err != nil {
		return "", "", err
	}
	archiveDir := filepath.Join(archiveRoot, "evidence-"+archiveID)
	if err := os.Mkdir(archiveDir, 0o700); err != nil {
		return "", "", err
	}
	if err := syncDirectory(archiveRoot); err != nil {
		return "", "", err
	}

	budget := l.effectiveMaxBytesLocked()
	ledgerMeta, err := archiveCompressedRecoveryFile(ctx, l.path, filepath.Join(archiveDir, "evidence.jsonl.gz"), budget)
	if err != nil {
		return "", "", fmt.Errorf("archive evidence ledger: %w", err)
	}
	headMeta, err := archiveRecoveryFile(ctx, l.headPath, filepath.Join(archiveDir, "evidence.jsonl.head"), 128<<10)
	if err != nil {
		return "", "", fmt.Errorf("archive evidence checkpoint: %w", err)
	}
	watermarkMeta, err := archiveRecoveryFile(ctx, l.watermarkPath(), filepath.Join(archiveDir, "evidence.jsonl.verified"), 64<<10)
	if err != nil {
		return "", "", fmt.Errorf("archive evidence watermark: %w", err)
	}

	now := time.Now().UTC()
	reasonDigest := sha256.Sum256([]byte(reason))
	manifest := evidenceRotationManifest{
		Version: evidenceRotationVersion, ArchiveID: archiveID, CreatedAt: now,
		SoftwareVersion: l.softwareVersion, NodeName: l.cryptoNodeName(), ReasonSHA256: hex.EncodeToString(reasonDigest[:]),
		SealedRecords: l.sequence, SealedHeadHash: l.headHash, VerifiedScope: l.verifyScope,
		Ledger: ledgerMeta, Checkpoint: headMeta, Watermark: watermarkMeta,
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", "", err
	}
	if err := secguard.AtomicWriteFile(filepath.Join(archiveDir, "manifest.json"), manifestBytes, 0o600); err != nil {
		return "", "", fmt.Errorf("write rotation manifest: %w", err)
	}
	if err := syncDirectory(archiveDir); err != nil {
		return "", "", err
	}
	digest := sha256.Sum256(manifestBytes)
	// Retention runs after the new archive is complete, so the ceiling counts it. A failed prune never
	// fails the rotation: the archive is sealed and the seal is what matters; the disk report is a
	// warning the operator can act on.
	policy := effectiveArchiveRetention()
	if removed, pruneErr := l.pruneArchivesLocked(0); pruneErr != nil {
		log.Printf("evidence archive retention: %v", pruneErr)
	} else if removed > 0 {
		log.Printf("evidence archive retention: removed %d archive(s) (age=%dd bytes=%d count=%d)", removed, policy.MaxAgeDays, policy.MaxBytes, policy.MaxCount)
	}
	return archiveID, hex.EncodeToString(digest[:]), nil
}

// writeRotationMarkerLocked records that the swap is pending. The caller holds the lock.
//
// The marker is sealed with the node storage cipher exactly like the chain it describes: the
// purpose and the marker path are bound into the AEAD associated data, so it cannot be forged,
// copied from another file or replayed under a different identity. A key-less ledger cannot
// produce an authenticated marker, which is why Rotate refuses in that mode instead of writing
// a marker no start could safely trust.
func (l *Ledger) writeRotationMarkerLocked(archiveID, manifestSHA string) error {
	marker := evidenceRotationMarker{
		Version:        evidenceRotationVersion,
		ArchiveID:      archiveID,
		ManifestSHA256: manifestSHA,
		SealedHead:     l.headHash,
		SealedSequence: l.sequence,
	}
	markerBytes, err := json.Marshal(marker)
	if err != nil {
		return err
	}
	if l.crypto == nil {
		return errors.New("rotation marker cannot be authenticated without a storage key")
	}
	sealed, err := l.crypto.Encrypt(l.rotationMarkerPath(), evidenceRotationMarkerPurpose, 0, markerBytes)
	if err != nil {
		return fmt.Errorf("encrypt rotation marker: %w", err)
	}
	if err := secguard.AtomicWriteFile(l.rotationMarkerPath(), append(sealed, '\n'), 0o600); err != nil {
		return fmt.Errorf("write rotation marker: %w", err)
	}
	return nil
}

// readRotationMarkerLocked reads and authenticates the pending-rotation marker. The caller holds
// the lock.
//
// A plaintext marker is accepted only for a key-less ledger, where it is used for retention
// bookkeeping and never for completing a rotation. With a storage key configured, anything but
// an envelope of evidenceRotationMarkerPurpose is an error.
func (l *Ledger) readRotationMarkerLocked() (evidenceRotationMarker, error) {
	markerPath := l.rotationMarkerPath()
	data, err := secguard.ReadBoundedPrivateFile(markerPath, 16<<10)
	if err != nil {
		return evidenceRotationMarker{}, err
	}
	if l.crypto != nil {
		plain, legacy, err := l.crypto.Decrypt(markerPath, evidenceRotationMarkerPurpose, data, nil)
		if err != nil {
			return evidenceRotationMarker{}, err
		}
		if legacy {
			return evidenceRotationMarker{}, errors.New("evidence rotation marker is not authenticated")
		}
		data = plain
	}
	return decodeRotationMarker(data)
}

func decodeRotationMarker(data []byte) (evidenceRotationMarker, error) {
	var marker evidenceRotationMarker
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&marker); err != nil {
		return evidenceRotationMarker{}, fmt.Errorf("evidence rotation marker: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return evidenceRotationMarker{}, errors.New("evidence rotation marker contains trailing data")
	}
	return marker, nil
}

// newEvidenceArchiveID returns an archive identifier that satisfies evidenceArchiveIDPattern.
//
// The canonical timestamp form contains a fractional-second dot; the evidence archive identifier
// is kept inside the validation alphabet by writing that separator as '-'. The identifier stays
// unique (timestamp plus random suffix) and sortable (the replacement is position-stable).
func newEvidenceArchiveID() (string, error) {
	id, err := newRecoveryArchiveID()
	if err != nil {
		return "", err
	}
	return strings.ReplaceAll(id, ".", "-"), nil
}
