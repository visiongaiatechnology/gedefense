// STATUS: DIAMANT VGT SUPREME
package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

var softwareVersion string

// SetSoftwareVersion supplies the binary version recorded in recovery manifests.
func SetSoftwareVersion(v string) { softwareVersion = v }

const incidentRecoveryManifestVersion = 1

type IncidentIntegrityStatus struct {
	Healthy         bool   `json:"healthy"`
	Quarantined     bool   `json:"quarantined"`
	ReasonCode      string `json:"reason_code,omitempty"`
	FailureRecord   uint64 `json:"failure_record,omitempty"`
	VerifiedRecords uint64 `json:"verified_records"`
	Recoverable     bool   `json:"recoverable"`
}

type IncidentRecoveryResult struct {
	ArchiveID      string                  `json:"archive_id"`
	ManifestSHA256 string                  `json:"manifest_sha256"`
	RecoveredAt    time.Time               `json:"recovered_at"`
	Integrity      IncidentIntegrityStatus `json:"integrity"`
}

type incidentRecoveryFile = evidence.RecoveryFile

type incidentRecoveryManifest struct {
	Version         int                     `json:"version"`
	ArchiveID       string                  `json:"archive_id"`
	CreatedAt       time.Time               `json:"created_at"`
	SoftwareVersion string                  `json:"software_version"`
	NodeName        string                  `json:"node_name"`
	ReasonSHA256    string                  `json:"reason_sha256"`
	Trigger         string                  `json:"trigger,omitempty"`
	Failure         IncidentIntegrityStatus `json:"failure"`
	IncidentLog     incidentRecoveryFile    `json:"incident_log"`
	HeadCheckpoint  incidentRecoveryFile    `json:"head_checkpoint"`
}

// incidentArchiveTrigger records why a segment was sealed. The sealing mechanics are identical for
// both paths - the precondition is the entire difference between them.
const (
	incidentArchiveTriggerRecovery  = "recovery"
	incidentArchiveTriggerRetention = "retention"
)

var (
	errIncidentRecoveryNotRequired = errors.New("incident ledger recovery is not required")
	errIncidentRecoveryNotAllowed  = errors.New("incident ledger recovery is not allowed for the current integrity state")
	// errIncidentArchiveEmpty refuses to seal a ledger that holds nothing: an empty archive would
	// look like forensic evidence.
	errIncidentArchiveEmpty = errors.New("incident ledger holds no records to seal")
)

func (l *IncidentLogger) IntegrityStatus() IncidentIntegrityStatus {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.integrityStatusLocked()
}

func (l *IncidentLogger) integrityStatusLocked() IncidentIntegrityStatus {
	status := classifyIncidentIntegrityError(l.integrityErr)
	status.Quarantined = l.integrityErr != nil
	if l.integrityErr == nil {
		last, count, _, err := verifyIncidentLogWithStorage(l.path, l.key, l.crypto)
		if err == nil {
			err = verifyHeadCheckpointWithStorage(l.headPath, last, l.crypto)
		}
		if err == nil {
			if last != l.prevHash || count != l.sequence {
				err = errors.New("incident log advanced outside the trusted logger")
			} else if st, statErr := os.Stat(l.path); statErr == nil {
				if st.Size() != l.expectedSize {
					err = errors.New("incident log size changed outside the trusted logger")
				}
			} else if !errors.Is(statErr, os.ErrNotExist) || l.expectedSize != 0 {
				err = statErr
			}
		}
		if err == nil {
			return IncidentIntegrityStatus{Healthy: true, VerifiedRecords: count}
		}
		status = classifyIncidentIntegrityError(err)
		status.VerifiedRecords = verifiedPrefix(status.FailureRecord)
	}
	return status
}

func classifyIncidentIntegrityError(err error) IncidentIntegrityStatus {
	if err == nil {
		return IncidentIntegrityStatus{Healthy: true}
	}
	msg := strings.ToLower(err.Error())
	line := extractIncidentLine(msg)
	status := IncidentIntegrityStatus{
		Healthy:         false,
		FailureRecord:   line,
		VerifiedRecords: verifiedPrefix(line),
	}
	switch {
	case strings.Contains(msg, "authentication failed"):
		status.ReasonCode, status.Recoverable = "AUTHENTICATION_FAILED", true
	case strings.Contains(msg, "chain break"):
		status.ReasonCode, status.Recoverable = "CHAIN_BREAK", true
	case strings.Contains(msg, "head checkpoint is missing"):
		status.ReasonCode, status.Recoverable = "HEAD_MISSING", true
	case strings.Contains(msg, "head checkpoint does not match"):
		status.ReasonCode, status.Recoverable = "HEAD_MISMATCH", true
	case strings.Contains(msg, "malformed"):
		status.ReasonCode, status.Recoverable = "MALFORMED_RECORD", true
	case strings.Contains(msg, "unsupported version"):
		status.ReasonCode, status.Recoverable = "UNSUPPORTED_RECORD", true
	case strings.Contains(msg, "invalid hash length"):
		status.ReasonCode, status.Recoverable = "INVALID_RECORD_HASH", true
	case strings.Contains(msg, "mixes plaintext and encrypted records"):
		status.ReasonCode, status.Recoverable = "MIXED_RECORD_FORMAT", true
	case strings.Contains(msg, "advanced outside the trusted logger"):
		status.ReasonCode, status.Recoverable = "UNTRUSTED_APPEND", true
	case strings.Contains(msg, "size changed outside the trusted logger"):
		status.ReasonCode, status.Recoverable = "UNTRUSTED_SIZE_CHANGE", true
	case strings.Contains(msg, "must not be group/world accessible"):
		status.ReasonCode, status.Recoverable = "INSECURE_PERMISSIONS", true
	case strings.Contains(msg, "size budget"):
		// A full log is not a corrupt log. The chain is intact and complete; it simply cannot
		// grow, which is why every audit record written after this point is lost. Archiving the
		// sealed segment and starting a fresh chain preserves the evidence and restores the
		// audit trail, so this state must be recoverable.
		//
		// It was marked unrecoverable, and that turned a full forensic log into a terminal
		// state: the release gate blocks promotion while XDR is degraded, so a platform whose
		// incident log filled up could never be armed again - protection stayed off with no
		// path back except manual filesystem surgery.
		status.ReasonCode, status.Recoverable = "SIZE_BUDGET_EXHAUSTED", true
	case strings.Contains(msg, "symbolic link"):
		status.ReasonCode, status.Recoverable = "SYMLINK_REJECTED", false
	default:
		status.ReasonCode = "INTEGRITY_FAILURE"
	}
	return status
}

func extractIncidentLine(message string) uint64 {
	idx := strings.LastIndex(message, "line ")
	if idx < 0 {
		return 0
	}
	rest := message[idx+len("line "):]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0
	}
	line, err := strconv.ParseUint(rest[:end], 10, 64)
	if err != nil {
		return 0
	}
	return line
}

func verifiedPrefix(failureRecord uint64) uint64 {
	if failureRecord == 0 {
		return 0
	}
	return failureRecord - 1
}

// Recover seals a ledger that can no longer be trusted and continues with a fresh chain. It is the
// recovery path and keeps its precondition: an intact ledger does not need to be recovered.
func (l *IncidentLogger) Recover(ctx context.Context, reasonSHA256 string) (IncidentRecoveryResult, error) {
	return l.archiveIncidentSegments(ctx, reasonSHA256, incidentArchiveTriggerRecovery)
}

// archiveIncidentSegments is the shared sealing path: archive the segment with a manifest, prove the
// source did not change underneath, replace it with a fresh chain and verify that the fresh chain
// reads as empty.
//
// The logger's mutex is held for the whole operation. That is not incidental: the stability check
// compares the archived bytes with the file on disk, so an append between archive and swap would
// reject the rotation of any busy ledger - which is every ledger on a host under attack.
func (l *IncidentLogger) archiveIncidentSegments(ctx context.Context, reasonSHA256, trigger string) (IncidentRecoveryResult, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return IncidentRecoveryResult{}, err
	}
	failure := l.integrityStatusLocked()
	healthy := failure.Healthy && !failure.Quarantined
	switch trigger {
	case incidentArchiveTriggerRecovery:
		if healthy {
			return IncidentRecoveryResult{}, errIncidentRecoveryNotRequired
		}
		if !failure.Recoverable {
			return IncidentRecoveryResult{}, errIncidentRecoveryNotAllowed
		}
	case incidentArchiveTriggerRetention:
		if l.expectedSize == 0 {
			return IncidentRecoveryResult{}, errIncidentArchiveEmpty
		}
		// A damaged segment is sealed here as well instead of waiting for the hard limit: the budget
		// is reached either way, and the alternative is a ledger that stops recording.
		if !healthy && !failure.Recoverable {
			return IncidentRecoveryResult{}, errIncidentRecoveryNotAllowed
		}
	default:
		return IncidentRecoveryResult{}, fmt.Errorf("unknown incident archive trigger %q", trigger)
	}

	parent := filepath.Clean(filepath.Dir(l.path))
	if err := rejectSymlinkedDirectory(parent); err != nil {
		return IncidentRecoveryResult{}, fmt.Errorf("incident recovery storage root: %w", err)
	}
	recoveryRoot := filepath.Join(parent, "xdr-recovery")
	if err := ensurePrivateRecoveryDirectory(recoveryRoot); err != nil {
		return IncidentRecoveryResult{}, err
	}
	archiveID, err := newRecoveryArchiveID()
	if err != nil {
		return IncidentRecoveryResult{}, err
	}
	archiveDir := filepath.Join(recoveryRoot, archiveID)
	if err := os.Mkdir(archiveDir, 0o700); err != nil {
		return IncidentRecoveryResult{}, err
	}
	if err := syncDirectory(recoveryRoot); err != nil {
		return IncidentRecoveryResult{}, err
	}

	logMeta, err := evidence.ArchiveCompressedRecoveryFile(ctx, l.path, filepath.Join(archiveDir, "incident-log.bin.gz"), l.maxBytes)
	if err != nil {
		return IncidentRecoveryResult{}, fmt.Errorf("archive incident log: %w", err)
	}
	headMeta, err := archiveRecoveryFile(ctx, l.headPath, filepath.Join(archiveDir, "incident-head.bin"), 64<<10)
	if err != nil {
		return IncidentRecoveryResult{}, fmt.Errorf("archive incident head: %w", err)
	}

	now := time.Now().UTC()
	manifest := incidentRecoveryManifest{
		Version: incidentRecoveryManifestVersion, ArchiveID: archiveID, CreatedAt: now,
		SoftwareVersion: softwareVersion, NodeName: l.nodeName, ReasonSHA256: reasonSHA256,
		Trigger: trigger, Failure: failure, IncidentLog: logMeta, HeadCheckpoint: headMeta,
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return IncidentRecoveryResult{}, err
	}
	manifestBytes = append(manifestBytes, '\n')
	manifestPath := filepath.Join(archiveDir, "manifest.json")
	if err := secguard.AtomicWriteFile(manifestPath, manifestBytes, 0o600); err != nil {
		return IncidentRecoveryResult{}, fmt.Errorf("write recovery manifest: %w", err)
	}
	if err := syncDirectory(archiveDir); err != nil {
		return IncidentRecoveryResult{}, err
	}
	// The incident ledger gets the same ceiling as the evidence ledger, so sealed history cannot fill
	// the disk. It is skipped entirely while a marker file lies in the recovery root: a start-up that
	// finds a marker without its archive refuses to run, and being conservative here costs a little
	// disk while being wrong costs the operator their recovery path.
	policy := evidence.EffectiveArchiveRetention()
	if markers, markerErr := filepath.Glob(filepath.Join(recoveryRoot, "*.json")); markerErr == nil && len(markers) == 0 {
		if removed, pruneErr := evidence.PruneArchivesByRetention(recoveryRoot, "", policy, ""); pruneErr != nil {
			log.Printf("incident archive retention: %v", pruneErr)
		} else if removed > 0 {
			log.Printf("incident archive retention: removed %d archive(s) (age=%dd bytes=%d count=%d)", removed, policy.MaxAgeDays, policy.MaxBytes, policy.MaxCount)
		}
	}
	manifestDigest := sha256.Sum256(manifestBytes)
	if err := verifyRecoverySourceStable(ctx, l.path, logMeta, l.maxBytes); err != nil {
		return IncidentRecoveryResult{}, fmt.Errorf("incident log changed during recovery: %w", err)
	}
	if err := verifyRecoverySourceStable(ctx, l.headPath, headMeta, 64<<10); err != nil {
		return IncidentRecoveryResult{}, fmt.Errorf("incident head changed during recovery: %w", err)
	}

	if err := replaceWithFreshIncidentChain(l); err != nil {
		return IncidentRecoveryResult{}, err
	}
	last, count, _, err := verifyIncidentLogWithStorage(l.path, l.key, l.crypto)
	if err == nil {
		err = verifyHeadCheckpointWithStorage(l.headPath, last, l.crypto)
	}
	if err != nil || last != "" || count != 0 {
		if err == nil {
			err = errors.New("fresh incident chain did not verify as empty")
		}
		return IncidentRecoveryResult{}, fmt.Errorf("verify fresh incident chain: %w", err)
	}
	l.prevHash = ""
	l.sequence = 0
	l.expectedSize = 0
	l.integrityErr = nil

	return IncidentRecoveryResult{
		ArchiveID:      archiveID,
		ManifestSHA256: hex.EncodeToString(manifestDigest[:]),
		RecoveredAt:    now,
		Integrity:      IncidentIntegrityStatus{Healthy: true, VerifiedRecords: 0},
	}, nil
}
