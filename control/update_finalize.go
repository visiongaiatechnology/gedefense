// STATUS: DIAMANT VGT SUPREME
package main

// AP 6.4: authorized finalize of a committed A/B release.
//
// After the privileged worker reports a green post-swap health gate it calls
// POST /api/v1/updates/finalize. The control plane refuses unless an active,
// verified signed update window exists, the presented release version and
// manifest digest equal the window manifest, the one-time commit token matches,
// and the active release slot is exactly that version. Only then closes the
// window and performs the existing authorized FIM release rebaseline plus the
// Titan baseline acceptance for the accepted release paths. The call is
// idempotent by commit token; failures leave the window open (bounded by its
// TTL) and change nothing else.

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

const (
	updateFinalizeReasonMin  = 8
	updateFinalizeReasonMax  = 240
	updateFinalizeMaxRecords = 8
	updateManifestHashHexLen = 64
)

// updateFinalizeHooks makes the finalize core testable without a full release
// controller/FIM/Titan stack. Production leaves the override nil.
type updateFinalizeHooks struct {
	currentVersion func() (string, error)
	rebaseline     func(version, reason string) (FIMRebaselineResult, TitanRebaselineAcceptance, error)
}

var (
	updateFinalizeHooksOverride *updateFinalizeHooks
	updateSlotRootOverride      string
	errNoActiveReleaseSlot      = errors.New("no active release slot")
)

// updateFinalizeRecord is the idempotency record of one completed finalize.
type updateFinalizeRecord struct {
	Version        string
	ManifestSHA256 string
	CommitToken    string
	FinalizedAt    time.Time
	Reason         string
	FIM            FIMRebaselineResult
	Titan          TitanRebaselineAcceptance
}

var (
	updateFinalizeRecordsMu sync.Mutex
	updateFinalizeRecords   = make(map[string]updateFinalizeRecord, updateFinalizeMaxRecords)
	updateFinalizeOrder     = make([]string, 0, updateFinalizeMaxRecords)
)

// activeSlotVersion reads the currently active release version through the
// updater slot API without mutating anything. Only an explicit
// errNoActiveReleaseSlot indicates a fresh install with no current slot; any
// read, permission, symlink, or parse failure fails closed.
func activeSlotVersion() (string, error) {
	root := "/opt/vgt/gedefense"
	if updateSlotRootOverride != "" {
		root = updateSlotRootOverride
	}
	return activeSlotVersionAt(root)
}

func activeSlotVersionAt(root string) (string, error) {
	if root == "" || !filepath.IsAbs(root) {
		return "", errors.New("invalid release root path")
	}
	rootInfo, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return "", errNoActiveReleaseSlot
	}
	if err != nil {
		return "", err
	}
	if !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("release root is not a real directory")
	}
	releasesDir := filepath.Join(root, "releases")
	releasesInfo, releasesErr := os.Lstat(releasesDir)
	if releasesErr != nil && !errors.Is(releasesErr, os.ErrNotExist) {
		return "", releasesErr
	}
	if releasesErr == nil && (!releasesInfo.IsDir() || releasesInfo.Mode()&os.ModeSymlink != 0) {
		return "", errors.New("releases directory is not a real directory")
	}
	currentLink := filepath.Join(root, "current")
	if _, curErr := os.Lstat(currentLink); errors.Is(curErr, os.ErrNotExist) {
		if _, prevErr := os.Lstat(filepath.Join(root, "previous")); prevErr == nil {
			return "", errors.New("previous release slot exists without an active current slot")
		} else if !errors.Is(prevErr, os.ErrNotExist) {
			return "", prevErr
		}
		return "", errNoActiveReleaseSlot
	} else if curErr != nil {
		return "", curErr
	}
	if errors.Is(releasesErr, os.ErrNotExist) {
		return "", errors.New("releases directory missing while current slot exists")
	}
	config := updater.DefaultConfig()
	instance, err := updater.New(updater.Config{
		RootDir:                root,
		PinnedReleasePublicKey: config.PinnedReleasePublicKey,
	})
	if err != nil {
		return "", err
	}
	state, err := instance.Current()
	if err != nil {
		return "", err
	}
	if state.Current == "" {
		return "", errNoActiveReleaseSlot
	}
	return state.Current, nil
}

func (s *APIServer) finalizeHooks() updateFinalizeHooks {
	if updateFinalizeHooksOverride != nil {
		return *updateFinalizeHooksOverride
	}
	return updateFinalizeHooks{
		currentVersion: activeSlotVersion,
		rebaseline:     s.rebaselineReleaseForUpdate,
	}
}

// rebaselineReleaseForUpdate is the authorized release rebaseline used by
// finalize. It mirrors the existing operator path (/api/v1/fim/baseline scope
// release): re-read the release controller gate, rebaseline the bounded release
// scope, then let Titan accept exactly the FIM-vouched paths. It never widens
// the FIM scope and never dismisses COMPROMISED findings.
func (s *APIServer) rebaselineReleaseForUpdate(version, reason string) (FIMRebaselineResult, TitanRebaselineAcceptance, error) {
	if s == nil || s.state == nil {
		return FIMRebaselineResult{}, TitanRebaselineAcceptance{}, errors.New("control state unavailable")
	}
	if s.release == nil {
		return FIMRebaselineResult{}, TitanRebaselineAcceptance{}, errors.New("release controller unavailable")
	}
	engine := s.state.FIM()
	if engine == nil {
		return FIMRebaselineResult{}, TitanRebaselineAcceptance{}, errors.New("file integrity monitoring unavailable")
	}
	release := s.release.Status()
	authorization := FIMRebaselineAuthorization{
		Phase:             release.Phase,
		FailSafeVerified:  release.FailSafeVerified,
		KernelPolicyState: release.KernelPolicyState,
		EmergencyStop:     release.EmergencyStop,
		ReleaseVersion:    version,
	}
	result, err := engine.RebaselineRelease(authorization, reason)
	if err != nil {
		return FIMRebaselineResult{}, TitanRebaselineAcceptance{}, err
	}
	acceptance := TitanRebaselineAcceptance{}
	if titan := s.state.Titan(); titan != nil && len(result.TitanCandidatePaths) > 0 {
		accepted, acceptErr := titan.AcceptRebaselinedPaths(result.TitanCandidatePaths, reason)
		if acceptErr != nil {
			// The FIM baseline is committed and verified; Titan keeps the findings
			// open rather than dismissing them without FIM-vouched evidence.
			log.Printf("titan acceptance during A/B finalize: %v", acceptErr)
		} else {
			acceptance = accepted
		}
	}
	s.state.AddEvent(Event{
		Severity: "high", Kind: "fim.rebaseline.release", Source: "updater",
		Message: fmt.Sprintf("Authorized release rebaseline after A/B update: %s; titan accepted=%d closed=%d deferred_compromised=%d",
			result.AuditSummary(), acceptance.ApprovedPaths, acceptance.ClosedFindings, acceptance.CompromisedDeferred),
	})
	return result, acceptance, nil
}

// recordFinalized stores the bounded idempotency record and prunes the oldest.
func recordFinalized(record updateFinalizeRecord) {
	updateFinalizeRecordsMu.Lock()
	defer updateFinalizeRecordsMu.Unlock()
	if _, exists := updateFinalizeRecords[record.CommitToken]; !exists {
		updateFinalizeOrder = append(updateFinalizeOrder, record.CommitToken)
	}
	updateFinalizeRecords[record.CommitToken] = record
	for len(updateFinalizeOrder) > updateFinalizeMaxRecords {
		oldest := updateFinalizeOrder[0]
		updateFinalizeOrder = updateFinalizeOrder[1:]
		delete(updateFinalizeRecords, oldest)
	}
}

// finalizedRecord returns the completed finalize matching the presented proof.
func finalizedRecord(version, manifestSHA256, commitToken string) (updateFinalizeRecord, bool) {
	updateFinalizeRecordsMu.Lock()
	defer updateFinalizeRecordsMu.Unlock()
	record, exists := updateFinalizeRecords[commitToken]
	if !exists {
		return updateFinalizeRecord{}, false
	}
	if record.Version != version || record.ManifestSHA256 != manifestSHA256 {
		return updateFinalizeRecord{}, false
	}
	return record, true
}

func lastFinalizedRecord() (updateFinalizeRecord, bool) {
	updateFinalizeRecordsMu.Lock()
	defer updateFinalizeRecordsMu.Unlock()
	if len(updateFinalizeOrder) == 0 {
		return updateFinalizeRecord{}, false
	}
	return updateFinalizeRecords[updateFinalizeOrder[len(updateFinalizeOrder)-1]], true
}

// updateStatusSlots projects the current/previous release slots for the status
// API without writing anything.
func updateStatusSlots() map[string]string {
	current, previous := readOnlySlotVersions()
	source := "updater-slot"
	if current == "" {
		source = "unavailable"
	}
	return map[string]string{"current": current, "previous": previous, "source": source}
}

// lastUpdateResultProjection returns the bounded last finalize result for the
// status API. It prefers the in-process finalize record and falls back to the
// optional worker result file.
func lastUpdateResultProjection(policy updateUploadPolicy) map[string]any {
	if record, ok := lastFinalizedRecord(); ok {
		return map[string]any{
			"status":          "finalized",
			"version":         record.Version,
			"manifest_sha256": record.ManifestSHA256,
			"finalized_at":    record.FinalizedAt.UTC().Format(time.RFC3339),
			"fim": map[string]any{
				"generation": record.FIM.Generation,
				"accepted":   len(record.FIM.Accepted),
			},
			"titan": map[string]any{
				"approved_paths":  record.Titan.ApprovedPaths,
				"closed_findings": record.Titan.ClosedFindings,
			},
		}
	}
	return lastUpdateResult(policy)
}

// updatesFinalize handles POST /api/v1/updates/finalize.
func (s *APIServer) updatesFinalize(w http.ResponseWriter, r *http.Request) {
	if s.xdr == nil {
		writePublicError(w, http.StatusServiceUnavailable, "update window coordination is unavailable")
		return
	}
	if !s.enforceUpdateWorkerAuth(w, r) {
		return
	}
	var request struct {
		Version        string `json:"version"`
		ManifestSHA256 string `json:"manifest_sha256"`
		CommitToken    string `json:"commit_token"`
		Reason         string `json:"reason"`
	}
	if err := decodeStrictJSON(w, r, 8192, &request); err != nil {
		writePublicError(w, http.StatusBadRequest, "invalid update finalize request")
		return
	}
	version := strings.TrimSpace(request.Version)
	manifestSHA256 := strings.ToLower(strings.TrimSpace(request.ManifestSHA256))
	commitToken := strings.TrimSpace(request.CommitToken)
	if version == "" || len(version) > updateWindowVersionMaxBytes || strings.ContainsRune(version, '\x00') {
		writePublicError(w, http.StatusBadRequest, "invalid update finalize version")
		return
	}
	if len(manifestSHA256) != updateManifestHashHexLen || !isUpdateManifestHex(manifestSHA256) {
		writePublicError(w, http.StatusBadRequest, "invalid update finalize manifest digest")
		return
	}
	if len(commitToken) < 16 || len(commitToken) > 128 || strings.ContainsRune(commitToken, '\x00') {
		writePublicError(w, http.StatusBadRequest, "invalid update finalize commit token")
		return
	}
	reason, ok := validUpdateWindowReason(request.Reason, "A/B offline update finalized after green health gate")
	if !ok {
		writePublicError(w, http.StatusBadRequest, "invalid update finalize reason")
		return
	}

	updateWindowMu.Lock()
	defer updateWindowMu.Unlock()

	if record, exists := finalizedRecord(version, manifestSHA256, commitToken); exists {
		s.writeFinalizeResponse(w, http.StatusOK, "already_finalized", record)
		return
	}
	info := s.xdr.UpdateWindowInfo()
	if !info.Active {
		writePublicError(w, http.StatusConflict, "no active update window")
		return
	}
	if !constantTimeTokenEqual(commitToken, s.xdr.updateWindowCommitProof()) {
		writePublicError(w, http.StatusForbidden, "update finalize proof rejected")
		return
	}
	if version != info.Version || manifestSHA256 != strings.ToLower(info.ManifestSHA256) {
		writePublicError(w, http.StatusConflict, "update window manifest does not match the committed release")
		return
	}
	hooks := s.finalizeHooks()
	currentVersion, err := hooks.currentVersion()
	if err != nil {
		log.Printf("update finalize active slot read failed: %v", err)
		writePublicError(w, http.StatusServiceUnavailable, "active release slot is unavailable")
		return
	}
	if currentVersion != version {
		writePublicError(w, http.StatusConflict, "the active release slot does not match the update window")
		return
	}
	fimResult, titanAcceptance, rebaselineErr := hooks.rebaseline(version, reason)
	if rebaselineErr != nil {
		log.Printf("update finalize rebaseline refused: %v", rebaselineErr)
		s.recordUpdateEvidence("warning", "update.finalize.rejected",
			"Authorized release rebaseline after A/B update was refused", "version="+version, r.Header.Get("X-VGT-Request-ID"))
		writePublicError(w, http.StatusConflict, "release rebaseline rejected")
		return
	}
	s.xdr.EndSignedUpdateWindow("A/B update finalized after green health gate")
	record := updateFinalizeRecord{
		Version:        version,
		ManifestSHA256: manifestSHA256,
		CommitToken:    commitToken,
		FinalizedAt:    time.Now().UTC(),
		Reason:         reason,
		FIM:            fimResult,
		Titan:          titanAcceptance,
	}
	recordFinalized(record)
	s.recordUpdateEvidence("high", "update.finalize.completed",
		"A/B release finalized; signed update window closed and release rebaseline committed", "version="+version, r.Header.Get("X-VGT-Request-ID"))
	if s.state != nil {
		s.state.AddEvent(Event{Severity: "high", Kind: "update.finalize.completed", Source: "updater",
			Message: fmt.Sprintf("A/B release %s finalized; FIM generation=%d accepted=%d titan closed=%d",
				version, fimResult.Generation, len(fimResult.Accepted), titanAcceptance.ClosedFindings)})
	}
	s.writeFinalizeResponse(w, http.StatusOK, "finalized", record)
}

// writeFinalizeResponse serializes one finalize result without secrets.
func (s *APIServer) writeFinalizeResponse(w http.ResponseWriter, status int, state string, record updateFinalizeRecord) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{
		"status":          state,
		"version":         record.Version,
		"manifest_sha256": record.ManifestSHA256,
		"finalized_at":    record.FinalizedAt.UTC().Format(time.RFC3339),
		"fim": map[string]any{
			"scope":      record.FIM.Scope,
			"generation": record.FIM.Generation,
			"accepted":   len(record.FIM.Accepted),
		},
		"titan": map[string]any{
			"approved_paths":     record.Titan.ApprovedPaths,
			"closed_findings":    record.Titan.ClosedFindings,
			"fresh_observations": record.Titan.FreshObservations,
		},
	})
}

func isUpdateManifestHex(value string) bool {
	if len(value) != updateManifestHashHexLen {
		return false
	}
	for index := 0; index < len(value); index++ {
		character := value[index]
		if (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f') {
			continue
		}
		return false
	}
	return true
}
