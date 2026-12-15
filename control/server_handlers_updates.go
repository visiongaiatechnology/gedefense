// STATUS: DIAMANT VGT SUPREME
package main

// AP 6.1 / AP 6c: authenticated offline-update upload endpoints of the control
// plane. Every mutating endpoint performs the full Critical-Unlock gate in-handler
// (fresh single-use direct proof or a gateway-signed critical claim) on top of the
// standard s.auth credential/role/rate/evidence middleware. Read-only status does
// not require a step-up but keeps the normal authenticated read policy.
//
// The control plane never commits a release and never writes below
// /opt/vgt/gedefense: it stores the verified archive plus a worker-compatible job
// in the privileged queue and lets the A/B updater worker do the zero-trust
// second verification and the atomic slot swap.

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	// updateUploadMaxOverheadBytes covers multipart framing on top of the
	// bundle byte cap. The body itself is streamed, never buffered.
	updateUploadMaxOverheadBytes = 1 << 20
	// updateUploadReadDeadline bounds one slow upload from the authenticated
	// operator; the server's own ReadTimeout stays the outer gate.
	updateUploadReadDeadline = 30 * time.Minute
	// updateUploadStatusSchema names the status document.
	updateUploadStatusSchema = "vgt.gedefense.updates.status.v1"
)

// updateUploadError maps a staging error onto a bounded public response. Internal
// detail never crosses the boundary.
func updateUploadError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errUpdateUploadTooLarge):
		writePublicError(w, http.StatusRequestEntityTooLarge, "update upload exceeds the accepted size")
	case errors.Is(err, errUpdateUploadFormat):
		writePublicError(w, http.StatusBadRequest, "update upload is not an accepted bundle")
	case errors.Is(err, errUpdateUploadVerification):
		writePublicError(w, http.StatusUnprocessableEntity, "update bundle verification failed")
	case errors.Is(err, errUpdateUploadConflict):
		writePublicError(w, http.StatusConflict, "update job conflicts with an existing staged job")
	case errors.Is(err, errUpdateUploadNotFound):
		writePublicError(w, http.StatusNotFound, "update job not found")
	default:
		writePublicError(w, http.StatusServiceUnavailable, "update staging is unavailable")
	}
}

// bearerFromRequest extracts the presented bearer credential for the in-handler
// critical gate. The value is never logged or echoed.
func bearerFromRequest(r *http.Request) string {
	return strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
}

// enforceUpdateCritical applies the Critical-Unlock gate to an upload/reject
// request. It intentionally reuses the existing AP-9 verifier rather than
// introducing a second trust path.
func (s *APIServer) enforceUpdateCritical(w http.ResponseWriter, r *http.Request) bool {
	if RoleFromRequest(r) < RoleOperator {
		writePublicError(w, http.StatusForbidden, "the presented role does not permit this action")
		return false
	}
	return s.enforceCriticalAction(w, r, bearerFromRequest(r))
}

// recordUpdateEvidence appends the update action to the signed evidence trail
// when the ledger is available. It never carries archive bytes or credentials.
func (s *APIServer) recordUpdateEvidence(severity, kind, message, target, requestID string) {
	if s == nil || s.state == nil {
		return
	}
	_ = s.state.RecordEvidence(EvidenceRecord{
		Severity:  severity,
		Kind:      kind,
		Source:    "access-gateway",
		Message:   message,
		Target:    target,
		RequestID: requestID,
	})
}

// streamUploadedArchive stores the request body once, in an exclusive 0600 temp
// file inside the private incoming directory, enforcing the byte cap while
// streaming. It returns the temp path and whether the body was multipart.
func (s *APIServer) streamUploadedArchive(w http.ResponseWriter, r *http.Request, policy updateUploadPolicy) (tempPath, rawName string, err error) {
	if r.ContentLength > policy.MaxBytes+updateUploadMaxOverheadBytes {
		return "", "", errUpdateUploadTooLarge
	}
	temp, err := os.CreateTemp(policy.IncomingDir, ".upload-*.tar.gz")
	if err != nil {
		return "", "", errUpdateUploadStorage
	}
	tempPath = temp.Name()
	discard := false
	defer func() {
		if discard {
			_ = os.Remove(tempPath)
		}
	}()
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		discard = true
		return "", "", errUpdateUploadStorage
	}
	copyBounded := func(reader io.Reader, limit int64) (int64, error) {
		written, copyErr := io.Copy(temp, io.LimitReader(reader, limit+1))
		if copyErr != nil {
			return written, copyErr
		}
		if written > limit {
			return written, errUpdateUploadTooLarge
		}
		return written, nil
	}

	mediaType, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaErr != nil {
		temp.Close()
		discard = true
		return "", "", errUpdateUploadFormat
	}
	switch mediaType {
	case "multipart/form-data":
		reader, readerErr := r.MultipartReader()
		if readerErr != nil {
			temp.Close()
			discard = true
			return "", "", errUpdateUploadFormat
		}
		fileParts := 0
		for {
			part, partErr := reader.NextPart()
			if errors.Is(partErr, io.EOF) {
				break
			}
			if partErr != nil {
				temp.Close()
				discard = true
				return "", "", errUpdateUploadFormat
			}
			if part.FileName() == "" {
				part.Close()
				continue
			}
			fileParts++
			if fileParts > 1 {
				part.Close()
				temp.Close()
				discard = true
				return "", "", errUpdateUploadFormat
			}
			rawName = part.FileName()
			if _, copyErr := copyBounded(part, policy.MaxBytes); copyErr != nil {
				part.Close()
				temp.Close()
				discard = true
				return "", "", copyErr
			}
			part.Close()
		}
		if fileParts != 1 {
			temp.Close()
			discard = true
			return "", "", errUpdateUploadFormat
		}
	case "application/gzip", "application/x-gzip", "application/octet-stream":
		rawName = strings.TrimSpace(r.Header.Get("X-VGT-Bundle-Name"))
		if _, copyErr := copyBounded(r.Body, policy.MaxBytes); copyErr != nil {
			temp.Close()
			discard = true
			return "", "", copyErr
		}
	default:
		temp.Close()
		discard = true
		return "", "", errUpdateUploadFormat
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		discard = true
		return "", "", errUpdateUploadStorage
	}
	if info, statErr := temp.Stat(); statErr != nil || info.Size() <= 0 {
		temp.Close()
		discard = true
		return "", "", errUpdateUploadFormat
	}
	if err := temp.Close(); err != nil {
		discard = true
		return "", "", errUpdateUploadStorage
	}
	header := make([]byte, 2)
	file, openErr := os.Open(tempPath)
	if openErr != nil {
		discard = true
		return "", "", errUpdateUploadStorage
	}
	_, readErr := io.ReadFull(file, header)
	file.Close()
	if readErr != nil || header[0] != 0x1f || header[1] != 0x8b {
		discard = true
		return "", "", errUpdateUploadFormat
	}
	return tempPath, rawName, nil
}

// updatesUpload handles POST /api/v1/updates/upload.
func (s *APIServer) updatesUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePublicError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.recordUpdateEvidence("warning", "update.upload.attempt", "Authenticated update bundle upload started", "", r.Header.Get("X-VGT-Request-ID"))
	if !s.enforceUpdateCritical(w, r) {
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(updateUploadReadDeadline))
	policy, err := resolveUpdateUploadPolicy()
	if err != nil {
		updateUploadError(w, err)
		return
	}
	if err := ensureUpdateDirs(policy); err != nil {
		updateUploadError(w, err)
		return
	}
	tempPath, rawName, err := s.streamUploadedArchive(w, r, policy)
	if err != nil {
		updateUploadError(w, err)
		return
	}
	job, idempotent, err := acceptUpdateArchive(policy, tempPath, rawName, "role:"+RoleFromRequest(r).String(), r.Header.Get("X-VGT-Request-ID"))
	if err != nil {
		_ = os.Remove(tempPath)
		s.recordUpdateEvidence("warning", "update.upload.rejected", "Update bundle upload was refused by the staging verification", "", r.Header.Get("X-VGT-Request-ID"))
		updateUploadError(w, err)
		return
	}
	s.recordUpdateEvidence("high", "update.upload.staged", "Verified offline update bundle staged for the privileged worker", "job="+job.JobID+" version="+job.Version, r.Header.Get("X-VGT-Request-ID"))
	status := http.StatusCreated
	if idempotent {
		status = http.StatusOK
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{
		"schema":     updateUploadStatusSchema,
		"job_id":     job.JobID,
		"bundle":     job.Bundle,
		"version":    job.Version,
		"sha256":     job.SHA256,
		"status":     job.Status,
		"idempotent": idempotent,
	})
}

// updatesStatus handles GET /api/v1/updates/status (operator-scoped, no step-up).
func (s *APIServer) updatesStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePublicError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if RoleFromRequest(r) < RoleOperator {
		writePublicError(w, http.StatusForbidden, "the presented role does not permit this action")
		return
	}
	policy, err := resolveUpdateUploadPolicy()
	if err != nil {
		updateUploadError(w, err)
		return
	}
	jobs, err := listStagedUpdateJobs(policy)
	if err != nil {
		updateUploadError(w, err)
		return
	}
	current, previous := readOnlySlotVersions()
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"schema":             updateUploadStatusSchema,
		"generated_at":       policy.Now().UTC().Format(time.RFC3339),
		"current":            current,
		"previous":           previous,
		"slots":              updateStatusSlots(),
		"update_window":      s.updateWindowInfoForStatus(),
		"jobs":               jobs,
		"last_result":        lastUpdateResult(policy),
		"last_update_result": lastUpdateResultProjection(policy),
	})
}

// updatesReject handles POST /api/v1/updates/reject. It only quarantines a staged
// job/bundle and never applies, extracts or deletes a release slot.
func (s *APIServer) updatesReject(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePublicError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.enforceUpdateCritical(w, r) {
		return
	}
	var request struct {
		JobID  string `json:"job_id"`
		Reason string `json:"reason"`
	}
	if err := decodeStrictJSON(w, r, 4096, &request); err != nil {
		writePublicError(w, http.StatusBadRequest, "invalid update rejection request")
		return
	}
	policy, err := resolveUpdateUploadPolicy()
	if err != nil {
		updateUploadError(w, err)
		return
	}
	job, err := rejectUpdateJob(policy, request.JobID)
	if err != nil {
		s.recordUpdateEvidence("warning", "update.reject.rejected", "Update job rejection was refused", "", r.Header.Get("X-VGT-Request-ID"))
		updateUploadError(w, err)
		return
	}
	s.recordUpdateEvidence("high", "update.job.rejected", "Staged offline update job was quarantined (never applied)", "job="+job.JobID+" reason="+boundedUpdateText(request.Reason, 120), r.Header.Get("X-VGT-Request-ID"))
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"schema": updateUploadStatusSchema,
		"job_id": job.JobID,
		"status": "rejected",
	})
}
