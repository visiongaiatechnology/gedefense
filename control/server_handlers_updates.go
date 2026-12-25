// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// AP 6.1 / AP 6c: authenticated offline-update upload endpoints delegating to internal/httpapi.

import (
	"net/http"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/httpapi"
)

const (
	updateUploadMaxOverheadBytes = httpapi.UpdateUploadMaxOverheadBytes
	updateUploadReadDeadline     = httpapi.UpdateUploadReadDeadline
	updateUploadStatusSchema     = httpapi.UpdateUploadStatusSchema
)

func updateUploadError(w http.ResponseWriter, err error) {
	httpapi.WriteUpdateUploadError(w, updateUploadErrors(), err)
}

func updateUploadErrors() httpapi.UpdateUploadErrors {
	return httpapi.UpdateUploadErrors{
		TooLarge:     errUpdateUploadTooLarge,
		Format:       errUpdateUploadFormat,
		Verification: errUpdateUploadVerification,
		Conflict:     errUpdateUploadConflict,
		NotFound:     errUpdateUploadNotFound,
		Storage:      errUpdateUploadStorage,
	}
}

func bearerFromRequest(r *http.Request) string {
	return strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
}

func (s *APIServer) enforceUpdateCritical(w http.ResponseWriter, r *http.Request) bool {
	if RoleFromRequest(r) < RoleOperator {
		writePublicError(w, http.StatusForbidden, "the presented role does not permit this action")
		return false
	}
	return s.enforceCriticalAction(w, r, bearerFromRequest(r))
}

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

func (s *APIServer) streamUploadedArchive(_ http.ResponseWriter, r *http.Request, policy updateUploadPolicy) (tempPath, rawName string, err error) {
	return httpapi.StreamUploadedArchive(r, httpapi.UpdateUploadStreamConfig{
		IncomingDir: policy.IncomingDir,
		MaxBytes:    policy.MaxBytes,
	}, updateUploadErrors())
}

type apiUpdatesHost struct{ s *APIServer }

func (h apiUpdatesHost) Errors() httpapi.UpdateUploadErrors { return updateUploadErrors() }
func (h apiUpdatesHost) EnforceCritical(w http.ResponseWriter, r *http.Request) bool {
	return h.s.enforceUpdateCritical(w, r)
}
func (h apiUpdatesHost) RecordEvidence(severity, kind, message, target, requestID string) {
	h.s.recordUpdateEvidence(severity, kind, message, target, requestID)
}
func (h apiUpdatesHost) PrepareUpload() (httpapi.UpdateUploadStreamConfig, error) {
	policy, err := resolveUpdateUploadPolicy()
	if err != nil {
		return httpapi.UpdateUploadStreamConfig{}, err
	}
	if err := ensureUpdateDirs(policy); err != nil {
		return httpapi.UpdateUploadStreamConfig{}, err
	}
	return httpapi.UpdateUploadStreamConfig{IncomingDir: policy.IncomingDir, MaxBytes: policy.MaxBytes}, nil
}
func (h apiUpdatesHost) AcceptArchive(tempPath, rawName, actor, requestID string) (httpapi.StagedUpdateJob, bool, error) {
	policy, err := resolveUpdateUploadPolicy()
	if err != nil {
		return httpapi.StagedUpdateJob{}, false, err
	}
	job, idempotent, err := acceptUpdateArchive(policy, tempPath, rawName, actor, requestID)
	return httpapi.StagedUpdateJob{
		JobID: job.JobID, Bundle: job.Bundle, Version: job.Version, SHA256: job.SHA256, Status: job.Status,
	}, idempotent, err
}
func (h apiUpdatesHost) StatusPayload(_ string) (map[string]any, error) {
	policy, err := resolveUpdateUploadPolicy()
	if err != nil {
		return nil, err
	}
	jobs, err := listStagedUpdateJobs(policy)
	if err != nil {
		return nil, err
	}
	current, previous := readOnlySlotVersions()
	return map[string]any{
		"schema":             updateUploadStatusSchema,
		"generated_at":       policy.Now().UTC().Format(time.RFC3339),
		"current":            current,
		"previous":           previous,
		"slots":              updateStatusSlots(),
		"update_window":      h.s.updateWindowInfoForStatus(),
		"jobs":               jobs,
		"last_result":        lastUpdateResult(policy),
		"last_update_result": lastUpdateResultProjection(policy),
	}, nil
}
func (h apiUpdatesHost) RejectJob(jobID string) (httpapi.StagedUpdateJob, error) {
	policy, err := resolveUpdateUploadPolicy()
	if err != nil {
		return httpapi.StagedUpdateJob{}, err
	}
	job, err := rejectUpdateJob(policy, jobID)
	return httpapi.StagedUpdateJob{
		JobID: job.JobID, Bundle: job.Bundle, Version: job.Version, SHA256: job.SHA256, Status: job.Status,
	}, err
}
func (h apiUpdatesHost) BoundedText(value string, limit int) string {
	return boundedUpdateText(value, limit)
}

func (s *APIServer) updatesUpload(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleUpdatesUpload(apiUpdatesHost{s: s}, w, r)
}
func (s *APIServer) updatesStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleUpdatesStatus(apiUpdatesHost{s: s}, w, r)
}
func (s *APIServer) updatesReject(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleUpdatesReject(apiUpdatesHost{s: s}, w, r)
}
