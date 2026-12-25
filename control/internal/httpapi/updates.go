// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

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
	// UpdateUploadMaxOverheadBytes covers multipart framing on top of the bundle byte cap.
	UpdateUploadMaxOverheadBytes = 1 << 20
	// UpdateUploadReadDeadline bounds one slow upload from the authenticated operator.
	UpdateUploadReadDeadline = 30 * time.Minute
	// UpdateUploadStatusSchema names the status document.
	UpdateUploadStatusSchema = "vgt.gedefense.updates.status.v1"
)

// StagedUpdateJob carries the public metadata returned after accepting or rejecting a job.
type StagedUpdateJob struct {
	JobID   string
	Bundle  string
	Version string
	SHA256  string
	Status  string
}

// UpdateUploadStreamConfig configures bounded gzip/multipart streaming into a temp file.
type UpdateUploadStreamConfig struct {
	IncomingDir string
	MaxBytes    int64
}

// UpdateUploadErrors classifies staging failures without leaking internal detail.
type UpdateUploadErrors struct {
	TooLarge     error
	Format       error
	Verification error
	Conflict     error
	NotFound     error
	Storage      error
}

// UpdatesHost is the narrow Layer-4 port for offline-update HTTP handlers.
type UpdatesHost interface {
	Errors() UpdateUploadErrors
	EnforceCritical(w http.ResponseWriter, r *http.Request) bool
	RecordEvidence(severity, kind, message, target, requestID string)
	PrepareUpload() (UpdateUploadStreamConfig, error)
	AcceptArchive(tempPath, rawName, actor, requestID string) (StagedUpdateJob, bool, error)
	StatusPayload(requestID string) (map[string]any, error)
	RejectJob(jobID string) (StagedUpdateJob, error)
	BoundedText(value string, limit int) string
}

// WriteUpdateUploadError maps a staging error onto a bounded public HTTP response.
func WriteUpdateUploadError(w http.ResponseWriter, errs UpdateUploadErrors, err error) {
	switch {
	case errs.TooLarge != nil && errors.Is(err, errs.TooLarge):
		writePublicError(w, http.StatusRequestEntityTooLarge, "update upload exceeds the accepted size")
	case errs.Format != nil && errors.Is(err, errs.Format):
		writePublicError(w, http.StatusBadRequest, "update upload is not an accepted bundle")
	case errs.Verification != nil && errors.Is(err, errs.Verification):
		writePublicError(w, http.StatusUnprocessableEntity, "update bundle verification failed")
	case errs.Conflict != nil && errors.Is(err, errs.Conflict):
		writePublicError(w, http.StatusConflict, "update job conflicts with an existing staged job")
	case errs.NotFound != nil && errors.Is(err, errs.NotFound):
		writePublicError(w, http.StatusNotFound, "update job not found")
	default:
		writePublicError(w, http.StatusServiceUnavailable, "update staging is unavailable")
	}
}

// StreamUploadedArchive stores one gzip/multipart archive into a 0600 temp file inside IncomingDir.
func StreamUploadedArchive(r *http.Request, cfg UpdateUploadStreamConfig, errs UpdateUploadErrors) (tempPath, rawName string, err error) {
	if r.ContentLength > cfg.MaxBytes+UpdateUploadMaxOverheadBytes {
		return "", "", errs.TooLarge
	}
	temp, err := os.CreateTemp(cfg.IncomingDir, ".upload-*.tar.gz")
	if err != nil {
		return "", "", errs.Storage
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
		return "", "", errs.Storage
	}
	copyBounded := func(reader io.Reader, limit int64) (int64, error) {
		written, copyErr := io.Copy(temp, io.LimitReader(reader, limit+1))
		if copyErr != nil {
			return written, copyErr
		}
		if written > limit {
			return written, errs.TooLarge
		}
		return written, nil
	}

	mediaType, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaErr != nil {
		temp.Close()
		discard = true
		return "", "", errs.Format
	}
	switch mediaType {
	case "multipart/form-data":
		reader, readerErr := r.MultipartReader()
		if readerErr != nil {
			temp.Close()
			discard = true
			return "", "", errs.Format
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
				return "", "", errs.Format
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
				return "", "", errs.Format
			}
			rawName = part.FileName()
			if _, copyErr := copyBounded(part, cfg.MaxBytes); copyErr != nil {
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
			return "", "", errs.Format
		}
	case "application/gzip", "application/x-gzip", "application/octet-stream":
		rawName = strings.TrimSpace(r.Header.Get("X-VGT-Bundle-Name"))
		if _, copyErr := copyBounded(r.Body, cfg.MaxBytes); copyErr != nil {
			temp.Close()
			discard = true
			return "", "", copyErr
		}
	default:
		temp.Close()
		discard = true
		return "", "", errs.Format
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		discard = true
		return "", "", errs.Storage
	}
	if info, statErr := temp.Stat(); statErr != nil || info.Size() <= 0 {
		temp.Close()
		discard = true
		return "", "", errs.Format
	}
	if err := temp.Close(); err != nil {
		discard = true
		return "", "", errs.Storage
	}
	header := make([]byte, 2)
	file, openErr := os.Open(tempPath)
	if openErr != nil {
		discard = true
		return "", "", errs.Storage
	}
	_, readErr := io.ReadFull(file, header)
	file.Close()
	if readErr != nil || header[0] != 0x1f || header[1] != 0x8b {
		discard = true
		return "", "", errs.Format
	}
	return tempPath, rawName, nil
}

// HandleUpdatesUpload serves POST /api/v1/updates/upload.
func HandleUpdatesUpload(host UpdatesHost, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePublicError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	reqID := r.Header.Get("X-VGT-Request-ID")
	host.RecordEvidence("warning", "update.upload.attempt", "Authenticated update bundle upload started", "", reqID)
	if !host.EnforceCritical(w, r) {
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(UpdateUploadReadDeadline))
	errs := host.Errors()
	cfg, err := host.PrepareUpload()
	if err != nil {
		WriteUpdateUploadError(w, errs, err)
		return
	}
	tempPath, rawName, err := StreamUploadedArchive(r, cfg, errs)
	if err != nil {
		WriteUpdateUploadError(w, errs, err)
		return
	}
	job, idempotent, err := host.AcceptArchive(tempPath, rawName, "role:"+RoleFromRequest(r).String(), reqID)
	if err != nil {
		_ = os.Remove(tempPath)
		host.RecordEvidence("warning", "update.upload.rejected", "Update bundle upload was refused by the staging verification", "", reqID)
		WriteUpdateUploadError(w, errs, err)
		return
	}
	host.RecordEvidence("high", "update.upload.staged", "Verified offline update bundle staged for the privileged worker", "job="+job.JobID+" version="+job.Version, reqID)
	status := http.StatusCreated
	if idempotent {
		status = http.StatusOK
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, map[string]any{
		"schema":     UpdateUploadStatusSchema,
		"job_id":     job.JobID,
		"bundle":     job.Bundle,
		"version":    job.Version,
		"sha256":     job.SHA256,
		"status":     job.Status,
		"idempotent": idempotent,
	})
}

// HandleUpdatesStatus serves GET /api/v1/updates/status.
func HandleUpdatesStatus(host UpdatesHost, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePublicError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if RoleFromRequest(r) < RoleOperator {
		writePublicError(w, http.StatusForbidden, "the presented role does not permit this action")
		return
	}
	payload, err := host.StatusPayload(r.Header.Get("X-VGT-Request-ID"))
	if err != nil {
		WriteUpdateUploadError(w, host.Errors(), err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, payload)
}

// HandleUpdatesReject serves POST /api/v1/updates/reject.
func HandleUpdatesReject(host UpdatesHost, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePublicError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !host.EnforceCritical(w, r) {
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
	reqID := r.Header.Get("X-VGT-Request-ID")
	job, err := host.RejectJob(request.JobID)
	if err != nil {
		host.RecordEvidence("warning", "update.reject.rejected", "Update job rejection was refused", "", reqID)
		WriteUpdateUploadError(w, host.Errors(), err)
		return
	}
	host.RecordEvidence("high", "update.job.rejected", "Staged offline update job was quarantined (never applied)", "job="+job.JobID+" reason="+host.BoundedText(request.Reason, 120), reqID)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"schema": UpdateUploadStatusSchema,
		"job_id": job.JobID,
		"status": "rejected",
	})
}
