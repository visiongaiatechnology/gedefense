// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// EvidenceVerifyCooldown bounds how often observer GETs trigger full ledger verification.
const EvidenceVerifyCooldown = 30 * time.Second

// MalwareScanOutcome carries the non-secret summary emitted after a manual scan.
type MalwareScanOutcome struct {
	State          string
	Classification string
	Reason         string
	Size           uint64
	SHA256         string
	Body           any
}

// XDRHost is the narrow Layer-4 port for XDR, evidence, cases, forensics, deception and airlock handlers.
type XDRHost interface {
	HasEvidenceLedger() bool
	EvidencePageBounds() (def, max int)
	EvidenceStatus() any
	EvidenceRecent(limit int) any
	TryLockEvidenceVerify() bool
	UnlockEvidenceVerify()
	CachedEvidenceVerify(now time.Time, cooldown time.Duration) (any, bool)
	VerifyEvidence(now time.Time) (any, error)
	AcknowledgeIncident(id string) bool
	BehaviorSnapshot(limit int) (profiles any, summary any, available bool)
	HasCore() bool
	MalwareScan(path string) (MalwareScanOutcome, error)
	RecordManualMalwareFinding(path string, outcome MalwareScanOutcome)
	HasCases() bool
	CaseListMaxLimit() int
	CaseStatus(limit int) any
	ValidCaseID(id string) bool
	CaseSetStatus(id, status, resolution string) (recordID, recordStatus string, body any, err error)
	ForensicsExport() (signed bool, payload any, status int, errMsg string, internal error)
	HasDeception() bool
	DeceptionTestAccess(r *http.Request, canaryPath string, pid int, comm, remoteIP string) (incident, response any, err error)
	AttackStories() any
	HasAirlock() bool
	InspectAirlockFile(filePath string) (code int, payload map[string]any)
	ChronosStatus() map[string]any
	AddEvent(ev state.Event)
}

// HandleEvidenceStatus serves GET /api/v1/evidence.
func HandleEvidenceStatus(host XDRHost, w http.ResponseWriter, r *http.Request) {
	pageDefault, pageCeiling := host.EvidencePageBounds()
	limit := pageDefault
	if raw := r.URL.Query().Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > pageCeiling {
			apiError(w, http.StatusBadRequest, "invalid evidence limit", err)
			return
		}
		limit = value
	}
	if !host.HasEvidenceLedger() {
		apiError(w, http.StatusServiceUnavailable, "evidence ledger unavailable", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": host.EvidenceStatus(), "records": host.EvidenceRecent(limit)})
}

// HandleEvidenceVerify serves GET /api/v1/evidence/verify.
func HandleEvidenceVerify(host XDRHost, w http.ResponseWriter, _ *http.Request) {
	if !host.HasEvidenceLedger() {
		apiError(w, http.StatusServiceUnavailable, "evidence ledger unavailable", nil)
		return
	}
	if !host.TryLockEvidenceVerify() {
		apiError(w, http.StatusConflict, "evidence verification already in progress", nil)
		return
	}
	defer host.UnlockEvidenceVerify()
	now := time.Now()
	if cached, ok := host.CachedEvidenceVerify(now, EvidenceVerifyCooldown); ok {
		writeJSON(w, http.StatusOK, cached)
		return
	}
	status, err := host.VerifyEvidence(now)
	if err != nil {
		apiError(w, http.StatusServiceUnavailable, "evidence verification failed", err)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

// HandleAckIncident serves POST /api/v1/incidents/{id}/ack.
func HandleAckIncident(host XDRHost, w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		apiError(w, http.StatusBadRequest, "missing incident id", nil)
		return
	}
	if !host.AcknowledgeIncident(id) {
		http.NotFound(w, r)
		return
	}
	host.AddEvent(state.Event{Severity: "info", Kind: "xdr.acknowledged", Source: "operator", Message: "XDR incident acknowledged", Target: id})
	w.WriteHeader(http.StatusNoContent)
}

// HandleBehaviorProfiles serves GET /api/v1/xdr/behavior.
func HandleBehaviorProfiles(host XDRHost, w http.ResponseWriter, r *http.Request) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if value, err := strconv.Atoi(raw); err == nil && value >= 1 && value <= 500 {
			limit = value
		}
	}
	profiles, summary, available := host.BehaviorSnapshot(limit)
	if !available {
		writeJSON(w, http.StatusOK, map[string]any{"profiles": []any{}, "summary": summary})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": profiles, "summary": summary})
}

// HandleMalwareScan serves POST /api/v1/xdr/malware/scan.
func HandleMalwareScan(host XDRHost, w http.ResponseWriter, r *http.Request) {
	if !host.HasCore() {
		apiError(w, http.StatusServiceUnavailable, "malware scanner unavailable", nil)
		return
	}
	var request struct {
		Path string `json:"path"`
	}
	if err := decodeStrictJSON(w, r, 8<<10, &request); err != nil {
		apiError(w, http.StatusBadRequest, "invalid malware scan request", err)
		return
	}
	result, err := host.MalwareScan(request.Path)
	if err != nil {
		apiError(w, http.StatusConflict, "malware scan rejected", err)
		return
	}
	severity := "info"
	kind := "malware.clean"
	if result.State == "suspicious" {
		severity = "high"
		kind = "malware.suspicious"
	} else if result.State == "malicious" {
		severity = "critical"
		kind = "malware.detected"
	}
	host.AddEvent(state.Event{
		Severity: severity, Kind: kind, Source: "malware-scanner",
		Message: fmt.Sprintf("Content scan %s: type=%s reason=%s size=%d sha256=%s", result.State, result.Classification, result.Reason, result.Size, result.SHA256),
		Target:  request.Path,
	})
	if result.State != "clean" {
		host.RecordManualMalwareFinding(request.Path, result)
	}
	writeJSON(w, http.StatusOK, result.Body)
}

// HandleCaseStatus serves GET /api/v1/cases.
func HandleCaseStatus(host XDRHost, w http.ResponseWriter, r *http.Request) {
	if !host.HasCases() {
		apiError(w, http.StatusServiceUnavailable, "case engine unavailable", nil)
		return
	}
	limit := 100
	maxLimit := host.CaseListMaxLimit()
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > maxLimit {
			apiError(w, http.StatusBadRequest, "case limit is invalid", nil)
			return
		}
		limit = parsed
	}
	writeJSON(w, http.StatusOK, host.CaseStatus(limit))
}

// HandleCaseSetStatus serves POST /api/v1/cases/{id}/status.
func HandleCaseSetStatus(host XDRHost, w http.ResponseWriter, r *http.Request) {
	if !host.HasCases() {
		apiError(w, http.StatusServiceUnavailable, "case engine unavailable", nil)
		return
	}
	id := r.PathValue("id")
	if !host.ValidCaseID(id) {
		apiError(w, http.StatusBadRequest, "case identifier is invalid", nil)
		return
	}
	var request struct {
		Status     string `json:"status"`
		Resolution string `json:"resolution"`
	}
	if err := decodeStrictJSON(w, r, 8<<10, &request); err != nil {
		apiError(w, http.StatusBadRequest, "invalid case status request", err)
		return
	}
	recID, recStatus, body, err := host.CaseSetStatus(id, request.Status, request.Resolution)
	if err != nil {
		apiError(w, http.StatusConflict, "case status mutation rejected", err)
		return
	}
	host.AddEvent(state.Event{
		Severity: "high", Kind: "case.status_changed", Source: "operator",
		Message: "Security case status changed with durable evidence",
		Target:  recID + " " + recStatus,
	})
	writeJSON(w, http.StatusOK, body)
}

// HandleForensicsExport serves GET /api/v1/forensics/export.
func HandleForensicsExport(host XDRHost, w http.ResponseWriter, _ *http.Request) {
	signed, payload, status, errMsg, internal := host.ForensicsExport()
	if status != http.StatusOK {
		apiError(w, status, errMsg, internal)
		return
	}
	if !signed {
		w.Header().Set("X-Gedefense-Signature", "none")
		w.Header().Set("Content-Disposition", `attachment; filename="gedefense-forensics.unsigned.json"`)
		writeJSON(w, http.StatusOK, map[string]any{"signed": false, "snapshot": payload})
		return
	}
	w.Header().Set("X-Gedefense-Signature", "ed25519")
	w.Header().Set("Content-Disposition", `attachment; filename="gedefense-forensics.signed.json"`)
	writeJSON(w, http.StatusOK, payload)
}

// HandleDeceptionTestAccess serves POST /api/v1/deception/test.
func HandleDeceptionTestAccess(host XDRHost, w http.ResponseWriter, r *http.Request) {
	if !host.HasDeception() {
		apiError(w, http.StatusServiceUnavailable, "deception engine offline", nil)
		return
	}
	var req struct {
		CanaryPath string `json:"canary_path"`
		PID        int    `json:"pid"`
		Comm       string `json:"comm"`
		RemoteIP   string `json:"remote_ip"`
	}
	if err := decodeStrictJSON(w, r, 64*1024, &req); err != nil {
		apiError(w, http.StatusBadRequest, "invalid request body", err)
		return
	}
	inc, resp, err := host.DeceptionTestAccess(r, req.CanaryPath, req.PID, req.Comm, req.RemoteIP)
	if err != nil {
		apiFault(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"incident": inc, "response": resp})
}

// HandleAttackStories serves GET /api/v1/xdr/stories.
func HandleAttackStories(host XDRHost, w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, host.AttackStories())
}

// HandleAirlockInspect serves POST /api/v1/xdr/airlock/inspect.
func HandleAirlockInspect(host XDRHost, w http.ResponseWriter, r *http.Request) {
	if !host.HasAirlock() {
		apiError(w, http.StatusServiceUnavailable, "airlock inspector offline", nil)
		return
	}
	var req struct {
		FilePath string `json:"file_path"`
	}
	if err := decodeStrictJSON(w, r, 64*1024, &req); err != nil {
		apiError(w, http.StatusBadRequest, "invalid inspect request", err)
		return
	}
	code, payload := host.InspectAirlockFile(req.FilePath)
	if code == http.StatusForbidden {
		host.AddEvent(state.Event{
			Severity: "warning", Kind: "airlock.path_rejected", Source: "airlock",
			Message: "Airlock inspection refused a target outside the configured staging root or through a symbolic link",
			Target:  r.Method + " " + r.URL.Path,
		})
	}
	writeJSON(w, code, payload)
}

// HandleChronosStatus serves GET /api/v1/xdr/chronos.
func HandleChronosStatus(host XDRHost, w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, host.ChronosStatus())
}
