// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// PermitsHost is the narrow Layer-4 port for review-queue, quarantine-prune,
// SBC fusion, SecCrit, PermitV1, Chameleon and update-window override handlers.
type PermitsHost interface {
	HasXDR() bool
	HasState() bool
	ReviewQueueReport(limit int) (view any, available bool, corrupt bool)
	AckReview(id string) (notFound bool, err error)
	DeleteReview(id string) (notFound bool, err error)
	PruneQuarantine(w http.ResponseWriter, r *http.Request) (code int, body any, handled bool)
	SBCFusionPayload() any
	SecCritPayload() any
	PermitsListPayload() any
	PermitMaxObjectBytes() int64
	UpsertPermitFromRequest(w http.ResponseWriter, r *http.Request) (code int, body any)
	DeletePermit(id string) (notFound bool, err error)
	ChameleonStatusPayload() map[string]any
	ChameleonRevealInfo() (active bool, installID, saltFP, mappingHash, unitPrefix, coreSock, scanSock, bpfRoot, auditPath string, ok bool)
	EndUpdateWindow(reason string)
	BeginUpdateWindow(manifestPath, pubKeyPath, artifactDir, reason string, ttl time.Duration) (active bool, err error)
	BoundedText(value string, max int) string
	RecordEvidence(rec evidence.Record) error
	AddEvent(ev state.Event)
}

func reviewQueueUnavailable(w http.ResponseWriter) {
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "review queue unavailable"})
}

// HandleXDRReviewQueue serves GET /api/v1/xdr/review.
func HandleXDRReviewQueue(host PermitsHost, w http.ResponseWriter, r *http.Request) {
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 500 {
			apiError(w, http.StatusBadRequest, "invalid event limit", nil)
			return
		}
		limit = parsed
	}
	if !host.HasXDR() {
		reviewQueueUnavailable(w)
		return
	}
	view, available, corrupt := host.ReviewQueueReport(limit)
	if !available && !corrupt {
		reviewQueueUnavailable(w)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// HandleXDRReviewAck serves POST /api/v1/xdr/review/{id}/ack.
func HandleXDRReviewAck(host PermitsHost, w http.ResponseWriter, r *http.Request) {
	if !host.HasXDR() {
		reviewQueueUnavailable(w)
		return
	}
	id := r.PathValue("id")
	notFound, err := host.AckReview(id)
	if notFound {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		apiFault(w, http.StatusConflict, err)
		return
	}
	if host.HasState() {
		host.AddEvent(state.Event{
			Severity: "info", Kind: "xdr.review_acknowledged", Source: "operator",
			Message: "Persistent review-queue finding acknowledged", Target: host.BoundedText(id, 64),
		})
	}
	w.WriteHeader(http.StatusNoContent)
}

// HandleXDRReviewDelete serves DELETE /api/v1/xdr/review/{id}.
func HandleXDRReviewDelete(host PermitsHost, w http.ResponseWriter, r *http.Request) {
	if !host.HasXDR() {
		reviewQueueUnavailable(w)
		return
	}
	id := r.PathValue("id")
	notFound, err := host.DeleteReview(id)
	if notFound {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		apiFault(w, http.StatusConflict, err)
		return
	}
	if host.HasState() {
		host.AddEvent(state.Event{
			Severity: "info", Kind: "xdr.review_deleted", Source: "operator",
			Message: "Persistent review-queue finding deleted by an operator", Target: host.BoundedText(id, 64),
		})
	}
	w.WriteHeader(http.StatusNoContent)
}

// HandleQuarantinePrune serves POST /api/v1/quarantine/prune.
func HandleQuarantinePrune(host PermitsHost, w http.ResponseWriter, r *http.Request) {
	code, body, handled := host.PruneQuarantine(w, r)
	if handled {
		return
	}
	writeJSON(w, code, body)
}

// HandleXDRSBCFusion serves GET /api/v1/xdr/sbc-fusion.
func HandleXDRSBCFusion(host PermitsHost, w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, host.SBCFusionPayload())
}

// HandleXDRSecCrit serves GET /api/v1/xdr/sec-crit.
func HandleXDRSecCrit(host PermitsHost, w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, host.SecCritPayload())
}

// HandleXDRPermitsList serves GET /api/v1/xdr/permits.
func HandleXDRPermitsList(host PermitsHost, w http.ResponseWriter, _ *http.Request) {
	if !host.HasXDR() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "permit broker unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, host.PermitsListPayload())
}

// HandleXDRPermitsUpsert serves POST /api/v1/xdr/permits.
func HandleXDRPermitsUpsert(host PermitsHost, w http.ResponseWriter, r *http.Request) {
	if !host.HasXDR() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "permit broker unavailable"})
		return
	}
	code, body := host.UpsertPermitFromRequest(w, r)
	if body != nil {
		writeJSON(w, code, body)
	}
}

// HandleXDRPermitsDelete serves DELETE /api/v1/xdr/permits/{id}.
func HandleXDRPermitsDelete(host PermitsHost, w http.ResponseWriter, r *http.Request) {
	if !host.HasXDR() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "permit broker unavailable"})
		return
	}
	id := r.PathValue("id")
	notFound, err := host.DeletePermit(id)
	if notFound {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		apiFault(w, http.StatusConflict, err)
		return
	}
	if host.HasState() {
		host.AddEvent(state.Event{
			Severity: "high", Kind: "xdr.permit_removed", Source: "operator",
			Message: "PermitV1 entry removed by operator", Target: host.BoundedText(id, 64),
		})
	}
	w.WriteHeader(http.StatusNoContent)
}

// HandleChameleonStatus serves GET /api/v1/chameleon/status.
func HandleChameleonStatus(host PermitsHost, w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, host.ChameleonStatusPayload())
}

// HandleChameleonReveal serves POST /api/v1/chameleon/reveal.
func HandleChameleonReveal(host PermitsHost, w http.ResponseWriter, r *http.Request) {
	var request struct {
		Reason  string `json:"reason"`
		Confirm string `json:"confirm"`
	}
	if err := decodeStrictJSON(w, r, 4096, &request); err != nil {
		apiError(w, http.StatusBadRequest, "invalid request", err)
		return
	}
	reason := strings.TrimSpace(request.Reason)
	if len(reason) < 8 || len(reason) > 240 || strings.TrimSpace(request.Confirm) != "REVEAL CHAMELEON" {
		apiError(w, http.StatusBadRequest, "chameleon reveal requires confirmation REVEAL CHAMELEON and reason", nil)
		return
	}
	active, installID, saltFP, mappingHash, unitPrefix, coreSock, scanSock, bpfRoot, auditPath, ok := host.ChameleonRevealInfo()
	if !active {
		apiError(w, http.StatusConflict, "chameleon identity mode is not active on this host", nil)
		return
	}
	if !ok {
		apiError(w, http.StatusConflict, "chameleon audit mapping unavailable", nil)
		return
	}
	if host.HasState() {
		if err := host.RecordEvidence(evidence.Record{
			Severity: "high", Kind: "chameleon.mapping_revealed", Source: "operator",
			Message: fmt.Sprintf("Chameleon identity mapping commitment revealed by operator (install_id=%s hash=%s reason=%s)",
				host.BoundedText(installID, 64), host.BoundedText(mappingHash, 64), host.BoundedText(reason, 120)),
			Target: host.BoundedText(installID, 64),
		}); err != nil {
			apiError(w, http.StatusServiceUnavailable, "mandatory evidence commit failed", err)
			return
		}
		host.AddEvent(state.Event{
			Severity: "high", Kind: "chameleon.mapping_revealed", Source: "operator",
			Message: "Chameleon mapping commitment revealed after critical step-up", Target: host.BoundedText(installID, 64),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"active":           true,
		"install_id":       installID,
		"salt_fingerprint": saltFP,
		"mapping_hash":     mappingHash,
		"unit_prefix":      unitPrefix,
		"core_socket":      coreSock,
		"scan_socket":      scanSock,
		"bpf_pin_root":     bpfRoot,
		"admin_audit_path": auditPath,
	})
}

// HandleXDRUpdateWindowOverride serves POST /api/v1/xdr/update-window/override.
func HandleXDRUpdateWindowOverride(host PermitsHost, w http.ResponseWriter, r *http.Request) {
	if !host.HasXDR() {
		apiError(w, http.StatusServiceUnavailable, "xdr engine unavailable", nil)
		return
	}
	var request struct {
		Action        string `json:"action"`
		ManifestPath  string `json:"manifest_path"`
		PublicKeyPath string `json:"public_key_path"`
		ArtifactDir   string `json:"artifact_dir"`
		Reason        string `json:"reason"`
		TTLSeconds    int    `json:"ttl_seconds"`
		Confirm       string `json:"confirm"`
	}
	if err := decodeStrictJSON(w, r, 8192, &request); err != nil {
		apiError(w, http.StatusBadRequest, "invalid request", err)
		return
	}
	reason := strings.TrimSpace(request.Reason)
	if len(reason) < 8 || len(reason) > 240 {
		apiError(w, http.StatusBadRequest, "override reason must contain 8-240 characters", nil)
		return
	}
	switch strings.TrimSpace(request.Action) {
	case "close":
		if strings.TrimSpace(request.Confirm) != "CLOSE UPDATE WINDOW" {
			apiError(w, http.StatusBadRequest, "confirmation CLOSE UPDATE WINDOW is required", nil)
			return
		}
		host.EndUpdateWindow(reason)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "active": false})
	case "open":
		if strings.TrimSpace(request.Confirm) != "OPEN SIGNED UPDATE WINDOW" {
			apiError(w, http.StatusBadRequest, "confirmation OPEN SIGNED UPDATE WINDOW is required", nil)
			return
		}
		active, err := host.BeginUpdateWindow(
			strings.TrimSpace(request.ManifestPath),
			strings.TrimSpace(request.PublicKeyPath),
			strings.TrimSpace(request.ArtifactDir),
			reason,
			time.Duration(request.TTLSeconds)*time.Second,
		)
		if err != nil {
			apiFault(w, http.StatusConflict, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "active": active})
	default:
		apiError(w, http.StatusBadRequest, "unsupported update-window action", nil)
	}
}
