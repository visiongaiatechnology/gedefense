// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// MitigationRequest is the JSON payload for kernel mitigation apply/rollback.
type MitigationRequest struct {
	Reason  string `json:"reason"`
	Confirm string `json:"confirm"`
}

// ExpectedMitigationConfirmation formats the target-derived confirmation phrase.
func ExpectedMitigationConfirmation(verb, key string) string { return verb + " " + key }

// DecodeMitigationRequest parses and bounds a mitigation apply/rollback request body.
func DecodeMitigationRequest(r *http.Request) (MitigationRequest, error) {
	payload, err := io.ReadAll(io.LimitReader(r.Body, 4<<10))
	if err != nil {
		return MitigationRequest{}, err
	}
	var request MitigationRequest
	if len(bytes.TrimSpace(payload)) > 0 {
		if err := json.Unmarshal(payload, &request); err != nil {
			return MitigationRequest{}, errors.New("the request body is not valid JSON")
		}
	}
	request.Reason = strings.TrimSpace(request.Reason)
	request.Confirm = strings.TrimSpace(request.Confirm)
	if len([]rune(request.Reason)) < 3 {
		return MitigationRequest{}, errors.New("a reason of at least three characters is required")
	}
	if len([]rune(request.Reason)) > 240 {
		request.Reason = string([]rune(request.Reason)[:240])
	}
	return request, nil
}

// L7FindingItem is the bounded projection returned by GET /api/v1/l7/findings.
type L7FindingItem struct {
	ID         string                  `json:"id"`
	Time       time.Time               `json:"time"`
	Severity   string                  `json:"severity"`
	Score      int                     `json:"score"`
	Confidence int                     `json:"confidence"`
	RequestID  string                  `json:"request_id"`
	Method     string                  `json:"method"`
	Host       string                  `json:"host"`
	Path       string                  `json:"path"`
	RemoteIP   string                  `json:"remote_ip"`
	RuleIDs    []string                `json:"rule_ids"`
	Categories []string                `json:"categories"`
	Summary    string                  `json:"summary"`
	Decision   string                  `json:"decision"`
	Action     string                  `json:"action"`
	Outcome    string                  `json:"outcome"`
	BodySHA256 string                  `json:"body_sha256,omitempty"`
	Story      []state.AttackStoryNode `json:"attack_story,omitempty"`
}

// DefenseHost is the narrow Layer-4 port for active-defense HTTP handlers.
type DefenseHost interface {
	KernelExposurePayload(refresh bool) any
	HasMitigationGuard() bool
	DisabledMitigationStatus() any
	MitigationStatus() any
	MitigationPlanKey() (string, any)
	MitigationCurrentKey() string
	AllowMitigation(identity string, now time.Time) bool
	ApplyMitigation(reason string) (any, error)
	RollbackMitigation(reason string) (any, error)
	HasCellGuard() bool
	CellsConfinementStatus() any
	AllowConfinement(identity string, now time.Time) bool
	ConfineIncident(incidentID, action, reason string) (any, error)
	HardeningPosturePayload() any
	NetworkSettings() settings.NetworkRuntimeSettings
	NormalizeTarget(raw string) (string, error)
	IsAllowlistProtected(target string) (bool, error)
	EnforcementMode() string
	CoreAddContainment(target string) error
	CoreDeleteContainment(target string) error
	SetCoreOffline()
	AddBlock(target, reason, source string, ttl time.Duration, enforced bool, maxEntries int) (contracts.PolicyBlock, error)
	BlockByID(id string) (contracts.PolicyBlock, bool)
	RemoveBlockByID(id string) (contracts.PolicyBlock, bool)
	RestoreBlock(b contracts.PolicyBlock)
	PersistPolicy() error
	FailSafe(reason string) error
	ResetTargetTracking(target string, now time.Time)
	NewUndoToken(entry UndoEntry) (string, error)
	RequireRemovalConfirmation(w http.ResponseWriter, r *http.Request, expected string) (string, bool)
	PolicyStatusPayload() map[string]any
	ReleaseStatus() any
	ReleaseReadiness(target string) (any, error)
	L7FindingsSource() ([]state.XDRIncident, any)
	ReleaseTransition(target, confirmation, reason string) (any, error)
	ReleaseEmergencyStop(reason string) (any, error)
	ReleaseClearEmergencyStop(confirmation, reason string) (any, error)
	AddEvent(ev state.Event)
}

// HandleKernelExposureStatus serves GET /api/v1/kernel/exposure.
func HandleKernelExposureStatus(host DefenseHost, w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, host.KernelExposurePayload(r.URL.Query().Get("refresh") != ""))
}

// HandleKernelMitigationStatus serves GET /api/v1/kernel/mitigation.
func HandleKernelMitigationStatus(host DefenseHost, w http.ResponseWriter, _ *http.Request) {
	if !host.HasMitigationGuard() {
		writeJSON(w, http.StatusOK, host.DisabledMitigationStatus())
		return
	}
	writeJSON(w, http.StatusOK, host.MitigationStatus())
}

// HandleKernelMitigationPlan serves GET /api/v1/kernel/mitigation/plan.
func HandleKernelMitigationPlan(host DefenseHost, w http.ResponseWriter, _ *http.Request) {
	_, payload := host.MitigationPlanKey()
	writeJSON(w, http.StatusOK, payload)
}

// HandleKernelMitigationApply serves POST /api/v1/kernel/mitigation/apply.
func HandleKernelMitigationApply(host DefenseHost, w http.ResponseWriter, r *http.Request) {
	request, err := DecodeMitigationRequest(r)
	if err != nil {
		writePublicError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !host.HasMitigationGuard() {
		writePublicError(w, http.StatusServiceUnavailable, "no mitigation guard is attached")
		return
	}
	if !host.AllowMitigation(RemoteIdentity(r.RemoteAddr), time.Now()) {
		apiError(w, http.StatusTooManyRequests, "too many mitigation requests", nil)
		return
	}
	key, _ := host.MitigationPlanKey()
	required := ExpectedMitigationConfirmation("APPLY", key)
	if request.Confirm != required {
		writePublicError(w, http.StatusBadRequest, "confirmation required: "+required)
		return
	}
	status, err := host.ApplyMitigation(request.Reason)
	if err != nil {
		log.Printf("kernel mitigation apply failed: %v", err)
		writePublicError(w, http.StatusConflict, "mitigation request was refused")
		return
	}
	writeJSON(w, http.StatusOK, status)
}

// HandleKernelMitigationRollback serves POST /api/v1/kernel/mitigation/rollback.
func HandleKernelMitigationRollback(host DefenseHost, w http.ResponseWriter, r *http.Request) {
	request, err := DecodeMitigationRequest(r)
	if err != nil {
		writePublicError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !host.HasMitigationGuard() {
		writePublicError(w, http.StatusServiceUnavailable, "no mitigation guard is attached")
		return
	}
	if !host.AllowMitigation(RemoteIdentity(r.RemoteAddr), time.Now()) {
		apiError(w, http.StatusTooManyRequests, "too many mitigation requests", nil)
		return
	}
	required := ExpectedMitigationConfirmation("ROLLBACK", host.MitigationCurrentKey())
	if request.Confirm != required {
		writePublicError(w, http.StatusBadRequest, "confirmation required: "+required)
		return
	}
	status, err := host.RollbackMitigation(request.Reason)
	if err != nil {
		log.Printf("kernel mitigation rollback failed: %v", err)
		writePublicError(w, http.StatusConflict, "mitigation rollback was refused")
		return
	}
	writeJSON(w, http.StatusOK, status)
}

// HandleCellsConfinementStatus serves GET /api/v1/cells/confinement.
func HandleCellsConfinementStatus(host DefenseHost, w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, host.CellsConfinementStatus())
}

// HandleConfineIncident serves POST /api/v1/incidents/{id}/confine.
func HandleConfineIncident(host DefenseHost, w http.ResponseWriter, r *http.Request) {
	if !host.HasCellGuard() {
		apiError(w, http.StatusServiceUnavailable, "cell isolation is unavailable", nil)
		return
	}
	incidentID := strings.TrimSpace(r.PathValue("id"))
	var request struct {
		Action string `json:"action"`
		Reason string `json:"reason"`
	}
	if err := decodeStrictJSON(w, r, 8<<10, &request); err != nil {
		apiError(w, http.StatusBadRequest, "invalid confinement request", err)
		return
	}
	reason := strings.TrimSpace(request.Reason)
	if len([]rune(reason)) < 3 {
		apiError(w, http.StatusBadRequest, "a reason of at least three characters is required", nil)
		return
	}
	if !host.AllowConfinement(RemoteIdentity(r.RemoteAddr), time.Now()) {
		apiError(w, http.StatusTooManyRequests, "too many confinement requests", nil)
		return
	}
	result, err := host.ConfineIncident(incidentID, request.Action, reason)
	if err != nil {
		apiError(w, http.StatusConflict, "the workload could not be isolated", err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// HandleHardeningPosture serves GET /api/v1/hardening/posture.
func HandleHardeningPosture(host DefenseHost, w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, host.HardeningPosturePayload())
}

// HandleAddBlock serves POST /api/v1/blocks.
func HandleAddBlock(host DefenseHost, w http.ResponseWriter, r *http.Request) {
	var in struct {
		Target     string `json:"target"`
		Reason     string `json:"reason"`
		TTLSeconds int    `json:"ttl_seconds"`
	}
	if err := decodeStrictJSON(w, r, 16<<10, &in); err != nil {
		apiError(w, http.StatusBadRequest, "invalid request", err)
		return
	}
	network := host.NetworkSettings()
	if in.TTLSeconds == 0 {
		in.TTLSeconds = network.DefaultTTLSeconds
	}
	if in.TTLSeconds < 60 || in.TTLSeconds > network.MaxTTLSeconds {
		apiError(w, http.StatusBadRequest, "TTL outside policy", nil)
		return
	}
	normalizedTarget, err := host.NormalizeTarget(in.Target)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid target", err)
		return
	}
	in.Target = normalizedTarget
	if protected, protErr := host.IsAllowlistProtected(in.Target); protected {
		apiError(w, http.StatusConflict, "target overlaps immutable management allowlist", protErr)
		return
	}
	enforced := false
	if host.EnforcementMode() == "enforce" {
		if err := host.CoreAddContainment(in.Target); err != nil {
			host.SetCoreOffline()
			apiError(w, http.StatusServiceUnavailable, "kernel core unavailable", err)
			return
		}
		enforced = true
	}
	b, err := host.AddBlock(in.Target, in.Reason, "manual", time.Duration(in.TTLSeconds)*time.Second, enforced, network.MaxBlockEntries)
	if err != nil {
		if enforced {
			if rollbackErr := host.CoreDeleteContainment(in.Target); rollbackErr != nil {
				failSafeErr := host.FailSafe("manual block rollback failed")
				apiError(w, http.StatusServiceUnavailable, "kernel transaction reconciliation failed", errors.Join(err, rollbackErr, failSafeErr))
				return
			}
		}
		apiFault(w, http.StatusBadRequest, err)
		return
	}
	if err := host.PersistPolicy(); err != nil {
		host.RemoveBlockByID(b.ID)
		if enforced {
			if rollbackErr := host.CoreDeleteContainment(b.Target); rollbackErr != nil {
				failSafeErr := host.FailSafe("manual block policy rollback failed")
				apiError(w, http.StatusServiceUnavailable, "kernel transaction reconciliation failed", errors.Join(err, rollbackErr, failSafeErr))
				return
			}
		}
		apiError(w, http.StatusInternalServerError, "signed policy persistence failed", err)
		return
	}
	host.AddEvent(state.Event{Severity: "high", Kind: "block.added", Source: "operator", Message: "Signed block rule activated", Target: b.Target})
	writeJSON(w, http.StatusCreated, b)
}

// HandleDeleteBlock serves DELETE /api/v1/blocks/{id}.
func HandleDeleteBlock(host DefenseHost, w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		apiError(w, http.StatusBadRequest, "missing rule id", nil)
		return
	}
	b, ok := host.BlockByID(id)
	if !ok {
		http.NotFound(w, r)
		return
	}
	expected := "REMOVE BLOCK " + b.Target
	if _, ok := host.RequireRemovalConfirmation(w, r, expected); !ok {
		return
	}
	b, ok = host.RemoveBlockByID(id)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if b.Enforced {
		if err := host.CoreDeleteContainment(b.Target); err != nil {
			host.RestoreBlock(b)
			apiError(w, http.StatusServiceUnavailable, "kernel core rejected rule removal", err)
			return
		}
	}
	if err := host.PersistPolicy(); err != nil {
		host.RestoreBlock(b)
		if b.Enforced {
			if rollbackErr := host.CoreAddContainment(b.Target); rollbackErr != nil {
				host.AddEvent(state.Event{Severity: "critical", Kind: "policy.rollback_failed", Source: "policy", Message: "Kernel rollback failed after signed policy persistence error", Target: b.Target})
				failSafeErr := host.FailSafe("block deletion policy rollback failed")
				apiError(w, http.StatusServiceUnavailable, "kernel transaction reconciliation failed", errors.Join(err, rollbackErr, failSafeErr))
				return
			}
		}
		apiError(w, http.StatusInternalServerError, "signed policy persistence failed", err)
		return
	}
	host.ResetTargetTracking(b.Target, time.Now().UTC())
	token, undoErr := host.NewUndoToken(UndoEntry{Kind: "block", Block: b})
	if undoErr != nil {
		log.Printf("block removal undo unavailable: %v", undoErr)
	}
	host.AddEvent(state.Event{Severity: "info", Kind: "block.removed", Source: "operator", Message: "Signed block rule removed; Kinetic tracking reset and short-lived server-side undo available", Target: b.Target})
	writeJSON(w, http.StatusOK, map[string]any{
		"removed": b, "undo_token": token, "undo_expires_seconds": int(UndoEntryTTL.Seconds()),
	})
}

// HandlePolicyStatus serves GET /api/v1/policy.
func HandlePolicyStatus(host DefenseHost, w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, host.PolicyStatusPayload())
}

// HandleReleaseStatus serves GET /api/v1/release.
func HandleReleaseStatus(host DefenseHost, w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, host.ReleaseStatus())
}

// HandleReleaseReadiness serves GET /api/v1/release/readiness.
func HandleReleaseReadiness(host DefenseHost, w http.ResponseWriter, r *http.Request) {
	readiness, err := host.ReleaseReadiness(r.URL.Query().Get("target"))
	if err != nil {
		apiFault(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, readiness)
}

// HandleL7Findings serves GET /api/v1/l7/findings.
func HandleL7Findings(host DefenseHost, w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= 200 {
			limit = parsed
		}
	}
	incidents, l7Status := host.L7FindingsSource()
	items := make([]L7FindingItem, 0, limit)
	for i := 0; i < len(incidents) && len(items) < limit; i++ {
		inc := incidents[i]
		if inc.RequestID != "" || inc.HTTPHost != "" || strings.HasPrefix(inc.Decision, "deny-http") {
			conf := 95
			if len(inc.AttackStory) > 0 && inc.AttackStory[0].Confidence > 0 {
				conf = inc.AttackStory[0].Confidence
			}
			items = append(items, L7FindingItem{
				ID: inc.ID, Time: inc.Time, Severity: inc.Severity, Score: inc.Score, Confidence: conf,
				RequestID: inc.RequestID, Method: inc.HTTPMethod, Host: inc.HTTPHost, Path: inc.HTTPPath,
				RemoteIP: inc.Remote, RuleIDs: inc.RuleIDs, Categories: inc.Categories, Summary: inc.Summary,
				Decision: inc.Decision, Action: inc.Action, Outcome: inc.Outcome, BodySHA256: inc.BodySHA256,
				Story: inc.AttackStory,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": items, "total": len(items), "status": l7Status})
}

// HandleReleaseTransition serves POST /api/v1/release/transition.
func HandleReleaseTransition(host DefenseHost, w http.ResponseWriter, r *http.Request) {
	var in struct {
		Target       string `json:"target"`
		Confirmation string `json:"confirmation"`
		Reason       string `json:"reason"`
	}
	if err := decodeStrictJSON(w, r, 8<<10, &in); err != nil {
		apiError(w, http.StatusBadRequest, "invalid release transition request", err)
		return
	}
	status, err := host.ReleaseTransition(in.Target, in.Confirmation, in.Reason)
	if err != nil {
		apiError(w, http.StatusConflict, "release gate rejected transition", err)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

// HandleReleaseEmergencyStop serves POST /api/v1/release/emergency-stop.
func HandleReleaseEmergencyStop(host DefenseHost, w http.ResponseWriter, r *http.Request) {
	var in struct {
		Reason string `json:"reason"`
	}
	if err := decodeStrictJSON(w, r, 8<<10, &in); err != nil {
		apiError(w, http.StatusBadRequest, "invalid emergency stop request", err)
		return
	}
	status, err := host.ReleaseEmergencyStop(in.Reason)
	if err != nil {
		apiError(w, http.StatusInternalServerError, "emergency stop failed", err)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

// HandleReleaseEmergencyStopClear serves POST /api/v1/release/emergency-stop/clear.
func HandleReleaseEmergencyStopClear(host DefenseHost, w http.ResponseWriter, r *http.Request) {
	var in struct {
		Confirmation string `json:"confirmation"`
		Reason       string `json:"reason"`
	}
	if err := decodeStrictJSON(w, r, 8<<10, &in); err != nil {
		apiError(w, http.StatusBadRequest, "invalid emergency-stop clear request", err)
		return
	}
	status, err := host.ReleaseClearEmergencyStop(in.Confirmation, in.Reason)
	if err != nil {
		apiError(w, http.StatusConflict, "emergency stop could not be cleared", err)
		return
	}
	writeJSON(w, http.StatusOK, status)
}
