// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/integrity"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// IntegrityHost is the narrow Layer-4 port for FIM, package integrity and startup status handlers.
type IntegrityHost interface {
	HasFIM() bool
	FIMStatus() integrity.FIMStatus
	FIMScan() (integrity.FIMScanSummary, error)
	FIMCreateBaseline() (integrity.FIMStatus, error)
	RebaselineScopeRelease() string
	RebaselineConfirmPhrase() string
	HasReleaseController() bool
	RebaselineAuthorization() integrity.FIMRebaselineAuthorization
	FIMRebaselineRelease(auth integrity.FIMRebaselineAuthorization, reason string) (integrity.FIMRebaselineResult, error)
	AcceptTitanPaths(paths []string, reason string) (any, int, int, int, error)
	StartupStatus() (any, bool)
	PackageIntegrityStatus() integrity.PackageIntegrityStatus
	StartPackageIntegrity(onDone func(integrity.PackageIntegrityStatus)) error
	AddEvent(ev state.Event)
}

// HandleFIMStatus serves GET /api/v1/fim/status.
func HandleFIMStatus(host IntegrityHost, w http.ResponseWriter, _ *http.Request) {
	if host == nil || !host.HasFIM() {
		apiError(w, http.StatusServiceUnavailable, "file integrity monitoring unavailable", nil)
		return
	}
	writeJSON(w, http.StatusOK, host.FIMStatus())
}

// HandleFIMScan serves POST /api/v1/fim/scan.
func HandleFIMScan(host IntegrityHost, w http.ResponseWriter, _ *http.Request) {
	if host == nil || !host.HasFIM() {
		apiError(w, http.StatusServiceUnavailable, "file integrity monitoring unavailable", nil)
		return
	}
	summary, err := host.FIMScan()
	if err != nil {
		apiError(w, http.StatusConflict, "file integrity scan rejected", err)
		return
	}
	severity := "info"
	kind := "fim.verified"
	if summary.Tampered > 0 || summary.Missing > 0 || summary.New > 0 || summary.Errors > 0 {
		severity = "critical"
		kind = "fim.deviation"
	}
	host.AddEvent(state.Event{
		Severity: severity, Kind: kind, Source: "operator",
		Message: fmt.Sprintf(
			"Manual FIM scan: verified=%d tampered=%d missing=%d new=%d errors=%d",
			summary.Verified, summary.Tampered, summary.Missing, summary.New, summary.Errors,
		),
	})
	writeJSON(w, http.StatusOK, summary)
}

// HandleStartupStatus serves GET /api/v1/startup.
func HandleStartupStatus(host IntegrityHost, w http.ResponseWriter, _ *http.Request) {
	if host == nil {
		apiError(w, http.StatusServiceUnavailable, "startup self-check has not published a report yet", nil)
		return
	}
	status, ok := host.StartupStatus()
	if !ok {
		apiError(w, http.StatusServiceUnavailable, "startup self-check has not published a report yet", nil)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

// HandleFIMBaseline serves POST /api/v1/fim/baseline.
func HandleFIMBaseline(host IntegrityHost, w http.ResponseWriter, r *http.Request) {
	if host == nil || !host.HasFIM() {
		apiError(w, http.StatusServiceUnavailable, "file integrity monitoring unavailable", nil)
		return
	}
	if r.ContentLength == 0 {
		status, err := host.FIMCreateBaseline()
		if err != nil {
			apiError(w, http.StatusConflict, "file integrity baseline rejected", err)
			return
		}
		host.AddEvent(state.Event{
			Severity: "high", Kind: "fim.baseline_created", Source: "operator",
			Message: fmt.Sprintf(
				"Encrypted FIM baseline generation %d committed for %d protected files",
				status.Generation, status.BaselineCount,
			),
		})
		writeJSON(w, http.StatusOK, status)
		return
	}
	var request struct {
		Scope   string `json:"scope"`
		Reason  string `json:"reason"`
		Confirm string `json:"confirm"`
	}
	if err := decodeStrictJSON(w, r, 8<<10, &request); err != nil {
		apiError(w, http.StatusBadRequest, "invalid file integrity baseline request", err)
		return
	}
	if strings.TrimSpace(request.Scope) != host.RebaselineScopeRelease() {
		writePublicError(w, http.StatusBadRequest, "unsupported file integrity baseline scope")
		return
	}
	if strings.TrimSpace(request.Confirm) != host.RebaselineConfirmPhrase() {
		writePublicError(w, http.StatusBadRequest, "confirmation required: "+host.RebaselineConfirmPhrase())
		return
	}
	if !host.HasReleaseController() {
		apiError(w, http.StatusServiceUnavailable, "release controller unavailable", nil)
		return
	}
	result, err := host.FIMRebaselineRelease(host.RebaselineAuthorization(), request.Reason)
	if err != nil {
		apiError(w, http.StatusConflict, "file integrity release rebaseline rejected", err)
		return
	}
	acceptance, approvedPaths, closedFindings, compromisedDeferred, acceptErr := host.AcceptTitanPaths(result.TitanCandidatePaths, request.Reason)
	if acceptErr != nil {
		log.Printf("titan baseline acceptance after FIM rebaseline: %v", acceptErr)
	}
	host.AddEvent(state.Event{
		Severity: "high", Kind: "fim.rebaseline.release", Source: "operator",
		Message: fmt.Sprintf("Authorized release rebaseline: %s; titan accepted=%d closed=%d deferred_compromised=%d",
			result.AuditSummary(), approvedPaths, closedFindings, compromisedDeferred),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "rebaselined",
		"fim":    result,
		"titan":  acceptance,
	})
}

// HandlePackageIntegrityStatus serves GET /api/v1/packages/integrity.
func HandlePackageIntegrityStatus(host IntegrityHost, w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, host.PackageIntegrityStatus())
}

// HandlePackageIntegrityScan serves POST /api/v1/packages/integrity/scan.
func HandlePackageIntegrityScan(host IntegrityHost, w http.ResponseWriter, _ *http.Request) {
	err := host.StartPackageIntegrity(func(status integrity.PackageIntegrityStatus) {
		severity := "info"
		kind := "package_integrity.verified"
		message := fmt.Sprintf("Pacman package integrity verified: packages=%d files=%d verified=%d", status.Packages, status.Files, status.Verified)
		if status.Modified > 0 || status.Missing > 0 || status.Errors > 0 {
			severity = "critical"
			kind = "package_integrity.deviation"
			message = fmt.Sprintf(
				"Pacman package integrity deviation: modified=%d missing=%d errors=%d",
				status.Modified, status.Missing, status.Errors,
			)
		}
		host.AddEvent(state.Event{Severity: severity, Kind: kind, Source: "package-integrity", Message: message})
	})
	if err != nil {
		apiError(w, http.StatusConflict, "package integrity scan rejected", err)
		return
	}
	writeJSON(w, http.StatusAccepted, host.PackageIntegrityStatus())
}
