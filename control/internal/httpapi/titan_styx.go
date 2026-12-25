// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"net/http"
	"strconv"

	"github.com/visiongaiatechnology/gedefense/control/internal/styx"
)

// TitanStyxHost is the narrow Layer-4 port for boot-trust, StyX and Titan exec HTTP handlers.
type TitanStyxHost interface {
	BootTrustReport() any
	HasStyx() bool
	StyxStats() (drops, metadataHits uint64)
	StyxRules() []styx.EgressRule
	AddStyxRule(rule styx.EgressRule) error
	StyxKernelStatus() any
	StyxBeacons() any
	TitanExecStatusReport() any
	TitanExecDefaultLimit() int
	TitanExecEventsReport(limit int) any
}

// HandleBootTrustStatus serves GET /api/v1/boot-trust.
func HandleBootTrustStatus(host TitanStyxHost, w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, host.BootTrustReport())
}

// HandleStyxRules serves GET /api/v1/styx/rules.
func HandleStyxRules(host TitanStyxHost, w http.ResponseWriter, _ *http.Request) {
	if host == nil || !host.HasStyx() {
		writeJSON(w, http.StatusOK, map[string]any{"rules": []styx.EgressRule{}, "drops": 0, "metadata_hits": 0})
		return
	}
	drops, hits := host.StyxStats()
	writeJSON(w, http.StatusOK, map[string]any{
		"rules":         host.StyxRules(),
		"drops":         drops,
		"metadata_hits": hits,
	})
}

// HandleAddStyxRule serves POST /api/v1/styx/rules.
func HandleAddStyxRule(host TitanStyxHost, w http.ResponseWriter, r *http.Request) {
	if host == nil || !host.HasStyx() {
		apiError(w, http.StatusServiceUnavailable, "styx engine offline", nil)
		return
	}
	var rule styx.EgressRule
	if err := decodeStrictJSON(w, r, 64*1024, &rule); err != nil {
		apiError(w, http.StatusBadRequest, "invalid rule payload", err)
		return
	}
	if err := host.AddStyxRule(rule); err != nil {
		apiFault(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "rule": rule})
}

// HandleStyxKernelStatus serves GET /api/v1/styx/status.
func HandleStyxKernelStatus(host TitanStyxHost, w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, host.StyxKernelStatus())
}

// HandleStyxBeacons serves GET /api/v1/styx/beacons.
func HandleStyxBeacons(host TitanStyxHost, w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, host.StyxBeacons())
}

// HandleTitanExecStatus serves GET /api/v1/titan/exec/status.
func HandleTitanExecStatus(host TitanStyxHost, w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, host.TitanExecStatusReport())
}

// HandleTitanExecEvents serves GET /api/v1/titan/exec/events?limit=N.
func HandleTitanExecEvents(host TitanStyxHost, w http.ResponseWriter, r *http.Request) {
	limit := host.TitanExecDefaultLimit()
	if raw := r.URL.Query().Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 {
			writePublicError(w, http.StatusBadRequest, "limit must be a positive integer")
			return
		}
		limit = value
	}
	writeJSON(w, http.StatusOK, host.TitanExecEventsReport(limit))
}
