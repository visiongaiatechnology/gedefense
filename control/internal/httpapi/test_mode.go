// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/testmode"
)

// TestModeWriteRequest is the JSON request body for POST /api/v1/test-mode.
type TestModeWriteRequest struct {
	Enabled             bool     `json:"enabled"`
	AllowedCIDRs        []string `json:"allowed_cidrs"`
	SuppressKineticBans bool     `json:"suppress_kinetic_bans"`
	SuppressXDRIPBans   bool     `json:"suppress_xdr_ip_bans"`
	ExpiresAt           string   `json:"expires_at"`
	TTLSeconds          int      `json:"ttl_seconds"`
	Reason              string   `json:"reason"`
}

// TestModeHost is the narrow Layer-4 dependency for the test-mode HTTP handlers.
type TestModeHost interface {
	HasSettings() bool
	HasState() bool
	ReconcileExpiry(now time.Time)
	Status(now time.Time) testmode.StatusView
	Update(tm *testmode.Settings) error
}

// HandleTestModeStatus serves GET /api/v1/test-mode.
func HandleTestModeStatus(host TestModeHost, w http.ResponseWriter, r *http.Request) {
	now := time.Now().UTC()
	if host == nil || !host.HasState() {
		writeJSON(w, http.StatusOK, testmode.StatusView{AllowedCIDRs: []string{}})
		return
	}
	host.ReconcileExpiry(now)
	writeJSON(w, http.StatusOK, host.Status(now))
}

// HandleTestModeEnable serves POST /api/v1/test-mode.
func HandleTestModeEnable(host TestModeHost, w http.ResponseWriter, r *http.Request) {
	if host == nil || !host.HasSettings() || !host.HasState() {
		apiError(w, http.StatusServiceUnavailable, "service unavailable", nil)
		return
	}
	var in TestModeWriteRequest
	if err := decodeStrictJSON(w, r, 32<<10, &in); err != nil {
		apiError(w, http.StatusBadRequest, "invalid request", err)
		return
	}
	now := time.Now().UTC()
	expiresRaw := strings.TrimSpace(in.ExpiresAt)
	if in.TTLSeconds < 0 {
		apiError(w, http.StatusBadRequest, "invalid request", errors.New("ttl_seconds must not be negative"))
		return
	}
	if expiresRaw != "" && in.TTLSeconds > 0 {
		apiError(w, http.StatusBadRequest, "invalid request", errors.New("specify either expires_at or ttl_seconds, not both"))
		return
	}
	if expiresRaw == "" {
		if in.TTLSeconds == 0 {
			apiError(w, http.StatusBadRequest, "invalid request", errors.New("test mode requires expires_at or ttl_seconds"))
			return
		}
		if time.Duration(in.TTLSeconds)*time.Second > testmode.MaxTTL {
			apiError(w, http.StatusBadRequest, "invalid request", errors.New("test mode TTL must not exceed 24h"))
			return
		}
		expiresRaw = now.Add(time.Duration(in.TTLSeconds) * time.Second).UTC().Format(time.RFC3339)
	}
	if !in.Enabled {
		apiError(w, http.StatusBadRequest, "invalid request", errors.New("test mode activation requires enabled=true; use DELETE to deactivate"))
		return
	}
	tm := &testmode.Settings{
		Enabled:             true,
		AllowedCIDRs:        append([]string(nil), in.AllowedCIDRs...),
		SuppressKineticBans: in.SuppressKineticBans,
		SuppressXDRIPBans:   in.SuppressXDRIPBans,
		ExpiresAt:           expiresRaw,
		Reason:              in.Reason,
	}
	if err := testmode.ValidateSettings(tm, now, false); err != nil {
		apiError(w, http.StatusBadRequest, "invalid request", err)
		return
	}
	if err := host.Update(tm); err != nil {
		apiError(w, http.StatusServiceUnavailable, "runtime settings apply failed and was rolled back", err)
		return
	}
	writeJSON(w, http.StatusOK, host.Status(time.Now().UTC()))
}

// HandleTestModeDisable serves DELETE /api/v1/test-mode.
func HandleTestModeDisable(host TestModeHost, w http.ResponseWriter, r *http.Request) {
	if host == nil || !host.HasSettings() || !host.HasState() {
		apiError(w, http.StatusServiceUnavailable, "service unavailable", nil)
		return
	}
	if err := host.Update(nil); err != nil {
		apiError(w, http.StatusServiceUnavailable, "runtime settings apply failed and was rolled back", err)
		return
	}
	writeJSON(w, http.StatusOK, host.Status(time.Now().UTC()))
}
