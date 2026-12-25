// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/guardian"
)

var guardianClientIDRE = regexp.MustCompile(`^[0-9a-f]{16}$`)

func (s *APIServer) ensureGuardian() (*guardian.Manager, error) {
	s.guardianMu.Lock()
	defer s.guardianMu.Unlock()
	if s.guardian != nil {
		return s.guardian, nil
	}
	baseDir := "/var/lib/vgt/gedefense"
	if s.settings != nil && s.settings.Path() != "" {
		baseDir = filepath.Dir(s.settings.Path())
	} else if s.cfg.Runtime.SettingsFile != "" {
		baseDir = filepath.Dir(s.cfg.Runtime.SettingsFile)
	}
	guardianDir := filepath.Join(baseDir, "guardian")
	nodeID := strings.TrimSpace(s.cfg.Node.Name)
	if nodeID == "" {
		nodeID = "gedefense-node"
	}
	mgr, err := guardian.NewManager(guardianDir, nodeID, version, s.guardianSnapshotMessage, func(severity, kind, message string) {
		if s.state != nil {
			s.state.AddEvent(Event{
				Time:     time.Now().UTC(),
				Severity: severity,
				Kind:     kind,
				Source:   "guardian",
				Message:  message,
			})
		}
	})
	if err != nil {
		return nil, err
	}
	s.guardian = mgr
	return mgr, nil
}

func (s *APIServer) guardianSnapshotMessage() guardian.Message {
	snap := s.clientSnapshot()
	in := situationInput{
		Now:  time.Now().UTC(),
		Snap: snap,
	}
	if s.xdr != nil {
		sb := s.xdr.StyxBeaconSnapshot()
		in.StyxFlows = sb.Flows
		in.StyxState = sb.SensorState
		in.StyxMode = s.xdr.StyxPolicyStatus().Mode
		in.StyxTelemetry = s.xdr.StyxFlowMetrics()
		in.CredentialGuard = s.xdr.CredentialGuardReport()
	}
	if s.v61 != nil && s.v61.webExposure != nil {
		rep := s.v61.webExposure.Snapshot()
		in.ExposureServers = rep.Summary.Servers
		in.ExposureCVEs = rep.Summary.AffectedCVEs
	}
	sit := buildOverviewSituation(in)
	openCrit := 0
	cutoff := time.Now().UTC().Add(-15 * time.Minute)
	for _, inc := range snap.Incidents {
		if inc.Time.Before(cutoff) {
			continue
		}
		if strings.EqualFold(inc.Severity, "critical") && !incidentBlocked(inc.Decision, inc.Action) && !inc.Acknowledged {
			openCrit++
		}
	}
	modulesActive := 0
	for _, layer := range sit.Layers {
		if layer.State == "active" {
			modulesActive++
		}
	}
	return guardian.Message{
		Level:           sit.Level,
		Phase:           snap.Release.Phase,
		ProtectionLevel: snap.Protection.Level,
		ModulesActive:   modulesActive,
		ModulesTotal:    len(sit.Layers),
		Blocked24h:      sit.Metrics.Blocked24h,
		ActiveBans:      sit.Metrics.ActiveBans,
		OpenCritical:    openCrit,
		Summary:         sit.Headline,
	}
}

func guardianRejectCrossSite(w http.ResponseWriter, r *http.Request) bool {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "cross-site request rejected"})
		return true
	}
	return false
}

func setGuardianSensitiveHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
	h.Set("Pragma", "no-cache")
	h.Set("Expires", "0")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

func (s *APIServer) guardianStatus(w http.ResponseWriter, r *http.Request) {
	setGuardianSensitiveHeaders(w)
	mgr, err := s.ensureGuardian()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "guardian unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, mgr.Status())
}

func (s *APIServer) guardianUpdateConfig(w http.ResponseWriter, r *http.Request) {
	setGuardianSensitiveHeaders(w)
	if guardianRejectCrossSite(w, r) {
		return
	}
	var body struct {
		Enabled            bool   `json:"enabled"`
		ListenAddr         string `json:"listen_addr"`
		AdvertisedEndpoint string `json:"advertised_endpoint"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid guardian configuration body"})
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unexpected trailing data"})
		return
	}
	mgr, err := s.ensureGuardian()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "guardian unavailable"})
		return
	}
	status, err := mgr.UpdateConfig(guardian.Config{
		Enabled:            body.Enabled,
		ListenAddr:         body.ListenAddr,
		AdvertisedEndpoint: body.AdvertisedEndpoint,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *APIServer) guardianStartPairing(w http.ResponseWriter, r *http.Request) {
	setGuardianSensitiveHeaders(w)
	if guardianRejectCrossSite(w, r) {
		return
	}
	mgr, err := s.ensureGuardian()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "guardian unavailable"})
		return
	}
	offer, err := mgr.StartPairing()
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, offer)
}

// guardianDownloadPairing serves the pairing file strictly as a CSRF-protected,
// replay-protected, no-store POST attachment download (never via GET query params).
func (s *APIServer) guardianDownloadPairing(w http.ResponseWriter, r *http.Request) {
	setGuardianSensitiveHeaders(w)
	if guardianRejectCrossSite(w, r) {
		return
	}
	mgr, err := s.ensureGuardian()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "guardian unavailable"})
		return
	}
	filename, body, err := mgr.ActivePairDocumentBytes(false)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	safeName := guardian.SafePairFilename(strings.TrimSuffix(strings.TrimPrefix(filename, "guardian-pair-"), ".vgtg.json"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+safeName+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *APIServer) guardianCancelPairing(w http.ResponseWriter, r *http.Request) {
	setGuardianSensitiveHeaders(w)
	if guardianRejectCrossSite(w, r) {
		return
	}
	mgr, err := s.ensureGuardian()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "guardian unavailable"})
		return
	}
	mgr.CancelPairing()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": mgr.Status()})
}

func (s *APIServer) guardianRevokeClient(w http.ResponseWriter, r *http.Request) {
	setGuardianSensitiveHeaders(w)
	if guardianRejectCrossSite(w, r) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !guardianClientIDRE.MatchString(id) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid guardian client id"})
		return
	}
	mgr, err := s.ensureGuardian()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "guardian unavailable"})
		return
	}
	if err := mgr.RevokeClient(id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": mgr.Status()})
}
