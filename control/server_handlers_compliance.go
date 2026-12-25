// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// V6.4.1 AP C: authenticated compliance routes delegating to internal/httpapi.

import (
	"net/http"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/compliance"
	"github.com/visiongaiatechnology/gedefense/control/internal/httpapi"
)

const (
	complianceIncidentCandidateLimit = httpapi.ComplianceIncidentCandidateLimit
	complianceIncidentReportBodyMax  = httpapi.ComplianceIncidentReportBodyMax
	complianceEvidenceDedupeWindow   = httpapi.ComplianceEvidenceDedupeWindow
	complianceExportDedupeTarget     = httpapi.ComplianceExportDedupeTarget
)

type (
	complianceIncidentCandidate = httpapi.ComplianceIncidentCandidate
	complianceIncidentsResponse = httpapi.ComplianceIncidentsResponse
)

func normalizeComplianceFramework(value string) (string, bool) {
	return httpapi.NormalizeComplianceFramework(value)
}

func complianceIncidentIsReportable(incident XDRIncident) bool {
	return httpapi.ComplianceIncidentIsReportable(incident)
}

func complianceDeadlineSet(firstSeen, now time.Time) []complianceReportingDeadline {
	return httpapi.ComplianceDeadlineSet(firstSeen, now)
}

var (
	complianceEvidenceMu   sync.Mutex
	complianceEvidenceSeen = make(map[string]time.Time)
)

type apiComplianceHost struct{ s *APIServer }

func (h apiComplianceHost) EvaluateStatus(framework string) any {
	return h.s.evaluateComplianceStatus(framework)
}
func (h apiComplianceHost) Incidents() []XDRIncident { return h.s.state.Snapshot().Incidents }
func (h apiComplianceHost) BuildIncidentNotice(incidentID, caseID, title string) (any, error) {
	return h.s.buildComplianceIncidentNotice(incidentID, caseID, title)
}
func (h apiComplianceHost) ErrIncidentUnknown() error { return errComplianceIncidentUnknown }
func (h apiComplianceHost) BuildDossier() (compliance.DossierEnvelope, error) {
	return h.s.buildComplianceDossier()
}
func (h apiComplianceHost) RecordEvidence(rec EvidenceRecord) {
	if h.s == nil || h.s.state == nil {
		return
	}
	_ = h.s.state.RecordEvidence(rec)
}
func (h apiComplianceHost) AllowExportEvidence(kind, target string, now time.Time) bool {
	return httpapi.AllowComplianceEvidenceDedupe(&complianceEvidenceMu, &complianceEvidenceSeen, complianceEvidenceDedupeWindow, kind, target, now)
}

func (s *APIServer) complianceStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleComplianceStatus(apiComplianceHost{s: s}, w, r)
}

func (s *APIServer) complianceIncidents(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleComplianceIncidents(apiComplianceHost{s: s}, w, r)
}

func (s *APIServer) complianceIncidentReport(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleComplianceIncidentReport(apiComplianceHost{s: s}, w, r)
}

func (s *APIServer) complianceExport(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleComplianceExport(apiComplianceHost{s: s}, w, r)
}

func (s *APIServer) recordComplianceEvidenceOnce(kind, message, target string, r *http.Request) {
	if !httpapi.AllowComplianceEvidenceDedupe(&complianceEvidenceMu, &complianceEvidenceSeen, complianceEvidenceDedupeWindow, kind, target, time.Now()) {
		return
	}
	s.recordComplianceEvidence(kind, message, target, r)
}

func (s *APIServer) recordComplianceEvidence(kind, message, target string, r *http.Request) {
	if s == nil || s.state == nil {
		return
	}
	requestID := ""
	if r != nil {
		requestID = boundedComplianceText(r.Header.Get("X-VGT-Request-ID"), 64)
	}
	_ = s.state.RecordEvidence(EvidenceRecord{
		Severity: "medium", Kind: boundedComplianceText(kind, 80), Source: "compliance",
		Message: boundedComplianceText(message, 240), Target: boundedComplianceText(target, 256), RequestID: requestID,
	})
}
