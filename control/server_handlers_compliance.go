// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// V6.4.1 AP C: authenticated compliance routes. Read-only status/incidents/export
// are available to RoleObserver (ideal for an external auditor token); generating
// an incident-report draft requires RoleOperator. Nothing here mutates protection
// state or contacts the network.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	complianceIncidentCandidateLimit = 50
	complianceIncidentReportBodyMax  = 8 << 10
)

type complianceIncidentCandidate struct {
	ID           string                        `json:"id"`
	Kind         string                        `json:"kind"`
	Title        string                        `json:"title"`
	Severity     string                        `json:"severity"`
	FirstSeen    time.Time                     `json:"first_seen"`
	Acknowledged bool                          `json:"acknowledged"`
	EvidenceRoot string                        `json:"evidence_root,omitempty"`
	Deadlines    []complianceReportingDeadline `json:"deadlines"`
}

type complianceIncidentsResponse struct {
	Schema      string                        `json:"schema"`
	GeneratedAt time.Time                     `json:"generated_at"`
	ScopeBanner string                        `json:"scope_banner"`
	Candidates  []complianceIncidentCandidate `json:"candidates"`
	Total       int                           `json:"total"`
	HumanReview []string                      `json:"human_review_required"`
}

func normalizeComplianceFramework(value string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "all":
		return "all", true
	case "nis2", "nis2_bsig", "bsig":
		return "nis2_bsig", true
	case "iso27001", "iso":
		return "iso27001", true
	case "bsi", "bsi_grundschutz":
		return "bsi_grundschutz", true
	default:
		return "", false
	}
}

func (s *APIServer) complianceStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePublicError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	framework, ok := normalizeComplianceFramework(r.URL.Query().Get("framework"))
	if !ok {
		apiError(w, http.StatusBadRequest, "unsupported compliance framework", nil)
		return
	}
	response := s.evaluateComplianceStatus(framework)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, response)
}

func (s *APIServer) complianceIncidents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePublicError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	snap := s.state.Snapshot()
	now := time.Now().UTC()
	response := complianceIncidentsResponse{
		Schema: complianceStatusSchema, GeneratedAt: now, ScopeBanner: complianceScopeBanner,
		Candidates: make([]complianceIncidentCandidate, 0, 16),
		HumanReview: []string{
			"Die Liste ist eine technische Projektion; die Meldepflicht und die rechtliche Bewertung obliegen dem Betreiber.",
			"24-h/72-h/30-d-Fristen laufen ab dem ersten Beobachtungszeitpunkt (t0) im System und sind menschlich zu verifizieren.",
		},
	}
	for _, incident := range snap.Incidents {
		if len(response.Candidates) >= complianceIncidentCandidateLimit {
			break
		}
		if !complianceIncidentIsReportable(incident) {
			continue
		}
		deadline := complianceIncidentCandidate{
			ID: incident.ID, Kind: "incident", Title: boundedComplianceText(incident.Summary, 200),
			Severity: incident.Severity, FirstSeen: incident.Time, Acknowledged: incident.Acknowledged,
			EvidenceRoot: incident.EvidenceRoot,
		}
		deadline.Deadlines = complianceDeadlineSet(incident.Time, now)
		response.Candidates = append(response.Candidates, deadline)
	}
	response.Total = len(response.Candidates)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, response)
}

func complianceIncidentIsReportable(incident XDRIncident) bool {
	if strings.EqualFold(incident.Severity, "critical") {
		return true
	}
	for _, rule := range incident.RuleIDs {
		switch {
		case strings.HasPrefix(rule, "XDR.SELF_TAMPER"), strings.HasPrefix(rule, "XDR.RANSOM"),
			strings.Contains(rule, "EXFIL"), strings.Contains(rule, "BEACON"),
			strings.Contains(rule, "LPE"), strings.Contains(rule, "PERSISTENCE"):
			return true
		}
	}
	return false
}

func complianceDeadlineSet(firstSeen, now time.Time) []complianceReportingDeadline {
	return []complianceReportingDeadline{
		complianceDeadline("24h Frühwarnung (Early Warning)", "§ 32 Abs. 1 BSIG / Art. 23(4)(a) NIS2", firstSeen.Add(24*time.Hour), now),
		complianceDeadline("72h Vorfallsbewertung (Incident Notification)", "§ 32 Abs. 1 BSIG / Art. 23(4)(b) NIS2", firstSeen.Add(72*time.Hour), now),
		complianceDeadline("30d Abschlussbericht (Final Report)", "§ 32 Abs. 1 BSIG / Art. 23(4)(d) NIS2", firstSeen.Add(30*24*time.Hour), now),
	}
}

func (s *APIServer) complianceIncidentReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePublicError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if RoleFromRequest(r) < RoleOperator {
		apiError(w, http.StatusForbidden, "operator role required to generate an incident report", nil)
		return
	}
	var request struct {
		IncidentID string `json:"incident_id"`
		CaseID     string `json:"case_id"`
		Title      string `json:"title"`
	}
	if err := decodeStrictJSON(w, r, complianceIncidentReportBodyMax, &request); err != nil {
		apiError(w, http.StatusBadRequest, "invalid compliance incident request", err)
		return
	}
	request.IncidentID = strings.TrimSpace(request.IncidentID)
	request.CaseID = strings.TrimSpace(request.CaseID)
	if request.IncidentID == "" && request.CaseID == "" {
		apiError(w, http.StatusBadRequest, "incident_id or case_id is required", nil)
		return
	}
	notice, err := s.buildComplianceIncidentNotice(request.IncidentID, request.CaseID, request.Title)
	if err != nil {
		if err == errComplianceIncidentUnknown {
			apiError(w, http.StatusNotFound, "no matching incident or case", nil)
			return
		}
		apiError(w, http.StatusConflict, "the incident report could not be generated", err)
		return
	}
	s.recordComplianceEvidence("compliance.incident_report.generated", "Compliance reporting aid generated for an incident/case (no report was sent)", request.IncidentID+" "+request.CaseID, r)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, notice)
}

func (s *APIServer) complianceExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePublicError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	envelope, err := s.buildComplianceDossier()
	if err != nil {
		apiError(w, http.StatusServiceUnavailable, "compliance dossier could not be generated", err)
		return
	}
	encoded, err := json.Marshal(envelope)
	if err != nil || len(encoded) > complianceMaxExportBytes {
		apiError(w, http.StatusInternalServerError, "compliance dossier exceeds the export bound", err)
		return
	}
	// FIND-007: dedupe on a stable target key, not on the per-export payload
	// digest. The digest changes with every dossier (timestamp, chain state) and
	// would defeat the cooldown for an observer polling this GET.
	s.recordComplianceEvidenceOnce("compliance.exported", "Signed compliance auditor dossier exported", complianceExportDedupeTarget, r)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"gedefense-compliance-dossier-%s.json\"", envelope.GeneratedAt.Format("20060102T150405Z")))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encoded)
}

// complianceEvidenceDedupe bounds repeated observer GET audit writes: a client
// polling the export endpoint must not grow the ledger without limit (FIND-007).
const complianceEvidenceDedupeWindow = 60 * time.Second

// complianceExportDedupeTarget is the stable record target for the export
// cooldown. It must not contain a timestamp or payload digest: either changes on
// every call and would defeat the dedupe map (FIND-007).
const complianceExportDedupeTarget = "compliance.exported"

var (
	complianceEvidenceMu   sync.Mutex
	complianceEvidenceSeen = make(map[string]time.Time)
)

// recordComplianceEvidenceOnce suppresses an identical record (kind+target) seen
// within the cooldown window. The map is bounded and pruned on every call.
func (s *APIServer) recordComplianceEvidenceOnce(kind, message, target string, r *http.Request) {
	key := boundedComplianceText(kind, 80) + "\x00" + boundedComplianceText(target, 256)
	now := time.Now()
	complianceEvidenceMu.Lock()
	for entryKey, seen := range complianceEvidenceSeen {
		if now.Sub(seen) >= complianceEvidenceDedupeWindow {
			delete(complianceEvidenceSeen, entryKey)
		}
	}
	if seen, ok := complianceEvidenceSeen[key]; ok && now.Sub(seen) < complianceEvidenceDedupeWindow {
		complianceEvidenceMu.Unlock()
		return
	}
	if len(complianceEvidenceSeen) >= 256 {
		var oldestKey string
		var oldest time.Time
		for entryKey, seen := range complianceEvidenceSeen {
			if oldestKey == "" || seen.Before(oldest) {
				oldestKey, oldest = entryKey, seen
			}
		}
		delete(complianceEvidenceSeen, oldestKey)
	}
	complianceEvidenceSeen[key] = now
	complianceEvidenceMu.Unlock()
	s.recordComplianceEvidence(kind, message, target, r)
}

// recordComplianceEvidence writes an audit-trail entry without secrets. Failure
// to append evidence is logged by the ledger itself; the handler must still
// complete because the evidence write is not the export's content.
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
