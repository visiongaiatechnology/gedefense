// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/compliance"
	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

const (
	ComplianceIncidentCandidateLimit = 50
	ComplianceIncidentReportBodyMax  = 8 << 10
	ComplianceEvidenceDedupeWindow   = 60 * time.Second
	ComplianceExportDedupeTarget     = "compliance.exported"
)

// ComplianceIncidentCandidate projects one potentially reportable incident with NIS2 deadlines.
type ComplianceIncidentCandidate struct {
	ID           string                         `json:"id"`
	Kind         string                         `json:"kind"`
	Title        string                         `json:"title"`
	Severity     string                         `json:"severity"`
	FirstSeen    time.Time                      `json:"first_seen"`
	Acknowledged bool                           `json:"acknowledged"`
	EvidenceRoot string                         `json:"evidence_root,omitempty"`
	Deadlines    []compliance.ReportingDeadline `json:"deadlines"`
}

// ComplianceIncidentsResponse is the wire shape for GET /api/v1/compliance/incidents.
type ComplianceIncidentsResponse struct {
	Schema      string                        `json:"schema"`
	GeneratedAt time.Time                     `json:"generated_at"`
	ScopeBanner string                        `json:"scope_banner"`
	Candidates  []ComplianceIncidentCandidate `json:"candidates"`
	Total       int                           `json:"total"`
	HumanReview []string                      `json:"human_review_required"`
}

// NormalizeComplianceFramework maps query aliases to canonical framework IDs.
func NormalizeComplianceFramework(value string) (string, bool) {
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

// ComplianceIncidentIsReportable decides whether an XDR incident matches reporting heuristics.
func ComplianceIncidentIsReportable(incident state.XDRIncident) bool {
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

// ComplianceDeadline formats one legal reporting deadline relative to now.
func ComplianceDeadline(stage, basis string, due, now time.Time) compliance.ReportingDeadline {
	remaining := due.Sub(now)
	overdue := remaining < 0
	label := remaining.Round(time.Minute).String()
	if overdue {
		label = "OVERDUE " + (-remaining).Round(time.Minute).String()
	}
	return compliance.ReportingDeadline{Stage: stage, LegalBasis: basis, DueAt: due.UTC(), Remaining: label, Overdue: overdue}
}

// ComplianceDeadlineSet returns the standard 24h / 72h / 30d NIS2/BSIG deadlines.
func ComplianceDeadlineSet(firstSeen, now time.Time) []compliance.ReportingDeadline {
	return []compliance.ReportingDeadline{
		ComplianceDeadline("24h Frühwarnung (Early Warning)", "§ 32 Abs. 1 BSIG / Art. 23(4)(a) NIS2", firstSeen.Add(24*time.Hour), now),
		ComplianceDeadline("72h Vorfallsbewertung (Incident Notification)", "§ 32 Abs. 1 BSIG / Art. 23(4)(b) NIS2", firstSeen.Add(72*time.Hour), now),
		ComplianceDeadline("30d Abschlussbericht (Final Report)", "§ 32 Abs. 1 BSIG / Art. 23(4)(d) NIS2", firstSeen.Add(30*24*time.Hour), now),
	}
}

// ComplianceEvidenceDeduper bounds repeated observer GET audit writes (FIND-007).
type ComplianceEvidenceDeduper struct {
	mu     sync.Mutex
	seen   map[string]time.Time
	window time.Duration
}

// NewComplianceEvidenceDeduper creates a bounded dedupe table.
func NewComplianceEvidenceDeduper(window time.Duration) *ComplianceEvidenceDeduper {
	if window <= 0 {
		window = ComplianceEvidenceDedupeWindow
	}
	return &ComplianceEvidenceDeduper{seen: make(map[string]time.Time), window: window}
}

// Allow reports whether (kind, target) may emit an audit record at now.
func (d *ComplianceEvidenceDeduper) Allow(kind, target string, now time.Time) bool {
	if d == nil {
		return true
	}
	return AllowComplianceEvidenceDedupe(&d.mu, &d.seen, d.window, kind, target, now)
}

// AllowComplianceEvidenceDedupe applies the bounded cooldown rule to caller-owned state.
func AllowComplianceEvidenceDedupe(mu *sync.Mutex, seen *map[string]time.Time, window time.Duration, kind, target string, now time.Time) bool {
	key := compliance.BoundedText(kind, 80) + "\x00" + compliance.BoundedText(target, 256)
	mu.Lock()
	defer mu.Unlock()
	if *seen == nil {
		*seen = make(map[string]time.Time)
	}
	for entryKey, seenAt := range *seen {
		if now.Sub(seenAt) >= window {
			delete(*seen, entryKey)
		}
	}
	if seenAt, ok := (*seen)[key]; ok && now.Sub(seenAt) < window {
		return false
	}
	if len(*seen) >= 256 {
		var oldestKey string
		var oldest time.Time
		for entryKey, seenAt := range *seen {
			if oldestKey == "" || seenAt.Before(oldest) {
				oldestKey, oldest = entryKey, seenAt
			}
		}
		delete(*seen, oldestKey)
	}
	(*seen)[key] = now
	return true
}

// ComplianceHost is the narrow Layer-4 port for compliance HTTP handlers.
type ComplianceHost interface {
	EvaluateStatus(framework string) any
	Incidents() []state.XDRIncident
	BuildIncidentNotice(incidentID, caseID, title string) (any, error)
	ErrIncidentUnknown() error
	BuildDossier() (compliance.DossierEnvelope, error)
	RecordEvidence(rec evidence.Record)
	AllowExportEvidence(kind, target string, now time.Time) bool
}

func recordComplianceEvidence(host ComplianceHost, kind, message, target string, r *http.Request) {
	if host == nil {
		return
	}
	requestID := ""
	if r != nil {
		requestID = compliance.BoundedText(r.Header.Get("X-VGT-Request-ID"), 64)
	}
	host.RecordEvidence(evidence.Record{
		Severity: "medium", Kind: compliance.BoundedText(kind, 80), Source: "compliance",
		Message: compliance.BoundedText(message, 240), Target: compliance.BoundedText(target, 256), RequestID: requestID,
	})
}

// HandleComplianceStatus serves GET /api/v1/compliance/status.
func HandleComplianceStatus(host ComplianceHost, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePublicError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	framework, ok := NormalizeComplianceFramework(r.URL.Query().Get("framework"))
	if !ok {
		apiError(w, http.StatusBadRequest, "unsupported compliance framework", nil)
		return
	}
	response := host.EvaluateStatus(framework)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, response)
}

// HandleComplianceIncidents serves GET /api/v1/compliance/incidents.
func HandleComplianceIncidents(host ComplianceHost, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePublicError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	now := time.Now().UTC()
	response := ComplianceIncidentsResponse{
		Schema: compliance.StatusSchema, GeneratedAt: now, ScopeBanner: compliance.ScopeBanner,
		Candidates: make([]ComplianceIncidentCandidate, 0, 16),
		HumanReview: []string{
			"Die Liste ist eine technische Projektion; die Meldepflicht und die rechtliche Bewertung obliegen dem Betreiber.",
			"24-h/72-h/30-d-Fristen laufen ab dem ersten Beobachtungszeitpunkt (t0) im System und sind menschlich zu verifizieren.",
		},
	}
	for _, incident := range host.Incidents() {
		if len(response.Candidates) >= ComplianceIncidentCandidateLimit {
			break
		}
		if !ComplianceIncidentIsReportable(incident) {
			continue
		}
		candidate := ComplianceIncidentCandidate{
			ID: incident.ID, Kind: "incident", Title: compliance.BoundedText(incident.Summary, 200),
			Severity: incident.Severity, FirstSeen: incident.Time, Acknowledged: incident.Acknowledged,
			EvidenceRoot: incident.EvidenceRoot,
		}
		candidate.Deadlines = ComplianceDeadlineSet(incident.Time, now)
		response.Candidates = append(response.Candidates, candidate)
	}
	response.Total = len(response.Candidates)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, response)
}

// HandleComplianceIncidentReport serves POST /api/v1/compliance/incidents/report.
func HandleComplianceIncidentReport(host ComplianceHost, w http.ResponseWriter, r *http.Request) {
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
	if err := decodeStrictJSON(w, r, ComplianceIncidentReportBodyMax, &request); err != nil {
		apiError(w, http.StatusBadRequest, "invalid compliance incident request", err)
		return
	}
	request.IncidentID = strings.TrimSpace(request.IncidentID)
	request.CaseID = strings.TrimSpace(request.CaseID)
	if request.IncidentID == "" && request.CaseID == "" {
		apiError(w, http.StatusBadRequest, "incident_id or case_id is required", nil)
		return
	}
	notice, err := host.BuildIncidentNotice(request.IncidentID, request.CaseID, request.Title)
	if err != nil {
		if unknown := host.ErrIncidentUnknown(); unknown != nil && errors.Is(err, unknown) {
			apiError(w, http.StatusNotFound, "no matching incident or case", nil)
			return
		}
		apiError(w, http.StatusConflict, "the incident report could not be generated", err)
		return
	}
	recordComplianceEvidence(host, "compliance.incident_report.generated", "Compliance reporting aid generated for an incident/case (no report was sent)", request.IncidentID+" "+request.CaseID, r)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, notice)
}

// HandleComplianceExport serves GET /api/v1/compliance/export.
func HandleComplianceExport(host ComplianceHost, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writePublicError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	envelope, err := host.BuildDossier()
	if err != nil {
		apiError(w, http.StatusServiceUnavailable, "compliance dossier could not be generated", err)
		return
	}
	encoded, err := json.Marshal(envelope)
	if err != nil || len(encoded) > compliance.MaxExportBytes {
		apiError(w, http.StatusInternalServerError, "compliance dossier exceeds the export bound", err)
		return
	}
	if host.AllowExportEvidence("compliance.exported", ComplianceExportDedupeTarget, time.Now()) {
		recordComplianceEvidence(host, "compliance.exported", "Signed compliance auditor dossier exported", ComplianceExportDedupeTarget, r)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"gedefense-compliance-dossier-%s.json\"", envelope.GeneratedAt.Format("20060102T150405Z")))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encoded)
}
