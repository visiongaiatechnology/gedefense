// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// V6.4.1 AP B: signed audit dossier and § 32 BSIG / Art. 23 NIS2 incident
// reporting aid. The generator is deterministic, secret-free and bounded; it
// reuses the evidence/audit Ed25519 key so an auditor can verify the export
// offline against the known public-key fingerprint.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"
)

var errComplianceIncidentUnknown = errors.New("incident or case not found for the reporting aid")

func complianceHumanReviewObligations() []complianceObligation {
	return []complianceObligation{
		{Reference: "§ 38 BSIG", Obligation: "Billigungs-, Überwachungs- und Schulungspflicht der Geschäftsleitung", Owner: "Betreiber / Geschäftsleitung"},
		{Reference: "Art. 21(2) NIS2 / § 30 BSIG", Obligation: "Organisatorische Risiko-, Lieferketten-, Schulungs- und Notfallprozesse", Owner: "Betreiber / ISMS"},
		{Reference: "§ 32 BSIG / Art. 23 NIS2", Obligation: "Meldung an BSI/CSIRT: 24 h Frühwarnung, 72 h Vorfallsbewertung, 30 d Abschlussbericht; inhaltliche Richtigkeit und grenzüberschreitende Relevanz", Owner: "Betreiber (Mensch prüft und sendet)"},
		{Reference: "ISO/IEC 27001:2022", Obligation: "ISMS-Zertifizierung des Managementsystems, nicht des Produkts", Owner: "Betreiber / Zertifizierungsstelle"},
		{Reference: "BSIG-30-03", Obligation: "Externes, getestetes Offsite-Backup von Anwendungs-/Datenbankdaten und Restore-Übungen", Owner: "Betreiber"},
		{Reference: "BSIG-30-10", Obligation: "MFA/SSO vor dem Gateway oder organisatorisch gleichwertige Maßnahme", Owner: "Betreiber / Identity-Provider"},
	}
}

// signCompliancePayload signs SHA-256(payload) with the evidence/audit key. The
// payload bytes are the exact bytes a verifier receives, so the signature binds
// the document as exported and not a re-encoded variant of it.
func (s *APIServer) signCompliancePayload(payload []byte) (fingerprint, digest, signature string, err error) {
	if s == nil || s.state == nil || s.state.EvidenceLedger() == nil {
		return "", "", "", errors.New("audit signing key is unavailable")
	}
	ledger := s.state.EvidenceLedger()
	signer := ledger.WitnessCheckpointSigner()
	if signer == nil {
		return "", "", "", errors.New("audit signing key is unavailable")
	}
	sum := sha256.Sum256(payload)
	raw, err := signer(sum[:])
	if err != nil {
		return "", "", "", err
	}
	fingerprint, err = ledger.PublicKeyFingerprint()
	if err != nil {
		return "", "", "", err
	}
	return fingerprint, hex.EncodeToString(sum[:]), base64.RawURLEncoding.EncodeToString(raw), nil
}

// buildComplianceDossier builds and signs the auditor export.
func (s *APIServer) buildComplianceDossier() (complianceDossierEnvelope, error) {
	if s == nil || s.state == nil {
		return complianceDossierEnvelope{}, errors.New("state unavailable")
	}
	facts := s.collectComplianceFacts()
	status := s.evaluateComplianceStatus("all")
	snap := s.state.Snapshot()
	ledger := s.state.EvidenceLedger()
	evidence := complianceEvidenceProjection{}
	if ledger != nil {
		ledgerStatus := ledger.Status()
		evidence = complianceEvidenceProjection{
			Healthy:              ledgerStatus.Healthy,
			VerifyScope:          ledgerStatus.VerifyScope,
			Records:              ledgerStatus.Records,
			HeadHash:             ledgerStatus.HeadHash,
			LedgerEpoch:          ledgerStatus.LedgerEpoch,
			PublicKeyFingerprint: ledgerStatus.PublicKeyFingerprint,
			WitnessConfigured:    snap.Witness != nil,
		}
	}
	payload := complianceDossier{
		Schema:      complianceDossierSchema,
		GeneratedAt: time.Now().UTC(),
		Version:     facts.Version,
		Host:        complianceHostIdentity{NodeName: snap.NodeName, Version: snap.Version},
		Matrix:      complianceResultsToInternal(status.Frameworks),
		Totals:      status.Totals,
		Evidence:    evidence,
		Posture: compliancePostureProjection{
			ProtectionLevel: facts.ProtectionLevel, Effective: facts.ProtectionEffective,
			Gaps: append([]string(nil), facts.ProtectionGaps...), AP0State: facts.AP0State,
			BPFFSOK: facts.AP0BPFFSOK, PinsOK: facts.AP0PinsOK, CanaryOK: facts.AP0CanaryOK,
			FIMHealth: facts.FIMHealth, BootStatus: facts.BootStatus,
			XDRDegraded: facts.XDRDegraded, XDRReason: facts.XDRReason,
		},
		Updates: complianceUpdateProjection{
			Current: facts.UpdaterCurrent, Previous: facts.UpdaterPrevious,
			WindowsSupported: true, RollbackSupported: true, ManifestAvailable: facts.ReleaseManifest,
		},
		SupplyChain: complianceSupplyChainProjection{
			PackageIntegrityAvailable: facts.PackageAvailable, PackageIntegritySupported: facts.PackageSupported,
			PackagesModified: facts.PackageModified, PackagesMissing: facts.PackageMissing,
			SBOMSHA256: facts.SBOMSHA256, ProvenanceSHA256: facts.ProvenanceSHA256,
			TUFLastFullSync: facts.TUFLastFullSync.UTC().Format(time.RFC3339),
		},
		Obligations: complianceHumanReviewObligations(),
		HumanReview: []string{
			"Auswirkung auf Dienstverfügbarkeit, betroffene Personen/Daten und grenzüberschreitende Relevanz sind vor dem Absenden menschlich zu bewerten.",
			"Die Meldung ist eine technische Vorlage; Absender, Meldeweg (BSI/CSIRT) und rechtliche Einordnung obliegen dem Betreiber.",
			"ORG_REQUIRED-Einträge sind Betreiberpflichten und werden durch dieses Dossier nicht erfüllt.",
			"Der Export enthält keine Token, privaten Schlüssel oder Roh-Payloads; Signatur gegen den bekannten Audit-Public-Key-Fingerprint prüfen.",
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return complianceDossierEnvelope{}, err
	}
	if len(raw) > complianceMaxExportBytes {
		return complianceDossierEnvelope{}, errors.New("compliance dossier exceeds the export bound")
	}
	fingerprint, digest, signature, err := s.signCompliancePayload(raw)
	if err != nil {
		return complianceDossierEnvelope{}, err
	}
	return complianceDossierEnvelope{
		Schema: complianceDossierSchema, Version: 1, GeneratedAt: payload.GeneratedAt,
		Payload: raw, PayloadSHA256: digest,
		SignatureAlgorithm:   "ed25519(evidence-audit-key)/sha256",
		PublicKeyFingerprint: fingerprint, Signature: signature,
	}, nil
}

// buildComplianceIncidentNotice projects an existing incident or case into the
// § 32 / Art. 23 reporting template. The notice computes the legal windows from
// the first observation and never claims that a report was sent.
func (s *APIServer) buildComplianceIncidentNotice(incidentID, caseID, title string) (complianceIncidentNotice, error) {
	if s == nil || s.state == nil {
		return complianceIncidentNotice{}, errors.New("state unavailable")
	}
	snap := s.state.Snapshot()
	now := time.Now().UTC()
	notice := complianceIncidentNotice{
		Schema: complianceIncidentReportSchema, GeneratedAt: now,
		IncidentID: incidentID, CaseID: caseID,
		HumanReview: []string{
			"Tatsächliche Betroffenheit, Schweregrad und Auswirkung auf Dienstverfügbarkeit menschlich prüfen.",
			"Grenzüberschreitende Relevanz und zuständige CSIRTs/Behörden verifizieren.",
			"Meldeweg (BSI/CSIRT) und Absender festlegen; das System versendet keine Meldung.",
			"Erstmeldung enthält ggf. noch unbekannte Ursachen; spätere Aktualisierungen innerhalb der 72-h/30-d-Fristen nachführen.",
		},
	}
	var firstSeen time.Time
	var timeline []complianceTimelineEntry
	var measures []string
	if incidentID != "" {
		found := false
		for _, incident := range snap.Incidents {
			if incident.ID != incidentID {
				continue
			}
			found = true
			firstSeen = incident.Time
			notice.Classification = fmt.Sprintf("%s; rules=%s; decision=%s", incident.Severity, joinBounded(incident.RuleIDs, 6), incident.Decision)
			notice.EvidenceRoot = incident.EvidenceRoot
			if title == "" {
				title = incident.Summary
			}
			if incident.Action != "" {
				measures = append(measures, "action="+incident.Action)
			}
			if incident.Outcome != "" {
				measures = append(measures, "outcome="+boundedComplianceText(incident.Outcome, 160))
			}
			timeline = append(timeline, complianceTimelineEntry{Time: incident.Time, Source: "xdr-incident", Summary: boundedComplianceText(incident.Summary, 160)})
			for _, node := range incident.AttackStory {
				if len(timeline) >= 24 {
					break
				}
				timeline = append(timeline, complianceTimelineEntry{Time: node.Timestamp, Source: "attack-story/" + boundedComplianceText(node.Sensor, 40), Summary: boundedComplianceText(node.EventType+" "+node.Actor, 160)})
			}
			for _, response := range snap.Blocks {
				if len(timeline) >= 24 {
					break
				}
				timeline = append(timeline, complianceTimelineEntry{Time: response.CreatedAt, Source: "block", Summary: boundedComplianceText(response.Target+" "+response.Reason, 160)})
			}
			break
		}
		if !found {
			if caseID == "" {
				return complianceIncidentNotice{}, errComplianceIncidentUnknown
			}
		}
	}
	if firstSeen.IsZero() && caseID != "" {
		cases := s.state.Cases().Status(200)
		for _, securityCase := range cases.Cases {
			if securityCase.ID != caseID {
				continue
			}
			firstSeen = securityCase.CreatedAt
			notice.Classification = fmt.Sprintf("%s; rules=%s; confidence=%s", securityCase.Severity, joinBounded(securityCase.RuleIDs, 6), securityCase.Confidence)
			if title == "" {
				title = securityCase.Title
			}
			measures = append(measures, securityCase.Recommended...)
			for _, observation := range securityCase.Observations {
				if len(timeline) >= 24 {
					break
				}
				timeline = append(timeline, complianceTimelineEntry{Time: observation.At, Source: "case/" + boundedComplianceText(observation.Source, 40), Summary: boundedComplianceText(observation.Message, 160)})
			}
			break
		}
	}
	if firstSeen.IsZero() {
		return complianceIncidentNotice{}, errComplianceIncidentUnknown
	}
	if title == "" {
		title = "Security incident"
	}
	notice.Title = boundedComplianceText(title, 200)
	if notice.Classification == "" {
		notice.Classification = "review required"
	}
	notice.FirstSeen = firstSeen
	notice.Deadlines = []complianceReportingDeadline{
		complianceDeadline("24h Frühwarnung (Early Warning)", "§ 32 Abs. 1 BSIG / Art. 23(4)(a) NIS2", firstSeen.Add(24*time.Hour), now),
		complianceDeadline("72h Vorfallsbewertung (Incident Notification)", "§ 32 Abs. 1 BSIG / Art. 23(4)(b) NIS2", firstSeen.Add(72*time.Hour), now),
		complianceDeadline("30d Abschlussbericht (Final Report)", "§ 32 Abs. 1 BSIG / Art. 23(4)(d) NIS2", firstSeen.Add(30*24*time.Hour), now),
	}
	sort.SliceStable(timeline, func(i, j int) bool { return timeline[i].Time.Before(timeline[j].Time) })
	if len(timeline) > 24 {
		timeline = timeline[:24]
	}
	notice.Timeline = timeline
	if len(measures) > 16 {
		measures = measures[:16]
	}
	notice.Measures = measures
	if ledger := s.state.EvidenceLedger(); ledger != nil {
		if head, err := ledger.Head(); err == nil {
			notice.EvidenceHead = head.HeadHash
		}
	}
	// V6.4.1 AP B: sign an explicit, canonical payload envelope and then embed the
	// signature metadata. The signed bytes are the notice with all envelope fields
	// cleared, so an auditor can reconstruct/hash the payload and verify it against
	// the named audit key fingerprint instead of guessing which struct fields were
	// covered by the signature.
	notice.Signature = ""
	notice.PublicKeyFingerprint = ""
	notice.PayloadSHA256 = ""
	notice.SignatureAlgorithm = ""
	if raw, err := complianceIncidentNoticePayload(notice); err == nil {
		if fingerprint, digest, signature, err := s.signCompliancePayload(raw); err == nil {
			notice.PublicKeyFingerprint = fingerprint
			notice.PayloadSHA256 = digest
			notice.SignatureAlgorithm = "ed25519(evidence-audit-key)/sha256"
			notice.Signature = signature
		}
	}
	return notice, nil
}

// complianceIncidentNoticePayload returns the exact canonical bytes covered by
// the incident-notice signature: the notice with every envelope/signature field
// cleared. The API returns those envelope fields separately, so a verifier can
// clear them the same way, re-marshal and compare payload_sha256.
func complianceIncidentNoticePayload(notice complianceIncidentNotice) ([]byte, error) {
	notice.Signature = ""
	notice.PublicKeyFingerprint = ""
	notice.PayloadSHA256 = ""
	notice.SignatureAlgorithm = ""
	return json.Marshal(notice)
}

func complianceDeadline(stage, basis string, due, now time.Time) complianceReportingDeadline {
	remaining := due.Sub(now)
	overdue := remaining < 0
	label := remaining.Round(time.Minute).String()
	if overdue {
		label = "OVERDUE " + (-remaining).Round(time.Minute).String()
	}
	return complianceReportingDeadline{Stage: stage, LegalBasis: basis, DueAt: due.UTC(), Remaining: label, Overdue: overdue}
}

func joinBounded(values []string, max int) string {
	if len(values) == 0 {
		return "none"
	}
	if len(values) > max {
		values = values[:max]
	}
	out := ""
	for index, value := range values {
		if index > 0 {
			out += ","
		}
		out += boundedComplianceText(value, 40)
	}
	return out
}
