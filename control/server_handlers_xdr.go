// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// XDR, incident, case, evidence, forensics and airlock HTTP surface delegating to internal/httpapi.

import (
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/httpapi"
)

const evidenceVerifyCooldown = httpapi.EvidenceVerifyCooldown

type apiXDRHost struct{ s *APIServer }

func (h apiXDRHost) HasEvidenceLedger() bool {
	return h.s != nil && h.s.state != nil && h.s.state.EvidenceLedger() != nil
}
func (h apiXDRHost) EvidencePageBounds() (int, int) {
	pageDefault, pageCeiling := 100, 500
	if h.s.settings != nil {
		policy := effectiveIntegritySettings(h.s.settings.Get()).Evidence
		if policy.APIRecentDefault > 0 {
			pageDefault = policy.APIRecentDefault
		}
		if policy.APIRecentMax >= pageDefault {
			pageCeiling = policy.APIRecentMax
		}
	}
	return pageDefault, pageCeiling
}
func (h apiXDRHost) EvidenceStatus() any          { return h.s.state.EvidenceLedger().Status() }
func (h apiXDRHost) EvidenceRecent(limit int) any { return h.s.state.EvidenceLedger().Recent(limit) }
func (h apiXDRHost) TryLockEvidenceVerify() bool  { return h.s.evidenceVerifyMu.TryLock() }
func (h apiXDRHost) UnlockEvidenceVerify()        { h.s.evidenceVerifyMu.Unlock() }
func (h apiXDRHost) CachedEvidenceVerify(now time.Time, cooldown time.Duration) (any, bool) {
	if !h.s.evidenceVerifyAt.IsZero() && now.Sub(h.s.evidenceVerifyAt) < cooldown {
		return h.s.evidenceVerifyStatus, true
	}
	return nil, false
}
func (h apiXDRHost) VerifyEvidence(now time.Time) (any, error) {
	ledger := h.s.state.EvidenceLedger()
	if err := ledger.Verify(); err != nil {
		return nil, err
	}
	h.s.evidenceVerifyStatus = ledger.Status()
	h.s.evidenceVerifyAt = now
	return h.s.evidenceVerifyStatus, nil
}
func (h apiXDRHost) AcknowledgeIncident(id string) bool { return h.s.state.AcknowledgeIncident(id) }
func (h apiXDRHost) BehaviorSnapshot(limit int) (any, any, bool) {
	if h.s.xdr == nil || h.s.xdr.behavior == nil {
		return []any{}, BehaviorSummary{IntegrityOK: true}, false
	}
	return h.s.xdr.behavior.Snapshot(limit), h.s.xdr.behavior.Summary(), true
}
func (h apiXDRHost) HasCore() bool { return h.s != nil && h.s.core != nil }
func (h apiXDRHost) MalwareScan(path string) (httpapi.MalwareScanOutcome, error) {
	res, err := h.s.core.MalwareScan(path)
	if err != nil {
		return httpapi.MalwareScanOutcome{}, err
	}
	return httpapi.MalwareScanOutcome{
		State: res.State, Classification: res.Classification, Reason: res.Reason,
		Size: res.Size, SHA256: res.SHA256, Body: res,
	}, nil
}
func (h apiXDRHost) RecordManualMalwareFinding(path string, outcome httpapi.MalwareScanOutcome) {
	if h.s.xdr == nil {
		return
	}
	if res, ok := outcome.Body.(MalwareScanResult); ok {
		h.s.xdr.recordManualMalwareFinding(path, res)
	}
}
func (h apiXDRHost) HasCases() bool {
	return h.s != nil && h.s.state != nil && h.s.state.Cases() != nil
}
func (h apiXDRHost) CaseListMaxLimit() int      { return caseListMaxLimit }
func (h apiXDRHost) CaseStatus(limit int) any   { return h.s.state.Cases().Status(limit) }
func (h apiXDRHost) ValidCaseID(id string) bool { return validCaseID(id) }
func (h apiXDRHost) CaseSetStatus(id, status, resolution string) (string, string, any, error) {
	rec, err := h.s.state.Cases().SetStatus(id, status, resolution)
	return rec.ID, rec.Status, rec, err
}
func (h apiXDRHost) ForensicsExport() (bool, any, int, string, error) {
	settings := effectiveForensicsSettings(h.s.settings.Get()).Export
	snapshot, err := shapeForensicsSnapshot(h.s.state.Snapshot(), settings, h.s.policy.TrustedPublicKey() != nil)
	if err != nil {
		return false, nil, http.StatusConflict, "forensics export rejected by policy", err
	}
	if !settings.SigningRequired {
		return false, snapshot, http.StatusOK, "", nil
	}
	document, err := h.s.policy.SignForensics(snapshot)
	if err != nil {
		return false, nil, http.StatusInternalServerError, "forensics export could not be signed", err
	}
	return true, document, http.StatusOK, "", nil
}
func (h apiXDRHost) HasDeception() bool {
	return h.s != nil && h.s.xdr != nil && h.s.xdr.Deception() != nil
}
func (h apiXDRHost) DeceptionTestAccess(r *http.Request, canaryPath string, pid int, comm, remoteIP string) (any, any, error) {
	evt := DeceptionAccessEvent{
		CanaryPath: canaryPath, AccessorPID: pid, AccessorUID: 1000,
		AccessorComm: comm, RemoteIP: remoteIP, Timestamp: time.Now().UTC(),
	}
	return h.s.xdr.Deception().HandleCanaryAccess(r.Context(), evt)
}
func (h apiXDRHost) AttackStories() any {
	if h.s.xdr == nil || h.s.xdr.Correlator() == nil {
		return []any{}
	}
	stories := h.s.xdr.Correlator().GetAllStories()
	type storySummary struct {
		ChainID      string            `json:"chain_id"`
		RootNodes    []string          `json:"root_nodes"`
		EvidenceRoot string            `json:"evidence_root"`
		NodeCount    int               `json:"node_count"`
		Nodes        []AttackStoryNode `json:"nodes"`
	}
	out := make([]storySummary, 0, len(stories))
	for _, g := range stories {
		out = append(out, storySummary{
			ChainID: g.ChainID, RootNodes: g.RootNodes, EvidenceRoot: g.EvidenceRoot(),
			NodeCount: len(g.Nodes), Nodes: g.CloneNodes(),
		})
	}
	return out
}
func (h apiXDRHost) HasAirlock() bool {
	return h.s != nil && h.s.xdr != nil && h.s.xdr.Airlock() != nil
}
func (h apiXDRHost) InspectAirlockFile(filePath string) (int, map[string]any) {
	res, err := h.s.xdr.Airlock().InspectFile(filePath)
	if err != nil {
		log.Printf("airlock inspect: %v", err)
		var boundaryErr *AirlockBoundaryException
		if errors.As(err, &boundaryErr) {
			return http.StatusForbidden, map[string]any{"clean": false, "error": "inspection target refused"}
		}
		var validationErr *AirlockValidationException
		if errors.As(err, &validationErr) {
			return http.StatusBadRequest, map[string]any{"clean": false, "error": "inspection request rejected", "result": res}
		}
		return http.StatusServiceUnavailable, map[string]any{"clean": false, "error": "inspection unavailable", "result": res}
	}
	return http.StatusOK, map[string]any{"clean": true, "result": res}
}
func (h apiXDRHost) ChronosStatus() map[string]any {
	if h.s.xdr == nil || h.s.xdr.Chronos() == nil {
		return map[string]any{"status": "offline"}
	}
	cp, err := h.s.xdr.Chronos().LoadCheckpoint()
	if err != nil || cp == nil {
		return map[string]any{"status": "idle", "checkpoint": nil}
	}
	return map[string]any{"status": cp.Phase, "checkpoint": cp}
}
func (h apiXDRHost) AddEvent(ev Event) {
	if h.s != nil && h.s.state != nil {
		h.s.state.AddEvent(ev)
	}
}

func (s *APIServer) evidenceStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleEvidenceStatus(apiXDRHost{s: s}, w, r)
}
func (s *APIServer) evidenceVerify(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleEvidenceVerify(apiXDRHost{s: s}, w, r)
}
func (s *APIServer) ackIncident(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleAckIncident(apiXDRHost{s: s}, w, r)
}
func (s *APIServer) behaviorProfiles(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleBehaviorProfiles(apiXDRHost{s: s}, w, r)
}
func (s *APIServer) malwareScan(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleMalwareScan(apiXDRHost{s: s}, w, r)
}
func (s *APIServer) caseStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleCaseStatus(apiXDRHost{s: s}, w, r)
}
func (s *APIServer) caseSetStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleCaseSetStatus(apiXDRHost{s: s}, w, r)
}
func (s *APIServer) forensicsExport(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleForensicsExport(apiXDRHost{s: s}, w, r)
}
func (s *APIServer) deceptionTestAccess(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleDeceptionTestAccess(apiXDRHost{s: s}, w, r)
}
func (s *APIServer) attackStories(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleAttackStories(apiXDRHost{s: s}, w, r)
}
func (s *APIServer) airlockInspect(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleAirlockInspect(apiXDRHost{s: s}, w, r)
}
func (s *APIServer) chronosStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleChronosStatus(apiXDRHost{s: s}, w, r)
}
