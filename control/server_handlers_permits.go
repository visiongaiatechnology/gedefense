// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// V6.3.0 AP-7: operator HTTP surface for the persistent review queue, permits,
// Chameleon, SBC fusion, SecCrit and quarantine prune — delegating to internal/httpapi.

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/httpapi"
)

type apiPermitsHost struct{ s *APIServer }

func (h apiPermitsHost) HasXDR() bool   { return h.s != nil && h.s.xdr != nil }
func (h apiPermitsHost) HasState() bool { return h.s != nil && h.s.state != nil }
func (h apiPermitsHost) ReviewQueueReport(limit int) (any, bool, bool) {
	report, entries, available := h.s.xdr.ReviewQueueReport(limit)
	view := ReviewQueueView{Report: report, Entries: entries, Limit: limit}
	if entries == nil {
		view.Entries = []ReviewEntry{}
	}
	return view, available, report.Corrupt
}
func (h apiPermitsHost) AckReview(id string) (bool, error) {
	changed, err := h.s.xdr.AcknowledgeReviewEntry(id)
	return errors.Is(err, os.ErrNotExist) || (!changed && err == nil), err
}
func (h apiPermitsHost) DeleteReview(id string) (bool, error) {
	changed, err := h.s.xdr.DeleteReviewEntry(id)
	return errors.Is(err, os.ErrNotExist) || (!changed && err == nil), err
}
func (h apiPermitsHost) PruneQuarantine(w http.ResponseWriter, r *http.Request) (int, any, bool) {
	var request struct {
		ObjectID string              `json:"object_id"`
		Identity *QuarantineIdentity `json:"identity"`
		Confirm  string              `json:"confirm"`
	}
	if err := decodeStrictJSON(w, r, 16<<10, &request); err != nil {
		apiError(w, http.StatusBadRequest, "invalid request", err)
		return 0, nil, true
	}
	if h.s.core == nil {
		apiError(w, http.StatusServiceUnavailable, "kernel core unavailable", nil)
		return 0, nil, true
	}
	var ev quarantinePruneEvidence
	if h.s.state != nil {
		ev = h.s.state
	}
	pruner := newQuarantinePruner(h.s.core, ev, func(event Event) {
		if h.s.state != nil {
			h.s.state.AddEvent(event)
		}
	})
	if h.s.state != nil {
		pruner.requestID = r.Header.Get("X-VGT-Request-ID")
	}
	result, err := pruner.Prune(request.ObjectID, request.Identity, request.Confirm)
	if err != nil {
		switch {
		case errors.Is(err, errQuarantinePruneCore):
			apiError(w, http.StatusServiceUnavailable, "kernel core unavailable", err)
		case errors.Is(err, errQuarantinePruneEvidence):
			apiError(w, http.StatusServiceUnavailable, "mandatory evidence commit failed", err)
		case errors.Is(err, errQuarantinePruneRejected):
			apiFault(w, http.StatusConflict, err)
		case errors.Is(err, errQuarantinePruneConfirmOnly):
			return http.StatusInternalServerError, map[string]any{"error": "mandatory evidence commit failed", "result": result}, false
		default:
			apiError(w, http.StatusBadRequest, "invalid request", err)
		}
		return 0, nil, true
	}
	return http.StatusOK, result, false
}
func (h apiPermitsHost) SBCFusionPayload() any {
	if h.s.xdr == nil {
		return SBCFusionReport{
			Version: SBCFusionVersion, State: "unavailable",
			Capacity: SBCCapacity, HalfLifeMinutes: float64(SBCDefaultHalfLifeMinutes),
		}
	}
	return h.s.xdr.SBCFusionReport()
}
func (h apiPermitsHost) SecCritPayload() any {
	if h.s.xdr == nil {
		return SecCritReport{
			State: "unavailable", Capability: "unknown",
			Quotas: SecCritQuotaReport{Enforced: true, QuarantineReserveBytes: secCritQuarantineReserve},
		}
	}
	return h.s.xdr.SecCritReport()
}
func (h apiPermitsHost) PermitsListPayload() any {
	return map[string]any{"report": h.s.xdr.PermitReport(), "permits": h.s.xdr.ListPermits()}
}
func (h apiPermitsHost) PermitMaxObjectBytes() int64 { return permitMaxObjectBytes }
func (h apiPermitsHost) UpsertPermitFromRequest(w http.ResponseWriter, r *http.Request) (int, any) {
	var permit PermitV1
	if err := decodeStrictJSON(w, r, permitMaxObjectBytes, &permit); err != nil {
		apiError(w, http.StatusBadRequest, "invalid request", err)
		return 0, nil
	}
	now := time.Now().UTC()
	if strings.TrimSpace(permit.PermitID) == "" {
		id, err := newPermitID()
		if err != nil {
			apiError(w, http.StatusServiceUnavailable, "permit identifier unavailable", err)
			return 0, nil
		}
		permit.PermitID = id
	}
	if permit.SHA256 == "" && permit.Inode.Inode == 0 && strings.TrimSpace(permit.Path) != "" {
		if !validPermitPath(permit.Path) {
			apiError(w, http.StatusBadRequest, "permit executable path is invalid", nil)
			return 0, nil
		}
		identity, err := statExecutableIdentity(permit.Path, now)
		if err != nil {
			apiFault(w, http.StatusConflict, err)
			return 0, nil
		}
		permit.SHA256 = identity.SHA256
		permit.Inode = PermitInode{Device: identity.Device, Inode: identity.Inode}
	}
	if permit.Schema == "" {
		permit.Schema = permitSchemaV1
	}
	if permit.ValidFrom.IsZero() {
		permit.ValidFrom = now
	}
	if permit.ValidUntil.IsZero() {
		permit.ValidUntil = now.Add(permitDefaultTTLAuthorized)
	}
	if err := h.s.xdr.UpsertPermit(&permit); err != nil {
		apiFault(w, http.StatusConflict, err)
		return 0, nil
	}
	if h.s.state != nil {
		h.s.state.AddEvent(Event{
			Severity: "high", Kind: "xdr.permit_upserted", Source: "operator",
			Message: fmt.Sprintf("PermitV1 %s upserted (trust_level=%s)", boundedPermitText(permit.PermitID, 64), boundedPermitText(permit.TrustLevel, 32)),
			Target:  boundedPermitText(permit.PermitID, 64),
		})
	}
	return http.StatusOK, map[string]any{
		"ok": true, "permit_id": permit.PermitID, "trust_level": permit.TrustLevel, "report": h.s.xdr.PermitReport(),
	}
}
func (h apiPermitsHost) DeletePermit(id string) (bool, error) {
	err := h.s.xdr.RemovePermit(id)
	return errors.Is(err, os.ErrNotExist), err
}
func (h apiPermitsHost) ChameleonStatusPayload() map[string]any {
	profile := activeChameleonProfile()
	if !profile.Active() {
		return map[string]any{
			"active": false, "mode": "standard",
			"core_socket": chameleonDefaultCoreSocket, "scan_socket": chameleonDefaultScanSocket, "bpf_pin_root": chameleonDefaultBpfPinRoot,
		}
	}
	manifest, _ := profile.Manifest()
	mapping, _ := profile.AuditMapping()
	return map[string]any{
		"active": true, "mode": "chameleon", "install_id": manifest.InstallID, "unit_prefix": manifest.NeutralPrefix,
		"core_socket": manifest.CoreSocket, "scan_socket": manifest.ScanSocket, "bpf_pin_root": manifest.BpfPinRoot,
		"state_dir": manifest.StateDir, "public_port": manifest.PublicPort, "backend_port": manifest.BackendPort,
		"salt_fingerprint": mapping.SaltFingerprint, "mapping_hash": mapping.MappingHash,
	}
}
func (h apiPermitsHost) ChameleonRevealInfo() (bool, string, string, string, string, string, string, string, string, bool) {
	profile := activeChameleonProfile()
	if !profile.Active() {
		return false, "", "", "", "", "", "", "", "", false
	}
	manifest, _ := profile.Manifest()
	mapping, ok := profile.AuditMapping()
	if !ok {
		return true, "", "", "", "", "", "", "", "", false
	}
	return true, mapping.InstallID, mapping.SaltFingerprint, mapping.MappingHash, manifest.NeutralPrefix,
		manifest.CoreSocket, manifest.ScanSocket, manifest.BpfPinRoot, manifest.AdminAuditPath, true
}
func (h apiPermitsHost) EndUpdateWindow(reason string) { h.s.xdr.EndSignedUpdateWindow(reason) }
func (h apiPermitsHost) BeginUpdateWindow(manifestPath, pubKeyPath, artifactDir, reason string, ttl time.Duration) (bool, error) {
	if err := h.s.xdr.BeginSignedUpdateWindow(manifestPath, pubKeyPath, artifactDir, reason, ttl); err != nil {
		return false, err
	}
	return h.s.xdr.SignedUpdateWindowActive(), nil
}
func (h apiPermitsHost) BoundedText(value string, max int) string {
	return boundedPermitText(value, max)
}
func (h apiPermitsHost) RecordEvidence(rec EvidenceRecord) error {
	return h.s.state.RecordEvidence(rec)
}
func (h apiPermitsHost) AddEvent(ev Event) { h.s.state.AddEvent(ev) }

func (s *APIServer) xdrReviewQueue(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleXDRReviewQueue(apiPermitsHost{s: s}, w, r)
}
func (s *APIServer) xdrReviewAck(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleXDRReviewAck(apiPermitsHost{s: s}, w, r)
}
func (s *APIServer) xdrReviewDelete(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleXDRReviewDelete(apiPermitsHost{s: s}, w, r)
}
func (s *APIServer) quarantinePrune(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleQuarantinePrune(apiPermitsHost{s: s}, w, r)
}
func (s *APIServer) xdrSBCFusion(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleXDRSBCFusion(apiPermitsHost{s: s}, w, r)
}
func (s *APIServer) xdrSecCrit(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleXDRSecCrit(apiPermitsHost{s: s}, w, r)
}
func (s *APIServer) xdrPermitsList(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleXDRPermitsList(apiPermitsHost{s: s}, w, r)
}
func (s *APIServer) xdrPermitsUpsert(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleXDRPermitsUpsert(apiPermitsHost{s: s}, w, r)
}
func (s *APIServer) xdrPermitsDelete(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleXDRPermitsDelete(apiPermitsHost{s: s}, w, r)
}
func (s *APIServer) chameleonStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleChameleonStatus(apiPermitsHost{s: s}, w, r)
}
func (s *APIServer) chameleonReveal(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleChameleonReveal(apiPermitsHost{s: s}, w, r)
}
func (s *APIServer) xdrUpdateWindowOverride(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleXDRUpdateWindowOverride(apiPermitsHost{s: s}, w, r)
}
