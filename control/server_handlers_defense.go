// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// Active-defense HTTP surface delegating to internal/httpapi.

import (
	"net/http"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/httpapi"
)

type mitigationRequest = httpapi.MitigationRequest

func expectedMitigationConfirmation(verb, key string) string {
	return httpapi.ExpectedMitigationConfirmation(verb, key)
}
func decodeMitigationRequest(r *http.Request) (mitigationRequest, error) {
	return httpapi.DecodeMitigationRequest(r)
}

type apiDefenseHost struct{ s *APIServer }

func (h apiDefenseHost) KernelExposurePayload(refresh bool) any {
	if h.s.kernelExposure == nil || !h.s.cfg.Advisories.Enabled {
		return struct {
			Enabled bool `json:"enabled"`
		}{Enabled: false}
	}
	exposure := h.s.kernelExposure.Current()
	if refresh {
		exposure = h.s.kernelExposure.Refresh()
	}
	return struct {
		Enabled     bool   `json:"enabled"`
		Mode        string `json:"mode"`
		MaxExposure int    `json:"max_exposure"`
		KernelExposure
	}{
		Enabled: true, Mode: h.s.cfg.Advisories.Mode, MaxExposure: h.s.cfg.Advisories.MaxExposure,
		KernelExposure: exposure,
	}
}
func (h apiDefenseHost) HasMitigationGuard() bool { return h.s.mitigationGuard != nil }
func (h apiDefenseHost) DisabledMitigationStatus() any {
	return MitigationStatus{State: mitigationStateDisabled}
}
func (h apiDefenseHost) MitigationStatus() any { return h.s.mitigationGuard.Status() }
func (h apiDefenseHost) MitigationPlanKey() (string, any) {
	if h.s.mitigationGuard == nil {
		return "", MitigationPlan{Reason: "no mitigation guard is attached"}
	}
	plan := h.s.mitigationGuard.Plan()
	return plan.Key, plan
}
func (h apiDefenseHost) MitigationCurrentKey() string { return h.s.mitigationGuard.Status().Key }
func (h apiDefenseHost) AllowMitigation(identity string, now time.Time) bool {
	return h.s.mitigationLimiter.Allow(identity, now)
}
func (h apiDefenseHost) ApplyMitigation(reason string) (any, error) {
	return h.s.mitigationGuard.Apply(reason)
}
func (h apiDefenseHost) RollbackMitigation(reason string) (any, error) {
	return h.s.mitigationGuard.Rollback(reason)
}
func (h apiDefenseHost) HasCellGuard() bool { return h.s.cellGuard != nil }
func (h apiDefenseHost) CellsConfinementStatus() any {
	if h.s.cellGuard == nil {
		return CellConfinementStatus{Enabled: false}
	}
	return h.s.cellGuard.Status()
}
func (h apiDefenseHost) AllowConfinement(identity string, now time.Time) bool {
	return h.s.confineLimiter.Allow(identity, now)
}
func (h apiDefenseHost) ConfineIncident(incidentID, action, reason string) (any, error) {
	return h.s.cellGuard.ConfineIncident(incidentID, action, reason)
}
func (h apiDefenseHost) HardeningPosturePayload() any {
	settings := HardeningPostureSettings{}
	if h.s.settings != nil {
		settings = effectiveHardeningSettings(h.s.settings.Get()).Posture
	}
	snapshot := h.s.state.Snapshot()
	posture := h.s.hardening.Collect(HardeningPostureInputs{
		FIMEnabled:      snapshot.FIM.Enabled,
		FIMHealth:       snapshot.FIM.Health,
		EvidenceEnabled: snapshot.Evidence.Enabled,
		EvidenceHealthy: snapshot.Evidence.Healthy,
		EvidenceError:   snapshot.Evidence.Error,
	}, h.s.bootTrust.Collect())
	posture.Checks = append(posture.Checks, packageIntegrityPostureCheck(h.s.packages.Status()))
	summarized := summarizeHardening(posture.CollectedAt, posture.Checks, settings.Thresholds())
	return struct {
		HardeningPosture
		RequiredDomains []HardeningDomainFinding `json:"required_domains"`
	}{HardeningPosture: summarized, RequiredDomains: assessHardeningPosture(summarized, settings)}
}
func (h apiDefenseHost) NetworkSettings() NetworkRuntimeSettings {
	if h.s.settings != nil {
		return h.s.settings.Get().Network
	}
	return NetworkRuntimeSettings{
		DefaultTTLSeconds: h.s.cfg.Defense.DefaultTTLSeconds,
		MaxTTLSeconds:     h.s.cfg.Defense.MaxTTLSeconds,
		MaxBlockEntries:   h.s.cfg.Defense.MaxBlockEntries,
	}
}
func (h apiDefenseHost) NormalizeTarget(raw string) (string, error) { return normalizeTarget(raw) }
func (h apiDefenseHost) IsAllowlistProtected(target string) (bool, error) {
	if h.s.kineticResponse != nil && h.s.kineticResponse.IsAllowlistProtected(target) {
		return true, ErrAllowlistProtected
	}
	return false, nil
}
func (h apiDefenseHost) EnforcementMode() string {
	enforcement, _ := h.s.state.Modes()
	return enforcement
}
func (h apiDefenseHost) CoreAddContainment(target string) error {
	return coreAddContainment(h.s.core, target)
}
func (h apiDefenseHost) CoreDeleteContainment(target string) error {
	return coreDeleteContainment(h.s.core, target)
}
func (h apiDefenseHost) SetCoreOffline() { h.s.state.SetCore(false, "offline") }
func (h apiDefenseHost) AddBlock(target, reason, source string, ttl time.Duration, enforced bool, maxEntries int) (BlockEntry, error) {
	return h.s.state.AddBlock(target, reason, source, ttl, enforced, maxEntries)
}
func (h apiDefenseHost) BlockByID(id string) (BlockEntry, bool) { return h.s.state.BlockByID(id) }
func (h apiDefenseHost) RemoveBlockByID(id string) (BlockEntry, bool) {
	return h.s.state.RemoveBlockByID(id)
}
func (h apiDefenseHost) RestoreBlock(b BlockEntry) { h.s.state.RestoreBlock(b) }
func (h apiDefenseHost) PersistPolicy() error      { return persistPolicy(h.s.policy, h.s.cfg, h.s.state) }
func (h apiDefenseHost) FailSafe(reason string) error {
	return h.s.release.FailSafe(reason)
}
func (h apiDefenseHost) ResetTargetTracking(target string, now time.Time) {
	if h.s.kinetic != nil {
		h.s.kinetic.ResetTargetTracking(target, now)
	}
	if h.s.kineticResponse != nil {
		h.s.kineticResponse.ClearTargetReputation(target)
	}
}
func (h apiDefenseHost) NewUndoToken(entry undoEntry) (string, error) {
	return h.s.newUndoToken(entry)
}
func (h apiDefenseHost) RequireRemovalConfirmation(w http.ResponseWriter, r *http.Request, expected string) (string, bool) {
	return h.s.requireProtectionRemovalConfirmation(w, r, expected)
}
func (h apiDefenseHost) PolicyStatusPayload() map[string]any {
	return map[string]any{"status": h.s.policy.Status(), "blocks": h.s.state.BlocksSnapshot()}
}
func (h apiDefenseHost) ReleaseStatus() any { return h.s.release.Status() }
func (h apiDefenseHost) ReleaseReadiness(target string) (any, error) {
	return h.s.release.Readiness(target)
}
func (h apiDefenseHost) L7FindingsSource() ([]XDRIncident, any) {
	snap := h.s.state.Snapshot()
	return snap.Incidents, snap.L7
}
func (h apiDefenseHost) ReleaseTransition(target, confirmation, reason string) (any, error) {
	return h.s.release.Transition(target, confirmation, reason)
}
func (h apiDefenseHost) ReleaseEmergencyStop(reason string) (any, error) {
	return h.s.release.EmergencyStop(reason)
}
func (h apiDefenseHost) ReleaseClearEmergencyStop(confirmation, reason string) (any, error) {
	return h.s.release.ClearEmergencyStop(confirmation, reason)
}
func (h apiDefenseHost) AddEvent(ev Event) { h.s.state.AddEvent(ev) }

func (s *APIServer) kernelExposureStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleKernelExposureStatus(apiDefenseHost{s: s}, w, r)
}
func (s *APIServer) kernelMitigationStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleKernelMitigationStatus(apiDefenseHost{s: s}, w, r)
}
func (s *APIServer) kernelMitigationPlan(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleKernelMitigationPlan(apiDefenseHost{s: s}, w, r)
}
func (s *APIServer) kernelMitigationApply(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleKernelMitigationApply(apiDefenseHost{s: s}, w, r)
}
func (s *APIServer) kernelMitigationRollback(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleKernelMitigationRollback(apiDefenseHost{s: s}, w, r)
}
func (s *APIServer) cellsConfinementStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleCellsConfinementStatus(apiDefenseHost{s: s}, w, r)
}
func (s *APIServer) confineIncident(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleConfineIncident(apiDefenseHost{s: s}, w, r)
}
func (s *APIServer) hardeningPosture(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleHardeningPosture(apiDefenseHost{s: s}, w, r)
}
func (s *APIServer) addBlock(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleAddBlock(apiDefenseHost{s: s}, w, r)
}
func (s *APIServer) deleteBlock(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleDeleteBlock(apiDefenseHost{s: s}, w, r)
}
func (s *APIServer) policyStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandlePolicyStatus(apiDefenseHost{s: s}, w, r)
}
func (s *APIServer) releaseStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleReleaseStatus(apiDefenseHost{s: s}, w, r)
}
func (s *APIServer) releaseReadiness(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleReleaseReadiness(apiDefenseHost{s: s}, w, r)
}
func (s *APIServer) l7Findings(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleL7Findings(apiDefenseHost{s: s}, w, r)
}
func (s *APIServer) releaseTransition(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleReleaseTransition(apiDefenseHost{s: s}, w, r)
}
func (s *APIServer) releaseEmergencyStop(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleReleaseEmergencyStop(apiDefenseHost{s: s}, w, r)
}
func (s *APIServer) releaseEmergencyStopClear(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleReleaseEmergencyStopClear(apiDefenseHost{s: s}, w, r)
}
