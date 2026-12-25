// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// File-integrity, package-integrity and startup self-check handlers delegating to internal/httpapi.

import (
	"net/http"

	"github.com/visiongaiatechnology/gedefense/control/internal/httpapi"
)

type apiIntegrityHost struct{ s *APIServer }

func (h apiIntegrityHost) HasFIM() bool {
	return h.s != nil && h.s.state != nil && h.s.state.FIM() != nil
}
func (h apiIntegrityHost) FIMStatus() FIMStatus             { return h.s.state.FIM().Status() }
func (h apiIntegrityHost) FIMScan() (FIMScanSummary, error) { return h.s.state.FIM().Scan() }
func (h apiIntegrityHost) FIMCreateBaseline() (FIMStatus, error) {
	return h.s.state.FIM().CreateBaseline()
}
func (h apiIntegrityHost) RebaselineScopeRelease() string  { return fimRebaselineScopeRelease }
func (h apiIntegrityHost) RebaselineConfirmPhrase() string { return fimRebaselineConfirmPhrase }
func (h apiIntegrityHost) HasReleaseController() bool      { return h.s != nil && h.s.release != nil }
func (h apiIntegrityHost) RebaselineAuthorization() FIMRebaselineAuthorization {
	release := h.s.release.Status()
	return FIMRebaselineAuthorization{
		Phase:             release.Phase,
		FailSafeVerified:  release.FailSafeVerified,
		KernelPolicyState: release.KernelPolicyState,
		EmergencyStop:     release.EmergencyStop,
		ReleaseVersion:    h.s.state.Snapshot().Version,
	}
}
func (h apiIntegrityHost) FIMRebaselineRelease(auth FIMRebaselineAuthorization, reason string) (FIMRebaselineResult, error) {
	return h.s.state.FIM().RebaselineRelease(auth, reason)
}
func (h apiIntegrityHost) AcceptTitanPaths(paths []string, reason string) (any, int, int, int, error) {
	acceptance := TitanRebaselineAcceptance{}
	titan := h.s.state.Titan()
	if titan == nil || len(paths) == 0 {
		return acceptance, 0, 0, 0, nil
	}
	accepted, err := titan.AcceptRebaselinedPaths(paths, reason)
	if err != nil {
		return acceptance, 0, 0, 0, err
	}
	return accepted, accepted.ApprovedPaths, accepted.ClosedFindings, accepted.CompromisedDeferred, nil
}
func (h apiIntegrityHost) StartupStatus() (any, bool) { return CurrentStartupStatus() }
func (h apiIntegrityHost) PackageIntegrityStatus() PackageIntegrityStatus {
	return h.s.packages.Status()
}
func (h apiIntegrityHost) StartPackageIntegrity(onDone func(PackageIntegrityStatus)) error {
	return h.s.packages.Start(onDone)
}
func (h apiIntegrityHost) AddEvent(ev Event) { h.s.state.AddEvent(ev) }

func (s *APIServer) fimStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleFIMStatus(apiIntegrityHost{s: s}, w, r)
}
func (s *APIServer) fimScan(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleFIMScan(apiIntegrityHost{s: s}, w, r)
}
func (s *APIServer) startupStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleStartupStatus(apiIntegrityHost{s: s}, w, r)
}
func (s *APIServer) fimBaseline(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleFIMBaseline(apiIntegrityHost{s: s}, w, r)
}
func (s *APIServer) packageIntegrityStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandlePackageIntegrityStatus(apiIntegrityHost{s: s}, w, r)
}
func (s *APIServer) packageIntegrityScan(w http.ResponseWriter, r *http.Request) {
	httpapi.HandlePackageIntegrityScan(apiIntegrityHost{s: s}, w, r)
}
