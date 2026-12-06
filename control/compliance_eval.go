// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// Live fact collection for the compliance mapping. Every fact is read from a
// status the rest of the control plane already publishes (snapshot, collectors,
// release controller, updater slots); the compliance layer never probes the
// kernel or the filesystem on its own beyond bounded file-presence checks.

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// complianceFacts is the bounded live input of the evaluator.
type complianceFacts struct {
	Version             string
	Phase               string
	ReleaseReady        bool
	ReleaseBlockers     []string
	Enforcement         string
	ProtectionEffective bool
	ProtectionLevel     string
	ProtectionGaps      []string
	AP0State            string
	AP0Enabled          bool
	AP0Active           bool
	AP0BPFFSOK          bool
	AP0PinsOK           bool
	AP0CanaryOK         bool
	AP0Events           uint64
	XDREnabled          bool
	XDRDegraded         bool
	XDRReason           string
	XDRMode             string
	XDRSensor           string
	CredentialGuard     bool
	RansomSensor        bool
	FIMEnabled          bool
	FIMHealth           string
	EvidenceEnabled     bool
	EvidenceHealthy     bool
	EvidenceRecords     uint64
	EvidenceScope       string
	CasesHealthy        bool
	CasesOpen           int
	IncidentsCritical   int
	LockdownActive      bool
	BootStatus          string
	BootHardware        bool
	PackageAvailable    bool
	PackageSupported    bool
	PackageModified     int
	PackageMissing      int
	SBOMSHA256          string
	ProvenanceSHA256    string
	ReleaseManifest     bool
	TUFLastFullSync     time.Time
	UpdaterCurrent      string
	UpdaterPrevious     string
	LastUpdateResult    string
	UpdateWindowRecent  bool
	TitanExecActive     bool
	RBACEnabled         bool
	AuditKeyFingerprint string
}

// collectComplianceFacts reads the live state once per request. It is safe on a
// partially wired server (tests construct it with only a state).
func (s *APIServer) collectComplianceFacts() complianceFacts {
	f := complianceFacts{}
	if s == nil || s.state == nil {
		return f
	}
	snap := s.state.Snapshot()
	f.Version = snap.Version
	f.Phase = snap.Release.Phase
	f.ReleaseReady = snap.Release.Ready
	f.ReleaseBlockers = append([]string(nil), snap.Release.Blockers...)
	f.Enforcement = snap.Enforcement
	f.ProtectionEffective = snap.Protection.Effective
	f.ProtectionLevel = snap.Protection.Level
	f.ProtectionGaps = append([]string(nil), snap.Protection.Gaps...)
	if s.xdr != nil {
		report := s.xdr.SelfGuardReportWithCoreMode(snap.CoreMode)
		f.AP0State = report.State
		f.AP0Enabled = report.Enabled
		f.AP0Active = report.Armed || report.State == "active"
		f.AP0BPFFSOK = report.BPFFSOK
		f.AP0PinsOK = report.PinsOK
		f.AP0CanaryOK = report.CanaryOK
		f.AP0Events = report.Events
	}
	f.XDREnabled = snap.XDR.Enabled
	f.XDRDegraded = snap.XDR.Degraded
	f.XDRReason = boundedComplianceText(snap.XDR.DegradedReason, 200)
	f.XDRMode = snap.XDR.Mode
	f.XDRSensor = snap.XDR.Sensor
	f.CredentialGuard = snap.XDR.CredentialGuard.Active
	f.RansomSensor = snap.XDR.RansomSensor.Armed && snap.XDR.RansomSensor.Attached
	f.FIMEnabled = snap.FIM.Enabled
	f.FIMHealth = snap.FIM.Health
	f.EvidenceEnabled = snap.Evidence.Enabled
	f.EvidenceHealthy = snap.Evidence.Healthy
	f.EvidenceRecords = snap.Evidence.Records
	f.EvidenceScope = snap.Evidence.VerifyScope
	f.CasesHealthy = snap.Cases.Healthy
	f.CasesOpen = snap.Cases.Open
	for _, incident := range snap.Incidents {
		if strings.EqualFold(incident.Severity, "critical") && !incident.Acknowledged {
			f.IncidentsCritical++
		}
	}
	if snap.Lockdown != nil {
		f.LockdownActive = snap.Lockdown.Latched || (snap.Lockdown.Enabled && snap.Lockdown.State == "locked")
	}
	if s.bootTrust != nil {
		boot := s.bootTrust.Collect()
		f.BootStatus = boot.Status
		f.BootHardware = boot.HardwareRootOfTrust
	}
	if s.packages != nil {
		packages := s.packages.Status()
		f.PackageAvailable = packages.Available
		f.PackageSupported = packages.Supported
		f.PackageModified = packages.Modified
		f.PackageMissing = packages.Missing
	}
	if s.feeds != nil {
		f.TUFLastFullSync = s.feeds.LastFullySuccessfulSyncAt()
	}
	if current, previous := readOnlySlotVersions(); current != "" {
		f.UpdaterCurrent = current
		f.UpdaterPrevious = previous
	}
	if s.updateWindowInfoForStatus().Active {
		f.UpdateWindowRecent = true
	}
	if s.state.EvidenceLedger() != nil {
		status := s.state.EvidenceLedger().Status()
		f.EvidenceHealthy = f.EvidenceHealthy && status.Healthy
		if f.EvidenceRecords == 0 {
			f.EvidenceRecords = status.Records
		}
		if fingerprint, err := s.state.EvidenceLedger().PublicKeyFingerprint(); err == nil {
			f.AuditKeyFingerprint = fingerprint
		}
	}
	if snap.TitanExec != nil {
		f.TitanExecActive = snap.TitanExec.Enabled
	}
	// Directory based supply-chain artifacts. Bounded presence and digest
	// projection only, never content.
	root := productArtifactRoot()
	for _, candidate := range []string{
		filepath.Join(root, "share", "sbom.spdx.json"),
		"/usr/share/gedefense/sbom.spdx.json",
		"/usr/share/vgt-gedefense/sbom.spdx.json",
	} {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			if digest, err := hashFile(candidate); err == nil {
				f.SBOMSHA256 = digest
			}
			break
		}
	}
	for _, candidate := range []string{
		filepath.Join(root, "share", "release-manifest.signed.json"),
		"/usr/share/gedefense/release-manifest.signed.json",
	} {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			f.ReleaseManifest = true
			if digest, err := hashFile(candidate); err == nil {
				f.ProvenanceSHA256 = digest
			}
			break
		}
	}
	// The authenticated API, the role model and the local critical-unlock step-up
	// are part of every build; the fact records that this surface is not exposed
	// without them.
	f.RBACEnabled = true
	return f
}

// complianceTechnicalLevel converts a live technical condition into the honest
// status vocabulary. condition=false always degrades or marks unavailability;
// partial=true records a truthful middle ground.
func complianceTechnicalLevel(condition, partial bool) ComplianceLevel {
	switch {
	case condition && !partial:
		return complianceVerified
	case condition && partial:
		return compliancePartial
	case partial:
		return compliancePartial
	default:
		return complianceDegraded
	}
}

// boundedComplianceText strips control characters and caps a live reason so a
// status field can never carry an unbounded or multi-line payload.
func boundedComplianceText(value string, max int) string {
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, value)
	value = strings.Join(strings.Fields(value), " ")
	if max > 0 && len(value) > max {
		value = value[:max]
	}
	return value
}

// evaluateComplianceFramework evaluates one static framework against live facts.
func evaluateComplianceFramework(spec complianceFrameworkSpec, facts complianceFacts) complianceFrameworkResult {
	result := complianceFrameworkResult{ID: spec.ID, Name: spec.Name, Scope: spec.Scope}
	result.Controls = make([]complianceControl, 0, len(spec.Controls))
	for _, control := range spec.Controls {
		level, reason := control.evaluate(facts)
		if !level.valid() {
			level = complianceUnavailable
		}
		mapped := complianceControl{
			ID: control.ID, Framework: spec.ID, Reference: control.Reference,
			Requirement: control.Requirement, Controls: control.Refs,
			Status: level, Reason: boundedComplianceText(reason, 400),
		}
		result.Controls = append(result.Controls, mapped)
		switch level {
		case complianceVerified:
			result.Verified++
		case complianceDegraded:
			result.Degraded++
		case compliancePartial:
			result.Partial++
		case complianceOrgRequired:
			result.OrgRequired++
		default:
			result.Unavailable++
		}
	}
	result.Technical = result.Verified + result.Degraded + result.Partial + result.Unavailable
	if result.Technical > 0 {
		score := result.Verified*100 + result.Partial*50
		result.ScorePercent = score / result.Technical
	}
	return result
}

// evaluateComplianceStatus evaluates either all frameworks or the requested one.
func (s *APIServer) evaluateComplianceStatus(framework string) complianceStatusResponse {
	facts := s.collectComplianceFacts()
	response := complianceStatusResponse{
		Schema:      complianceStatusSchema,
		GeneratedAt: time.Now().UTC(),
		Version:     facts.Version,
		ScopeBanner: complianceScopeBanner,
	}
	requested := strings.ToLower(strings.TrimSpace(framework))
	for _, spec := range complianceFrameworkCatalog() {
		if requested != "" && requested != "all" && requested != spec.ID {
			continue
		}
		result := evaluateComplianceFramework(spec, facts)
		response.Frameworks = append(response.Frameworks, result)
		response.Totals.Verified += result.Verified
		response.Totals.Degraded += result.Degraded
		response.Totals.Partial += result.Partial
		response.Totals.OrgRequired += result.OrgRequired
		response.Totals.Unavailable += result.Unavailable
	}
	return response
}
