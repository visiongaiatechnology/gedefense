// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package compliance

// Pure compliance evaluation (Welle 3A): the static normative catalogues map
// to a bounded, caller-supplied Facts value. This package never reads live
// host state, never probes the kernel or the filesystem and never signs or
// exports a report. The composition root collects Facts, signs the dossier and
// incident notice, and serves the API status response.

import (
	"strings"
	"time"
)

// Facts is the bounded live input of the evaluator. The root collector fills it
// once per request from the snapshot and the already-published engine statuses.
type Facts struct {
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

// TechnicalLevel converts a live technical condition into the honest status
// vocabulary. condition=false always degrades or marks unavailability;
// partial=true records a truthful middle ground.
func TechnicalLevel(condition, partial bool) Level {
	switch {
	case condition && !partial:
		return LevelVerified
	case condition && partial:
		return LevelPartial
	case partial:
		return LevelPartial
	default:
		return LevelDegraded
	}
}

// BoundedText strips control characters and caps a live reason so a status
// field can never carry an unbounded or multi-line payload. The byte cap is
// intentionally the historical behaviour of the root implementation.
func BoundedText(value string, max int) string {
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

// EvaluateFramework evaluates one static framework against live facts. It is
// pure and deterministic: the same spec and facts always yield the same
// FrameworkResult. Invalid evaluator output fails closed to LevelUnavailable;
// ORG_REQUIRED controls are counted separately and never enter the technical
// score (verified=100, partial=50, degraded/unavailable=0; integer division).
func EvaluateFramework(spec FrameworkSpec, facts Facts) FrameworkResult {
	result := FrameworkResult{ID: spec.ID, Name: spec.Name, Scope: spec.Scope}
	result.Controls = make([]Control, 0, len(spec.Controls))
	for _, control := range spec.Controls {
		level, reason := control.Evaluate(facts)
		if !level.Valid() {
			level = LevelUnavailable
		}
		mapped := Control{
			ID: control.ID, Framework: spec.ID, Reference: control.Reference,
			Requirement: control.Requirement, Controls: control.Refs,
			Status: level, Reason: BoundedText(reason, 400),
		}
		result.Controls = append(result.Controls, mapped)
		switch level {
		case LevelVerified:
			result.Verified++
		case LevelDegraded:
			result.Degraded++
		case LevelPartial:
			result.Partial++
		case LevelOrgRequired:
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
