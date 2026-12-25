// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

// Package-main compatibility facade for control/internal/compliance (Welle 3A).
//
// The static NIS2/§ 30 BSIG, ISO/IEC 27001:2022 Annex A and BSI IT-Grundschutz
// catalogues, their DTOs and the pure per-framework evaluator live in the
// Layer-3 package internal/compliance. This file keeps every historical
// package-main name available to the composition root, the report/signing,
// evidence and HTTP handler files and the frozen Wave-0 tests.
//
// Most DTOs are aliases. The evaluation result chain (ComplianceLevel, Control,
// FrameworkResult, StatusResponse) and the catalogue specs are thin package-main
// wrappers only because the frozen root tests call the historical unexported
// members (.valid(), control.evaluate); Go does not expose unexported methods or
// struct fields through a type alias. They carry no catalogue or evaluation
// logic: every wrapper delegates to the exported internal API (Valid, Evaluate,
// EvaluateFramework, TechnicalLevel, BoundedText, FrameworkCatalog). Their JSON
// tags and field order mirror the internal DTOs;
// TestComplianceCompatStatusJSONMatchesInternal guards that equivalence.
package main

import (
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/compliance"
)

// ComplianceLevel is the root spelling of compliance.Level. It is a defined
// type instead of an alias only so the frozen package-main test keeps calling
// the historical unexported valid() method; the method delegates to Level.Valid.
type ComplianceLevel string

func (level ComplianceLevel) valid() bool { return compliance.Level(level).Valid() }

// ---- aliases (no root logic, no JSON drift) --------------------------------

type (
	complianceFacts                 = compliance.Facts
	complianceControlRef            = compliance.ControlRef
	complianceTotals                = compliance.Totals
	complianceDossier               = compliance.Dossier
	complianceHostIdentity          = compliance.HostIdentity
	complianceEvidenceProjection    = compliance.EvidenceProjection
	compliancePostureProjection     = compliance.PostureProjection
	complianceUpdateProjection      = compliance.UpdateProjection
	complianceSupplyChainProjection = compliance.SupplyChainProjection
	complianceObligation            = compliance.Obligation
	complianceDossierEnvelope       = compliance.DossierEnvelope
	complianceIncidentNotice        = compliance.IncidentNotice
	complianceReportingDeadline     = compliance.ReportingDeadline
	complianceTimelineEntry         = compliance.TimelineEntry
)

// ---- status/result compatibility wrappers ----------------------------------

// complianceControl mirrors compliance.Control with the package-main
// ComplianceLevel (which carries the historical unexported valid() method).
type complianceControl struct {
	ID          string                 `json:"id"`
	Framework   string                 `json:"framework"`
	Reference   string                 `json:"reference"`
	Requirement string                 `json:"requirement"`
	Controls    []complianceControlRef `json:"controls"`
	Status      ComplianceLevel        `json:"status"`
	Reason      string                 `json:"reason"`
}

// complianceFrameworkResult mirrors compliance.FrameworkResult.
type complianceFrameworkResult struct {
	ID           string              `json:"id"`
	Name         string              `json:"name"`
	Scope        string              `json:"scope"`
	Verified     int                 `json:"verified"`
	Degraded     int                 `json:"degraded"`
	Partial      int                 `json:"partial"`
	OrgRequired  int                 `json:"org_required"`
	Unavailable  int                 `json:"unavailable"`
	Technical    int                 `json:"technical_total"`
	ScorePercent int                 `json:"technical_score_percent"`
	Controls     []complianceControl `json:"controls"`
}

// complianceStatusResponse mirrors compliance.StatusResponse.
type complianceStatusResponse struct {
	Schema      string                      `json:"schema"`
	GeneratedAt time.Time                   `json:"generated_at"`
	Version     string                      `json:"version"`
	ScopeBanner string                      `json:"scope_banner"`
	Frameworks  []complianceFrameworkResult `json:"frameworks"`
	Totals      complianceTotals            `json:"totals"`
}

// complianceControlSpec keeps the historical package-main shape expected by the
// frozen root tests (control.evaluate(facts)). evaluate delegates to the internal
// ControlSpec.Evaluate through the conversion helpers below.
type complianceControlSpec struct {
	ID          string
	Reference   string
	Requirement string
	Refs        []complianceControlRef
	evaluate    func(complianceFacts) (ComplianceLevel, string)
}

// complianceFrameworkSpec keeps the historical package-main catalogue shape.
type complianceFrameworkSpec struct {
	ID       string
	Name     string
	Scope    string
	Controls []complianceControlSpec
}

// ---- constants --------------------------------------------------------------

const (
	complianceStatusSchema         = compliance.StatusSchema
	complianceDossierSchema        = compliance.DossierSchema
	complianceIncidentReportSchema = compliance.IncidentReportSchema
	complianceScopeBanner          = compliance.ScopeBanner
	complianceMaxExportBytes       = compliance.MaxExportBytes
	complianceMaxResponseBytes     = compliance.MaxResponseBytes

	complianceVerified    ComplianceLevel = ComplianceLevel(compliance.LevelVerified)
	complianceDegraded    ComplianceLevel = ComplianceLevel(compliance.LevelDegraded)
	compliancePartial     ComplianceLevel = ComplianceLevel(compliance.LevelPartial)
	complianceOrgRequired ComplianceLevel = ComplianceLevel(compliance.LevelOrgRequired)
	complianceUnavailable ComplianceLevel = ComplianceLevel(compliance.LevelUnavailable)
)

// ---- result conversions -----------------------------------------------------

// complianceControlFromInternal converts one evaluated control to the root
// compatibility DTO. JSON shape and field order are identical.
func complianceControlFromInternal(control compliance.Control) complianceControl {
	return complianceControl{
		ID: control.ID, Framework: control.Framework, Reference: control.Reference,
		Requirement: control.Requirement, Controls: control.Controls,
		Status: ComplianceLevel(control.Status), Reason: control.Reason,
	}
}

// complianceResultFromInternal converts one evaluated framework to the root
// compatibility DTO.
func complianceResultFromInternal(result compliance.FrameworkResult) complianceFrameworkResult {
	controls := make([]complianceControl, 0, len(result.Controls))
	for _, control := range result.Controls {
		controls = append(controls, complianceControlFromInternal(control))
	}
	return complianceFrameworkResult{
		ID: result.ID, Name: result.Name, Scope: result.Scope,
		Verified: result.Verified, Degraded: result.Degraded, Partial: result.Partial,
		OrgRequired: result.OrgRequired, Unavailable: result.Unavailable,
		Technical: result.Technical, ScorePercent: result.ScorePercent,
		Controls: controls,
	}
}

// complianceControlToInternal converts a root compatibility DTO back to the
// internal DTO. The report builder uses this to place the already-evaluated
// root status matrix into the internal signed Dossier payload without
// re-evaluating anything.
func complianceControlToInternal(control complianceControl) compliance.Control {
	return compliance.Control{
		ID: control.ID, Framework: control.Framework, Reference: control.Reference,
		Requirement: control.Requirement, Controls: control.Controls,
		Status: compliance.Level(control.Status), Reason: control.Reason,
	}
}

// complianceResultsToInternal converts the root result matrix into the internal
// Dossier matrix type. Nil stays nil; non-nil input yields non-nil output.
func complianceResultsToInternal(results []complianceFrameworkResult) []compliance.FrameworkResult {
	if results == nil {
		return nil
	}
	out := make([]compliance.FrameworkResult, 0, len(results))
	for _, result := range results {
		controls := make([]compliance.Control, 0, len(result.Controls))
		for _, control := range result.Controls {
			controls = append(controls, complianceControlToInternal(control))
		}
		out = append(out, compliance.FrameworkResult{
			ID: result.ID, Name: result.Name, Scope: result.Scope,
			Verified: result.Verified, Degraded: result.Degraded, Partial: result.Partial,
			OrgRequired: result.OrgRequired, Unavailable: result.Unavailable,
			Technical: result.Technical, ScorePercent: result.ScorePercent,
			Controls: controls,
		})
	}
	return out
}

// ---- catalogue/spec conversions --------------------------------------------

// complianceSpecFromInternal converts one internal framework spec to the
// historical package-main spec. Each control's evaluate closure calls the
// internal Evaluate method; no control logic is copied into the root.
func complianceSpecFromInternal(spec compliance.FrameworkSpec) complianceFrameworkSpec {
	controls := make([]complianceControlSpec, 0, len(spec.Controls))
	for _, control := range spec.Controls {
		current := control
		controls = append(controls, complianceControlSpec{
			ID: current.ID, Reference: current.Reference, Requirement: current.Requirement,
			Refs: current.Refs,
			evaluate: func(facts complianceFacts) (ComplianceLevel, string) {
				level, reason := current.Evaluate(facts)
				return ComplianceLevel(level), reason
			},
		})
	}
	return complianceFrameworkSpec{ID: spec.ID, Name: spec.Name, Scope: spec.Scope, Controls: controls}
}

// complianceSpecToInternal converts a package-main spec (historical tests or
// callers may build one) back to the internal spec. A nil evaluator stays nil,
// which the internal ControlSpec.Evaluate treats as fail-closed unavailable.
func complianceSpecToInternal(spec complianceFrameworkSpec) compliance.FrameworkSpec {
	controls := make([]compliance.ControlSpec, 0, len(spec.Controls))
	for _, control := range spec.Controls {
		current := control
		var evaluate func(compliance.Facts) (compliance.Level, string)
		if current.evaluate != nil {
			evaluate = func(facts compliance.Facts) (compliance.Level, string) {
				level, reason := current.evaluate(facts)
				return compliance.Level(level), reason
			}
		}
		controls = append(controls, compliance.NewControlSpec(current.ID, current.Reference, current.Requirement, current.Refs, evaluate))
	}
	return compliance.FrameworkSpec{ID: spec.ID, Name: spec.Name, Scope: spec.Scope, Controls: controls}
}

// ---- historical package-main functions --------------------------------------

// complianceFrameworkCatalog returns the three static frameworks in their
// historical package-main spec shape.
func complianceFrameworkCatalog() []complianceFrameworkSpec {
	internal := compliance.FrameworkCatalog()
	out := make([]complianceFrameworkSpec, 0, len(internal))
	for _, spec := range internal {
		out = append(out, complianceSpecFromInternal(spec))
	}
	return out
}

func iso27001Framework() complianceFrameworkSpec {
	return complianceSpecFromInternal(compliance.ISO27001Framework())
}

func nis2BSIGFramework() complianceFrameworkSpec {
	return complianceSpecFromInternal(compliance.NIS2BSIGFramework())
}

func bsiGrundschutzFramework() complianceFrameworkSpec {
	return complianceSpecFromInternal(compliance.BSIGrundschutzFramework())
}

// evaluateComplianceFramework keeps the historical root helper name for tests
// and callers. The aggregation itself runs in compliance.EvaluateFramework.
func evaluateComplianceFramework(spec complianceFrameworkSpec, facts complianceFacts) complianceFrameworkResult {
	return complianceResultFromInternal(compliance.EvaluateFramework(complianceSpecToInternal(spec), facts))
}

// complianceView keeps the historical catalogue helper name.
func complianceView(label, view string) complianceControlRef {
	return compliance.View(label, view)
}

// complianceTechnicalLevel keeps the historical helper name; the truth table
// lives in compliance.TechnicalLevel.
func complianceTechnicalLevel(condition, partial bool) ComplianceLevel {
	return ComplianceLevel(compliance.TechnicalLevel(condition, partial))
}

// boundedComplianceText keeps the historical helper name; sanitising and the
// bound live in compliance.BoundedText.
func boundedComplianceText(value string, max int) string {
	return compliance.BoundedText(value, max)
}
