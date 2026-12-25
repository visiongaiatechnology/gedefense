// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package compliance

// Static normative catalogue. Repository text only, no runtime fetch, no
// external dependency. Every control names the dashboard view that carries its
// live evidence, and its evaluator only reads Facts.

// ControlSpec is one normative requirement with its pure evaluator. It maps a
// Facts value to an honest Level and a bounded reason.
type ControlSpec struct {
	ID          string
	Reference   string
	Requirement string
	Refs        []ControlRef
	evaluate    func(Facts) (Level, string)
}

// Evaluate runs the control evaluator. A spec without an evaluator fails closed
// to LevelUnavailable instead of panicking.
func (spec ControlSpec) Evaluate(facts Facts) (Level, string) {
	if spec.evaluate == nil {
		return LevelUnavailable, "no evaluator for control " + spec.ID
	}
	return spec.evaluate(facts)
}

// NewControlSpec builds a ControlSpec around a pure evaluator. The static
// catalogues use the struct literal directly; the root compatibility adapter
// uses this constructor to round-trip historical package-main specs.
func NewControlSpec(id, reference, requirement string, refs []ControlRef, evaluate func(Facts) (Level, string)) ControlSpec {
	return ControlSpec{ID: id, Reference: reference, Requirement: requirement, Refs: refs, evaluate: evaluate}
}

// FrameworkSpec is one static framework: identity, scope and its controls.
type FrameworkSpec struct {
	ID       string
	Name     string
	Scope    string
	Controls []ControlSpec
}

// View builds a ControlRef that links a requirement to the dashboard view
// carrying its live evidence.
func View(label, view string) ControlRef {
	return ControlRef{Label: label, View: view}
}

// FrameworkCatalog returns the static NIS2/BSIG, ISO/IEC 27001 and BSI
// IT-Grundschutz catalogues in their stable order. Each call returns a fresh
// slice; the order and control IDs are deterministic.
func FrameworkCatalog() []FrameworkSpec {
	return []FrameworkSpec{
		NIS2BSIGFramework(),
		ISO27001Framework(),
		BSIGrundschutzFramework(),
	}
}
