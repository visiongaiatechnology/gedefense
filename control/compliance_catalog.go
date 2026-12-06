// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// Static normative catalogue. Repository text only, no runtime fetch, no
// external dependency. Every control names the dashboard view that carries its
// live evidence, and its evaluator only reads complianceFacts.

type complianceControlSpec struct {
	ID          string
	Reference   string
	Requirement string
	Refs        []complianceControlRef
	evaluate    func(complianceFacts) (ComplianceLevel, string)
}

type complianceFrameworkSpec struct {
	ID       string
	Name     string
	Scope    string
	Controls []complianceControlSpec
}

func complianceView(label, view string) complianceControlRef {
	return complianceControlRef{Label: label, View: view}
}

func complianceFrameworkCatalog() []complianceFrameworkSpec {
	return []complianceFrameworkSpec{
		nis2BSIGFramework(),
		iso27001Framework(),
		bsiGrundschutzFramework(),
	}
}
