// STATUS: DIAMANT VGT SUPREME
package main

// Fabric control-plane surface: search, export, two-stage import and drift
// detection.
//
// Plan reference: GeDefense 4.2 Security Fabric Control Plane, sections 36 to 39.
//
// The export bundle carries administration, never identity: it is built from the
// administrable namespaces, which hold no private keys, no secrets and no runtime
// tokens, and a test asserts that property rather than trusting it.

// ---------------------------------------------------------------- search

// ---------------------------------------------------------------- export

// ---------------------------------------------------------------- drift

// driftReport compares the stored revision against the effective engine state of
// every module. The rule from the plan is explicit: a mismatch reports CONFIG
// DRIFT and never SYSTEM NOMINAL.
func (s *APIServer) driftReport(settings RuntimeSettings) (string, []FabricDriftFinding) {
	findings := make([]FabricDriftFinding, 0, len(fabricModuleSnapshotOrder))
	for _, module := range fabricModuleSnapshotOrder {
		state := s.fabricModuleApplyState(settings, module)
		if state == "applied" {
			continue
		}
		detail := "the stored revision has not reached the engine"
		restartable := false
		switch state {
		case "restart_required":
			detail = "the stored revision requires a controlled service restart before it takes effect"
			restartable = true
		case "reload_pending":
			detail = "the stored revision has not been published to the running pipeline yet"
		case "engine_unavailable":
			detail = "the engine that owns this namespace is not attached"
		case "rejected":
			detail = "the engine refused the stored revision"
		}
		findings = append(findings, FabricDriftFinding{Module: module, ApplyState: state, Detail: detail, Restartable: restartable})
	}
	if len(findings) == 0 {
		return "SYSTEM_NOMINAL", findings
	}
	return "CONFIG_DRIFT", findings
}
