// STATUS: DIAMANT VGT SUPREME
//
// Wave 2C: pure protection-status projection (Layer 2c).
//
// The historical package-main deriveProtectionStatus read the whole Snapshot
// (which carries ~20 engine DTOs and engine pointers) and two root-only helpers,
// isXDROperationallyDegraded and testModeProtectionSuffix. The derivation itself
// only needs the facts below, so it is expressed as a neutral input and stays
// free of the root hub. The root facade control/state_compat_projection.go maps
// a Snapshot to ProjectionInput (including the root predicates) and delegates.
package state

import "strings"

// ProjectionInput is the neutral input of the protection-status projection.
//
// All fields are plain values copied from the effective state: release phase,
// emergency stop, enforcement and kernel-policy state, XDR (enabled, effective
// modes, degraded predicate), core, kinetic, L7, evidence and the already
// evaluated test-mode suffix. Root-only predicates (isXDROperationallyDegraded
// and testModeProtectionSuffix) are evaluated by the composition root before
// this struct is built.
//
// XDR mode precedence: ReleaseXDRMode is owned by the release controller and
// wins when non-empty; otherwise the engine-published XDRMode is used. Both are
// trimmed as before.
type ProjectionInput struct {
	ReleasePhase      string
	EmergencyStop     bool
	Enforcement       string
	KernelPolicyState string

	XDREnabled     bool
	XDRMode        string
	ReleaseXDRMode string
	XDRDegraded    bool

	CoreConnected bool
	CoreMode      string

	KineticEnabled         bool
	KineticMode            string
	KineticCoverageSummary string

	L7Enabled        bool
	L7Mode           string
	L7CoverageReason string

	EvidenceEnabled     bool
	EvidenceHealthy     bool
	EvidenceVerifyScope string

	// TestModeSuffix is the operator-visible suffix returned by the root
	// test-mode predicate ("" when no unexpired test-mode window is active).
	TestModeSuffix string
}

// DeriveProtectionStatus answers whether every layer the "full protection"
// claim depends on is actually enforcing. The release phase alone was not
// sufficient: it said enforce while the XDR layer still reported observe, and
// the dashboard printed "VOLLSCHUTZ AKTIV" over a paused active response.
//
// Behaviour is byte-identical to the historical package-main function: the same
// domains in the same order, the same gaps, level, summary and test-mode suffix.
func DeriveProtectionStatus(in ProjectionInput) ProtectionStatus {
	status := ProtectionStatus{Domains: make([]ProtectionDomain, 0, 6), Gaps: make([]string, 0, 8)}
	phase := strings.ToLower(strings.TrimSpace(in.ReleasePhase))
	emergency := in.EmergencyStop

	kernelActive := in.Enforcement == "enforce" && in.KernelPolicyState == "verified-enforce"
	status.Domains = append(status.Domains, ProtectionDomain{Name: "kernel", Active: kernelActive, Mode: in.Enforcement, Detail: in.KernelPolicyState})
	if !kernelActive {
		status.Gaps = append(status.Gaps, "kernel_not_enforcing")
	}

	xdrMode := strings.TrimSpace(in.ReleaseXDRMode)
	if xdrMode == "" {
		xdrMode = strings.TrimSpace(in.XDRMode)
	}
	xdrDegraded := in.XDRDegraded
	xdrActive := in.XDREnabled && xdrMode == "enforce" && !xdrDegraded
	status.Domains = append(status.Domains, ProtectionDomain{Name: "xdr", Active: xdrActive, Mode: xdrMode})
	if !in.XDREnabled {
		status.Gaps = append(status.Gaps, "xdr_disabled")
	} else if xdrDegraded {
		status.Gaps = append(status.Gaps, "xdr_degraded")
	} else if xdrMode != "enforce" {
		switch xdrMode {
		case "observe":
			status.Gaps = append(status.Gaps, "xdr_observe")
		case "contain":
			status.Gaps = append(status.Gaps, "xdr_contain")
		default:
			status.Gaps = append(status.Gaps, "xdr_disabled")
		}
	}

	coreActive := in.CoreConnected
	status.Domains = append(status.Domains, ProtectionDomain{Name: "core", Active: coreActive, Mode: in.CoreMode})
	if !coreActive {
		status.Gaps = append(status.Gaps, "core_disconnected")
	}

	kineticMode := strings.TrimSpace(in.KineticMode)
	// Full protection is about the configured enforcement posture of the layer. A
	// degraded auxiliary sensor is reported in the domain detail and the coverage
	// panel, but it does not silently turn an enforcing Kinetic layer into "off".
	kineticActive := in.KineticEnabled && kineticMode == "block"
	status.Domains = append(status.Domains, ProtectionDomain{Name: "kinetic", Active: kineticActive, Mode: kineticMode, Detail: in.KineticCoverageSummary})
	if !in.KineticEnabled || kineticMode != "block" {
		status.Gaps = append(status.Gaps, "kinetic_not_block")
	}

	l7Active := in.L7Enabled && in.L7Mode == "block"
	status.Domains = append(status.Domains, ProtectionDomain{Name: "l7", Active: l7Active, Mode: in.L7Mode, Detail: in.L7CoverageReason})
	if !l7Active {
		status.Gaps = append(status.Gaps, "l7_not_block")
	}

	evidenceActive := in.EvidenceEnabled && in.EvidenceHealthy
	status.Domains = append(status.Domains, ProtectionDomain{Name: "evidence", Active: evidenceActive, Mode: in.EvidenceVerifyScope})
	if !evidenceActive {
		status.Gaps = append(status.Gaps, "evidence_unhealthy")
	}

	if emergency {
		status.Gaps = append(status.Gaps, "emergency_stop")
	}
	if phase != "enforce" {
		status.Gaps = append(status.Gaps, "release_not_enforce")
	}
	testModeSuffix := in.TestModeSuffix
	if testModeSuffix != "" {
		status.Gaps = append(status.Gaps, "test_mode_no_ip_ban")
	}

	status.Effective = phase == "enforce" && !emergency && kernelActive && xdrActive && coreActive && kineticActive && l7Active && evidenceActive
	switch {
	case emergency:
		status.Level = "emergency"
	case status.Effective:
		status.Level = "full"
	case phase == "observe":
		status.Level = "observe"
	case phase == "canary":
		status.Level = "canary"
	case phase == "degraded":
		status.Level = "degraded"
	default:
		status.Level = "restricted"
	}
	if status.Effective {
		status.Summary = "every protection layer enforces"
	} else if len(status.Gaps) > 0 {
		status.Summary = strings.Join(status.Gaps, ",")
	}
	if testModeSuffix != "" {
		status.Summary += testModeSuffix
	}
	return status
}
