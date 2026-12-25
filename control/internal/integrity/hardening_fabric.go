// STATUS: DIAMANT VGT SUPREME
package integrity

// Welle 4 / W4-I3a: Host Security (Hardening) Fabric administration, moved 1:1
// from control/hardening_fabric.go.
//
// Plan reference: GeDefense 4.2 Security Fabric Control Plane, section 20.
//
// Scope decision: the namespace administers *behaviour* inside a fixed,
// centrally allowed control set. Operators can tune enablement, thresholds,
// detection wiring, response posture and deception content. They cannot invent
// new sysctl keys, new /proc paths, new detection patterns or new response
// primitives, and they cannot disable the anti-poisoning style filters that keep
// the host from being reconfigured into an unsafe state (plan section 43).
//
// The three host-security engines are reached exclusively through the narrow
// RASPApplier / AirlockApplier / DeceptionApplier ports (ports.go); Layer 3
// never imports Morpheus, Airlock or Deception. The root facade converts its
// typed pointers (nil -> nil interface) before delegating.

import (
	"errors"
	"fmt"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

// ---------------------------------------------------------------- posture

// ---------------------------------------------------------------- sysctl

// ------------------------------------------------------------------- RASP

// -------------------------------------------------------------- deception

// ---------------------------------------------------------------- airlock

// ------------------------------------------------------------- namespace

// -------------------------------------------------------- posture assessment

// HardeningDomainFinding is one required-domain verdict of the periodic posture
// evaluation.
type HardeningDomainFinding struct {
	Domain    string `json:"domain"`
	Title     string `json:"title"`
	Score     int    `json:"score"`
	State     string `json:"state"`
	Reason    string `json:"reason"`
	Threshold int    `json:"threshold"`
}

// assessHardeningPosture evaluates required domains against the administrable
// thresholds. A required domain that produced no measurable check is reported as
// UNAVAILABLE rather than quietly dropped: an unevaluable control is not a
// passing control, so removing a domain from the required list cannot turn a red
// posture green.
func assessHardeningPosture(posture HardeningPosture, cfg settings.HardeningPostureSettings) []HardeningDomainFinding {
	byDomain := make(map[string]HardeningDomain, len(posture.Domains))
	for _, domain := range posture.Domains {
		byDomain[domain.ID] = domain
	}
	findings := make([]HardeningDomainFinding, 0, len(cfg.RequiredDomains))
	for _, id := range cfg.RequiredDomains {
		threshold := cfg.StrongThreshold
		domain, ok := byDomain[id]
		if !ok {
			findings = append(findings, HardeningDomainFinding{
				Domain: id, Title: hardeningDomainTitle(id), Score: 0, State: "UNAVAILABLE",
				Reason: "no measurable control was available for this domain", Threshold: threshold,
			})
			continue
		}
		state := "PROTECTED"
		reason := "domain score meets the required threshold"
		if domain.Score < cfg.BasicThreshold {
			state = "CRITICAL"
			reason = "domain score is below the basic threshold"
		} else if domain.Score < threshold {
			state = "WEAK"
			reason = "domain score is below the strong threshold"
		}
		findings = append(findings, HardeningDomainFinding{
			Domain: id, Title: domain.Title, Score: domain.Score, State: state, Reason: reason, Threshold: threshold,
		})
	}
	return findings
}

// AssessHardeningPosture is the W4-I3a export shim for the root facade;
// package-internal callers keep using assessHardeningPosture.
func AssessHardeningPosture(posture HardeningPosture, cfg settings.HardeningPostureSettings) []HardeningDomainFinding {
	return assessHardeningPosture(posture, cfg)
}

// buildSysctlProfiles expands administrable profile definitions into the
// key/value sets the transaction applier applies. Every value comes from the
// centrally allowed control definitions: an operator selects controls, and can
// never author a kernel key or value.
func buildSysctlProfiles(profiles []settings.SysctlProfileSettings) (map[string]SysctlProfile, error) {
	out := make(map[string]SysctlProfile, len(profiles))
	for _, profile := range profiles {
		values := make(map[string]string)
		for _, control := range profile.Controls {
			definition, ok := settings.SysctlControlDefinitions[control]
			if !ok {
				return nil, fmt.Errorf("sysctl control %q is not centrally allowed", control)
			}
			for key, value := range definition.Values {
				values[key] = value
			}
		}
		if len(values) == 0 {
			return nil, fmt.Errorf("sysctl profile %q resolves to no kernel key", profile.Name)
		}
		out[profile.Name] = SysctlProfile{Name: profile.Name, Values: values}
	}
	return out, nil
}

// BuildSysctlProfiles is the W4-I3a export shim for the root facade and its
// test-only built-in-profile helper; Layer 3 keeps using buildSysctlProfiles.
func BuildSysctlProfiles(profiles []settings.SysctlProfileSettings) (map[string]SysctlProfile, error) {
	return buildSysctlProfiles(profiles)
}

// UpdateProfiles republishes the administrable sysctl profile set. The control
// vocabulary stays closed; only the named selections are administrable.
func (a *SysctlTransactionApplier) UpdateProfiles(settingsArg settings.HardeningSysctlSettings) error {
	if a == nil {
		return nil
	}
	profiles, err := buildSysctlProfiles(settingsArg.Profiles)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.profiles = profiles
	a.defaultProfile = settingsArg.DefaultProfile
	a.allowAdHocControls = settingsArg.AllowAdHocControls
	return nil
}

// boolToDecision selects one of two strings from an administrative boolean. It
// keeps response-posture branches explicit instead of nesting conditionals in
// detection code.
func boolToDecision(condition bool, whenTrue, whenFalse string) string {
	if condition {
		return whenTrue
	}
	return whenFalse
}

// BoolToDecision is the W4-I3a export shim for the root facade (morpheus_rasp.go);
// package-internal callers keep using boolToDecision.
func BoolToDecision(condition bool, whenTrue, whenFalse string) string {
	return boolToDecision(condition, whenTrue, whenFalse)
}

// ApplyHardeningPolicy projects the Host Security namespace onto the engines
// that consume it. It is a single choke point so a revision can never reach one
// host-security engine and not the others. The ports are satisfied by
// *MorpheusRASP, *AirlockInspector and *DeceptionEngine; the root facade turns a
// nil root pointer into a nil port so a missing engine is skipped exactly as
// the historical `if x != nil` guards did.
func ApplyHardeningPolicy(fabric settings.HardeningFabricSettings, morpheus RASPApplier, airlock AirlockApplier, deception DeceptionApplier) error {
	if morpheus != nil {
		morpheus.ApplyPolicy(fabric.RASP)
	}
	if airlock != nil {
		if err := airlock.ApplyPolicy(fabric.Airlock); err != nil {
			return fmt.Errorf("apply airlock policy: %w", err)
		}
	}
	if deception != nil {
		if _, _, err := deception.ApplyPolicy(fabric.Deception); err != nil {
			return fmt.Errorf("apply deception policy: %w", err)
		}
	}
	return nil
}

// errHardeningDisabled is returned by apply helpers when the operator switched a
// subsystem off, so callers can distinguish "off" from "failed".
var errHardeningDisabled = errors.New("hardening subsystem disabled")
