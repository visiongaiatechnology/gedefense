// STATUS: DIAMANT VGT SUPREME
//
// Wave 2B: the pure explainability vocabulary and evidence-hash derivation.
// The engine-bound composition (pipeline stages, capability state, permit
// context and blindspots) stays in package main where *XDREngine lives; the
// fields, hash validation and bounded evidence-hash list are engine-independent
// and live here so future L3 engines can share the exact same block shape.
package policy

import "strings"

// FindingExplainability is the mandatory explainability block of a finding.
type FindingExplainability struct {
	Stages                  []string `json:"stages,omitempty"`
	Rules                   []string `json:"rules,omitempty"`
	EvidenceHashes          []string `json:"evidence_hashes,omitempty"`
	CapabilityStatus        string   `json:"capability_status,omitempty"`
	ExoneratingEvidenceHint string   `json:"exonerating_evidence_hint,omitempty"`
	Blindspots              []string `json:"blindspots,omitempty"`
}

// ValidEvidenceHash reports whether a value is a lowercase/uppercase SHA-256
// hex digest. Only hashes that already exist on the incident are copied.
func ValidEvidenceHash(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, character := range value {
		if (character < '0' || character > '9') &&
			(character < 'a' || character > 'f') &&
			(character < 'A' || character > 'F') {
			return false
		}
	}
	return true
}

// ExplainabilityEvidenceHashes lists existing evidence digests of a finding
// (command, body, evidence root, record hash), validated, deduplicated and
// bounded to eight lowercase entries. Empty candidates are ignored.
func ExplainabilityEvidenceHashes(commandSHA256, bodySHA256, evidenceRoot, recordHash string) []string {
	out := make([]string, 0, 4)
	seen := make(map[string]struct{}, 4)
	for _, candidate := range []string{commandSHA256, bodySHA256, evidenceRoot, recordHash} {
		if !ValidEvidenceHash(candidate) {
			continue
		}
		lowered := strings.ToLower(candidate)
		if _, duplicate := seen[lowered]; duplicate {
			continue
		}
		seen[lowered] = struct{}{}
		out = append(out, lowered)
		if len(out) >= 8 {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
