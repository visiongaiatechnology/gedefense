// Code extracted from control package main (Welle 2B: internal/settings).
package settings

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type BootTrustFabricSettings struct {
	TTLSeconds              int      `json:"ttl_seconds"`
	RequiredPCRSelection    []int    `json:"required_pcr_selection"`
	RequiredKernelArguments []string `json:"required_kernel_arguments"`
	RequireSecureBoot       bool     `json:"require_secure_boot"`
	RequireKernelLockdown   bool     `json:"require_kernel_lockdown"`
	RequireAttestation      bool     `json:"require_attestation"`
	MaxKernelImageBytes     int64    `json:"max_kernel_image_bytes"`
	MaxEvidenceTextBytes    int64    `json:"max_evidence_text_bytes"`
}

// BootTrustPolicy is the compiled view read by the probe.
type BootTrustPolicy struct {
	RequiredPCRs        []int
	RequiredArguments   []string
	RequireSecureBoot   bool
	RequireLockdown     bool
	RequireAttestation  bool
	MaxKernelImageBytes int64
	MaxEvidenceText     int64
}

// effective substitutes the compiled-in defaults for any unset bound, so a
// zero-valued policy can never widen a read or disable a check.
func (p BootTrustPolicy) Effective() BootTrustPolicy {
	defaults := defaultBootTrustFabricSettings().Policy()
	if len(p.RequiredPCRs) == 0 {
		p.RequiredPCRs = defaults.RequiredPCRs
	}
	if len(p.RequiredArguments) == 0 {
		p.RequiredArguments = defaults.RequiredArguments
	}
	if p.MaxKernelImageBytes <= 0 {
		p.MaxKernelImageBytes = defaults.MaxKernelImageBytes
	}
	if p.MaxEvidenceText <= 0 {
		p.MaxEvidenceText = defaults.MaxEvidenceText
	}
	return p
}

const (
	BootTrustPCRFloor          = 0
	BootTrustPCRCeiling        = 23
	BootTrustEvidenceFloor     = 4 << 10
	BootTrustEvidenceCeiling   = 4 << 20
	BootTrustKernelFloor       = 1 << 20
	BootTrustKernelCeiling     = 4 << 30
	BootTrustArgumentLimit     = 32
	BootTrustTTLFloorSeconds   = 5
	BootTrustTTLCeilingSeconds = 86400
)

// defaultBootTrustFabricSettings mirrors the compiled-in boot evidence policy.
func defaultBootTrustFabricSettings() BootTrustFabricSettings {
	return BootTrustFabricSettings{
		TTLSeconds:              300,
		RequiredPCRSelection:    []int{0, 2, 4, 7, 9, 11, 12},
		RequiredKernelArguments: []string{"init_on_alloc=1", "init_on_free=1", "randomize_kstack_offset=on", "module.sig_enforce=1"},
		RequireSecureBoot:       false,
		RequireKernelLockdown:   false,
		RequireAttestation:      false,
		MaxKernelImageBytes:     256 << 20,
		MaxEvidenceTextBytes:    64 << 10,
	}
}

func cloneBootTrustFabricSettings(in BootTrustFabricSettings) BootTrustFabricSettings {
	out := in
	out.RequiredPCRSelection = append([]int(nil), in.RequiredPCRSelection...)
	out.RequiredKernelArguments = append([]string(nil), in.RequiredKernelArguments...)
	return out
}

func validateBootTrustFabricSettings(settings *BootTrustFabricSettings) error {
	if settings.TTLSeconds < BootTrustTTLFloorSeconds || settings.TTLSeconds > BootTrustTTLCeilingSeconds {
		return fmt.Errorf("boot evidence cache lifetime must be between %d and %d seconds", BootTrustTTLFloorSeconds, BootTrustTTLCeilingSeconds)
	}
	if len(settings.RequiredPCRSelection) == 0 || len(settings.RequiredPCRSelection) > 24 {
		return fmt.Errorf("required PCR selection must contain between 1 and 24 registers")
	}
	seenPCRs := make(map[int]struct{}, len(settings.RequiredPCRSelection))
	pcrSelection := make([]int, 0, len(settings.RequiredPCRSelection))
	for _, pcr := range settings.RequiredPCRSelection {
		if pcr < BootTrustPCRFloor || pcr > BootTrustPCRCeiling {
			return fmt.Errorf("PCR index %d is outside the 0-%d range", pcr, BootTrustPCRCeiling)
		}
		if _, exists := seenPCRs[pcr]; exists {
			continue
		}
		seenPCRs[pcr] = struct{}{}
		pcrSelection = append(pcrSelection, pcr)
	}
	// The attestation declares its selection in order, so the expected selection
	// is compared in order: it must be sorted to be reproducible.
	sort.Ints(pcrSelection)
	settings.RequiredPCRSelection = pcrSelection

	if len(settings.RequiredKernelArguments) > BootTrustArgumentLimit {
		return fmt.Errorf("required kernel argument list exceeds %d entries", BootTrustArgumentLimit)
	}
	seenArgs := make(map[string]struct{}, len(settings.RequiredKernelArguments))
	args := make([]string, 0, len(settings.RequiredKernelArguments))
	for _, raw := range settings.RequiredKernelArguments {
		argument := strings.TrimSpace(raw)
		if argument == "" {
			continue
		}
		if len(argument) > 128 || strings.ContainsAny(argument, " \t\r\n\x00") || !strings.Contains(argument, "=") {
			return fmt.Errorf("required kernel argument %q must be a single key=value token", raw)
		}
		if _, exists := seenArgs[argument]; exists {
			continue
		}
		seenArgs[argument] = struct{}{}
		args = append(args, argument)
	}
	sort.Strings(args)
	settings.RequiredKernelArguments = args

	if settings.MaxEvidenceTextBytes < BootTrustEvidenceFloor || settings.MaxEvidenceTextBytes > BootTrustEvidenceCeiling {
		return fmt.Errorf("boot evidence read bound must be between 4 KiB and 4 MiB")
	}
	if settings.MaxKernelImageBytes < BootTrustKernelFloor || settings.MaxKernelImageBytes > BootTrustKernelCeiling {
		return fmt.Errorf("kernel image bound must be between 1 MiB and 4 GiB")
	}
	return nil
}

func (s BootTrustFabricSettings) Policy() BootTrustPolicy {
	return BootTrustPolicy{
		RequiredPCRs:        append([]int(nil), s.RequiredPCRSelection...),
		RequiredArguments:   append([]string(nil), s.RequiredKernelArguments...),
		RequireSecureBoot:   s.RequireSecureBoot,
		RequireLockdown:     s.RequireKernelLockdown,
		RequireAttestation:  s.RequireAttestation,
		MaxKernelImageBytes: s.MaxKernelImageBytes,
		MaxEvidenceText:     s.MaxEvidenceTextBytes,
	}
}

// effectiveBootTrustSettings returns the persisted Boot Trust namespace.
func effectiveBootTrustSettings(settings RuntimeSettings) BootTrustFabricSettings {
	if settings.BootTrust != nil {
		return cloneBootTrustFabricSettings(*settings.BootTrust)
	}
	return defaultBootTrustFabricSettings()
}

type PolicyTrustFabricSettings struct {
	RequireSigned         bool   `json:"require_signed"`
	MinimumGeneration     uint64 `json:"minimum_generation"`
	VerifyIntervalSeconds int    `json:"verify_interval_seconds"`
	MaxStateBytes         int64  `json:"max_state_bytes"`
}

const (
	PolicyTrustStateFloorBytes = 64 << 10
	PolicyTrustStateCeilBytes  = 512 << 20
	PolicyTrustVerifyFloor     = 30
	PolicyTrustVerifyCeiling   = 86400
)

func defaultPolicyTrustFabricSettings() PolicyTrustFabricSettings {
	return PolicyTrustFabricSettings{
		RequireSigned:         true,
		MinimumGeneration:     bootstrapPolicyGenerationFloor,
		VerifyIntervalSeconds: 900,
		MaxStateBytes:         64 << 20,
	}
}

func validatePolicyTrustFabricSettings(settings *PolicyTrustFabricSettings) error {
	if settings.VerifyIntervalSeconds < PolicyTrustVerifyFloor || settings.VerifyIntervalSeconds > PolicyTrustVerifyCeiling {
		return fmt.Errorf("policy verification interval must be between %d and %d seconds", PolicyTrustVerifyFloor, PolicyTrustVerifyCeiling)
	}
	if settings.MaxStateBytes < PolicyTrustStateFloorBytes || settings.MaxStateBytes > PolicyTrustStateCeilBytes {
		return fmt.Errorf("policy state read bound must be between 64 KiB and 512 MiB")
	}
	return nil
}

// effectivePolicyTrustSettings returns the persisted Policy Trust namespace.
func effectivePolicyTrustSettings(settings RuntimeSettings) PolicyTrustFabricSettings {
	if settings.PolicyTrust != nil {
		return *settings.PolicyTrust
	}
	return defaultPolicyTrustFabricSettings()
}

// formatPCRSelection renders a PCR index list in the canonical ascending form
// used by the attestation contract.
func formatPCRSelection(pcrs []int) string {
	parts := make([]string, 0, len(pcrs))
	for _, pcr := range pcrs {
		parts = append(parts, strconv.Itoa(pcr))
	}
	return strings.Join(parts, ",")
}
