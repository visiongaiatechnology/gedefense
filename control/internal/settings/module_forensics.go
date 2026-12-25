// Code extracted from control package main (Welle 2B: internal/settings).
package settings

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"
)

type ForensicsCasesSettings struct {
	AutoCreate             bool `json:"auto_create"`
	MinimumIncidentScore   int  `json:"minimum_incident_score"`
	MaxCases               int  `json:"max_cases"`
	MaxEvidenceRefsPerCase int  `json:"max_evidence_refs_per_case"`
	MaxObservationsPerCase int  `json:"max_observations_per_case"`
	ListMaxLimit           int  `json:"list_max_limit"`
	CorrelationWindowMins  int  `json:"correlation_window_minutes"`
	AutoCloseAfterHours    int  `json:"auto_close_after_hours"`
}

type ForensicsExportSettings struct {
	IncludeRawRecords  bool  `json:"include_raw_records"`
	IncludePolicyState bool  `json:"include_policy_state"`
	IncludeSystemMeta  bool  `json:"include_system_metadata"`
	RedactInternalIPs  bool  `json:"redact_internal_ips"`
	MaxExportBytes     int64 `json:"max_export_bytes"`
	SigningRequired    bool  `json:"signing_required"`
}

type ForensicsQuarantineSettings struct {
	Enabled         bool     `json:"enabled"`
	AllowedRoots    []string `json:"allowed_roots"`
	ExtraForbidden  []string `json:"extra_forbidden_roots"`
	RestoreFileMode int      `json:"restore_file_mode"`
}

type ForensicsFabricSettings struct {
	Cases      ForensicsCasesSettings      `json:"cases"`
	Export     ForensicsExportSettings     `json:"export"`
	Quarantine ForensicsQuarantineSettings `json:"quarantine"`
}

// QuarantineBuiltinForbidden is immutable. Every entry protects the host or the
// control plane itself, so no Fabric revision may remove one.
var QuarantineBuiltinForbidden = []string{
	"/", "/proc", "/sys", "/dev", "/run",
	"/etc/shadow", "/etc/gshadow", "/etc/passwd", "/etc/group",
	"/etc/vgt/gedefense", "/var/lib/vgt/gedefense", "/opt/vgt/gedefense",
}

func defaultForensicsFabricSettings() ForensicsFabricSettings {
	return ForensicsFabricSettings{
		Cases: ForensicsCasesSettings{
			AutoCreate: true, MinimumIncidentScore: 150,
			MaxCases: 4096, MaxEvidenceRefsPerCase: 256, MaxObservationsPerCase: 256,
			ListMaxLimit: 500, CorrelationWindowMins: 60, AutoCloseAfterHours: 0,
		},
		Export: ForensicsExportSettings{
			IncludeRawRecords: true, IncludePolicyState: true, IncludeSystemMeta: true,
			RedactInternalIPs: false, MaxExportBytes: 32 << 20, SigningRequired: true,
		},
		Quarantine: ForensicsQuarantineSettings{
			Enabled: true, ExtraForbidden: nil, RestoreFileMode: 0o600,
		},
	}
}

func cloneForensicsFabricSettings(in ForensicsFabricSettings) ForensicsFabricSettings {
	out := in
	out.Quarantine.AllowedRoots = append([]string(nil), in.Quarantine.AllowedRoots...)
	out.Quarantine.ExtraForbidden = append([]string(nil), in.Quarantine.ExtraForbidden...)
	return out
}

func validateForensicsFabricSettings(settings *ForensicsFabricSettings) error {
	if settings.Cases.MinimumIncidentScore < 1 || settings.Cases.MinimumIncidentScore > 250 {
		return fmt.Errorf("case creation score threshold must be between 1 and 250")
	}
	if settings.Cases.MaxCases < 1 || settings.Cases.MaxCases > 100000 {
		return fmt.Errorf("case budget must be between 1 and 100000")
	}
	if settings.Cases.MaxEvidenceRefsPerCase < 1 || settings.Cases.MaxEvidenceRefsPerCase > 4096 {
		return fmt.Errorf("per-case evidence budget must be between 1 and 4096")
	}
	if settings.Cases.MaxObservationsPerCase < 1 || settings.Cases.MaxObservationsPerCase > 4096 {
		return fmt.Errorf("per-case observation budget must be between 1 and 4096")
	}
	if settings.Cases.ListMaxLimit < 1 || settings.Cases.ListMaxLimit > 5000 {
		return fmt.Errorf("case list ceiling must be between 1 and 5000")
	}
	if settings.Cases.CorrelationWindowMins < 1 || settings.Cases.CorrelationWindowMins > 43200 {
		return fmt.Errorf("case correlation window must be between 1 and 43200 minutes")
	}
	if settings.Cases.AutoCloseAfterHours < 0 || settings.Cases.AutoCloseAfterHours > 8760 {
		return fmt.Errorf("case auto-close age must be between 0 (never) and 8760 hours")
	}
	if settings.Export.MaxExportBytes < 64<<10 || settings.Export.MaxExportBytes > 1<<30 {
		return fmt.Errorf("export size boundary must be between 64 KiB and 1 GiB")
	}
	if len(settings.Quarantine.AllowedRoots) > 64 || len(settings.Quarantine.ExtraForbidden) > 64 {
		return fmt.Errorf("quarantine root lists are limited to 64 entries each")
	}
	allowed, err := normalizeQuarantineRoots("allowed quarantine root", settings.Quarantine.AllowedRoots)
	if err != nil {
		return err
	}
	extra, err := normalizeQuarantineRoots("forbidden quarantine root", settings.Quarantine.ExtraForbidden)
	if err != nil {
		return err
	}
	// An allowlist entry that overlaps a forbidden root is self-contradictory: it
	// can never be reached, and a nested one would silently disable the denial.
	for _, root := range allowed {
		for _, forbidden := range append(append([]string(nil), QuarantineBuiltinForbidden...), extra...) {
			if root == forbidden || strings.HasPrefix(root, forbidden+"/") || strings.HasPrefix(forbidden, root+"/") {
				return fmt.Errorf("allowed quarantine root %s overlaps the forbidden root %s", root, forbidden)
			}
		}
	}
	settings.Quarantine.AllowedRoots = allowed
	settings.Quarantine.ExtraForbidden = extra
	if settings.Quarantine.RestoreFileMode < 0o400 || settings.Quarantine.RestoreFileMode & ^0o600 != 0 {
		return fmt.Errorf("restore mode must be 0400 or 0600")
	}
	return nil
}

func normalizeQuarantineRoots(label string, roots []string) ([]string, error) {
	seen := make(map[string]struct{}, len(roots))
	out := make([]string, 0, len(roots))
	for _, raw := range roots {
		root := strings.TrimSpace(raw)
		if err := validateAbsoluteCleanPath(label, root); err != nil {
			return nil, err
		}
		if root == "/" {
			return nil, fmt.Errorf("%s must not be the filesystem root", label)
		}
		if _, exists := seen[root]; exists {
			continue
		}
		seen[root] = struct{}{}
		out = append(out, root)
	}
	sort.Strings(out)
	return out, nil
}

func effectiveForensicsSettings(settings RuntimeSettings) ForensicsFabricSettings {
	if settings.Forensics != nil {
		return cloneForensicsFabricSettings(*settings.Forensics)
	}
	return defaultForensicsFabricSettings()
}

type CasePolicy struct {
	// Published distinguishes "no policy has been published yet" from "an operator
	// deliberately switched correlation off". Both are the false zero value, and a
	// case engine that has not been configured must record incidents, not discard
	// them.
	Published       bool
	AutoCreate      bool
	MinimumScore    int
	MaxCases        int
	MaxEvidence     int
	MaxObservations int
	ListMaxLimit    int
	CorrelationMins int
	AutoCloseHours  int
}

func (s ForensicsCasesSettings) Policy() CasePolicy {
	return CasePolicy{
		Published:  true,
		AutoCreate: s.AutoCreate, MinimumScore: s.MinimumIncidentScore,
		MaxCases: s.MaxCases, MaxEvidence: s.MaxEvidenceRefsPerCase,
		MaxObservations: s.MaxObservationsPerCase, ListMaxLimit: s.ListMaxLimit,
		CorrelationMins: s.CorrelationWindowMins, AutoCloseHours: s.AutoCloseAfterHours,
	}
}

// effective substitutes the compiled-in defaults for any unset bound, so a
// partial revision can never remove a limit.
func (p CasePolicy) Effective() CasePolicy {
	defaults := defaultForensicsFabricSettings().Cases.Policy()
	if !p.Published {
		// Fail closed: until an administrator publishes a revision, an incident above
		// the compiled-in score floor becomes a case. The zero value would silently
		// drop every incident, which is the one outcome a forensics engine must never
		// produce.
		p.AutoCreate = defaults.AutoCreate
		p.MinimumScore = defaults.MinimumScore
		p.CorrelationMins = defaults.CorrelationMins
		p.AutoCloseHours = defaults.AutoCloseHours
	}
	if p.MaxCases <= 0 {
		p.MaxCases = defaults.MaxCases
	}
	if p.MaxEvidence <= 0 {
		p.MaxEvidence = defaults.MaxEvidence
	}
	if p.MaxObservations <= 0 {
		p.MaxObservations = defaults.MaxObservations
	}
	if p.ListMaxLimit <= 0 {
		p.ListMaxLimit = defaults.ListMaxLimit
	}
	if p.CorrelationMins <= 0 {
		p.CorrelationMins = defaults.CorrelationMins
	}
	return p
}

type QuarantinePolicy struct {
	Enabled     bool
	Allowed     []string
	Extra       []string
	RestoreMode uint32
}

func (s ForensicsQuarantineSettings) Policy() QuarantinePolicy {
	return QuarantinePolicy{
		Enabled: s.Enabled, Allowed: append([]string(nil), s.AllowedRoots...),
		Extra: append([]string(nil), s.ExtraForbidden...), RestoreMode: uint32(s.RestoreFileMode),
	}
}

// pathForbidden reports whether a path is inside any forbidden root. The built-in
// set is evaluated first and can never be removed by configuration.
func (p QuarantinePolicy) PathForbidden(path string) bool {
	for _, root := range append(append([]string(nil), QuarantineBuiltinForbidden...), p.Extra...) {
		if path == root || (root != "/" && strings.HasPrefix(path, root+"/")) {
			return true
		}
	}
	return false
}

// pathOutsideAllowedRoots reports whether an administered allowlist excludes the
// path. An empty allowlist means every non-forbidden path is permitted, which is
// the compiled-in behaviour.
func (p QuarantinePolicy) PathOutsideAllowedRoots(path string) bool {
	if len(p.Allowed) == 0 {
		return false
	}
	for _, root := range p.Allowed {
		if path == root || strings.HasPrefix(path, root+"/") {
			return false
		}
	}
	return true
}

// redactInternalIPs replaces private, loopback, link-local and carrier-grade NAT
// addresses with a stable token.
//
// The token is derived from the address, so two occurrences of the same host stay
// correlated inside one export while the address itself is not disclosed. Public
// addresses are left untouched: they are the threat indicator the record was
// exported for. Only whole tokens are replaced, so a longer literal that merely
// contains an address-shaped substring is left alone.
func redactInternalIPs(value string) string {
	tokens := strings.FieldsFunc(value, func(r rune) bool {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
			return false
		case r == '.' || r == ':' || r == '%':
			return false
		default:
			return true
		}
	})
	replaced := value
	for _, token := range tokens {
		candidate := token
		if index := strings.IndexByte(candidate, '%'); index > 0 {
			candidate = candidate[:index]
		}
		address := net.ParseIP(candidate)
		if address == nil || !isInternalAddress(address) {
			continue
		}
		replaced = strings.ReplaceAll(replaced, token, internalAddressToken(address))
	}
	return replaced
}

func isInternalAddress(address net.IP) bool {
	return address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() ||
		address.IsLinkLocalMulticast() || address.IsUnspecified() ||
		address.IsInterfaceLocalMulticast() || inCarrierGradeNAT(address)
}

// inCarrierGradeNAT covers 100.64.0.0/10, which net.IP does not classify as
// private but which is never a public threat source.
func inCarrierGradeNAT(address net.IP) bool {
	v4 := address.To4()
	return v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127
}

func internalAddressToken(address net.IP) string {
	digest := sha256.Sum256([]byte("gedefense-internal-address\x00" + address.String()))
	return "internal-" + hex.EncodeToString(digest[:])[:12]
}
