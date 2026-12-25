package testmode

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

// ParseExpiry parses the RFC3339 expires_at value and normalizes it to UTC.
// Error texts are part of the operator-visible validation contract.
func ParseExpiry(settings *Settings) (time.Time, error) {
	if settings == nil {
		return time.Time{}, errors.New("test mode settings are nil")
	}
	raw := strings.TrimSpace(settings.ExpiresAt)
	if raw == "" {
		return time.Time{}, errors.New("test_mode.expires_at is required")
	}
	exp, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, errors.New("test_mode.expires_at must be RFC3339")
	}
	return exp.UTC(), nil
}

// NormalizeCIDR accepts an IP or CIDR, normalizes it and rejects broad ranges:
// IPv4 must be /24 or narrower, IPv6 /64 or narrower. 0.0.0.0/0, ::/0 and
// unspecified addresses are refused by config.NormalizeTarget as well.
func NormalizeCIDR(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("test_mode allowed CIDR is empty")
	}
	normalized, err := config.NormalizeTarget(s)
	if err != nil {
		return "", fmt.Errorf("test_mode allowed CIDR %q: %w", raw, err)
	}
	_, network, err := net.ParseCIDR(normalized)
	if err != nil {
		return "", fmt.Errorf("test_mode allowed CIDR %q is invalid", raw)
	}
	ones, bits := network.Mask.Size()
	if bits == 32 && ones < MinIPv4Prefix {
		return "", fmt.Errorf("test_mode allowed CIDR %q is broader than /%d", raw, MinIPv4Prefix)
	}
	if bits == 128 && ones < MinIPv6Prefix {
		return "", fmt.Errorf("test_mode allowed CIDR %q is broader than /%d", raw, MinIPv6Prefix)
	}
	return network.String(), nil
}

// TargetAllowed reports whether the complete target network is inside one of
// the explicitly allowed test CIDRs. A broad target can never inherit
// permission from a narrower /32 entry. Malformed entries are ignored so a
// corrupt allow entry fails closed instead of widening the decision.
func TargetAllowed(allowedCIDRs []string, target string) bool {
	normalized, err := config.NormalizeTarget(target)
	if err != nil {
		return false
	}
	_, targetNet, err := net.ParseCIDR(normalized)
	if err != nil {
		return false
	}
	tOnes, tBits := targetNet.Mask.Size()
	for _, raw := range allowedCIDRs {
		_, allowedNet, pErr := net.ParseCIDR(strings.TrimSpace(raw))
		if pErr != nil {
			continue
		}
		aOnes, aBits := allowedNet.Mask.Size()
		if aBits != tBits || tOnes < aOnes {
			continue
		}
		if allowedNet.Contains(targetNet.IP) {
			return true
		}
	}
	return false
}

// ValidateSettings is the fail-closed validator for the test-mode namespace.
// allowExpired=true is used by the settings store (load/persist and generic
// settings updates): an expired window is inactive, never a reason to reject an
// otherwise authenticated document. API activation uses allowExpired=false,
// which additionally requires a future expiry <= 24h.
//
// On success the settings value is normalized in place (CIDRs trimmed,
// deduplicated and sorted; expires_at and reason trimmed), exactly as the
// historical package-main validator did.
func ValidateSettings(settings *Settings, now time.Time, allowExpired bool) error {
	if settings == nil {
		return nil
	}
	if len(settings.AllowedCIDRs) > MaxCIDRs {
		return fmt.Errorf("test_mode.allowed_cidrs exceeds %d entries", MaxCIDRs)
	}
	normalized := make([]string, 0, len(settings.AllowedCIDRs))
	seen := make(map[string]struct{}, len(settings.AllowedCIDRs))
	for _, raw := range settings.AllowedCIDRs {
		cidr, err := NormalizeCIDR(raw)
		if err != nil {
			return err
		}
		if _, duplicate := seen[cidr]; duplicate {
			continue
		}
		seen[cidr] = struct{}{}
		normalized = append(normalized, cidr)
	}
	sort.Strings(normalized)
	settings.AllowedCIDRs = normalized
	settings.ExpiresAt = strings.TrimSpace(settings.ExpiresAt)
	settings.Reason = strings.TrimSpace(settings.Reason)
	if len(settings.Reason) > MaxReasonBytes {
		return fmt.Errorf("test_mode.reason exceeds %d bytes", MaxReasonBytes)
	}
	if settings.Enabled {
		if len(settings.AllowedCIDRs) == 0 {
			return errors.New("test_mode.enabled requires at least one valid allowed_cidr")
		}
		if !settings.SuppressKineticBans && !settings.SuppressXDRIPBans {
			return errors.New("test_mode.enabled requires suppress_kinetic_bans and/or suppress_xdr_ip_bans")
		}
		exp, err := ParseExpiry(settings)
		if err != nil {
			return err
		}
		if exp.After(now.Add(MaxTTL)) {
			return errors.New("test_mode.expires_at must not be more than 24h in the future")
		}
		if !allowExpired && !exp.After(now) {
			return errors.New("test_mode.expires_at must be in the future")
		}
		return nil
	}
	if settings.ExpiresAt != "" {
		if _, err := ParseExpiry(settings); err != nil {
			return err
		}
	}
	return nil
}
