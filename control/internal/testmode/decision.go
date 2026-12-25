package testmode

import (
	"fmt"
	"strings"
	"time"
)

// SuppressesIPBan is the pure decision function. Expired settings are always
// inactive, independently of any caller, timer or restart. The source is the
// enforcement path ("kinetic" or "xdr"); every other source is never suppressed.
func SuppressesIPBan(settings *Settings, target string, source string, now time.Time) (bool, string) {
	if settings == nil || !settings.Enabled {
		return false, ""
	}
	exp, err := ParseExpiry(settings)
	if err != nil {
		return false, ""
	}
	if !now.UTC().Before(exp) {
		return false, "expired"
	}
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "kinetic":
		if !settings.SuppressKineticBans {
			return false, ""
		}
	case "xdr":
		if !settings.SuppressXDRIPBans {
			return false, ""
		}
	default:
		return false, ""
	}
	if !TargetAllowed(settings.AllowedCIDRs, target) {
		return false, ""
	}
	return true, fmt.Sprintf("test mode allows %s suppression for %s until %s", strings.ToLower(source), target, exp.Format(time.RFC3339))
}

// ProtectionSuffix is non-empty exactly while an unexpired test-mode window is
// in effect. deriveProtectionStatus uses it to add the honest
// test_mode_no_ip_ban gap and the operator-visible summary suffix.
func ProtectionSuffix(settings *Settings, now time.Time) string {
	if settings == nil || !settings.Enabled {
		return ""
	}
	exp, err := ParseExpiry(settings)
	if err != nil || !now.UTC().Before(exp) {
		return ""
	}
	return fmt.Sprintf(" (test-mode: no IP bans for %s until %s)", strings.Join(settings.AllowedCIDRs, ","), exp.Format(time.RFC3339))
}
