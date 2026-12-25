package testmode

import "time"

const (
	// MaxTTL is the hard upper bound for an enabled test-mode window.
	MaxTTL = 24 * time.Hour
	// MinIPv4Prefix is the narrowest allowed IPv4 CIDR (a /24 is allowed, a
	// /23 or broader is rejected).
	MinIPv4Prefix = 24
	// MinIPv6Prefix is the narrowest allowed IPv6 CIDR (a /64 is allowed, a
	// /63 or broader is rejected).
	MinIPv6Prefix = 64
	// MaxCIDRs bounds the number of allowed_cidrs entries in one document.
	MaxCIDRs = 64
	// MaxReasonBytes bounds the operator-supplied reason after trimming.
	MaxReasonBytes = 512

	// EventEnabled is the evidence/event kind for activation or update.
	EventEnabled = "MODE.TEST_MODE_ENABLED"
	// EventSuppressed is the evidence/event kind for a withheld IP ban.
	EventSuppressed = "MODE.TEST_MODE_SUPPRESSED_BAN"
	// EventExpired is emitted once per expires_at value when the window lapses.
	EventExpired = "MODE.TEST_MODE_EXPIRED"
	// EventDisabled is the evidence/event kind for deactivation.
	EventDisabled = "MODE.TEST_MODE_DISABLED"

	// ActionKinetic is the incident/evidence action for a suppressed Kinetic
	// block (it names the would-have-been block without claiming a ban).
	ActionKinetic = "block_without_ban"
	// ActionXDR is the evidence action for a suppressed XDR IP containment.
	ActionXDR = "would_contain_ip_suppressed"
	// CounterName is the internal counter name documented for the suppressed
	// bans; the Prometheus surface prefixes it with gedefense_.
	CounterName = "bans_suppressed_test_mode_total"
)

// Settings is an opt-in, TTL-bounded test aid for first-start and automated
// lab runs. It never disables detection or enforcement layers; it only
// suppresses the persistent IP-ban mutation for explicitly listed test targets
// while all other response evidence is still written.
//
// JSON tags, field order and omitempty semantics are part of the persisted
// runtime-settings document and must stay byte-stable: a document persisted
// before this namespace existed must still authenticate against its MAC.
type Settings struct {
	Enabled             bool     `json:"enabled"`
	AllowedCIDRs        []string `json:"allowed_cidrs,omitempty"`
	SuppressKineticBans bool     `json:"suppress_kinetic_bans"`
	SuppressXDRIPBans   bool     `json:"suppress_xdr_ip_bans"`
	ExpiresAt           string   `json:"expires_at,omitempty"`
	Reason              string   `json:"reason,omitempty"`
}

// CloneSettings returns a deep copy of in. The AllowedCIDRs slice is copied so
// callers can normalize, persist or hand out a copy without mutating the live
// settings snapshot. A nil slice stays nil, matching the historical clone.
func CloneSettings(in Settings) Settings {
	out := in
	out.AllowedCIDRs = append([]string(nil), in.AllowedCIDRs...)
	return out
}
