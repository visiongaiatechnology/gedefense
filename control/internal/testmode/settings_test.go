package testmode

import (
	"encoding/json"
	"testing"
	"time"
)

// TestContractConstants pins the wire-visible and operator-visible values to
// their historical package-main values. They are persisted evidence/event
// kinds, incident actions and TTL/CIDR bounds, not arbitrary internal names.
func TestContractConstants(t *testing.T) {
	t.Parallel()
	if MaxTTL != 24*time.Hour || MinIPv4Prefix != 24 || MinIPv6Prefix != 64 || MaxCIDRs != 64 || MaxReasonBytes != 512 {
		t.Fatalf("test-mode bounds changed: MaxTTL=%s MinIPv4Prefix=%d MinIPv6Prefix=%d MaxCIDRs=%d MaxReasonBytes=%d",
			MaxTTL, MinIPv4Prefix, MinIPv6Prefix, MaxCIDRs, MaxReasonBytes)
	}
	values := map[string]string{
		"EventEnabled":    EventEnabled,
		"EventSuppressed": EventSuppressed,
		"EventExpired":    EventExpired,
		"EventDisabled":   EventDisabled,
		"ActionKinetic":   ActionKinetic,
		"ActionXDR":       ActionXDR,
		"CounterName":     CounterName,
	}
	want := map[string]string{
		"EventEnabled":    "MODE.TEST_MODE_ENABLED",
		"EventSuppressed": "MODE.TEST_MODE_SUPPRESSED_BAN",
		"EventExpired":    "MODE.TEST_MODE_EXPIRED",
		"EventDisabled":   "MODE.TEST_MODE_DISABLED",
		"ActionKinetic":   "block_without_ban",
		"ActionXDR":       "would_contain_ip_suppressed",
		"CounterName":     "bans_suppressed_test_mode_total",
	}
	for name, got := range values {
		if got != want[name] {
			t.Errorf("%s = %q, want %q", name, got, want[name])
		}
	}
}

// TestSettingsJSONShapeStable guards the persisted runtime-settings document:
// field order, tags and omitempty semantics decide whether an existing file
// still authenticates against its stored MAC/HMAC.
func TestSettingsJSONShapeStable(t *testing.T) {
	t.Parallel()
	zero, err := json.Marshal(Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(zero), `{"enabled":false,"suppress_kinetic_bans":false,"suppress_xdr_ip_bans":false}`; got != want {
		t.Fatalf("zero settings JSON = %s, want %s", got, want)
	}
	doc := Settings{
		Enabled:             true,
		AllowedCIDRs:        []string{"192.168.56.101/32"},
		SuppressKineticBans: true,
		SuppressXDRIPBans:   true,
		ExpiresAt:           "2026-12-23T13:00:00Z",
		Reason:              "lab",
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"enabled":true,"allowed_cidrs":["192.168.56.101/32"],"suppress_kinetic_bans":true,"suppress_xdr_ip_bans":true,"expires_at":"2026-12-23T13:00:00Z","reason":"lab"}`
	if string(encoded) != want {
		t.Fatalf("settings JSON = %s, want %s", encoded, want)
	}
	var roundTrip Settings
	if err := json.Unmarshal(encoded, &roundTrip); err != nil {
		t.Fatalf("unmarshal settings: %v", err)
	}
	if roundTrip.Enabled != doc.Enabled || roundTrip.SuppressKineticBans != doc.SuppressKineticBans ||
		roundTrip.SuppressXDRIPBans != doc.SuppressXDRIPBans || roundTrip.ExpiresAt != doc.ExpiresAt ||
		roundTrip.Reason != doc.Reason || len(roundTrip.AllowedCIDRs) != 1 || roundTrip.AllowedCIDRs[0] != doc.AllowedCIDRs[0] {
		t.Fatalf("settings JSON round-trip changed the value: %+v", roundTrip)
	}
}
