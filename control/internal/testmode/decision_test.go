package testmode

import (
	"strings"
	"testing"
	"time"
)

func fixtureSettings(now time.Time, cidrs []string, kinetic, xdr bool, ttl time.Duration) *Settings {
	return &Settings{
		Enabled:             true,
		AllowedCIDRs:        append([]string(nil), cidrs...),
		SuppressKineticBans: kinetic,
		SuppressXDRIPBans:   xdr,
		ExpiresAt:           now.Add(ttl).UTC().Format(time.RFC3339),
		Reason:              "unit test",
	}
}

func TestParseExpiry(t *testing.T) {
	t.Parallel()
	if _, err := ParseExpiry(nil); err == nil || err.Error() != "test mode settings are nil" {
		t.Fatalf("nil settings error = %v, want explicit nil error", err)
	}
	for name, raw := range map[string]string{
		"empty":   "",
		"spaces":  "   ",
		"no time": "2026-12-23",
		"words":   "tomorrow",
	} {
		if _, err := ParseExpiry(&Settings{ExpiresAt: raw}); err == nil {
			t.Errorf("%s: ParseExpiry accepted %q", name, raw)
		}
	}
	got, err := ParseExpiry(&Settings{ExpiresAt: " 2026-12-23T13:00:00+02:00 "})
	if err != nil {
		t.Fatalf("valid offset expiry rejected: %v", err)
	}
	want := time.Date(2026, 12, 23, 11, 0, 0, 0, time.UTC)
	if !got.Equal(want) || got.Location() != time.UTC {
		t.Fatalf("ParseExpiry = %s (%s), want %s UTC", got, got.Location(), want)
	}
}

func TestNormalizeCIDR(t *testing.T) {
	t.Parallel()
	valid := map[string]string{
		"192.168.56.101":        "192.168.56.101/32",
		" 192.168.56.101/32 ":   "192.168.56.101/32",
		"192.168.56.0/24":       "192.168.56.0/24",
		"192.168.56.7/24":       "192.168.56.0/24",
		"2001:db8::1":           "2001:db8::1/128",
		"2001:db8:0:1::/64":     "2001:db8:0:1::/64",
		"2001:db8::1234/128":    "2001:db8::1234/128",
		"198.51.100.255/32":     "198.51.100.255/32",
		"2001:db8::ffff:0:0/96": "2001:db8::ffff:0:0/96",
	}
	for raw, want := range valid {
		got, err := NormalizeCIDR(raw)
		if err != nil {
			t.Errorf("NormalizeCIDR(%q) error: %v", raw, err)
			continue
		}
		if got != want {
			t.Errorf("NormalizeCIDR(%q) = %q, want %q", raw, got, want)
		}
	}
	invalid := []struct {
		raw  string
		want string
	}{
		{"", "is empty"},
		{"  ", "is empty"},
		{"not-an-ip", "test_mode allowed CIDR"},
		{"0.0.0.0/0", "test_mode allowed CIDR"},
		{"::/0", "test_mode allowed CIDR"},
		{"192.168.56.0/23", "broader than /24"},
		{"192.168.56.0/16", "broader than /24"},
		{"2001:db8::/63", "broader than /64"},
		{"2001:db8::/48", "broader than /64"},
		{"192.168.56.101/33", "test_mode allowed CIDR"},
	}
	for _, tc := range invalid {
		got, err := NormalizeCIDR(tc.raw)
		if err == nil {
			t.Errorf("NormalizeCIDR(%q) = %q, want error", tc.raw, got)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("NormalizeCIDR(%q) error = %q, want substring %q", tc.raw, err, tc.want)
		}
	}
}

func TestTargetAllowed(t *testing.T) {
	t.Parallel()
	allowed := []string{
		"192.168.56.101/32",
		"2001:db8::1/128",
		"198.51.100.0/24",
		"not-a-cidr",
		"192.168.56.101", // bare host entries are not CIDRs and must fail closed
	}
	cases := map[string]bool{
		"192.168.56.101":    true,
		"192.168.56.101/32": true,
		"192.168.56.102/32": false,
		"192.168.56.0/24":   false, // broad target cannot inherit from a /32
		"198.51.100.77":     true,
		"198.51.100.0/24":   true,
		"198.51.100.0/23":   false, // broader than the allowed /24
		"198.51.101.1/32":   false,
		"2001:db8::1":       true,
		"2001:db8::1/128":   true,
		"2001:db8::2/128":   false,
		"2001:db8::/64":     false,
		"::/0":              false,
		"0.0.0.0/0":         false,
		"not-an-ip":         false,
		"192.168.56.101/33": false,
		"198.51.100.77/32":  true,
		"198.51.100.77/31":  true, // narrower than the allowed /24 and inside it
	}
	for target, want := range cases {
		if got := TargetAllowed(allowed, target); got != want {
			t.Errorf("TargetAllowed(allowed, %q) = %t, want %t", target, got, want)
		}
	}
	if TargetAllowed(nil, "192.168.56.101/32") {
		t.Fatal("empty allow list allowed a target")
	}
	if !TargetAllowed([]string{"192.168.56.0/24"}, "192.168.56.101/32") {
		t.Fatal("a /32 inside an allowed /24 must be allowed")
	}
	if TargetAllowed([]string{"192.168.56.0/24"}, "192.168.57.0/24") {
		t.Fatal("a /24 outside the allowed /24 must be rejected")
	}
	if TargetAllowed([]string{"192.168.56.0/24"}, "192.168.0.0/16") {
		t.Fatal("a broad target must not inherit permission from a narrower allowed CIDR")
	}
}

func TestSuppressesIPBan(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	active := fixtureSettings(now, []string{"192.168.56.101/32", "2001:db8::1/128"}, true, false, time.Hour)

	if ok, why := SuppressesIPBan(nil, "192.168.56.101/32", "kinetic", now); ok || why != "" {
		t.Fatalf("nil settings suppressed: ok=%t why=%q", ok, why)
	}
	if ok, why := SuppressesIPBan(&Settings{Enabled: false}, "192.168.56.101/32", "kinetic", now); ok || why != "" {
		t.Fatalf("disabled settings suppressed: ok=%t why=%q", ok, why)
	}
	if ok, why := SuppressesIPBan(&Settings{Enabled: true, ExpiresAt: "bad"}, "192.168.56.101/32", "kinetic", now); ok || why != "" {
		t.Fatalf("invalid expiry suppressed: ok=%t why=%q", ok, why)
	}
	if ok, why := SuppressesIPBan(active, "192.168.56.101/32", "kinetic", now); !ok ||
		why != "test mode allows kinetic suppression for 192.168.56.101/32 until 2026-12-23T13:00:00Z" {
		t.Fatalf("listed kinetic target: ok=%t why=%q", ok, why)
	}
	if ok, _ := SuppressesIPBan(active, "192.168.56.101/32", "KINETIC", now); !ok {
		t.Fatal("source comparison must be case-insensitive")
	}
	if ok, _ := SuppressesIPBan(active, "192.168.56.101", "kinetic", now); !ok {
		t.Fatal("bare host target must match its /32 allow entry")
	}
	if ok, _ := SuppressesIPBan(active, "192.168.56.101/32", "xdr", now); ok {
		t.Fatal("xdr was suppressed although only kinetic scope is enabled")
	}
	if ok, _ := SuppressesIPBan(active, "192.168.56.101/32", "manual", now); ok {
		t.Fatal("manual source must never be suppressed")
	}
	if ok, _ := SuppressesIPBan(active, "192.168.56.101/32", "", now); ok {
		t.Fatal("empty source must never be suppressed")
	}
	if ok, _ := SuppressesIPBan(active, "192.168.56.200/32", "kinetic", now); ok {
		t.Fatal("unlisted target was suppressed")
	}
	if ok, _ := SuppressesIPBan(active, "192.168.56.0/24", "kinetic", now); ok {
		t.Fatal("broad target inherited permission from a /32 entry")
	}
	if ok, _ := SuppressesIPBan(active, "2001:db8::1/128", "kinetic", now); !ok {
		t.Fatal("listed IPv6 target was not suppressed")
	}
	if ok, _ := SuppressesIPBan(active, "2001:db8::2/128", "kinetic", now); ok {
		t.Fatal("unlisted IPv6 target was suppressed")
	}
	if ok, _ := SuppressesIPBan(active, "not-an-ip", "kinetic", now); ok {
		t.Fatal("invalid target was suppressed")
	}

	// Expiry is enforced by the pure function: at expires_at the window is over.
	exp := now.Add(time.Hour)
	if ok, why := SuppressesIPBan(active, "192.168.56.101/32", "kinetic", exp); ok || why != "expired" {
		t.Fatalf("at expires_at: ok=%t why=%q, want inactive/expired", ok, why)
	}
	if ok, _ := SuppressesIPBan(active, "192.168.56.101/32", "kinetic", exp.Add(time.Nanosecond)); ok {
		t.Fatal("after expires_at the ban must not be suppressed")
	}
	if ok, _ := SuppressesIPBan(active, "192.168.56.101/32", "kinetic", exp.Add(-time.Nanosecond)); !ok {
		t.Fatal("one nanosecond before expires_at must still be active")
	}
	// A non-UTC caller clock is compared as an instant, not as wall-clock text.
	if ok, _ := SuppressesIPBan(active, "192.168.56.101/32", "kinetic", now.In(time.FixedZone("X", 5*3600))); !ok {
		t.Fatal("non-UTC caller clock must compare as an instant")
	}

	xdrOnly := fixtureSettings(now, []string{"198.51.100.77/32"}, false, true, time.Hour)
	if ok, why := SuppressesIPBan(xdrOnly, "198.51.100.77/32", "xdr", now); !ok || !strings.Contains(why, "test mode allows xdr suppression") {
		t.Fatalf("listed xdr target: ok=%t why=%q", ok, why)
	}
	if ok, _ := SuppressesIPBan(xdrOnly, "198.51.100.77/32", "kinetic", now); ok {
		t.Fatal("kinetic was suppressed although only xdr scope is enabled")
	}
}

func TestProtectionSuffix(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	active := fixtureSettings(now, []string{"192.168.56.101/32", "2001:db8::1/128"}, true, true, time.Hour)
	if got := ProtectionSuffix(active, now); got != " (test-mode: no IP bans for 192.168.56.101/32,2001:db8::1/128 until 2026-12-23T13:00:00Z)" {
		t.Fatalf("ProtectionSuffix(active) = %q", got)
	}
	for name, tc := range map[string]struct {
		settings *Settings
		now      time.Time
	}{
		"nil":        {settings: nil},
		"disabled":   {settings: &Settings{Enabled: false, AllowedCIDRs: []string{"192.168.56.101/32"}, ExpiresAt: active.ExpiresAt}},
		"expired":    {settings: active, now: now.Add(time.Hour)},
		"after":      {settings: active, now: now.Add(2 * time.Hour)},
		"bad expiry": {settings: &Settings{Enabled: true, AllowedCIDRs: []string{"192.168.56.101/32"}, ExpiresAt: "tomorrow"}},
		"no expiry":  {settings: &Settings{Enabled: true, AllowedCIDRs: []string{"192.168.56.101/32"}}},
	} {
		if got := ProtectionSuffix(tc.settings, tc.now); got != "" {
			t.Errorf("%s: ProtectionSuffix = %q, want empty", name, got)
		}
	}
}
