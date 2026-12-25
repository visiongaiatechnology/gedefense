// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
package feeds

import (
	"net/netip"
	"testing"
)

func TestThreatReservedPrefixesListIntact(t *testing.T) {
	t.Parallel()
	want := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "224.0.0.0/4",
		"240.0.0.0/4", "255.255.255.255/32",
		"::/128", "::1/128", "64:ff9b:1::/48", "100::/64",
		"2001:10::/28", "2001:20::/28", "fc00::/7", "fe80::/10", "ff00::/8",
		"::ffff:0:0/96",
	}
	if len(threatReservedPrefixes) != len(want) {
		t.Fatalf("reserved prefix count = %d, want %d", len(threatReservedPrefixes), len(want))
	}
	for _, raw := range want {
		expected := mustPrefix(t, raw)
		found := false
		for _, prefix := range threatReservedPrefixes {
			if prefix.Addr() == expected.Addr() && prefix.Bits() == expected.Bits() {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("reserved prefix %q missing from FIND-010 list", raw)
		}
	}
}

func TestThreatPrefixTooBroad(t *testing.T) {
	t.Parallel()
	invalid := netip.Prefix{}
	if !ThreatPrefixTooBroad(invalid) {
		t.Fatal("invalid prefix must be rejected as too broad")
	}
	cases := []struct {
		raw  string
		want bool
	}{
		{"0.0.0.0/0", true},
		{"128.0.0.0/1", true},
		{"203.0.112.0/15", true},
		{"203.0.112.0/16", false},
		{"203.0.113.4/32", false},
		{"2001:db8::/31", true},
		{"2001:db8::/32", false},
		{"2001:db8::1/128", false},
	}
	for _, tc := range cases {
		if got := ThreatPrefixTooBroad(mustPrefix(t, tc.raw)); got != tc.want {
			t.Fatalf("ThreatPrefixTooBroad(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestThreatPrefixTouchesReserved(t *testing.T) {
	t.Parallel()
	if !ThreatPrefixTouchesReserved(netip.Prefix{}) {
		t.Fatal("invalid prefix must be treated as reserved")
	}
	reserved := []string{
		"0.0.0.0/8", "10.0.0.1/32", "10.0.0.0/16", "100.64.0.1/32", "127.0.0.1/32",
		"127.0.0.0/8", "169.254.1.1/32", "169.254.0.0/16", "172.16.1.1/32", "172.16.0.0/16",
		"192.0.0.1/32", "192.168.1.1/32", "198.18.0.1/32", "224.0.0.1/32", "240.0.0.1/32",
		"255.255.255.255/32", "::1/128", "::/128", "64:ff9b:1::1/128", "100::1/128",
		"2001:10::1/128", "2001:20::1/128", "fc00::1/128", "fe80::1/128", "ff02::1/128",
		"198.19.0.0/16", "172.31.0.0/16", "192.168.255.0/24",
	}
	for _, raw := range reserved {
		if !ThreatPrefixTouchesReserved(mustPrefix(t, raw)) {
			t.Fatalf("prefix %q should overlap a reserved network", raw)
		}
	}
	// Overlap is decided against the whole prefix, not merely its base address:
	// 128.0.0.0/1 starts in public space but covers RFC1918/loopback/link-local.
	if !ThreatPrefixTouchesReserved(mustPrefix(t, "128.0.0.0/1")) {
		t.Fatal("broad prefix overlapping reserved space was not detected")
	}
	if !ThreatPrefixTouchesReserved(mustPrefix(t, "64.0.0.0/2")) {
		t.Fatal("prefix overlapping CGNAT was not detected")
	}
	public := []string{
		"203.0.113.0/24", "203.0.113.4/32", "198.51.100.0/24", "198.51.100.7/32",
		"2001:db8::/32", "2001:db8:abcd::/48", "1.1.1.1/32",
	}
	for _, raw := range public {
		if ThreatPrefixTouchesReserved(mustPrefix(t, raw)) {
			t.Fatalf("public prefix %q was misclassified as reserved", raw)
		}
	}
}
