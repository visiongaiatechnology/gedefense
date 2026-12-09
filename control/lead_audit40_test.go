package main

// Audit VGT-AUDIT-20261206-6410 FIND-019: remote quarantine must honour the
// synchronized management allowlist (address and CIDR forms).

import (
	"net"
	"testing"
)

func TestXDRTargetInManagementAllowlistMatchesAddressesAndNetworks(t *testing.T) {
	t.Parallel()
	ip := net.ParseIP("203.0.113.10")
	if ip == nil {
		t.Fatal("test IP does not parse")
	}
	cases := []struct {
		allowlist []string
		want      bool
	}{
		{[]string{"203.0.113.0/24"}, true},
		{[]string{"203.0.113.10"}, true},
		{[]string{" 203.0.113.10 "}, true},
		{[]string{"198.51.100.0/24"}, false},
		{[]string{"203.0.113.11"}, false},
		{[]string{"", "not-an-address", "203.0.113.0/33"}, false},
	}
	for index, testCase := range cases {
		if got := xdrTargetInManagementAllowlist(ip, testCase.allowlist); got != testCase.want {
			t.Fatalf("case %d: allowlist %v -> %t, want %t", index, testCase.allowlist, got, testCase.want)
		}
	}
	if xdrTargetInManagementAllowlist(nil, []string{"203.0.113.0/24"}) {
		t.Fatal("nil target must not match an allowlist")
	}
}
