package main

// GF-004 (Welle 7) regression tests for the hard host self-IP guard.
//
// Tests that pin the host address source through withSelfIPAddrsForTest do NOT
// call t.Parallel(): the address source is process-wide and restoring it on
// cleanup is only race-free while no other test is executing containment code.
// Go runs non-parallel tests before resuming parallel tests, so those tests run
// sequentially by construction.

import (
	"errors"
	"net"
	"path/filepath"
	"testing"
)

// withSelfIPAddrsForTest pins the host interface-address source for the
// duration of one test (production uses net.InterfaceAddrs). Callers must not
// use t.Parallel().
func withSelfIPAddrsForTest(t *testing.T, addrs []net.Addr, err error) {
	t.Helper()
	selfIPAddrSourceMu.Lock()
	previous := selfIPAddrSource
	selfIPAddrSource = func() ([]net.Addr, error) { return addrs, err }
	selfIPAddrSourceMu.Unlock()
	t.Cleanup(func() {
		selfIPAddrSourceMu.Lock()
		selfIPAddrSource = previous
		selfIPAddrSourceMu.Unlock()
	})
}

// selfTestAddr builds an Addr fixture. IPv4 is pinned to the canonical 4-byte
// form (the same shape InterfaceAddrs reports for IPv4 interfaces).
func selfTestAddr(raw string) net.Addr {
	ip := net.ParseIP(raw)
	if ip == nil {
		panic("invalid test IP: " + raw)
	}
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
}

// selfTestAddrs is the deterministic local address fixture used by the
// integration tests. The ranges are deliberately unrelated to the TEST-NET
// addresses used for public-target regressions (203.0.113.0/24, 198.51.100.0/24,
// 192.0.2.0/24).
func selfTestAddrs() []net.Addr {
	return []net.Addr{
		selfTestAddr("192.168.77.7"),
		selfTestAddr("fd00:77::7"),
		selfTestAddr("172.17.0.1"),
	}
}

func newSelfGuardKineticFixture(t *testing.T) (*KineticResponseEngine, *State, *mockNetworkBlockCore, *EvidenceLedger) {
	t.Helper()
	cfg := defaultConfig()
	cfg.Release.EmergencyStopFile = filepath.Join(t.TempDir(), "EMERGENCY_STOP")
	cfg.Kinetic.EnforcementMode = "block"
	cfg.Defense.Allowlist = []string{"192.0.2.50", "198.51.100.0/24"}
	state := NewState("6.4.5-test", cfg)
	armKineticResponseState(state)
	ledger, _ := evidenceFixture(t)
	if err := state.AttachEvidenceLedger(ledger); err != nil {
		t.Fatal(err)
	}
	core := &mockNetworkBlockCore{blocked: make(map[string]bool)}
	return NewKineticResponseEngine(cfg, state, core), state, core, ledger
}

func selfGuardEventsFor(state *State, target string) []Event {
	var out []Event
	for _, ev := range state.Snapshot().Events {
		if ev.Kind == selfBanPreventedKind && ev.Target == target {
			out = append(out, ev)
		}
	}
	return out
}

func selfGuardEvidenceFor(ledger *EvidenceLedger, target string) []EvidenceRecord {
	var out []EvidenceRecord
	for _, rec := range ledger.Recent(256) {
		if rec.Kind == selfBanPreventedKind && rec.Target == target {
			out = append(out, rec)
		}
	}
	return out
}

func TestLocalHostSelfIPsCollectsInterfaceAddressesAndLoopback(t *testing.T) {
	withSelfIPAddrsForTest(t, []net.Addr{
		selfTestAddr("192.168.77.7"),
		selfTestAddr("fd00:77::7"),
		&net.IPAddr{IP: net.ParseIP("172.17.0.1")},
		selfTestAddr("::ffff:192.168.77.8"), // canonicalises to 192.168.77.8
		selfTestAddr("192.168.77.7"),        // duplicate must be collapsed
	}, nil)

	ips, err := localHostSelfIPs()
	if err != nil {
		t.Fatalf("localHostSelfIPs: %v", err)
	}
	want := map[string]bool{
		"192.168.77.7": false, "fd00:77::7": false, "172.17.0.1": false,
		"192.168.77.8": false, "127.0.0.1": false, "::1": false,
	}
	for _, ip := range ips {
		if _, ok := want[ip.String()]; ok {
			want[ip.String()] = true
		} else {
			t.Fatalf("unexpected address in local set: %s", ip)
		}
	}
	for addr, found := range want {
		if !found {
			t.Fatalf("local host set is missing %s: %v", addr, ips)
		}
	}
	if len(ips) != len(want) {
		t.Fatalf("local host set has %d entries, want %d: %v", len(ips), len(want), ips)
	}
}

func TestSelfIPGuardMatchLoopbackInterfaceAndPublic(t *testing.T) {
	withSelfIPAddrsForTest(t, selfTestAddrs(), nil)
	cases := []struct {
		target    string
		wantSelf  bool
		wantMatch string
	}{
		{"127.0.0.1", true, "127.0.0.0/8"},
		{"127.42.7.9", true, "127.0.0.0/8"},
		{"::1", true, "::1/128"},
		{"192.168.77.7", true, "192.168.77.7"},
		{"192.168.77.7/32", true, "192.168.77.7"},
		{"fd00:77::7", true, "fd00:77::7"},
		{"fd00:77::7/128", true, "fd00:77::7"},
		{"::ffff:192.168.77.7", true, "192.168.77.7"},
		{"203.0.113.10", false, ""},
		{"203.0.113.10/32", false, ""},
		{"2001:4860:4860::8888", false, ""},
		{"192.168.77.8", false, ""},
	}
	for _, tc := range cases {
		self, matched, err := selfIPGuardMatch(tc.target)
		if err != nil {
			t.Fatalf("selfIPGuardMatch(%q): %v", tc.target, err)
		}
		if self != tc.wantSelf {
			t.Fatalf("selfIPGuardMatch(%q) self=%t, want %t", tc.target, self, tc.wantSelf)
		}
		if tc.wantSelf && matched != tc.wantMatch {
			t.Fatalf("selfIPGuardMatch(%q) matched=%q, want %q", tc.target, matched, tc.wantMatch)
		}
		if !tc.wantSelf && matched != "" {
			t.Fatalf("selfIPGuardMatch(%q) returned match %q for a non-self target", tc.target, matched)
		}
	}
}

func TestSelfIPGuardMatchCIDRsThatContainOwnAddresses(t *testing.T) {
	withSelfIPAddrsForTest(t, selfTestAddrs(), nil)
	cases := []struct {
		target    string
		wantSelf  bool
		wantMatch string
	}{
		{"192.168.77.0/24", true, "192.168.77.7"},
		{"192.168.76.0/23", true, "192.168.77.7"},
		{"192.168.77.7/32", true, "192.168.77.7"},
		{"172.17.0.0/16", true, "172.17.0.1"},
		{"fd00:77::/64", true, "fd00:77::7"},
		{"192.168.78.0/24", false, ""},
		{"192.168.77.128/25", false, ""}, // neighbour half, own .7 is not inside
		{"fd00:78::/64", false, ""},
		{"2001:db8::/32", false, ""},
		{"127.0.0.0/8", true, "127.0.0.0/8"},
		{"127.0.0.1/32", true, "127.0.0.0/8"},
		{"::ffff:192.168.77.7/128", true, "192.168.77.7"}, // IPv4-mapped CIDR form
		{"::ffff:192.168.77.0/120", true, "192.168.77.7"},
		{"::ffff:198.51.100.0/120", false, ""},
		{"::ffff:127.0.0.1/128", true, "127.0.0.0/8"},
	}
	for _, tc := range cases {
		self, matched, err := selfIPGuardMatch(tc.target)
		if err != nil {
			t.Fatalf("selfIPGuardMatch(%q): %v", tc.target, err)
		}
		if self != tc.wantSelf {
			t.Fatalf("selfIPGuardMatch(%q) self=%t, want %t", tc.target, self, tc.wantSelf)
		}
		if tc.wantSelf && matched != tc.wantMatch {
			t.Fatalf("selfIPGuardMatch(%q) matched=%q, want %q", tc.target, matched, tc.wantMatch)
		}
		if !tc.wantSelf && matched != "" {
			t.Fatalf("selfIPGuardMatch(%q) returned match %q for a non-self target", tc.target, matched)
		}
	}
}

func TestSelfIPGuardFailsClosedWhenLocalAddressesUnavailable(t *testing.T) {
	t.Run("enumeration error", func(t *testing.T) {
		withSelfIPAddrsForTest(t, nil, errors.New("netlink unavailable"))
		self, matched, err := selfIPGuardMatch("203.0.113.10/32")
		if err == nil {
			t.Fatal("guard did not fail closed on a host address enumeration error")
		}
		if self || matched != "" {
			t.Fatalf("failed enumeration must not classify a target: self=%t matched=%q", self, matched)
		}
	})
	t.Run("empty enumeration", func(t *testing.T) {
		withSelfIPAddrsForTest(t, []net.Addr{}, nil)
		if _, _, err := selfIPGuardMatch("203.0.113.10/32"); err == nil {
			t.Fatal("guard accepted an empty host address enumeration")
		}
	})
	t.Run("unusable enumeration", func(t *testing.T) {
		withSelfIPAddrsForTest(t, []net.Addr{&net.IPNet{IP: net.IP{1, 2, 3}}}, nil)
		if _, _, err := selfIPGuardMatch("203.0.113.10/32"); err == nil {
			t.Fatal("guard accepted an enumeration without a usable IP address")
		}
	})
	t.Run("unparsable target", func(t *testing.T) {
		withSelfIPAddrsForTest(t, selfTestAddrs(), nil)
		if _, _, err := selfIPGuardMatch("not-an-ip"); err == nil {
			t.Fatal("guard accepted an unparsable target")
		}
	})
}
