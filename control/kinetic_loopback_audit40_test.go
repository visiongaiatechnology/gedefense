package main

// Audit VGT-AUDIT-20261206-6410 FIND-019: the kinetic containment must exempt the
// complete IPv4 loopback /8, not only 127.0.0.1.

import (
	"net"
	"testing"
)

func TestKineticAllowlistCoversFullLoopbackRange(t *testing.T) {
	t.Parallel()
	engine, _ := newTestKineticEngine(t)
	for _, raw := range []string{"127.0.0.1", "127.0.0.2", "127.42.7.9", "127.255.255.254", "::1"} {
		ip := net.ParseIP(raw)
		if ip == nil {
			t.Fatalf("test address %q does not parse", raw)
		}
		if !engine.IsAllowlisted(ip) {
			t.Fatalf("loopback address %s is not exempt from kinetic containment", raw)
		}
	}
	if engine.IsAllowlisted(net.ParseIP("203.0.113.10")) {
		t.Fatal("non-loopback TEST-NET address was unexpectedly allowlisted")
	}
}
