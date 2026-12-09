package main

// FIND-019 regression: KineticResponseEngine must protect the complete IPv4
// loopback range from its own network blocking, including non-management
// addresses such as 127.0.0.2.

import "testing"

func TestKineticResponseProtectsFullLoopbackRange(t *testing.T) {
	t.Parallel()
	resp, _ := newTestResponseEngine(t)
	for _, target := range []string{"127.0.0.1", "127.0.0.2", "127.42.7.9", "127.255.255.254"} {
		if !resp.IsAllowlistProtected(target) {
			t.Fatalf("loopback target %s is not protected from kinetic response", target)
		}
	}
	if resp.IsAllowlistProtected("203.0.113.200") {
		t.Fatal("non-loopback TEST-NET target was unexpectedly protected")
	}
}
