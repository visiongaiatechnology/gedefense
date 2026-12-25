// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
package feeds

import (
	"sync"
	"testing"
)

func TestNewThreatIndexDefaults(t *testing.T) {
	t.Parallel()
	index := NewThreatIndex()
	if index == nil {
		t.Fatal("NewThreatIndex returned nil")
	}
	if index.Count() != 0 || index.Generation() != 0 {
		t.Fatalf("fresh index count=%d generation=%d, want 0/0", index.Count(), index.Generation())
	}
	if got := index.Fingerprint(); got != ComputeFingerprint(nil) || len(got) != 64 {
		t.Fatalf("fresh fingerprint=%q, want the 64-char empty-set digest", got)
	}
	if index.ContainsString("203.0.113.9") {
		t.Fatal("empty index matched an address")
	}
}

func TestThreatIndexPrefixMatchingIPv4AndIPv6(t *testing.T) {
	t.Parallel()
	index := NewThreatIndex()
	index.Replace([]string{
		"203.0.113.0/24",
		"198.51.100.7/32",
		"2001:db8:abcd::/48",
		"2001:db8:ffff::7/128",
	})
	for _, address := range []string{"203.0.113.9", "198.51.100.7", "2001:db8:abcd:12::1", "2001:db8:ffff::7", " 203.0.113.9 "} {
		if !index.ContainsString(address) {
			t.Fatalf("expected prefix match for %q", address)
		}
	}
	for _, address := range []string{"203.0.114.9", "198.51.100.8", "2001:db8:abce::1", "2001:db8:ffff::8", "garbage", "", "999.1.1.1", "203.0.113.4/24"} {
		if index.ContainsString(address) {
			t.Fatalf("unexpected prefix match for %q", address)
		}
	}
	if got := index.Count(); got != 4 {
		t.Fatalf("count=%d want=4", got)
	}
	if got := index.Generation(); got != 1 {
		t.Fatalf("generation=%d want=1", got)
	}
}

func TestThreatIndexIPv4MappedSymmetric(t *testing.T) {
	t.Parallel()
	index := NewThreatIndex()
	index.Replace([]string{"203.0.113.0/24", "::ffff:198.51.100.7/128"})
	if !index.ContainsString("::ffff:203.0.113.9") {
		t.Fatal("mapped IPv4 observation did not match the plain IPv4 prefix")
	}
	if !index.ContainsString("198.51.100.7") || !index.ContainsString("::ffff:198.51.100.7") {
		t.Fatal("normalized mapped indicator did not match both representations")
	}
	if index.ContainsString("203.0.114.9") {
		t.Fatal("unrelated address matched")
	}
	if got := index.Count(); got != 2 {
		t.Fatalf("count=%d want=2", got)
	}

	mappedOnly := NewThreatIndex()
	mappedOnly.Replace([]string{"::ffff:198.51.100.0/120"})
	if !mappedOnly.ContainsString("198.51.100.42") || !mappedOnly.ContainsString("::ffff:198.51.100.42") {
		t.Fatal("mapped /120 prefix was not normalized to its IPv4 /24")
	}
}

func TestThreatIndexReplaceAtomicDedupAndGeneration(t *testing.T) {
	t.Parallel()
	index := NewThreatIndex()
	input := []string{
		"203.0.113.0/24",
		"203.0.113.0/24", // duplicate collapses in the set, stays in the raw fingerprint input
		"203.0.113.9/24", // non-canonical duplicate of the same /24
		"garbage",
		"::ffff:198.51.100.0/80", // no IPv4 equivalent
		"::ffff:198.51.100.0/120",
	}
	index.Replace(input)
	if got := index.Count(); got != 2 {
		t.Fatalf("count=%d want=2 (deduplicated canonical prefixes)", got)
	}
	if got := index.Generation(); got != 1 {
		t.Fatalf("generation=%d want=1", got)
	}
	if got, want := index.Fingerprint(), ComputeFingerprint(input); got != want {
		t.Fatalf("fingerprint=%q want raw-input fingerprint %q", got, want)
	}
	if !index.ContainsString("203.0.113.1") || !index.ContainsString("198.51.100.1") {
		t.Fatal("canonical prefixes missing after replace")
	}

	index.Replace([]string{"192.0.2.0/24"})
	if index.ContainsString("203.0.113.9") || !index.ContainsString("192.0.2.5") {
		t.Fatal("atomic index replacement retained stale prefixes")
	}
	if index.Count() != 1 || index.Generation() != 2 {
		t.Fatalf("after replace count=%d generation=%d, want 1/2", index.Count(), index.Generation())
	}
}

func TestComputeFingerprint(t *testing.T) {
	t.Parallel()
	empty := ComputeFingerprint(nil)
	if empty != "0000000000000000000000000000000000000000000000000000000000000000" {
		t.Fatalf("empty fingerprint=%q", empty)
	}
	if got := ComputeFingerprint([]string{}); got != empty {
		t.Fatalf("empty slice fingerprint=%q, want %q", got, empty)
	}
	// sha256("203.0.113.4/32\n")
	if got, want := ComputeFingerprint([]string{"203.0.113.4/32"}), "e4fc2f55d886a29af7367ecd843f809032419f58fb0301e64e6e6797d2332234"; got != want {
		t.Fatalf("single-item fingerprint=%q, want %q", got, want)
	}
	a := ComputeFingerprint([]string{"203.0.113.4/32", "198.51.100.0/24"})
	b := ComputeFingerprint([]string{"198.51.100.0/24", "203.0.113.4/32"})
	if a != b {
		t.Fatalf("fingerprint is order-dependent: %q != %q", a, b)
	}
	if a == ComputeFingerprint([]string{"203.0.113.4/32"}) {
		t.Fatal("fingerprint collided for different item sets")
	}
	input := []string{"203.0.113.4/32", "198.51.100.0/24"}
	_ = ComputeFingerprint(input)
	if input[0] != "203.0.113.4/32" {
		t.Fatal("ComputeFingerprint mutated its input slice")
	}
}

func TestMaskIPv4AndIPv6(t *testing.T) {
	t.Parallel()
	if got := MaskIPv4([4]byte{203, 0, 113, 99}, 24); got != [4]byte{203, 0, 113, 0} {
		t.Fatalf("MaskIPv4 /24 = %v", got)
	}
	if got := MaskIPv4([4]byte{203, 0, 113, 99}, 0); got != [4]byte{} {
		t.Fatalf("MaskIPv4 /0 = %v", got)
	}
	if got := MaskIPv4([4]byte{203, 0, 113, 99}, 32); got != [4]byte{203, 0, 113, 99} {
		t.Fatalf("MaskIPv4 /32 changed the address: %v", got)
	}
	if got := MaskIPv6([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0xff}, 48); got[5] != 0 || got[7] != 0 || got[8] != 0 {
		t.Fatalf("MaskIPv6 /48 did not clear host bits: %v", got)
	}
	if got := MaskIPv6([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0xff}, 128); got[7] != 1 || got[8] != 0xff {
		t.Fatalf("MaskIPv6 /128 changed the address: %v", got)
	}
}

func TestThreatIndexConcurrentAccess(t *testing.T) {
	index := NewThreatIndex()
	index.Replace([]string{"203.0.113.0/24"})
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = index.ContainsString("203.0.113.9")
				_ = index.ContainsString("::ffff:203.0.113.9")
				_ = index.Count()
				_ = index.Fingerprint()
				_ = index.Generation()
			}
		}()
	}
	for i := 0; i < 50; i++ {
		if i%2 == 0 {
			index.Replace([]string{"198.51.100.0/24"})
		} else {
			index.Replace([]string{"203.0.113.0/24"})
		}
	}
	close(stop)
	wg.Wait()
	if got := index.Count(); got != 1 {
		t.Fatalf("final count=%d want=1", got)
	}
}
