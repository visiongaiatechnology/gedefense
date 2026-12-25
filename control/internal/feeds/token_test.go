// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
package feeds

import (
	"net/netip"
	"strings"
	"testing"
)

func TestThreatTokenRegexWhitelist(t *testing.T) {
	t.Parallel()
	const want = `^[0-9a-fA-F.:\/]+$`
	if got := threatTokenRegex.String(); got != want {
		t.Fatalf("token regex = %q, want %q", got, want)
	}
	for _, accepted := range []string{"203.0.113.4", "2001:db8::1", "::ffff:203.0.113.7/128"} {
		if !threatTokenRegex.MatchString(accepted) {
			t.Fatalf("regex rejected accepted token %q", accepted)
		}
	}
	for _, rejected := range []string{"203.0.113.4;DROP", "203.0.113.4 127.0.0.1", "203.0.113.4\n", "<script>", "203.0.113.4'"} {
		if threatTokenRegex.MatchString(rejected) {
			t.Fatalf("regex accepted payload %q", rejected)
		}
	}
}

func TestParseThreatTokenLengthBounds(t *testing.T) {
	t.Parallel()
	if _, ok := ParseThreatToken(""); ok {
		t.Fatal("empty token accepted")
	}
	if _, ok := ParseThreatToken("1"); ok {
		t.Fatal("token len 1 accepted")
	}
	if _, ok := ParseThreatToken("12"); ok {
		t.Fatal("token len 2 accepted")
	}
	if _, ok := ParseThreatToken(strings.Repeat("1", 50)); ok {
		t.Fatal("token len 50 accepted")
	}
	if _, ok := ParseThreatToken(strings.Repeat("1", 49)); ok {
		t.Fatal("invalid 49-byte address accepted")
	}
	if got, ok := ParseThreatToken("203.0.113.4"); !ok || got != "203.0.113.4/32" {
		t.Fatalf("valid token rejected: %q %v", got, ok)
	}
}

func TestParseThreatTokenRejectsInjectionPayloads(t *testing.T) {
	t.Parallel()
	payloads := []string{
		"203.0.113.4' OR '1'='1",
		"203.0.113.4; DROP TABLE rules--",
		"203.0.113.4--",
		"203.0.113.4/*comment*/",
		"203.0.113.4\x00",
		"203.0.113.4\n127.0.0.1",
		"203.0.113.4 127.0.0.1",
		"203.0.113.4\t127.0.0.1",
		"<script>alert(1)</script>",
	}
	for _, payload := range payloads {
		if _, ok := ParseThreatToken(payload); ok {
			t.Fatalf("injection/poisoning payload accepted: %q", payload)
		}
	}
}

func TestParseThreatTokenAntiPoisoning(t *testing.T) {
	t.Parallel()
	poisonTargets := []string{
		"127.0.0.1",
		"127.0.0.1/32",
		"127.0.0.0/8",
		"::1",
		"::1/128",
		"0.0.0.0",
		"0.0.0.0/0",
		"::",
		"::/0",
		"10.0.0.1",
		"10.0.0.0/8",
		"172.16.1.1",
		"172.16.0.0/12",
		"192.168.1.1",
		"192.168.0.0/16",
		"fc00::1",
		"224.0.0.1",
		"224.0.0.0/4",
		"ff02::1",
		"169.254.1.1",
		"169.254.0.0/16",
		"169.254.169.254", // AWS/GCP/Azure IMDS
		"100.100.100.200", // Alibaba IMDS
		"168.63.129.16",   // Azure WireServer
		"fd00:ec2::254",   // AWS IMDSv2
		"100.64.0.1",
		"198.18.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"192.0.0.1",
		"64:ff9b:1::1",
		"100::1",
		"2001:10::1",
		"2001:20::1",
		"::ffff:127.0.0.1/128",
		"::ffff:0:0/96",
	}
	for _, target := range poisonTargets {
		if _, ok := ParseThreatToken(target); ok {
			t.Fatalf("anti-poisoning check failed for %q: should be rejected", target)
		}
	}
}

func TestParseThreatTokenValidTargetsAndCanonicalization(t *testing.T) {
	t.Parallel()
	validTargets := map[string]string{
		"203.0.113.4":             "203.0.113.4/32",
		"203.0.113.0/24":          "203.0.113.0/24",
		"203.0.113.9/24":          "203.0.113.0/24", // host bits masked
		"198.51.100.7":            "198.51.100.7/32",
		"2001:db8::1":             "2001:db8::1/128",
		"2001:0db8::1":            "2001:db8::1/128", // canonical form
		"2001:db8:abcd::/48":      "2001:db8:abcd::/48",
		"2001:0db8:abcd::/48":     "2001:db8:abcd::/48",
		"::ffff:203.0.113.7/128":  "203.0.113.7/32",
		"::ffff:203.0.113.0/120":  "203.0.113.0/24",
		"::ffff:203.0.113.0/119":  "203.0.112.0/23",
		"::ffff:198.51.100.0/120": "198.51.100.0/24",
	}
	for input, expected := range validTargets {
		got, ok := ParseThreatToken(input)
		if !ok || got != expected {
			t.Fatalf("valid target %q: got %q %v, want %q", input, got, ok, expected)
		}
	}
}

func TestParseThreatTokenRejectsMappedAndBroadPrefixes(t *testing.T) {
	t.Parallel()
	rejected := []string{
		"::ffff:203.0.113.7/80", // shorter than /96 has no IPv4 equivalent
		"::ffff:203.0.113.7/95",
		"203.0.113.0/15", // broader than the /16 IPv4 minimum
		"2001:db8::/31",  // broader than the /32 IPv6 minimum
		"10.0.0.0/16",    // reserved range, even though the width is allowed
		"198.18.0.0/16",  // reserved benchmark prefix
		"fc00::/32",      // reserved unique-local prefix
		"::ffff:10.0.0.0/120",
	}
	for _, input := range rejected {
		if _, ok := ParseThreatToken(input); ok {
			t.Fatalf("broad/mapped/reserved token accepted: %q", input)
		}
	}
}

func TestIsCloudMetadataNetip(t *testing.T) {
	t.Parallel()
	positive := []string{"169.254.169.254", "100.100.100.200", "168.63.129.16", "fd00:ec2::254", "fe80::1", "ff02::1", "::ffff:169.254.169.254"}
	for _, raw := range positive {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		if !IsCloudMetadataNetip(addr) {
			t.Fatalf("metadata/special-use address %q not detected", raw)
		}
	}
	negative := []string{"203.0.113.4", "198.51.100.7", "2001:db8::1", "1.1.1.1"}
	for _, raw := range negative {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		if IsCloudMetadataNetip(addr) {
			t.Fatalf("public address %q misclassified as metadata", raw)
		}
	}
	if IsCloudMetadataNetip(netip.Addr{}) {
		t.Fatal("invalid address misclassified as metadata")
	}
}

func TestParseThreatTokenDoesNotDiscardAllowlistedOverlaps(t *testing.T) {
	t.Parallel()
	targets := []string{"198.51.100.5", "198.51.100.0/24", "203.0.113.42", "198.51.101.9"}
	for _, target := range targets {
		if got, ok := ParseThreatToken(target); !ok || got == "" {
			t.Fatalf("threat token %q should not be discarded at parse time: got %q %v", target, got, ok)
		}
	}
}
