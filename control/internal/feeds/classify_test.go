// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
package feeds

import (
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

func classificationPolicy() settings.ThreatIntelValidationSettings {
	return settings.ThreatIntelValidationSettings{IPv4Enabled: true, IPv6Enabled: true, GenerationPolicy: "bump"}
}

func TestClassifyThreatLineAcceptedAndSkipped(t *testing.T) {
	t.Parallel()
	policy := classificationPolicy()
	accepted := map[string]string{
		"203.0.113.4":                "203.0.113.4/32",
		"  203.0.113.4 ; comment":    "203.0.113.4/32",
		"203.0.113.0/24 # inline":    "203.0.113.0/24",
		"2001:db8::1":                "2001:db8::1/128",
		"203.0.113.10\t4":            "203.0.113.10/32",
		"198.51.100.7; trailing ;, ": "198.51.100.7/32",
	}
	for line, want := range accepted {
		got, kind := ClassifyThreatLine(line, policy)
		if kind != ThreatLineAccepted || got != want {
			t.Fatalf("ClassifyThreatLine(%q) = %q/%v, want %q/accepted", line, got, kind, want)
		}
	}
	for _, line := range []string{"", "   ", "# comment", "; comment", "  # indented comment", " ;"} {
		got, kind := ClassifyThreatLine(line, policy)
		if kind != ThreatLineSkipped || got != "" {
			t.Fatalf("ClassifyThreatLine(%q) = %q/%v, want skipped", line, got, kind)
		}
	}
}

func TestClassifyThreatLineMalformed(t *testing.T) {
	t.Parallel()
	policy := classificationPolicy()
	malformed := []string{
		"not-an-address",
		"999.999.999.999/33",
		"127.0.0.1",
		"169.254.169.254",
		"10.0.0.1",
		"203.0.113.0/15",
		"::ffff:203.0.113.7/80",
		"' OR 1=1 --",
		"\x00\x01",
		"203.0.113.4--",
		"203.0.113.4' OR 1=1 --",
	}
	for _, line := range malformed {
		if got, kind := ClassifyThreatLine(line, policy); kind != ThreatLineMalformed || got != "" {
			t.Fatalf("ClassifyThreatLine(%q) = %q/%v, want malformed", line, got, kind)
		}
	}
}

func TestClassifyThreatLineFamilyFiltering(t *testing.T) {
	t.Parallel()
	ipv4Only := classificationPolicy()
	ipv4Only.IPv6Enabled = false
	if got, kind := ClassifyThreatLine("2001:db8::1", ipv4Only); kind != ThreatLineFiltered || got != "" {
		t.Fatalf("IPv6 entry not filtered: %q/%v", got, kind)
	}
	if got, kind := ClassifyThreatLine("203.0.113.9", ipv4Only); kind != ThreatLineAccepted || got != "203.0.113.9/32" {
		t.Fatalf("IPv4 entry not accepted under IPv4-only policy: %q/%v", got, kind)
	}

	ipv6Only := classificationPolicy()
	ipv6Only.IPv4Enabled = false
	if _, kind := ClassifyThreatLine("203.0.113.9", ipv6Only); kind != ThreatLineFiltered {
		t.Fatalf("IPv4 entry not filtered under IPv6-only policy: %v", kind)
	}
	if got, kind := ClassifyThreatLine("::ffff:203.0.113.9/128", ipv6Only); kind != ThreatLineFiltered || got != "" {
		t.Fatalf("mapped IPv4 entry must be classified as IPv4 and filtered: %q/%v", got, kind)
	}

	bothOff := classificationPolicy()
	bothOff.IPv4Enabled = false
	bothOff.IPv6Enabled = false
	if _, kind := ClassifyThreatLine("203.0.113.9", bothOff); kind != ThreatLineFiltered {
		t.Fatalf("IPv4 entry survived with both families disabled: %v", kind)
	}
	if _, kind := ClassifyThreatLine("2001:db8::1", bothOff); kind != ThreatLineFiltered {
		t.Fatalf("IPv6 entry survived with both families disabled: %v", kind)
	}

	// Anti-poisoning stays unconditional regardless of the family policy.
	if _, kind := ClassifyThreatLine("127.0.0.1", bothOff); kind != ThreatLineMalformed {
		t.Fatalf("loopback must be malformed even when all families are disabled: %v", kind)
	}
	if _, kind := ClassifyThreatLine("169.254.169.254", bothOff); kind != ThreatLineMalformed {
		t.Fatalf("metadata must be malformed even when all families are disabled: %v", kind)
	}
}

func TestThreatLineKindValuesAreStable(t *testing.T) {
	t.Parallel()
	if ThreatLineAccepted != 0 || ThreatLineMalformed != 1 || ThreatLineSkipped != 2 || ThreatLineFiltered != 3 {
		t.Fatalf("line kind values changed: accepted=%d malformed=%d skipped=%d filtered=%d",
			ThreatLineAccepted, ThreatLineMalformed, ThreatLineSkipped, ThreatLineFiltered)
	}
}
