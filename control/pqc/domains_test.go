package pqc

import (
	"errors"
	"strings"
	"testing"
)

// TestV2DomainSetIsClosedAndUnique pins the reviewed domain set: 13 distinct
// constants, all syntactically valid, no duplicates.
func TestV2DomainSetIsClosedAndUnique(t *testing.T) {
	t.Parallel()
	domains := V2Domains()
	if len(domains) != 13 {
		t.Fatalf("V2 domain count: got %d, want 13", len(domains))
	}
	seen := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		if _, duplicate := seen[domain]; duplicate {
			t.Fatalf("duplicate V2 domain %q", domain)
		}
		seen[domain] = struct{}{}
		if err := ValidateDomain(domain); err != nil {
			t.Fatalf("V2 domain %q is invalid: %v", domain, err)
		}
		if !IsV2Domain(domain) {
			t.Fatalf("V2 domain %q is not recognized by IsV2Domain", domain)
		}
		if len(domain) > DomainMaxLen {
			t.Fatalf("V2 domain %q exceeds DomainMaxLen", domain)
		}
		if !strings.HasSuffix(domain, "\n") {
			t.Fatalf("V2 domain %q does not end in a newline", domain)
		}
	}
	// Every exported domain constant must be part of the closed set.
	for name, domain := range map[string]string{
		"DomainReleaseManifest":   DomainReleaseManifest,
		"DomainTUFRoot":           DomainTUFRoot,
		"DomainTUFFeed":           DomainTUFFeed,
		"DomainGeoIP":             DomainGeoIP,
		"DomainPolicySnapshot":    DomainPolicySnapshot,
		"DomainEvidenceLedger":    DomainEvidenceLedger,
		"DomainForensics":         DomainForensics,
		"DomainPermitLedger":      DomainPermitLedger,
		"DomainWitnessCheckpoint": DomainWitnessCheckpoint,
		"DomainBootBaseline":      DomainBootBaseline,
		"DomainIncidentChain":     DomainIncidentChain,
		"DomainKDF":               DomainKDF,
		"DomainIPC":               DomainIPC,
	} {
		if _, present := seen[domain]; !present {
			t.Fatalf("%s is not part of V2Domains()", name)
		}
	}
}

// TestV2DomainReturnedSliceIsCopy proves callers cannot mutate the package
// domain set.
func TestV2DomainReturnedSliceIsCopy(t *testing.T) {
	t.Parallel()
	first := V2Domains()
	first[0] = "tampered"
	second := V2Domains()
	if second[0] == "tampered" {
		t.Fatal("V2Domains must return a defensive copy")
	}
}

// TestValidateDomainRejections checks the domain contract boundaries.
func TestValidateDomainRejections(t *testing.T) {
	t.Parallel()
	invalid := []string{
		"",
		"VGT-GEDEFENSE-RELEASE-MANIFEST-V2",     // no trailing newline
		"VGT-GEDEFENSE-RELEASE-MANIFEST-V2\n\n", // two newlines
		"VGT-GEDEFENSE-RELEASE-MANIFEST-V2\x00", // NUL terminator (legacy style)
		"VGT-GEDEFENSE-RELEASE-MANIFEST-V2\r\n", // CRLF
		"\n",                                    // only the newline
		"VGT-GEDEFENSE-" + strings.Repeat("A", DomainMaxLen) + "\n", // too long
		"VGT-GEDEFENSE-DOMAIN\x01-V2\n",                             // control byte
		"VGT-GEDEFENSE-DOMÄNE-V2\n",                                 // non-ASCII
	}
	for _, domain := range invalid {
		if err := ValidateDomain(domain); !errors.Is(err, ErrInvalidDomain) {
			t.Fatalf("ValidateDomain(%q): got %v, want ErrInvalidDomain", domain, err)
		}
	}
	if err := ValidateDomain("VGT-GEDEFENSE-SYNTHETIC-TEST-V2\n"); err != nil {
		t.Fatalf("syntactically valid synthetic domain rejected: %v", err)
	}
	if IsV2Domain("VGT-GEDEFENSE-SYNTHETIC-TEST-V2\n") {
		t.Fatal("synthetic domain must not be part of the reviewed closed set")
	}
}

// TestLegacyDomainStyleRejected proves the legacy NUL-terminated V1 contexts
// are not silently accepted by the V2 contract and that even syntactically
// acceptable V1 strings are never part of the reviewed closed domain set.
func TestLegacyDomainStyleRejected(t *testing.T) {
	t.Parallel()
	nulTerminated := []string{
		"VGT-GEDEFENSE-WITNESS-CHECKPOINT-V1\x00",
		"VGT-GEDEFENSE-INCIDENT-V2\x00",
		"VGT-GEDEFENSE-KDF-V1\x00",
	}
	for _, domain := range nulTerminated {
		if err := ValidateDomain(domain); err == nil {
			t.Fatalf("legacy context %q must not pass the V2 domain contract", domain)
		}
		if IsV2Domain(domain) {
			t.Fatalf("legacy context %q must not be a reviewed V2 domain", domain)
		}
	}
	// A newline-terminated V1 string is syntactically a domain but is not one
	// of the reviewed V2 purposes.
	legacyNewline := "VGT-GEDEFENSE-RELEASE-MANIFEST-V1\n"
	if err := ValidateDomain(legacyNewline); err != nil {
		t.Fatalf("legacy newline-terminated context is expected to pass the syntax check: %v", err)
	}
	if IsV2Domain(legacyNewline) {
		t.Fatalf("legacy context %q must not be a reviewed V2 domain", legacyNewline)
	}
}

// TestDomainBoundaryMaximumAccepted checks the exact upper bound.
func TestDomainBoundaryMaximumAccepted(t *testing.T) {
	t.Parallel()
	suffix := "\n"
	domain := "VGT-GEDEFENSE-" + strings.Repeat("A", DomainMaxLen-len("VGT-GEDEFENSE-")-len(suffix)) + suffix
	if len(domain) != DomainMaxLen {
		t.Fatalf("test domain length: got %d, want %d", len(domain), DomainMaxLen)
	}
	if err := ValidateDomain(domain); err != nil {
		t.Fatalf("maximum-length domain rejected: %v", err)
	}
}
