// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME / V6.4.0 AP-5 (B2b)
package main

// GeoIP hybrid sidecar tests: the ML-DSA-87 + SLH-DSA envelope over the exact
// integrity-sidecar bytes is an additional root-of-trust layer for dataset
// updates and becomes mandatory when the legacy Ed25519 window closes.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

func writeGeoIPHybridSignature(t *testing.T, path string) {
	t.Helper()
	sidecar, err := os.ReadFile(path + ".sha256")
	if err != nil {
		t.Fatal(err)
	}
	fixture := newRootSigningFixture(t)
	wrapper, err := rootSignEnvelopeJSON(pqc.DomainGeoIP, sidecar, fixture.keys)
	if err != nil {
		t.Fatalf("sign GeoIP sidecar: %v", err)
	}
	if err := os.WriteFile(path+".sig.pqc", wrapper, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestGeoIPHybridSignature(t *testing.T) {
	body := "network,country_code,country_name,latitude,longitude\n8.8.8.0/24,US,United States,37.751,-97.822\n"
	path := writeGeoFixture(t, body)
	writeGeoIPHybridSignature(t, path)
	resolver := NewGeoResolver(path)
	if !resolver.Status().Loaded || !resolver.Status().SidecarVerified || !resolver.Status().UpdateSigned {
		t.Fatalf("valid hybrid GeoIP sidecar rejected: %+v", resolver.Status())
	}
	// A hybrid update stays valid after the legacy Ed25519 window closes.
	t.Setenv(rootLegacyVerifyEnv, "0")
	if resolver := NewGeoResolver(path); !resolver.Status().Loaded || !resolver.Status().UpdateSigned {
		t.Fatalf("hybrid GeoIP sidecar rejected after the legacy window closed: %+v", resolver.Status())
	}

	// Tampering the hybrid envelope is a hard failure, not a fallback.
	t.Setenv(rootLegacyVerifyEnv, "1")
	raw, err := os.ReadFile(path + ".sig.pqc")
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-2] ^= 0x01
	if err := os.WriteFile(path+".sig.pqc", tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if resolver := NewGeoResolver(path); resolver.Status().Loaded {
		t.Fatalf("GeoIP dataset loaded with a tampered hybrid signature: %+v", resolver.Status())
	}
}

func TestGeoIPHybridSignatureRequiresPinnedRegistry(t *testing.T) {
	body := "network,country_code,country_name,latitude,longitude\n8.8.8.0/24,US,United States,37.751,-97.822\n"
	path := writeGeoFixture(t, body)
	writeGeoIPHybridSignature(t, path)
	// A hybrid signature without a pinned registry cannot be authenticated: fail
	// closed instead of ignoring the signature.
	t.Setenv(rootKeyRegistryEnv, "")
	if resolver := NewGeoResolver(path); resolver.Status().Loaded {
		t.Fatalf("GeoIP hybrid signature accepted without a pinned registry: %+v", resolver.Status())
	}
}

func TestGeoIPLegacySignatureClosesWithWindow(t *testing.T) {
	body := "network,country_code,country_name,latitude,longitude\n8.8.8.0/24,US,United States,37.751,-97.822\n"
	path := writeGeoFixture(t, body)
	sidecar, err := os.ReadFile(path + ".sha256")
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pinned := []string{base64.StdEncoding.EncodeToString(publicKey)}
	signature := ed25519.Sign(privateKey, sidecar)
	if err := os.WriteFile(path+".sig", []byte(base64.StdEncoding.EncodeToString(signature)), 0o600); err != nil {
		t.Fatal(err)
	}
	// Explicit migration opt-in verifies the legacy-only signature.
	t.Setenv(rootLegacyVerifyEnv, "1")
	if resolver := NewGeoResolverWithTrust(path, pinned); !resolver.Status().Loaded {
		t.Fatalf("legacy GeoIP signature rejected inside the window: %+v", resolver.Status())
	}
	t.Setenv(rootLegacyVerifyEnv, "0")
	if resolver := NewGeoResolverWithTrust(path, pinned); resolver.Status().Loaded {
		t.Fatalf("legacy GeoIP signature accepted after the window closed: %+v", resolver.Status())
	}
}
