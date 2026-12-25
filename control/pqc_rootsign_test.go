// STATUS: DIAMANT VGT SUPREME / V6.4.0 AP-5 (B2b)
package main

// Tests for the root/offline hybrid dual-signature layer. The SLH-DSA part is
// produced and verified by the real FIPS-205 implementation; signing is
// deliberately kept to a handful of cases because SLH-DSA-256s signing costs
// roughly 1.5-2 s per signature.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
	"github.com/visiongaiatechnology/gedefense/control/pqc/slhdsa"
)

type rootSigningFixture struct {
	keys         *rootHybridSigningKeys
	registryJSON []byte
	registryPath string
	legacySigner ed25519.PrivateKey
}

// newRootSigningFixture generates one ML-DSA-87 + SLH-DSA key pair, an Ed25519
// legacy key, and writes a pinned registry file usable through the documented
// environment variable.
func newRootSigningFixture(t *testing.T) *rootSigningFixture {
	t.Helper()
	ml, mlPublic, err := pqc.GenerateKey()
	if err != nil {
		t.Fatalf("generate ML-DSA-87 key: %v", err)
	}
	slhPrivate, slhPublic, err := slhdsa.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate SLH-DSA key: %v", err)
	}
	keys, err := newRootHybridSigningKeys(ml, slhPrivate)
	if err != nil {
		t.Fatalf("bind root signing keys: %v", err)
	}
	legacyPublic, legacyPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate legacy key: %v", err)
	}
	registry := rootKeyRegistryDocument{
		Schema: rootRegistrySchema,
		Keys: []rootKeyRegistryEntry{{
			KeyID:                          keys.keyID,
			State:                          string(rootKeyStateActive),
			MLDSA87PublicKeyBase64:         base64.StdEncoding.EncodeToString(mlPublic.Encode()),
			SLHDSASHAKE256sPublicKeyBase64: base64.StdEncoding.EncodeToString(slhPublic.MarshalBinary()),
			LegacyEd25519PublicKeyBase64:   base64.StdEncoding.EncodeToString(legacyPublic),
		}},
	}
	registryJSON, err := json.Marshal(registry)
	if err != nil {
		t.Fatalf("registry JSON: %v", err)
	}
	path := filepath.Join(t.TempDir(), "root-keys.json")
	if err := os.WriteFile(path, registryJSON, 0o644); err != nil {
		t.Fatalf("write registry: %v", err)
	}
	t.Setenv(rootKeyRegistryEnv, path)
	return &rootSigningFixture{keys: keys, registryJSON: registryJSON, registryPath: path, legacySigner: legacyPrivate}
}

func (fixture *rootSigningFixture) sign(t *testing.T, domain string, message []byte) []byte {
	t.Helper()
	envelopeJSON, err := rootSignEnvelopeJSON(domain, message, fixture.keys)
	if err != nil {
		t.Fatalf("sign hybrid envelope: %v", err)
	}
	return envelopeJSON
}

func (fixture *rootSigningFixture) legacyPublic() ed25519.PublicKey {
	return fixture.legacySigner.Public().(ed25519.PublicKey)
}

func TestRootHybridEnvelopeRoundTrip(t *testing.T) {
	fixture := newRootSigningFixture(t)
	message := []byte(`{"schema":"vgt.gedefense.release.v1","version":"6.4.0"}`)
	envelopeJSON := fixture.sign(t, pqc.DomainReleaseManifest, message)

	if err := verifyRootHybridEnvelopeJSON(pqc.DomainReleaseManifest, message, envelopeJSON); err != nil {
		t.Fatalf("valid hybrid envelope rejected: %v", err)
	}
	// The real SLH-DSA part must be verified too: tampering the message fails.
	if err := verifyRootHybridEnvelopeJSON(pqc.DomainReleaseManifest, append([]byte(nil), message...), envelopeJSON); err != nil {
		t.Fatalf("identical message rejected: %v", err)
	}
	tampered := append([]byte(nil), message...)
	tampered[0] ^= 0x01
	if err := verifyRootHybridEnvelopeJSON(pqc.DomainReleaseManifest, tampered, envelopeJSON); err == nil {
		t.Fatal("tampered message verified")
	}
	// A release-manifest envelope must not verify as a TUF root or GeoIP artifact.
	for _, domain := range []string{pqc.DomainTUFRoot, pqc.DomainTUFFeed, pqc.DomainGeoIP} {
		if err := verifyRootHybridEnvelopeJSON(domain, message, envelopeJSON); err == nil {
			t.Fatalf("release envelope replayed into domain %q", domain)
		}
	}
	// A role/class mismatch on the message is a hard failure, never a fallback.
	if err := verifyRootHybridEnvelopeJSON(pqc.DomainReleaseManifest, message, []byte(`{}`)); err == nil {
		t.Fatal("empty envelope wrapper accepted")
	}
}

// TestRootHybridRotationOverlap covers key rotation: active and overlap keys
// both verify, an envelope without key IDs may match either of them, and a
// retired key is rejected instead of silently verifying under another key.
func TestRootHybridRotationOverlap(t *testing.T) {
	active := newRootSigningFixture(t)
	overlap := newRootSigningFixture(t)

	// Publish a registry with both public keys: active + overlap.
	combined := rootKeyRegistryDocument{Schema: rootRegistrySchema}
	var keys []rootKeyRegistryEntry
	if err := json.Unmarshal(active.registryJSON, &combined); err != nil {
		t.Fatal(err)
	}
	keys = append(keys, combined.Keys[0])
	var overlapDocument rootKeyRegistryDocument
	if err := json.Unmarshal(overlap.registryJSON, &overlapDocument); err != nil {
		t.Fatal(err)
	}
	overlapEntry := overlapDocument.Keys[0]
	overlapEntry.State = string(rootKeyStateOverlap)
	keys = append(keys, overlapEntry)
	combined.Keys = keys
	registryJSON, err := json.Marshal(combined)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRootRegistryForTest(t, active.registryPath, registryJSON); err != nil {
		t.Fatal(err)
	}
	// Both fixtures set the environment variable; pin it to the combined registry.
	t.Setenv(rootKeyRegistryEnv, active.registryPath)

	message := []byte("tuf-root-document")
	activeEnvelope := active.sign(t, pqc.DomainTUFRoot, message)
	overlapEnvelope := overlap.sign(t, pqc.DomainTUFRoot, message)
	if err := verifyRootHybridEnvelopeJSON(pqc.DomainTUFRoot, message, activeEnvelope); err != nil {
		t.Fatalf("active key rejected: %v", err)
	}
	if err := verifyRootHybridEnvelopeJSON(pqc.DomainTUFRoot, message, overlapEnvelope); err != nil {
		t.Fatalf("overlap key rejected: %v", err)
	}

	// An envelope without key IDs matches the overlap candidate set.
	noIDs, err := signWithoutKeyIDs(t, active.keys, pqc.DomainTUFRoot, message)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyRootHybridEnvelopeJSON(pqc.DomainTUFRoot, message, noIDs); err != nil {
		t.Fatalf("key-id-less envelope rejected during overlap: %v", err)
	}

	// Retire the active key: its envelope must be refused, the overlap key stays valid.
	retired := combined
	retired.Keys = []rootKeyRegistryEntry{combined.Keys[0], combined.Keys[1]}
	retired.Keys[0].State = string(rootKeyStateRetired)
	retiredJSON, err := json.Marshal(retired)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRootRegistryForTest(t, active.registryPath, retiredJSON); err != nil {
		t.Fatal(err)
	}
	if err := verifyRootHybridEnvelopeJSON(pqc.DomainTUFRoot, message, activeEnvelope); err == nil {
		t.Fatal("an envelope naming a retired key was accepted")
	}
	if err := verifyRootHybridEnvelopeJSON(pqc.DomainTUFRoot, message, overlapEnvelope); err != nil {
		t.Fatalf("overlap key was rejected after retiring the active key: %v", err)
	}
}

// signWithoutKeyIDs builds a valid hybrid envelope with no key IDs (rotation
// overlap selection by registry candidates).
func signWithoutKeyIDs(t *testing.T, keys *rootHybridSigningKeys, domain string, message []byte) ([]byte, error) {
	t.Helper()
	mlSignature, err := pqc.SignDeterministic(keys.ml, domain, message)
	if err != nil {
		return nil, err
	}
	canonical, err := pqc.CanonicalHybridMessage(domain, message)
	if err != nil {
		return nil, err
	}
	slhSignature, err := slhdsa.Sign(keys.slh, canonical)
	if err != nil {
		return nil, err
	}
	envelope, err := pqc.NewHybridEnvelope(domain, mlSignature, slhSignature, nil, nil)
	if err != nil {
		return nil, err
	}
	return rootEnvelopeJSONBytes(envelope)
}

func writeRootRegistryForTest(t *testing.T, path string, raw []byte) error {
	t.Helper()
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatalf("rewrite registry: %v", err)
	}
	return nil
}

func TestRootEnvelopeJSONStrictness(t *testing.T) {
	fixture := newRootSigningFixture(t)
	message := []byte("geoip-sidecar")
	valid := fixture.sign(t, pqc.DomainGeoIP, message)

	var wrapper rootEnvelopeJSON
	if err := json.Unmarshal(valid, &wrapper); err != nil {
		t.Fatal(err)
	}
	envelope, err := base64.StdEncoding.DecodeString(wrapper.EnvelopeBase64)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyRootHybridEnvelopeJSON(pqc.DomainGeoIP, message, valid); err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}

	rejected := map[string][]byte{
		"unknown field":        []byte(`{"schema":"` + rootEnvelopeJSONSchema + `","envelope_base64":"` + wrapper.EnvelopeBase64 + `","extra":1}`),
		"trailing data":        append(append([]byte(nil), valid...), []byte(`{}`)...),
		"wrong schema":         []byte(`{"schema":"vgt-gedefense-pqc-root-envelope-v0","envelope_base64":"` + wrapper.EnvelopeBase64 + `"}`),
		"empty base64":         []byte(`{"schema":"` + rootEnvelopeJSONSchema + `","envelope_base64":""}`),
		"non-canonical base64": []byte(`{"schema":"` + rootEnvelopeJSONSchema + `","envelope_base64":"` + wrapper.EnvelopeBase64 + `="}`),
	}
	for name, raw := range rejected {
		if _, err := parseRootEnvelopeJSON(raw); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
	// Tampered binary envelope: the parser rejects or verification fails.
	tampered := append([]byte(nil), envelope...)
	tampered[len(tampered)-1] ^= 0x01
	tamperedWrapper, err := json.Marshal(rootEnvelopeJSON{Schema: rootEnvelopeJSONSchema, EnvelopeBase64: base64.StdEncoding.EncodeToString(tampered)})
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyRootHybridEnvelopeJSON(pqc.DomainGeoIP, message, tamperedWrapper); err == nil {
		t.Fatal("tampered hybrid envelope verified")
	}
	// Oversized wrapper is rejected before decoding.
	oversized := make([]byte, rootMaxEnvelopeJSONBytes+1)
	if _, err := parseRootEnvelopeJSON(oversized); err == nil {
		t.Fatal("oversized wrapper accepted")
	}
}

func TestRootKeyRegistryValidation(t *testing.T) {
	fixture := newRootSigningFixture(t)
	if _, err := parseRootKeyRegistry(fixture.registryJSON); err != nil {
		t.Fatalf("valid registry rejected: %v", err)
	}
	var document rootKeyRegistryDocument
	if err := json.Unmarshal(fixture.registryJSON, &document); err != nil {
		t.Fatal(err)
	}
	entry := document.Keys[0]

	duplicate := rootKeyRegistryDocument{Schema: rootRegistrySchema, Keys: []rootKeyRegistryEntry{entry, entry}}
	duplicateJSON, _ := json.Marshal(duplicate)
	if _, err := parseRootKeyRegistry(duplicateJSON); err == nil {
		t.Fatal("duplicate key id registry accepted")
	}
	wrongID := document
	wrongID.Keys = []rootKeyRegistryEntry{entry}
	wrongID.Keys[0].KeyID = strings.Repeat("00", 32)
	wrongIDJSON, _ := json.Marshal(wrongID)
	if _, err := parseRootKeyRegistry(wrongIDJSON); err == nil {
		t.Fatal("registry with a mismatching key id accepted")
	}
	retiredOnly := document
	retiredOnly.Keys = []rootKeyRegistryEntry{entry}
	retiredOnly.Keys[0].State = string(rootKeyStateRetired)
	retiredJSON, _ := json.Marshal(retiredOnly)
	if _, err := parseRootKeyRegistry(retiredJSON); err == nil {
		t.Fatal("registry without a usable key accepted")
	}
	wrongSchema := document
	wrongSchema.Schema = "vgt-gedefense-pqc-root-keys-v0"
	wrongSchemaJSON, _ := json.Marshal(wrongSchema)
	if _, err := parseRootKeyRegistry(wrongSchemaJSON); err == nil {
		t.Fatal("registry with a wrong schema accepted")
	}
	// A registry file that is group/world writable fails closed.
	writable := filepath.Join(t.TempDir(), "writable.json")
	if err := os.WriteFile(writable, fixture.registryJSON, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writable, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRootKeyRegistryFile(writable); err == nil {
		t.Fatal("group/world-writable registry accepted")
	}
}

func TestRootLegacyDualVerifyWindow(t *testing.T) {
	fixture := newRootSigningFixture(t)
	signedBytes := []byte("legacy release manifest payload")
	signature := ed25519.Sign(fixture.legacySigner, signedBytes)

	// V7.0.0 default: the legacy Ed25519 window is closed (fail-closed).
	t.Setenv(rootLegacyVerifyEnv, "")
	if rootLegacyVerifyEnabled() {
		t.Fatal("legacy window must default to disabled in V7.0.0")
	}
	if err := verifyRootLegacyEd25519(fixture.legacyPublic(), signedBytes, signature); err == nil {
		t.Fatal("legacy artifact accepted while default window is closed")
	}
	if err := verifyRootLegacyEd25519(fixture.legacyPublic(), signedBytes, signature); !strings.Contains(err.Error(), rootLegacyVerifyEnv) {
		t.Fatalf("refusal does not name the switch: %v", err)
	}
	// An unrecognized value keeps the fail-closed default (disabled).
	t.Setenv(rootLegacyVerifyEnv, "maybe")
	if rootLegacyVerifyEnabled() {
		t.Fatal("an unrecognized switch value silently enabled the legacy window")
	}

	// Explicit opt-in re-opens the migration window.
	t.Setenv(rootLegacyVerifyEnv, "1")
	if !rootLegacyVerifyEnabled() {
		t.Fatal("GEDEFENSE_PQC_LEGACY_VERIFY=1 did not enable the window")
	}
	if err := verifyRootLegacyEd25519(fixture.legacyPublic(), signedBytes, signature); err != nil {
		t.Fatalf("legacy artifact rejected while the window is explicitly open: %v", err)
	}
	if err := verifyRootLegacyEd25519(fixture.legacyPublic(), []byte("other"), signature); err == nil {
		t.Fatal("legacy signature over different bytes accepted")
	}
}
