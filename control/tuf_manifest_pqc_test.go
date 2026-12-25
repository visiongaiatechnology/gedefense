// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME / V6.4.0 AP-5 (B2b)
package main

// TUF hybrid root-signature tests (ML-DSA-87 + SLH-DSA over the canonical signed
// section). The 2-of-3 Ed25519 role threshold is unchanged and must still hold.

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

// tufHybridEnvelope builds a valid threshold envelope and adds the hybrid root
// signature over its canonical signed bytes.
func tufHybridEnvelope(t *testing.T, roles *tufTestRoles, fixture *rootSigningFixture, schema string) TUFManifestEnvelope {
	t.Helper()
	// The schema token is part of the signed bytes, so it must be final before the
	// role signatures and the hybrid signature are produced.
	signed := roles.signedManifest(t, tufTestEnvelopeSpec{})
	signed.Schema = schema
	envelope := TUFManifestEnvelope{Signed: signed}
	for _, role := range []string{tufRoleRoot, tufRoleContent} {
		envelope.Signatures = append(envelope.Signatures, roles.signRole(t, signed, role))
	}
	signedBytes, err := json.Marshal(signed)
	if err != nil {
		t.Fatal(err)
	}
	wrapperJSON, err := rootSignEnvelopeJSON(pqc.DomainTUFRoot, signedBytes, fixture.keys)
	if err != nil {
		t.Fatalf("sign TUF root envelope: %v", err)
	}
	var wrapper TUFHybridRootSignature
	if err := json.Unmarshal(wrapperJSON, &wrapper); err != nil {
		t.Fatal(err)
	}
	envelope.PQC = &wrapper
	return envelope
}

func TestTUFManifestHybridRootSignature(t *testing.T) {
	fixture := newRootSigningFixture(t)
	roles := newTufTestRoles(t)
	now := tufTestNow()
	digest := tufTestDigest("content")
	options := tufTestVerifyOptions(now, 0, digest)

	envelope := tufHybridEnvelope(t, roles, fixture, tufEnvelopeSchemaV2)
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := roles.verify(t, raw, options); err != nil {
		t.Fatalf("hybrid TUF envelope rejected: %v", err)
	}
	// After the legacy window closes the hybrid root signature alone satisfies the
	// root-of-trust layer; the Ed25519 role threshold is still verified.
	t.Setenv(rootLegacyVerifyEnv, "0")
	if _, err := roles.verify(t, raw, options); err != nil {
		t.Fatalf("hybrid TUF envelope rejected after the legacy window closed: %v", err)
	}
	// A tampered hybrid envelope is rejected instead of downgraded.
	t.Setenv(rootLegacyVerifyEnv, "1")
	tampered := envelope
	tampered.PQC = &TUFHybridRootSignature{Schema: envelope.PQC.Schema, EnvelopeBase64: envelope.PQC.EnvelopeBase64}
	decoded, err := base64.StdEncoding.DecodeString(tampered.PQC.EnvelopeBase64)
	if err != nil {
		t.Fatal(err)
	}
	decoded[len(decoded)-1] ^= 0x01
	tampered.PQC.EnvelopeBase64 = base64.StdEncoding.EncodeToString(decoded)
	tamperedRaw, err := json.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := roles.verify(t, tamperedRaw, options); err == nil {
		t.Fatal("TUF envelope with a tampered hybrid signature verified")
	}
}

func TestTUFManifestRequiresHybridArchitecture(t *testing.T) {
	_ = newRootSigningFixture(t)
	roles := newTufTestRoles(t)
	now := tufTestNow()
	digest := tufTestDigest("content")
	options := tufTestVerifyOptions(now, 0, digest)

	// V2 schema without the hybrid signature: rejected even with a valid 2-of-3
	// Ed25519 threshold and an open legacy window.
	envelope := roles.envelope(t, tufTestEnvelopeSpec{})
	envelope.Signed.Schema = tufEnvelopeSchemaV2
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	_, err = roles.verify(t, raw, options)
	tufTestRequireReason(t, err, TUFReasonPQCRequired)

	// Legacy V1 envelope without a hybrid signature: rejected by default in
	// V7.0.0, accepted when the window is explicitly opened, refused when closed.
	legacyRaw := roles.envelopeBytes(t, tufTestEnvelopeSpec{})
	_, err = roles.verify(t, legacyRaw, options)
	tufTestRequireReason(t, err, TUFReasonPQCRequired)
	t.Setenv(rootLegacyVerifyEnv, "1")
	if _, err := roles.verify(t, legacyRaw, options); err != nil {
		t.Fatalf("legacy TUF envelope rejected inside the window: %v", err)
	}
	t.Setenv(rootLegacyVerifyEnv, "0")
	_, err = roles.verify(t, legacyRaw, options)
	tufTestRequireReason(t, err, TUFReasonPQCRequired)
}

// TestTUFManifestHybridKeepsThreshold proves the hybrid layer does not replace
// the role threshold: an under-signed envelope fails even with a valid hybrid
// signature.
func TestTUFManifestHybridKeepsThreshold(t *testing.T) {
	fixture := newRootSigningFixture(t)
	roles := newTufTestRoles(t)
	envelope := roles.envelope(t, tufTestEnvelopeSpec{Roles: []string{tufRoleRoot}})
	signedBytes, err := json.Marshal(envelope.Signed)
	if err != nil {
		t.Fatal(err)
	}
	wrapperJSON, err := rootSignEnvelopeJSON(pqc.DomainTUFRoot, signedBytes, fixture.keys)
	if err != nil {
		t.Fatal(err)
	}
	var wrapper TUFHybridRootSignature
	if err := json.Unmarshal(wrapperJSON, &wrapper); err != nil {
		t.Fatal(err)
	}
	envelope.PQC = &wrapper
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	options := tufTestVerifyOptions(tufTestNow(), 0, tufTestDigest("content"))
	_, err = roles.verify(t, raw, options)
	tufTestRequireReason(t, err, TUFReasonSignatureThreshold)
}
