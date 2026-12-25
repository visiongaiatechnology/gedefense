// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// Welle 3D-6 (S4g) test-only compatibility facade for the Layer-3 TUF trust
// core and signed feed-manifest kernel.
//
// control/tuf_compat.go keeps every historical name that root production code
// still uses as a type/constant alias or thin delegation wrapper. The few names
// below are called only by the unchanged root tests (and by tuf_manifest_test.go
// via roles.verify); they stay test-only so the production facade remains a
// pure alias/delegation surface with zero outbound root references. The
// verifier wrapper always wires the root PQC/legacy hooks through
// tufRootVerifyOptions, so the frozen tuf_manifest_pqc_test.go / tuf_fuzz_test.go
// keep testing the same fail-closed root-of-trust contract.

import (
	"crypto/ed25519"
	"reflect"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/feeds"
)

// verifyTUFManifestEnvelope is the test spelling of the production verifier.
// tuf_gate.go calls feeds.VerifyTUFManifestEnvelope with tufRootVerifyOptions
// directly; the unchanged root tests keep going through this wrapper, which
// applies the same root hooks per call (so t.Setenv(rootLegacyVerifyEnv, ...)
// takes effect immediately).
func verifyTUFManifestEnvelope(raw []byte, trust *TUFTrustSet, options TUFVerifyOptions) (*TUFVerifiedManifest, error) {
	return feeds.VerifyTUFManifestEnvelope(raw, trust, tufRootVerifyOptions(options))
}

func parseTUFManifestEnvelope(raw []byte) (TUFManifestEnvelope, []byte, error) {
	return feeds.ParseTUFManifestEnvelope(raw)
}

func tufKeyID(publicKey ed25519.PublicKey) string { return feeds.TUFKeyID(publicKey) }

func tufProtectionDiff(previous, next TUFProtectionSnapshot) (total, deleted int) {
	return feeds.TUFProtectionDiff(previous, next)
}

func estimateTUFRegexBudget(pattern string) TUFRegexBudget {
	return feeds.EstimateTUFRegexBudget(pattern)
}

// tufTrustKeyForRole replaces the historical method call
// roles.trust.keyForRole(role): Go does not allow declaring a method on an
// alias type in package main, so the two call sites in
// tuf_manifest_schema_test.go use this two-line helper instead.
func tufTrustKeyForRole(trust *TUFTrustSet, role string) (ed25519.PublicKey, string, bool) {
	return feeds.TUFTrustKeyForRole(trust, role)
}

// TestTUFCompatAliasesAndConsts pins that the root facade is alias-identical to
// internal/feeds and that the audit-anchored schema tokens and reason codes
// did not drift during the move.
func TestTUFCompatAliasesAndConsts(t *testing.T) {
	t.Parallel()
	aliasPairs := []struct {
		name string
		got  any
		want any
	}{
		{"TUFError", (*TUFError)(nil), (*feeds.TUFError)(nil)},
		{"TUFLimits", (*TUFLimits)(nil), (*feeds.TUFLimits)(nil)},
		{"TUFRoleDocument", (*TUFRoleDocument)(nil), (*feeds.TUFRoleDocument)(nil)},
		{"TUFSignedManifest", (*TUFSignedManifest)(nil), (*feeds.TUFSignedManifest)(nil)},
		{"TUFEnvelopeSignature", (*TUFEnvelopeSignature)(nil), (*feeds.TUFEnvelopeSignature)(nil)},
		{"TUFHybridRootSignature", (*TUFHybridRootSignature)(nil), (*feeds.TUFHybridRootSignature)(nil)},
		{"TUFHybridRootVerifier", (*TUFHybridRootVerifier)(nil), (*feeds.TUFHybridRootVerifier)(nil)},
		{"TUFManifestEnvelope", (*TUFManifestEnvelope)(nil), (*feeds.TUFManifestEnvelope)(nil)},
		{"TUFTrustSet", (*TUFTrustSet)(nil), (*feeds.TUFTrustSet)(nil)},
		{"TUFVerifyOptions", (*TUFVerifyOptions)(nil), (*feeds.TUFVerifyOptions)(nil)},
		{"TUFVerifiedManifest", (*TUFVerifiedManifest)(nil), (*feeds.TUFVerifiedManifest)(nil)},
		{"TUFProtectionKind", (*TUFProtectionKind)(nil), (*feeds.TUFProtectionKind)(nil)},
		{"TUFProtectionEntry", (*TUFProtectionEntry)(nil), (*feeds.TUFProtectionEntry)(nil)},
		{"TUFProtectionSnapshot", (*TUFProtectionSnapshot)(nil), (*feeds.TUFProtectionSnapshot)(nil)},
		{"TUFSemanticGuardLimits", (*TUFSemanticGuardLimits)(nil), (*feeds.TUFSemanticGuardLimits)(nil)},
		{"TUFSecurityStatus", (*TUFSecurityStatus)(nil), (*feeds.TUFSecurityStatus)(nil)},
		{"TUFBlockedEvent", (*TUFBlockedEvent)(nil), (*feeds.TUFBlockedEvent)(nil)},
		{"TUFRegexBudget", (*TUFRegexBudget)(nil), (*feeds.TUFRegexBudget)(nil)},
		{"TUFHighWaterRegister", (*TUFHighWaterRegister)(nil), (*feeds.TUFHighWaterRegister)(nil)},
		{"TUFHighWaterStore", (*TUFHighWaterStore)(nil), (*feeds.TUFHighWaterStore)(nil)},
		{"threatFeedManifestEntry", (*threatFeedManifestEntry)(nil), (*feeds.ThreatFeedManifestEntry)(nil)},
		{"threatFeedManifestDocument", (*threatFeedManifestDocument)(nil), (*feeds.ThreatFeedManifestDocument)(nil)},
		{"threatFeedCertificate", (*threatFeedCertificate)(nil), (*feeds.ThreatFeedCertificate)(nil)},
	}
	for _, pair := range aliasPairs {
		if got, want := reflect.TypeOf(pair.got), reflect.TypeOf(pair.want); got != want {
			t.Errorf("%s alias identity drifted: got %v, want %v", pair.name, got, want)
		}
	}
	constPairs := []struct {
		name string
		got  string
		want string
	}{
		{"tufEnvelopeSchema", tufEnvelopeSchema, feeds.TUFEnvelopeSchema},
		{"tufEnvelopeSchemaV2", tufEnvelopeSchemaV2, feeds.TUFEnvelopeSchemaV2},
		{"tufRoleSchema", tufRoleSchema, feeds.TUFRoleSchema},
		{"tufManifestFilename", tufManifestFilename, feeds.TUFManifestFilename},
		{"tufHighWaterSchema", tufHighWaterSchema, feeds.TUFHighWaterSchema},
		{"tufHighWaterFile", tufHighWaterFile, feeds.TUFHighWaterFile},
		{"tufHighWaterKeyFile", tufHighWaterKeyFile, feeds.TUFHighWaterKeyFile},
		{"threatFeedManifestSchema", threatFeedManifestSchema, feeds.ThreatFeedManifestSchema},
		{"TUFReasonPQCRequired", TUFReasonPQCRequired, feeds.TUFReasonPQCRequired},
		{"TUFReasonSignatureThreshold", TUFReasonSignatureThreshold, feeds.TUFReasonSignatureThreshold},
		{"TUFReasonStateCorrupt", TUFReasonStateCorrupt, feeds.TUFReasonStateCorrupt},
		{"TUFReasonDiffBudget", TUFReasonDiffBudget, feeds.TUFReasonDiffBudget},
	}
	for _, pair := range constPairs {
		if pair.got != pair.want {
			t.Errorf("%s constant drifted: got %q, want %q", pair.name, pair.got, pair.want)
		}
	}
	if tufSignatureThreshold != feeds.TUFSignatureThreshold {
		t.Errorf("tufSignatureThreshold = %d, feeds.TUFSignatureThreshold = %d", tufSignatureThreshold, feeds.TUFSignatureThreshold)
	}
	if tufSignatureThreshold != 2 {
		t.Errorf("tufSignatureThreshold = %d, want 2", tufSignatureThreshold)
	}
	if tufRequiredRoleKeys != feeds.TUFRequiredRoleKeys || tufMaxEnvelopeBytes != feeds.TUFMaxEnvelopeBytes ||
		tufBlockedEventLimit != feeds.TUFBlockedEventLimit || maxThreatFeedManifestBytes != feeds.MaxThreatFeedManifestBytes {
		t.Error("numeric TUF/manifest constant alias drifted from internal/feeds")
	}
}

// TestTUFRootVerifyOptionsAlwaysSetHooks pins the root wiring contract: every
// call to tufRootVerifyOptions installs a non-nil hybrid verifier and reads the
// legacy Ed25519 window from the environment per call, overriding anything a
// caller may have put into the options value.
func TestTUFRootVerifyOptionsAlwaysSetHooks(t *testing.T) {
	t.Setenv(rootLegacyVerifyEnv, "0")
	closed := tufRootVerifyOptions(TUFVerifyOptions{LegacyEd25519Allowed: true})
	if closed.HybridRootVerifier == nil {
		t.Fatal("tufRootVerifyOptions did not install the hybrid root verifier")
	}
	if closed.LegacyEd25519Allowed {
		t.Fatal("tufRootVerifyOptions kept a caller-supplied legacy allowance while the window is closed")
	}
	t.Setenv(rootLegacyVerifyEnv, "1")
	open := tufRootVerifyOptions(TUFVerifyOptions{})
	if open.HybridRootVerifier == nil {
		t.Fatal("tufRootVerifyOptions did not install the hybrid root verifier")
	}
	if !open.LegacyEd25519Allowed {
		t.Fatal("tufRootVerifyOptions did not follow the open legacy Ed25519 window")
	}
}
