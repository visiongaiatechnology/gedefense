// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package feeds

// Welle 3D-6 (S4g) fail-closed regression tests for the two root-of-trust hooks
// that replaced the direct pqc/environment calls when the TUF verifier moved
// into this Layer-3 package.
//
// The verifier must never default-allow: a legacy V1 envelope without
// LegacyEd25519Allowed and a hybrid envelope without a HybridRootVerifier are
// both rejected with TUFReasonPQCRequired, and a present-but-failing hybrid
// verifier is never downgraded to the legacy path. The root composition layer
// supplies the real hooks via tufRootVerifyOptions in control/tuf_gate.go.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func tufHookTestNow() time.Time {
	return time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)
}

func tufHookTestDigest(seed string) string {
	digest := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(digest[:])
}

type tufHookTestRoles struct {
	public  []ed25519.PublicKey
	private []ed25519.PrivateKey
	trust   *TUFTrustSet
}

func newTUFHookTestRoles(t *testing.T) *tufHookTestRoles {
	t.Helper()
	roles := &tufHookTestRoles{}
	for index := 0; index < tufRequiredRoleKeys; index++ {
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate TUF hook test key: %v", err)
		}
		roles.public = append(roles.public, publicKey)
		roles.private = append(roles.private, privateKey)
	}
	trust, err := NewTUFTrustSet(roles.public)
	if err != nil {
		t.Fatalf("derive TUF hook test trust set: %v", err)
	}
	roles.trust = trust
	return roles
}

func (r *tufHookTestRoles) indexForRole(role string) int {
	switch role {
	case tufRoleRoot:
		return 0
	case tufRoleContent:
		return 1
	case tufRoleSnapshot:
		return 2
	default:
		return -1
	}
}

func (r *tufHookTestRoles) signedManifest(t *testing.T, schema, digest string, now time.Time) TUFSignedManifest {
	t.Helper()
	issued := now.Add(-time.Minute).UTC().Format(time.RFC3339Nano)
	rootExpires := now.Add(24 * time.Hour).UTC().Format(time.RFC3339Nano)
	contentExpires := now.Add(2 * time.Hour).UTC().Format(time.RFC3339Nano)
	snapshotExpires := now.Add(30 * time.Minute).UTC().Format(time.RFC3339Nano)
	return TUFSignedManifest{
		Schema:        schema,
		Epoch:         1,
		ContentSHA256: digest,
		Root: TUFRoleDocument{
			Schema: tufRoleSchema, Role: tufRoleRoot, KeyID: r.trust.RootID,
			IssuedAt: issued, ExpiresAt: rootExpires, SnapshotKeyID: r.trust.SnapshotID,
		},
		Content: TUFRoleDocument{
			Schema: tufRoleSchema, Role: tufRoleContent, KeyID: r.trust.ContentID,
			IssuedAt: issued, ExpiresAt: contentExpires, ContentSHA256: digest,
		},
		Snapshot: TUFRoleDocument{
			Schema: tufRoleSchema, Role: tufRoleSnapshot, KeyID: r.trust.SnapshotID,
			IssuedAt: issued, ExpiresAt: snapshotExpires, ContentSHA256: digest,
		},
	}
}

// envelope builds a canonical threshold envelope signed by the root and content
// roles (2-of-3). With hybrid=true the envelope carries the PQC wrapper field;
// its opaque bytes are interpreted only by the injected verifier hook.
func (r *tufHookTestRoles) envelope(t *testing.T, schema string, hybrid bool) TUFManifestEnvelope {
	t.Helper()
	now := tufHookTestNow()
	digest := tufHookTestDigest("content")
	signed := r.signedManifest(t, schema, digest, now)
	signedBytes, err := json.Marshal(signed)
	if err != nil {
		t.Fatalf("marshal signed TUF section: %v", err)
	}
	envelope := TUFManifestEnvelope{Signed: signed}
	for _, role := range []string{tufRoleRoot, tufRoleContent} {
		index := r.indexForRole(role)
		envelope.Signatures = append(envelope.Signatures, TUFEnvelopeSignature{
			Role:      role,
			KeyID:     tufKeyID(r.public[index]),
			Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(r.private[index], signedBytes)),
		})
	}
	if hybrid {
		envelope.PQC = &TUFHybridRootSignature{
			Schema:         tufHookTestWrapperSchema,
			EnvelopeBase64: base64.StdEncoding.EncodeToString([]byte("hook-test-opaque-hybrid-envelope")),
		}
	}
	return envelope
}

// tufHookTestWrapperSchema mirrors the canonical wrapper schema token of
// the root hybrid envelope. The Layer-3 verifier never parses it; it only
// re-encodes the wrapper and hands both byte slices to the injected verifier.
const tufHookTestWrapperSchema = "vgt-gedefense-pqc-root-envelope-v1"

func (r *tufHookTestRoles) verifyOptions() TUFVerifyOptions {
	return TUFVerifyOptions{
		Now:                   tufHookTestNow(),
		HighWaterEpoch:        0,
		ExpectedContentSHA256: tufHookTestDigest("content"),
		Limits:                DefaultTUFLimits(),
	}
}

func tufHookRequireReason(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected a %q rejection, got nil", want)
	}
	if got := TUFErrorReason(err); got != want {
		t.Fatalf("rejection reason = %q (%v), want %q", got, err, want)
	}
}

func TestTUFVerifyHooksLegacyFailsClosedWithoutFlag(t *testing.T) {
	t.Parallel()
	roles := newTUFHookTestRoles(t)
	raw, err := json.Marshal(roles.envelope(t, tufEnvelopeSchema, false))
	if err != nil {
		t.Fatalf("marshal legacy TUF envelope: %v", err)
	}

	// Default TUFVerifyOptions: no hybrid verifier, legacy window closed.
	options := roles.verifyOptions()
	if _, err := VerifyTUFManifestEnvelope(raw, roles.trust, options); err == nil {
		t.Fatal("legacy TUF envelope verified with the default (fail-closed) options")
	} else {
		tufHookRequireReason(t, err, TUFReasonPQCRequired)
	}

	// A hybrid verifier alone must not open the legacy path.
	called := false
	options.HybridRootVerifier = func(_, _ []byte) error {
		called = true
		return nil
	}
	if _, err := VerifyTUFManifestEnvelope(raw, roles.trust, options); err == nil {
		t.Fatal("legacy TUF envelope verified with only a hybrid verifier configured")
	} else {
		tufHookRequireReason(t, err, TUFReasonPQCRequired)
	}
	if called {
		t.Fatal("hybrid verifier was called for a legacy envelope without a PQC wrapper")
	}

	// Explicitly opening the legacy window accepts the same envelope.
	options.LegacyEd25519Allowed = true
	verified, err := VerifyTUFManifestEnvelope(raw, roles.trust, options)
	if err != nil {
		t.Fatalf("legacy TUF envelope rejected with the window open: %v", err)
	}
	if verified == nil || verified.Epoch != 1 || verified.ContentSHA256 != tufHookTestDigest("content") {
		t.Fatalf("verified legacy projection = %+v", verified)
	}
}

func TestTUFVerifyHooksHybridWithoutVerifierFailsClosed(t *testing.T) {
	t.Parallel()
	roles := newTUFHookTestRoles(t)
	raw, err := json.Marshal(roles.envelope(t, tufEnvelopeSchema, true))
	if err != nil {
		t.Fatalf("marshal hybrid TUF envelope: %v", err)
	}

	// No hook: a hybrid envelope is rejected even when the legacy window is open
	// (a present hybrid signature is never downgraded to the legacy path).
	options := roles.verifyOptions()
	options.LegacyEd25519Allowed = true
	if _, err := VerifyTUFManifestEnvelope(raw, roles.trust, options); err == nil {
		t.Fatal("hybrid TUF envelope verified without a configured hybrid root verifier")
	} else {
		tufHookRequireReason(t, err, TUFReasonPQCRequired)
	}

	// A failing hook rejects the envelope and is never downgraded either.
	options.HybridRootVerifier = func(_, _ []byte) error { return errTUFHookRejected }
	if _, err := VerifyTUFManifestEnvelope(raw, roles.trust, options); err == nil {
		t.Fatal("hybrid TUF envelope verified with a failing hybrid root verifier")
	} else {
		tufHookRequireReason(t, err, TUFReasonPQCRequired)
	}
}

type tufHookError string

func (e tufHookError) Error() string { return string(e) }

const errTUFHookRejected = tufHookError("hook rejected hybrid root signature")

func TestTUFVerifyHooksHybridVerifierReceivesCanonicalInputs(t *testing.T) {
	t.Parallel()
	roles := newTUFHookTestRoles(t)
	envelope := roles.envelope(t, tufEnvelopeSchema, true)
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshal hybrid TUF envelope: %v", err)
	}
	wantSigned, err := json.Marshal(envelope.Signed)
	if err != nil {
		t.Fatalf("marshal expected signed section: %v", err)
	}
	wantWrapper, err := json.Marshal(*envelope.PQC)
	if err != nil {
		t.Fatalf("marshal expected hybrid wrapper: %v", err)
	}

	calls := 0
	options := roles.verifyOptions()
	options.HybridRootVerifier = func(signedBytes, wrapperJSON []byte) error {
		calls++
		if !bytes.Equal(signedBytes, wantSigned) {
			t.Errorf("hybrid verifier got signed bytes %q, want %q", signedBytes, wantSigned)
		}
		if !bytes.Equal(wrapperJSON, wantWrapper) {
			t.Errorf("hybrid verifier got wrapper JSON %q, want %q", wrapperJSON, wantWrapper)
		}
		return nil
	}
	// With the legacy window closed the hybrid layer must satisfy the root of
	// trust on its own while the 2-of-3 Ed25519 role threshold stays in force.
	options.LegacyEd25519Allowed = false
	verified, err := VerifyTUFManifestEnvelope(raw, roles.trust, options)
	if err != nil {
		t.Fatalf("hybrid TUF envelope rejected with a valid hybrid verifier: %v", err)
	}
	if calls != 1 {
		t.Fatalf("hybrid verifier called %d times, want 1", calls)
	}
	if verified == nil || verified.Epoch != 1 {
		t.Fatalf("verified hybrid projection = %+v", verified)
	}
}

func TestTUFVerifyHooksV2AndHybridRequirePQC(t *testing.T) {
	t.Parallel()
	roles := newTUFHookTestRoles(t)

	// V2 without the hybrid wrapper: rejected regardless of the hooks.
	legacyV2, err := json.Marshal(roles.envelope(t, tufEnvelopeSchemaV2, false))
	if err != nil {
		t.Fatalf("marshal V2 TUF envelope without PQC: %v", err)
	}
	options := roles.verifyOptions()
	options.LegacyEd25519Allowed = true
	options.HybridRootVerifier = func(_, _ []byte) error { return nil }
	if _, err := VerifyTUFManifestEnvelope(legacyV2, roles.trust, options); err == nil {
		t.Fatal("V2 TUF envelope without the hybrid wrapper verified")
	} else {
		tufHookRequireReason(t, err, TUFReasonPQCRequired)
	}

	// V2 with the hybrid wrapper and no verifier hook: fail closed.
	hybridV2, err := json.Marshal(roles.envelope(t, tufEnvelopeSchemaV2, true))
	if err != nil {
		t.Fatalf("marshal V2 TUF envelope with PQC: %v", err)
	}
	options = roles.verifyOptions()
	options.LegacyEd25519Allowed = true
	if _, err := VerifyTUFManifestEnvelope(hybridV2, roles.trust, options); err == nil {
		t.Fatal("V2 hybrid TUF envelope verified without a hybrid root verifier")
	} else {
		tufHookRequireReason(t, err, TUFReasonPQCRequired)
	}
}
