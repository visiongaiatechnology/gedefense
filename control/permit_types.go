// STATUS: DIAMANT VGT SUPREME
package main

// Wave 2B: the PermitV1 trust-object model, strict validation, canonical signing
// bytes and legacy Ed25519 verify live in Layer-2b control/internal/policy
// (permit_types.go). This package-main compatibility facade keeps the historical
// names and the audit-anchored wire literals available for the broker, XDR
// hooks, handlers and tests.
//
// The permit signature-scheme constants (permitSignatureSchemeLegacy,
// permitSignatureSchemeMLDSA87, permitPQCSignatureHexBytes,
// permitPQCPublicKeyHexBytes) remain in pqc_permit.go; permit_compat_contract_test.go
// pins them against the internal values so the mirrored vocabulary cannot drift.

import (
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
)

// Permit trust-object types remain available under their historical names.
type (
	PermitInode  = policy.PermitInode
	PermitScope  = policy.PermitScope
	PermitV1     = policy.PermitV1
	PermitReport = policy.PermitReport
)

// Wire literals asserted by the security audit anchors stay in this file; the
// contract test pins equality with the internal constants.
const (
	permitSchemaV1        = "vgt-gedefense-permit-v1"
	permitTrustAuthorized = "AUTHORIZED"
	permitTrustTolerated  = "TOLERATED"
	permitTrustAnalyst    = "ANALYST_MODE"
	permitSignatureDomain = "VGT-GEDEFENSE-PERMIT-V1\x00"
)

const (
	permitSignatureAbsent        = policy.PermitSignatureAbsent
	permitMaxObjectBytes         = policy.PermitMaxObjectBytes
	permitMaxStorePlaintextBytes = policy.PermitMaxStorePlaintextBytes
	permitMaxStoreFileBytes      = policy.PermitMaxStoreFileBytes
	permitMaxStorePermits        = policy.PermitMaxStorePermits
	permitMaxIDLength            = policy.PermitMaxIDLength
	permitMaxParents             = policy.PermitMaxParents
	permitMaxScopeRules          = policy.PermitMaxScopeRules
	permitMaxScopeCats           = policy.PermitMaxScopeCats
	permitMaxScopePaths          = policy.PermitMaxScopePaths
	permitMaxInvalidateOn        = policy.PermitMaxInvalidateOn
	permitMaxPathBytes           = policy.PermitMaxPathBytes
	permitMaxFieldBytes          = policy.PermitMaxFieldBytes
	permitHashHexBytes           = policy.PermitHashHexBytes
	permitSignatureHexBytes      = policy.PermitSignatureHexBytes
	permitPublicKeyHexBytes      = policy.PermitPublicKeyHexBytes
	permitMaxTTLTolerated        = policy.PermitMaxTTLTolerated
	permitMaxTTLAnalyst          = policy.PermitMaxTTLAnalyst
	permitMaxTTLAuthorized       = policy.PermitMaxTTLAuthorized
	permitDefaultTTLTolerated    = policy.PermitDefaultTTLTolerated
	permitDefaultTTLAuthorized   = policy.PermitDefaultTTLAuthorized
	permitStorePurpose           = policy.PermitStorePurpose
	permitStoreSchema            = policy.PermitStoreSchema
	permitStoreHMACSchema        = policy.PermitStoreHMACSchema
	permitStoreHMACSchemaV1      = policy.PermitStoreHMACSchemaV1
	permitStoreFileName          = policy.PermitStoreFileName
	permitStoreKeyFileName       = policy.PermitStoreKeyFileName
)

// Closed sets and non-suppressible rule vocabularies stay available under their
// historical package-main names (shared with the internal validator).
var (
	permitAutoInvalidateKinds   = policy.PermitAutoInvalidateKinds
	permitTrustLevels           = policy.PermitTrustLevels
	nonSuppressibleRuleIDs      = policy.NonSuppressibleRuleIDs
	nonSuppressibleRulePrefixes = policy.NonSuppressibleRulePrefixes
)

// ---- historical helper names ------------------------------------------------

func permitIsHex(value string, wantBytes int) bool { return policy.PermitIsHex(value, wantBytes) }

func validPermitID(value string) bool { return policy.ValidPermitID(value) }

func newPermitID() (string, error) { return policy.NewPermitID() }

func permitMaxTTL(trustLevel string) time.Duration { return policy.PermitMaxTTL(trustLevel) }

func validPermitPath(value string) bool { return policy.ValidPermitPath(value) }

func validPermitField(value string) bool { return policy.ValidPermitField(value) }

func validatePermitV1(p *PermitV1, now time.Time) error { return policy.ValidatePermitV1(p, now) }

func validatePermitScope(scope PermitScope) error { return policy.ValidatePermitScope(scope) }

func permitCanonicalBytes(p *PermitV1) ([]byte, error) { return policy.PermitCanonicalBytes(p) }

// SignPermitObject signs a permit with the legacy Ed25519 key.
func SignPermitObject(p *PermitV1, privateKey ed25519.PrivateKey) error {
	return policy.SignPermitObject(p, privateKey)
}

// verifyPermitObject checks the legacy Ed25519 signature while the dual-verify
// window is open. The root sentinel identity ErrPQCLegacyVerifyDisabled is kept
// for callers that classify the refusal.
func verifyPermitObject(p *PermitV1, publicKey ed25519.PublicKey) error {
	err := policy.VerifyPermitObject(p, publicKey, pqcLegacyVerifyEnabled())
	if errors.Is(err, policy.ErrPermitLegacyVerifyDisabled) {
		return ErrPQCLegacyVerifyDisabled
	}
	return err
}

// decodePermitObject strictly decodes one permit object.
func decodePermitObject(raw []byte, now time.Time) (*PermitV1, error) {
	return policy.DecodePermitObject(raw, now)
}
