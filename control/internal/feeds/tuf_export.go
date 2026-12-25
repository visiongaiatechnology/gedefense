// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package feeds

// Welle 3D-6 (S4g) export surface of the Layer-3 TUF trust core.
//
// The audit anchors keep the historical implementation spellings
// (verifyTUFManifestEnvelope, parseTUFManifestEnvelope, tufSignatureThreshold,
// ...). The root composition layer reaches the same code through the exported
// aliases and one-line wrappers below; control/tuf_compat.go maps the
// historical package-main names onto this surface. No logic lives here: every
// declaration is an alias or a delegation to the original implementation.

import (
	"crypto/ed25519"
	"time"
)

// Exported aliases for the signed-feed-manifest kernel types.
type (
	ThreatFeedManifestEntry    = threatFeedManifestEntry
	ThreatFeedManifestDocument = threatFeedManifestDocument
	ThreatFeedCertificate      = threatFeedCertificate
)

// Exported aliases for the schema tokens, bounds and role names of the TUF and
// signed-feed-manifest core. The values live in tuf_manifest.go, tuf_epoch.go
// and feeds_manifest.go and are the single source of truth.
const (
	TUFEnvelopeSchema          = tufEnvelopeSchema
	TUFEnvelopeSchemaV2        = tufEnvelopeSchemaV2
	TUFRoleSchema              = tufRoleSchema
	TUFManifestFilename        = tufManifestFilename
	TUFRequiredRoleKeys        = tufRequiredRoleKeys
	TUFSignatureThreshold      = tufSignatureThreshold
	TUFMaxEnvelopeBytes        = tufMaxEnvelopeBytes
	TUFRoleRoot                = tufRoleRoot
	TUFRoleContent             = tufRoleContent
	TUFRoleSnapshot            = tufRoleSnapshot
	TUFHighWaterSchema         = tufHighWaterSchema
	TUFHighWaterFile           = tufHighWaterFile
	TUFHighWaterKeyFile        = tufHighWaterKeyFile
	TUFBlockedEventLimit       = tufBlockedEventLimit
	ThreatFeedManifestSchema   = threatFeedManifestSchema
	MaxThreatFeedManifestBytes = maxThreatFeedManifestBytes
)

// Exported wrappers for the TUF manifest and trust-set helpers.
func NewTUFError(reason, detail string) *TUFError { return newTUFError(reason, detail) }

func TUFErrorReason(err error) string { return tufErrorReason(err) }

func NewTUFTrustSet(keys []ed25519.PublicKey) (*TUFTrustSet, error) { return newTUFTrustSet(keys) }

func TUFKeyID(publicKey ed25519.PublicKey) string { return tufKeyID(publicKey) }

// TUFTrustKeyForRole maps a role document name to the pinned key and its
// canonical key id. It exposes the historical keyForRole method without adding
// a method to an alias type in package main.
func TUFTrustKeyForRole(trust *TUFTrustSet, role string) (ed25519.PublicKey, string, bool) {
	return trust.keyForRole(role)
}

func ParseTUFCanonicalTime(field, value string) (time.Time, error) {
	return parseTUFCanonicalTime(field, value)
}

func ReadTUFManifestFile(path string) ([]byte, error) { return readTUFManifestFile(path) }

func ParseTUFManifestEnvelope(raw []byte) (TUFManifestEnvelope, []byte, error) {
	return parseTUFManifestEnvelope(raw)
}

// VerifyTUFManifestEnvelope is the production entry point of the TUF verifier.
// The caller supplies the fail-closed root-of-trust hooks in TUFVerifyOptions;
// the root composition layer always sets them via tufRootVerifyOptions.
func VerifyTUFManifestEnvelope(raw []byte, trust *TUFTrustSet, options TUFVerifyOptions) (*TUFVerifiedManifest, error) {
	return verifyTUFManifestEnvelope(raw, trust, options)
}

func TUFFeedManifestContentDigest(document ThreatFeedManifestDocument) string {
	return tufFeedManifestContentDigest(document)
}

func TUFProtectionDiff(previous, next TUFProtectionSnapshot) (total, deleted int) {
	return tufProtectionDiff(previous, next)
}

func NewTUFHighWaterStore(stateDir string) TUFHighWaterStore {
	return newTUFHighWaterStore(stateDir)
}

func EstimateTUFRegexBudget(pattern string) TUFRegexBudget {
	return estimateTUFRegexBudget(pattern)
}

// Exported wrappers for the signed feed-manifest kernel.
func ParsePinnedFeedSigningKeys(raw []string) ([]ed25519.PublicKey, error) {
	return parsePinnedFeedSigningKeys(raw)
}

func ThreatFeedManifestMessageFor(document ThreatFeedManifestDocument) []byte {
	return threatFeedManifestMessageFor(document)
}

func ReadFeedManifestRaw(manifestPath string) ([]byte, error) {
	return readFeedManifestRaw(manifestPath)
}

func ParseSignedFeedManifestDocument(raw []byte) (ThreatFeedManifestDocument, error) {
	return parseSignedFeedManifestDocument(raw)
}

func VerifyFeedManifestSignature(document ThreatFeedManifestDocument, keys []ed25519.PublicKey) error {
	return verifyFeedManifestSignature(document, keys)
}

func ValidateSignedFeedManifestIntegrity(document ThreatFeedManifestDocument) error {
	return validateSignedFeedManifestIntegrity(document)
}

func ValidateSignedFeedManifest(document ThreatFeedManifestDocument, now time.Time, maxAge time.Duration) error {
	return validateSignedFeedManifest(document, now, maxAge)
}

func CheckManifestRollback(state *FeedGenerationState, certificate *ThreatFeedCertificate) error {
	return checkManifestRollback(state, certificate)
}
