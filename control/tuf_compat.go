// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3D-6 (S4g) compatibility facade for the Layer-3 TUF trust core and the
// signed feed-manifest kernel in control/internal/feeds.
//
// The pure TUF envelope, strict verifier, semantic guard, regex-complexity
// budget, high-water register and signed feed-manifest kernel moved into
// internal/feeds. This file keeps every historical package-main name that the
// root composition layer (feeds.go, feeds_manager.go, feeds_store.go,
// feeds_apply.go, feed_signing_verify.go, feed_tuf_manifest.go, tuf_shadow.go,
// tuf_gate.go) and the unchanged root tests still use. It contains no
// verification, guard, parser or persistence logic: only type/constant aliases
// and thin delegation wrappers.
//
// Outbound root references: 0. Every signature below names feeds.* types (or
// aliases declared in this file), so the facade is a dependency sink and never
// pulls another root file into a cycle. The root PQC/legacy hooks are
// deliberately not part of this facade: the production path always wires them
// in tuf_gate.go (tufRootVerifyOptions); the test-only hook wrapper lives in
// tuf_compat_test.go.

import (
	"crypto/ed25519"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/feeds"
)

// Historical TUF/manifest type names. True aliases preserve JSON layout, field
// order, method sets and error identity.
type (
	TUFError                   = feeds.TUFError
	TUFLimits                  = feeds.TUFLimits
	TUFRoleDocument            = feeds.TUFRoleDocument
	TUFSignedManifest          = feeds.TUFSignedManifest
	TUFEnvelopeSignature       = feeds.TUFEnvelopeSignature
	TUFHybridRootSignature     = feeds.TUFHybridRootSignature
	TUFHybridRootVerifier      = feeds.TUFHybridRootVerifier
	TUFManifestEnvelope        = feeds.TUFManifestEnvelope
	TUFTrustSet                = feeds.TUFTrustSet
	TUFVerifyOptions           = feeds.TUFVerifyOptions
	TUFVerifiedManifest        = feeds.TUFVerifiedManifest
	TUFProtectionKind          = feeds.TUFProtectionKind
	TUFProtectionEntry         = feeds.TUFProtectionEntry
	TUFProtectionSnapshot      = feeds.TUFProtectionSnapshot
	TUFSemanticGuardLimits     = feeds.TUFSemanticGuardLimits
	TUFSecurityStatus          = feeds.TUFSecurityStatus
	TUFBlockedEvent            = feeds.TUFBlockedEvent
	TUFRegexBudget             = feeds.TUFRegexBudget
	TUFHighWaterRegister       = feeds.TUFHighWaterRegister
	TUFHighWaterStore          = feeds.TUFHighWaterStore
	threatFeedManifestEntry    = feeds.ThreatFeedManifestEntry
	threatFeedManifestDocument = feeds.ThreatFeedManifestDocument
	threatFeedCertificate      = feeds.ThreatFeedCertificate
)

// Historical TUF constant names. The single source of truth is internal/feeds.
const (
	tufEnvelopeSchema     = feeds.TUFEnvelopeSchema
	tufEnvelopeSchemaV2   = feeds.TUFEnvelopeSchemaV2
	tufRoleSchema         = feeds.TUFRoleSchema
	tufManifestFilename   = feeds.TUFManifestFilename
	tufRequiredRoleKeys   = feeds.TUFRequiredRoleKeys
	tufSignatureThreshold = feeds.TUFSignatureThreshold
	tufMaxEnvelopeBytes   = feeds.TUFMaxEnvelopeBytes
	tufRoleRoot           = feeds.TUFRoleRoot
	tufRoleContent        = feeds.TUFRoleContent
	tufRoleSnapshot       = feeds.TUFRoleSnapshot

	TUFReasonSchema                = feeds.TUFReasonSchema
	TUFReasonSignatureThreshold    = feeds.TUFReasonSignatureThreshold
	TUFReasonExpired               = feeds.TUFReasonExpired
	TUFReasonEpochRollback         = feeds.TUFReasonEpochRollback
	TUFReasonContentBinding        = feeds.TUFReasonContentBinding
	TUFReasonCapabilityUnavailable = feeds.TUFReasonCapabilityUnavailable
	TUFReasonStateCorrupt          = feeds.TUFReasonStateCorrupt
	TUFReasonDiffBudget            = feeds.TUFReasonDiffBudget
	TUFReasonImmutableZone         = feeds.TUFReasonImmutableZone
	TUFReasonGlobalAllow           = feeds.TUFReasonGlobalAllow
	TUFReasonRegexComplexity       = feeds.TUFReasonRegexComplexity
	TUFReasonSystemPathInject      = feeds.TUFReasonSystemPathInject
	TUFReasonShadowParse           = feeds.TUFReasonShadowParse
	TUFReasonEntryBudget           = feeds.TUFReasonEntryBudget
	TUFReasonPQCRequired           = feeds.TUFReasonPQCRequired

	TUFKindBlockPrefix = feeds.TUFKindBlockPrefix
	TUFKindBlockHost   = feeds.TUFKindBlockHost
	TUFKindBlockPath   = feeds.TUFKindBlockPath
	TUFKindBlockHash   = feeds.TUFKindBlockHash
	TUFKindRegexRule   = feeds.TUFKindRegexRule
	TUFKindServiceUnit = feeds.TUFKindServiceUnit
	TUFKindAllowHost   = feeds.TUFKindAllowHost
	TUFKindAllowPath   = feeds.TUFKindAllowPath
	TUFKindAllowPrefix = feeds.TUFKindAllowPrefix
	TUFKindIntel       = feeds.TUFKindIntel
	TUFKindOther       = feeds.TUFKindOther

	TUFR5IsolationShadow     = feeds.TUFR5IsolationShadow
	TUFR5HelperPending       = feeds.TUFR5HelperPending
	TUFCapabilityAvailable   = feeds.TUFCapabilityAvailable
	TUFCapabilityUnavailable = feeds.TUFCapabilityUnavailable

	tufHighWaterSchema   = feeds.TUFHighWaterSchema
	tufHighWaterFile     = feeds.TUFHighWaterFile
	tufHighWaterKeyFile  = feeds.TUFHighWaterKeyFile
	tufBlockedEventLimit = feeds.TUFBlockedEventLimit

	threatFeedManifestSchema   = feeds.ThreatFeedManifestSchema
	maxThreatFeedManifestBytes = feeds.MaxThreatFeedManifestBytes
)

// Historical TUF helper names. Every wrapper is a one-line delegation; the
// implementation and its audit anchors stay in internal/feeds.
func newTUFError(reason, detail string) *TUFError { return feeds.NewTUFError(reason, detail) }

func tufErrorReason(err error) string { return feeds.TUFErrorReason(err) }

func DefaultTUFLimits() TUFLimits { return feeds.DefaultTUFLimits() }

func DefaultTUFSemanticGuardLimits() TUFSemanticGuardLimits {
	return feeds.DefaultTUFSemanticGuardLimits()
}

func GuardTUFProtectionUpdate(previous, next TUFProtectionSnapshot, limits TUFSemanticGuardLimits) error {
	return feeds.GuardTUFProtectionUpdate(previous, next, limits)
}

func newTUFTrustSet(keys []ed25519.PublicKey) (*TUFTrustSet, error) {
	return feeds.NewTUFTrustSet(keys)
}

func parseTUFCanonicalTime(field, value string) (time.Time, error) {
	return feeds.ParseTUFCanonicalTime(field, value)
}

func readTUFManifestFile(path string) ([]byte, error) { return feeds.ReadTUFManifestFile(path) }

func tufFeedManifestContentDigest(document threatFeedManifestDocument) string {
	return feeds.TUFFeedManifestContentDigest(document)
}

func newTUFHighWaterStore(stateDir string) TUFHighWaterStore {
	return feeds.NewTUFHighWaterStore(stateDir)
}

// Historical signed-feed-manifest helper names.
func parsePinnedFeedSigningKeys(raw []string) ([]ed25519.PublicKey, error) {
	return feeds.ParsePinnedFeedSigningKeys(raw)
}

func threatFeedManifestMessageFor(document threatFeedManifestDocument) []byte {
	return feeds.ThreatFeedManifestMessageFor(document)
}

func readFeedManifestRaw(manifestPath string) ([]byte, error) {
	return feeds.ReadFeedManifestRaw(manifestPath)
}

func parseSignedFeedManifestDocument(raw []byte) (threatFeedManifestDocument, error) {
	return feeds.ParseSignedFeedManifestDocument(raw)
}

func verifyFeedManifestSignature(document threatFeedManifestDocument, keys []ed25519.PublicKey) error {
	return feeds.VerifyFeedManifestSignature(document, keys)
}

func validateSignedFeedManifestIntegrity(document threatFeedManifestDocument) error {
	return feeds.ValidateSignedFeedManifestIntegrity(document)
}

func validateSignedFeedManifest(document threatFeedManifestDocument, now time.Time, maxAge time.Duration) error {
	return feeds.ValidateSignedFeedManifest(document, now, maxAge)
}

// checkManifestRollback uses feeds.FeedGenerationState / feeds.ThreatFeedCertificate
// directly so this facade keeps zero outbound root references (the historical
// FeedGenerationState alias lives in feeds_compat.go and is the same type).
func checkManifestRollback(state *feeds.FeedGenerationState, certificate *feeds.ThreatFeedCertificate) error {
	return feeds.CheckManifestRollback(state, certificate)
}
