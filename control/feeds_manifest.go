// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
//
// Signed threat-feed manifest (F-03 / CHAIN-009): root residual.
//
// Welle 3D-6 (S4g): the pure signed-feed-manifest kernel (schema constants,
// entry/document/certificate types, pinned-key parsing, canonical message,
// strict parser, signature/integrity/freshness validation and the rollback
// check) moved unchanged into the Layer-3 package internal/feeds
// (feeds_manifest.go). This root file keeps only the FeedManager methods that
// read the manifest from disk, build per-download certificates and gate the
// kernel apply on the signed generation state.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strings"
	"time"
)

// signingConfig returns the immutable authenticity policy. Called from the
// fetch goroutines, so the mutable manager configuration is read under the lock
// and the pinned keys are treated as immutable.
func (m *FeedManager) signingConfig() (required bool, keys []ed25519.PublicKey, manifestPath string, maxAge time.Duration) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	required = m.cfg.RequireSignedManifest
	keys = m.signingKeys
	manifestPath = strings.TrimSpace(m.cfg.ManifestPath)
	if manifestPath == "" {
		manifestPath = filepath.Join(filepath.Dir(m.statePath), "threat-feed-manifest.json")
	}
	maxAge = time.Duration(m.cfg.ManifestMaxAgeMinutes) * time.Minute
	if maxAge <= 0 {
		maxAge = 24 * time.Hour
	}
	return required, keys, manifestPath, maxAge
}

// readSignedFeedManifest loads, strictly decodes and authenticates the detached
// manifest. Any error is a fail-closed rejection: there is no code path that
// continues with a partially trusted manifest.
func (m *FeedManager) readSignedFeedManifest(manifestPath string, keys []ed25519.PublicKey, maxAge time.Duration) (threatFeedManifestDocument, error) {
	raw, err := readFeedManifestRaw(manifestPath)
	if err != nil {
		return threatFeedManifestDocument{}, err
	}
	document, err := parseSignedFeedManifestDocument(raw)
	if err != nil {
		return threatFeedManifestDocument{}, err
	}
	if err := validateSignedFeedManifest(document, time.Now().UTC(), maxAge); err != nil {
		return threatFeedManifestDocument{}, err
	}
	if err := verifyFeedManifestSignature(document, keys); err != nil {
		return threatFeedManifestDocument{}, err
	}
	return document, nil
}

// verifyFeedArtifact authenticates the raw download bytes against the signed
// manifest BEFORE the feed is parsed (verify-before-apply).
func (m *FeedManager) verifyFeedArtifact(source ThreatFeedSource, raw []byte) (*threatFeedCertificate, error) {
	required, keys, manifestPath, maxAge := m.signingConfig()
	if !required {
		return nil, nil
	}
	if len(keys) == 0 {
		return nil, NewThreatIntelSecurityException("feed signing trust anchor is not provisioned (no pinned Ed25519 key); feeds fail closed", nil)
	}
	document, err := m.readSignedFeedManifest(manifestPath, keys, maxAge)
	if err != nil {
		return nil, err
	}
	var entry *threatFeedManifestEntry
	for index := range document.Feeds {
		if document.Feeds[index].ID == source.ID {
			entry = &document.Feeds[index]
			break
		}
	}
	if entry == nil {
		return nil, NewThreatIntelSecurityException("signed feed manifest has no entry for "+source.ID+"; feed rejected", nil)
	}
	if entry.URL != source.URL {
		return nil, NewThreatIntelSecurityException("signed feed manifest URL does not match the configured feed URL", nil)
	}
	if entry.Action != "" && entry.Action != source.Action {
		return nil, NewThreatIntelSecurityException("signed feed manifest action does not match the catalog authority", nil)
	}
	digest := sha256.Sum256(raw)
	if !strings.EqualFold(hex.EncodeToString(digest[:]), entry.RawSHA256) {
		return nil, NewThreatIntelSecurityException("feed download does not match the signed manifest raw digest", nil)
	}
	certificate := &threatFeedCertificate{Version: entry.Version, ValidUntil: entry.ValidUntil, Entry: *entry}
	return certificate, nil
}

// verifyFeedItemsDigest binds the canonical parsed indicator set to the signed
// manifest, so a feed whose raw bytes hash correctly but whose normalisation
// would silently change the set is also rejected.
func (m *FeedManager) verifyFeedItemsDigest(certificate *threatFeedCertificate, source ThreatFeedSource, items []string) error {
	if certificate == nil {
		return nil
	}
	if !strings.EqualFold(computeFingerprint(items), certificate.Entry.ItemsSHA256) {
		return NewThreatIntelSecurityException("feed indicator set does not match the signed manifest items digest", nil)
	}
	return nil
}

// verifySignedKernelGenerationsLocked refuses a kernel apply when any feed that
// would contribute BLOCK entries lacks a verified, unexpired signed manifest.
// It intentionally does not delete existing kernel entries: a failed signature
// or TTL gate retains the previous enforcement state instead of releasing it.
func (m *FeedManager) verifySignedKernelGenerationsLocked(settings ThreatIntelFabricSettings) error {
	now := time.Now().UTC()
	for _, feed := range settings.Feeds {
		if !feed.Enabled || FeedAction(feed.Action) != FeedActionBlock {
			continue
		}
		state := m.feedStates[feed.ID]
		if state == nil || len(state.LastGoodItems) == 0 {
			continue
		}
		if !state.ManifestVerified || state.ManifestValidUntil.IsZero() || !now.Before(state.ManifestValidUntil) {
			return NewThreatIntelSecurityException(
				"signed feed manifest is missing or expired for "+feed.ID+"; kernel apply refused (previous enforcement retained)", nil)
		}
		if state.ManifestVersion == 0 {
			return NewThreatIntelSecurityException("feed generation has no signed manifest version; kernel apply refused", nil)
		}
	}
	return nil
}
