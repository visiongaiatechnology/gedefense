// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3C compatibility facade for control/internal/feeds.
//
// The pure feed kernel (types, state envelope, lock state machine, token
// validation and anti-poisoning, prefix index, line/JSON parsers, validation
// finalizer, line classification and transient error) moved into the Layer-3
// package internal/feeds. This file keeps every historical package-main name
// available for the unchanged feed/TUF tests and the root callers. It contains
// no parser, bound, validation, anti-poisoning, lock or classification logic:
// only type/constant aliases and thin delegation wrappers.
//
// The root composition layer keeps FeedManager, persisted-state I/O, manifest
// verification, kernel apply, TUF gate, bounded feed transport/SSRF policy and
// the feed-signing pipeline. ThreatIntelLock stays a root struct because the
// frozen feeds_sync_test.go manipulates its unexported fields directly; its
// mutex and legacy fields are a thin adapter around feeds.LockState.

import (
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/feeds"
)

// Historical type names: true aliases, so JSON layout, field order, method
// sets and error identity are those of internal/feeds.
type (
	ThreatIntelException           = feeds.ThreatIntelException
	ThreatIntelValidationException = feeds.ThreatIntelValidationException
	ThreatIntelSecurityException   = feeds.ThreatIntelSecurityException
	ThreatIntelLockException       = feeds.ThreatIntelLockException
	ThreatIntelKernelSyncException = feeds.ThreatIntelKernelSyncException
	FeedGenerationState            = feeds.FeedGenerationState
	ThreatIntelPersistentState     = feeds.ThreatIntelPersistentState
	ThreatIndex                    = feeds.ThreatIndex
	threatIntelStateEnvelope       = feeds.ThreatIntelStateEnvelope
	threatIntelStateIntegrityEvent = feeds.ThreatIntelStateIntegrityEvent
	threatFeedStats                = feeds.ThreatFeedStats
	threatLineKind                 = feeds.ThreatLineKind
	feedTransientError             = feeds.TransientError
)

// Historical constant names: the single source of truth is internal/feeds.
const (
	threatIntelLockTTL         = feeds.ThreatIntelLockTTL
	threatIntelCronKey         = feeds.ThreatIntelCronKey
	threatIntelLockKey         = feeds.ThreatIntelLockKey
	threatIntelStateSchemaV1   = feeds.ThreatIntelStateSchemaV1
	threatIntelStateSchemaV2   = feeds.ThreatIntelStateSchemaV2
	threatIntelStateSchemaV3   = feeds.ThreatIntelStateSchemaV3
	threatIntelStateSchema     = feeds.ThreatIntelStateSchema
	threatIntelDefaultStateDir = feeds.ThreatIntelDefaultStateDir
	kernelApplyNotApplied      = feeds.KernelApplyNotApplied
	kernelApplyApplied         = feeds.KernelApplyApplied
	kernelApplyError           = feeds.KernelApplyError
	kernelApplyDivergent       = feeds.KernelApplyDivergent

	threatIntelStateEnvelopeSchema      = feeds.ThreatIntelStateEnvelopeSchema
	threatIntelStateModeSigned          = feeds.ThreatIntelStateModeSigned
	threatIntelStateModeAnchor          = feeds.ThreatIntelStateModeAnchor
	threatIntelStateSignatureTag        = feeds.ThreatIntelStateSignatureTag
	maxThreatIntelStateBytes            = feeds.MaxThreatIntelStateBytes
	threatIntelStateIntegrityEventLimit = feeds.ThreatIntelStateIntegrityEventLimit
	threatIntelStateQuarantineSuffix    = feeds.ThreatIntelStateQuarantineSuffix

	threatLineAccepted  = feeds.ThreatLineAccepted
	threatLineMalformed = feeds.ThreatLineMalformed
	threatLineSkipped   = feeds.ThreatLineSkipped
	threatLineFiltered  = feeds.ThreatLineFiltered
)

// Constructors keep the historical package-main function names; the returned
// pointers are the alias-identical internal/feeds types.
func NewThreatIntelValidationException(msg string, err error) *ThreatIntelValidationException {
	return feeds.NewThreatIntelValidationException(msg, err)
}

func NewThreatIntelSecurityException(msg string, err error) *ThreatIntelSecurityException {
	return feeds.NewThreatIntelSecurityException(msg, err)
}

func NewThreatIntelLockException(msg string, err error) *ThreatIntelLockException {
	return feeds.NewThreatIntelLockException(msg, err)
}

func NewThreatIntelKernelSyncException(msg string, err error) *ThreatIntelKernelSyncException {
	return feeds.NewThreatIntelKernelSyncException(msg, err)
}

func threatIntelStateSignatureMessage(payload []byte) []byte {
	return feeds.ThreatIntelStateSignatureMessage(payload)
}

func computeFeedStatus(s *FeedGenerationState, settings ThreatIntelFabricSettings) string {
	return feeds.ComputeFeedStatus(s, settings)
}

// Token validation and anti-poisoning wrappers.
func parseThreatToken(tok string) (string, bool) { return feeds.ParseThreatToken(tok) }

func isCloudMetadataNetip(addr netip.Addr) bool { return feeds.IsCloudMetadataNetip(addr) }

func normalizeThreatPrefix(prefix netip.Prefix) (netip.Prefix, bool) {
	return feeds.NormalizeThreatPrefix(prefix)
}

func threatPrefixTooBroad(prefix netip.Prefix) bool { return feeds.ThreatPrefixTooBroad(prefix) }

func threatPrefixTouchesReserved(prefix netip.Prefix) bool {
	return feeds.ThreatPrefixTouchesReserved(prefix)
}

// Index, fingerprint and mask wrappers.
func computeFingerprint(items []string) string { return feeds.ComputeFingerprint(items) }

func NewThreatIndex() *ThreatIndex { return feeds.NewThreatIndex() }

func maskIPv4(ip [4]byte, prefix int) [4]byte { return feeds.MaskIPv4(ip, prefix) }

func maskIPv6(ip [16]byte, prefix int) [16]byte { return feeds.MaskIPv6(ip, prefix) }

// Parser and validation-policy wrappers.
func parseThreatLine(line string) (string, bool) { return feeds.ParseThreatLine(line) }

func parseJSONThreatFeed(r io.Reader, maxEntries int) ([]string, error) {
	return feeds.ParseJSONThreatFeed(r, maxEntries)
}

func collectJSONThreatEntries(r io.Reader, maxEntries int, policy ThreatIntelValidationSettings, set map[string]struct{}, stats *threatFeedStats) error {
	return feeds.CollectJSONThreatEntries(r, maxEntries, policy, set, stats)
}

func couldBeNetworkToken(value string) bool { return feeds.CouldBeNetworkToken(value) }

func parseFeedRaw(src ThreatFeedSource, raw []byte, contentType string, policy ThreatIntelValidationSettings, maxEntries int) ([]string, error) {
	return feeds.ParseFeedRaw(src, raw, contentType, policy, maxEntries)
}

func finalizeThreatFeed(set map[string]struct{}, stats threatFeedStats, policy ThreatIntelValidationSettings) ([]string, error) {
	return feeds.FinalizeThreatFeed(set, stats, policy)
}

func classifyThreatLine(line string, policy ThreatIntelValidationSettings) (string, threatLineKind) {
	return feeds.ClassifyThreatLine(line, policy)
}

func newFeedTransientError(message string, err error) *feedTransientError {
	return feeds.NewTransientError(message, err)
}

// ThreatIntelLock enforces live owner protection. TTL is strictly for crash
// recovery. The mutex and the historical unexported fields stay in the root so
// the unchanged feeds_sync_test.go can still inspect and age them; every state
// transition is delegated to feeds.LockState. No TTL or owner logic lives here.
type ThreatIntelLock struct {
	mu          sync.Mutex
	active      bool      // True while the owner goroutine is actively executing Sync()
	ownerID     string    // "operator", "vis_threat_intel_cron_sync"
	acquiredAt  time.Time // In-memory active start time
	persistedAt time.Time // Disk timestamp for post-crash recovery
}

func (l *ThreatIntelLock) TryLock(holder string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	state := feeds.LockState{
		Active:      l.active,
		OwnerID:     l.ownerID,
		AcquiredAt:  l.acquiredAt,
		PersistedAt: l.persistedAt,
	}
	ok, remaining := state.TryLock(holder, time.Now().UTC())
	l.active, l.ownerID, l.acquiredAt, l.persistedAt = state.Active, state.OwnerID, state.AcquiredAt, state.PersistedAt
	return ok, remaining
}

func (l *ThreatIntelLock) Unlock() {
	l.mu.Lock()
	defer l.mu.Unlock()
	state := feeds.LockState{
		Active:      l.active,
		OwnerID:     l.ownerID,
		AcquiredAt:  l.acquiredAt,
		PersistedAt: l.persistedAt,
	}
	state.Unlock()
	l.active, l.ownerID, l.acquiredAt, l.persistedAt = state.Active, state.OwnerID, state.AcquiredAt, state.PersistedAt
}

func (l *ThreatIntelLock) Status() (bool, time.Time, string, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	state := feeds.LockState{
		Active:      l.active,
		OwnerID:     l.ownerID,
		AcquiredAt:  l.acquiredAt,
		PersistedAt: l.persistedAt,
	}
	return state.Status(time.Now().UTC())
}
