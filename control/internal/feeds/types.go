// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
//
// Package feeds is the threat-intelligence feed kernel (Welle 3C) and the TUF
// trust core / signed feed-manifest kernel (Welle 3D-6 / S4g). It owns the
// typed threat-intel errors, the persisted-state schema and its signature
// domain, the per-feed generation state, the TTL/owner/crash-recovery lock state
// machine, IOC/CIDR token validation and anti-poisoning bounds, the prefix
// index, the line-oriented and JSON feed parsers, the validation-policy
// finalizer, the TUF-grade threshold manifest envelope and its strict verifier,
// the local semantic anti-poisoning guard, the RE2 regex-complexity budget, the
// persistent anti-rollback high-water register and the signed feed-manifest
// kernel.
//
// Layer 3 package: it imports only the standard library plus Layer 1/Layer 2
// packages (`internal/config` for ThreatFeedSource/FeedAction,
// `internal/settings` for the ThreatIntel fabric/validation settings, and
// `internal/secguard` for symlink-safe atomic high-water persistence). It
// imports no root symbol, no Layer-3 peer, opens no network connection and
// fetches no feed. The pure parser reads only the in-memory byte slice or
// bounded io.Reader handed to it by the root FeedManager; the TUF trust core
// reads bounded local manifest/envelope/high-water files and never resolves a
// remote URL. The PQC hybrid root verifier and the legacy-Ed25519 window are
// injected fail-closed through TUFVerifyOptions, so internal/feeds imports no
// pqc and reads no environment variable.
//
// The root composition layer keeps the FeedManager, transport/SSRF policy,
// persisted state I/O, kernel apply, TUF gate and commit orchestration, remote
// fetch and the local feed-signing pipeline. `control/feeds_compat.go` and
// `control/tuf_compat.go` hold the historical package-main names as type/const
// aliases and thin delegation wrappers.
package feeds

import (
	"fmt"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

// Typed Threat Intelligence Error Hierarchy (Section 1.5.A Compliance)
type ThreatIntelException struct {
	Message string
	Err     error
}

func (e *ThreatIntelException) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Message, e.Err)
	}
	return e.Message
}

func (e *ThreatIntelException) Unwrap() error { return e.Err }

type ThreatIntelValidationException struct{ ThreatIntelException }
type ThreatIntelSecurityException struct{ ThreatIntelException }
type ThreatIntelLockException struct{ ThreatIntelException }
type ThreatIntelKernelSyncException struct{ ThreatIntelException }

func NewThreatIntelValidationException(msg string, err error) *ThreatIntelValidationException {
	return &ThreatIntelValidationException{ThreatIntelException{Message: msg, Err: err}}
}

func NewThreatIntelSecurityException(msg string, err error) *ThreatIntelSecurityException {
	return &ThreatIntelSecurityException{ThreatIntelException{Message: msg, Err: err}}
}

func NewThreatIntelLockException(msg string, err error) *ThreatIntelLockException {
	return &ThreatIntelLockException{ThreatIntelException{Message: msg, Err: err}}
}

func NewThreatIntelKernelSyncException(msg string, err error) *ThreatIntelKernelSyncException {
	return &ThreatIntelKernelSyncException{ThreatIntelException{Message: msg, Err: err}}
}

const (
	ThreatIntelLockTTL         = 15 * time.Minute
	ThreatIntelCronKey         = "vis_threat_intel_cron_sync"
	ThreatIntelLockKey         = "vis_threat_intel_sync_lock"
	ThreatIntelStateSchemaV1   = "vgt-gedefense-threat-intel-state-v1"
	ThreatIntelStateSchemaV2   = "vgt-gedefense-threat-intel-state-v2"
	ThreatIntelStateSchemaV3   = "vgt-gedefense-threat-intel-state-v3"
	ThreatIntelStateSchema     = ThreatIntelStateSchemaV3
	ThreatIntelDefaultStateDir = "/var/lib/vgt/gedefense"
	KernelApplyNotApplied      = "NOT_APPLIED"
	KernelApplyApplied         = "APPLIED"
	KernelApplyError           = "ERROR"
	KernelApplyDivergent       = "DIVERGENT"
)

// Persisted threat-intelligence state is the record of the last-known-good
// generation per feed. It carries the anti-rollback floor (ManifestVersion) and
// the exact indicator sets that are served to the kernel, so it is a security
// artifact and not merely telemetry (FIND-023).
//
// The file is therefore written as an authenticated envelope:
//
//   - mode "ed25519": the payload is signed with the operator feed-signing key
//     and verified against the pinned trust anchor on load (local signing
//     deployments, where the private key is present on the host);
//   - mode "manifest-anchor": the payload is bound to a detached, signed feed
//     manifest whose raw bytes are embedded in the envelope. The manifest
//     signature is verified with the pinned key and every per-feed floor, validity
//     window and indicator digest is checked against the authenticated manifest
//     entries (deployments that only verify externally signed manifests).
//
// A plaintext document is only accepted when the whole feed pipeline is
// explicitly unauthenticated (no manifest gate, no pinned key, no local signing):
// in that mode the persisted state cannot weaken an authenticity guarantee that is
// configured off. Every other configuration fails closed on an unsigned or
// unverifiable file, quarantines it and rebuilds the state in memory.
const (
	ThreatIntelStateEnvelopeSchema = "vgt-gedefense-threat-intel-state-envelope-v1"
	ThreatIntelStateModeSigned     = "ed25519"
	ThreatIntelStateModeAnchor     = "manifest-anchor"
	ThreatIntelStateSignatureTag   = "vgt-gedefense/threat-intel-state/v1\x00"
	// MaxThreatIntelStateBytes bounds the state file on read. The state carries
	// the last-known-good item sets, so the bound is generous but not absent:
	// an unbounded os.ReadFile handed an attacker-controlled file straight to the
	// JSON decoder.
	MaxThreatIntelStateBytes            = 96 << 20
	ThreatIntelStateIntegrityEventLimit = 32
	ThreatIntelStateQuarantineSuffix    = ".untrusted-"
)

// ThreatIntelStateEnvelope is the authenticated wrapper written for every state
// file in a deployment with a feed trust model. Payload and Manifest are
// base64.StdEncoding encoded JSON documents.
type ThreatIntelStateEnvelope struct {
	Schema    string `json:"schema"`
	Mode      string `json:"mode"`
	Payload   string `json:"payload,omitempty"`
	Manifest  string `json:"manifest,omitempty"`
	PublicKey string `json:"public_key,omitempty"`
	Signature string `json:"signature,omitempty"`
}

// ThreatIntelStateIntegrityEvent records one integrity decision about the
// persisted state so the journal, the API and the tests can prove that a
// tampered file was refused instead of silently adopted.
type ThreatIntelStateIntegrityEvent struct {
	At     time.Time `json:"at"`
	Kind   string    `json:"kind"`
	Detail string    `json:"detail"`
}

// ThreatIntelStateSignatureMessage domain-separates the state signature from
// feed-manifest signatures so one Ed25519 key can never be confused between the
// two message spaces.
func ThreatIntelStateSignatureMessage(payload []byte) []byte {
	message := make([]byte, 0, len(ThreatIntelStateSignatureTag)+len(payload))
	message = append(message, ThreatIntelStateSignatureTag...)
	message = append(message, payload...)
	return message
}

// FeedGenerationState tracks the last-known-good state and download history per feed.
type FeedGenerationState struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	Action           config.FeedAction `json:"action"`
	LastGoodItems    []string          `json:"last_good_items,omitempty"`
	LastGoodCount    int               `json:"last_good_count"`
	LastGoodGen      uint64            `json:"last_good_gen"`
	LastGoodAt       time.Time         `json:"last_good_at,omitempty"`
	LastAttemptAt    time.Time         `json:"last_attempt_at"`
	LastError        string            `json:"last_error,omitempty"`
	ConsecutiveFails int               `json:"consecutive_fails"`
	Status           string            `json:"status,omitempty"` // "OK", "STALE", "CRITICAL", "ERROR", "NEVER_SYNCED"
	// LastGoodFingerprint allows the administrable generation policy to detect a
	// byte-identical re-download without churning the published generation.
	LastGoodFingerprint string `json:"last_good_fingerprint,omitempty"`

	// Signed-manifest projection (F-03 / CHAIN-009). ManifestVerified is only
	// true for a generation whose detached Ed25519 manifest verified. The hard
	// validity window is the last time this generation may be applied to the
	// kernel; after it the kernel apply is refused and the status degrades.
	ManifestVersion      uint64    `json:"manifest_version,omitempty"`
	ManifestValidUntil   time.Time `json:"manifest_valid_until,omitempty"`
	ManifestVerified     bool      `json:"manifest_verified"`
	ManifestAuthenticity string    `json:"manifest_authenticity,omitempty"` // SIGNED / UNVERIFIED
}

// ComputeFeedStatus derives the operational state of one feed. It is
// time-aware: a feed whose last-known-good generation has aged past the
// administrable warning or critical threshold is reported as such instead of
// pretending to be healthy because the last attempt happened to succeed long
// ago.
func ComputeFeedStatus(s *FeedGenerationState, settings settings.ThreatIntelFabricSettings) string {
	if s == nil || s.LastAttemptAt.IsZero() {
		return "NEVER_SYNCED"
	}
	now := time.Now().UTC()
	if !s.LastGoodAt.IsZero() && settings.StaleCriticalMinutes > 0 {
		if now.Sub(s.LastGoodAt) >= time.Duration(settings.StaleCriticalMinutes)*time.Minute {
			return "CRITICAL"
		}
	}
	if !s.LastGoodAt.IsZero() && settings.StaleWarningMinutes > 0 {
		if now.Sub(s.LastGoodAt) >= time.Duration(settings.StaleWarningMinutes)*time.Minute {
			return "STALE"
		}
	}
	if !s.ManifestValidUntil.IsZero() && now.After(s.ManifestValidUntil) {
		return "CRITICAL"
	}
	if s.LastError != "" || s.ConsecutiveFails > 0 {
		if s.LastGoodGen > 0 {
			return "STALE"
		}
		return "ERROR"
	}
	return "OK"
}

type ThreatIntelPersistentState struct {
	Schema                      string                          `json:"schema"`
	OverallStatus               string                          `json:"overall_status"`
	LastAttemptAt               time.Time                       `json:"last_attempt_at"`
	LastSuccessfulSyncAt        time.Time                       `json:"last_successful_sync_at"`
	LastPartialSuccessfulSyncAt time.Time                       `json:"last_partial_successful_sync_at,omitempty"`
	LastFullySuccessfulSyncAt   time.Time                       `json:"last_fully_successful_sync_at"`
	KernelApplyLastAt           time.Time                       `json:"kernel_apply_last_at,omitempty"`
	KernelApplyStatus           string                          `json:"kernel_apply_status,omitempty"`
	KernelGeneration            uint64                          `json:"kernel_generation,omitempty"`
	LastKernelAdded             int                             `json:"last_kernel_added"`
	LastKernelDeleted           int                             `json:"last_kernel_deleted"`
	LastKernelError             string                          `json:"last_kernel_error,omitempty"`
	Generation                  uint64                          `json:"generation"`
	Fingerprint                 string                          `json:"fingerprint"`
	Feeds                       map[string]*FeedGenerationState `json:"feeds"`
}
